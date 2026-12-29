"""Threat-intelligence feeds: CISA KEV and FIRST EPSS.

Both can be read from the network or from a local file. The file path exists
for three reasons: tests need no network, air-gapped environments are common
in security work, and a pinned snapshot makes a scoring run reproducible.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Iterable

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH_SIZE = 100  # CVEs per API request; keeps the URL comfortably short

_MAX_FEED_BYTES = 64 * 1024 * 1024
_TIMEOUT_SECONDS = 30

# A feed that is briefly down or rate limiting should not fail a CI run, but
# one that stays down must fail it quickly and plainly. Four attempts with
# waits of 2, 4 and 8 seconds: at most 14 seconds of waiting per request.
_ATTEMPTS = 4
_BACKOFF_SECONDS = 2.0
# Worth retrying: rate limiting and server-side trouble. A 403 or 404 will
# not change in a few seconds, so those fail at once.
_RETRY_STATUSES = {429, 500, 502, 503, 504}


@dataclass(frozen=True)
class Epss:
    score: float       # probability of exploitation in the next 30 days, 0-1
    percentile: float  # share of all CVEs with a lower score, 0-1


class FeedError(Exception):
    """A feed could not be fetched or did not have the expected shape."""


class _Transient(Exception):
    """A failure that may go away if the request is repeated."""


def _fetch(url: str) -> bytes:
    """Download a feed over HTTPS, refusing anything else and capping its size.

    Transient failures are retried with exponential backoff, a bounded
    number of times. After that the error is raised: the caller fails
    closed rather than scoring with missing data.
    """
    if urllib.parse.urlsplit(url).scheme != "https":
        raise FeedError(f"refusing to fetch a feed over a non-HTTPS URL: {url}")
    last: Exception | None = None
    for attempt in range(_ATTEMPTS):
        if attempt:
            time.sleep(_BACKOFF_SECONDS * 2 ** (attempt - 1))
        try:
            return _fetch_once(url)
        except _Transient as exc:
            last = exc
    raise FeedError(f"could not fetch {url} after {_ATTEMPTS} attempts: {last}")


def _fetch_once(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "drawbridge-cli"})
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:
            # A redirect must not quietly downgrade the connection.
            if urllib.parse.urlsplit(response.url).scheme != "https":
                raise FeedError(f"{url} redirected to a non-HTTPS URL")
            data = response.read(_MAX_FEED_BYTES + 1)
    except urllib.error.HTTPError as exc:  # before OSError: HTTPError is one
        if exc.code in _RETRY_STATUSES:
            raise _Transient(f"HTTP {exc.code}") from exc
        raise FeedError(f"could not fetch {url}: HTTP {exc.code}") from exc
    except OSError as exc:  # connection failures and timeouts
        raise _Transient(str(exc)) from exc
    if len(data) > _MAX_FEED_BYTES:
        raise FeedError(f"feed at {url} is larger than {_MAX_FEED_BYTES} bytes")
    return data


# --- KEV ---------------------------------------------------------------------


def parse_kev(document: dict) -> dict[str, date | None]:
    """Map each CVE in a KEV catalog to its remediation due date."""
    try:
        entries = document["vulnerabilities"]
    except (KeyError, TypeError) as exc:
        raise FeedError("KEV catalog has no 'vulnerabilities' list") from exc

    catalog: dict[str, date | None] = {}
    for entry in entries:
        cve = str(entry.get("cveID", "")).strip().upper()
        if not cve:
            continue
        try:
            due = date.fromisoformat(entry.get("dueDate", ""))
        except (TypeError, ValueError):
            due = None  # still exploited, even if the date is unreadable
        catalog[cve] = due
    return catalog


def load_kev(path: str | None = None) -> dict[str, date | None]:
    """Load the KEV catalog from a file, or from CISA when no file is given."""
    raw = Path(path).read_bytes() if path else _fetch(KEV_URL)
    try:
        return parse_kev(json.loads(raw))
    except json.JSONDecodeError as exc:
        raise FeedError(f"KEV catalog is not valid JSON: {exc}") from exc


# --- EPSS --------------------------------------------------------------------


def parse_epss_csv(text: str) -> dict[str, Epss]:
    """Parse the daily EPSS CSV: a '#' comment line, a header, then rows."""
    lines = (line for line in io.StringIO(text) if not line.startswith("#"))
    scores: dict[str, Epss] = {}
    for row in csv.DictReader(lines):
        try:
            scores[row["cve"].strip().upper()] = Epss(float(row["epss"]), float(row["percentile"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise FeedError(f"unexpected EPSS CSV row: {row!r}") from exc
    return scores


def parse_epss_api(document: dict) -> dict[str, Epss]:
    """Parse one FIRST EPSS API response. The API returns numbers as strings."""
    try:
        return {
            item["cve"].upper(): Epss(float(item["epss"]), float(item["percentile"]))
            for item in document["data"]
        }
    except (KeyError, TypeError, ValueError) as exc:
        raise FeedError("unexpected EPSS API response") from exc


def _batches(items: list[str], size: int) -> Iterable[list[str]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def load_epss(cves: Iterable[str], path: str | None = None) -> dict[str, Epss]:
    """Return EPSS scores for the given CVEs.

    From a file (plain or gzipped CSV), the whole file is read and filtered.
    From the API, only the CVEs we hold are requested, in batches, so the
    feed never learns more than the list of CVE IDs.
    """
    wanted = sorted({c.upper() for c in cves})
    if path:
        raw = Path(path).read_bytes()
        if path.endswith(".gz"):
            raw = gzip.decompress(raw)
        everything = parse_epss_csv(raw.decode("utf-8"))
        return {cve: everything[cve] for cve in wanted if cve in everything}

    scores: dict[str, Epss] = {}
    for batch in _batches(wanted, EPSS_BATCH_SIZE):
        query = urllib.parse.urlencode({"cve": ",".join(batch), "limit": EPSS_BATCH_SIZE})
        try:
            scores.update(parse_epss_api(json.loads(_fetch(f"{EPSS_API_URL}?{query}"))))
        except json.JSONDecodeError as exc:
            raise FeedError(f"EPSS API returned invalid JSON: {exc}") from exc
    return scores
