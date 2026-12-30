"""Export every SonarQube issue of a project into one complete file.

The API refuses a partial SonarQube export, because ingesting one page of
several would mark the issues on the other pages as fixed. The search API
returns at most 500 issues a page and refuses to page past 10,000, so this
module fetches every page and refuses outright when a complete export is
impossible or the data changed while it was being read.
"""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request

SONARCLOUD_URL = "https://sonarcloud.io"
PAGE_SIZE = 500        # the largest page the search API allows
RESULT_LIMIT = 10_000  # the search API will not return results past this
_MAX_PAGE_BYTES = 32 * 1024 * 1024
_TIMEOUT_SECONDS = 60


class SonarError(Exception):
    """The export could not be made complete."""


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects.

    urllib would otherwise follow one and resend the Authorization header,
    with the SonarQube token, to wherever it points.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _get(opener, url: str, token: str) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": "drawbridge-cli"})
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with opener.open(request, timeout=_TIMEOUT_SECONDS) as response:
            data = response.read(_MAX_PAGE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise SonarError(f"SonarQube answered HTTP {exc.code} for {url.split('?')[0]}") from None
    except OSError as exc:
        raise SonarError(f"cannot reach SonarQube: {exc}") from None
    if len(data) > _MAX_PAGE_BYTES:
        raise SonarError("a page of issues is larger than expected")
    try:
        return json.loads(data)
    except json.JSONDecodeError as exc:
        raise SonarError(f"SonarQube returned invalid JSON: {exc}") from None


def export_issues(
    base_url: str,
    token: str,
    organization: str,
    project: str,
    *,
    branch: str | None = None,
    pull_request: str | None = None,
) -> dict:
    """Return an /api/issues/search-shaped document holding every issue."""
    parts = urllib.parse.urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise SonarError(f"not an http(s) URL: {base_url!r}")
    # The token is a credential; plain HTTP only to this machine (tests).
    if parts.scheme == "http" and not _is_loopback(parts.hostname):
        raise SonarError(f"refusing to send the SonarQube token to {parts.hostname} over plain HTTP")
    if branch and pull_request:
        raise SonarError("give a branch or a pull request, not both")
    opener = urllib.request.build_opener(_NoRedirect)

    query = {"organization": organization, "componentKeys": project, "ps": PAGE_SIZE}
    if branch:
        query["branch"] = branch
    if pull_request:
        query["pullRequest"] = pull_request

    issues: list[dict] = []
    components: dict[str, dict] = {}
    total = None
    page = 1
    while True:
        url = base_url.rstrip("/") + "/api/issues/search?" + urllib.parse.urlencode({**query, "p": page})
        doc = _get(opener, url, token)
        try:
            page_total = int(doc["paging"]["total"])
            batch = doc["issues"]
        except (KeyError, TypeError, ValueError):
            raise SonarError("unexpected response from /api/issues/search") from None
        # The API reports a total of at most 10,000 and will not page past
        # it, so reaching the limit means some issues cannot be fetched.
        if page_total >= RESULT_LIMIT:
            raise SonarError(f"the project has {RESULT_LIMIT:,} or more issues; the search API cannot "
                             "return them all, so no complete export is possible")
        if total is None:
            total = page_total
        elif page_total != total:
            raise SonarError(f"the issue count changed from {total} to {page_total} during the export; "
                             "run it again once the analysis has finished")
        issues.extend(batch)
        for component in doc.get("components") or []:
            components[component.get("key")] = component
        if len(issues) >= total or not batch:
            break
        page += 1

    if len(issues) != total:
        raise SonarError(f"fetched {len(issues)} issues but the API reported {total}")
    return {
        "total": total,
        "paging": {"pageIndex": 1, "pageSize": len(issues), "total": total},
        "issues": issues,
        "components": list(components.values()),
    }
