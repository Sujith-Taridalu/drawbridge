"""A small client for the Drawbridge API, over mutual TLS, built on the standard library.

The client proves who it is with an X.509-SVID (a certificate whose one URI
SAN is a SPIFFE ID) and checks that the server presents the API's SPIFFE ID.
There is no token and no plain-HTTP mode.

Every request opens a new connection, with a TLS context built from the
files as they are at that moment. So a certificate renewed on disk is used
by the next request, and no connection made with an old certificate is
ever reused. A CLI makes a handful of requests, so the extra handshakes
cost little.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Iterator

PAGE_SIZE = 200
AUDIT_PAGE = 1000  # the API's largest page of audit events

# The API's refusal of a certificate that has gone stale since the
# connection's handshake (internal/mtls/http.go). It comes before any
# handler runs, so one retry on a new connection is safe.
STALE_HEADER = "Drawbridge-Auth"
STALE_VALUE = "stale-certificate"

# Bounds what the client reads from one response.
_MAX_RESPONSE = 64 * 1024 * 1024

# When the API says "not now" (429 over this identity's budget, 503 no
# ingest slot), a request that is safe to repeat is tried again after the
# wait the API names, up to _ATTEMPTS times in all. A wait longer than
# _MAX_WAIT is not worth blocking a CI job for: the error says how long.
_BUSY = (429, 503)
_ATTEMPTS = 3
_MAX_WAIT = 30
_sleep = time.sleep  # tests replace it

# A SPIFFE ID with a path, as the API's identities are written. The server's
# ID is compared for equality, so this only catches typos early.
_SPIFFE_ID = re.compile(r"^spiffe://[a-z0-9._-]{1,255}(/[A-Za-z0-9._-]+)+$")


class APIError(Exception):
    """The API answered with an error status, or could not be reached (status 0)."""

    def __init__(self, status: int, message: str, retry_after: int | None = None):
        text = f"HTTP {status}: {message}" if status else message
        if retry_after is not None:
            text += f" (the API asks to retry after {retry_after} s)"
        super().__init__(text)
        self.status = status
        self.message = message
        self.retry_after = retry_after


def _retry_after(headers: Any) -> int | None:
    """Retry-After in whole seconds, as the API sends it; None if absent or not a small number."""
    value = (headers.get("Retry-After") or "").strip()
    return int(value) if value.isdigit() and len(value) <= 6 else None


@dataclass(frozen=True)
class Identity:
    """The files that make up the caller's identity."""

    cert: str  # the X.509-SVID, then any intermediates (PEM)
    key: str  # its private key (PEM)
    bundle: str  # the trust domain's CA certificates (PEM)

    @classmethod
    def from_env(cls) -> Identity:
        names = ("DRAWBRIDGE_SVID_CERT", "DRAWBRIDGE_SVID_KEY", "DRAWBRIDGE_SVID_BUNDLE")
        values = [os.environ.get(n, "") for n in names]
        if not all(values):
            raise ValueError(
                f"set {', '.join(names)} to this caller's certificate, key and trust bundle "
                "(scripts/dev-pki.sh makes a development set; scripts/gate-api.sh mints one for kind)"
            )
        return cls(*values)

    def context(self) -> ssl.SSLContext:
        """A TLS context from the files as they are now."""
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=self.bundle)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.cert, self.key)
        return ctx


def _spiffe_ids(cert: dict) -> list[str]:
    return [value for kind, value in cert.get("subjectAltName", ()) if kind == "URI"]


class _Connection(http.client.HTTPSConnection):
    """One HTTPS connection that checks the server's SPIFFE ID.

    It connects to host but checks the certificate against server_name,
    which differs when the API is reached through a port-forward. The
    hostname check stays on; the SPIFFE ID check is added to it.
    """

    def __init__(self, host: str, port: int, *, server_name: str, server_id: str,
                 context: ssl.SSLContext, timeout: float):
        super().__init__(host, port, timeout=timeout, context=context)
        self._tls = context
        self._server_name = server_name
        self._server_id = server_id

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), self.timeout)
        try:
            self.sock = self._tls.wrap_socket(raw, server_hostname=self._server_name)
        except BaseException:
            raw.close()
            raise
        ids = _spiffe_ids(self.sock.getpeercert() or {})
        if ids != [self._server_id]:
            self.sock.close()
            raise APIError(0, f"{self._server_name} presented {ids or 'no SPIFFE ID'}, not {self._server_id}")


class Client:
    def __init__(self, base_url: str, identity: Identity, server_id: str, *,
                 server_name: str | None = None, timeout: float = 60.0):
        parts = urllib.parse.urlsplit(base_url)
        try:
            port = parts.port or 443
        except ValueError:
            raise ValueError(f"bad port in {base_url!r}") from None
        if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
                or parts.path not in ("", "/") or parts.query or parts.fragment):
            raise ValueError(f"the API URL must be https://host[:port]; got {base_url!r} "
                             "(the API speaks only mutual TLS)")
        if not _SPIFFE_ID.match(server_id or ""):
            raise ValueError(f"the API's SPIFFE ID must look like spiffe://trust-domain/path; got {server_id!r} "
                             "(set DRAWBRIDGE_API_ID)")
        self._base = f"https://{parts.netloc}"
        self._host, self._port = parts.hostname, port
        self._server_name = server_name or parts.hostname
        self._server_id = server_id
        self._identity = identity
        self._timeout = timeout

    def _send(self, method: str, target: str, data: bytes | None,
              headers: dict[str, str]) -> tuple[int, str, Any, bytes]:
        try:
            ctx = self._identity.context()
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot load this caller's identity: {exc}") from None
        conn = _Connection(self._host, self._port, server_name=self._server_name, server_id=self._server_id,
                           context=ctx, timeout=self._timeout)
        try:
            # http.client never follows redirects, so a 3xx is just an answer.
            # No "Connection: close": with it, Go's server skips reading
            # the rest of a body it refused unread and resets the
            # connection, which kills a kubectl port-forward. The
            # connection is closed below either way.
            conn.request(method, target, body=data, headers=headers)
            resp = conn.getresponse()
            body = resp.read(_MAX_RESPONSE + 1)
            if len(body) > _MAX_RESPONSE:
                raise APIError(resp.status, f"response larger than {_MAX_RESPONSE} bytes")
            return resp.status, resp.reason, resp.headers, body
        except (OSError, http.client.HTTPException) as exc:
            raise APIError(0, f"cannot reach {self._base}: {exc}") from None
        finally:
            conn.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        target = path
        if params:
            # Drop unset filters; urlencode escapes the rest.
            query = {k: v for k, v in params.items() if v not in (None, "")}
            if query:
                target += "?" + urllib.parse.urlencode(query)
        headers = headers or {}
        # Safe to repeat: a read, or an upload the API recognizes by its
        # key and does not store twice. Anything else (a waiver, scores, a
        # waiver file) is sent once, and a refusal is reported.
        repeatable = method == "GET" or "Idempotency-Key" in headers
        for attempt in range(1, _ATTEMPTS + 1):
            status, reason, resp_headers, body = self._send(method, target, data, headers)
            if status == 401 and resp_headers.get(STALE_HEADER) == STALE_VALUE:
                # The certificate went stale between handshake and request.
                # The retry builds a new context, so it uses whatever is on
                # disk now. Only this refusal is retried, and only once.
                status, reason, resp_headers, body = self._send(method, target, data, headers)
            wait = _retry_after(resp_headers) if status in _BUSY else None
            if wait is None or not repeatable or wait > _MAX_WAIT or attempt == _ATTEMPTS:
                break
            _sleep(wait)
        if 200 <= status < 300:
            return json.loads(body)
        # The API reports errors as {"error": "..."}.
        try:
            message = json.loads(body)["error"]
        except (ValueError, KeyError, TypeError):
            message = reason
        raise APIError(status, str(message), wait)

    def upload_scan(
        self,
        source: str,
        report: bytes,
        *,
        idempotency_key: str | None = None,
        asset: str | None = None,
        scanners: str | None = None,
        digest: str | None = None,
    ) -> dict:
        headers = {"Content-Type": "application/octet-stream"}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        return self._request(
            "POST",
            "/v1/scans",
            params={"source": source, "asset": asset, "scanners": scanners, "digest": digest},
            data=report,
            headers=headers,
        )

    def scan(self, scan_id: int) -> dict:
        return self._request("GET", f"/v1/scans/{int(scan_id)}")

    def findings_page(self, *, limit: int = 50, offset: int = 0, **filters: Any) -> dict:
        return self._request("GET", "/v1/findings", params={**filters, "limit": limit, "offset": offset})

    def iter_findings(self, **filters: Any) -> Iterator[dict]:
        """Yield every matching finding, fetching one page at a time."""
        offset = 0
        while True:
            page = self.findings_page(limit=PAGE_SIZE, offset=offset, **filters)
            yield from page["findings"]
            offset += len(page["findings"])
            if not page["findings"] or offset >= page["total"]:
                return

    def enrich(self, enrichments: list[dict]) -> int:
        body = json.dumps({"enrichments": enrichments}).encode()
        result = self._request(
            "POST", "/v1/enrichments", data=body, headers={"Content-Type": "application/json"}
        )
        return result["updated"]

    def inventory_page(self, *, limit: int = 50, offset: int = 0, state: str | None = None) -> dict:
        return self._request("GET", "/v1/inventory", params={"state": state, "limit": limit, "offset": offset})

    def summary(self, *, stale: str | None = None) -> dict:
        return self._request("GET", "/v1/summary", params={"stale": stale})

    def _send_json(self, method: str, path: str, payload: Any) -> Any:
        body = json.dumps(payload).encode()
        return self._request(method, path, data=body, headers={"Content-Type": "application/json"})

    def verdict(self) -> dict:
        """The CI gate's verdict: every open finding, judged together."""
        return self._request("GET", "/v1/verdict")

    def verdicts(self, digests: list[str]) -> dict:
        """The deploy gate's verdicts, one per image digest."""
        return self._send_json("POST", "/v1/verdicts", {"digests": digests})

    def create_waiver(self, waiver: dict) -> dict:
        return self._send_json("POST", "/v1/waivers", waiver)

    def waivers(self, *, include_inactive: bool = False) -> list[dict]:
        return self._request("GET", "/v1/waivers", params={"all": "true" if include_inactive else None})["waivers"]

    def revoke_waiver(self, waiver_id: int) -> dict:
        return self._request("POST", f"/v1/waivers/{int(waiver_id)}/revoke")

    def load_waiver_file(self, waivers: list[dict], *, commit: str = "") -> dict:
        return self._send_json("PUT", "/v1/waivers/file", {"waivers": waivers, "commit": commit})

    def audit_events(self, *, after: int = 0, limit: int | None = None) -> list[dict]:
        limit = AUDIT_PAGE if limit is None else limit
        return self._request("GET", "/v1/audit", params={"after": int(after), "limit": int(limit)})["events"]

    def iter_audit(self, *, after: int = 0) -> Iterator[dict]:
        """Yield every audit event after seq after, oldest first, a page at a time."""
        while True:
            page = self.audit_events(after=after)
            yield from page
            if len(page) < AUDIT_PAGE:
                return
            after = page[-1]["seq"]

    def audit_head(self) -> dict:
        return self._request("GET", "/v1/audit/head")
