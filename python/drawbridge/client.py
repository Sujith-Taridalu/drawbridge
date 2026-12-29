"""A small HTTP client for the Drawbridge API, built on the standard library."""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Iterator

PAGE_SIZE = 200


class APIError(Exception):
    """The API answered with an error status."""

    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects.

    The API never redirects. urllib would otherwise follow one and resend the
    Authorization header to wherever it points, handing the token to another
    host.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, base_url: str, token: str, *, timeout: float = 60.0):
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"not an http(s) URL: {base_url!r}")
        # Plain HTTP sends the bearer token in clear text. That is acceptable
        # on the loopback interface and nowhere else.
        if parts.scheme == "http" and not _is_loopback(parts.hostname):
            raise ValueError(
                f"refusing to send the API token to {parts.hostname} over plain HTTP; use https://"
            )
        if not token:
            raise ValueError("no API token; set DRAWBRIDGE_API_TOKEN")
        self._base = base_url.rstrip("/")
        self._token = token
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        url = self._base + path
        if params:
            # Drop unset filters; urlencode escapes the rest.
            query = {k: v for k, v in params.items() if v not in (None, "")}
            if query:
                url += "?" + urllib.parse.urlencode(query)
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Authorization", f"Bearer {self._token}")
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as exc:
            # The API reports errors as {"error": "..."}.
            try:
                message = json.loads(exc.read())["error"]
            except (ValueError, KeyError, TypeError):
                message = exc.reason
            raise APIError(exc.code, str(message)) from None
        except urllib.error.URLError as exc:
            raise APIError(0, f"cannot reach {self._base}: {exc.reason}") from None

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

    def load_waiver_file(self, waivers: list[dict]) -> dict:
        return self._send_json("PUT", "/v1/waivers/file", {"waivers": waivers})
