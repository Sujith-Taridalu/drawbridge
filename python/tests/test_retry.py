"""When the API says "not now", the client waits and retries only what is safe to repeat."""

import json
from http.server import BaseHTTPRequestHandler

import pytest

from conftest import API_ID
from drawbridge import client as client_module
from drawbridge.client import APIError, Client


class _Busy(BaseHTTPRequestHandler):
    """Answers each request with the next of answers, then 200."""

    answers = []
    seen = []

    def log_message(self, *args):
        pass

    def _answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        type(self).seen.append((self.command, self.path.split("?")[0]))
        status, retry_after = type(self).answers.pop(0) if type(self).answers else (200, None)
        payload = json.dumps({"error": "busy"} if status >= 400 else
                             {"open": 1, "scan_id": 1, "verdicts": [], "id": 1}).encode()
        self.send_response(status)
        if retry_after is not None:
            self.send_header("Retry-After", retry_after)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = _answer


@pytest.fixture
def api(tls_server, identity, monkeypatch):
    _Busy.answers, _Busy.seen = [], []
    slept = []
    monkeypatch.setattr(client_module, "_sleep", slept.append)
    url = tls_server(_Busy).url
    return Client(url, identity, API_ID, server_name="localhost"), slept


def test_a_read_waits_as_asked_and_retries(api):
    c, slept = api
    _Busy.answers = [(429, "1"), (429, "2")]
    assert c.summary()["open"] == 1
    assert slept == [1, 2] and len(_Busy.seen) == 3


def test_an_upload_with_a_key_is_retried_one_without_is_not(api):
    c, slept = api
    _Busy.answers = [(503, "2")]
    c.upload_scan("trivy", b"{}", idempotency_key="ci-123")
    assert slept == [2] and len(_Busy.seen) == 2

    _Busy.answers, _Busy.seen = [(503, "2")], []
    with pytest.raises(APIError) as err:
        c.upload_scan("trivy", b"{}")
    assert err.value.status == 503 and err.value.retry_after == 2
    assert "retry after 2 s" in str(err.value)
    assert len(_Busy.seen) == 1, "an upload without a key could be stored twice"


@pytest.mark.parametrize("call", [
    lambda c: c.enrich([{"finding_id": 1}]),
    lambda c: c.create_waiver({"vuln_id": "x"}),
    lambda c: c.load_waiver_file([]),
    lambda c: c.verdicts(["sha256:" + "a" * 64]),
])
def test_other_writes_are_sent_once(api, call):
    c, slept = api
    _Busy.answers = [(429, "1")]
    with pytest.raises(APIError, match="HTTP 429"):
        call(c)
    assert slept == [] and len(_Busy.seen) == 1


def test_it_gives_up_after_three_attempts(api):
    c, slept = api
    _Busy.answers = [(429, "1")] * 5
    with pytest.raises(APIError) as err:
        c.summary()
    assert len(_Busy.seen) == 3 and slept == [1, 1] and err.value.retry_after == 1


@pytest.mark.parametrize("retry_after", [None, "31", "soon", "-1", "9999999"])
def test_no_usable_wait_means_no_retry(api, retry_after):
    c, slept = api
    _Busy.answers = [(429, retry_after)]
    with pytest.raises(APIError, match="HTTP 429"):
        c.summary()
    assert slept == [] and len(_Busy.seen) == 1


def test_other_errors_are_not_retried(api):
    c, slept = api
    _Busy.answers = [(500, "1")]
    with pytest.raises(APIError, match="HTTP 500") as err:
        c.summary()
    assert slept == [] and err.value.retry_after is None
