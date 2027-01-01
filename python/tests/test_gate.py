import json
from http.server import BaseHTTPRequestHandler

import pytest

from drawbridge import cli

DIGEST = "sha256:" + "a" * 64


class _API(BaseHTTPRequestHandler):
    """A stand-in for the API: answers with canned JSON and records requests."""

    responses = {}
    requests = []

    def log_message(self, *args):
        pass

    def _answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        type(self).requests.append((self.command, self.path, body))
        status, payload = self.responses.get((self.command, self.path.split("?")[0]), (404, {"error": "no route"}))
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = _answer


@pytest.fixture
def api(tls_server, cli_env):
    _API.responses, _API.requests = {}, []
    yield tls_server(_API).url


def run(url, *args):
    return cli.main(["--url", url, *args])


POLICY = {"max_risk": 80, "max_scan_age": "168h0m0s"}


def verdict(allowed, violations=(), waived=(), checked=3):
    return {"policy": POLICY, "verdict": {"allowed": allowed, "reasons": [], "violations": list(violations),
                                          "waived": list(waived), "checked": checked}}


def violation(vuln_id, *reasons, risk=91.0):
    return {"finding_id": 4, "vuln_id": vuln_id, "component": "openssl", "asset": "ghcr.io/acme/web@" + DIGEST,
            "severity": "high", "risk_score": risk, "reasons": list(reasons)}


# The policy moved into the API in phase 3 (internal/policy, where the
# phase 2 cases now live). The command asks for the verdict and reports it.

def test_passes_when_the_api_allows(api, capsys):
    _API.responses[("GET", "/v1/verdict")] = (200, verdict(True))
    assert run(api, "gate") == 0
    out = capsys.readouterr().out
    assert "3 open findings checked against max risk 80" in out and "0 break it" in out


def test_fails_and_names_each_violation(api, capsys):
    _API.responses[("GET", "/v1/verdict")] = (200, verdict(False, [violation("CVE-2026-0002", "risk 91.0 > 80")]))
    assert run(api, "gate") == 1
    out = capsys.readouterr().out
    assert "CVE-2026-0002" in out and "risk 91.0 > 80" in out and "1 break it" in out


def test_waived_findings_are_shown_not_hidden(api, capsys):
    waived = {"finding_id": 5, "vuln_id": "CVE-2026-0003", "component": "zlib", "asset": "ghcr.io/acme/web@" + DIGEST,
              "risk_score": 88.0, "waiver": "W-0001", "expires": "2027-01-28T00:00:00Z"}
    _API.responses[("GET", "/v1/verdict")] = (200, verdict(True, waived=[waived]))
    assert run(api, "gate") == 0
    out = capsys.readouterr().out
    assert "W-0001" in out and "CVE-2026-0003" in out and "1 waived" in out


def test_an_unreachable_api_is_exit_2(cli_env):
    assert run("https://127.0.0.1:1", "gate") == 2


def test_a_plain_http_url_is_exit_2(cli_env, capsys):
    assert run("http://127.0.0.1:8443", "gate") == 2
    assert "https" in capsys.readouterr().err


def test_no_identity_is_exit_2(api, monkeypatch, capsys):
    monkeypatch.delenv("DRAWBRIDGE_SVID_KEY")
    assert run(api, "gate") == 2
    assert "DRAWBRIDGE_SVID_KEY" in capsys.readouterr().err
    assert _API.requests == []


def test_the_old_policy_flags_are_gone(api):
    # They would suggest the CLI decides; the API does.
    with pytest.raises(SystemExit) as caught:
        run(api, "gate", "--max-risk", "80")
    assert caught.value.code == 2


def test_verdict_reports_each_digest(api, capsys):
    other = "sha256:" + "b" * 64
    _API.responses[("POST", "/v1/verdicts")] = (200, {"policy": POLICY, "verdicts": [
        {"digest": DIGEST, "allowed": True, "reasons": [], "waived": []},
        {"digest": other, "allowed": False, "reasons": ["never scanned by Drawbridge"], "waived": []},
    ]})
    assert run(api, "verdict", DIGEST, other) == 1
    out = capsys.readouterr().out
    assert f"{DIGEST}: allowed" in out and f"{other}: denied" in out and "never scanned" in out
    assert _API.requests[-1][2] == {"digests": [DIGEST, other]}


def test_verdict_counts_waived_findings_it_does_not_list(api, capsys):
    waived = {"vuln_id": "CVE-2026-0001", "component": "openssl", "waiver": "W-0001", "expires": "2027-01-28T00:00:00Z"}
    _API.responses[("POST", "/v1/verdicts")] = (200, {"policy": POLICY, "verdicts": [
        {"digest": DIGEST, "allowed": True, "reasons": [], "waived": [waived], "waived_count": 13},
    ]})
    assert run(api, "verdict", DIGEST) == 0
    out = capsys.readouterr().out
    assert "W-0001" in out and "and 12 more" in out


def test_waivers_load_sends_the_file_with_dates_as_instants(api, tmp_path, capsys):
    entry = {"key": "W-0001", "repository": "ghcr.io/acme/web", "kind": "vulnerability", "vuln_id": "CVE-2026-0001",
             "component": "openssl", "owner": "sujith", "reason": "no fix yet",
             "granted": "2026-12-29", "expires": "2027-01-28"}
    path = tmp_path / "waivers.json"
    path.write_text(json.dumps({"waivers": [entry]}))
    _API.responses[("PUT", "/v1/waivers/file")] = (200, {"created": 1, "unchanged": 0, "revoked": 0})
    assert run(api, "waivers-load", str(path)) == 0
    method, _, body = _API.requests[-1]
    assert method == "PUT"
    assert body == {"waivers": [{**entry, "granted": "2026-12-29T00:00:00Z", "expires": "2027-01-28T00:00:00Z"}],
                    "commit": ""}
    out = capsys.readouterr().out
    assert "1 created" in out and "no commit recorded" in out


def test_waivers_load_sends_the_commit(api, tmp_path, capsys):
    path = tmp_path / "waivers.json"
    path.write_text('{"waivers": []}')
    _API.responses[("PUT", "/v1/waivers/file")] = (200, {"created": 0, "unchanged": 0, "revoked": 0})
    commit = "0123456789abcdef0123456789abcdef01234567"
    assert run(api, "waivers-load", "--commit", commit, str(path)) == 0
    assert _API.requests[-1][2]["commit"] == commit
    assert commit in capsys.readouterr().out


@pytest.mark.parametrize("commit", ["HEAD", "main", "0123456", "A" * 40])
def test_waivers_load_refuses_a_commit_that_is_not_a_full_hash(api, tmp_path, commit):
    path = tmp_path / "waivers.json"
    path.write_text('{"waivers": []}')
    assert run(api, "waivers-load", "--commit", commit, str(path)) == 2
    assert _API.requests == []


def test_scan_shows_who_uploaded_it(api, capsys):
    _API.responses[("GET", "/v1/scans/4")] = (200, {
        "scan_id": 4, "source": "trivy", "received_at": "2026-12-30T10:00:00Z", "assets": 1, "findings": 7,
        "covered": ["vulnerability", "secret"], "new": 7, "reopened": 0, "resolved": 0, "duplicate": False,
        "uploaded_by": "spiffe://ci.drawbridge.internal/gate-job"})
    assert run(api, "scan", "4") == 0
    out = capsys.readouterr().out
    assert "spiffe://ci.drawbridge.internal/gate-job" in out and "7 new" in out


@pytest.mark.parametrize("content", ['[]', '{"waiver": []}', '{"waivers": ["W-1"]}', "not json"])
def test_waivers_load_refuses_a_malformed_file(api, tmp_path, content):
    path = tmp_path / "waivers.json"
    path.write_text(content)
    assert run(api, "waivers-load", str(path)) == 2
    assert _API.requests == []


def test_a_conflicting_waiver_file_is_exit_2(api, tmp_path, capsys):
    path = tmp_path / "waivers.json"
    path.write_text('{"waivers": []}')
    _API.responses[("PUT", "/v1/waivers/file")] = (409, {"error": "conflict: waiver W-0001 is already recorded"})
    assert run(api, "waivers-load", str(path)) == 2
    assert "W-0001" in capsys.readouterr().err


def test_waive_sends_the_waiver(api, capsys):
    _API.responses[("POST", "/v1/waivers")] = (201, {"id": 3, "vuln_id": "CVE-2026-0001", "component": "openssl",
                                                     "repository": "ghcr.io/acme/web", "expires": "2027-01-10T00:00:00Z"})
    assert run(api, "waive", "--repository", "ghcr.io/acme/web", "--kind", "vulnerability",
               "--vuln-id", "CVE-2026-0001", "--component", "openssl", "--owner", "sujith",
               "--reason", "no fix yet", "--expires", "2027-01-10") == 0
    assert _API.requests[-1][2]["expires"] == "2027-01-10T00:00:00Z"
    assert "bypass review" in capsys.readouterr().out


def test_waivers_lists_state(api, capsys):
    base = {"repository": "ghcr.io/acme/web", "vuln_id": "CVE-2026-0001", "component": "openssl", "owner": "sujith",
            "expires": "2027-01-28T00:00:00Z"}
    _API.responses[("GET", "/v1/waivers")] = (200, {"waivers": [
        {**base, "id": 1, "key": "W-0001", "active": True},
        {**base, "id": 2, "active": False, "revoked_at": "2026-12-28T00:00:00Z"},
        {**base, "id": 3, "active": False, "component": ""},
    ]})
    assert run(api, "waivers", "--all") == 0
    out = capsys.readouterr().out
    assert "W-0001" in out and "active" in out and "revoked" in out and "expired" in out and "3 waivers" in out
    assert "all=true" in _API.requests[-1][1]


def test_revoke_reminds_to_edit_the_file(api, capsys):
    _API.responses[("POST", "/v1/waivers/7/revoke")] = (200, {"id": 7, "key": "W-0007"})
    assert run(api, "revoke", "7") == 0
    out = capsys.readouterr().out
    assert "waiver 7 revoked" in out and "remove W-0007 from policy/waivers.json" in out


def test_findings_and_summary_can_include_stale_images(api):
    _API.responses[("GET", "/v1/findings")] = (200, {"findings": [], "total": 0})
    _API.responses[("GET", "/v1/summary")] = (200, {"open": 0, "open_by_severity": {}, "open_kev": 0, "overdue": 0,
                                                    "unenriched": 0, "affected_assets": 0, "resolved": 0,
                                                    "stale_image_assets": 2})
    assert run(api, "findings") == 0
    assert "stale=" not in _API.requests[-1][1]
    assert run(api, "findings", "--include-stale") == 0
    assert "stale=include" in _API.requests[-1][1]
    assert run(api, "summary", "--include-stale") == 0
    assert "stale=include" in _API.requests[-1][1]


def test_inventory_lists_what_to_rescan(api, capsys):
    image = {"digest": DIGEST, "repositories": ["ghcr.io/acme/web"], "namespaces": ["shop", "bank"],
             "namespace_count": 5, "pods": 7, "reporter": "spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-inventory",
             "first_seen": "2026-12-01T09:00:00Z", "reported_at": "2026-12-29T12:00:00Z", "scanned_at": None,
             "state": "unscanned"}
    _API.responses[("GET", "/v1/inventory")] = (200, {"images": [image], "total": 1, "limit": 50, "offset": 0,
                                                      "fresh_for_seconds": 600})
    assert run(api, "inventory", "--state", "unscanned") == 0
    assert "state=unscanned" in _API.requests[-1][1]
    out = capsys.readouterr().out
    assert "unscanned" in out and "never" in out and DIGEST[:19] in out and "shop,bank +3" in out
    assert "ghcr.io/acme/web" in out and "1 of 1 running digests" in out
    assert run(api, "inventory", "--json") == 0
    assert json.loads(capsys.readouterr().out)["images"][0]["digest"] == DIGEST


def test_summary_says_what_runs_and_whether_it_is_known(api, capsys):
    base = {"open": 0, "open_by_severity": {}, "open_kev": 0, "overdue": 0, "unenriched": 0,
            "affected_assets": 0, "resolved": 0, "stale_image_assets": 0}
    _API.responses[("GET", "/v1/summary")] = (200, {**base, "running_images": 4, "running_unscanned": 1,
                                                    "running_stale": 2, "inventory_reported_at": "2026-12-29T12:00:00Z"})
    assert run(api, "summary") == 0
    assert "running images:  4, of which 1 never scanned and 2 not within the scan age" in capsys.readouterr().out
    _API.responses[("GET", "/v1/summary")] = (200, {**base, "running_images": 0, "running_unscanned": 0,
                                                    "running_stale": 0, "inventory_reported_at": None})
    assert run(api, "summary") == 0
    assert "no inventory of running digests has been reported" in capsys.readouterr().out
