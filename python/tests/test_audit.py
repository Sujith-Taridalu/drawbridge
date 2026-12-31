import json
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

from drawbridge import cli
from drawbridge.audit import ZERO_HASH, Anchor, ChainBroken, event_hash, load_anchor, verify

VECTOR = Path(__file__).resolve().parents[2] / "internal" / "store" / "testdata" / "audit_vector.json"


def test_hash_matches_the_vector_the_database_matches():
    # internal/store's TestAuditHashMatchesTheVector checks Postgres against
    # the same file, so the two implementations agree byte for byte.
    v = json.loads(VECTOR.read_text())
    assert event_hash(v) == v["hash"]


def chain(n, start=1, prev=ZERO_HASH, details="{}"):
    events = []
    for seq in range(start, start + n):
        e = {"seq": seq, "at": f"2026-12-31T05:00:{seq:02d}.000000Z", "kind": "scan.ingested",
             "actor": "spiffe://drawbridge.internal/operator/kubernetes-admin", "request_id": f"r{seq}",
             "subject": f"scan {seq}", "details": details, "prev_hash": prev}
        e["hash"] = event_hash(e)
        prev = e["hash"]
        events.append(e)
    return events


def test_an_intact_chain_passes():
    events = chain(5)
    result = verify(events, Anchor(3, events[2]["hash"]))
    assert result.events == 5 and result.head == Anchor(5, events[4]["hash"])
    assert verify([]).head == Anchor(0, ZERO_HASH)
    assert verify([], Anchor(0, ZERO_HASH)).events == 0


def test_one_changed_event_is_named():
    events = chain(5)
    events[2]["details"] = '{"resolved":0}'
    with pytest.raises(ChainBroken, match="seq 3: its hash does not match"):
        verify(events)


def test_a_changed_event_with_its_hash_recomputed_breaks_the_next_link():
    events = chain(5)
    events[2]["subject"] = "scan 999"
    events[2]["hash"] = event_hash(events[2])
    with pytest.raises(ChainBroken, match="seq 4: it does not link"):
        verify(events)


def test_missing_and_reordered_events_are_found():
    events = chain(5)
    with pytest.raises(ChainBroken, match="seq 4: expected seq 3"):
        verify(events[:2] + events[3:])
    with pytest.raises(ChainBroken, match="expected seq 1"):
        verify(events[1:])
    with pytest.raises(ChainBroken, match="seq 3: expected seq 2"):
        verify([events[0], events[2], events[1]] + events[3:])


def test_a_whole_rewrite_passes_without_an_anchor_and_fails_with_one():
    original = chain(5)
    # Someone who can write the table rewrites event 2 and every hash after it.
    forged = original[:1] + chain(4, start=2, prev=original[0]["hash"], details='{"forged":true}')
    assert verify(forged).events == 5  # tamper-evident, not tamper-proof
    with pytest.raises(ChainBroken, match="seq 3: it differs from the anchor"):
        verify(forged, Anchor(3, original[2]["hash"]))
    # Events after the anchor can still be changed until the next anchor.
    assert verify(original[:3] + chain(2, start=4, prev=original[2]["hash"], details="[]"),
                  Anchor(3, original[2]["hash"])).events == 5


def test_a_log_cut_short_of_the_anchor_fails():
    events = chain(5)
    with pytest.raises(ChainBroken, match="ends at seq 3, before the anchor"):
        verify(events[:3], Anchor(5, events[4]["hash"]))


@pytest.mark.parametrize("change", [
    {"seq": "1"}, {"seq": True}, {"seq": 0}, {"details": None}, {"actor": 7},
    {"hash": "ZZ" * 32}, {"prev_hash": "00"}, {"hash": None},
])
def test_malformed_events_are_a_broken_log_not_a_crash(change):
    events = chain(2)
    events[0].update(change)
    with pytest.raises(ChainBroken):
        verify(events)
    with pytest.raises(ChainBroken):
        verify(["not an event"])


class _API(BaseHTTPRequestHandler):
    events = []
    head = {}
    requests = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        path, _, query = self.path.partition("?")
        type(self).requests.append(self.path)
        if path == "/v1/audit":
            params = dict(p.split("=") for p in query.split("&") if p)
            after = int(params.get("after", 0))
            body = {"events": [e for e in self.events if e["seq"] > after][:int(params.get("limit", 1000))]}
        elif path == "/v1/audit/head":
            body = self.head
        else:
            self.send_error(404)
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def api(tls_server, cli_env):
    events = chain(3)
    _API.events, _API.head, _API.requests = events, {"seq": 3, "hash": events[-1]["hash"]}, []
    yield tls_server(_API).url


def run(url, *args):
    return cli.main(["--url", url, "audit", *args])


def test_verify_creates_the_anchor_then_checks_and_moves_it(api, tmp_path, capsys):
    anchor = tmp_path / "anchor.json"
    assert run(api, "verify", "--anchor", str(anchor)) == 0
    assert "ok: 3 events" in capsys.readouterr().out
    assert load_anchor(anchor) == Anchor(3, _API.events[-1]["hash"])

    _API.events += chain(2, start=4, prev=_API.events[-1]["hash"])
    _API.head = {"seq": 5, "hash": _API.events[-1]["hash"]}
    assert run(api, "verify", "--anchor", str(anchor)) == 0
    assert "the anchor at seq 3 is still in the chain" in capsys.readouterr().out
    assert load_anchor(anchor).seq == 5


def test_verify_fails_on_a_rewrite_the_anchor_remembers(api, tmp_path, capsys):
    anchor = tmp_path / "anchor.json"
    assert run(api, "verify", "--anchor", str(anchor)) == 0
    _API.events = chain(3, details='{"rewritten":true}')
    _API.head = {"seq": 3, "hash": _API.events[-1]["hash"]}
    capsys.readouterr()
    assert run(api, "verify", "--anchor", str(anchor)) == 1
    # Rewritten consistently, so every hash checks out; only the anchor knows.
    assert "BROKEN at seq 3: it differs from the anchor" in capsys.readouterr().out
    assert load_anchor(anchor).hash != _API.events[-1]["hash"], "a failed check must not move the anchor"


def test_verify_without_an_anchor_warns(api, capsys):
    assert run(api, "verify") == 0
    assert "a log rewritten as a whole would also pass" in capsys.readouterr().err


def test_verify_fails_when_the_listing_stops_short_of_the_head(api, capsys):
    _API.head = {"seq": 9, "hash": "ab" * 32}
    assert run(api, "verify") == 1
    assert "the listing ends at seq 3, but the head is 9" in capsys.readouterr().out


def test_a_bad_anchor_file_is_an_error(api, tmp_path, capsys):
    anchor = tmp_path / "anchor.json"
    anchor.write_text('{"seq": "three"}')
    assert run(api, "verify", "--anchor", str(anchor)) == 2
    assert "is not an anchor file" in capsys.readouterr().err


@pytest.mark.parametrize("content", ["not json", "[1, 2]", '{"seq": -1, "hash": "' + "a" * 64 + '"}', " " * 5000])
def test_anchor_files_that_are_not_anchors_are_refused(tmp_path, content):
    path = tmp_path / "anchor.json"
    path.write_text(content)
    with pytest.raises(ValueError):
        load_anchor(path)


def test_events_pages_and_filters(api, capsys, monkeypatch):
    monkeypatch.setattr("drawbridge.client.AUDIT_PAGE", 2)
    _API.events[1]["kind"] = "admission.denied"
    assert run(api, "events", "--kind", "admission.denied") == 0
    lines = capsys.readouterr().out.splitlines()
    assert [json.loads(line)["seq"] for line in lines] == [2]
    assert [r for r in _API.requests if r.startswith("/v1/audit?")] == [
        "/v1/audit?after=0&limit=2", "/v1/audit?after=2&limit=2"]
