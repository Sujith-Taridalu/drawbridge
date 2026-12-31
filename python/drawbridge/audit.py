"""Checking the API's audit log without trusting the API or its database.

An event's hash is SHA-256 over its sequence number (8 bytes, big-endian),
then each text field as its length in UTF-8 bytes (4 bytes, big-endian)
followed by those bytes, in this order: at, kind, actor, request_id,
subject, details; then the previous event's hash. The database computes
the same (internal/store/migrations/006_audit_log.sql). This is a second
implementation, so the verifier recomputes every hash itself instead of
asking the database whether its own hashes are right;
internal/store/testdata/audit_vector.json pins the two to one answer.

What a pass shows: the events are unchanged since they were chained, in
order, with none taken out. With an anchor (a sequence number and hash
saved, outside the cluster, by an earlier run), also that the chain up to
the anchor was not rewritten as a whole, which anyone who can write the
table directly could otherwise do and pass. It never shows that every
event that happened was recorded.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

ZERO_HASH = "0" * 64
_HEX_HASH = re.compile(r"^[0-9a-f]{64}$")
_TEXT_FIELDS = ("at", "kind", "actor", "request_id", "subject", "details")
_MAX_ANCHOR_FILE = 4096


@dataclass(frozen=True)
class Anchor:
    """A point in the chain: an event's sequence number and hash."""

    seq: int
    hash: str


class ChainBroken(Exception):
    """The log is not what it was: an event changed, missing, out of order, or rewritten."""

    def __init__(self, seq: int, reason: str):
        super().__init__(f"seq {seq}: {reason}")
        self.seq = seq


@dataclass(frozen=True)
class Result:
    events: int  # how many were checked
    head: Anchor  # the last one


def _field(text: str) -> bytes:
    data = text.encode("utf-8")
    return len(data).to_bytes(4, "big") + data


def event_hash(event: dict) -> str:
    """The hash an event must have, from its fields alone."""
    data = event["seq"].to_bytes(8, "big", signed=True)
    data += b"".join(_field(event[name]) for name in _TEXT_FIELDS)
    data += bytes.fromhex(event["prev_hash"])
    return hashlib.sha256(data).hexdigest()


def _check_shape(event: object, expected: int) -> None:
    """An answer that is not an event is a broken log, not a crash."""
    if not isinstance(event, dict):
        raise ChainBroken(expected, "the API returned something that is not an event")
    seq = event.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or not 0 < seq < 2**63:
        raise ChainBroken(expected, "an event has no valid sequence number")
    for name in _TEXT_FIELDS:
        if not isinstance(event.get(name), str):
            raise ChainBroken(seq, f"{name} is missing or not text")
    for name in ("prev_hash", "hash"):
        if not isinstance(event.get(name), str) or not _HEX_HASH.match(event[name]):
            raise ChainBroken(seq, f"{name} is not a SHA-256 hash in hex")


def verify(events: Iterable[dict], anchor: Anchor | None = None) -> Result:
    """Check events, oldest first from seq 1, and that they pass through anchor.

    Raises ChainBroken at the first event that is wrong.
    """
    seq, prev, count = 0, ZERO_HASH, 0
    # seq 0 is the empty log, whose "hash" is all zeros.
    passed_anchor = anchor is None or (anchor.seq == 0 and anchor.hash == ZERO_HASH)
    for event in events:
        _check_shape(event, seq + 1)
        if event["seq"] != seq + 1:
            raise ChainBroken(event["seq"], f"expected seq {seq + 1}: events are missing or out of order")
        if event["prev_hash"] != prev:
            raise ChainBroken(event["seq"], "it does not link to the event before it")
        if event_hash(event) != event["hash"]:
            raise ChainBroken(event["seq"], "its hash does not match its contents: it was changed")
        seq, prev, count = event["seq"], event["hash"], count + 1
        if anchor is not None and seq == anchor.seq:
            if prev != anchor.hash:
                raise ChainBroken(seq, "it differs from the anchor: the chain was rewritten up to here")
            passed_anchor = True
    if not passed_anchor:
        raise ChainBroken(anchor.seq, f"the log ends at seq {seq}, before the anchor: events were removed")
    return Result(count, Anchor(seq, prev))


def load_anchor(path: Path) -> Anchor | None:
    """The anchor saved at path by an earlier run, or None if there is none yet."""
    try:
        if path.stat().st_size > _MAX_ANCHOR_FILE:
            raise ValueError(f"{path} is too large to be an anchor")
        doc = json.loads(path.read_text())
    except FileNotFoundError:
        return None
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not an anchor file: {exc}") from None
    seq, digest = (doc.get("seq"), doc.get("hash")) if isinstance(doc, dict) else (None, None)
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0 or not isinstance(digest, str) \
            or not _HEX_HASH.match(digest):
        raise ValueError(f"{path} is not an anchor file: it needs a seq and a hash")
    return Anchor(seq, digest)


def save_anchor(path: Path, anchor: Anchor) -> None:
    """Replace the anchor at path; a crash midway leaves the old one, not half a file."""
    doc = {"seq": anchor.seq, "hash": anchor.hash, "saved_at": datetime.now(timezone.utc).isoformat()}
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(doc) + "\n")
    os.replace(tmp, path)
