"""The audit log's hash chain, checked as redu's capability text for GET /v1/sandboxes/{id}/audit describes it
(21 Nov 2026):

- seq counts 1, 2, 3 without gaps;
- h is the SHA-256, in lowercase hex, of the record without its h, serialized as Python's
  ``json.dumps(record, sort_keys=True, separators=(",", ":"))`` writes it, as UTF-8;
- prev is the h of the record before it, and 64 zeros for seq 1.

The sandbox service computes h with exactly that call, and this client reads redu's answers with Python's own json
module (whole numbers exact, floats as Python reads them, a key given twice keeping its last value), so a record as
it was read is checked with the same call: nothing here re-implements the serialization.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Literal, Mapping, Optional, Union

from .types import AuditEvent

#: 64 zeros: the prev of seq 1.
AUDIT_CHAIN_START = "0" * 64

#: What can break the chain:
#:  - ``not_a_record``: not a JSON object with a whole seq and a 64-hex h;
#:  - ``seq_gap``: its seq is not the one after the record before it (1 at the start): one is missing, or out of order;
#:  - ``prev_mismatch``: its prev is not the h of the record before it (64 zeros for seq 1);
#:  - ``hash_mismatch``: its h is not the SHA-256 of the record as the chain defines it: the record was changed.
AuditChainProblemReason = Literal["not_a_record", "seq_gap", "prev_mismatch", "hash_mismatch"]

_HEX64 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class AuditChainLink:
    """A record's place in the chain: its seq and its h."""

    seq: int
    h: str


@dataclass(frozen=True)
class AuditChainProblem:
    """Where the check stopped: the record's place in what was checked (0 for the first), its seq when it has one, and
    what was wrong."""

    index: int
    seq: Optional[int]
    reason: AuditChainProblemReason
    message: str


@dataclass(frozen=True)
class AuditChainResult:
    """What verify_audit_chain found. ``checked``: whole records whose own h was computed again and matched;
    ``withheld``: records redu withheld, whose own h cannot be checked (with ``chain``, their seq and prev were, and the
    next record's prev against their h); ``last``: the last record looked at, to pass as ``after`` when checking the
    next page; ``problem``: the first problem, where the check stopped, or None."""

    ok: bool
    checked: int
    withheld: int
    last: Optional[AuditChainLink]
    problem: Optional[AuditChainProblem]


def audit_record_hash(record: Mapping[str, Any]) -> str:
    """What a record's h should be: the SHA-256 of the record without its h, as the sandbox service computes it."""
    body = {k: v for k, v in record.items() if k != "h"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verify_audit_chain(
    records: Iterable[Union[AuditEvent, Mapping[str, Any]]], *, after: Optional[AuditChainLink] = None, chain: bool = True,
) -> AuditChainResult:
    """Checks the hash chain of audit log records (AuditEvents as audit_log and iter_audit_events give them, or the
    records' dicts), stopping at the first problem.

    Args:
        after: the record before the first one given (``last`` of the check of the page before). Left out, the first
            record must be seq 1, whose prev is 64 zeros: read from since=0 to check from the start.
        chain: False for records read with ``kind``: the records of other kinds are not answered, so only each
            record's own h can be checked, never seq or prev.

    The chain has no key or signature: it shows a record changed or removed in the middle, not a log cut at its end or
    replaced as a whole.
    """
    expect_seq = after.seq + 1 if after is not None else 1
    prev_h = after.h if after is not None else AUDIT_CHAIN_START
    checked = withheld = 0
    last: Optional[AuditChainLink] = None
    index = -1

    def fail(seq: Optional[int], reason: AuditChainProblemReason, message: str) -> AuditChainResult:
        return AuditChainResult(False, checked, withheld, last, AuditChainProblem(index, seq, reason, message))

    for item in records:
        index += 1
        rec = item.raw if isinstance(item, AuditEvent) else item
        if not isinstance(rec, Mapping):
            return fail(None, "not_a_record", "Not a record: a record is a JSON object.")
        seq = rec.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            seq = None
        h = rec.get("h")
        h = h if isinstance(h, str) and _HEX64.fullmatch(h) else None
        is_withheld = isinstance(rec.get("withheld"), str)
        if seq is None or h is None:
            return fail(seq, "not_a_record", "A withheld record without its seq or h: the order cannot be checked across it."
                        if is_withheld else "Not a record: it has no whole seq or no 64-hex h.")
        if chain:
            if seq != expect_seq:
                if after is None and index == 0 and seq != 1:
                    return fail(seq, "seq_gap", f"The first record is seq {seq}, not 1: read from since=0, or give after "
                                                "(the seq and h of the record before it).")
                return fail(seq, "seq_gap", f"Expected seq {expect_seq}, found {seq}: a record is missing or out of order.")
            if rec.get("prev") != prev_h:
                return fail(seq, "prev_mismatch", f"Its prev is not the h of the record before it ({prev_h}).")
        if is_withheld:
            withheld += 1
        else:
            want = audit_record_hash(rec)
            if want != h:
                return fail(seq, "hash_mismatch", f"Its h is {h}, but the record hashes to {want}: the record was changed.")
            checked += 1
        last = AuditChainLink(seq, h)
        prev_h = h
        expect_seq = seq + 1
    return AuditChainResult(True, checked, withheld, last, None)
