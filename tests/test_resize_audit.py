"""The routes of the API of 21 Nov 2026, against the fake redu: a create's size and private
network, resize, and the audit log with its iterator and its hash chain check. Every test that calls the API runs on
the sync and on the async client (conftest.py ``client``). tests/fixtures/audit-chain.json was written by Python with
the sandbox service's own hash; every redu sandbox SDK checks the same records."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Callable, Dict, List

import pytest

import redu_sandbox
from redu_sandbox import (
    AUDIT_CHAIN_START, AuditChainLink, AuditEvent, BadRequestError, ConflictError, EventLogUnreadableError, NotFoundError,
    PendingRequest, RateLimitError, ReduError, ResizedSandbox, ResizeFailedError, ResizeIncompleteError,
    ResizeOutcomeUnknownError, ServerError, TooManyLogReadsError, WaitTimeoutError, audit_record_hash, verify_audit_chain,
)

from .fake_redu import ANSWERS, FakeRedu

Make = Callable[..., Any]
U = "11111111-1111-4111-8111-111111111111"
FIX: Dict[str, Any] = json.loads((Path(__file__).resolve().parent / "fixtures" / "audit-chain.json").read_text(encoding="utf-8"))
RECORDS: List[str] = FIX["records"]
HASHES: List[str] = FIX["hashes"]


def raises(fn: Callable[[], Any]) -> ReduError:
    with pytest.raises(ReduError) as info:
        fn()
    return info.value


def last_body(fake: FakeRedu) -> Any:
    return fake.seen[-1].body


def dicts(texts: List[str]) -> List[Dict[str, Any]]:
    return [json.loads(t) for t in texts]


# -- create: size and private network -----------------------------------------------------------------------------------


class TestCreateSizeAndNetwork:
    def test_the_size_and_network_id_are_sent_as_given_and_read_back(self, client: Make, fake: FakeRedu) -> None:
        net = fake.add_network()
        s = client().sandboxes.create("ubuntu-node", vcpus=2, memory_mb=2048, disk_gb=8, network_id=net["id"].upper())
        assert last_body(fake) == {"template": "ubuntu-node", "vcpus": 2, "memory_mb": 2048, "disk_gb": 8, "network_id": net["id"].upper()}
        assert (s.vcpus, s.memory_mb, s.disk_gb, s.network_id) == (2, 2048, 8, net["id"])
        again = client().sandboxes.get(s.id)
        assert (again.vcpus, again.memory_mb, again.disk_gb, again.network_id) == (2, 2048, 8, net["id"])

    def test_left_out_nothing_more_is_sent_and_the_sandbox_has_its_templates_size(self, client: Make, fake: FakeRedu) -> None:
        s = client().sandboxes.create("ubuntu-node")
        assert last_body(fake) == {"template": "ubuntu-node"}
        assert (s.vcpus, s.memory_mb, s.disk_gb, s.network_id) == (1, 1024, 4, None)

    def test_a_size_with_a_snapshot_and_public_with_network_id_are_refused_before_sending(self, client: Make, fake: FakeRedu) -> None:
        n = len(fake.seen)
        snap = fake.add_snapshot()
        with pytest.raises(ValueError, match="snapshot's size"):
            client().sandboxes.create(snapshot=snap["id"], vcpus=2)
        with pytest.raises(ValueError, match="public or network_id"):
            client().sandboxes.create("ubuntu-node", public=True, network_id=fake.add_network()["id"])
        assert len(fake.seen) == n
        client().sandboxes.create("ubuntu-node", public=False, network_id=fake.add_network()["id"])

    @pytest.mark.parametrize("field,value,message", [
        ("vcpus", 5, "vcpus is 1 to 4"),
        ("memory_mb", 3000, "memory_mb is one of 1024, 2048, 4096, 8192"),
        ("disk_gb", 11, "disk_gb is 1 to 10"),
        ("network_id", "not-a-uuid", "network_id is the id of one of your private networks (see GET /v1/private_networks)"),
    ])
    def test_values_outside_the_apis_bounds_are_its_400(self, client: Make, field: str, value: Any, message: str) -> None:
        e = raises(lambda: client().sandboxes.create("ubuntu-node", **{field: value}))
        assert isinstance(e, BadRequestError)
        assert (e.status, e.code, e.message) == (400, "validation_error", message)

    def test_network_not_found_network_unusable_and_size_unsupported_are_raised_once(self, client: Make, fake: FakeRedu) -> None:
        theirs = fake.add_network("proj-b")
        e = raises(lambda: client().sandboxes.create("ubuntu-node", network_id=theirs["id"]))
        assert isinstance(e, NotFoundError) and e.code == "network_not_found"
        no_v4 = fake.add_network(ipv4=False)
        e = raises(lambda: client().sandboxes.create("ubuntu-node", network_id=no_v4["id"]))
        assert isinstance(e, ConflictError) and (e.code, e.hint) == ("network_unusable", ANSWERS["NETWORK_UNUSABLE"]["hint"])
        fake.size_unsupported = True
        e = raises(lambda: client().sandboxes.create("ubuntu-node", vcpus=4))
        assert isinstance(e, BadRequestError) and e.code == "size_unsupported"
        assert len(fake.requests_to("POST", r"^/v1/sandboxes$")) == 3


# -- resize ---------------------------------------------------------------------------------------------------------------


class TestResize:
    def test_200_the_sandbox_at_its_new_size_from_to_and_price_only_the_fields_given(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(vcpus=1, memory_mb=1024, disk_gb=4)
        r = client().sandboxes.resize(s["id"], vcpus=2)
        assert last_body(fake) == {"vcpus": 2}
        assert "idempotency-key" not in fake.seen[-1].headers
        assert isinstance(r, ResizedSandbox)
        assert (r.id, r.vcpus, r.memory_mb, r.disk_gb) == (s["id"], 2, 1024, 4)
        assert r.resized_from is not None and (r.resized_from.vcpus, r.resized_from.memory_mb) == (1, 1024)
        assert r.resized_to is not None and (r.resized_to.vcpus, r.resized_to.memory_mb) == (2, 1024)
        assert r.price is not None and (r.price.currency, r.price.busy_per_hour) == ("GBP", 0.088)
        m = client().sandboxes.resize(s["id"], memory_mb=2048)
        assert last_body(fake) == {"memory_mb": 2048}
        assert m.resized_to is not None and (m.resized_to.vcpus, m.resized_to.memory_mb) == (2, 2048)
        assert client().sandboxes.get(s["id"]).memory_mb == 2048

    def test_a_202_is_waited_on_through_sandbox_resize_and_wait_false_hands_it_back(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(vcpus=1, memory_mb=1024)
        assert redu_sandbox.request_kind_of(f"sandbox-resize-{s['id']}") == "resize"
        assert redu_sandbox.REQUEST_LIMIT_S["resize"] == 20 * 60
        fake.pending_reads["resize"] = 2
        r = client().sandboxes.resize(s["id"], vcpus=4, memory_mb=4096)
        assert r.resized_to is not None and (r.resized_to.vcpus, r.resized_to.memory_mb) == (4, 4096)
        assert len(fake.requests_to("GET", rf"/requests/sandbox-resize-{s['id']}$")) == 3
        fake.pending_reads["resize"] = 1
        p = client().sandboxes.resize(s["id"], vcpus=1, wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id == f"sandbox-resize-{s['id']}"
        st = client().sandboxes.wait_for_request(p.workflow_id)
        assert st.done and st.kind == "resize" and isinstance(st.sandbox, ResizedSandbox) and st.sandbox.vcpus == 1

    def test_no_field_is_refused_before_sending(self, client: Make, fake: FakeRedu) -> None:
        with pytest.raises(ValueError):
            client().sandboxes.resize(U)
        assert fake.seen == []

    def test_the_routes_refusals_not_available_busy_ending_limit_bounds(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.resize_offered = False
        assert raises(lambda: client().sandboxes.resize(s["id"], vcpus=2)).code == "resize_not_available"
        fake.resize_offered = True
        fake.pending_reads["resize"] = 5
        client().sandboxes.resize(s["id"], vcpus=2, wait=False)
        busy = raises(lambda: client().sandboxes.resize(s["id"], vcpus=3))
        assert isinstance(busy, ConflictError) and busy.code == "resize_busy" and f"sandbox-resize-{s['id']}" in (busy.hint or "")
        other = fake.add_sandbox()
        fake.size_changes[other["id"]] = 100
        limit = raises(lambda: client().sandboxes.resize(other["id"], vcpus=2))
        assert isinstance(limit, RateLimitError) and (limit.status, limit.code) == (429, "resize_limit_reached")
        fake.rows[other["id"]].deleting = True
        assert raises(lambda: client().sandboxes.resize(other["id"], vcpus=2)).code == "sandbox_ending"
        v = raises(lambda: client().sandboxes.resize(fake.add_sandbox()["id"], memory_mb=9000))
        assert (v.code, v.message) == ("validation_error", "memory_mb is 1024 to 8192")

    @pytest.mark.parametrize("name", ["RESIZE_OUT_OF_RANGE", "RESIZE_REFUSED", "SANDBOX_QUOTA_EXCEEDED"])
    def test_out_of_range_refused_and_quota_are_raised_as_they_are(self, client: Make, fake: FakeRedu, name: str) -> None:
        a = ANSWERS[name]
        fake.next_resize_failure = a
        e = raises(lambda: client().sandboxes.resize(fake.add_sandbox()["id"], vcpus=2))
        assert (e.status, e.code, e.message) == (a["status"], a["code"], a["message"])

    @pytest.mark.parametrize("name,cls", [
        ("RESIZE_FAILED", ResizeFailedError), ("RESIZE_INCOMPLETE", ResizeIncompleteError),
        ("RESIZE_OUTCOME_UNKNOWN", ResizeOutcomeUnknownError),
    ])
    def test_the_502s_are_redus_answers_raised_at_once_with_a_class_of_their_own(self, client: Make, fake: FakeRedu, name: str, cls: type) -> None:
        a = ANSWERS[name]
        assert a["code"] in redu_sandbox.SANDBOX_ANSWER_CODES
        s = fake.add_sandbox()
        fake.next_resize_failure = a
        e = raises(lambda: client().sandboxes.resize(s["id"], vcpus=2))
        assert isinstance(e, cls) and isinstance(e, ServerError) and e.code == a["code"]
        fake.next_resize_failure = a
        fake.pending_reads["resize"] = 1
        before = len(fake.requests_to("GET", r"/requests/"))
        # a short wait: a 502 taken for a lost answer would be read again until the wait's end
        e = raises(lambda: client().sandboxes.resize(s["id"], vcpus=2, wait_timeout=2))
        assert isinstance(e, cls) and e.workflow_id == f"sandbox-resize-{s['id']}"
        # read twice: the 202, then the failure, never again as a lost answer
        assert len(fake.requests_to("GET", r"/requests/")) - before == 2
        assert len(fake.requests_to("POST", r"/resize$")) == 2

    def test_waiting_past_wait_timeout_says_not_to_resize_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["resize"] = 100000
        e = raises(lambda: client(poll_interval=0.01).sandboxes.resize(s["id"], vcpus=2, wait_timeout=0.05))
        assert isinstance(e, WaitTimeoutError) and "resize_busy" in (e.hint or "")

    def test_every_new_code_is_one_of_redus_own_answers(self) -> None:
        for code in ("resize_not_available", "resize_out_of_range", "resize_refused", "resize_failed", "resize_incomplete",
                     "resize_outcome_unknown", "resize_limit_reached", "resize_busy", "size_unsupported", "network_not_found",
                     "network_unusable", "security_group_quota_exceeded", "event_log_unreadable", "too_many_log_reads"):
            assert code in redu_sandbox.SANDBOX_ANSWER_CODES, code


# -- the audit log --------------------------------------------------------------------------------------------------------


class TestAuditLog:
    def test_one_page_since_limit_kind_in_the_query_each_record_unchanged(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_audit(s["id"], RECORDS)
        page = client().sandboxes.audit_log(s["id"], 0, 50)
        q = fake.seen[-1].query
        assert (q.get("since"), q.get("limit"), q.get("kind")) == ("0", "50", None)
        assert [e.raw for e in page.events] == dicts(RECORDS)
        assert (page.next_since, page.more) == (9, False)
        first = page.events[0]
        assert (first.seq, first.prev, first.h, first.kind, first.trust) == (1, AUDIT_CHAIN_START, HASHES[0], "sandbox.claim", "host")
        assert first.t_ns == 1763700000124456792  # whole, past 2^53
        w = page.events[3]
        assert (w.withheld, w.h, w.prev, w.at) == ("platform_detail", HASHES[3], HASHES[2], "2025-11-21T04:40:00.123Z")

    def test_kind_one_value_comma_separated_only_those_kinds_come_back(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_audit(s["id"], RECORDS)
        page = client().sandboxes.audit_log(s["id"], kind=["exec", "file.write"])
        assert fake.seen[-1].query["kind"] == "exec,file.write"
        assert [e.kind for e in page.events] == ["exec.request", "exec.result", "file.write"]
        assert [e.seq for e in client().sandboxes.audit_log(s["id"], kind="vm").events] == [4, 8]
        n = len(fake.seen)
        for bad in ([], "", ["exec", ""]):
            with pytest.raises(ValueError):
                client().sandboxes.audit_log(s["id"], kind=bad)
        with pytest.raises(ValueError):
            client().sandboxes.audit_log(s["id"], since=-1)
        assert len(fake.seen) == n
        assert raises(lambda: client().sandboxes.audit_log(s["id"], kind="Exec")).code == "validation_error"

    def test_limit_cuts_a_page_and_the_next_starts_from_next_since(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_audit(s["id"], RECORDS)
        p1 = client().sandboxes.audit_log(s["id"], limit=4)
        assert ([e.seq for e in p1.events], p1.next_since, p1.more) == ([1, 2, 3, 4], 4, True)
        p2 = client().sandboxes.audit_log(s["id"], p1.next_since, 4)
        assert [e.seq for e in p2.events] == [5, 6, 7, 8]
        assert fake.seen[-1].query["since"] == "4"

    def test_a_202_a_drop_and_a_429_too_many_log_reads_are_read_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_audit(s["id"], RECORDS[:2])
        fake.pending_reads["audit_log"] = 1
        fake.inject(method="GET", path=re.compile(r"/audit$"), drop=True)
        assert len(client().sandboxes.audit_log(s["id"]).events) == 2
        assert len(fake.requests_to("GET", r"/audit$")) == 3
        a = ANSWERS["AUDIT_LOG_READS"]
        fake.inject(method="GET", path=re.compile(r"/audit$"), respond={
            "status": 429, "headers": {"retry-after": "1"}, "json": {"error": {"code": a["code"], "message": a["message"], "hint": a["hint"]}},
        })
        t0 = time.monotonic()
        assert len(client().sandboxes.audit_log(s["id"]).events) == 2
        assert time.monotonic() - t0 >= 0.9  # waited out the Retry-After
        fake.inject(method="GET", path=re.compile(r"/audit$"), times=3, respond={
            "status": 429, "headers": {"retry-after": "0"}, "json": {"error": {"code": a["code"], "message": a["message"]}},
        })
        e = raises(lambda: client().sandboxes.audit_log(s["id"]))
        assert isinstance(e, TooManyLogReadsError) and isinstance(e, RateLimitError) and e.code == "too_many_log_reads"

    def test_event_log_unreadable_is_raised_at_once_and_another_accounts_sandbox_is_not_found(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        a = ANSWERS["EVENT_LOG_UNREADABLE"]
        fake.inject(method="GET", path=re.compile(r"/audit$"), respond={
            "status": 502, "json": {"error": {"code": a["code"], "message": a["message"], "hint": a["hint"]}},
        })
        e = raises(lambda: client().sandboxes.audit_log(s["id"], 7))
        assert isinstance(e, EventLogUnreadableError) and (e.status, e.hint) == (502, a["hint"])
        assert len(fake.requests_to("GET", r"/audit$")) == 1
        assert raises(lambda: client().sandboxes.audit_log(fake.add_sandbox("proj-b")["id"])).code == "sandbox_not_found"

    def test_iter_audit_events_follows_next_since_to_the_end_every_event_once(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_audit(s["id"], RECORDS)
        events = list(client().sandboxes.iter_audit_events(s["id"], limit=4))
        assert [e.seq for e in events] == list(range(1, 10))
        assert [e.raw for e in events] == dicts(RECORDS)
        assert [r.query["since"] for r in fake.requests_to("GET", r"/audit$")] == ["0", "4", "8"]
        assert [e.seq for e in client().sandboxes.iter_audit_events(s["id"], since=7)] == [8, 9]

    def test_a_stretch_of_other_kinds_an_empty_page_with_more_is_followed(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_audit(s["id"], RECORDS)
        fake.audit_scan_max = 3
        assert [e.seq for e in client().sandboxes.iter_audit_events(s["id"], kind="rule")] == [9]
        assert [r.query["since"] for r in fake.requests_to("GET", r"/audit$")] == ["0", "3", "6"]

    def test_the_no_loop_guard_a_next_since_that_does_not_move_ends_the_follow(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        text = '{"events":[' + RECORDS[6] + '],"next_since":7,"more":true}'
        fake.inject(method="GET", path=re.compile(rf"/{s['id']}/audit$"), times=50,
                    respond={"status": 200, "text": text, "content_type": "application/json"})
        assert [e.seq for e in client().sandboxes.iter_audit_events(s["id"])] == [7]
        assert [r.query["since"] for r in fake.requests_to("GET", r"/audit$")] == ["0", "7"]

    def test_a_200_that_is_not_a_page_is_unexpected_answer(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="GET", path=re.compile(r"/audit$"), respond={"status": 200, "json": {"events": "no", "next_since": 1}})
        assert raises(lambda: client().sandboxes.audit_log(s["id"])).code == "unexpected_answer"


# -- the chain ------------------------------------------------------------------------------------------------------------


class TestVerifyAuditChain:
    def test_the_services_own_chain_checks_out_and_a_withheld_records_own_h_is_passed_over(self) -> None:
        r = verify_audit_chain(dicts(RECORDS))
        assert (r.ok, r.checked, r.withheld, r.last, r.problem) == (True, 8, 1, AuditChainLink(9, HASHES[8]), None)

    def test_each_record_hashes_as_python_writes_it(self) -> None:
        for i, rec in enumerate(dicts(RECORDS)):
            if i in FIX["withheld"]:
                continue
            assert audit_record_hash(rec) == HASHES[i], i
            body = {k: v for k, v in rec.items() if k != "h"}
            assert json.dumps(body, sort_keys=True, separators=(",", ":")) == FIX["canonical"][i], i

    def test_end_to_end_pages_from_the_fake_check_page_by_page(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_audit(s["id"], RECORDS)
        p1 = client().sandboxes.audit_log(s["id"], limit=5)
        r1 = verify_audit_chain(p1.events)
        assert r1.ok and r1.last == AuditChainLink(5, HASHES[4])
        p2 = client().sandboxes.audit_log(s["id"], p1.next_since, 5)
        assert verify_audit_chain(p2.events, after=r1.last).ok
        events: List[AuditEvent] = list(client().sandboxes.iter_audit_events(s["id"], limit=2))
        assert verify_audit_chain(events).checked == 8

    def test_a_changed_value_is_hash_mismatch_at_that_record(self) -> None:
        recs = dicts(RECORDS)
        recs[2]["data"]["exit_code"] = 1
        r = verify_audit_chain(recs)
        assert r.problem is not None and (r.ok, r.problem.reason, r.problem.seq, r.problem.index, r.checked) == (False, "hash_mismatch", 3, 2, 2)
        assert r.last == AuditChainLink(2, HASHES[1])
        # a whole float written as an int is a change too: 100.0 and 100 hash apart
        recs = dicts(RECORDS)
        recs[6]["data"]["n"] = 100
        assert verify_audit_chain(recs).problem is not None

    def test_a_record_removed_or_two_swapped_is_seq_gap(self) -> None:
        recs = dicts(RECORDS)
        r = verify_audit_chain(recs[:4] + recs[5:])
        assert r.problem is not None and (r.problem.reason, r.problem.seq) == ("seq_gap", 6)
        r = verify_audit_chain([recs[1], recs[0], *recs[2:]])
        assert r.problem is not None and r.problem.reason == "seq_gap"

    def test_a_prev_that_is_not_the_h_before_it_is_prev_mismatch_a_withheld_records_included(self) -> None:
        recs = dicts(RECORDS)
        recs[3]["prev"] = "f" * 64
        r = verify_audit_chain(recs)
        assert r.problem is not None and (r.problem.reason, r.problem.seq) == ("prev_mismatch", 4)
        recs = dicts(RECORDS)
        recs[3]["h"] = "e" * 64
        r = verify_audit_chain(recs)
        assert r.problem is not None and (r.problem.reason, r.problem.seq) == ("prev_mismatch", 5)

    def test_a_page_that_does_not_start_the_log_needs_after(self) -> None:
        recs = dicts(RECORDS)[3:]
        r = verify_audit_chain(recs)
        assert r.problem is not None and (r.problem.reason, r.problem.index) == ("seq_gap", 0) and "since=0" in r.problem.message
        assert verify_audit_chain(recs, after=AuditChainLink(3, HASHES[2])).ok
        r = verify_audit_chain(recs, after=AuditChainLink(3, "0" * 64))
        assert r.problem is not None and r.problem.reason == "prev_mismatch"

    def test_chain_false_checks_each_records_own_h_only(self) -> None:
        recs = dicts(RECORDS)
        some = [recs[1], recs[3], recs[6]]
        r = verify_audit_chain(some)
        assert r.problem is not None and r.problem.reason == "seq_gap"
        r = verify_audit_chain(some, chain=False)
        assert (r.ok, r.checked, r.withheld, r.last) == (True, 2, 1, AuditChainLink(7, HASHES[6]))
        changed = dict(recs[1], kind="exec.other")
        r = verify_audit_chain([changed], chain=False)
        assert r.problem is not None and r.problem.reason == "hash_mismatch"

    def test_not_a_record(self) -> None:
        for bad in ([1, 2], {"seq": 1}, {"seq": "1", "h": "a" * 64}, {"seq": True, "h": "a" * 64}, {"seq": 1, "h": "A" * 64}):
            r = verify_audit_chain([bad])  # type: ignore[list-item]
            assert r.problem is not None and r.problem.reason == "not_a_record", bad
