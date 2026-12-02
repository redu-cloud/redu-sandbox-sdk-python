"""The routes of the API of 20 Nov 2026, against the fake redu: a create
from a snapshot, egress rules at create, snapshots (take, list, get, delete), fork, the connection log and its follow
helper, and the request read that redu now holds up to 10 s. Every test
that calls the API runs on the sync and on the async client (conftest.py ``client``); the two over a real socket run
both clients themselves."""

from __future__ import annotations

import asyncio
import pickle
import re
import time
from pathlib import Path
from typing import Any, Callable, Dict, List

import httpx
import pytest

import redu_sandbox
from redu_sandbox import (
    AsyncRedu, BadRequestError, ConflictError, EgressEvent, EgressLogPage, EgressPolicy, EgressRule, NetworkError,
    NotFoundError, PendingRequest, Redu, ReduError, Sandbox, SandboxEgress, ServerError, Snapshot, SnapshotNotTakenError,
    SnapshotOutcomeUnknownError, WaitTimeoutError,
)
from redu_sandbox.errors import make_error

from .fake_redu import ANSWERS, KEY_OK, FakeRedu

Make = Callable[..., Any]
U = "11111111-1111-4111-8111-111111111111"
V = "22222222-2222-4222-8222-222222222222"
README = Path(__file__).resolve().parent.parent / "README.md"
#: Advice to list the snapshots before taking another ("listed" alone is not it).
LIST_FIRST = re.compile(r"\blist(?:Snapshots|_snapshots)?\b[^.;]*\bbefore you take another", re.I)


def raises(fn: Callable[[], Any]) -> ReduError:
    with pytest.raises(ReduError) as info:
        fn()
    return info.value


def connect(host: str, port: int = 443) -> Dict[str, Any]:
    """A connection event as the API answers it (seq and at are filled in by the fake's log)."""
    return {"type": "connect", "host": host, "claimed_host": None, "address": "198.51.100.7", "requested_address": None,
            "port": port, "protocol": "tls"}


def gaps(times: List[float]) -> List[float]:
    return [b - a for a, b in zip(times, times[1:])]


# -- request kinds, codes and error classes -----------------------------------------------------------------------------


class TestKindsCodesAndClasses:
    def test_a_fork_a_take_and_a_snapshots_delete_are_told_apart_by_their_ids_whole_shapes(self) -> None:
        assert redu_sandbox.request_kind_of(f"sandbox-fork-{U}") == "fork"
        assert redu_sandbox.request_kind_of(f"sandbox-snapshot-{U}") == "take_snapshot"
        assert redu_sandbox.request_kind_of(f"SANDBOX-SNAPSHOT-{U.upper()}") == "take_snapshot"
        assert redu_sandbox.request_kind_of(f"sandbox-snapshot-delete-{U}-{V}") == "delete_snapshot"
        # the reads' own ids, which GET /v1/sandboxes/requests does not read
        assert redu_sandbox.request_kind_of(f"sandbox-snapshot-get-{U}-{V}") is None
        assert redu_sandbox.request_kind_of(f"sandbox-snapshots-proj-a-{U}") is None
        assert redu_sandbox.request_kind_of(f"sandbox-egress-log-{U}-0-200") is None
        limits = redu_sandbox.REQUEST_LIMIT_S
        assert (limits["fork"], limits["take_snapshot"], limits["delete_snapshot"]) == (45 * 60, 40 * 60, 30 * 60)
        assert redu_sandbox.EGRESS_LOG_MAX_LIMIT == 500 and redu_sandbox.REQUEST_READ_MIN_TIMEOUT_S == 60

    def test_every_new_code_is_one_of_redus_own_answers_the_503s_included(self) -> None:
        for code in ("snapshot_not_found", "snapshot_limit_reached", "sandbox_busy_for_snapshot", "snapshot_not_possible",
                     "snapshot_not_taken", "snapshot_outcome_unknown", "snapshot_unavailable", "snapshot_server_unavailable",
                     "snapshot_deleting", "snapshot_in_progress", "fork_not_now", "fork_unsupported", "fork_no_room"):
            assert code in redu_sandbox.SANDBOX_ANSWER_CODES, code

    def test_the_two_snapshot_outcomes_have_classes_of_their_own(self) -> None:
        unknown = make_error(status=503, code="snapshot_outcome_unknown", message="m")
        not_taken = make_error(status=503, code="snapshot_not_taken", message="m")
        assert isinstance(unknown, SnapshotOutcomeUnknownError) and isinstance(unknown, ServerError)
        assert isinstance(not_taken, SnapshotNotTakenError) and isinstance(not_taken, ServerError)
        assert not isinstance(unknown, SnapshotNotTakenError) and not isinstance(not_taken, SnapshotOutcomeUnknownError)
        # the class survives the context a request's end adds, and a pickle
        assert isinstance(unknown.with_context(workflow_id=f"sandbox-snapshot-{U}"), SnapshotOutcomeUnknownError)
        assert isinstance(pickle.loads(pickle.dumps(unknown)), SnapshotOutcomeUnknownError)
        # every other 503 stays a plain ServerError
        assert type(make_error(status=503, code="fork_no_room", message="m")) is ServerError

    def test_a_sandbox_from_an_api_before_wave_c_reads_none_for_the_new_fields(self) -> None:
        s = Sandbox.from_dict({"id": U, "template": "ubuntu-node", "status": "running"})
        assert (s.from_snapshot, s.forked_from, s.egress) == (None, None, None)


# -- create from a snapshot ---------------------------------------------------------------------------------------------


class TestCreateFromSnapshot:
    def test_201_only_the_snapshot_is_sent_and_the_sandbox_has_from_snapshot(self, client: Make, fake: FakeRedu) -> None:
        snap = fake.add_snapshot(template="ubuntu-python")
        s = client().sandboxes.create(snapshot=snap["id"], name="copy-1")
        assert isinstance(s, Sandbox)
        assert (s.from_snapshot, s.template, s.name) == (snap["id"], "ubuntu-python", "copy-1")
        assert fake.requests_to("POST", r"^/v1/sandboxes$")[0].body == {"snapshot": snap["id"], "name": "copy-1"}

    def test_template_and_snapshot_together_or_neither_are_refused_before_any_request(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        with pytest.raises(ValueError):
            c.sandboxes.create("ubuntu-node", snapshot=U)
        with pytest.raises(ValueError):
            c.sandboxes.create()
        with pytest.raises(ValueError):
            c.sandboxes.create(snapshot="")
        assert not fake.seen

    def test_404_for_another_accounts_snapshot_and_409_while_it_is_being_taken(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        theirs = fake.add_snapshot("proj-b")
        e = raises(lambda: c.sandboxes.create(snapshot=theirs["id"]))
        assert isinstance(e, NotFoundError) and e.code == "snapshot_not_found"
        creating = fake.add_snapshot(status="creating")
        e = raises(lambda: c.sandboxes.create(snapshot=creating["id"]))
        assert isinstance(e, ConflictError) and (e.status, e.code) == (409, "snapshot_unavailable") and e.hint

    def test_503_snapshot_server_unavailable_is_raised_and_the_create_never_sent_again(self, client: Make, fake: FakeRedu) -> None:
        snap = fake.add_snapshot()
        fake.next_create_failure = ANSWERS["SNAPSHOT_SERVER_UNAVAILABLE"]
        e = raises(lambda: client().sandboxes.create(snapshot=snap["id"]))
        assert isinstance(e, ServerError) and (e.status, e.code) == (503, "snapshot_server_unavailable")
        assert len(fake.requests_to("POST", r"^/v1/sandboxes$")) == 1

    def test_a_202_that_ends_503_is_raised_at_once_never_read_again_as_a_lost_answer(self, client: Make, fake: FakeRedu) -> None:
        snap = fake.add_snapshot()
        fake.pending_reads["create"] = 2
        fake.next_create_failure = ANSWERS["SNAPSHOT_SERVER_UNAVAILABLE"]
        e = raises(lambda: client().sandboxes.create(snapshot=snap["id"], wait_timeout=5))
        assert e.code == "snapshot_server_unavailable" and (e.workflow_id or "").startswith("sandbox-create-")
        assert len(fake.requests_to("GET", r"/requests/")) == 3


# -- egress rules at create ---------------------------------------------------------------------------------------------


class TestEgressAtCreate:
    def test_a_typed_policy_is_sent_as_given_and_every_read_shows_it_as_redu_normalized_it(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        s = c.sandboxes.create("ubuntu-node", egress=EgressPolicy("deny", [
            EgressRule("allow", hosts=["PyPI.org.", "*.pythonhosted.org"], ports=["443"]),
            EgressRule("allow", cidrs=["198.51.100.0/24", "203.0.113.7"], ports=["8000-8999"]),
        ]))
        assert fake.requests_to("POST", r"^/v1/sandboxes$")[0].body["egress"] == {"default_action": "deny", "rules": [
            {"action": "allow", "hosts": ["PyPI.org.", "*.pythonhosted.org"], "ports": ["443"]},
            {"action": "allow", "cidrs": ["198.51.100.0/24", "203.0.113.7"], "ports": ["8000-8999"]},
        ]}
        want = SandboxEgress(default_action="deny", rules=[
            EgressRule("allow", hosts=["pypi.org", "*.pythonhosted.org"], ports=[443]),
            EgressRule("allow", cidrs=["198.51.100.0/24", "203.0.113.7/32"], ports=["8000-8999"]),
        ], updated_at=s.created_at)
        assert s.egress == want
        assert c.sandboxes.get(s.id).egress == want
        assert [x.egress for x in c.sandboxes.list() if x.id == s.id] == [want]

    def test_a_dict_policy_is_sent_as_it_is(self, client: Make, fake: FakeRedu) -> None:
        policy = {"default_action": "deny", "rules": [{"action": "allow", "hosts": ["pypi.org"]}]}
        s = client().sandboxes.create("ubuntu-node", egress=policy)
        assert fake.requests_to("POST", r"^/v1/sandboxes$")[0].body["egress"] == policy
        assert s.egress is not None and s.egress.default_action == "deny"
        assert s.egress.rules == [EgressRule("allow", hosts=["pypi.org"])]

    def test_without_rules_no_field_is_sent_and_the_sandbox_reads_allow_all(self, client: Make, fake: FakeRedu) -> None:
        s = client().sandboxes.create("ubuntu-node")
        assert "egress" not in fake.requests_to("POST", r"^/v1/sandboxes$")[0].body
        assert s.egress == SandboxEgress(default_action="allow", rules=[], updated_at=None)

    def test_rules_refused_as_written_are_400_validation_error_with_the_schemas_sentence(self, client: Make, fake: FakeRedu) -> None:
        bad = {"default_action": "allow", "rules": [{"action": "deny", "hosts": ["a.example"], "cidrs": ["192.0.2.0/24"]}]}
        e = raises(lambda: client().sandboxes.create("ubuntu-node", egress=bad))
        assert isinstance(e, BadRequestError) and e.code == "validation_error"
        assert e.message == "A rule gives hosts or cidrs, not both: write two rules"
        assert e.details[0]["path"] == ["egress", "rules", 0]

    def test_a_typed_rule_that_cannot_be_sent_is_refused_before_any_request(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        with pytest.raises(ValueError):  # hosts and cidrs: two rules
            c.sandboxes.create("ubuntu-node", egress=EgressPolicy("allow", [EgressRule("deny", hosts=["a.example"], cidrs=["192.0.2.0/24"])]))
        with pytest.raises(ValueError):  # nothing to match
            c.sandboxes.create("ubuntu-node", egress=EgressPolicy("allow", [EgressRule("deny")]))
        with pytest.raises(TypeError):  # a str is a sequence too: one host name per character
            c.sandboxes.create("ubuntu-node", egress=EgressPolicy("deny", [EgressRule("allow", hosts="pypi.org")]))
        with pytest.raises(TypeError):
            c.sandboxes.create("ubuntu-node", egress="deny")
        assert not fake.seen

    def test_ports_alone_and_a_rule_with_ports_are_sent(self, client: Make, fake: FakeRedu) -> None:
        s = client().sandboxes.create("ubuntu-node", egress=EgressPolicy("allow", [EgressRule("deny", ports=[25, "8000-8999"])]))
        assert fake.requests_to("POST", r"^/v1/sandboxes$")[0].body["egress"]["rules"] == [{"action": "deny", "ports": [25, "8000-8999"]}]
        assert s.egress is not None and s.egress.rules == [EgressRule("deny", ports=[25, "8000-8999"])]

    def test_a_create_from_a_snapshot_takes_egress_rules_too(self, client: Make, fake: FakeRedu) -> None:
        snap = fake.add_snapshot()
        s = client().sandboxes.create(snapshot=snap["id"], egress=EgressPolicy("deny"))
        assert fake.requests_to("POST", r"^/v1/sandboxes$")[0].body["egress"] == {"default_action": "deny", "rules": []}
        assert s.egress == SandboxEgress(default_action="deny", rules=[], updated_at=s.created_at)


# -- snapshots ----------------------------------------------------------------------------------------------------------


class TestSnapshots:
    def test_take_201_with_the_snapshot_the_name_sent_and_no_key_unless_given(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        snap = c.sandboxes.take_snapshot(s["id"], "before-upgrade")
        assert isinstance(snap, Snapshot)
        assert (snap.sandbox_id, snap.name, snap.status, snap.template) == (s["id"], "before-upgrade", "available", "ubuntu-node")
        assert isinstance(snap.size_bytes, int) and snap.created_at
        r = fake.requests_to("POST", r"/snapshots$")[0]
        assert r.body == {"name": "before-upgrade"} and "idempotency-key" not in r.headers
        c.sandboxes.take_snapshot(s["id"], idempotency_key="snap-1")
        r2 = fake.requests_to("POST", r"/snapshots$")[1]
        assert r2.headers["idempotency-key"] == "snap-1" and r2.body == {}

    def test_a_202_is_waited_on_through_the_sandboxs_take_id_until_its_201(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["take"] = 2
        snap = client().sandboxes.take_snapshot(s["id"])
        assert snap.sandbox_id == s["id"]
        reads = fake.requests_to("GET", r"/requests/")
        assert len(reads) == 3 and reads[0].path == f"/v1/sandboxes/requests/sandbox-snapshot-{s['id']}"

    def test_wait_false_hands_back_the_202_and_wait_for_request_gives_the_snapshot(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.pending_reads["take"] = 1
        p = c.sandboxes.take_snapshot(s["id"], wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id == f"sandbox-snapshot-{s['id']}"
        st = c.sandboxes.wait_for_request(p.workflow_id)
        assert st.done and st.kind == "take_snapshot" and st.snapshot is not None and st.snapshot.sandbox_id == s["id"]

    def test_409_snapshot_in_progress_while_a_take_of_the_same_sandbox_runs(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.pending_reads["take"] = 3
        c.sandboxes.take_snapshot(s["id"], wait=False)
        e = raises(lambda: c.sandboxes.take_snapshot(s["id"]))
        assert isinstance(e, ConflictError) and e.code == "snapshot_in_progress"
        assert f"sandbox-snapshot-{s['id']}" in (e.hint or "")

    def test_the_takes_refusals_are_raised_with_their_codes(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.next_snapshot_failure = ANSWERS["SNAPSHOT_SANDBOX_BUSY"]
        busy = raises(lambda: c.sandboxes.take_snapshot(s["id"]))
        assert isinstance(busy, ConflictError) and busy.code == "sandbox_busy_for_snapshot"
        c.sandboxes.suspend(s["id"])
        assert raises(lambda: c.sandboxes.take_snapshot(s["id"])).code == "snapshot_not_possible"
        c.sandboxes.resume(s["id"])
        fake.snapshot_limit = 1
        c.sandboxes.take_snapshot(s["id"])
        limit = raises(lambda: c.sandboxes.take_snapshot(s["id"]))
        assert isinstance(limit, ConflictError) and limit.code == "snapshot_limit_reached"
        theirs = fake.add_sandbox("proj-b")
        assert isinstance(raises(lambda: c.sandboxes.take_snapshot(theirs["id"])), NotFoundError)

    def test_503_snapshot_not_taken_nothing_kept_raised_and_never_sent_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.next_snapshot_failure = ANSWERS["SNAPSHOT_NOT_TAKEN"]
        e = raises(lambda: client().sandboxes.take_snapshot(s["id"]))
        assert isinstance(e, SnapshotNotTakenError) and not isinstance(e, SnapshotOutcomeUnknownError)
        assert (e.status, e.code) == (503, "snapshot_not_taken")
        assert len(fake.requests_to("POST", r"/snapshots$")) == 1

    def test_503_snapshot_outcome_unknown_is_its_own_class_and_never_sent_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.next_snapshot_failure = ANSWERS["SNAPSHOT_OUTCOME_UNKNOWN"]
        e = raises(lambda: client().sandboxes.take_snapshot(s["id"]))
        assert isinstance(e, SnapshotOutcomeUnknownError) and not isinstance(e, SnapshotNotTakenError)
        assert (e.status, e.code) == (503, "snapshot_outcome_unknown")
        assert "before you take another" in (e.hint or "")
        assert len(fake.requests_to("POST", r"/snapshots$")) == 1

    def test_outcome_unknown_a_snapshot_it_took_is_never_listed_yet_counts_against_the_limit(self, client: Make, fake: FakeRedu) -> None:
        # redu records no row for such a take, and only rows are listed
        #: so a list without it cannot say that nothing was taken
        s = fake.add_sandbox()
        c = client()
        fake.snapshot_limit = 1
        fake.next_snapshot_failure = ANSWERS["SNAPSHOT_OUTCOME_UNKNOWN"]
        fake.outcome_unknown_took = True
        assert isinstance(raises(lambda: c.sandboxes.take_snapshot(s["id"])), SnapshotOutcomeUnknownError)
        assert c.sandboxes.list_snapshots() == []
        assert raises(lambda: c.sandboxes.take_snapshot(s["id"])).code == "snapshot_limit_reached"

    def test_what_the_client_says_of_outcome_unknown_never_sends_the_caller_to_the_list(self) -> None:
        # The known positive: the advice this test refuses, as the client gave it before (it led a caller to read an
        # empty list as "nothing was taken", and to take another).
        assert LIST_FIRST.search("it MAY have been taken: list_snapshots() before you take another.")
        assert LIST_FIRST.search("the snapshot MAY exist: list before you take another")
        assert not LIST_FIRST.search("it is never listed (list_snapshots() cannot show it). Wait before you take another")
        readme = README.read_text(encoding="utf-8")
        row = next(line for line in readme.splitlines() if line.startswith("| `503 snapshot_outcome_unknown` |"))
        take_doc = (redu_sandbox.Sandboxes.take_snapshot.__doc__ or "").split("snapshot_outcome_unknown", 1)[1]
        for where, words in (("README row", row), ("SnapshotOutcomeUnknownError", SnapshotOutcomeUnknownError.__doc__ or ""),
                             ("Sandboxes.take_snapshot", take_doc)):
            words = " ".join(words.split())
            assert re.search(r"never listed", words, re.I), f"{where}: {words}"
            assert not LIST_FIRST.search(words), f"{where}: {words}"
        # the README's example does not list the snapshots to find out either
        block = next(b for b in re.findall(r"^```python\n(.*?)^```", readme, re.S | re.M) if "except SnapshotOutcomeUnknownError" in b)
        assert "list_snapshots(" not in block.split("except SnapshotOutcomeUnknownError", 1)[1], block

    def test_a_take_whose_request_ends_outcome_unknown_is_raised_at_once_with_its_workflow_id(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["take"] = 1
        fake.next_snapshot_failure = ANSWERS["SNAPSHOT_OUTCOME_UNKNOWN"]
        e = raises(lambda: client().sandboxes.take_snapshot(s["id"], wait_timeout=5))
        assert isinstance(e, SnapshotOutcomeUnknownError) and e.workflow_id == f"sandbox-snapshot-{s['id']}"
        # one 202, then the outcome: a 503 of redu's own is never read again as an answer that did not come
        assert len(fake.requests_to("GET", r"/requests/")) == 2

    def test_a_lost_answer_to_a_take_is_raised_never_sent_again_and_the_snapshot_may_exist(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.inject(method="POST", path=re.compile(r"/snapshots$"), drop_after=True)
        assert isinstance(raises(lambda: c.sandboxes.take_snapshot(s["id"])), NetworkError)
        fake.inject(method="POST", path=re.compile(r"/snapshots$"), timeout_after=True)
        assert raises(lambda: c.sandboxes.take_snapshot(s["id"])).code == "network_error"
        assert len(fake.requests_to("POST", r"/snapshots$")) == 2
        assert [x.sandbox_id for x in c.sandboxes.list_snapshots()] == [s["id"], s["id"]]

    def test_list_snapshots_the_callers_oldest_first_and_a_202_is_asked_again(self, client: Make, fake: FakeRedu) -> None:
        a = fake.add_snapshot(name="a")
        fake.add_snapshot("proj-b")
        b = fake.add_snapshot(name="b", status="creating")
        fake.pending_reads["snapshots"] = 1
        got = client().sandboxes.list_snapshots()
        assert [x.id for x in got] == [a["id"], b["id"]] and [x.status for x in got] == ["available", "creating"]
        assert len(fake.requests_to("GET", r"/snapshots$")) == 2

    def test_get_snapshot_200_404_for_another_accounts_and_400_for_an_id_that_is_not_a_uuid(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        mine = fake.add_snapshot(name="mine")
        fake.pending_reads["snapshot"] = 1
        got = c.sandboxes.get_snapshot(mine["id"])
        assert (got.id, got.name, got.memory_mb, got.size_bytes) == (mine["id"], "mine", 1024, 268435456) and got.raw == mine
        theirs = fake.add_snapshot("proj-b")
        e = raises(lambda: c.sandboxes.get_snapshot(theirs["id"]))
        assert isinstance(e, NotFoundError) and e.code == "snapshot_not_found"
        assert raises(lambda: c.sandboxes.get_snapshot("nope")).code == "validation_error"

    def test_delete_snapshot_204_with_no_body_then_it_is_gone(self, client: Make, fake: FakeRedu) -> None:
        snap = fake.add_snapshot()
        c = client()
        assert c.sandboxes.delete_snapshot(snap["id"]) is None
        r = fake.requests_to("DELETE", r"/snapshots/")[0]
        assert r.body is None and r.raw == b"" and "idempotency-key" not in r.headers
        assert c.sandboxes.list_snapshots() == []
        assert raises(lambda: c.sandboxes.delete_snapshot(snap["id"])).code == "snapshot_not_found"

    def test_delete_snapshot_a_202_is_waited_on_and_wait_false_hands_it_back(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        one = fake.add_snapshot()
        fake.pending_reads["snapshot_delete"] = 2
        c.sandboxes.delete_snapshot(one["id"])
        assert len(fake.requests_to("GET", r"/requests/sandbox-snapshot-delete-")) == 3
        two = fake.add_snapshot()
        fake.pending_reads["snapshot_delete"] = 1
        p = c.sandboxes.delete_snapshot(two["id"], wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id.startswith(f"sandbox-snapshot-delete-{two['id']}-")
        st = c.sandboxes.wait_for_request(p.workflow_id)
        assert st.done and st.kind == "delete_snapshot"
        assert c.sandboxes.list_snapshots() == []

    def test_409_snapshot_deleting_at_once_or_at_the_requests_end(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        creating = fake.add_snapshot(status="creating")
        assert raises(lambda: c.sandboxes.delete_snapshot(creating["id"])).code == "snapshot_deleting"
        fake.pending_reads["snapshot_delete"] = 1
        e = raises(lambda: c.sandboxes.delete_snapshot(creating["id"]))
        assert isinstance(e, ConflictError) and e.code == "snapshot_deleting"
        assert (e.workflow_id or "").startswith("sandbox-snapshot-delete-")

    def test_waiting_past_wait_timeout_says_the_snapshot_may_still_be_taken(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["take"] = 5
        e = raises(lambda: client().sandboxes.take_snapshot(s["id"], wait_timeout=0))
        assert isinstance(e, WaitTimeoutError) and "list_snapshots()" in (e.hint or "")
        assert e.workflow_id == f"sandbox-snapshot-{s['id']}"


# -- fork ---------------------------------------------------------------------------------------------------------------


class TestFork:
    def test_201_a_new_sandbox_with_forked_from_and_no_options_sends_an_empty_body(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(template="ubuntu-python")
        f = client().sandboxes.fork(s["id"])
        assert isinstance(f, Sandbox) and f.id != s["id"]
        assert (f.forked_from, f.template, f.from_snapshot) == (s["id"], "ubuntu-python", None)
        r = fake.requests_to("POST", r"/fork$")[0]
        assert r.body == {} and "idempotency-key" not in r.headers

    def test_the_options_are_sent_exactly_and_a_key_goes_in_idempotency_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        f = client().sandboxes.fork(s["id"], name="try-b", timeout_s=600, env={"MODE": "b"}, max_spend=0.5, idempotency_key="fork-1")
        assert f.name == "try-b"
        r = fake.requests_to("POST", r"/fork$")[0]
        assert r.body == {"name": "try-b", "timeout_s": 600, "env": {"MODE": "b"}, "max_spend": 0.5}
        assert r.headers["idempotency-key"] == "fork-1"

    def test_the_copy_keeps_the_originals_egress_rules_and_a_public_originals_copy_is_public(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        s = c.sandboxes.create("ubuntu-node", public=True, egress=EgressPolicy("deny", [EgressRule("allow", hosts=["pypi.org"])]))
        f = c.sandboxes.fork(s.id)
        assert f.public and f.dns == []
        assert f.egress is not None and f.egress.default_action == "deny"
        assert f.egress.rules == [EgressRule("allow", hosts=["pypi.org"])]

    def test_a_202_is_waited_on_and_wait_false_hands_it_back(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.pending_reads["fork"] = 2
        f = c.sandboxes.fork(s["id"])
        assert f.forked_from == s["id"]
        assert len(fake.requests_to("GET", r"/requests/sandbox-fork-")) == 3
        fake.pending_reads["fork"] = 1
        p = c.sandboxes.fork(s["id"], wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id.startswith("sandbox-fork-")
        st = c.sandboxes.wait_for_request(p.workflow_id)
        assert st.done and st.kind == "fork" and st.sandbox is not None and st.sandbox.forked_from == s["id"]

    def test_409_fork_not_now_fork_unsupported_sandbox_not_running_and_404(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.next_fork_failure = ANSWERS["FORK_NOT_NOW"]
        e = raises(lambda: c.sandboxes.fork(s["id"]))
        assert isinstance(e, ConflictError) and e.code == "fork_not_now" and e.hint
        fake.next_fork_failure = ANSWERS["FORK_UNSUPPORTED"]
        assert raises(lambda: c.sandboxes.fork(s["id"])).code == "fork_unsupported"
        theirs = fake.add_sandbox("proj-b")
        assert raises(lambda: c.sandboxes.fork(theirs["id"])).code == "sandbox_not_found"
        fake.pending_reads["delete"] = 5
        c.sandboxes.delete(s["id"], wait=False)
        assert raises(lambda: c.sandboxes.fork(s["id"])).code == "sandbox_not_running"

    def test_503_fork_no_room_at_once_or_at_the_requests_end_is_raised_and_never_sent_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.next_fork_failure = ANSWERS["FORK_NO_ROOM"]
        e = raises(lambda: c.sandboxes.fork(s["id"]))
        assert isinstance(e, ServerError) and (e.status, e.code) == (503, "fork_no_room")
        assert len(fake.requests_to("POST", r"/fork$")) == 1
        fake.pending_reads["fork"] = 1
        fake.next_fork_failure = ANSWERS["FORK_NO_ROOM"]
        late = raises(lambda: c.sandboxes.fork(s["id"], wait_timeout=5))
        assert late.code == "fork_no_room" and (late.workflow_id or "").startswith("sandbox-fork-")
        assert len(fake.requests_to("GET", r"/requests/sandbox-fork-")) == 2
        assert len(fake.requests_to("POST", r"/fork$")) == 2

    def test_a_lost_answer_to_a_fork_is_raised_never_sent_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.inject(method="POST", path=re.compile(r"/fork$"), drop_after=True)
        assert isinstance(raises(lambda: c.sandboxes.fork(s["id"])), NetworkError)
        fake.inject(method="POST", path=re.compile(r"/fork$"), timeout_after=True)
        assert raises(lambda: c.sandboxes.fork(s["id"])).code == "network_error"
        assert len(fake.requests_to("POST", r"/fork$")) == 2
        # both copies were made: a second fork makes a second copy, which is why the client never sends one again
        assert len([x for x in c.sandboxes.list() if x.forked_from == s["id"]]) == 2

    def test_waiting_past_wait_timeout_says_not_to_fork_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["fork"] = 5
        e = raises(lambda: client().sandboxes.fork(s["id"], wait_timeout=0))
        assert isinstance(e, WaitTimeoutError) and "two copies" in (e.hint or "")


# -- the connection log -------------------------------------------------------------------------------------------------


class TestEgressLog:
    def test_one_page_since_and_limit_in_the_query_other_records_scanned_past(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_egress(s["id"], [connect("pypi.org"), "other", {"type": "denied", "connect_seq": 1, "rule": "default"}, "other"])
        page = client().sandboxes.egress_log(s["id"], since=0, limit=10)
        assert fake.seen[-1].query == {"since": "0", "limit": "10"}
        assert isinstance(page, EgressLogPage)
        assert [(e.type, e.seq) for e in page.events] == [("connect", 1), ("denied", 3)]
        assert (page.next_since, page.more) == (4, False)
        c0, d = page.events
        assert isinstance(c0, EgressEvent)
        assert (c0.host, c0.claimed_host, c0.address, c0.requested_address, c0.port, c0.protocol) == ("pypi.org", None, "198.51.100.7", None, 443, "tls")
        assert c0.at is not None and c0.at.endswith("Z") and c0.raw["seq"] == 1
        assert (d.rule, d.connect_seq) == ("default", 1)

    def test_no_since_sends_0_and_no_limit_leaves_the_servers_default(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        client().sandboxes.egress_log(s["id"])
        assert fake.seen[-1].query == {"since": "0"}

    def test_every_event_type_is_read(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_egress(s["id"], [
            connect("a.example"),
            {"type": "denied", "connect_seq": 1, "rule": 2},
            {"type": "closed", "connect_seq": 1, "bytes_out": 10, "bytes_in": 2048, "duration_ms": 5.5},
            {"type": "failed", "connect_seq": 1},
            {"type": "refused", "reason": "too_fast", "counts": {"too_many_open": 0, "too_fast": 3, "local_address": 1},
             "address": "203.0.113.9", "port": 25},
        ])
        denied, closed, failed, refused = client().sandboxes.egress_log(s["id"]).events[1:]
        assert (denied.type, denied.rule) == ("denied", 2)
        assert (closed.type, closed.bytes_out, closed.bytes_in, closed.duration_ms) == ("closed", 10, 2048, 5.5)
        assert (failed.type, failed.connect_seq) == ("failed", 1)
        assert (refused.type, refused.reason, refused.address, refused.port) == ("refused", "too_fast", "203.0.113.9", 25)
        assert refused.counts == {"too_many_open": 0, "too_fast": 3, "local_address": 1}

    def test_limit_cuts_a_page_more_true_and_the_next_page_starts_from_next_since(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.log_egress(s["id"], [connect("a.example"), connect("b.example"), connect("c.example")])
        p1 = c.sandboxes.egress_log(s["id"], limit=2)
        assert [e.seq for e in p1.events] == [1, 2] and p1.more is True
        p2 = c.sandboxes.egress_log(s["id"], since=p1.next_since, limit=2)
        assert [e.seq for e in p2.events] == [3] and p2.more is False
        assert fake.seen[-1].query["since"] == "2"

    def test_a_202_and_a_dropped_answer_are_read_again_and_bad_values_are_refused_before_sending(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.pending_reads["egress_log"] = 1
        fake.inject(method="GET", path=re.compile(r"/egress/log$"), drop=True)
        assert c.sandboxes.egress_log(s["id"]).events == []
        assert len(fake.requests_to("GET", r"/egress/log$")) == 3
        theirs = fake.add_sandbox("proj-b")
        e = raises(lambda: c.sandboxes.egress_log(theirs["id"]))
        assert isinstance(e, NotFoundError) and e.code == "sandbox_not_found"
        n = len(fake.seen)
        for bad in ({"since": -1}, {"limit": 0}, {"since": True}, {"limit": 1.5}):
            with pytest.raises(ValueError):
                c.sandboxes.egress_log(s["id"], **bad)
        assert len(fake.seen) == n

    def test_a_page_that_keeps_answering_202_is_still_pending(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["egress_log"] = 3
        e = raises(lambda: client().sandboxes.egress_log(s["id"]))
        assert e.code == "still_pending" and (e.workflow_id or "").startswith(f"sandbox-egress-log-{s['id']}-0-")

    def test_iter_follows_next_since_page_after_page_every_event_once_in_order_to_more_false(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_egress(s["id"], [connect("a.example"), "other", connect("b.example"),
                                  {"type": "closed", "connect_seq": 1, "bytes_out": 10, "bytes_in": 20, "duration_ms": 5},
                                  connect("c.example")])
        events = list(client().sandboxes.iter_egress_events(s["id"], limit=2))
        assert [e.seq for e in events] == [1, 3, 4, 5]
        pages = fake.requests_to("GET", r"/egress/log$")
        # the second page ends the log (more: false): no third request
        assert [r.query["since"] for r in pages] == ["0", "3"]
        assert all(r.query["limit"] == "2" for r in pages)

    def test_an_empty_page_that_says_more_true_is_followed_not_the_end(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.egress_scan_max = 3  # a stretch of records that are not connections fills a whole read
        fake.log_egress(s["id"], ["other", "other", "other", "other", connect("late.example")])
        events = list(client().sandboxes.iter_egress_events(s["id"]))
        assert [e.host for e in events] == ["late.example"]
        assert [r.query["since"] for r in fake.requests_to("GET", r"/egress/log$")] == ["0", "3"]

    def test_an_empty_log_yields_nothing_after_one_request(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        assert list(client().sandboxes.iter_egress_events(s["id"])) == []
        assert len(fake.requests_to("GET", r"/egress/log$")) == 1

    def test_since_starts_the_follow_after_it(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.log_egress(s["id"], [connect("a.example"), connect("b.example"), connect("c.example")])
        assert [e.seq for e in client().sandboxes.iter_egress_events(s["id"], since=2)] == [3]

    def test_an_answer_without_more_ends_at_its_first_empty_page(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        path = re.compile(rf"/{s['id']}/egress/log$")
        fake.inject(method="GET", path=path, respond={"status": 200, "json": {"events": [{**connect("a.example"), "seq": 1, "at": None}], "next_since": 1}})
        fake.inject(method="GET", path=path, respond={"status": 200, "json": {"events": [], "next_since": 1}})
        assert [e.seq for e in client().sandboxes.iter_egress_events(s["id"])] == [1]
        assert len(fake.requests_to("GET", r"/egress/log$")) == 2

    def test_the_no_loop_guard_a_next_since_that_does_not_move_ends_the_follow(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        # a broken answer, the same each time: more: true, and next_since stuck at 7
        fake.inject(method="GET", path=re.compile(rf"/{s['id']}/egress/log$"), times=50, respond={
            "status": 200, "json": {"events": [{**connect("a.example"), "seq": 7, "at": None}], "next_since": 7, "more": True},
        })
        events = list(client().sandboxes.iter_egress_events(s["id"]))
        assert [e.seq for e in events] == [7]  # never the same event twice
        # since=0 answered next_since 7 (it moved: asked again), since=7 answered 7 again (stuck: the end)
        assert [r.query["since"] for r in fake.requests_to("GET", r"/egress/log$")] == ["0", "7"]

    def test_a_next_since_that_goes_backwards_ends_the_follow_too(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        path = re.compile(rf"/{s['id']}/egress/log$")
        fake.inject(method="GET", path=path, respond={"status": 200, "json": {"events": [], "next_since": 3, "more": True}})
        fake.inject(method="GET", path=path, times=50, respond={"status": 200, "json": {"events": [], "next_since": 1, "more": True}})
        assert list(client().sandboxes.iter_egress_events(s["id"])) == []
        assert len(fake.requests_to("GET", r"/egress/log$")) == 2

    def test_an_answer_with_no_next_since_is_unexpected(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="GET", path=re.compile(r"/egress/log$"), respond={"status": 200, "json": {"events": [], "next_since": True}})
        assert raises(lambda: client().sandboxes.egress_log(s["id"])).code == "unexpected_answer"


# -- the request read redu holds up to 10 s -----------------------------------------------------------------------------


class TestRequestRead:
    def test_a_request_read_is_sent_with_at_least_60_s_and_every_other_request_with_the_clients_timeout(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["take"] = 2
        client(timeout=1).sandboxes.take_snapshot(s["id"])
        assert fake.requests_to("POST", r"/snapshots$")[0].timeout == 1
        reads = fake.requests_to("GET", r"/requests/")
        assert len(reads) == 3 and [r.timeout for r in reads] == [60, 60, 60]

    def test_a_longer_client_timeout_is_kept_for_the_read(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["fork"] = 1
        client(timeout=300).sandboxes.fork(s["id"])
        assert [r.timeout for r in fake.requests_to("GET", r"/requests/")] == [300, 300]

    def test_a_held_read_counts_toward_the_poll_interval_the_next_read_goes_out_at_once(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["fork"] = 3
        fake.request_hold_s = 0.4
        client(poll_interval=0.3).sandboxes.fork(s["id"])
        at = [r.at for r in fake.requests_to("GET", r"/requests/")]
        assert len(at) == 4
        # each read was held 0.4 s; with the poll interval slept after it as well, the gaps would be 0.7 s
        assert all(g < 0.55 for g in gaps(at)), gaps(at)

    def test_an_api_that_answers_202_at_once_is_still_read_every_poll_interval(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["fork"] = 3
        client(poll_interval=0.3).sandboxes.fork(s["id"])
        at = [r.at for r in fake.requests_to("GET", r"/requests/")]
        assert len(at) == 4 and all(g >= 0.25 for g in gaps(at)), gaps(at)

    @pytest.mark.parametrize("mode", ["sync", "async"])
    def test_over_a_real_socket_a_held_read_outlives_a_short_client_timeout(self, mode: str) -> None:
        fake = FakeRedu()
        with fake.serve() as url:
            s = fake.add_sandbox()
            fake.pending_reads["take"] = 1
            fake.request_hold_s = 0.5
            if mode == "sync":
                with Redu(api_key=KEY_OK, base_url=url, timeout=0.2, poll_interval=0) as c:
                    snap = c.sandboxes.take_snapshot(s["id"])
            else:
                async def go() -> Snapshot:
                    async with AsyncRedu(api_key=KEY_OK, base_url=url, timeout=0.2, poll_interval=0) as ac:
                        return await ac.sandboxes.take_snapshot(s["id"])
                snap = asyncio.run(go())
            assert snap.sandbox_id == s["id"]
            # one held read (its 202 after 0.5 s, past the 0.2 s timeout), then the 201; the held read was not cut
            assert len(fake.requests_to("GET", r"/requests/")) == 2
            assert fake.cut_reads == 0

    def test_over_a_real_socket_the_fake_sees_a_held_read_its_client_cut_the_known_positive(self) -> None:
        fake = FakeRedu()
        with fake.serve() as url:
            s = fake.add_sandbox()
            fake.pending_reads["take"] = 2
            fake.request_hold_s = 0.4
            with Redu(api_key=KEY_OK, base_url=url, poll_interval=0) as c:
                p = c.sandboxes.take_snapshot(s["id"], wait=False)
            assert isinstance(p, PendingRequest)
            with pytest.raises(httpx.ReadTimeout):
                httpx.get(f"{url}/v1/sandboxes/requests/{p.workflow_id}", headers={"authorization": f"Bearer {KEY_OK}"}, timeout=0.1)
            time.sleep(0.6)
            assert fake.cut_reads == 1
