"""The routes of the API of 27 Nov 2026, against the fake redu: a sandbox's lifecycle (and idle_pause_s at create and
fork), the account's limits, ended sandboxes, templates built from container images, secrets bound to hosts, SSH, and
the terminal over the platform's websocket. Every test that calls the API runs on the sync and on the async client
(conftest.py ``client``)."""

from __future__ import annotations

import json
import re
from typing import Any, Callable

import pytest

import redu_sandbox
from redu_sandbox import (
    SANDBOX_ANSWER_CODES, SANDBOX_MEMORY_MB, SESSION_OPEN_ATTEMPTS, BadRequestError, ConflictError, EndedSandbox,
    EndedSandboxPage, IdlePauseChange, IdlePauseOutcomeUnknownError, LifecycleChanged, MaxSpendChange, NotFoundError,
    PendingRequest, RateLimitError, ReduError, RegistryAuth, SandboxLifecycle, SandboxLimits, SandboxSecrets, SandboxSsh,
    SecretInput, SecretsOutcomeUnknownError, SecretView, ServerError, SshOutcomeUnknownError, SshSession,
    StillPendingError, TemplateBuild, TemplateBuildCancel, Terminal, TerminalSession, UnexpectedAnswerError,
    WaitTimeoutError,
)

from .fake_redu import ANSWERS, FakeRedu

Make = Callable[..., Any]
U = "11111111-1111-4111-8111-111111111111"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@laptop"
SECRET_VALUE = "sk-test-0123456789-never-echoed"


def raises(fn: Callable[[], Any]) -> ReduError:
    with pytest.raises(ReduError) as info:
        fn()
    return info.value


def last_body(fake: FakeRedu) -> Any:
    return fake.seen[-1].body


def shown(e: BaseException) -> str:
    """Everything an error can hand to a log or a screen."""
    parts = [str(e), repr(e)]
    if isinstance(e, ReduError):
        parts += [json.dumps(e.to_dict(include_request=True), default=str), repr(e.details)]
    return " ".join(parts)


# -- sizes ------------------------------------------------------------------------------------------------------------


def test_memory_sizes_start_at_1024_mb() -> None:
    assert SANDBOX_MEMORY_MB == (1024, 2048, 4096, 8192)
    assert redu_sandbox.ENDED_PAGE_MAX_LIMIT == 100 and SESSION_OPEN_ATTEMPTS == 3


def test_a_create_with_512_mb_is_refused_by_redu(client: Make) -> None:
    e = raises(lambda: client().sandboxes.create("ubuntu-node", memory_mb=512))
    assert isinstance(e, BadRequestError) and (e.status, e.code) == (400, "validation_error")


# -- lifecycle --------------------------------------------------------------------------------------------------------


class TestLifecycle:
    def test_get_lifecycle_the_idle_pause_the_end_and_the_spend_in_one_view(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(idle_pause_s=300, spend=0.2, max_spend=1)
        lc = client().sandboxes.get_lifecycle(s["id"])
        assert (fake.seen[-1].method, fake.seen[-1].path) == ("GET", f"/v1/sandboxes/{s['id']}/lifecycle")
        assert isinstance(lc, SandboxLifecycle)
        assert (lc.id, lc.idle_pause_s, lc.idle_pause_changeable, lc.spend, lc.max_spend, lc.key_spend_cap) == (s["id"], 300, True, 0.2, 1, None)
        assert lc.expires_at == s["expires_at"] and lc.max_expires_at and lc.raw["status"] == "running"

    def test_a_202_is_read_again_and_another_accounts_sandbox_is_404(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["lifecycle_read"] = 1
        assert client().sandboxes.get_lifecycle(s["id"]).id == s["id"]
        assert len(fake.requests_to("GET", r"/lifecycle$")) == 2
        theirs = fake.add_sandbox("proj-b")
        e = raises(lambda: client().sandboxes.get_lifecycle(theirs["id"]))
        assert isinstance(e, NotFoundError) and e.code == "sandbox_not_found"

    def test_set_lifecycle_sends_only_the_fields_given_none_removes_the_cap_no_idempotency_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(max_spend=2, spend=0.1)
        a = client().sandboxes.set_lifecycle(s["id"], idle_pause_s=600)
        assert (fake.seen[-1].method, last_body(fake)) == ("PUT", {"idle_pause_s": 600})
        assert "idempotency-key" not in fake.seen[-1].headers
        assert isinstance(a, LifecycleChanged)
        assert a.changed.idle_pause_s == IdlePauseChange(None, 600) and a.changed.max_spend is None and a.changed.expires_at is None
        assert a.idle_pause_s == 600 and a.as_recorded is False
        b = client().sandboxes.set_lifecycle(s["id"], max_spend=None, timeout_s=7200)
        assert last_body(fake) == {"max_spend": None, "timeout_s": 7200}
        assert b.changed.max_spend == MaxSpendChange(2, None)
        assert b.changed.expires_at is not None and b.changed.expires_at.extended and not b.changed.expires_at.capped
        assert b.max_spend is None
        c = client().sandboxes.set_lifecycle(s["id"], max_spend=5)
        assert last_body(fake) == {"max_spend": 5} and c.changed.max_spend == MaxSpendChange(None, 5)

    def test_a_202_is_waited_on_through_sandbox_lifecycle_and_wait_false_hands_it_back(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        wf = f"sandbox-lifecycle-{s['id']}"
        fake.pending_reads["lifecycle"] = 2
        a = client().sandboxes.set_lifecycle(s["id"], idle_pause_s=0)
        assert a.changed.idle_pause_s == IdlePauseChange(None, 0)
        assert len(fake.requests_to("GET", rf"/requests/{wf}$")) == 3
        assert redu_sandbox.request_kind_of(wf) == "lifecycle" and redu_sandbox.REQUEST_LIMIT_S["lifecycle"] == 25 * 60
        fake.pending_reads["lifecycle"] = 1
        p = client().sandboxes.set_lifecycle(s["id"], timeout_s=600, wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id == wf
        busy = raises(lambda: client().sandboxes.set_lifecycle(s["id"], timeout_s=600))
        assert isinstance(busy, ConflictError) and (busy.status, busy.code) == (409, "lifecycle_busy")
        st = client().sandboxes.wait_for_request(wf)
        assert st.done and st.kind == "lifecycle" and st.lifecycle is not None and st.lifecycle.changed.expires_at is not None

    def test_its_refusals_and_a_failure_that_says_what_it_applied_first(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(spend=0.5)
        with pytest.raises(ValueError):
            client().sandboxes.set_lifecycle(s["id"])
        assert fake.requests_to("PUT", r"/lifecycle$") == []
        below = raises(lambda: client().sandboxes.set_lifecycle(s["id"], max_spend=0.4))
        assert isinstance(below, ConflictError) and below.code == "max_spend_below_spend"
        fake.idle_pause_changeable = False
        assert raises(lambda: client().sandboxes.set_lifecycle(s["id"], idle_pause_s=60)).code == "idle_pause_not_changeable"
        fake.idle_pause_changeable = True
        applied = {"max_spend": {"from": None, "to": 5}}
        fake.next_change_failure["lifecycle"] = {**ANSWERS["IDLE_PAUSE_OUTCOME_UNKNOWN"], "extra": {"applied": applied}}
        e = raises(lambda: client().sandboxes.set_lifecycle(s["id"], max_spend=5, idle_pause_s=60))
        assert isinstance(e, IdlePauseOutcomeUnknownError) and isinstance(e, ServerError)
        assert (e.status, e.code) == (502, "idle_pause_outcome_unknown") and e.details == {"applied": applied}
        # a 502 of redu's own is its answer, never sent again as a lost one
        assert "idle_pause_outcome_unknown" in SANDBOX_ANSWER_CODES
        assert len(fake.requests_to("PUT", r"/lifecycle$")) == 3

    def test_a_failure_at_the_requests_end_keeps_its_applied_and_its_workflow_id(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        applied = {"idle_pause_s": {"from": None, "to": 60}}
        fake.pending_reads["lifecycle"] = 1
        fake.next_change_failure["lifecycle"] = {**ANSWERS["USAGE_NOT_CURRENT"], "extra": {"applied": applied}}
        e = raises(lambda: client().sandboxes.set_lifecycle(s["id"], idle_pause_s=60, max_spend=3))
        assert (e.status, e.code, e.workflow_id) == (503, "usage_not_current", f"sandbox-lifecycle-{s['id']}")
        assert e.details == {"applied": applied}
        # usage_not_current is redu's answer: read once, never again as a lost one
        assert len(fake.requests_to("GET", r"/requests/sandbox-lifecycle-")) == 2

    def test_idle_pause_s_at_create_and_at_fork_and_a_fork_without_it_keeps_the_originals(self, client: Make, fake: FakeRedu) -> None:
        s = client().sandboxes.create("ubuntu-node", idle_pause_s=120)
        assert last_body(fake)["idle_pause_s"] == 120 and s.idle_pause_s == 120
        f = client().sandboxes.fork(s.id, idle_pause_s=30)
        assert last_body(fake) == {"idle_pause_s": 30} and f.idle_pause_s == 30
        g = client().sandboxes.fork(s.id)
        assert g.idle_pause_s == 120
        e = raises(lambda: client().sandboxes.create("ubuntu-node", idle_pause_s=86401))
        assert e.code == "validation_error"


# -- limits and ended sandboxes ------------------------------------------------------------------------------------------


class TestLimitsAndEnded:
    def test_limits_what_counts_against_them_and_what_is_left(self, client: Make, fake: FakeRedu) -> None:
        fake.add_sandbox(vcpus=2, memory_mb=2048, disk_gb=4)
        fake.add_sandbox(vcpus=1, memory_mb=1024, disk_gb=4, status="paused")
        fake.add_sandbox("proj-b", vcpus=4)
        fake.pending_reads["limits"] = 1
        lim = client().sandboxes.limits()
        assert len(fake.requests_to("GET", r"^/v1/sandboxes/limits$")) == 2
        assert isinstance(lim, SandboxLimits)
        assert (lim.used.sandboxes, lim.used.vcpus, lim.used.memory_mb, lim.used.disk_gb) == (2, 3, 3072, 8)
        assert (lim.available.sandboxes, lim.available.vcpus, lim.available.memory_mb, lim.available.disk_gb) == (8, 13, 29696, 92)
        assert (lim.limits.vcpus, lim.by_status.running, lim.by_status.paused, lim.by_status.starting) == (16, 1, 1, 0)
        assert (lim.snapshots.limit, lim.snapshots.used) == (10, 0)
        assert "support@redu.cloud" in lim.raise_ and lim.counted and lim.raw["raise"] == lim.raise_

    def test_list_ended_pages_with_limit_and_cursor_newest_end_first_and_get_ended_reads_one(self, client: Make, fake: FakeRedu) -> None:
        old = fake.add_ended(ago_s=3 * 3600, end_reason="expired")
        mid = fake.add_ended(ago_s=2 * 3600, end_reason="max_spend", spend=1, max_spend=1)
        recent = fake.add_ended(ago_s=3600)
        fake.add_ended("proj-b")
        p1 = client().sandboxes.list_ended(limit=2)
        assert (fake.seen[-1].path, fake.seen[-1].query) == ("/v1/sandboxes", {"state": "ended", "limit": "2"})
        assert isinstance(p1, EndedSandboxPage) and [x.id for x in p1.sandboxes] == [recent["id"], mid["id"]]
        assert p1.next_cursor
        p2 = client().sandboxes.list_ended(limit=2, cursor=p1.next_cursor)
        assert fake.seen[-1].query.get("cursor") == p1.next_cursor
        assert [x.id for x in p2.sandboxes] == [old["id"]] and p2.next_cursor is None
        every = client().sandboxes.list_ended()
        assert fake.seen[-1].query == {"state": "ended"} and len(every.sandboxes) == 3
        one = client().sandboxes.get_ended(mid["id"])
        assert (fake.seen[-1].path, fake.seen[-1].query) == (f"/v1/sandboxes/{mid['id']}", {"state": "ended"})
        assert isinstance(one, EndedSandbox)
        assert (one.id, one.status, one.end_reason, one.spend, one.max_spend) == (mid["id"], "ended", "max_spend", 1, 1)
        assert one.readable_until and one.ended_at and one.from_snapshot is None

    def test_a_live_sandbox_is_not_ended_a_limit_out_of_range_is_redus_400_and_a_bad_cursor_is_refused_here(self, client: Make, fake: FakeRedu) -> None:
        live = fake.add_sandbox()
        e = raises(lambda: client().sandboxes.get_ended(live["id"]))
        assert isinstance(e, NotFoundError) and (e.status, e.code) == (404, "sandbox_not_found")
        assert raises(lambda: client().sandboxes.list_ended(limit=101)).code == "validation_error"
        n = len(fake.seen)
        with pytest.raises(ValueError):
            client().sandboxes.list_ended(cursor="")
        with pytest.raises(ValueError):
            client().sandboxes.list_ended(limit=0)
        assert len(fake.seen) == n

    def test_redu_refuses_limit_or_cursor_without_state_ended(self, fake: FakeRedu) -> None:
        # the fake's own check of the list's query, which list_ended never trips (it always sends state=ended)
        status, _, body = fake.handle("GET", "/v1/sandboxes?limit=5", {"authorization": "Bearer " + "a" * 64}, b"")
        assert status == 400 and json.loads(body)["error"]["code"] == "validation_error"


# -- templates built from container images -------------------------------------------------------------------------------


class TestTemplateBuilds:
    def test_201_queued_registry_auth_sent_once_and_never_answered_list_then_get_with_its_log(self, client: Make, fake: FakeRedu) -> None:
        b = client().sandboxes.build_template(
            "my-py", "ghcr.io/acme/app:1.0", memory_mb=2048, registry_auth=RegistryAuth("acme", "tok-secret"),
        )
        assert (fake.seen[-1].method, fake.seen[-1].path) == ("POST", "/v1/sandboxes/templates/builds")
        assert last_body(fake) == {"name": "my-py", "image": "ghcr.io/acme/app:1.0", "memory_mb": 2048,
                                   "registry_auth": {"username": "acme", "password": "tok-secret"}}
        assert "idempotency-key" not in fake.seen[-1].headers
        assert isinstance(b, TemplateBuild)
        assert (b.name, b.status, b.template_id, b.memory_mb, b.log) == ("my-py", "queued", None, 2048, None)
        assert "tok-secret" not in json.dumps(b.raw) and b.price is not None and b.price.currency == "GBP"
        assert [x.id for x in client().sandboxes.list_template_builds()] == [b.id]
        fake.finish_build(b.id)
        done = client().sandboxes.get_template_build(b.id)
        assert done.status == "done" and done.template_id and done.log and "registering" in done.log
        # a sandbox from one's own template, by its id
        s = client().sandboxes.create(done.template_id)
        assert s.template == "my-py"

    def test_a_dict_registry_auth_and_the_password_never_in_repr(self, client: Make, fake: FakeRedu) -> None:
        client().sandboxes.build_template("dict-auth", "python:3.12", registry_auth={"username": "u", "password": "pw-secret"})
        assert last_body(fake)["registry_auth"] == {"username": "u", "password": "pw-secret"}
        assert "pw-secret" not in repr(RegistryAuth("u", "pw-secret"))

    def test_a_202_is_waited_on_through_sandbox_template_build_until_its_201(self, client: Make, fake: FakeRedu) -> None:
        fake.pending_reads["build"] = 2
        b = client().sandboxes.build_template("slow", "python:3.12")
        assert b.status == "queued"
        reads = fake.requests_to("GET", r"/requests/sandbox-template-build-")
        assert len(reads) == 3
        assert redu_sandbox.request_kind_of(reads[0].path.rsplit("/", 1)[-1]) == "template_build"
        assert redu_sandbox.REQUEST_LIMIT_S["template_build"] == 12 * 60
        assert redu_sandbox.request_kind_of(f"sandbox-template-build-get-{U}-{U}") is None
        fake.pending_reads["build"] = 1
        fake.builds.clear()
        p = client().sandboxes.build_template("later", "python:3.12", wait=False)
        assert isinstance(p, PendingRequest)
        st = client().sandboxes.wait_for_request(p.workflow_id)
        assert st.done and st.kind == "template_build" and st.build is not None and st.build.name == "later"

    def test_one_at_a_time_and_its_own_checks_before_sending(self, client: Make, fake: FakeRedu) -> None:
        client().sandboxes.build_template("one", "python:3.12")
        busy = raises(lambda: client().sandboxes.build_template("two", "python:3.12"))
        assert isinstance(busy, ConflictError) and (busy.status, busy.code) == (409, "template_build_in_progress")
        n = len(fake.seen)
        with pytest.raises(ValueError):
            client().sandboxes.build_template("x", "")
        with pytest.raises(TypeError) as info:
            client().sandboxes.build_template("x", "y", registry_auth={"username": "u", "password": 51515})
        assert "51515" not in shown(info.value)
        with pytest.raises(TypeError):
            client().sandboxes.build_template("x", "y", registry_auth="u:pw")
        assert len(fake.seen) == n
        fake.builds.clear()
        assert raises(lambda: client().sandboxes.build_template("x", "python:3.12", memory_mb=512)).code == "validation_error"

    def test_a_name_the_account_has_is_409_template_name_taken(self, client: Make, fake: FakeRedu) -> None:
        b = client().sandboxes.build_template("dup", "python:3.12")
        fake.finish_build(b.id)
        assert raises(lambda: client().sandboxes.build_template("dup", "python:3.12")).code == "template_name_taken"

    def test_cancel_cancelling_while_it_runs_finishing_while_it_registers_forgotten_once_it_ended(self, client: Make, fake: FakeRedu) -> None:
        b = client().sandboxes.build_template("c1", "python:3.12")
        c = client().sandboxes.cancel_template_build(b.id)
        assert fake.seen[-1].method == "DELETE" and fake.seen[-1].body is None
        assert isinstance(c, TemplateBuildCancel) and (c.id, c.status) == (b.id, "cancelling") and c.message
        fake.finish_build(b.id, "registering")
        f = client().sandboxes.cancel_template_build(b.id)
        assert f.status == "finishing" and f.hint
        fake.finish_build(b.id, "failed")
        assert client().sandboxes.cancel_template_build(b.id) == TemplateBuildCancel(id=b.id, status="forgotten")
        e = raises(lambda: client().sandboxes.cancel_template_build(b.id))
        assert isinstance(e, NotFoundError) and e.code == "template_build_not_found"

    def test_cancel_pending_says_so_with_its_workflow_id(self, client: Make, fake: FakeRedu) -> None:
        wf = f"sandbox-template-build-delete-{U}-{U}"
        fake.inject(method="DELETE", path=re.compile(r"/templates/builds/"), respond={"status": 202, "json": {
            "status": "pending", "workflow_id": wf, "message": "Still running. Cancel it again in a moment."}})
        c = client().sandboxes.cancel_template_build(U)
        assert (c.id, c.status, c.workflow_id) == (U, "pending", wf) and c.message

    def test_delete_template_204_409_in_use_names_the_snapshots_a_202_is_waited_on_404_not_found(self, client: Make, fake: FakeRedu) -> None:
        b = client().sandboxes.build_template("d1", "python:3.12")
        done = fake.finish_build(b.id)
        t = fake.private_templates[done["template_id"]]
        t["snapshots"].append({"id": U, "name": "before-upgrade"})
        e = raises(lambda: client().sandboxes.delete_template(done["template_id"]))
        assert isinstance(e, ConflictError) and (e.status, e.code) == (409, "template_in_use")
        assert e.details == {"snapshots": [{"id": U, "name": "before-upgrade"}]}
        t["snapshots"].clear()
        fake.pending_reads["template_delete"] = 1
        assert client().sandboxes.delete_template(done["template_id"]) is None
        reads = fake.requests_to("GET", r"/requests/sandbox-template-delete-")
        assert len(reads) == 2
        assert redu_sandbox.request_kind_of(reads[0].path.rsplit("/", 1)[-1]) == "delete_template"
        assert redu_sandbox.REQUEST_LIMIT_S["delete_template"] == 10 * 60
        assert fake.private_templates == {}
        gone = raises(lambda: client().sandboxes.delete_template(done["template_id"]))
        assert isinstance(gone, NotFoundError) and gone.code == "template_not_found"

    def test_delete_template_wait_false_and_a_failure_at_its_end_keeps_its_snapshots(self, client: Make, fake: FakeRedu) -> None:
        b = client().sandboxes.build_template("d2", "python:3.12")
        done = fake.finish_build(b.id)
        fake.private_templates[done["template_id"]]["snapshots"].append({"id": U, "name": None})
        fake.pending_reads["template_delete"] = 1
        p = client().sandboxes.delete_template(done["template_id"], wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id.startswith("sandbox-template-delete-")
        e = raises(lambda: client().sandboxes.wait_for_request(p.workflow_id))
        assert (e.code, e.workflow_id, e.details) == ("template_in_use", p.workflow_id, {"snapshots": [{"id": U, "name": None}]})

    def test_a_429_template_build_rate_limited_is_its_own_code_and_never_sent_again(self, client: Make, fake: FakeRedu) -> None:
        fake.next_change_failure["build"] = ANSWERS["TEMPLATE_BUILD_RATE_LIMITED"]
        e = raises(lambda: client().sandboxes.build_template("r", "python:3.12"))
        assert isinstance(e, RateLimitError) and (e.status, e.code) == (429, "template_build_rate_limited")
        assert len(fake.requests_to("POST", r"/templates/builds$")) == 1
        assert client().sandboxes.list_template_builds() == []


# -- secrets --------------------------------------------------------------------------------------------------------------


class TestSecrets:
    def test_at_create_sent_with_the_create_and_every_read_shows_names_and_hosts_only(self, client: Make, fake: FakeRedu) -> None:
        s = client().sandboxes.create("ubuntu-node", secrets=[SecretInput("OPENAI_API_KEY", SECRET_VALUE, ["api.openai.com"])])
        assert last_body(fake)["secrets"] == [{"name": "OPENAI_API_KEY", "value": SECRET_VALUE, "hosts": ["api.openai.com"]}]
        assert s.secrets == [SecretView("OPENAI_API_KEY", ["api.openai.com"])]
        got = client().sandboxes.get(s.id)
        assert got.secrets == s.secrets and SECRET_VALUE not in json.dumps(got.raw) and SECRET_VALUE not in repr(got)

    def test_set_secrets_replaces_them_remove_secrets_removes_them_a_202_is_waited_on(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        a = client().sandboxes.set_secrets(s["id"], [{"name": "TOKEN", "value": SECRET_VALUE, "hosts": ["api.example.com", "API.Example.com."]}])
        assert fake.seen[-1].method == "PUT" and "idempotency-key" not in fake.seen[-1].headers
        assert last_body(fake) == {"secrets": [{"name": "TOKEN", "value": SECRET_VALUE, "hosts": ["api.example.com", "API.Example.com."]}]}
        assert isinstance(a, SandboxSecrets) and (a.id, a.secrets) == (s["id"], [SecretView("TOKEN", ["api.example.com"])])
        wf = f"sandbox-secrets-{s['id']}"
        fake.pending_reads["secrets"] = 1
        r = client().sandboxes.remove_secrets(s["id"])
        assert fake.requests_to("DELETE", r"/secrets$")[0].body is None
        assert (r.id, r.secrets) == (s["id"], [])
        assert len(fake.requests_to("GET", rf"/requests/{wf}$")) == 2
        assert redu_sandbox.request_kind_of(wf) == "secrets" and redu_sandbox.REQUEST_LIMIT_S["secrets"] == 55 * 60
        p = client().sandboxes.set_secrets(s["id"], [], wait=True)
        assert last_body(fake) == {"secrets": []} and p.secrets == []

    def test_a_value_is_never_echoed_by_a_refusal_a_failure_or_a_check_of_the_client(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        bad = raises(lambda: client().sandboxes.set_secrets(s["id"], [SecretInput("lower", SECRET_VALUE, ["api.example.com"])]))
        assert bad.code == "validation_error" and SECRET_VALUE not in shown(bad)
        fake.next_change_failure["secrets"] = ANSWERS["SECRETS_OUTCOME_UNKNOWN"]
        lost = raises(lambda: client().sandboxes.set_secrets(s["id"], [SecretInput("TOKEN", SECRET_VALUE, ["api.example.com"])]))
        assert isinstance(lost, SecretsOutcomeUnknownError) and (lost.status, lost.code) == (502, "secrets_outcome_unknown")
        assert SECRET_VALUE not in shown(lost)
        # redu's own 502: raised at once, never sent again
        assert len(fake.requests_to("PUT", r"/secrets$")) == 2
        n = len(fake.seen)
        for given in ([{"name": "TOKEN", "value": SECRET_VALUE}], [{"name": SECRET_VALUE, "value": 5, "hosts": []}],
                      [{"name": "TOKEN", "value": SECRET_VALUE, "hosts": "api.example.com"}], [SECRET_VALUE]):
            with pytest.raises(TypeError) as info:
                client().sandboxes.set_secrets(s["id"], given)
            assert SECRET_VALUE not in shown(info.value)
        with pytest.raises(TypeError) as info:
            client().sandboxes.create("ubuntu-node", secrets=SECRET_VALUE)
        assert SECRET_VALUE not in shown(info.value)
        assert len(fake.seen) == n
        assert SECRET_VALUE not in repr(SecretInput("TOKEN", SECRET_VALUE, ["api.example.com"]))

    def test_a_refusal_names_the_secret_by_its_place_and_name(self, client: Make, fake: FakeRedu) -> None:
        with pytest.raises(TypeError, match=r"secrets\[1\] \(SECOND\)"):
            client().sandboxes.set_secrets(U, [SecretInput("FIRST", "v", ["a.example.com"]), {"name": "SECOND", "value": "v"}])

    def test_409_secrets_change_busy_while_one_runs_and_its_own_refusals(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["secrets"] = 3
        client().sandboxes.remove_secrets(s["id"], wait=False)
        busy = raises(lambda: client().sandboxes.set_secrets(s["id"], []))
        assert isinstance(busy, ConflictError) and busy.code == "secrets_change_busy"
        t = fake.add_sandbox()
        fake.next_change_failure["secrets"] = ANSWERS["SECRETS_UNSUPPORTED"]
        assert raises(lambda: client().sandboxes.set_secrets(t["id"], [])).code == "secrets_unsupported"
        fake.next_change_failure["secrets"] = ANSWERS["SECRETS_NEED_EGRESS_FILTERING"]
        assert raises(lambda: client().sandboxes.remove_secrets(t["id"])).code == "secrets_need_egress_filtering"


# -- SSH --------------------------------------------------------------------------------------------------------------


class TestSsh:
    def test_409_ssh_unavailable_where_the_platform_has_no_ssh(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        assert raises(lambda: client().sandboxes.get_ssh(s["id"])).code == "ssh_unavailable"
        assert raises(lambda: client().sandboxes.open_ssh(s["id"])).code == "ssh_unavailable"
        assert len(fake.requests_to("POST", r"/ssh$")) == 1

    def test_add_get_remove_by_fingerprint_and_remove_all(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        added = client().sandboxes.add_ssh_key(s["id"], KEY)
        assert (fake.seen[-1].method, fake.seen[-1].path, last_body(fake)) == ("POST", f"/v1/sandboxes/{s['id']}/ssh/keys", {"key": KEY})
        assert isinstance(added, SandboxSsh) and added.server == "running" and len(added.keys) == 1
        k = added.keys[0]
        assert k.fingerprint.startswith("SHA256:") and (k.type, k.comment) == ("ssh-ed25519", "me@laptop")
        assert added.connect is not None and added.connect.user == "root" and s["id"] in added.connect.ssh_config
        assert added.known_hosts and added.host_keys
        assert client().sandboxes.get_ssh(s["id"]).keys[0].fingerprint == k.fingerprint
        removed = client().sandboxes.remove_ssh_key(s["id"], k.fingerprint)
        assert (fake.seen[-1].method, fake.seen[-1].query) == ("DELETE", {"fingerprint": k.fingerprint})
        assert removed.keys == []
        # a fingerprint's + and / are sent encoded, so that they arrive as they are (an unencoded + reads as a space)
        odd = "SHA256:" + "a+b/" * 10 + "xyz"
        assert client().sandboxes.remove_ssh_key(s["id"], odd).keys == []
        assert fake.seen[-1].query == {"fingerprint": odd}
        client().sandboxes.add_ssh_key(s["id"], KEY)
        none = client().sandboxes.remove_all_ssh_keys(s["id"])
        assert fake.seen[-1].query == {"all": "true"} and fake.seen[-1].body is None
        assert (none.server, none.keys) == ("stopped", [])

    def test_a_change_of_keys_that_answers_202_is_waited_on_ssh_keys_and_ssh_revoke(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        fake.pending_reads["ssh"] = 1
        a = client().sandboxes.add_ssh_key(s["id"], KEY)
        assert len(a.keys) == 1
        assert len(fake.requests_to("GET", rf"/requests/sandbox-ssh-keys-{s['id']}$")) == 2
        fake.pending_reads["ssh"] = 1
        p = client().sandboxes.remove_all_ssh_keys(s["id"], wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id == f"sandbox-ssh-revoke-{s['id']}"
        assert redu_sandbox.request_kind_of(p.workflow_id) == "ssh_keys"
        assert redu_sandbox.request_kind_of(f"sandbox-ssh-keys-{s['id']}") == "ssh_keys"
        assert redu_sandbox.REQUEST_LIMIT_S["ssh_keys"] == 170 * 60
        st = client().sandboxes.wait_for_request(p.workflow_id)
        assert st.done and st.kind == "ssh_keys" and st.ssh is not None and st.ssh.keys == []

    def test_a_key_redu_refuses_is_400_and_the_line_is_not_echoed(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        e = raises(lambda: client().sandboxes.add_ssh_key(s["id"], "-----BEGIN OPENSSH PRIVATE KEY----- abc"))
        assert e.code == "validation_error" and "PRIVATE KEY" not in shown(e)
        n = len(fake.seen)
        with pytest.raises(ValueError):
            client().sandboxes.add_ssh_key(s["id"], "")
        assert len(fake.seen) == n

    def test_a_502_ssh_outcome_unknown_has_its_class_and_is_never_sent_again(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        fake.next_change_failure["ssh"] = ANSWERS["SSH_OUTCOME_UNKNOWN"]
        e = raises(lambda: client().sandboxes.add_ssh_key(s["id"], KEY))
        assert isinstance(e, SshOutcomeUnknownError) and e.status == 502
        assert len(fake.requests_to("POST", r"/ssh/keys$")) == 1

    def test_open_ssh_201_with_url_token_known_hosts_and_a_ready_command(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        o = client().sandboxes.open_ssh(s["id"], idle_timeout_s=600)
        assert last_body(fake) == {"idle_timeout_s": 600} and "idempotency-key" not in fake.seen[-1].headers
        assert isinstance(o, SshSession) and o.kind == "websocket"
        assert o.token == fake.session_tokens[-1] and o.idle_timeout_s == 600 and len(o.subprotocols) == 2
        assert o.user == "root" and o.token in o.ssh and o.known_hosts and o.url.startswith("wss://")
        # the token, the subprotocols that carry it and the command that carries it are left out of repr()
        assert o.token not in repr(o)
        client().sandboxes.open_ssh(s["id"])
        assert fake.seen[-1].body is None

    def test_open_ssh_a_202_is_opened_again_up_to_session_open_attempts_and_wait_false_hands_it_back(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        fake.pending_sessions = 1
        o = client().sandboxes.open_ssh(s["id"])
        assert o.token == fake.session_tokens[-1]
        assert len(fake.requests_to("POST", r"/ssh$")) == 2
        fake.pending_sessions = SESSION_OPEN_ATTEMPTS
        e = raises(lambda: client().sandboxes.open_ssh(s["id"]))
        assert isinstance(e, StillPendingError) and (e.status, e.code) == (202, "still_pending")
        assert e.workflow_id and e.workflow_id.startswith("sandbox-stream-ssh-") and e.hint
        assert len(fake.requests_to("POST", r"/ssh$")) == 2 + SESSION_OPEN_ATTEMPTS
        fake.pending_sessions = 1
        p = client().sandboxes.open_ssh(s["id"], wait=False)
        assert isinstance(p, PendingRequest) and p.status == "pending" and p.workflow_id.startswith("sandbox-stream-ssh-")

    def test_an_answer_this_client_does_not_know_never_carries_the_token_into_the_error(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        fake.inject(method="POST", path=re.compile(r"/ssh$"), respond={"status": 200, "json": {"token": "tok-should-not-leak"}})
        e = raises(lambda: client().sandboxes.open_ssh(s["id"]))
        assert isinstance(e, UnexpectedAnswerError) and "tok-should-not-leak" not in shown(e)


# -- the terminal over the platform's websocket ----------------------------------------------------------------------


class TestTerminalSessions:
    def test_any_live_sandbox_private_ones_included_kind_websocket_its_size_and_idle_timeout_sent(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        t = client().sandboxes.open_terminal(s["id"], cols=120, rows=40, idle_timeout_s=300)
        assert last_body(fake) == {"cols": 120, "rows": 40, "idle_timeout_s": 300}
        assert isinstance(t, TerminalSession) and t.kind == "websocket"
        assert t.token == fake.session_tokens[-1] and t.idle_timeout_s == 300 and t.url.startswith("wss://") and t.note
        assert t.token not in repr(t)
        c = client().sandboxes.close_terminal(s["id"])
        assert (c.platform_terminals, c.platform_terminals_ended) == ("ended", 1) and c.platform_terminals_note

    def test_a_202_is_opened_again_and_wait_false_hands_it_back(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        fake.pending_sessions = 2
        t = client().sandboxes.open_terminal(s["id"])
        assert isinstance(t, TerminalSession) and fake.seen[-1].body is None
        assert len(fake.requests_to("POST", r"/terminal$")) == 3
        fake.pending_sessions = 1
        p = client().sandboxes.open_terminal(s["id"], wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id.startswith("sandbox-stream-terminal-")

    def test_a_202_every_time_is_still_pending_with_its_workflow_id(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        fake.pending_sessions = SESSION_OPEN_ATTEMPTS
        e = raises(lambda: client().sandboxes.open_terminal(s["id"]))
        assert isinstance(e, StillPendingError) and e.workflow_id and e.workflow_id.startswith("sandbox-stream-terminal-")
        assert len(fake.requests_to("POST", r"/terminal$")) == SESSION_OPEN_ATTEMPTS

    def test_without_it_a_public_sandbox_still_gets_the_web_terminal_and_a_close_says_the_platforms_were_not_closed(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        t = client().sandboxes.open_terminal(s["id"])
        assert isinstance(t, Terminal) and t.kind == "web" and t.password == fake.passwords[-1]
        c = client().sandboxes.close_terminal(s["id"])
        assert c.terminal == "stopped" and c.platform_terminals == "not_closed" and c.platform_terminals_ended is None

    def test_an_unrecognised_201_never_carries_the_token_into_the_error(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        fake.inject(method="POST", path=re.compile(r"/terminal$"), respond={"status": 201, "json": {
            "kind": "websocket", "token": "tok-should-not-leak"}})
        e = raises(lambda: client().sandboxes.open_terminal(s["id"]))
        assert isinstance(e, UnexpectedAnswerError) and "tok-should-not-leak" not in shown(e)

    def test_redu_refuses_a_size_out_of_range(self, client: Make, fake: FakeRedu) -> None:
        fake.streams = True
        s = fake.add_sandbox()
        e = raises(lambda: client().sandboxes.open_terminal(s["id"], cols=0))
        assert isinstance(e, BadRequestError) and e.message == "cols is 1 to 1000"


# -- error codes and request kinds ------------------------------------------------------------------------------------


def test_redus_own_codes_of_these_routes_are_its_answers() -> None:
    for code in ("lifecycle_busy", "idle_pause_not_changeable", "idle_pause_change_unsupported", "idle_pause_outcome_unknown",
                 "max_spend_below_spend", "usage_not_current", "spend_cap_reached", "template_build_in_progress",
                 "template_build_not_found", "template_build_rate_limited", "template_build_refused",
                 "template_builds_unavailable", "template_in_use", "template_limit_reached", "template_name_taken",
                 "secrets_change_busy", "secrets_unavailable", "secrets_unsupported", "secrets_refused",
                 "secrets_need_egress_filtering", "secrets_failed", "secrets_outcome_unknown", "ssh_keys_busy",
                 "ssh_unavailable", "ssh_unsupported", "ssh_keys_revoked", "ssh_key_refused", "ssh_failed",
                 "ssh_outcome_unknown", "denied_by_sandbox_rules", "terminal_unavailable", "sessions_not_closable",
                 "command_stop_unconfirmed"):
        assert code in SANDBOX_ANSWER_CODES, code


def test_a_502_secrets_failed_at_a_requests_end_is_redus_answer_read_once(client: Make, fake: FakeRedu) -> None:
    s = fake.add_sandbox()
    fake.pending_reads["secrets"] = 1
    fake.next_change_failure["secrets"] = {"status": 502, "code": "secrets_failed", "message": "The sandbox could not set its secrets."}
    e = raises(lambda: client().sandboxes.set_secrets(s["id"], []))
    assert isinstance(e, ServerError) and (e.code, e.workflow_id) == ("secrets_failed", f"sandbox-secrets-{s['id']}")
    assert len(fake.requests_to("GET", r"/requests/sandbox-secrets-")) == 2


def test_a_wait_timeout_says_not_to_change_it_again_meanwhile(client: Make, fake: FakeRedu) -> None:
    s = fake.add_sandbox()
    fake.pending_reads["lifecycle"] = 100
    e = raises(lambda: client().sandboxes.set_lifecycle(s["id"], timeout_s=600, wait_timeout=0))
    assert isinstance(e, WaitTimeoutError) and e.hint and "lifecycle_busy" in e.hint
