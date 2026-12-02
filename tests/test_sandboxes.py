"""The client against the fake redu: every method, the error envelope, and the retries. Every test runs on the sync
and on the async client (conftest.py ``client``)."""

from __future__ import annotations

import pickle
import re
from typing import Any, Callable

import pytest

import redu_sandbox
from redu_sandbox import (
    AuthenticationError, ConflictError, ExecResult, NetworkError, NotFoundError, PaymentRequiredError, PendingRequest,
    PendingTerminal, PermissionDeniedError, PublicName, RateLimitError, ReduError, RedusError, Sandbox, ServerError,
    StillPendingError, Template, Terminal, TerminalClosed, UnexpectedAnswerError, WaitTimeoutError,
)

from .fake_redu import ANSWERS, KEY_CLOSED, KEY_OK, KEY_STAR, SESSION_TOKEN, FakeRedu

Make = Callable[..., Any]


def raises(fn: Callable[[], Any]) -> ReduError:
    with pytest.raises(ReduError) as info:
        fn()
    return info.value


# -- construction and credentials ----------------------------------------------------------------------------------------


class TestCredentials:
    def test_an_api_key_goes_as_a_bearer(self, client: Make, fake: FakeRedu) -> None:
        # the API takes a 64-hex bearer as an API key
        client().sandboxes.list()
        h = fake.seen[-1].headers
        assert h["authorization"] == f"Bearer {KEY_OK}"
        assert "x-api-key" not in h
        assert h["user-agent"].startswith("redu-sandbox-sdk-python/")
        assert h["accept"] == "application/json"

    def test_a_session_token_is_a_bearer_and_may_be_a_function(self, client: Make, fake: FakeRedu) -> None:
        client(token=SESSION_TOKEN).sandboxes.list()
        assert fake.seen[-1].headers["authorization"] == f"Bearer {SESSION_TOKEN}"
        calls = []

        def fresh() -> str:
            calls.append(1)
            return SESSION_TOKEN

        c = client(token=fresh)
        c.sandboxes.list()
        c.sandboxes.list()
        assert len(calls) == 2

    def test_api_key_and_token_together_or_neither_are_refused(self, client: Make, monkeypatch: pytest.MonkeyPatch) -> None:
        with pytest.raises(ValueError):
            client(api_key=KEY_OK, token="t")
        monkeypatch.delenv("REDU_API_KEY", raising=False)
        with pytest.raises(ValueError):
            redu_sandbox.Redu()
        with pytest.raises(ValueError):
            client(api_key=KEY_OK, timeout=-1)

    def test_env_is_the_default_credential_and_base_url(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("REDU_API_KEY", KEY_OK)
        monkeypatch.delenv("REDU_API_BASE", raising=False)
        with redu_sandbox.Redu() as c:
            assert c.base_url == "https://console.redu.cloud"
        monkeypatch.setenv("REDU_API_BASE", "http://localhost:8080//")
        with redu_sandbox.Redu() as c:
            assert c.base_url == "http://localhost:8080"
        assert redu_sandbox.DEFAULT_BASE_URL == "https://console.redu.cloud"

    def test_user_agent_is_sent(self, client: Make, fake: FakeRedu) -> None:
        client(user_agent="my-agent/1.0").sandboxes.list()
        assert fake.seen[-1].headers["user-agent"] == "my-agent/1.0"

    def test_redus_error_is_the_same_class(self) -> None:
        assert RedusError is ReduError


# -- errors ------------------------------------------------------------------------------------------------------------


class TestErrors:
    def test_unknown_api_key_is_401_unauthorized(self, client: Make) -> None:
        e = raises(lambda: client(api_key="f" * 64).sandboxes.list())
        assert isinstance(e, AuthenticationError)
        assert (e.status, e.code, e.message) == (401, "unauthorized", "Invalid API Key")

    def test_a_refused_session_token_is_the_plain_text_403(self, client: Make) -> None:
        e = raises(lambda: client(token="nope").sandboxes.list())
        assert isinstance(e, PermissionDeniedError)
        assert (e.status, e.code, e.message) == (403, "forbidden", "Access denied")

    def test_a_full_access_key_is_insufficient_scope_with_details(self, client: Make) -> None:
        e = raises(lambda: client(api_key=KEY_STAR).sandboxes.list())
        assert (e.status, e.code) == (403, "insufficient_scope")
        assert e.details["required_scope"] == "sandbox:list"
        assert e.hint and "full-access" in e.hint

    def test_an_account_the_preview_does_not_admit(self, client: Make) -> None:
        e = raises(lambda: client(api_key=KEY_CLOSED).sandboxes.templates())
        assert (e.status, e.code) == (403, "sandboxes_not_available")

    def test_a_sandbox_that_is_not_the_callers_is_404_with_its_hint(self, client: Make, fake: FakeRedu) -> None:
        other = fake.add_sandbox("proj-b")
        e = raises(lambda: client().sandboxes.get(other["id"]))
        assert isinstance(e, NotFoundError)
        assert e.code == "sandbox_not_found"
        assert e.message == ANSWERS["SANDBOX_NOT_FOUND"]["message"]
        assert e.hint == ANSWERS["SANDBOX_NOT_FOUND"]["hint"]
        assert e.method == "GET" and e.path == f"/v1/sandboxes/{other['id']}"

    def test_a_validation_error_keeps_its_issues_in_details(self, client: Make) -> None:
        e = raises(lambda: client().sandboxes.get("not-a-uuid"))
        assert (e.status, e.code) == (400, "validation_error")
        assert isinstance(e.details, list) and e.details[0]["path"] == ["id"]

    def test_a_proxys_html_502_is_bad_gateway_with_our_sentence(self, client: Make, fake: FakeRedu) -> None:
        fake.inject(path=re.compile(r"^/v1/sandboxes$"), times=3, respond={"status": 502, "text": "<html>Bad Gateway</html>"})
        e = raises(lambda: client().sandboxes.list())
        assert isinstance(e, ServerError)
        assert e.code == "bad_gateway"
        assert "<html>" not in e.message and "proxy" in e.message

    def test_a_bare_string_error_gets_its_code_from_the_status(self, client: Make, fake: FakeRedu) -> None:
        fake.inject(respond={"status": 409, "json": {"error": "Something conflicted"}})
        e = raises(lambda: client().sandboxes.list())
        assert isinstance(e, ConflictError)
        assert (e.code, e.message) == ("conflict", "Something conflicted")

    def test_str_to_dict_and_pickle(self, client: Make, fake: FakeRedu) -> None:
        e = raises(lambda: client().sandboxes.get(fake.add_sandbox("proj-b")["id"]))
        assert str(e).startswith("[sandbox_not_found] No such sandbox in your account. (HTTP 404) Hint: ")
        assert e.to_dict() == {"name": "NotFoundError", "status": 404, "code": "sandbox_not_found",
                               "message": e.message, "hint": e.hint}
        back = pickle.loads(pickle.dumps(e))
        assert type(back) is NotFoundError and back.code == e.code and back.hint == e.hint

    def test_a_billing_gate_402_is_raised_as_it_is(self, client: Make, fake: FakeRedu) -> None:
        fake.inject(method="POST", respond={"status": 402, "json": {"error": {
            "code": "billing_inactive", "message": "Your subscription is not active.", "hint": "Add a card."}}})
        e = raises(lambda: client().sandboxes.create("ubuntu-node"))
        assert isinstance(e, PaymentRequiredError)
        assert (e.code, e.hint) == ("billing_inactive", "Add a card.")


# -- rate limits -------------------------------------------------------------------------------------------------------


class TestRateLimits:
    def test_rate_limited_is_sent_again_after_retry_after(self, client: Make, fake: FakeRedu) -> None:
        fake.inject(respond={"status": 429, "headers": {"retry-after": "0"},
                             "json": {"error": {"code": "rate_limited", "message": "Too many requests."}}})
        assert client().sandboxes.list() == []
        assert len(fake.requests_to("GET", r"^/v1/sandboxes$")) == 2

    def test_a_retry_after_over_60_s_is_raised_with_retry_after_s(self, client: Make, fake: FakeRedu) -> None:
        fake.inject(respond={"status": 429, "headers": {"retry-after": "120"},
                             "json": {"error": {"code": "rate_limited", "message": "Too many requests."}}})
        e = raises(lambda: client().sandboxes.list())
        assert isinstance(e, RateLimitError)
        assert (e.code, e.retry_after_s) == ("rate_limited", 120)
        assert len(fake.seen) == 1

    def test_retries_stop_at_max_rate_limit_retries(self, client: Make, fake: FakeRedu) -> None:
        fake.inject(times=5, respond={"status": 429, "headers": {"retry-after": "0"},
                                      "json": {"error": {"code": "rate_limited", "message": "Too many requests."}}})
        e = raises(lambda: client(max_rate_limit_retries=1).sandboxes.list())
        assert e.code == "rate_limited"
        assert len(fake.seen) == 2


# -- reads ---------------------------------------------------------------------------------------------------------------


class TestReads:
    def test_templates(self, client: Make) -> None:
        [t] = client().sandboxes.templates()
        assert isinstance(t, Template)
        assert (t.name, t.vcpus, t.memory_mb, t.disk_gb, t.price) == ("ubuntu-node", 1, 1024, 4, None)

    def test_a_reads_202_is_asked_again(self, client: Make, fake: FakeRedu) -> None:
        fake.pending_reads["templates"] = 2
        assert len(client().sandboxes.templates()) == 1
        assert len(fake.requests_to("GET", r"/templates$")) == 3

    def test_a_read_pending_three_times_is_still_pending(self, client: Make, fake: FakeRedu) -> None:
        fake.pending_reads["list"] = 3
        e = raises(lambda: client().sandboxes.list())
        assert isinstance(e, StillPendingError)
        assert e.workflow_id and e.workflow_id.startswith("sandbox-list-")

    def test_a_read_whose_connection_drops_is_read_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(drop=True)
        assert client().sandboxes.get(s["id"]).id == s["id"]
        assert len(fake.seen) == 2

    def test_a_read_whose_connection_keeps_dropping_is_network_error(self, client: Make, fake: FakeRedu) -> None:
        fake.inject(drop=True, times=3)
        e = raises(lambda: client().sandboxes.list())
        assert isinstance(e, NetworkError)
        assert (e.status, e.code) == (0, "network_error")

    def test_list_shows_only_the_callers_live_sandboxes(self, client: Make, fake: FakeRedu) -> None:
        mine = fake.add_sandbox("proj-a", name="mine")
        fake.add_sandbox("proj-b")
        [s] = client().sandboxes.list()
        assert isinstance(s, Sandbox)
        assert (s.id, s.name, s.status, s.public, s.dns) == (mine["id"], "mine", "running", False, [])

    def test_get_keeps_unknown_fields_in_raw(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(something_new=1)
        assert client().sandboxes.get(s["id"]).raw["something_new"] == 1


# -- create ----------------------------------------------------------------------------------------------------------------


class TestCreate:
    def test_201_with_the_running_sandbox_only_given_fields_sent(self, client: Make, fake: FakeRedu) -> None:
        s = client().sandboxes.create("ubuntu-node", name="build-42", env={"A": "1"})
        assert isinstance(s, Sandbox) and s.status == "running" and s.name == "build-42"
        assert fake.seen[-1].body == {"template": "ubuntu-node", "name": "build-42", "env": {"A": "1"}}
        assert "idempotency-key" not in fake.seen[-1].headers

    def test_202_is_waited_on_until_its_201(self, client: Make, fake: FakeRedu) -> None:
        fake.pending_reads["create"] = 2
        s = client().sandboxes.create("ubuntu-node", public=True)
        assert isinstance(s, Sandbox) and s.public is True
        assert len(fake.requests_to("GET", r"^/v1/sandboxes/requests/sandbox-create-")) == 3

    def test_wait_false_hands_the_202_back_and_get_request_reads_it(self, client: Make, fake: FakeRedu) -> None:
        fake.pending_reads["create"] = 1
        c = client()
        p = c.sandboxes.create("ubuntu-node", wait=False)
        assert isinstance(p, PendingRequest)
        assert p.status == "pending" and p.workflow_id.startswith("sandbox-create-")
        st = c.sandboxes.get_request(p.workflow_id)
        assert (st.done, st.kind) == (False, "create")
        st = c.sandboxes.get_request(p.workflow_id)
        assert st.done and st.kind == "create" and isinstance(st.sandbox, Sandbox)

    def test_a_create_that_ends_in_a_failure_is_raised_with_its_workflow_id(self, client: Make, fake: FakeRedu) -> None:
        fake.pending_reads["create"] = 1
        fake.next_create_failure = ANSWERS["SANDBOX_QUOTA_EXCEEDED"]
        e = raises(lambda: client().sandboxes.create("ubuntu-node"))
        assert (e.status, e.code) == (409, "quota_exceeded")
        assert e.workflow_id and e.workflow_id.startswith("sandbox-create-")

    def test_a_request_read_that_misses_is_read_again(self, client: Make, fake: FakeRedu) -> None:
        fake.pending_reads["create"] = 1
        fake.inject(path=re.compile(r"/requests/"), drop=True)
        fake.inject(path=re.compile(r"/requests/"), respond={"status": 504, "text": "Gateway Timeout"})
        assert isinstance(client().sandboxes.create("ubuntu-node"), Sandbox)

    def test_one_500_sandbox_request_failed_is_read_again_a_second_is_the_outcome(self, client: Make, fake: FakeRedu) -> None:
        failed = {"status": 500, "json": {"error": {"code": "sandbox_request_failed", "message": "The sandbox request failed."}}}
        fake.pending_reads["create"] = 1
        fake.inject(path=re.compile(r"/requests/"), respond=failed)
        assert isinstance(client().sandboxes.create("ubuntu-node"), Sandbox)
        fake.pending_reads["create"] = 1
        fake.inject(path=re.compile(r"/requests/"), respond=failed, times=2)
        e = raises(lambda: client().sandboxes.create("ubuntu-node"))
        assert e.code == "sandbox_request_failed" and e.workflow_id

    def test_a_request_that_is_not_the_callers_is_404(self, client: Make, fake: FakeRedu) -> None:
        fake.pending_reads["create"] = 1
        p = client(api_key="b" * 64).sandboxes.create("ubuntu-node", wait=False)
        e = raises(lambda: client().sandboxes.get_request(p.workflow_id))
        assert (e.status, e.code, e.workflow_id) == (404, "sandbox_request_not_found", p.workflow_id)

    def test_waiting_past_wait_timeout_is_wait_timeout(self, client: Make, fake: FakeRedu) -> None:
        fake.pending_reads["create"] = 100
        e = raises(lambda: client().sandboxes.create("ubuntu-node", wait_timeout=0))
        assert isinstance(e, WaitTimeoutError)
        assert e.workflow_id and e.workflow_id.startswith("sandbox-create-")
        assert e.hint and "Do not create another sandbox" in e.hint

    def test_a_lost_answer_to_a_create_is_raised_never_repeated(self, client: Make, fake: FakeRedu) -> None:
        fake.inject(method="POST", drop_after=True)
        e = raises(lambda: client().sandboxes.create("ubuntu-node"))
        assert e.code == "network_error"
        assert len(fake.requests_to("POST", r"^/v1/sandboxes$")) == 1
        assert len(fake.rows) == 1  # it was made: list() shows it

    def test_idempotency_key_is_sent(self, client: Make, fake: FakeRedu) -> None:
        client().sandboxes.create("ubuntu-node", idempotency_key="create-1")
        assert fake.seen[-1].headers["idempotency-key"] == "create-1"

    def test_an_unknown_template_is_400_template_not_found(self, client: Make) -> None:
        e = raises(lambda: client().sandboxes.create("nope"))
        assert (e.status, e.code) == (400, "template_not_found")


class TestSpendCaps:
    def test_an_api_without_spend_caps_refuses_max_spend(self, client: Make) -> None:
        e = raises(lambda: client().sandboxes.create("ubuntu-node", max_spend=2))
        assert (e.status, e.code) == (400, "validation_error")

    def test_with_spend_caps_it_is_sent_and_shown(self, client: Make, fake: FakeRedu) -> None:
        fake.spend_caps = True
        s = client().sandboxes.create("ubuntu-node", max_spend=2)
        assert fake.seen[-1].body == {"template": "ubuntu-node", "max_spend": 2}
        assert (s.spend, s.max_spend, s.spend_updated_at) == (0, 2, None)

    def test_a_cap_under_ten_pence_is_refused_and_ten_pence_is_taken(self, client: Make, fake: FakeRedu) -> None:
        fake.spend_caps = True
        e = raises(lambda: client().sandboxes.create("ubuntu-node", max_spend=0.09))
        assert e.code == "validation_error" and "at least GBP 0.10" in e.message
        assert client().sandboxes.create("ubuntu-node", max_spend=0.1).max_spend == 0.1

    def test_with_billing_each_template_has_its_price(self, client: Make, fake: FakeRedu) -> None:
        fake.spend_caps = True
        [t] = client().sandboxes.templates()
        assert t.price is not None
        assert (t.price.currency, t.price.cpu_per_vcpu_hour_busy, t.price.included_disk_gb) == ("GBP", 0.038, 10)
        assert t.price.idle_per_hour == 0.012 and t.price.busy_per_hour == 0.05

    def test_a_key_over_its_monthly_cap_is_402_spend_cap_reached(self, client: Make, fake: FakeRedu) -> None:
        fake.inject(method="POST", respond={"status": 402, "json": {"error": {
            "code": "spend_cap_reached", "message": "This API key's sandbox spend cap for this month is reached.",
            "hint": "Create the key's sandboxes again from the 1st of next month (UTC)."}}})
        e = raises(lambda: client().sandboxes.create("ubuntu-node"))
        assert isinstance(e, PaymentRequiredError) and e.code == "spend_cap_reached" and e.hint


# -- exec ----------------------------------------------------------------------------------------------------------------


class TestExec:
    def test_200_with_exit_code_and_output_and_a_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        r = client().sandboxes.exec(s["id"], "echo hi")
        assert isinstance(r, ExecResult)
        assert (r.exit_code, r.stdout, r.attempts) == (0, "ran: echo hi\n", 1)
        assert fake.seen[-1].body == {"command": "echo hi"}
        assert fake.seen[-1].headers["idempotency-key"] == r.idempotency_key
        assert r.idempotency_key.startswith("sdk-")

    def test_argv_and_options_are_sent_as_given_with_the_callers_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        r = client().sandboxes.exec(s["id"], argv=["node", "-v"], env={"A": "1"}, cwd="/root", stdin="x",
                                    timeout_ms=5000, idempotency_key="k1")
        assert fake.seen[-1].body == {"argv": ["node", "-v"], "env": {"A": "1"}, "cwd": "/root", "stdin": "x", "timeout_ms": 5000}
        assert r.idempotency_key == "k1"

    def test_argv_and_command_together_or_neither_are_refused(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        with pytest.raises(ValueError):
            client().sandboxes.exec(s["id"], "echo", argv=["echo"])
        with pytest.raises(ValueError):
            client().sandboxes.exec(s["id"])
        assert fake.seen == []

    def test_202_is_sent_again_with_the_same_key_and_runs_once(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.exec_plans.append(["pending", "pending", {"result": {"stdout": "done"}}])
        r = client().sandboxes.exec(s["id"], "sleep 50")
        assert (r.stdout, r.attempts) == ("done", 3)
        keys = {x.headers["idempotency-key"] for x in fake.requests_to("POST", r"/exec$")}
        assert keys == {r.idempotency_key}
        assert fake.runs_started == 1

    def test_a_lost_connection_after_the_start_is_sent_again_with_the_same_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="POST", drop_after=True)
        r = client().sandboxes.exec(s["id"], "touch /x")
        assert r.attempts == 2 and fake.runs_started == 1

    def test_a_proxys_502_page_is_sent_again_with_the_same_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="POST", replace_after={"status": 502, "text": "<html>502</html>"})
        r = client().sandboxes.exec(s["id"], "touch /x")
        assert r.attempts == 2 and fake.runs_started == 1

    def test_a_2xx_not_json_got_through_and_is_sent_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="POST", replace_after={"status": 200, "text": "<html>ok</html>"})
        r = client().sandboxes.exec(s["id"], "touch /x")
        assert r.attempts == 2 and fake.runs_started == 1

    def test_a_2xx_not_json_on_the_last_attempt_is_ran_unknown(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="POST", times=2, replace_after={"status": 200, "text": "<html>ok</html>"})
        e = raises(lambda: client().sandboxes.exec(s["id"], "touch /x", max_attempts=2))
        assert isinstance(e, UnexpectedAnswerError)
        assert (e.ran, e.code) == ("unknown", "unexpected_answer") and e.idempotency_key

    def test_exec_outcome_unknown_once_then_the_result(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.exec_plans.append([{"answer": ANSWERS["SANDBOX_EXEC_OUTCOME_UNKNOWN"]}, {"result": {"stdout": "ok"}}])
        r = client().sandboxes.exec(s["id"], "x")
        assert (r.stdout, r.attempts) == ("ok", 2)

    def test_exec_outcome_unknown_twice_is_ran_unknown(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.exec_plans.append([{"answer": ANSWERS["SANDBOX_EXEC_OUTCOME_UNKNOWN"]}])
        e = raises(lambda: client().sandboxes.exec(s["id"], "x"))
        assert (e.status, e.code, e.ran) == (502, "exec_outcome_unknown", "unknown")
        assert e.idempotency_key and len(fake.requests_to("POST", r"/exec$")) == 2

    def test_exec_result_lost_is_ran_yes_never_repeated(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.exec_plans.append([{"answer": ANSWERS["SANDBOX_RESULT_LOST"]}])
        e = raises(lambda: client().sandboxes.exec(s["id"], "x"))
        assert (e.code, e.ran) == ("exec_result_lost", "yes")
        assert len(fake.requests_to("POST", r"/exec$")) == 1

    def test_exec_not_started_under_the_clients_key_tries_once_more_under_a_new_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.exec_plans.append([{"answer": ANSWERS["SANDBOX_EXEC_NOT_STARTED"]}])
        r = client().sandboxes.exec(s["id"], "x")
        posts = fake.requests_to("POST", r"/exec$")
        assert len(posts) == 2
        assert posts[0].headers["idempotency-key"] != posts[1].headers["idempotency-key"] == r.idempotency_key

    def test_exec_not_started_under_the_callers_key_is_ran_no_with_the_keyed_hint(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.exec_plans.append([{"answer": ANSWERS["SANDBOX_EXEC_NOT_STARTED"]}])
        e = raises(lambda: client().sandboxes.exec(s["id"], "x", idempotency_key="mine"))
        assert (e.code, e.ran, e.idempotency_key) == ("exec_not_started", "no", "mine")
        assert e.hint and "new Idempotency-Key" in e.hint

    def test_sandbox_busy_is_not_a_rate_limit_new_key_once_then_ran_no(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.exec_plans.append([{"answer": ANSWERS["SANDBOX_BUSY"]}])
        fake.exec_plans.append([{"answer": ANSWERS["SANDBOX_BUSY"]}])
        e = raises(lambda: client().sandboxes.exec(s["id"], "x"))
        assert isinstance(e, RateLimitError)
        assert (e.code, e.ran) == ("sandbox_busy", "no")
        assert len(fake.requests_to("POST", r"/exec$")) == 2

    def test_the_same_key_with_another_command_is_idempotency_key_reused(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        c.sandboxes.exec(s["id"], "a", idempotency_key="k")
        e = raises(lambda: c.sandboxes.exec(s["id"], "b", idempotency_key="k"))
        assert (e.status, e.code, e.ran) == (409, "idempotency_key_reused", "no")

    def test_the_same_key_and_command_is_answered_from_the_first_run(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        a = c.sandboxes.exec(s["id"], "a", idempotency_key="k")
        b = c.sandboxes.exec(s["id"], "a", idempotency_key="k")
        assert a.stdout == b.stdout and fake.runs_started == 1

    def test_a_404_after_a_lost_answer_is_ran_unknown(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="POST", drop_after=True)
        fake.inject(method="POST", respond={"status": 404, "json": {"error": {"code": "sandbox_not_found", "message": "gone"}}})
        e = raises(lambda: client().sandboxes.exec(s["id"], "x"))
        assert (e.code, e.ran) == ("sandbox_not_found", "unknown")

    def test_after_a_lost_answer_a_runs_own_nothing_ran_is_ran_no(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.exec_plans.append([{"answer": ANSWERS["SANDBOX_NOT_RUNNING"]}])
        fake.inject(method="POST", drop_after=True)
        e = raises(lambda: client().sandboxes.exec(s["id"], "x"))
        assert (e.code, e.ran) == ("sandbox_not_running", "no")

    def test_a_404_on_the_first_request_ran_nothing(self, client: Make, fake: FakeRedu) -> None:
        e = raises(lambda: client().sandboxes.exec("00000000-0000-4000-8000-000000000000", "x"))
        assert (e.code, e.ran) == ("sandbox_not_found", "no")

    def test_pending_on_every_attempt_is_still_pending_naming_the_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.exec_plans.append(["pending"])
        e = raises(lambda: client().sandboxes.exec(s["id"], "x"))
        assert isinstance(e, StillPendingError)
        assert e.ran == "unknown" and e.idempotency_key and e.idempotency_key in (e.hint or "")
        assert len(fake.requests_to("POST", r"/exec$")) == 4

    def test_no_answer_within_the_timeout_is_network_error_retried_with_the_same_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="POST", timeout_after=True)
        r = client(timeout=3).sandboxes.exec(s["id"], "x")
        assert r.attempts == 2 and fake.runs_started == 1
        fake.inject(method="POST", timeout_after=True, times=4)
        e = raises(lambda: client(timeout=3).sandboxes.exec(s["id"], "y"))
        assert isinstance(e, NetworkError)
        assert e.ran == "unknown" and "within 3 s" in e.message
        assert isinstance(e.__cause__, Exception)

    def test_the_retry_hint_round_trip_from_the_readme(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.exec_plans.append(["pending", "pending", "pending", "pending", {"result": {"stdout": "late"}}])
        c = client()
        e = raises(lambda: c.sandboxes.exec(s["id"], "x"))
        assert e.ran == "unknown"
        assert c.sandboxes.exec(s["id"], "x", idempotency_key=e.idempotency_key).stdout == "late"
        assert fake.runs_started == 1


# -- delete ----------------------------------------------------------------------------------------------------------------


class TestDelete:
    def test_204_with_no_body_sent(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        assert client().sandboxes.delete(s["id"]) is None
        assert fake.seen[-1].body is None and fake.rows[s["id"]].deleted

    def test_202_is_waited_on_until_its_204(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["delete"] = 2
        assert client().sandboxes.delete(s["id"]) is None
        assert fake.rows[s["id"]].deleted

    def test_wait_false_hands_back_the_202_and_wait_for_request_ends(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["delete"] = 1
        c = client()
        p = c.sandboxes.delete(s["id"], wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id.startswith("sandbox-delete-")
        st = c.sandboxes.wait_for_request(p.workflow_id)
        assert (st.done, st.kind) == (True, "delete")

    def test_a_sandbox_that_is_not_there_is_404(self, client: Make) -> None:
        e = raises(lambda: client().sandboxes.delete("00000000-0000-4000-8000-000000000000"))
        assert e.code == "sandbox_not_found"


# -- public names ------------------------------------------------------------------------------------------------------


class TestPublicNames:
    def test_201_with_the_name_which_shows_on_the_sandbox(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        c = client()
        n = c.sandboxes.add_public_name(s["id"], 8000)
        assert isinstance(n, PublicName) and n.port == 8000 and n.url == f"https://{n.domain}"
        assert fake.seen[-1].body == {"port": 8000}
        assert c.sandboxes.get(s["id"]).dns == [n]

    def test_domain_and_idempotency_key_are_sent(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        client().sandboxes.add_public_name(s["id"], 8000, domain="app.example.com", idempotency_key="n1")
        assert fake.seen[-1].body == {"port": 8000, "domain": "app.example.com"}
        assert fake.seen[-1].headers["idempotency-key"] == "n1"

    def test_a_sandbox_made_without_public_is_409_sandbox_not_public(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        e = raises(lambda: client().sandboxes.add_public_name(s["id"], 8000))
        assert (e.status, e.code) == (409, "sandbox_not_public")

    def test_a_port_that_has_a_name_is_409_port_already_named(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        c = client()
        c.sandboxes.add_public_name(s["id"], 8000)
        e = raises(lambda: c.sandboxes.add_public_name(s["id"], 8000))
        assert e.code == "port_already_named"

    def test_202_is_waited_on_until_its_201(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        fake.pending_reads["dns_add"] = 2
        n = client().sandboxes.add_public_name(s["id"], 8000)
        assert isinstance(n, PublicName) and n.port == 8000

    def test_remove_204_202_and_an_unknown_name(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        c = client()
        a = c.sandboxes.add_public_name(s["id"], 8000)
        b = c.sandboxes.add_public_name(s["id"], 8001)
        assert c.sandboxes.remove_public_name(s["id"], a.id) is None
        fake.pending_reads["dns_remove"] = 1
        assert c.sandboxes.remove_public_name(s["id"], int(b.id)) is None
        assert c.sandboxes.get(s["id"]).dns == []
        e = raises(lambda: c.sandboxes.remove_public_name(s["id"], "999"))
        assert (e.status, e.code) == (404, "sandbox_dns_not_found")

    def test_remove_wait_false_hands_back_the_202(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        c = client()
        n = c.sandboxes.add_public_name(s["id"], 8000)
        fake.pending_reads["dns_remove"] = 1
        p = c.sandboxes.remove_public_name(s["id"], n.id, wait=False)
        assert isinstance(p, PendingRequest)
        assert c.sandboxes.wait_for_request(p.workflow_id).kind == "remove_public_name"

    def test_a_name_left_on_a_deleted_sandbox_can_still_be_removed(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        c = client()
        n = c.sandboxes.add_public_name(s["id"], 8000)
        fake.rows[s["id"]].deleted = True
        assert c.sandboxes.remove_public_name(s["id"], n.id) is None


# -- web terminal -------------------------------------------------------------------------------------------------------


class TestTerminal:
    def test_201_with_url_username_and_password(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        t = client().sandboxes.open_terminal(s["id"])
        assert isinstance(t, Terminal)
        assert (t.username, t.port) == ("redu", 7681)
        assert t.password and len(t.password) == 32
        assert t.url.startswith("https://") and t.dns_id and "root shell" in t.note
        assert fake.seen[-1].body is None and "idempotency-key" not in fake.seen[-1].headers

    def test_the_password_never_shows_in_repr(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        t = client().sandboxes.open_terminal(s["id"])
        assert isinstance(t, Terminal) and t.kind == "web"
        assert t.password is not None and t.password not in repr(t)

    def test_202_joins_the_202s_password_with_the_requests_url(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        fake.pending_reads["terminal_open"] = 2
        t = client().sandboxes.open_terminal(s["id"])
        assert isinstance(t, Terminal) and t.url.startswith("https://")
        first = fake.requests_to("POST", r"/terminal$")
        assert len(first) == 1
        assert t.password and len(t.password) == 32

    def test_wait_false_hands_back_a_pending_terminal_with_the_password(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        fake.pending_reads["terminal_open"] = 1
        c = client()
        p = c.sandboxes.open_terminal(s["id"], wait=False)
        assert isinstance(p, PendingTerminal)
        assert p.workflow_id == f"sandbox-terminal-{s['id']}" and p.username == "redu" and len(p.password) == 32
        assert p.password not in repr(p)
        st = c.sandboxes.wait_for_request(p.workflow_id)
        assert st.done and st.kind == "open_terminal" and st.terminal is not None
        assert st.terminal.password is None and st.terminal.url.startswith("https://")

    def test_a_sandbox_made_without_public_is_409(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        e = raises(lambda: client().sandboxes.open_terminal(s["id"]))
        assert e.code == "sandbox_not_public"

    def test_an_open_while_one_runs_is_409_terminal_busy(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        fake.pending_reads["terminal_open"] = 3
        c = client()
        c.sandboxes.open_terminal(s["id"], wait=False)
        e = raises(lambda: c.sandboxes.close_terminal(s["id"]))
        assert isinstance(e, ConflictError) and e.code == "terminal_busy"

    def test_an_open_that_fails_is_raised_with_its_workflow_id(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        fake.pending_reads["terminal_open"] = 1
        fake.next_terminal_failure = ANSWERS["TERMINAL_NOT_STARTED"]
        e = raises(lambda: client().sandboxes.open_terminal(s["id"]))
        assert (e.status, e.code, e.workflow_id) == (502, "terminal_not_started", f"sandbox-terminal-{s['id']}")

    def test_a_wait_timeout_on_an_open_says_how_to_get_a_new_password(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        fake.pending_reads["terminal_open"] = 100
        e = raises(lambda: client().sandboxes.open_terminal(s["id"], wait_timeout=0))
        assert isinstance(e, WaitTimeoutError) and e.hint and "open the terminal again" in e.hint

    def test_close_200_says_what_it_found(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        c = client()
        t = c.sandboxes.open_terminal(s["id"])
        assert isinstance(t, Terminal)
        closed = c.sandboxes.close_terminal(s["id"])
        assert isinstance(closed, TerminalClosed)
        assert (closed.terminal, closed.stopped, closed.dns_id, closed.hint) == ("stopped", True, t.dns_id, None)
        again = c.sandboxes.close_terminal(s["id"])
        assert (again.terminal, again.stopped, again.dns_id) == ("none", False, None)
        assert fake.seen[-1].body is None

    def test_close_202_is_waited_on_until_its_200(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        c = client()
        c.sandboxes.open_terminal(s["id"])
        fake.pending_reads["terminal_close"] = 2
        closed = c.sandboxes.close_terminal(s["id"])
        assert isinstance(closed, TerminalClosed) and closed.stopped

    def test_close_wait_false_and_get_request(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        fake.pending_reads["terminal_close"] = 1
        c = client()
        p = c.sandboxes.close_terminal(s["id"], wait=False)
        assert isinstance(p, PendingRequest)
        st = c.sandboxes.get_request(p.workflow_id)
        assert (st.done, st.kind) == (False, "terminal")
        st = c.sandboxes.get_request(p.workflow_id)
        assert st.done and st.kind == "close_terminal" and st.closed is not None and st.closed.terminal == "none"


# -- requests and capabilities ------------------------------------------------------------------------------------------


class TestRequestsAndCapabilities:
    def test_a_request_id_redu_does_not_read_is_400(self, client: Make) -> None:
        e = raises(lambda: client().sandboxes.get_request("sandbox-list-x"))
        assert (e.status, e.code, e.workflow_id) == (400, "validation_error", "sandbox-list-x")

    def test_request_kind_of(self) -> None:
        assert redu_sandbox.request_kind_of("sandbox-create-x") == "create"
        assert redu_sandbox.request_kind_of("SANDBOX-DELETE-x") == "delete"
        assert redu_sandbox.request_kind_of("sandbox-dns-add-x") == "add_public_name"
        assert redu_sandbox.request_kind_of("sandbox-dns-remove-x") == "remove_public_name"
        assert redu_sandbox.request_kind_of("sandbox-terminal-x") == "terminal"
        assert redu_sandbox.request_kind_of("sandbox-list-x") is None

    def test_sandboxes_enabled_reads_capabilities(self, client: Make) -> None:
        assert client().sandboxes_enabled() is True
        assert client(api_key=KEY_CLOSED).sandboxes_enabled() is False
        assert client().capabilities()["service"] == "redu.cloud"

    def test_a_200_with_a_body_this_client_does_not_know_is_unexpected_answer(self, client: Make, fake: FakeRedu) -> None:
        fake.inject(respond={"status": 200, "json": {"something": "else"}})
        e = raises(lambda: client().sandboxes.list())
        assert isinstance(e, UnexpectedAnswerError) and e.details == {"something": "else"}
