"""Defects found by the adversarial review of 20 Nov 2026, each pinned by a test that failed before its fix. Every test
runs on the sync and on the async client (conftest.py ``client``)."""

from __future__ import annotations

import json
import re
from typing import Any, Callable

import pytest

from redu_sandbox import ReduError, UnexpectedAnswerError

from .fake_redu import CLOSE_NOTE, FakeRedu

Make = Callable[..., Any]


class TestExecAnswerThatCannotBeDecoded:
    """A 2xx whose body httpx cannot decode (a proxy that sends ``Content-Encoding: gzip`` over a body that is not
    gzip) got through, so the command may have run. httpx raises DecodingError for it, which is a RequestError but
    not a TransportError, so it escaped exec as a bare httpx error: no ``ran``, no ``idempotency_key``, and no repeat
    under the same key."""

    def test_it_is_sent_again_with_the_same_key_and_runs_once(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="POST", path=re.compile(r"/exec$"), replace_after={
            "status": 200, "text": "not gzip at all", "content_type": "application/json",
            "headers": {"content-encoding": "gzip"},
        })
        r = client().sandboxes.exec(s["id"], "touch /x")
        assert (r.attempts, fake.runs_started) == (2, 1)
        keys = {x.headers["idempotency-key"] for x in fake.requests_to("POST", r"/exec$")}
        assert keys == {r.idempotency_key}

    def test_on_the_last_attempt_it_is_a_redu_error_ran_unknown(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="POST", path=re.compile(r"/exec$"), replace_after={
            "status": 200, "text": "not gzip at all", "content_type": "application/json",
            "headers": {"content-encoding": "gzip"},
        })
        with pytest.raises(ReduError) as info:
            client().sandboxes.exec(s["id"], "touch /x", max_attempts=1)
        assert info.value.ran == "unknown"
        assert info.value.idempotency_key


class TestExecArgvAsAString:
    """``argv`` is typed Sequence[str], and a str is one, so ``argv="rm -rf /tmp/x"`` was sent as one argument per
    character: the program run was "r", not the command written. Refused before anything is sent."""

    def test_a_string_argv_is_refused_and_nothing_is_sent(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        with pytest.raises(TypeError):
            client().sandboxes.exec(s["id"], argv="echo hi")
        assert fake.seen == []

    def test_a_tuple_argv_still_works(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        client().sandboxes.exec(s["id"], argv=("echo", "hi"))
        assert fake.seen[-1].body == {"argv": ["echo", "hi"]}


class TestTerminalPasswordNeverInAnError:
    """A terminal's open answers its password once. When the open's 202 is followed by an end this client does not
    take as the open's (here: the terminal was closed by another caller before the wait read the request, so the
    shared id answers the close), the error raised carried the 202's whole body, password included, in ``details``,
    which ``to_dict()`` hands to a log."""

    def test_the_password_is_not_in_the_error(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True)
        wf = f"sandbox-terminal-{s['id']}"
        fake.inject(method="POST", path=re.compile(r"/terminal$"), respond={"status": 202, "json": {
            "status": "pending", "workflow_id": wf, "message": "Still running.",
            "username": "redu", "password": "s3cret-terminal-password", "note": "n",
        }})
        fake.inject(method="GET", path=re.compile(r"^/v1/sandboxes/requests/"), respond={"status": 200, "json": {
            "id": s["id"], "terminal": "stopped", "stopped": True, "dns_id": "5243", "note": CLOSE_NOTE["stopped"],
        }})
        with pytest.raises(UnexpectedAnswerError) as info:
            client().sandboxes.open_terminal(s["id"])
        e = info.value
        assert e.workflow_id == wf
        for shown in (json.dumps(e.to_dict(include_request=True), default=str), str(e), repr(e), repr(e.details)):
            assert "s3cret-terminal-password" not in shown

    def test_an_unrecognised_201_does_not_carry_the_password_either(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True)
        fake.inject(method="POST", path=re.compile(r"/terminal$"), respond={"status": 201, "json": {
            "username": "redu", "password": "s3cret-terminal-password", "note": "n",
        }})
        with pytest.raises(UnexpectedAnswerError) as info:
            client().sandboxes.open_terminal(s["id"])
        assert "s3cret-terminal-password" not in json.dumps(info.value.to_dict(), default=str)


class TestTerminalWaitLimit:
    """A terminal's open and close share one request id, and the longer of their time limits is the
    open's: NAME_ADD_TIMEOUT_MIN (20) + 10 = 30 minutes. A shorter wait
    gives up on an open that can still succeed. (A mutation to 15 minutes survived every test before this one.)"""

    def test_a_terminal_request_is_waited_on_for_30_minutes(
        self, client: Make, fake: FakeRedu, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import types

        import redu_sandbox._flows as flows

        now = [0.0]

        def tick() -> float:
            now[0] += 60.0
            return now[0]

        # the flows' own clock only: the event loop of the async client keeps the real one
        monkeypatch.setattr(flows, "time", types.SimpleNamespace(monotonic=tick))
        s = fake.add_sandbox(public=True)
        wf = f"sandbox-terminal-{s['id']}"
        fake.inject(method="POST", path=re.compile(r"/terminal$"), respond={"status": 202, "json": {
            "status": "pending", "workflow_id": wf, "message": "Still running.", "username": "redu", "password": "p",
        }})
        fake.inject(method="GET", path=re.compile(r"^/v1/sandboxes/requests/"), times=10_000, respond={
            "status": 202, "json": {"status": "pending", "workflow_id": wf, "message": "Still running."},
        })
        with pytest.raises(ReduError) as info:
            client().sandboxes.open_terminal(s["id"])
        assert info.value.code == "wait_timeout"
        assert "after 1800 s" in info.value.message
