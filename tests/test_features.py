"""The routes of the API of 20 Nov 2026, against the fake redu: extend, pause, suspend and resume, files, and
background commands. Every test runs on the sync and on the async
client (conftest.py ``client``)."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Callable, List

import pytest

import redu_sandbox
from redu_sandbox import (
    Command, CommandOutput, ConflictError, ExtendedSandbox, FileRange, NotFoundError, PendingRequest, RateLimitError,
    ReduError, SandboxStateResult, StartedCommand, WaitTimeoutError, WrittenFile,
)

from .fake_redu import ANSWERS, FakeRedu

Make = Callable[..., Any]
U = "11111111-1111-4111-8111-111111111111"


def raises(fn: Callable[[], Any]) -> ReduError:
    with pytest.raises(ReduError) as info:
        fn()
    return info.value


class TestRequestKinds:
    def test_extend_and_state_ids_and_their_wait_limits(self) -> None:
        assert redu_sandbox.request_kind_of(f"sandbox-extend-{U}-{U}") == "extend"
        assert redu_sandbox.request_kind_of(f"sandbox-state-{U}") == "state"
        assert redu_sandbox.REQUEST_LIMIT_S["extend"] == 600 and redu_sandbox.REQUEST_LIMIT_S["state"] == 35 * 60

    def test_exec_duration_with_a_fraction_is_a_float(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        assert client().sandboxes.exec(s["id"], "true").duration_ms == 12.5


# -- extend ---------------------------------------------------------------------------------------------------------------


class TestExtend:
    def test_200_with_the_new_end_and_no_key_sent(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        before = s["expires_at"]
        x = client().sandboxes.extend(s["id"], 7200)
        assert isinstance(x, ExtendedSandbox) and x.id == s["id"]
        assert x.previous_expires_at == before and x.extended and not x.capped
        assert x.expires_at is not None and datetime.fromisoformat(x.expires_at) > datetime.fromisoformat(before)
        assert x.max_expires_at
        r = fake.requests_to("POST", r"/extend$")[0]
        assert r.body == {"timeout_s": 7200} and "idempotency-key" not in r.headers

    def test_a_shorter_ask_keeps_the_end_and_past_30_days_it_is_capped(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        short = c.sandboxes.extend(s["id"], 60)
        assert not short.extended and short.expires_at == s["expires_at"]
        long = c.sandboxes.extend(s["id"], 2592000)
        assert long.capped and long.expires_at == long.max_expires_at

    def test_an_idempotency_key_is_sent_when_given(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        client().sandboxes.extend(s["id"], 600, idempotency_key="keep-1")
        assert fake.requests_to("POST", r"/extend$")[0].headers["idempotency-key"] == "keep-1"

    def test_202_is_waited_on_and_wait_false_hands_it_back(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.pending_reads["extend"] = 2
        x = c.sandboxes.extend(s["id"], 3600)
        assert isinstance(x, ExtendedSandbox) and x.id == s["id"]
        fake.pending_reads["extend"] = 1
        p = c.sandboxes.extend(s["id"], 3600, wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id.startswith("sandbox-extend-")
        st = c.sandboxes.wait_for_request(p.workflow_id)
        assert st.done and st.kind == "extend" and isinstance(st.sandbox, ExtendedSandbox)

    def test_refusals(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        assert raises(lambda: c.sandboxes.extend(s["id"], 2592001)).code == "validation_error"
        theirs = fake.add_sandbox("proj-b")
        assert isinstance(raises(lambda: c.sandboxes.extend(theirs["id"], 600)), NotFoundError)
        fake.pending_reads["delete"] = 5
        c.sandboxes.delete(s["id"], wait=False)
        e = raises(lambda: c.sandboxes.extend(s["id"], 600))
        assert isinstance(e, ConflictError) and e.code == "sandbox_deleting"

    def test_a_bool_or_a_float_is_refused_before_any_request(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        with pytest.raises(ValueError):
            client().sandboxes.extend(s["id"], True)
        with pytest.raises(ValueError):
            client().sandboxes.extend(s["id"], 60.5)
        assert not fake.seen

    def test_a_lost_answer_is_raised_never_sent_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="POST", path=re.compile(r"/extend$"), drop_after=True)
        assert raises(lambda: client().sandboxes.extend(s["id"], 600)).code == "network_error"
        assert len(fake.requests_to("POST", r"/extend$")) == 1


# -- pause, suspend, resume ------------------------------------------------------------------------------------------------


class TestState:
    def test_pause_then_already_with_no_body_and_no_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        r = c.sandboxes.pause(s["id"])
        assert isinstance(r, SandboxStateResult)
        assert (r.id, r.action, r.status, r.already, r.from_) == (s["id"], "pause", "paused", False, None)
        assert r.expires_at == s["expires_at"]
        seen = fake.requests_to("POST", r"/pause$")[0]
        assert seen.body is None and "idempotency-key" not in seen.headers
        assert c.sandboxes.pause(s["id"]).already

    def test_a_paused_sandbox_refuses_a_command(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        c.sandboxes.pause(s["id"])
        e = raises(lambda: c.sandboxes.exec(s["id"], "true"))
        assert e.code == "sandbox_not_running" and e.ran == "no"

    def test_suspend_resume_from_disk_and_no_pause_while_suspended(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        assert c.sandboxes.suspend(s["id"]).status == "suspended"
        assert raises(lambda: c.sandboxes.pause(s["id"])).code == "sandbox_suspended"
        r = c.sandboxes.resume(s["id"])
        assert r.status == "running" and r.from_ == "disk"
        assert c.sandboxes.resume(s["id"]).already

    def test_a_command_resumes_a_suspended_sandbox(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        c.sandboxes.suspend(s["id"])
        assert c.sandboxes.exec(s["id"], "true").resumed

    def test_cannot_suspend_and_resume_unavailable(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.cannot_suspend = True
        e = raises(lambda: c.sandboxes.suspend(s["id"]))
        assert e.code == "sandbox_cannot_suspend" and e.hint
        c.sandboxes.suspend(s["id"])
        fake.resume_unavailable = True
        assert raises(lambda: c.sandboxes.resume(s["id"])).code == "sandbox_resume_unavailable"

    def test_202_waited_on_and_a_change_meanwhile_is_state_busy(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.pending_reads["state"] = 3
        p = c.sandboxes.suspend(s["id"], wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id == f"sandbox-state-{s['id']}"
        e = raises(lambda: c.sandboxes.resume(s["id"]))
        assert isinstance(e, ConflictError) and e.code == "sandbox_state_busy"
        st = c.sandboxes.wait_for_request(p.workflow_id)
        assert st.done and st.kind == "state" and st.state is not None and st.state.status == "suspended"
        fake.pending_reads["state"] = 1
        assert c.sandboxes.resume(s["id"]).from_ == "disk"

    def test_a_change_that_ends_in_a_failure_is_raised_with_its_workflow_id(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        c.sandboxes.suspend(s["id"])
        fake.pending_reads["state"] = 1
        e = raises(lambda: c.sandboxes.pause(s["id"]))
        assert e.code == "sandbox_suspended" and e.workflow_id == f"sandbox-state-{s['id']}"

    def test_close_terminal_on_a_paused_sandbox_is_not_stopped(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(public=True, dns=[])
        c = client()
        c.sandboxes.open_terminal(s["id"])
        c.sandboxes.pause(s["id"])
        closed = c.sandboxes.close_terminal(s["id"])
        assert closed.terminal == "not_stopped" and not closed.stopped and closed.hint


# -- files ----------------------------------------------------------------------------------------------------------------


class TestFiles:
    def test_read_file_binary_and_the_path_encoded(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        data = bytes([0, 1, 2, 255, 254, 10, 13])
        fake.put_file_of(s["id"], "/root/a b?.bin", data)
        assert client().sandboxes.read_file(s["id"], "/root/a b?.bin") == data
        r = fake.seen[-1]
        assert r.query["path"] == "/root/a b?.bin" and "range" not in r.headers

    def test_an_empty_file(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.put_file_of(s["id"], "/e", b"")
        assert client().sandboxes.read_file(s["id"], "/e") == b""

    def test_not_found_and_too_large(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        e = raises(lambda: c.sandboxes.read_file(s["id"], "/nope"))
        assert isinstance(e, NotFoundError) and e.code == "file_not_found"
        fake.file_read_max = 4
        fake.put_file_of(s["id"], "/big", "0123456789")
        e = raises(lambda: c.sandboxes.read_file(s["id"], "/big"))
        assert e.status == 413 and e.code == "file_too_large" and "10 bytes" in e.message

    def test_a_bad_path_is_refused_before_any_request(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        for bad in ("root/a", "/a\0b", "/" + "a" * 4096):
            with pytest.raises(ValueError):
                c.sandboxes.read_file(s["id"], bad)
        assert not fake.seen

    def test_read_file_range(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.put_file_of(s["id"], "/f", "0123456789")
        r = c.sandboxes.read_file_range(s["id"], "/f", 2, 3)
        assert fake.seen[-1].headers["range"] == "bytes=2-4"
        assert isinstance(r, FileRange) and (r.data, r.offset, r.next, r.size) == (b"234", 2, 5, 10)
        tail = c.sandboxes.read_file_range(s["id"], "/f", 7)
        assert fake.seen[-1].headers["range"] == "bytes=7-" and tail.data == b"789"

    def test_a_range_answered_shorter_ends_where_content_range_says(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.file_read_max = 4
        fake.put_file_of(s["id"], "/f", "0123456789")
        r = client().sandboxes.read_file_range(s["id"], "/f", 0, 8)
        assert r.data == b"0123" and r.next == 4

    def test_416_past_the_end(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.put_file_of(s["id"], "/f", "0123")
        e = raises(lambda: client().sandboxes.read_file_range(s["id"], "/f", 4))
        assert e.status == 416 and e.code == "range_not_satisfiable"

    def test_read_large_file_in_ranges(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.file_read_max = 4
        data = bytes(i * 7 % 256 for i in range(23))
        fake.put_file_of(s["id"], "/big.bin", data)
        assert client().sandboxes.read_large_file(s["id"], "/big.bin") == data
        ranges = [r.headers["range"] for r in fake.requests_to("GET", r"/files$")]
        assert ranges == [f"bytes={o}-{o + 8388607}" for o in (0, 4, 8, 12, 16, 20)]

    def test_iter_file_ranges_with_an_unknown_size_reads_on_to_the_416(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.unknown_size = True
        fake.put_file_of(s["id"], "/f", "abcdefghij")
        parts: List[FileRange] = list(client().sandboxes.iter_file_ranges(s["id"], "/f", offset=1, chunk_size=4))
        assert [p.data for p in parts] == [b"bcde", b"fghi", b"j"]
        assert all(p.size is None for p in parts)
        assert len(fake.requests_to("GET", r"/files$")) == 4

    def test_read_large_file_of_an_empty_file(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.put_file_of(s["id"], "/e", b"")
        assert client().sandboxes.read_large_file(s["id"], "/e") == b""

    def test_write_file_raw_bytes_and_mode(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        data = bytes([0, 200, 13, 10, 0])
        w = client().sandboxes.write_file(s["id"], "/root/x/y.bin", data, mode=0o755)
        assert isinstance(w, WrittenFile) and (w.path, w.bytes) == ("/root/x/y.bin", 5)
        r = fake.seen[-1]
        assert r.method == "PUT" and r.headers["content-type"] == "application/octet-stream" and r.query["mode"] == "755"
        assert fake.files[s["id"]]["/root/x/y.bin"] == (data, "755")

    def test_write_a_str_as_utf8_and_a_bad_mode_is_refused(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        c.sandboxes.write_file(s["id"], "/t.txt", "héllo", mode="0644")
        assert fake.files[s["id"]]["/t.txt"] == ("héllo".encode(), "0644")
        n = len(fake.seen)
        for bad in ("rwx", "99", True):
            with pytest.raises(ValueError):
                c.sandboxes.write_file(s["id"], "/t.txt", "x", mode=bad)
        assert len(fake.seen) == n

    def test_a_file_over_the_limit_is_refused_before_sending(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        assert redu_sandbox.FILE_WRITE_MAX_BYTES == 12517376
        with pytest.raises(ValueError):
            c.sandboxes.write_file(s["id"], "/big", bytes(redu_sandbox.FILE_WRITE_MAX_BYTES + 1))
        assert not fake.seen
        assert c.sandboxes.write_file(s["id"], "/big", bytes(redu_sandbox.FILE_WRITE_MAX_BYTES)).bytes == redu_sandbox.FILE_WRITE_MAX_BYTES

    def test_a_file_call_on_a_paused_sandbox(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        c.sandboxes.pause(s["id"])
        assert raises(lambda: c.sandboxes.write_file(s["id"], "/a", "x")).code == "sandbox_not_running"


# -- background commands --------------------------------------------------------------------------------------------------


class TestCommands:
    def test_start_202_with_a_key_and_the_body_as_given(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client().sandboxes.start_command(s["id"], argv=["npm", "run", "build"], cwd="/app", timeout_ms=600000)
        assert isinstance(c, StartedCommand) and c.status == "running" and c.cmdline == "npm run build"
        assert c.attempts == 1 and c.idempotency_key.startswith("sdk-")
        r = fake.requests_to("POST", r"/commands$")[0]
        assert r.body == {"argv": ["npm", "run", "build"], "cwd": "/app", "timeout_ms": 600000}
        assert r.headers["idempotency-key"] == c.idempotency_key

    def test_argv_and_command_together_or_neither(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        with pytest.raises(ValueError):
            client().sandboxes.start_command(s["id"])
        with pytest.raises(ValueError):
            client().sandboxes.start_command(s["id"], "a", argv=["a"])
        with pytest.raises(TypeError):
            client().sandboxes.start_command(s["id"], argv="rm -rf x")
        assert not fake.seen

    def test_a_lost_answer_is_sent_again_with_the_same_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.inject(method="POST", path=re.compile(r"/commands$"), drop_after=True)
        c = client().sandboxes.start_command(s["id"], "sleep 100")
        assert c.attempts == 2 and fake.commands_started == 1
        assert len({r.headers["idempotency-key"] for r in fake.requests_to("POST", r"/commands$")}) == 1

    def test_a_202_pending_is_sent_again_with_the_same_key(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.start_plans.append(["pending", "start"])
        c = client().sandboxes.start_command(s["id"], "true")
        assert c.attempts == 2 and fake.commands_started == 1

    def test_sandbox_busy_new_key_once_then_ran_no(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        for i in range(16):
            c.sandboxes.start_command(s["id"], f"sleep {i}")
        e = raises(lambda: c.sandboxes.start_command(s["id"], "one more"))
        assert isinstance(e, RateLimitError) and e.code == "sandbox_busy" and e.ran == "no"
        keys = [r.headers["idempotency-key"] for r in fake.requests_to("POST", r"/commands$")[16:]]
        assert len(keys) == 2 and keys[0] != keys[1]

    def test_not_started_under_your_key_and_a_paused_sandbox(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.start_plans.append([{"answer": ANSWERS["SANDBOX_EXEC_NOT_STARTED"]}])
        e = raises(lambda: c.sandboxes.start_command(s["id"], "true", idempotency_key="mine-1"))
        assert e.code == "exec_not_started" and e.ran == "no" and e.idempotency_key == "mine-1"
        c.sandboxes.pause(s["id"])
        assert raises(lambda: c.sandboxes.start_command(s["id"], "true")).code == "sandbox_not_running"

    def test_get_command_offsets_and_fields(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.command_scripts.append([{"stdout": "hello\n", "stderr": "warn\n"}, {"stdout": "bye\n", "exit": 3}])
        cmd = c.sandboxes.start_command(s["id"], "x")
        o1 = c.sandboxes.get_command(s["id"], cmd.id, wait_ms=1000)
        assert fake.seen[-1].query["wait_ms"] == "1000"
        assert isinstance(o1, CommandOutput) and (o1.stdout, o1.stderr, o1.stdout_next) == ("hello\n", "warn\n", 6)
        assert o1.command.status == "running" and o1.command.pid == 4242
        o2 = c.sandboxes.get_command(s["id"], cmd.id, stdout_offset=o1.stdout_next, stderr_offset=o1.stderr_next)
        assert fake.seen[-1].query["stdout_offset"] == "6"
        assert (o2.stdout, o2.stderr) == ("bye\n", "")
        assert o2.command.status == "exited" and o2.command.exit_code == 3 and o2.command.stdout_bytes == 10
        assert o2.command.duration_ms == 1234.5 and isinstance(o2.command.duration_ms, float)

    def test_list_and_command_not_found(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        a = c.sandboxes.start_command(s["id"], "a")
        b = c.sandboxes.start_command(s["id"], "b")
        listed = c.sandboxes.list_commands(s["id"])
        assert [x.id for x in listed] == [a.id, b.id] and all(isinstance(x, Command) for x in listed)
        e = raises(lambda: c.sandboxes.get_command(s["id"], "6d0f2c1e-0000-4000-8000-000000000000"))
        assert isinstance(e, NotFoundError) and e.code == "command_not_found"

    def test_stop_with_term_by_default_or_kill(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        a = c.sandboxes.start_command(s["id"], "sleep 1000")
        stopped = c.sandboxes.stop_command(s["id"], a.id)
        assert fake.seen[-1].query["signal"] == "TERM" and stopped.status == "exited" and stopped.signal == 15
        b = c.sandboxes.start_command(s["id"], "sleep 1000")
        assert c.sandboxes.stop_command(s["id"], b.id, "KILL").signal == 9
        with pytest.raises(ValueError):
            c.sandboxes.stop_command(s["id"], b.id, "STOP")

    def test_follow_yields_output_as_it_comes_until_the_end(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.command_scripts.append([{"stdout": "a"}, {}, {"stdout": "b", "stderr": "e"}, {"stdout": "c", "exit": 0}])
        cmd = c.sandboxes.start_command(s["id"], "x")
        seen = list(c.sandboxes.follow_command(s["id"], cmd.id))
        assert [o.stdout for o in seen] == ["a", "b", "c"] and seen[-1].command.status == "exited"
        reads = fake.requests_to("GET", r"/commands/[^/]+$")
        assert len(reads) == 4 and reads[0].query["wait_ms"] == "20000" and reads[3].query["stdout_offset"] == "2"

    def test_follow_reads_on_while_more_is_ready(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.max_output_bytes = 3
        fake.command_scripts.append([{"stdout": "0123456789", "exit": 0}])
        cmd = c.sandboxes.start_command(s["id"], "x")
        end = c.sandboxes.wait_for_command(s["id"], cmd.id)
        assert end.stdout == "0123456789" and end.command.exit_code == 0
        assert len(fake.requests_to("GET", r"/commands/[^/]+$")) == 4

    def test_wait_counts_lost_output(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.keep_bytes = 4
        fake.command_scripts.append([{"stdout": "abcdefgh", "stderr": "xy", "exit": 1}])
        cmd = c.sandboxes.start_command(s["id"], "x")
        end = c.sandboxes.wait_for_command(s["id"], cmd.id)
        assert (end.stdout, end.stdout_lost, end.stderr, end.stderr_lost) == ("efgh", 4, "xy", 0)
        assert end.command.exit_code == 1

    def test_a_lost_command(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.command_scripts.append([{"stdout": "x", "lost": "ConnectionError: the sandbox went away"}])
        cmd = c.sandboxes.start_command(s["id"], "x")
        end = c.sandboxes.wait_for_command(s["id"], cmd.id)
        assert end.command.status == "lost" and "went away" in (end.command.error or "")

    def test_follow_timeout_is_wait_timeout_with_the_offsets(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.command_scripts.append([{"stdout": "a"}] + [{}] * 8 + [{"exit": 0}])
        cmd = c.sandboxes.start_command(s["id"], "x")
        with pytest.raises(WaitTimeoutError) as info:
            c.sandboxes.wait_for_command(s["id"], cmd.id, timeout=0)
        assert info.value.details == {"stdout_offset": 1, "stderr_offset": 0}
        assert fake.seen[-1].query["wait_ms"] == "0"
        with pytest.raises(WaitTimeoutError):
            list(c.sandboxes.follow_command(s["id"], cmd.id, stdout_offset=1, timeout=0))

    def test_a_dropped_read_is_read_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        cmd = c.sandboxes.start_command(s["id"], "x")
        fake.inject(method="GET", path=re.compile(r"/commands/"), drop=True)
        assert c.sandboxes.get_command(s["id"], cmd.id).command.id == cmd.id

    def test_follow_timeout_bounds_each_read_to_the_time_left(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        # a quiet command that runs on past the follow's time (the fake answers each read at once)
        fake.command_scripts.append([{}] * 2000 + [{"exit": 0}])
        cmd = c.sandboxes.start_command(s["id"], "x")
        with pytest.raises(WaitTimeoutError):
            c.sandboxes.wait_for_command(s["id"], cmd.id, timeout=0.05)
        with pytest.raises(WaitTimeoutError):
            list(c.sandboxes.follow_command(s["id"], cmd.id, timeout=0.05))
        waits = [int(r.query["wait_ms"]) for r in fake.requests_to("GET", r"/commands/[^/]+$")]
        assert waits and max(waits) <= 50, f"a read waited {max(waits)} ms with 50 ms left to follow"

    def test_a_busy_read_is_read_again_and_the_follow_goes_on(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        c = client()
        fake.command_scripts.append([{"stdout": "a"}, {"stdout": "b", "exit": 0}])
        cmd = c.sandboxes.start_command(s["id"], "x")
        busy = {"status": 429, "json": {"error": {
            "code": "sandbox_busy", "message": "Too many of your commands are running or being waited on at once.",
            "hint": "Retry in a moment, or wait on fewer commands at once (wait_ms).",
        }}}
        fake.inject(method="GET", path=re.compile(r"/commands/[^/]+$"), respond=busy)
        end = c.sandboxes.wait_for_command(s["id"], cmd.id)
        assert end.stdout == "ab" and end.command.exit_code == 0
        fake.command_scripts.append([{"stdout": "c"}, {"stdout": "d", "exit": 0}])
        cmd = c.sandboxes.start_command(s["id"], "y")
        fake.inject(method="GET", path=re.compile(r"/commands/[^/]+$"), respond=busy)
        assert "".join(o.stdout for o in c.sandboxes.follow_command(s["id"], cmd.id)) == "cd"
