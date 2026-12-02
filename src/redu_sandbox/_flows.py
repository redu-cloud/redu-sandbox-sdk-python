"""Every /v1/sandboxes route, answered as the redu API answers it (the routes as of 19 Nov 2026; snapshots, fork,
egress rules and the connection log as of 20 Nov 2026; create's size and network_id, resize and the audit log as of
21 Nov 2026; a running sandbox's egress change and volumes at create as of the later API of 21 Nov 2026; a sandbox's
lifecycle, the account's limits, ended sandboxes, templates built from container images, secrets bound to hosts, SSH
and the terminal over the platform's websocket as of 27 Nov 2026; a sandbox with no end, and the account's free
sandbox with its own lifetime, as of 1 Dec 2026), written once as flows (generators: see _http.py) that the sync and
the async client both drive. An account that sandboxes are not open to gets 403 sandboxes_not_available on every
route.
"""

from __future__ import annotations

import enum
import math
import re
import time
import uuid
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, TypeVar, Union
from urllib.parse import quote

from ._http import Answer, Flow, Options, Sleep, is_no_answer, request
from .errors import ReduError, Ran, make_error
from .types import (
    AuditEvent, AuditLogPage, Command, CommandEnd, CommandOutput, EgressChanged, EgressEvent, EgressLogPage, EgressPolicy,
    ExecResult, VolumeInput,
    ExtendedSandbox, FileRange, PendingRequest, PendingTerminal, PublicName, RequestKind, RequestState, ResizedSandbox,
    Sandbox, SandboxStateAction, SandboxStateResult, Snapshot, StartedCommand, Template, Terminal, TerminalClosed,
    WrittenFile, EndedSandbox, EndedSandboxPage, LifecycleChanged, RegistryAuth, SandboxLifecycle, SandboxLimits,
    SandboxSecrets, SandboxSsh, SecretInput, SshSession, TemplateBuild, TemplateBuildCancel, TerminalSession,
)

T = TypeVar("T")

#: The codes the sandbox routes answer a failure of their own with
#: (the terminal's included), and the bind layer's refusals of a name. A 5xx
#: with one of these is redu's answer about the request. A 5xx without one (a proxy's page, a gateway timeout) says
#: nothing about it.
SANDBOX_ANSWER_CODES = frozenset({
    "sandboxes_not_available", "sandbox_not_found", "template_not_found", "template_unavailable", "sandbox_not_running",
    "sandbox_deleting", "quota_exceeded", "sandbox_busy", "invalid_request", "sandboxes_unavailable", "exec_outcome_unknown",
    "exec_not_started", "exec_result_lost", "sandbox_not_public", "address_quota_exceeded", "sandbox_ending", "name_in_use",
    "sandbox_request_failed", "DOMAIN_TAKEN", "DOMAIN_UNVERIFIED", "TARGET_NOT_ALLOWED", "domain_check_failed",
    "terminal_download_failed", "terminal_checksum_mismatch", "terminal_port_in_use", "terminal_unsupported",
    "terminal_not_started", "terminal_busy",
    # pause, suspend, resume, extend, files and background commands
    "sandbox_suspended", "sandbox_cannot_suspend", "sandbox_resume_unavailable", "sandbox_state_busy", "max_spend_reached",
    "file_not_found", "file_too_large", "range_not_satisfiable", "command_not_found",
    # snapshots and fork. Four of them are 503s: without them
    # here, a 503 snapshot_outcome_unknown read at a request's end would be taken for no answer and read again
    "snapshot_not_found", "snapshot_limit_reached", "sandbox_busy_for_snapshot", "snapshot_not_possible", "snapshot_not_taken",
    "snapshot_outcome_unknown", "snapshot_unavailable", "snapshot_server_unavailable", "snapshot_deleting", "snapshot_in_progress",
    "fork_not_now", "fork_unsupported", "fork_no_room",
    # create's size and network_id, resize, and the logs.
    # Four of them are 502s: without them here, a 502 resize_failed at a resize's end would be read again as a lost
    # answer until wait_timeout, and a 502 event_log_unreadable read again three times
    "resize_not_available", "resize_out_of_range", "resize_refused", "resize_failed", "resize_incomplete",
    "resize_outcome_unknown", "resize_limit_reached", "resize_busy", "size_unsupported", "network_not_found",
    "network_unusable", "security_group_quota_exceeded", "event_log_unreadable", "too_many_log_reads",
    # a change of egress rules and volumes at create. Two of them are 502s: without them here, a 502
    # egress_change_outcome_unknown or volume_attach_failed at a request's end would be read again as a lost answer
    # until wait_timeout
    "egress_change_unavailable", "egress_change_unsupported", "egress_not_filtered", "sandbox_changing",
    "egress_change_busy", "egress_rules_refused", "egress_change_outcome_unknown", "volume_not_found", "volume_in_use",
    "volume_not_available", "volume_unsupported", "too_many_volumes", "volumes_unavailable", "volume_attach_failed",
    "sandbox_has_volumes",
    # a sandbox's lifecycle and the account's limits.
    # idle_pause_outcome_unknown is a 502 and usage_not_current a 503: without them here they would be read again as a
    # lost answer
    "lifecycle_busy", "idle_pause_not_changeable", "idle_pause_change_unsupported", "idle_pause_outcome_unknown",
    "max_spend_below_spend", "usage_not_current", "spend_cap_reached",
    # templates built from container images
    "template_build_in_progress", "template_build_not_found", "template_build_rate_limited", "template_build_refused",
    "template_builds_unavailable", "template_in_use", "template_limit_reached", "template_name_taken",
    # secrets bound to hosts: two of them are 502s
    "secrets_change_busy", "secrets_unavailable", "secrets_unsupported", "secrets_refused", "secrets_need_egress_filtering",
    "secrets_failed", "secrets_outcome_unknown",
    # SSH and the terminals through the platform: three of them are 502s
    "ssh_keys_busy", "ssh_unavailable", "ssh_unsupported", "ssh_keys_revoked", "ssh_key_refused", "ssh_failed",
    "ssh_outcome_unknown", "denied_by_sandbox_rules", "terminal_unavailable", "sessions_not_closable",
    "command_stop_unconfirmed",
    # a sandbox with no end and the account's free sandbox (1 Dec 2026): nine codes. no_end_unavailable is a 503:
    # without it here, a create or an extend that ended with it would be read again as a lost answer until wait_timeout
    "no_end_needs_card", "no_end_unavailable", "free_sandbox_options", "free_sandbox_mcp_only", "free_sandbox_exists",
    "free_sandbox_creating", "free_sandbox_hours_used", "free_sandbox_size", "free_sandbox_unavailable",
})

#: How long each kind of request can run at most, in seconds, as the API limits it
#: (create 40m, delete 30m, a name's add NAME_ADD_TIMEOUT_MIN = 20m, a name's removal 15m, a terminal's open
#: NAME_ADD_TIMEOUT_MIN + 10 = 30m and its close 15m: one id for both, so the longer). Waiting longer cannot help.
REQUEST_LIMIT_S: Mapping[str, float] = {
    "create": 40 * 60.0,
    "delete": 30 * 60.0,
    "add_public_name": 20 * 60.0,
    "remove_public_name": 15 * 60.0,
    "terminal": 30 * 60.0,
    # an extend: 10m
    "extend": 10 * 60.0,
    # a pause 10m, a suspend or a resume 35m: one id per sandbox for all three, so the longer
    "state": 35 * 60.0,
    # a fork 45m, a snapshot's take 40m, a snapshot's delete 30m
    "fork": 45 * 60.0,
    "take_snapshot": 40 * 60.0,
    "delete_snapshot": 30 * 60.0,
    # a resize: 20m
    "resize": 20 * 60.0,
    # a change of egress rules: 15m
    "change_egress": 15 * 60.0,
    # a lifecycle change 25m, a change of secrets 55m, a template build's start 12m, a template's delete 10m; a change
    # of SSH keys 55m, a removal of every key 170m (one kind for both)
    "lifecycle": 25 * 60.0,
    "secrets": 55 * 60.0,
    "ssh_keys": 170 * 60.0,
    "template_build": 12 * 60.0,
    "delete_template": 10 * 60.0,
}

#: The shortest timeout of a read of a request (GET /v1/sandboxes/requests/{workflow_id}), in seconds, whatever the
#: client's timeout says: redu holds that read up to 10 s while the request runs,
#: never longer than its routes' own wait (about 40 s), so a read is never cut while redu
#: still holds it.
REQUEST_READ_MIN_TIMEOUT_S = 60.0

#: The most connection events one read of the log answers.
EGRESS_LOG_MAX_LIMIT = 500
#: The most records one read of the audit log answers.
AUDIT_LOG_MAX_LIMIT = 500

#: The most one file read answers with: 8 MiB (a longer file is read in ranges).
FILE_READ_MAX_BYTES = 8 * 1024 * 1024
#: The largest file write_file sends: 12 MiB less 64 KiB (12517376 bytes), as the API takes it.
FILE_WRITE_MAX_BYTES = 12 * 1024 * 1024 - 64 * 1024
#: The longest wait_ms get_command takes: 20 s.
COMMAND_WAIT_MAX_MS = 20_000

#: The most volumes a create attaches: the server refuses more (400 validation_error).
SANDBOX_VOLUMES_MAX = 2

#: The memory sizes a create or a template build may ask, in MiB: 1024 is the smallest.
SANDBOX_MEMORY_MB: Tuple[int, ...] = (1024, 2048, 4096, 8192)

#: The most ended sandboxes one page answers; 50 when no limit is asked.
ENDED_PAGE_MAX_LIMIT = 100

#: How many times a session through the platform (open_ssh, a websocket terminal) is asked for in all when redu answers
#: 202: its token is good for a minute and opens one session, so redu keeps none for later and says to open it again.
SESSION_OPEN_ATTEMPTS = 3


class _Unset(enum.Enum):
    """A field left out, where None means something of its own (set_lifecycle's max_spend: None removes the cap)."""

    UNSET = "UNSET"


_UNSET = _Unset.UNSET

_SIGNALS = frozenset({"TERM", "KILL", "INT", "HUP", "QUIT", "USR1", "USR2"})

#: The codes of a command's run that say it ran nothing and that stay its key's answer.
_RAN_NOTHING_KEY_BOUND = frozenset({"exec_not_started", "sandbox_busy"})
#: Codes that only a command's own run answers with (the sandbox service's own refusals), never the route.
_RUN_OUTCOME_RAN_NOTHING = frozenset({"exec_not_started", "sandbox_busy", "sandbox_not_running"})


def request_kind_of(workflow_id: str) -> Optional[RequestKind]:
    """What a request is, from its workflow id (the shapes the API gives them)."""
    i = workflow_id.lower()
    if i.startswith("sandbox-create-"):
        return "create"
    if i.startswith("sandbox-delete-"):
        return "delete"
    if i.startswith("sandbox-dns-add-"):
        return "add_public_name"
    if i.startswith("sandbox-dns-remove-"):
        return "remove_public_name"
    if i.startswith("sandbox-terminal-"):
        return "terminal"
    if i.startswith("sandbox-extend-"):
        return "extend"
    if i.startswith("sandbox-state-"):
        return "state"
    if i.startswith("sandbox-fork-"):
        return "fork"
    if i.startswith("sandbox-resize-"):
        return "resize"
    if i.startswith("sandbox-egress-rules-"):
        return "change_egress"
    if i.startswith("sandbox-lifecycle-"):
        return "lifecycle"
    if i.startswith("sandbox-secrets-"):
        return "secrets"
    if i.startswith("sandbox-ssh-keys-") or i.startswith("sandbox-ssh-revoke-"):
        return "ssh_keys"
    # a build's start only: its read (sandbox-template-build-get-...) and its delete are not requests read there
    if re.fullmatch(r"sandbox-template-build-[0-9a-f-]{36}", i):
        return "template_build"
    if re.fullmatch(r"sandbox-template-delete-[0-9a-f-]{36}-[0-9a-f-]{36}", i):
        return "delete_template"
    # A take is sandbox-snapshot-<sandbox id> and a delete sandbox-snapshot-delete-<snapshot id>-<uuid>: they share a
    # prefix, so they are told apart by their whole shapes, as the API does.
    if re.fullmatch(r"sandbox-snapshot-delete-[0-9a-f-]{36}-[0-9a-f-]{36}", i):
        return "delete_snapshot"
    if re.fullmatch(r"sandbox-snapshot-[0-9a-f-]{36}", i):
        return "take_snapshot"
    return None


def is_pending(body: Any) -> bool:
    """A 202 of redu's: no answer within its wait. A sandbox carries an id, and a command's result an exit code."""
    return (
        isinstance(body, dict) and body.get("status") == "pending" and isinstance(body.get("workflow_id"), str)
        and "id" not in body and "exit_code" not in body
    )


def _is_busy_read(e: ReduError) -> bool:
    """A read refused 429 sandbox_busy: too many of the account's commands are running or being waited on at once (a
    read with wait_ms counts as one), and redu's hint is to retry in a moment. A
    read changes nothing, so it is read again, as an answer that never came is."""
    return e.status == 429 and e.code == "sandbox_busy"


def _is_log_reads_busy(e: ReduError) -> bool:
    """A log read refused 429 too_many_log_reads: at most 2 reads of the account's logs run at once, connection logs and
    audit logs together. Nothing started, so it is read again after its Retry-After (5 s)."""
    return e.status == 429 and e.code == "too_many_log_reads"


def _is_command(v: Any) -> bool:
    return isinstance(v, dict) and isinstance(v.get("id"), str) and isinstance(v.get("status"), str)


def new_key() -> str:
    return f"sdk-{uuid.uuid4()}"


def _seg(v: Any, what: str) -> str:
    if not isinstance(v, str) or not v:
        raise ValueError(f"{what} must be a non-empty string.")
    return quote(v, safe="")


def _unexpected(a: Answer, method: str, path: str, what: str) -> ReduError:
    return make_error(
        status=a.status, code="unexpected_answer", method=method, path=path, details=a.body,
        message=f"redu answered HTTP {a.status} to {what} with a body this client does not recognise.",
    )


def _command_body(
    method: str, command: Optional[str], argv: Optional[Sequence[str]], env: Optional[Mapping[str, str]],
    cwd: Optional[str], stdin: Optional[str], timeout_ms: Optional[int],
) -> Dict[str, Any]:
    """The body of exec and start_command: exactly one of argv and command, and only the options given."""
    if (argv is None) == (command is None):
        raise ValueError("Give exactly one of command (a shell command line) and argv (a program and its arguments).")
    if isinstance(argv, (str, bytes)):
        # A str is a Sequence[str] too: list("rm -rf x") would run the program "r" with one argument per character.
        raise TypeError(f"argv is a list of strings (a program and its arguments); give a command line as command ({method}).")
    body: Dict[str, Any] = {"argv": list(argv)} if argv is not None else {"command": command}
    if env is not None:
        body["env"] = dict(env)
    if cwd is not None:
        body["cwd"] = cwd
    if stdin is not None:
        body["stdin"] = stdin
    if timeout_ms is not None:
        body["timeout_ms"] = timeout_ms
    return body


def _file_path(path: Any) -> str:
    """A path in the sandbox, as the files routes take it: absolute, at most 4096 characters, no NUL; URL-encoded."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("path must be an absolute path, starting with /.")
    if len(path) > 4096:
        raise ValueError("path must be at most 4096 characters.")
    if "\0" in path:
        raise ValueError("path must not contain a NUL character.")
    return quote(path, safe="")


def _whole(v: Any, what: str, least: int) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < least:
        raise ValueError(f"{what} must be a whole number of {least} or more.")
    return v


_CONTENT_RANGE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.I)


def _content_range(v: Optional[str]) -> Optional[Tuple[int, int, Optional[int]]]:
    """Content-Range: bytes <first>-<last>/<size or *>."""
    m = _CONTENT_RANGE.match(v.strip()) if v else None
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), None if m.group(3) == "*" else int(m.group(3))


def next_offset(part: FileRange, offset: int) -> Optional[int]:
    """Where the part after this one starts, or None when the file has been read to its end."""
    if part.next <= offset:
        return None
    if part.size is not None and part.next >= part.size:
        return None
    return part.next


class Follower:
    """The state of following a background command: the offsets to read from, and when to stop."""

    def __init__(self, stdout_offset: int, stderr_offset: int, wait_ms: int, timeout: Optional[float], path: str) -> None:
        self.stdout_offset = _whole(stdout_offset, "stdout_offset", 0)
        self.stderr_offset = _whole(stderr_offset, "stderr_offset", 0)
        self.wait_ms = min(_whole(wait_ms, "wait_ms", 0), COMMAND_WAIT_MAX_MS)
        self.timeout = timeout
        self.deadline = time.monotonic() + timeout if timeout is not None else None
        self.path = path
        self._done = False
        self._ready = False

    def wait(self) -> int:
        """The wait_ms of the next read: never past the follow's own end, so none once its time is up."""
        if self.deadline is None:
            return self.wait_ms
        left = max(0, math.ceil((self.deadline - time.monotonic()) * 1000))
        return min(self.wait_ms, left)

    def take(self, o: CommandOutput) -> bool:
        """Read one answer; True when it is worth handing on (it carries output, or the command has ended)."""
        running = o.command.status == "running"
        self._ready = o.stdout_more or o.stderr_more
        self._done = not running and not self._ready
        self.stdout_offset = max(self.stdout_offset, o.stdout_next)
        self.stderr_offset = max(self.stderr_offset, o.stderr_next)
        return bool(o.stdout or o.stderr or o.stdout_lost or o.stderr_lost or not running)

    def finished(self) -> bool:
        """True once all is read. Raises wait_timeout when the follow's own time is up while it runs."""
        if self._done:
            return True
        if not self._ready and self.deadline is not None and time.monotonic() >= self.deadline:
            raise make_error(
                status=200, code="wait_timeout", method="GET", path=self.path,
                message=f"The command was still running after {round(self.timeout or 0)} s of following it.",
                hint=f"It runs on. Follow it again from stdout_offset {self.stdout_offset} and stderr_offset "
                f"{self.stderr_offset}, or stop it with stop_command.",
                details={"stdout_offset": self.stdout_offset, "stderr_offset": self.stderr_offset},
            )
        return False


def _is_egress_changed(v: Any) -> bool:
    """A change of egress rules' answer: the sandbox's id and its rules as every read shows them."""
    return isinstance(v, dict) and isinstance(v.get("id"), str) and isinstance(v.get("egress"), dict)


def _is_snapshot(v: Any) -> bool:
    """A snapshot carries the sandbox it was taken of; a sandbox never does."""
    return isinstance(v, dict) and isinstance(v.get("id"), str) and isinstance(v.get("sandbox_id"), str)


def _egress_body(egress: Union[EgressPolicy, Mapping[str, Any]]) -> Dict[str, Any]:
    """A create's ``egress`` as the API takes it: an EgressPolicy, or a dict as the API takes it (sent as it is). The
    server checks the rules and answers 400 validation_error with its reason."""
    if isinstance(egress, EgressPolicy):
        return egress.to_dict()
    if isinstance(egress, Mapping):
        return dict(egress)
    raise TypeError("egress must be an EgressPolicy, or a dict with default_action and rules.")


def _volumes_body(volumes: Sequence[Union[VolumeInput, Mapping[str, Any]]]) -> List[Dict[str, Any]]:
    """A create's ``volumes`` as the API takes it: each a VolumeInput, or a dict as the API takes it (sent as it is).
    The server checks them and answers 400 validation_error with its reason."""
    if isinstance(volumes, (str, bytes, Mapping, VolumeInput)):
        raise TypeError("volumes is a list, such as [VolumeInput(id=...)], not a single volume.")
    out: List[Dict[str, Any]] = []
    for v in volumes:
        if isinstance(v, VolumeInput):
            out.append(v.to_dict())
        elif isinstance(v, Mapping):
            out.append(dict(v))
        else:
            raise TypeError("Each volume is a VolumeInput, or a dict with id and, if you like, mount_path and format.")
    return out


#: What create's ``secrets`` and set_secrets take: SecretInput, or dicts as the API takes them ({"name", "value", "hosts"}).
SecretsInput = Sequence[Union[SecretInput, Mapping[str, Any]]]

#: A secret's name that may be shown in a refusal: an env variable name's shape, so that a value given as a name is never
#: repeated.
_NAME_SHAPE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def _secrets_body(secrets: Any, what: str) -> List[Dict[str, Any]]:
    """A list of secrets as a body takes it: each one's name, value and hosts only. A refusal (TypeError) names the
    secret by its place, and by its name when it has the shape of one, never by its value."""
    if isinstance(secrets, (str, bytes, Mapping, SecretInput)) or not isinstance(secrets, Sequence):
        raise TypeError(f"{what} is a list, such as [SecretInput(name, value, hosts)], not a single secret.")
    out: List[Dict[str, Any]] = []
    for i, x in enumerate(secrets):
        name: Any
        value: Any
        hosts: Any
        if isinstance(x, SecretInput):
            name, value, hosts = x.name, x.value, x.hosts
        elif isinstance(x, Mapping):
            name, value, hosts = x.get("name"), x.get("value"), x.get("hosts")
        else:
            raise TypeError(f"{what}[{i}] must be a SecretInput, or a dict with name, value and hosts.")
        at = f"{what}[{i}]" + (f" ({name})" if isinstance(name, str) and _NAME_SHAPE.fullmatch(name) else "")
        if not isinstance(name, str) or not isinstance(value, str):
            raise TypeError(f"{at}: name and value must be strings.")
        if isinstance(hosts, (str, bytes)) or not isinstance(hosts, Sequence) or not all(isinstance(h, str) for h in hosts):
            raise TypeError(f"{at}: hosts is a list of host names, such as [\"api.example.com\"].")
        out.append({"name": name, "value": value, "hosts": list(hosts)})
    return out


def _registry_auth_body(auth: Any) -> Dict[str, Any]:
    """build_template's registry_auth as the API takes it. A refusal (TypeError) never repeats what was given."""
    username: Any = None
    password: Any = None
    if isinstance(auth, RegistryAuth):
        username, password = auth.username, auth.password
    elif isinstance(auth, Mapping):
        username, password = auth.get("username"), auth.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        raise TypeError("registry_auth must be a RegistryAuth, or a dict with username and password, both strings.")
    return {"username": username, "password": password}


def _is_lifecycle(v: Any) -> bool:
    """A sandbox's lifecycle: its id, and idle_pause_changeable as every lifecycle answer has it."""
    return isinstance(v, dict) and isinstance(v.get("id"), str) and isinstance(v.get("idle_pause_changeable"), bool)


def _is_secrets(v: Any) -> bool:
    return isinstance(v, dict) and isinstance(v.get("id"), str) and isinstance(v.get("secrets"), list)


def _is_ssh(v: Any) -> bool:
    return isinstance(v, dict) and isinstance(v.get("id"), str) and isinstance(v.get("keys"), list)


def _is_build(v: Any) -> bool:
    return (isinstance(v, dict) and isinstance(v.get("id"), str) and isinstance(v.get("image"), str)
            and isinstance(v.get("status"), str))


def _is_session(v: Any) -> bool:
    """A session through the platform's websocket carries its one-time token."""
    return (isinstance(v, dict) and v.get("kind") == "websocket" and isinstance(v.get("url"), str)
            and isinstance(v.get("token"), str))


def _kinds(kind: Union[str, Sequence[str], None]) -> Optional[str]:
    """An audit log read's kinds, as the API takes them: one value, the kinds comma-separated."""
    if kind is None:
        return None
    kinds = [kind] if isinstance(kind, str) else list(kind)
    if not kinds or any(not isinstance(k, str) or not k for k in kinds):
        raise ValueError("kind must be a kind, or a list of kinds, each a non-empty string.")
    return ",".join(kinds)


class AuditFollower:
    """The state of reading a sandbox's audit log page after page (iter_audit_events): where to read from next, and
    when to stop. It ends at a page that says more: False, and never asks twice from the same place: a page whose
    next_since does not move past the one asked from ends it, and an event at or before that point is never handed on
    again."""

    def __init__(self, since: int, limit: Optional[int]) -> None:
        self.since = _whole(since, "since", 0)
        self.limit = _whole(limit, "limit", 1) if limit is not None else None
        self._done = False

    def take(self, page: AuditLogPage) -> List[AuditEvent]:
        asked = self.since
        out = [e for e in page.events if not isinstance(e.raw.get("seq"), int) or e.seq > asked]
        if not page.more or page.next_since <= asked:
            self._done = True
        else:
            self.since = page.next_since
        return out

    def finished(self) -> bool:
        return self._done


class EgressFollower:
    """The state of reading a sandbox's connection log page after page (iter_egress_events): where to read from next,
    and when to stop. The API says to ask again from next_since while more is True, so it ends at a page that says
    more: False (or, from an answer without more, at an empty page). It never asks twice from the same place: a page
    whose next_since does not move past the one asked from ends it, and an event at or before that point is never
    handed on again."""

    def __init__(self, since: int, limit: Optional[int]) -> None:
        self.since = _whole(since, "since", 0)
        self.limit = _whole(limit, "limit", 1) if limit is not None else None
        self._done = False

    def take(self, page: EgressLogPage) -> List[EgressEvent]:
        """The page's events to hand on, and where the next page starts (or that there is none)."""
        asked = self.since
        # every event of a page comes after `since` (the log's cursor starts there): one that does not was read already
        out = [e for e in page.events if not isinstance(e.raw.get("seq"), int) or e.seq > asked]
        if page.more is False or (page.more is None and not page.events) or page.next_since <= asked:
            self._done = True
        else:
            self.since = page.next_since
        return out

    def finished(self) -> bool:
        return self._done


def _key_header(key: Optional[str]) -> Dict[str, str]:
    if key is None:
        return {}
    if not isinstance(key, str) or not key:
        raise ValueError("idempotency_key must be a non-empty string.")
    return {"idempotency-key": key}


class Flows:
    def __init__(self, o: Options) -> None:
        self.o = o

    # -- reads -----------------------------------------------------------------------------------------------------

    def _read(self, path: str, what: str) -> Flow[Answer]:
        """A read (templates, list, get): its 202 has a workflow id GET /v1/sandboxes/requests does not read, and says
        "Ask again in a moment". So a 202 is asked again, and so is an answer that never came (a read changes nothing),
        up to three times in all. A log's read refused 429 too_many_log_reads is read again after its Retry-After."""
        attempts = 3
        last: Optional[ReduError] = None
        for i in range(attempts):
            if i > 0:
                after = last.retry_after_s if last is not None and _is_log_reads_busy(last) and last.retry_after_s else 0.0
                yield Sleep(max(self.o.poll_interval, after))
            try:
                a = yield from request(self.o, "GET", path)
            except ReduError as e:
                if is_no_answer(e, SANDBOX_ANSWER_CODES) or _is_busy_read(e) or _is_log_reads_busy(e):
                    last = e
                    continue
                raise
            if a.status == 202 and is_pending(a.body):
                last = make_error(
                    status=202, code="still_pending", method="GET", path=path, workflow_id=a.body["workflow_id"],
                    message=f"redu had no answer for {what} after {attempts} tries.",
                    hint="The sandbox service is slow right now. Try again in a minute.",
                )
                continue
            return a
        assert last is not None
        raise last

    def templates(self) -> Flow[List[Template]]:
        path = "/v1/sandboxes/templates"
        a = yield from self._read(path, "the templates")
        if a.status != 200 or not isinstance(a.body, dict) or not isinstance(a.body.get("templates"), list):
            raise _unexpected(a, "GET", path, "the templates")
        return [Template.from_dict(t) for t in a.body["templates"] if isinstance(t, dict)]

    def list(self) -> Flow[List[Sandbox]]:
        path = "/v1/sandboxes"
        a = yield from self._read(path, "the list of sandboxes")
        if a.status != 200 or not isinstance(a.body, dict) or not isinstance(a.body.get("sandboxes"), list):
            raise _unexpected(a, "GET", path, "the list")
        return [Sandbox.from_dict(s) for s in a.body["sandboxes"] if isinstance(s, dict) and isinstance(s.get("id"), str)]

    def get(self, sandbox_id: str) -> Flow[Sandbox]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}"
        a = yield from self._read(path, "the sandbox")
        if a.status != 200 or not isinstance(a.body, dict) or not isinstance(a.body.get("id"), str):
            raise _unexpected(a, "GET", path, "the sandbox")
        return Sandbox.from_dict(a.body)

    # -- create, delete ------------------------------------------------------------------------------------------------

    def create(
        self, template: Optional[str], *, snapshot: Optional[str], name: Optional[str], timeout_s: Optional[int],
        env: Optional[Mapping[str, str]], public: Optional[bool], max_spend: Optional[float],
        egress: Union[EgressPolicy, Mapping[str, Any], None], wait: bool, wait_timeout: Optional[float],
        idempotency_key: Optional[str], vcpus: Optional[int] = None, memory_mb: Optional[int] = None,
        disk_gb: Optional[int] = None, network_id: Optional[str] = None,
        volumes: Optional[Sequence[Union[VolumeInput, Mapping[str, Any]]]] = None,
        idle_pause_s: Optional[int] = None, secrets: Optional[SecretsInput] = None, free: Optional[bool] = None,
    ) -> Flow[Union[Sandbox, PendingRequest]]:
        # timeout_s goes as given: 0 asks for a sandbox with no end, and the longest finite one is the account's own
        # (GET /v1/sandboxes/limits max_lifetime_s) or the free sandbox's (free_sandbox.max_lifetime_s, 30 days, never
        # no end), so redu decides both
        # exactly one of template and snapshot (a create from a snapshot is recorded with its template)
        if (template is None) == (snapshot is None):
            raise ValueError("Give exactly one of template (a name or id from templates()) and snapshot (an id from list_snapshots()).")
        if template is not None and (not isinstance(template, str) or not template):
            raise ValueError("template must be a template's name or id (see templates()).")
        if snapshot is not None and (not isinstance(snapshot, str) or not snapshot):
            raise ValueError("snapshot must be a snapshot's id (see list_snapshots()).")
        # a create's other combinations: a snapshot's size is its own, and public and network_id exclude each other
        if snapshot is not None and (vcpus is not None or memory_mb is not None or disk_gb is not None):
            raise ValueError("A sandbox made from a snapshot has the snapshot's size: leave out vcpus, memory_mb and disk_gb.")
        if public is True and network_id is not None:
            raise ValueError("Give public or network_id, not both: public puts the sandbox on your default network.")
        if snapshot is not None and volumes is not None:
            raise ValueError("A sandbox made from a snapshot cannot be given volumes at its create: create it from a template.")
        body: Dict[str, Any] = {"template": template} if template is not None else {"snapshot": snapshot}
        if name is not None:
            body["name"] = name
        if timeout_s is not None:
            body["timeout_s"] = timeout_s
        if env is not None:
            body["env"] = dict(env)
        if public is not None:
            body["public"] = public
        if max_spend is not None:
            body["max_spend"] = max_spend
        if egress is not None:
            body["egress"] = _egress_body(egress)
        if vcpus is not None:
            body["vcpus"] = vcpus
        if memory_mb is not None:
            body["memory_mb"] = memory_mb
        if disk_gb is not None:
            body["disk_gb"] = disk_gb
        if network_id is not None:
            body["network_id"] = network_id
        if volumes is not None:
            body["volumes"] = _volumes_body(volumes)
        if idle_pause_s is not None:
            body["idle_pause_s"] = idle_pause_s
        if secrets is not None:
            body["secrets"] = _secrets_body(secrets, "secrets")
        # the account's free sandbox: sent only when given, as true or false
        if free is not None:
            body["free"] = free
        path = "/v1/sandboxes"
        a = yield from request(self.o, "POST", path, body, _key_header(idempotency_key))
        if a.status == 201 and isinstance(a.body, dict) and isinstance(a.body.get("id"), str):
            return Sandbox.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if s.sandbox is not None:
                return s.sandbox
        raise _unexpected(a, "POST", path, "the create")

    def delete(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float]) -> Flow[Optional[PendingRequest]]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}"
        # No body: the API refuses any field.
        a = yield from request(self.o, "DELETE", path)
        if a.status == 204:
            return None
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            return None
        raise _unexpected(a, "DELETE", path, "the delete")

    # -- exec ------------------------------------------------------------------------------------------------------

    def exec(
        self, sandbox_id: str, *, command: Optional[str], argv: Optional[Sequence[str]], env: Optional[Mapping[str, str]],
        cwd: Optional[str], stdin: Optional[str], timeout_ms: Optional[int], idempotency_key: Optional[str],
        max_attempts: int,
    ) -> Flow[ExecResult]:
        """One command, with the answers' own rules for what happens next:

        - 202 (no result after about 40 s), a lost connection, a proxy's error page, or a 2xx whose body is not JSON:
          sent again with the SAME key, which never runs the command twice and answers from its first run;
        - 502 exec_outcome_unknown: sent once more with the same key; a second one is how the run ended (ran "unknown");
        - 502 exec_result_lost: raised, ran "yes";
        - 503 exec_not_started and 429 sandbox_busy: nothing ran, and the key keeps that answer for about a day, so the
          client tries once more under a NEW key when the key is its own, and otherwise raises (ran "no");
        - any other refusal: raised, ran "no", or "unknown" when an earlier request of this call may have started it.
        """
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/exec"
        body = _command_body("exec", command, argv, env, cwd, stdin, timeout_ms)

        def accept(a: Answer) -> Optional[Dict[str, Any]]:
            return a.body if a.status == 200 and isinstance(a.body, dict) and "exit_code" in a.body else None

        value, key, attempt = yield from self._keyed(path, body, idempotency_key, max_attempts, "the command", "exec", accept)
        return ExecResult.from_dict(value, key, attempt)

    def _keyed(
        self, path: str, body: Dict[str, Any], idempotency_key: Optional[str], max_attempts: int, what: str, method: str,
        accept: Callable[[Answer], Optional[T]],
    ) -> Flow[Tuple[T, str, int]]:
        """The rules every command start follows (exec, start_command): see exec. Returns what ``accept`` read from the
        successful answer, the key it ran under, and how many requests it took."""
        own_key = idempotency_key is not None
        key = idempotency_key if idempotency_key is not None else new_key()
        _key_header(key)
        attempts_allowed = max(1, int(max_attempts))
        # An earlier request under this key may have started the command (its answer was lost, or was a 202).
        may_have_started = False
        outcome_unknown_seen = False
        renewed = False
        last: Optional[ReduError] = None

        def fail(e: ReduError, ran: Ran) -> ReduError:
            return e.with_context(ran=ran, idempotency_key=key)

        for attempt in range(1, attempts_allowed + 1):
            try:
                a = yield from request(self.o, "POST", path, body, {"idempotency-key": key})
            except ReduError as e:
                # A 2xx whose body is not JSON got through, so the command may have run: the same as a lost answer.
                got_through = 200 <= e.status < 300
                if is_no_answer(e, SANDBOX_ANSWER_CODES) or got_through:
                    may_have_started = True
                    last = fail(e, "unknown")
                    if attempt < attempts_allowed:
                        yield Sleep(self.o.poll_interval)
                    continue
                if e.code == "exec_outcome_unknown":
                    # A run can end this way, and the route can also lose sight of a run that goes on: one repeat with
                    # the key tells the two apart.
                    last = fail(e, "unknown")
                    if outcome_unknown_seen:
                        raise last from e
                    outcome_unknown_seen = True
                    may_have_started = True
                    continue
                if e.code == "exec_result_lost":
                    raise fail(e, "yes") from e
                if e.code in _RAN_NOTHING_KEY_BOUND:
                    # The key's own run ran nothing, and keeps this answer about a day.
                    if not own_key and not renewed and attempt < attempts_allowed:
                        renewed = True
                        last = fail(e, "no")
                        key = new_key()
                        may_have_started = False
                        outcome_unknown_seen = False
                        yield Sleep(self.o.poll_interval)
                        continue
                    raise fail(e, "no") from e
                # A refusal. After a request whose answer was lost, only a run's own outcome says nothing ran; a
                # refusal from before the run (404 once the sandbox is deleted, a gate) says nothing about that run.
                ran: Ran = "unknown" if may_have_started and e.code not in _RUN_OUTCOME_RAN_NOTHING else "no"
                raise fail(e, ran) from e
            value = accept(a)
            if value is not None:
                return value, key, attempt
            if a.status == 202 and is_pending(a.body):
                # Sent within 30 s of its request or never, and one already sent may still start
                # later: asking again with the key answers from that run once it has a result.
                may_have_started = True
                last = make_error(
                    status=202, code="still_pending", method="POST", path=path, workflow_id=a.body["workflow_id"],
                    ran="unknown", idempotency_key=key, message=str(a.body.get("message", "")),
                    hint=f'Call {method} again with exactly the same command and idempotency_key "{key}": that never runs it '
                    "twice. Check its effects before running it under a new key.",
                )
                continue
            raise _unexpected(a, "POST", path, what).with_context(ran="unknown", idempotency_key=key)
        assert last is not None
        raise last

    # -- lifetime: extend ----------------------------------------------------------------------------------------------

    def extend(
        self, sandbox_id: str, timeout_s: int, *, wait: bool, wait_timeout: Optional[float], idempotency_key: Optional[str],
    ) -> Flow[Union[ExtendedSandbox, PendingRequest]]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/extend"
        # Only its type is checked here: 0 (no end), the account's longest life and the free sandbox's own 30 days are
        # redu's to decide.
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, int):
            raise ValueError("timeout_s must be a whole number of seconds (0 asks for no end).")
        a = yield from request(self.o, "POST", path, {"timeout_s": timeout_s}, _key_header(idempotency_key))
        if a.status == 200 and isinstance(a.body, dict) and isinstance(a.body.get("id"), str):
            return ExtendedSandbox.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if isinstance(s.sandbox, ExtendedSandbox):
                return s.sandbox
        raise _unexpected(a, "POST", path, "the extend")

    # -- state: pause, resume, suspend ----------------------------------------------------------------------------------

    def change_state(
        self, sandbox_id: str, action: SandboxStateAction, *, wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[SandboxStateResult, PendingRequest]]:
        """No body, and never an Idempotency-Key: redu keys its replay cache on the credential and the key whatever the
        route, so a reused key would replay a pause's answer for a resume."""
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/{action}"
        a = yield from request(self.o, "POST", path)
        b = a.body
        if a.status == 200 and isinstance(b, dict) and isinstance(b.get("status"), str) and isinstance(b.get("action"), str):
            return SandboxStateResult.from_dict(b)
        if a.status == 202 and is_pending(b):
            if not wait:
                return PendingRequest.from_dict(b)
            s = yield from self.wait_for_request(b["workflow_id"], wait_timeout)
            if s.state is not None:
                return s.state
        raise _unexpected(a, "POST", path, f"the {action}")

    # -- resize --------------------------------------------------------------------------------------------------------

    def resize(
        self, sandbox_id: str, *, vcpus: Optional[int], memory_mb: Optional[int], wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[ResizedSandbox, PendingRequest]]:
        """POST /v1/sandboxes/{id}/resize. Never sent again by the client, and never with an Idempotency-Key (a repeated
        key replays the first answer): the size is a target, so the caller may simply call it again."""
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/resize"
        if vcpus is None and memory_mb is None:
            raise ValueError("resize takes vcpus, memory_mb or both.")
        body: Dict[str, Any] = {}
        if vcpus is not None:
            body["vcpus"] = vcpus
        if memory_mb is not None:
            body["memory_mb"] = memory_mb
        a = yield from request(self.o, "POST", path, body)
        if a.status == 200 and isinstance(a.body, dict) and isinstance(a.body.get("id"), str):
            return ResizedSandbox.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if isinstance(s.sandbox, ResizedSandbox):
                return s.sandbox
        raise _unexpected(a, "POST", path, "the resize")

    # -- a change of egress rules --------------------------------------------------------------------------------------

    def change_egress(
        self, sandbox_id: str, egress: Union[EgressPolicy, Mapping[str, Any]], *, wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[EgressChanged, PendingRequest]]:
        """PUT /v1/sandboxes/{id}/egress. Never sent again by the client: the same rules twice are one change, so the
        caller may simply send them again."""
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/egress"
        body = _egress_body(egress)
        if body.get("default_action") is None:
            raise ValueError('change_egress takes a policy with default_action ("allow" or "deny").')
        a = yield from request(self.o, "PUT", path, body)
        if a.status == 200 and _is_egress_changed(a.body):
            return EgressChanged.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if s.changed is not None:
                return s.changed
        raise _unexpected(a, "PUT", path, "the change of egress rules")

    # -- files ---------------------------------------------------------------------------------------------------------

    def _file_route(self, sandbox_id: str, path: str) -> str:
        return f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/files?path={_file_path(path)}"

    def read_file(self, sandbox_id: str, path: str) -> Flow[bytes]:
        route = self._file_route(sandbox_id, path)
        a = yield from request(self.o, "GET", route, raw=True)
        if a.status in (200, 206):
            return a.content
        raise make_error(
            status=a.status, code="unexpected_answer", method="GET", path=route,
            message=f"redu answered HTTP {a.status} to the file's read, which this client does not recognise.",
        )

    def read_file_range(self, sandbox_id: str, path: str, offset: int, length: Optional[int]) -> Flow[FileRange]:
        route = self._file_route(sandbox_id, path)
        _whole(offset, "offset", 0)
        if length is not None:
            _whole(length, "length", 1)
        rng = f"bytes={offset}-{offset + length - 1 if length is not None else ''}"
        a = yield from request(self.o, "GET", route, headers={"range": rng}, raw=True)
        data = a.content
        if a.status == 200:
            return FileRange(data=data, offset=0, next=len(data), size=len(data))
        if a.status == 206:
            cr = _content_range(a.headers.get("content-range"))
            first = cr[0] if cr else offset
            return FileRange(data=data, offset=first, next=first + len(data), size=cr[2] if cr else None)
        raise make_error(
            status=a.status, code="unexpected_answer", method="GET", path=route,
            message=f"redu answered HTTP {a.status} to the file's read, which this client does not recognise.",
        )

    def next_file_range(self, sandbox_id: str, path: str, offset: int, chunk: int) -> Flow[Optional[FileRange]]:
        """One part of a file read in ranges, or None at its end (an empty part, or a 416: the range starts at or past
        the end of the file)."""
        try:
            part = yield from self.read_file_range(sandbox_id, path, offset, chunk)
        except ReduError as e:
            if e.status == 416:
                return None
            raise
        return part if part.data else None

    def read_large_file(self, sandbox_id: str, path: str, offset: int, chunk_size: int) -> Flow[bytes]:
        off: Optional[int] = _whole(offset, "offset", 0)
        chunk = min(_whole(chunk_size, "chunk_size", 1), FILE_READ_MAX_BYTES)
        parts: List[bytes] = []
        while off is not None:
            part = yield from self.next_file_range(sandbox_id, path, off, chunk)
            if part is None:
                break
            parts.append(part.data)
            off = next_offset(part, off)
        return b"".join(parts)

    def write_file(self, sandbox_id: str, path: str, data: Union[bytes, bytearray, memoryview, str], mode: Union[str, int, None]) -> Flow[WrittenFile]:
        route = self._file_route(sandbox_id, path)
        content = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if len(content) > FILE_WRITE_MAX_BYTES:
            raise ValueError(f"A file written to a sandbox is at most {FILE_WRITE_MAX_BYTES} bytes; this one is {len(content)}.")
        if mode is not None:
            m = format(mode, "03o") if isinstance(mode, int) and not isinstance(mode, bool) else mode
            if not isinstance(m, str) or not re.fullmatch(r"[0-7]{3,4}", m):
                raise ValueError('mode must be 3 or 4 octal digits, such as "644" or 0o755.')
            route += f"&mode={m}"
        a = yield from request(self.o, "PUT", route, content=content)
        if a.status == 200 and isinstance(a.body, dict) and isinstance(a.body.get("bytes"), int):
            return WrittenFile.from_dict(a.body)
        raise _unexpected(a, "PUT", route, "the file's write")

    # -- background commands -------------------------------------------------------------------------------------------

    def start_command(
        self, sandbox_id: str, *, command: Optional[str], argv: Optional[Sequence[str]], env: Optional[Mapping[str, str]],
        cwd: Optional[str], stdin: Optional[str], timeout_ms: Optional[int], idempotency_key: Optional[str],
        max_attempts: int,
    ) -> Flow[StartedCommand]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/commands"
        body = _command_body("start_command", command, argv, env, cwd, stdin, timeout_ms)

        def accept(a: Answer) -> Optional[Dict[str, Any]]:
            b = a.body
            if 200 <= a.status < 300 and isinstance(b, dict) and _is_command(b.get("command")):
                return b["command"]  # type: ignore[no-any-return]
            return None

        value, key, attempt = yield from self._keyed(path, body, idempotency_key, max_attempts, "the command's start", "start_command", accept)
        return StartedCommand.started(value, key, attempt)

    def list_commands(self, sandbox_id: str) -> Flow[List[Command]]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/commands"
        a = yield from self._read(path, "the commands")
        if a.status != 200 or not isinstance(a.body, dict) or not isinstance(a.body.get("commands"), list):
            raise _unexpected(a, "GET", path, "the commands")
        return [Command.from_dict(c) for c in a.body["commands"] if _is_command(c)]

    def command_path(self, sandbox_id: str, command_id: str) -> str:
        return f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/commands/{_seg(command_id, 'command_id')}"

    def get_command(
        self, sandbox_id: str, command_id: str, *, stdout_offset: Optional[int], stderr_offset: Optional[int],
        wait_ms: Optional[int],
    ) -> Flow[CommandOutput]:
        q: List[str] = []
        if stdout_offset is not None:
            q.append(f"stdout_offset={_whole(stdout_offset, 'stdout_offset', 0)}")
        if stderr_offset is not None:
            q.append(f"stderr_offset={_whole(stderr_offset, 'stderr_offset', 0)}")
        if wait_ms is not None:
            q.append(f"wait_ms={_whole(wait_ms, 'wait_ms', 0)}")
        path = self.command_path(sandbox_id, command_id) + (f"?{'&'.join(q)}" if q else "")
        a = yield from self._read(path, "the command")
        if a.status != 200 or not isinstance(a.body, dict) or not _is_command(a.body.get("command")):
            raise _unexpected(a, "GET", path, "the command")
        return CommandOutput.from_dict(a.body)

    def stop_command(self, sandbox_id: str, command_id: str, signal: str) -> Flow[Command]:
        if signal not in _SIGNALS:
            raise ValueError("signal must be one of TERM, KILL, INT, HUP, QUIT, USR1, USR2.")
        path = f"{self.command_path(sandbox_id, command_id)}?signal={signal}"
        a = yield from request(self.o, "DELETE", path)
        if 200 <= a.status < 300 and isinstance(a.body, dict) and _is_command(a.body.get("command")):
            return Command.from_dict(a.body["command"])
        raise _unexpected(a, "DELETE", path, "the command's stop")

    def wait_for_command(
        self, sandbox_id: str, command_id: str, *, stdout_offset: int, stderr_offset: int, wait_ms: int,
        timeout: Optional[float],
    ) -> Flow[CommandEnd]:
        f = Follower(stdout_offset, stderr_offset, wait_ms, timeout, self.command_path(sandbox_id, command_id))
        out: List[str] = []
        err: List[str] = []
        lost = [0, 0]
        last: Optional[CommandOutput] = None
        while True:
            o = yield from self.get_command(
                sandbox_id, command_id, stdout_offset=f.stdout_offset, stderr_offset=f.stderr_offset, wait_ms=f.wait(),
            )
            if f.take(o):
                out.append(o.stdout)
                err.append(o.stderr)
                lost[0] += o.stdout_lost
                lost[1] += o.stderr_lost
                last = o
            if f.finished():
                assert last is not None
                return CommandEnd(command=last.command, stdout="".join(out), stderr="".join(err), stdout_lost=lost[0], stderr_lost=lost[1])

    # -- public names --------------------------------------------------------------------------------------------------

    def add_public_name(
        self, sandbox_id: str, port: int, *, domain: Optional[str], wait: bool, wait_timeout: Optional[float],
        idempotency_key: Optional[str],
    ) -> Flow[Union[PublicName, PendingRequest]]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/dns"
        body: Dict[str, Any] = {"port": port}
        if domain is not None:
            body["domain"] = domain
        a = yield from request(self.o, "POST", path, body, _key_header(idempotency_key))
        if a.status == 201 and isinstance(a.body, dict) and isinstance(a.body.get("domain"), str):
            return PublicName.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if s.name is not None:
                return s.name
        raise _unexpected(a, "POST", path, "the public name")

    def remove_public_name(
        self, sandbox_id: str, dns_id: Union[str, int], *, wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Optional[PendingRequest]]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/dns/{_seg(str(dns_id), 'dns_id')}"
        a = yield from request(self.o, "DELETE", path)
        if a.status == 204:
            return None
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            return None
        raise _unexpected(a, "DELETE", path, "the removal")

    # -- web terminal --------------------------------------------------------------------------------------------------

    def open_terminal(
        self, sandbox_id: str, *, cols: Optional[int] = None, rows: Optional[int] = None,
        idle_timeout_s: Optional[int] = None, wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[TerminalSession, Terminal, PendingTerminal, PendingRequest]]:
        """POST /v1/sandboxes/{id}/terminal: a terminal over the platform's websocket (201 kind "websocket"), or the web
        terminal of a public sandbox (201 kind "web", or a 202 with its password). Not sent again by the client on a
        lost answer: opening again makes a new password or token, and redu never stores this route's answer under an
        Idempotency-Key, so none is sent. A plain 202 (a websocket terminal not ready
        within redu's wait, whose token redu does not keep) is opened again, up to SESSION_OPEN_ATTEMPTS requests."""
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/terminal"
        # strict, and no body is fine (the web terminal takes none of them)
        fields_: Dict[str, Any] = {}
        for k, v in (("cols", cols), ("rows", rows), ("idle_timeout_s", idle_timeout_s)):
            if v is not None:
                fields_[k] = v
        body = fields_ or None
        workflow_id: Optional[str] = None
        status = 0
        for attempt in range(1, SESSION_OPEN_ATTEMPTS + 1):
            if attempt > 1:
                yield Sleep(self.o.poll_interval)
            a = yield from request(self.o, "POST", path, body)
            status = a.status
            b = a.body
            if a.status == 201 and _is_session(b):
                return TerminalSession.from_dict(b)
            if a.status == 201 and isinstance(b, dict) and isinstance(b.get("url"), str):
                return Terminal.from_dict(b)
            if a.status == 202 and is_pending(b) and isinstance(b.get("password"), str):
                # the web terminal: its password now, its url at the request's end
                pending = PendingTerminal.from_dict(b)
                if not wait:
                    return pending
                workflow_id = pending.workflow_id
                s = yield from self.wait_for_request(pending.workflow_id, wait_timeout)
                if s.terminal is not None:
                    # The request's end never carries the password: it was answered once, with the 202.
                    return Terminal.from_dict(s.terminal.raw, password=pending.password, note=pending.note)
                break
            if a.status == 202 and is_pending(b):
                # a terminal over the websocket not ready within redu's wait: its token is not kept, so open it again
                if not wait:
                    return PendingRequest.from_dict(b)
                workflow_id = b["workflow_id"]
                if attempt < SESSION_OPEN_ATTEMPTS:
                    continue
                raise make_error(
                    status=202, code="still_pending", method="POST", path=path, workflow_id=workflow_id,
                    message=f"redu had no terminal ready after {SESSION_OPEN_ATTEMPTS} tries.",
                    hint="A suspended sandbox is woken first, which can take a minute or two: open the terminal again in a moment.",
                )
            break
        # Never _unexpected(a): this route's 201 and 202 carry the terminal's password or token, and an error's details
        # go to logs (to_dict). The request's id is kept, so that its end can still be read.
        raise make_error(
            status=status, code="unexpected_answer", method="POST", path=path, workflow_id=workflow_id,
            message=f"redu answered HTTP {status} to the terminal's open with a body this client does not recognise.",
        )

    def close_terminal(
        self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[TerminalClosed, PendingRequest]]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/terminal"
        # No body: the API refuses any field.
        a = yield from request(self.o, "DELETE", path)
        if a.status == 200 and isinstance(a.body, dict) and isinstance(a.body.get("terminal"), str):
            return TerminalClosed.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if s.closed is not None:
                return s.closed
        raise _unexpected(a, "DELETE", path, "the terminal's close")

    # -- snapshots -----------------------------------------------------------------------------------------------------

    def take_snapshot(
        self, sandbox_id: str, name: Optional[str], *, wait: bool, wait_timeout: Optional[float],
        idempotency_key: Optional[str],
    ) -> Flow[Union[Snapshot, PendingRequest]]:
        """POST /v1/sandboxes/{id}/snapshots. Never sent again by the client: a take whose answer was lost may still be
        running, and may have taken the snapshot. An Idempotency-Key only when given, as for a create."""
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/snapshots"
        body: Dict[str, Any] = {} if name is None else {"name": name}
        a = yield from request(self.o, "POST", path, body, _key_header(idempotency_key))
        if a.status == 201 and _is_snapshot(a.body):
            return Snapshot.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if s.snapshot is not None:
                return s.snapshot
        raise _unexpected(a, "POST", path, "the snapshot's take")

    def list_snapshots(self) -> Flow[List[Snapshot]]:
        path = "/v1/sandboxes/snapshots"
        a = yield from self._read(path, "the list of snapshots")
        if a.status != 200 or not isinstance(a.body, dict) or not isinstance(a.body.get("snapshots"), list):
            raise _unexpected(a, "GET", path, "the list of snapshots")
        return [Snapshot.from_dict(x) for x in a.body["snapshots"] if _is_snapshot(x)]

    def get_snapshot(self, snapshot_id: str) -> Flow[Snapshot]:
        path = f"/v1/sandboxes/snapshots/{_seg(snapshot_id, 'snapshot_id')}"
        a = yield from self._read(path, "the snapshot")
        if a.status != 200 or not _is_snapshot(a.body):
            raise _unexpected(a, "GET", path, "the snapshot")
        return Snapshot.from_dict(a.body)

    def delete_snapshot(self, snapshot_id: str, *, wait: bool, wait_timeout: Optional[float]) -> Flow[Optional[PendingRequest]]:
        path = f"/v1/sandboxes/snapshots/{_seg(snapshot_id, 'snapshot_id')}"
        # No body: the API refuses any field.
        a = yield from request(self.o, "DELETE", path)
        if a.status == 204:
            return None
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            return None
        raise _unexpected(a, "DELETE", path, "the snapshot's delete")

    # -- fork ----------------------------------------------------------------------------------------------------------

    def fork(
        self, sandbox_id: str, *, name: Optional[str], timeout_s: Optional[int], env: Optional[Mapping[str, str]],
        max_spend: Optional[float], wait: bool, wait_timeout: Optional[float], idempotency_key: Optional[str],
        idle_pause_s: Optional[int] = None,
    ) -> Flow[Union[Sandbox, PendingRequest]]:
        """POST /v1/sandboxes/{id}/fork. Never sent again by the client: a fork whose answer was lost may still be
        running, and a second one makes a second copy. An Idempotency-Key only when given, as for a create."""
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/fork"
        body: Dict[str, Any] = {}
        if name is not None:
            body["name"] = name
        if timeout_s is not None:
            body["timeout_s"] = timeout_s
        if env is not None:
            body["env"] = dict(env)
        if max_spend is not None:
            body["max_spend"] = max_spend
        if idle_pause_s is not None:
            body["idle_pause_s"] = idle_pause_s
        a = yield from request(self.o, "POST", path, body, _key_header(idempotency_key))
        if a.status == 201 and isinstance(a.body, dict) and isinstance(a.body.get("id"), str):
            return Sandbox.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if s.sandbox is not None:
                return s.sandbox
        raise _unexpected(a, "POST", path, "the fork")

    # -- egress: the connection log ------------------------------------------------------------------------------------

    def egress_log(self, sandbox_id: str, since: int, limit: Optional[int]) -> Flow[EgressLogPage]:
        """GET /v1/sandboxes/{id}/egress/log?since=&limit=: one page. A read changes nothing, so a 202 or a lost answer
        is read again (still_pending after three tries)."""
        q = [f"since={_whole(since, 'since', 0)}"]
        if limit is not None:
            q.append(f"limit={_whole(limit, 'limit', 1)}")
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/egress/log?{'&'.join(q)}"
        a = yield from self._read(path, "the connection log")
        b = a.body
        nxt = b.get("next_since") if isinstance(b, dict) else None
        if a.status != 200 or not isinstance(b, dict) or not isinstance(b.get("events"), list) or isinstance(nxt, bool) or not isinstance(nxt, int):
            raise _unexpected(a, "GET", path, "the connection log")
        return EgressLogPage.from_dict(b)

    # -- the audit log -------------------------------------------------------------------------------------------------

    def audit_log(
        self, sandbox_id: str, since: int, limit: Optional[int], kind: Union[str, Sequence[str], None],
    ) -> Flow[AuditLogPage]:
        """GET /v1/sandboxes/{id}/audit?since=&limit=&kind=: one page. A read changes nothing, so a 202, a lost answer
        or a 429 too_many_log_reads is read again (still_pending after three tries)."""
        q = [f"since={_whole(since, 'since', 0)}"]
        if limit is not None:
            q.append(f"limit={_whole(limit, 'limit', 1)}")
        kinds = _kinds(kind)
        if kinds is not None:
            q.append(f"kind={quote(kinds, safe='')}")
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/audit?{'&'.join(q)}"
        a = yield from self._read(path, "the audit log")
        b = a.body
        nxt = b.get("next_since") if isinstance(b, dict) else None
        if a.status != 200 or not isinstance(b, dict) or not isinstance(b.get("events"), list) or isinstance(nxt, bool) or not isinstance(nxt, int):
            raise _unexpected(a, "GET", path, "the audit log")
        return AuditLogPage.from_dict(b)

    # -- a sandbox's lifecycle (27 Nov 2026) ----------------------------------------------------------------------

    def get_lifecycle(self, sandbox_id: str) -> Flow[SandboxLifecycle]:
        """GET /v1/sandboxes/{id}/lifecycle: a read (a 202 or a lost answer is read again)."""
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/lifecycle"
        a = yield from self._read(path, "the sandbox's lifecycle")
        if a.status != 200 or not _is_lifecycle(a.body):
            raise _unexpected(a, "GET", path, "the sandbox's lifecycle")
        return SandboxLifecycle.from_dict(a.body)

    def set_lifecycle(
        self, sandbox_id: str, *, timeout_s: Optional[int], max_spend: Union[float, None, _Unset],
        idle_pause_s: Optional[int], wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[LifecycleChanged, PendingRequest]]:
        """PUT /v1/sandboxes/{id}/lifecycle (strict): only the fields given, max_spend None
        sent as null (it removes the cap). Never sent again by the client, and never with an Idempotency-Key: the same
        change again is safe, and a repeated key would replay the first answer."""
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/lifecycle"
        body: Dict[str, Any] = {}
        if timeout_s is not None:
            body["timeout_s"] = timeout_s
        if max_spend is not _UNSET:
            body["max_spend"] = max_spend
        if idle_pause_s is not None:
            body["idle_pause_s"] = idle_pause_s
        if not body:
            raise ValueError("set_lifecycle takes timeout_s, max_spend (None removes the cap) or idle_pause_s.")
        a = yield from request(self.o, "PUT", path, body)
        if a.status == 200 and _is_lifecycle(a.body):
            return LifecycleChanged.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if s.lifecycle is not None:
                return s.lifecycle
        raise _unexpected(a, "PUT", path, "the lifecycle change")

    # -- the account's limits and its ended sandboxes ----------------------------------------------------------------

    def limits(self) -> Flow[SandboxLimits]:
        path = "/v1/sandboxes/limits"
        a = yield from self._read(path, "the sandbox limits")
        b = a.body
        if a.status != 200 or not isinstance(b, dict) or not isinstance(b.get("limits"), dict) or not isinstance(b.get("used"), dict):
            raise _unexpected(a, "GET", path, "the sandbox limits")
        return SandboxLimits.from_dict(b)

    def list_ended(self, limit: Optional[int], cursor: Optional[str]) -> Flow[EndedSandboxPage]:
        """GET /v1/sandboxes?state=ended&limit=&cursor=: one page."""
        q = ["state=ended"]
        if limit is not None:
            q.append(f"limit={_whole(limit, 'limit', 1)}")
        if cursor is not None:
            if not isinstance(cursor, str) or not cursor:
                raise ValueError("cursor must be the next_cursor of the last page.")
            q.append(f"cursor={quote(cursor, safe='')}")
        path = f"/v1/sandboxes?{'&'.join(q)}"
        a = yield from self._read(path, "the ended sandboxes")
        if a.status != 200 or not isinstance(a.body, dict) or not isinstance(a.body.get("sandboxes"), list):
            raise _unexpected(a, "GET", path, "the ended sandboxes")
        return EndedSandboxPage.from_dict(a.body)

    def get_ended(self, sandbox_id: str) -> Flow[EndedSandbox]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}?state=ended"
        a = yield from self._read(path, "the ended sandbox")
        if a.status != 200 or not isinstance(a.body, dict) or not isinstance(a.body.get("id"), str):
            raise _unexpected(a, "GET", path, "the ended sandbox")
        return EndedSandbox.from_dict(a.body)

    # -- templates built from container images ------------------------------------------------------------------------

    def build_template(
        self, name: str, image: str, *, vcpus: Optional[int], memory_mb: Optional[int], disk_gb: Optional[int],
        registry_auth: Union[RegistryAuth, Mapping[str, Any], None], wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[TemplateBuild, PendingRequest]]:
        """POST /v1/sandboxes/templates/builds (strict). Never sent again by the client and
        never with an Idempotency-Key: one build runs at a time per account (409 template_build_in_progress), so a
        repeat never starts two."""
        path = "/v1/sandboxes/templates/builds"
        if not isinstance(name, str) or not name:
            raise ValueError("name must be the template's name: letters, digits, '.', '_' and '-'.")
        if not isinstance(image, str) or not image:
            raise ValueError("image must be a container image reference, such as python:3.12.")
        body: Dict[str, Any] = {"name": name, "image": image}
        if vcpus is not None:
            body["vcpus"] = vcpus
        if memory_mb is not None:
            body["memory_mb"] = memory_mb
        if disk_gb is not None:
            body["disk_gb"] = disk_gb
        if registry_auth is not None:
            body["registry_auth"] = _registry_auth_body(registry_auth)
        a = yield from request(self.o, "POST", path, body)
        if a.status == 201 and _is_build(a.body):
            return TemplateBuild.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if s.build is not None:
                return s.build
        raise _unexpected(a, "POST", path, "the template build")

    def list_template_builds(self) -> Flow[List[TemplateBuild]]:
        path = "/v1/sandboxes/templates/builds"
        a = yield from self._read(path, "the template builds")
        if a.status != 200 or not isinstance(a.body, dict) or not isinstance(a.body.get("builds"), list):
            raise _unexpected(a, "GET", path, "the template builds")
        return [TemplateBuild.from_dict(x) for x in a.body["builds"] if _is_build(x)]

    def get_template_build(self, build_id: str) -> Flow[TemplateBuild]:
        path = f"/v1/sandboxes/templates/builds/{_seg(build_id, 'build_id')}"
        a = yield from self._read(path, "the template build")
        if a.status != 200 or not _is_build(a.body):
            raise _unexpected(a, "GET", path, "the template build")
        return TemplateBuild.from_dict(a.body)

    def cancel_template_build(self, build_id: str) -> Flow[TemplateBuildCancel]:
        """DELETE /v1/sandboxes/templates/builds/{build_id}: 204 forgotten, 202 cancelling or finishing, or a 202
        pending whose id is not read at /v1/sandboxes/requests (cancel again instead)."""
        path = f"/v1/sandboxes/templates/builds/{_seg(build_id, 'build_id')}"
        a = yield from request(self.o, "DELETE", path)
        b = a.body
        if a.status == 204:
            return TemplateBuildCancel(id=build_id, status="forgotten")
        if a.status == 202 and is_pending(b):
            return TemplateBuildCancel(
                id=build_id, status="pending", message=str(b.get("message", "")), workflow_id=b["workflow_id"], raw=dict(b),
            )
        if a.status == 202 and isinstance(b, dict) and b.get("status") in ("cancelling", "finishing"):
            return TemplateBuildCancel.from_dict(b, build_id)
        raise _unexpected(a, "DELETE", path, "the template build's cancel")

    def delete_template(self, template_id: str, *, wait: bool, wait_timeout: Optional[float]) -> Flow[Optional[PendingRequest]]:
        path = f"/v1/sandboxes/templates/{_seg(template_id, 'template_id')}"
        a = yield from request(self.o, "DELETE", path)
        if a.status == 204:
            return None
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            return None
        raise _unexpected(a, "DELETE", path, "the template's delete")

    # -- secrets bound to hosts ----------------------------------------------------------------------------------------

    def set_secrets(
        self, sandbox_id: str, secrets: SecretsInput, *, wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[SandboxSecrets, PendingRequest]]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/secrets"
        body = {"secrets": _secrets_body(secrets, "secrets")}
        return (yield from self._change_secrets("PUT", path, body, wait, wait_timeout))

    def remove_secrets(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float]) -> Flow[Union[SandboxSecrets, PendingRequest]]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/secrets"
        return (yield from self._change_secrets("DELETE", path, None, wait, wait_timeout))

    def _change_secrets(
        self, method: str, path: str, body: Optional[Dict[str, Any]], wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[SandboxSecrets, PendingRequest]]:
        """A change of secrets: never sent again by the client, and never with an Idempotency-Key (the same list twice
        is one change). Its answers carry names and hosts only, never a value."""
        a = yield from request(self.o, method, path, body)
        if a.status == 200 and _is_secrets(a.body):
            return SandboxSecrets.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if s.secrets is not None:
                return s.secrets
        raise _unexpected(a, method, path, "the change of secrets")

    # -- SSH -----------------------------------------------------------------------------------------------------------

    def get_ssh(self, sandbox_id: str) -> Flow[SandboxSsh]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/ssh"
        a = yield from self._read(path, "the sandbox's SSH")
        if a.status != 200 or not _is_ssh(a.body):
            raise _unexpected(a, "GET", path, "the sandbox's SSH")
        return SandboxSsh.from_dict(a.body)

    def add_ssh_key(self, sandbox_id: str, key: str, *, wait: bool, wait_timeout: Optional[float]) -> Flow[Union[SandboxSsh, PendingRequest]]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/ssh/keys"
        if not isinstance(key, str) or not key:
            raise ValueError("key must be one public key: the one line of a .pub file.")
        return (yield from self._change_ssh("POST", path, {"key": key}, wait, wait_timeout))

    def remove_ssh_key(
        self, sandbox_id: str, fingerprint: str, *, wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[SandboxSsh, PendingRequest]]:
        # the fingerprint has + and /: sent encoded, so that it arrives as it is
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/ssh/keys?fingerprint={_seg(fingerprint, 'fingerprint')}"
        return (yield from self._change_ssh("DELETE", path, None, wait, wait_timeout))

    def remove_all_ssh_keys(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float]) -> Flow[Union[SandboxSsh, PendingRequest]]:
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/ssh/keys?all=true"
        return (yield from self._change_ssh("DELETE", path, None, wait, wait_timeout))

    def _change_ssh(
        self, method: str, path: str, body: Optional[Dict[str, Any]], wait: bool, wait_timeout: Optional[float],
    ) -> Flow[Union[SandboxSsh, PendingRequest]]:
        """A change of SSH keys: never sent again by the client, and never with an Idempotency-Key (the same change
        twice is one change)."""
        a = yield from request(self.o, method, path, body)
        if a.status == 200 and _is_ssh(a.body):
            return SandboxSsh.from_dict(a.body)
        if a.status == 202 and is_pending(a.body):
            if not wait:
                return PendingRequest.from_dict(a.body)
            s = yield from self.wait_for_request(a.body["workflow_id"], wait_timeout)
            if s.ssh is not None:
                return s.ssh
        raise _unexpected(a, method, path, "the change of SSH keys")

    def open_ssh(self, sandbox_id: str, *, idle_timeout_s: Optional[int], wait: bool) -> Flow[Union[SshSession, PendingRequest]]:
        """POST /v1/sandboxes/{id}/ssh (strict, no body is fine). A 202 keeps no token, so the
        session is asked for again, up to SESSION_OPEN_ATTEMPTS requests in all; its answers are never put in an
        error (a 201 carries the one-time token)."""
        path = f"/v1/sandboxes/{_seg(sandbox_id, 'sandbox_id')}/ssh"
        body = {"idle_timeout_s": idle_timeout_s} if idle_timeout_s is not None else None
        status = 0
        workflow_id: Optional[str] = None
        for attempt in range(1, SESSION_OPEN_ATTEMPTS + 1):
            if attempt > 1:
                yield Sleep(self.o.poll_interval)
            a = yield from request(self.o, "POST", path, body)
            status = a.status
            if a.status == 201 and _is_session(a.body):
                return SshSession.from_dict(a.body)
            if a.status == 202 and is_pending(a.body):
                if not wait:
                    return PendingRequest.from_dict(a.body)
                workflow_id = a.body["workflow_id"]
                continue
            break
        if status == 202:
            raise make_error(
                status=202, code="still_pending", method="POST", path=path, workflow_id=workflow_id,
                message=f"redu had no SSH connection ready after {SESSION_OPEN_ATTEMPTS} tries.",
                hint="A suspended sandbox is woken first, which can take a minute or two: open it again in a moment.",
            )
        # Never _unexpected(a): a 201 carries the session's token, and an error's details go to logs (to_dict).
        raise make_error(
            status=status, code="unexpected_answer", method="POST", path=path,
            message=f"redu answered HTTP {status} to the SSH connection's open with a body this client does not recognise.",
        )

    # -- requests ------------------------------------------------------------------------------------------------------

    def get_request(self, workflow_id: str) -> Flow[RequestState]:
        """GET /v1/sandboxes/requests/{workflow_id}, read once. A request that ended in a failure is raised as the
        error it ended with (the API answers it "as the request itself would have been"), with
        workflow_id set. Only the caller's own requests are found."""
        path = f"/v1/sandboxes/requests/{_seg(workflow_id, 'workflow_id')}"
        kind = request_kind_of(workflow_id)
        try:
            # redu holds this read up to 10 s while the request runs: never cut it before REQUEST_READ_MIN_TIMEOUT_S
            a = yield from request(self.o, "GET", path, timeout=max(self.o.timeout, REQUEST_READ_MIN_TIMEOUT_S))
        except ReduError as e:
            raise e.with_context(workflow_id=workflow_id) from e
        b = a.body
        if a.status == 202 and is_pending(b):
            return RequestState(done=False, kind=kind, workflow_id=workflow_id, message=str(b.get("message", "")))
        if isinstance(b, dict):
            if a.status == 201 and kind == "create" and isinstance(b.get("id"), str):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, sandbox=Sandbox.from_dict(b))
            if a.status == 201 and kind == "add_public_name" and isinstance(b.get("domain"), str):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, name=PublicName.from_dict(b))
            # A terminal's open and close share the id: its open ends 201 with the terminal, its close 200.
            if a.status == 201 and kind == "terminal" and isinstance(b.get("url"), str):
                return RequestState(done=True, kind="open_terminal", workflow_id=workflow_id, terminal=Terminal.from_dict(b))
            if a.status == 200 and kind == "terminal" and isinstance(b.get("terminal"), str):
                return RequestState(done=True, kind="close_terminal", workflow_id=workflow_id, closed=TerminalClosed.from_dict(b))
            if a.status == 200 and kind == "extend" and isinstance(b.get("id"), str):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, sandbox=ExtendedSandbox.from_dict(b))
            if a.status == 200 and kind == "state" and isinstance(b.get("action"), str):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, state=SandboxStateResult.from_dict(b))
            # A fork answers 201 with the copy, a snapshot's take 201 with the snapshot, its delete 204.
            if a.status == 201 and kind == "fork" and isinstance(b.get("id"), str):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, sandbox=Sandbox.from_dict(b))
            if a.status == 201 and kind == "take_snapshot" and _is_snapshot(b):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, snapshot=Snapshot.from_dict(b))
            # A resize answers 200 with the sandbox at its new size, as the resize itself does.
            if a.status == 200 and kind == "resize" and isinstance(b.get("id"), str):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, sandbox=ResizedSandbox.from_dict(b))
            # A change of egress rules answers 200 with the sandbox's rules, as the change itself does.
            if a.status == 200 and kind == "change_egress" and _is_egress_changed(b):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, changed=EgressChanged.from_dict(b))
            # From the API of 27 Nov 2026, a lifecycle change, a change of secrets and a change of SSH keys answer
            # 200 as the change itself does; a template build's start 201 with the build; a template's delete 204
            if a.status == 200 and kind == "lifecycle" and _is_lifecycle(b):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, lifecycle=LifecycleChanged.from_dict(b))
            if a.status == 200 and kind == "secrets" and _is_secrets(b):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, secrets=SandboxSecrets.from_dict(b))
            if a.status == 200 and kind == "ssh_keys" and _is_ssh(b):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, ssh=SandboxSsh.from_dict(b))
            if a.status == 201 and kind == "template_build" and _is_build(b):
                return RequestState(done=True, kind=kind, workflow_id=workflow_id, build=TemplateBuild.from_dict(b))
        if a.status == 204 and kind in ("delete", "remove_public_name", "delete_snapshot", "delete_template"):
            return RequestState(done=True, kind=kind, workflow_id=workflow_id)
        if kind == "terminal":
            # A terminal's answers may carry its password: never copied into an error's details.
            raise make_error(
                status=a.status, code="unexpected_answer", method="GET", path=path, workflow_id=workflow_id,
                message=f"redu answered HTTP {a.status} to the request with a body this client does not recognise.",
            )
        raise _unexpected(a, "GET", path, "the request").with_context(workflow_id=workflow_id)

    def wait_for_request(self, workflow_id: str, timeout: Optional[float] = None) -> Flow[RequestState]:
        """get_request until the request has ended, reading every poll_interval. redu holds a read of a request still
        running up to 10 s before its 202, and that time counts toward the
        interval: the next read follows a held read at once, and an API that answers at once is still read every
        poll_interval. A read that got no answer of redu's (a lost connection, a proxy's page, a rate limit) is read
        again within the wait. redu's own 500 sandbox_request_failed cannot say whether the read failed or the request
        did, so it is read once more, and a second one is the request's outcome. Any other error is how the request
        ended, or a refusal of the read (404 sandbox_request_not_found), and is raised."""
        kind = request_kind_of(workflow_id)
        limit = timeout if timeout is not None else REQUEST_LIMIT_S.get(kind or "create", REQUEST_LIMIT_S["create"])
        deadline = time.monotonic() + limit
        failed_once = False
        last: Optional[ReduError] = None
        while True:
            read_started = time.monotonic()
            try:
                s = yield from self.get_request(workflow_id)
                failed_once = False
                last = None
                if s.done:
                    return s
            except ReduError as e:
                if e.code == "rate_limited" or is_no_answer(e, SANDBOX_ANSWER_CODES):
                    last = e
                elif e.code == "sandbox_request_failed" and not failed_once:
                    failed_once = True
                    last = e
                else:
                    raise
            # The time this read took (redu may have held it) counts toward the interval.
            rest = max(0.0, self.o.poll_interval - (time.monotonic() - read_started))
            if time.monotonic() + rest > deadline:
                err = make_error(
                    status=last.status if last is not None else 202, code="wait_timeout", method="GET",
                    path=f"/v1/sandboxes/requests/{quote(workflow_id, safe='')}", workflow_id=workflow_id,
                    message=f"The request was still running after {round(limit)} s of waiting.",
                    hint=_WAIT_HINTS.get(kind or "", _WAIT_HINT),
                )
                if last is not None:
                    raise err from last
                raise err
            yield Sleep(rest)


_WAIT_HINT = "Read it later with get_request(workflow_id) or wait_for_request(workflow_id)."
_WAIT_HINTS = {
    "create": _WAIT_HINT + " Do not create another sandbox meanwhile, or there will be two.",
    "fork": _WAIT_HINT + " Do not fork again meanwhile, or there will be two copies.",
    "take_snapshot": _WAIT_HINT + " The snapshot may still be taken: list_snapshots() shows it once it is.",
    "resize": _WAIT_HINT + " Do not resize it again meanwhile (409 resize_busy): get() shows its size once it is resized.",
    "change_egress": _WAIT_HINT + " Do not change its egress rules again meanwhile (409 egress_change_busy): get() shows"
    " its rules once they are changed.",
    "terminal": _WAIT_HINT + " A terminal's password comes only with its open's first answer: once this request has"
    " ended, open the terminal again for a new one (the url stays).",
    "lifecycle": _WAIT_HINT + " Do not change its lifecycle again meanwhile (409 lifecycle_busy): get_lifecycle() shows"
    " it once it is changed.",
    "secrets": _WAIT_HINT + " Do not change its secrets again meanwhile (409 secrets_change_busy): get() lists them"
    " (names and hosts) once they are changed.",
    "ssh_keys": _WAIT_HINT + " Do not change its SSH keys again meanwhile (409 ssh_keys_busy): get_ssh() shows its keys"
    " once they are changed.",
    "template_build": _WAIT_HINT + " Do not build it again meanwhile: list_template_builds() lists it once it is"
    " accepted.",
}
