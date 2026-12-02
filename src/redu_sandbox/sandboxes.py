"""``redu.sandboxes``: every /v1/sandboxes route, sync (Sandboxes) and async (AsyncSandboxes).

Both call the same flows (_flows.py), so they behave the same: what each method does on a 202, a lost answer or a
failure is documented once, on Sandboxes.
"""

from __future__ import annotations

from typing import Any, AsyncIterator, Iterator, List, Literal, Mapping, Optional, Sequence, Union, overload

from ._flows import (
    _UNSET, COMMAND_WAIT_MAX_MS, FILE_READ_MAX_BYTES, AuditFollower, EgressFollower, Flows, Follower, SecretsInput, _Unset,
    next_offset,
)
from ._http import AsyncTransport, SyncTransport
from .types import (
    AuditEvent, AuditLogPage, Command, CommandEnd, CommandOutput, CommandSignal, EgressChanged, EgressEvent, EgressLogPage,
    EgressPolicy, ExecResult, VolumeInput, ExtendedSandbox, FileRange, PendingRequest, PendingTerminal, PublicName, RequestState, ResizedSandbox,
    Sandbox, SandboxStateResult, Snapshot, StartedCommand, Template, Terminal, TerminalClosed, WrittenFile,
    EndedSandbox, EndedSandboxPage, LifecycleChanged, RegistryAuth, SandboxLifecycle, SandboxLimits, SandboxSecrets,
    SandboxSsh, SshSession, TemplateBuild, TemplateBuildCancel, TerminalSession,
)

#: The bytes write_file takes: bytes-like, or a str written as UTF-8.
FileData = Union[bytes, bytearray, memoryview, str]

#: What create's ``egress`` takes: an EgressPolicy, or a dict as the API takes it ({"default_action", "rules"}).
EgressInput = Union[EgressPolicy, Mapping[str, Any], None]

#: What create's ``volumes`` takes: a list of VolumeInput, or of dicts as the API takes them ({"id", "mount_path"?,
#: "format"?}).
VolumesInput = Optional[Sequence[Union[VolumeInput, Mapping[str, Any]]]]

#: What build_template's ``registry_auth`` takes: a RegistryAuth, or a dict {"username", "password"}.
RegistryAuthInput = Union[RegistryAuth, Mapping[str, Any], None]

#: What open_terminal answers: a session over the platform's websocket, or the web terminal of a public sandbox.
OpenedTerminal = Union[TerminalSession, Terminal]


class Sandboxes:
    """Sandboxes: isolated machines started from a template, for running commands (an account that sandboxes are not
    open to gets 403 sandboxes_not_available on every route)."""

    def __init__(self, transport: SyncTransport) -> None:
        self._t = transport
        self._f = Flows(transport.o)

    def templates(self) -> List[Template]:
        """GET /v1/sandboxes/templates: the templates a sandbox can be made from, each with the size its sandboxes get.

        A read that answers 202 ("ask again in a moment") or gets no answer is asked again, up to three times in all.
        """
        return self._t.run(self._f.templates())

    def list(self) -> List[Sandbox]:
        """GET /v1/sandboxes: the caller's live sandboxes."""
        return self._t.run(self._f.list())

    def get(self, sandbox_id: str) -> Sandbox:
        """GET /v1/sandboxes/{id}: one sandbox. 404 sandbox_not_found once it is deleted or has ended."""
        return self._t.run(self._f.get(sandbox_id))

    @overload
    def create(
        self, template: Optional[str] = ..., *, snapshot: Optional[str] = ..., name: Optional[str] = ...,
        timeout_s: Optional[int] = ..., env: Optional[Mapping[str, str]] = ..., public: Optional[bool] = ...,
        max_spend: Optional[float] = ..., egress: EgressInput = ..., wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ..., idempotency_key: Optional[str] = ...,
        vcpus: Optional[int] = ..., memory_mb: Optional[int] = ..., disk_gb: Optional[int] = ...,
        network_id: Optional[str] = ..., volumes: VolumesInput = ..., idle_pause_s: Optional[int] = ...,
        secrets: Optional[SecretsInput] = ..., free: Optional[bool] = ...,
    ) -> Sandbox: ...

    @overload
    def create(
        self, template: Optional[str] = ..., *, snapshot: Optional[str] = ..., name: Optional[str] = ...,
        timeout_s: Optional[int] = ..., env: Optional[Mapping[str, str]] = ..., public: Optional[bool] = ...,
        max_spend: Optional[float] = ..., egress: EgressInput = ..., wait: bool, wait_timeout: Optional[float] = ...,
        idempotency_key: Optional[str] = ...,
        vcpus: Optional[int] = ..., memory_mb: Optional[int] = ..., disk_gb: Optional[int] = ...,
        network_id: Optional[str] = ..., volumes: VolumesInput = ..., idle_pause_s: Optional[int] = ...,
        secrets: Optional[SecretsInput] = ..., free: Optional[bool] = ...,
    ) -> Union[Sandbox, PendingRequest]: ...

    def create(
        self, template: Optional[str] = None, *, snapshot: Optional[str] = None, name: Optional[str] = None,
        timeout_s: Optional[int] = None, env: Optional[Mapping[str, str]] = None, public: Optional[bool] = None,
        max_spend: Optional[float] = None, egress: EgressInput = None, wait: bool = True,
        wait_timeout: Optional[float] = None, idempotency_key: Optional[str] = None,
        vcpus: Optional[int] = None, memory_mb: Optional[int] = None, disk_gb: Optional[int] = None,
        network_id: Optional[str] = None, volumes: VolumesInput = None, idle_pause_s: Optional[int] = None,
        secrets: Optional[SecretsInput] = None, free: Optional[bool] = None,
    ) -> Union[Sandbox, PendingRequest]:
        """POST /v1/sandboxes: a sandbox, once it is running (201).

        Args:
            template: a template's name or id from templates(). Give this or ``snapshot``, not both.
            snapshot: a snapshot id from list_snapshots() or take_snapshot(), instead of a template: the sandbox starts
                with the snapshot's files, memory and running programs, at its size (404 snapshot_not_found, 409
                snapshot_unavailable while it is not available, 503 snapshot_server_unavailable when the server that
                keeps it cannot start it now). Needs the API version with snapshots.
            name: 1 to 255 printable characters.
            timeout_s: how long it lives before it is deleted by itself, in seconds: 60 up to the account's longest
                life (limits().max_lifetime_s: 2592000, 30 days, for an account with no card; at most 31536000, 365
                days), 3600 by default; extend() keeps it longer. 0 asks for a sandbox with no end, where limits()
                says ``no_end`` True (an account with a card) and with no volumes, never for the free sandbox: it runs
                until it is deleted, or until a spend cap or a suspended account ends it, and reads ``expires_at``
                None. 403 no_end_needs_card (no card on the account), 403 free_sandbox_options (the free sandbox),
                503 no_end_unavailable (not now: nothing was kept), and 400 validation_error with the reason
                otherwise. redu checks these, not this client.
            env: up to 64 variables, 32 KiB in all.
            public: on the account's own network, so that it can have public names and a web terminal.
            max_spend: a spend cap in GBP (0.10 to 1000): when what it has cost reaches it, it is deleted. Needs the API
                version with spend caps; an API without it refuses the field (400 validation_error).
            egress: what it may connect out to (an EgressPolicy, or a dict as the API takes it): rules tried in order,
                the first match deciding, and ``default_action`` for the rest. Left out, everything is allowed. Needs
                the API version with egress rules (400 validation_error before it, or for rules the server refuses).
            wait: when redu answers 202 (still being made after about 40 s), wait for it through
                GET /v1/sandboxes/requests/{workflow_id} (True, the default), or hand the PendingRequest back (False).
            wait_timeout: how long to wait for a 202's request, in seconds (default: the longest a create can run, 40 min).
            idempotency_key: sent as Idempotency-Key. redu stores a create's first 2xx answer under the key for 24 hours,
                so repeating the create with the same key AFTER it answered gets that answer instead of a second sandbox.
            vcpus, memory_mb, disk_gb: its size, from a template only (a sandbox made from a snapshot has the
                snapshot's size), each left out for the template's own: vcpus 1 to 4, memory_mb 1024, 2048, 4096 or
                8192 (SANDBOX_MEMORY_MB), disk_gb at least that much disk, 1 to 10. A vCPU count or memory size other than the template's
                takes the slower path (seconds rather than a fraction of one). 400 size_unsupported (the template
                cannot be made at that size), 409 quota_exceeded. Needs the API version of 21 Nov 2026.
            network_id: one of your private networks (GET /v1/private_networks): the sandbox reaches your machines
                there, all its traffic leaves through it, and it gets a security group of its own that lets nothing in.
                It is then not public (no public names, no terminal). Not with ``public=True``. 404 network_not_found,
                409 network_unusable (no IPv4 subnet), 409 security_group_quota_exceeded.
            volumes: one or two of your volumes (SANDBOX_VOLUMES_MAX), each a VolumeInput(id, mount_path, format) or a
                dict as the API takes it, attached and mounted at create, from a template only (refused with
                ``snapshot`` before sending). The create takes the slower path (seconds). Every read shows them in
                ``volumes``; a deleted sandbox lets go of them and they keep their data. A sandbox with volumes cannot be
                snapshotted, forked or suspended (409 sandbox_has_volumes: pause it). An API key needs volume:attach or
                volume:* beside its sandbox scope (403 insufficient_scope). 404 volume_not_found, 409 volume_in_use,
                409 volume_not_available, 400 volume_unsupported, 400 too_many_volumes, 409 volumes_unavailable, 502
                volume_attach_failed (VolumeAttachFailedError: no sandbox was made). Needs the API version of
                21 Nov 2026.
            idle_pause_s: seconds without activity (no command, file transfer or connection) before the sandbox is
                paused by itself, 0 to 86400; 0 never pauses it. A paused sandbox is billed for its memory only, and
                resumes on its next command. Needs the API version of 27 Nov 2026.
            secrets: up to 16 secrets bound to hosts, each a SecretInput(name, value, hosts) or a dict as the API takes
                it: the sandbox sees a placeholder in that env variable, and the platform puts the real value into
                requests to those hosts only, so code in the sandbox never reads it. A name may not also be in ``env``.
                A value is never shown back, by redu or by this client; every read lists the names and hosts
                (``secrets``). The values live in the sandbox's own memory; to keep the sandbox through the platform's
                maintenance (an update or a planned restart) they are written into its saved state on the server it
                runs on, readable by the platform only, and removed when it is brought back. 409 secrets_unavailable,
                secrets_need_egress_filtering. Needs the API version of 27 Nov 2026.
            free: True asks for the account's free sandbox: 1 vCPU and 1 GB of memory from a template, never
                charged, one at a time, with 50 hours a calendar month (UTC) of running and paused time (suspended
                time does not count; limits().free_sandbox shows them). It never has no end, and it lives at most 30
                days after its create, extends included, whatever the account (limits().free_sandbox.max_lifetime_s).
                It takes no snapshot, other size, disk_gb, public, network_id, volumes, max_spend or ``timeout_s=0``
                (403 free_sandbox_options), and it is created through the redu MCP only (403 free_sandbox_mcp_only
                elsewhere). 403 free_sandbox_exists, 409 free_sandbox_creating, 402 free_sandbox_hours_used, 403
                free_sandbox_unavailable (the account's setup is not complete). Once made it keeps its size (a resize
                answers 403 free_sandbox_size). False asks for a paid sandbox. Left out, nothing is sent: an account
                with no card then gets its free sandbox, and any other a paid one.

        The client never sends a create twice by itself: a create whose answer was lost may still be running, and a
        second one makes a second sandbox (list() shows the first once it is ready).
        """
        return self._t.run(self._f.create(
            template, snapshot=snapshot, name=name, timeout_s=timeout_s, env=env, public=public, max_spend=max_spend,
            egress=egress, wait=wait, wait_timeout=wait_timeout, idempotency_key=idempotency_key, vcpus=vcpus,
            memory_mb=memory_mb, disk_gb=disk_gb, network_id=network_id, volumes=volumes, idle_pause_s=idle_pause_s,
            secrets=secrets, free=free,
        ))

    def exec(
        self, sandbox_id: str, command: Optional[str] = None, *, argv: Optional[Sequence[str]] = None,
        env: Optional[Mapping[str, str]] = None, cwd: Optional[str] = None, stdin: Optional[str] = None,
        timeout_ms: Optional[int] = None, idempotency_key: Optional[str] = None, max_attempts: int = 4,
    ) -> ExecResult:
        """POST /v1/sandboxes/{id}/exec: one command, answered with its exit code and output once it has ended.

        Give ``command`` (a command line, run by /bin/sh -c) or ``argv`` (a program and its arguments), not both. A
        command runs for at most 30 s (``timeout_ms`` 1000 to 30000): start longer work in the background.

        Every call carries an Idempotency-Key (``idempotency_key``, or a new random one). A 202, a lost answer or a
        proxy's page is sent again with the SAME key, which never runs the command twice; 502 exec_outcome_unknown is
        sent once more; 502 exec_result_lost is raised at once (ran "yes"); 503 exec_not_started and 429 sandbox_busy ran
        nothing, so the client tries once more under a new key when the key is its own, else raises (ran "no"). At most
        ``max_attempts`` requests are sent. Every error carries ``ran`` and ``idempotency_key``: to repeat a command
        after ``ran == "unknown"``, call exec again with the same input and ``idempotency_key=err.idempotency_key``.
        """
        return self._t.run(self._f.exec(
            sandbox_id, command=command, argv=argv, env=env, cwd=cwd, stdin=stdin, timeout_ms=timeout_ms,
            idempotency_key=idempotency_key, max_attempts=max_attempts,
        ))

    @overload
    def delete(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> None: ...

    @overload
    def delete(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Optional[PendingRequest]: ...

    def delete(self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Optional[PendingRequest]:
        """DELETE /v1/sandboxes/{id}: returns once the sandbox is gone (204). A 202 is waited on, unless ``wait=False``,
        which hands the PendingRequest back."""
        return self._t.run(self._f.delete(sandbox_id, wait=wait, wait_timeout=wait_timeout))

    @overload
    def add_public_name(
        self, sandbox_id: str, port: int, *, domain: Optional[str] = ..., wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ..., idempotency_key: Optional[str] = ...,
    ) -> PublicName: ...

    @overload
    def add_public_name(
        self, sandbox_id: str, port: int, *, domain: Optional[str] = ..., wait: bool,
        wait_timeout: Optional[float] = ..., idempotency_key: Optional[str] = ...,
    ) -> Union[PublicName, PendingRequest]: ...

    def add_public_name(
        self, sandbox_id: str, port: int, *, domain: Optional[str] = None, wait: bool = True,
        wait_timeout: Optional[float] = None, idempotency_key: Optional[str] = None,
    ) -> Union[PublicName, PendingRequest]:
        """POST /v1/sandboxes/{id}/dns: a public https name for one port of a sandbox made with ``public=True``, once it
        serves. The program must listen on 0.0.0.0:{port}. Without ``domain`` a name is generated under redu.cloud; a
        domain of your own must be verified for your account first. 409 sandbox_not_public for a sandbox made without
        public, 409 port_already_named for a port that has one or is getting one."""
        return self._t.run(self._f.add_public_name(
            sandbox_id, port, domain=domain, wait=wait, wait_timeout=wait_timeout, idempotency_key=idempotency_key,
        ))

    @overload
    def remove_public_name(
        self, sandbox_id: str, dns_id: Union[str, int], *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
    ) -> None: ...

    @overload
    def remove_public_name(
        self, sandbox_id: str, dns_id: Union[str, int], *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Optional[PendingRequest]: ...

    def remove_public_name(
        self, sandbox_id: str, dns_id: Union[str, int], *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Optional[PendingRequest]:
        """DELETE /v1/sandboxes/{id}/dns/{dns_id}: one public name removed (dns_id is a PublicName's id). Returns once it
        no longer serves. Also works on a deleted sandbox that kept a name."""
        return self._t.run(self._f.remove_public_name(sandbox_id, dns_id, wait=wait, wait_timeout=wait_timeout))

    @overload
    def open_terminal(
        self, sandbox_id: str, *, cols: Optional[int] = ..., rows: Optional[int] = ..., idle_timeout_s: Optional[int] = ...,
        wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
    ) -> OpenedTerminal: ...

    @overload
    def open_terminal(
        self, sandbox_id: str, *, cols: Optional[int] = ..., rows: Optional[int] = ..., idle_timeout_s: Optional[int] = ...,
        wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[OpenedTerminal, PendingTerminal, PendingRequest]: ...

    def open_terminal(
        self, sandbox_id: str, *, cols: Optional[int] = None, rows: Optional[int] = None,
        idle_timeout_s: Optional[int] = None, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[OpenedTerminal, PendingTerminal, PendingRequest]:
        """POST /v1/sandboxes/{id}/terminal: a root shell in the sandbox.

        Where the platform offers terminals over its websocket, any live sandbox gets one, private ones included: a
        TerminalSession (``kind`` "websocket") with a ``url`` and a one-time ``token``, good for 60 seconds and one
        session. Connect with a websocket client of your own: open ``url`` offering ``subprotocols`` (or with
        ``token`` as a bearer token). ``cols`` and ``rows`` (1 to 1000) set its size, ``idle_timeout_s`` (60 to 3600)
        how long it may sit with no byte either way. When redu answers 202 (a suspended sandbox is woken first), it
        keeps no token for later and says to open it again, so the client does, up to SESSION_OPEN_ATTEMPTS requests
        in all (then StillPendingError); ``wait=False`` hands the 202 back (a PendingRequest). The token is left out of
        ``repr()`` and never put in an error by this client.

        Elsewhere, a sandbox made with ``public=True`` gets the web terminal (a root shell in the browser): a Terminal
        (``kind`` "web") with its url, username and password, once it serves. The password is answered ONCE (redu keeps
        it nowhere): keep it, or open the terminal again for a new one (the old one stops working, the url stays).
        Anyone with the url and the password has the shell. When redu answers 202, the password comes with that 202 and
        the url with the request's end: with ``wait=True`` the client joins the two; with ``wait=False`` it hands back
        a PendingTerminal holding the password. Not sent again by the client on a lost answer. 409 sandbox_not_public,
        409 terminal_busy while the terminal is being opened or closed.
        """
        return self._t.run(self._f.open_terminal(
            sandbox_id, cols=cols, rows=rows, idle_timeout_s=idle_timeout_s, wait=wait, wait_timeout=wait_timeout,
        ))

    @overload
    def close_terminal(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> TerminalClosed: ...

    @overload
    def close_terminal(
        self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[TerminalClosed, PendingRequest]: ...

    def close_terminal(
        self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[TerminalClosed, PendingRequest]:
        """DELETE /v1/sandboxes/{id}/terminal: the terminal stopped and its public name removed. The answer says what
        the stop found: only ``terminal == "stopped"`` says a running terminal was stopped; "not_stopped" means it may
        run again with its old password once the sandbox runs (close it again then, or delete the sandbox).
        ``platform_terminals`` says whether the terminals opened over the platform's websocket were ended ("ended",
        how many in ``platform_terminals_ended``) or could not be ("not_closed")."""
        return self._t.run(self._f.close_terminal(sandbox_id, wait=wait, wait_timeout=wait_timeout))

    # -- lifetime: extend ----------------------------------------------------------------------------------------------

    @overload
    def extend(
        self, sandbox_id: str, timeout_s: int, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
        idempotency_key: Optional[str] = ...,
    ) -> ExtendedSandbox: ...

    @overload
    def extend(
        self, sandbox_id: str, timeout_s: int, *, wait: bool, wait_timeout: Optional[float] = ...,
        idempotency_key: Optional[str] = ...,
    ) -> Union[ExtendedSandbox, PendingRequest]: ...

    def extend(
        self, sandbox_id: str, timeout_s: int, *, wait: bool = True, wait_timeout: Optional[float] = None,
        idempotency_key: Optional[str] = None,
    ) -> Union[ExtendedSandbox, PendingRequest]:
        """POST /v1/sandboxes/{id}/extend: the sandbox then lives ``timeout_s`` seconds from now (60 up to the account's
        longest life, limits().max_lifetime_s), never less than it already would, and where a longest life holds, at
        most that long after it was created (the platform's, ``max_expires_at``; 30 days for an account with no card
        and for the free sandbox; ``capped`` says it cut the ask). 0 takes its end away, a sandbox with no end, where
        limits() says ``no_end`` True and it has no volumes, never for the free sandbox: its ``expires_at`` is then
        None (403 no_end_needs_card, 403 free_sandbox_options for the free sandbox, 503 no_end_unavailable, or 400
        validation_error with the reason: nothing changed). An ask past the free sandbox's 30 days is a 400
        validation_error too. Returns the sandbox with its new ``expires_at``, ``previous_expires_at`` and
        ``extended`` (False when it already lived longer, or already had no end). A 202 is waited on unless
        ``wait=False``.

        Safe to call again, so it works as a keep-alive: send no ``idempotency_key`` then (a repeated key replays the
        first answer and extends nothing). Not sent again by the client on a lost answer: call it again. 409
        sandbox_deleting; 402 max_spend_reached or spend_cap_reached; 404 sandbox_not_found once it has ended.
        """
        return self._t.run(self._f.extend(
            sandbox_id, timeout_s, wait=wait, wait_timeout=wait_timeout, idempotency_key=idempotency_key,
        ))

    # -- state: pause, resume, suspend ----------------------------------------------------------------------------------

    @overload
    def pause(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxStateResult: ...

    @overload
    def pause(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Union[SandboxStateResult, PendingRequest]: ...

    def pause(self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Union[SandboxStateResult, PendingRequest]:
        """POST /v1/sandboxes/{id}/pause: its CPUs stop and it keeps its memory. While paused it runs no commands (409
        sandbox_not_running) and its public names do not answer; it is billed for its memory as while it runs, never for
        CPU, and is still deleted at its expires_at. ``already`` is True when it was paused. 409 sandbox_suspended (a
        suspended sandbox cannot be paused), 409 sandbox_state_busy while another change of it runs.

        No Idempotency-Key is ever sent with a state change (redu's replay cache keys on the credential and the key,
        whatever the route), and none is sent again by the client on a lost answer: calling again is safe."""
        return self._t.run(self._f.change_state(sandbox_id, "pause", wait=wait, wait_timeout=wait_timeout))

    @overload
    def resume(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxStateResult: ...

    @overload
    def resume(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Union[SandboxStateResult, PendingRequest]: ...

    def resume(self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Union[SandboxStateResult, PendingRequest]:
        """POST /v1/sandboxes/{id}/resume: a paused or suspended sandbox runs again as it was (``from_ == "disk"`` after
        a suspend), billed for its memory again and for CPU while busy. 409 sandbox_resume_unavailable: no room right
        now, it stays suspended with its memory and files (try again in a few minutes). Needs an account that can pay,
        as a create does (402 otherwise)."""
        return self._t.run(self._f.change_state(sandbox_id, "resume", wait=wait, wait_timeout=wait_timeout))

    @overload
    def suspend(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxStateResult: ...

    @overload
    def suspend(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Union[SandboxStateResult, PendingRequest]: ...

    def suspend(self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Union[SandboxStateResult, PendingRequest]:
        """POST /v1/sandboxes/{id}/suspend: its memory and disk are saved and its memory freed, so it is not billed for
        memory while suspended. Its programs stop until resume, or its next command (which resumes it first). It still
        counts against the account's limits and is still deleted at its expires_at. 409 sandbox_cannot_suspend while a
        command or file transfer runs in it, or a moment after its create (try again in a minute, or pause it)."""
        return self._t.run(self._f.change_state(sandbox_id, "suspend", wait=wait, wait_timeout=wait_timeout))

    # -- files ---------------------------------------------------------------------------------------------------------

    def read_file(self, sandbox_id: str, path: str) -> bytes:
        """GET /v1/sandboxes/{id}/files?path=: a whole file of at most 8 MiB. A longer one is 413 file_too_large (its
        message says the size): read it with read_large_file, iter_file_ranges or read_file_range. 404 file_not_found
        when the sandbox has no such file. ``path`` is absolute, at most 4096 characters."""
        return self._t.run(self._f.read_file(sandbox_id, path))

    def read_file_range(self, sandbox_id: str, path: str, offset: int = 0, length: Optional[int] = None) -> FileRange:
        """GET /v1/sandboxes/{id}/files?path= with a Range: ``length`` bytes from ``offset`` (to the end when it is
        None), at most 8 MiB per answer: a longer range is answered with its first 8 MiB, so read ``next`` to see where
        the part ended. 416 range_not_satisfiable when ``offset`` is at or past the end of the file."""
        return self._t.run(self._f.read_file_range(sandbox_id, path, offset, length))

    def iter_file_ranges(
        self, sandbox_id: str, path: str, *, offset: int = 0, chunk_size: int = FILE_READ_MAX_BYTES,
    ) -> Iterator[FileRange]:
        """A file of any size, part by part (at most ``chunk_size``, 8 MiB, per request) from ``offset``, each part as
        it comes, so a large file never has to be held whole. Ends at the end of the file (its size, an empty part, or
        a 416 past the end). An empty file yields nothing."""
        off: Optional[int] = offset
        chunk = min(chunk_size, FILE_READ_MAX_BYTES)
        while off is not None:
            part = self._t.run(self._f.next_file_range(sandbox_id, path, off, chunk))
            if part is None:
                return
            yield part
            off = next_offset(part, off)

    def read_large_file(
        self, sandbox_id: str, path: str, *, offset: int = 0, chunk_size: int = FILE_READ_MAX_BYTES,
    ) -> bytes:
        """A file of any size, read in ranges (iter_file_ranges) and joined."""
        return self._t.run(self._f.read_large_file(sandbox_id, path, offset, chunk_size))

    def write_file(self, sandbox_id: str, path: str, data: FileData, *, mode: Union[str, int, None] = None) -> WrittenFile:
        """PUT /v1/sandboxes/{id}/files?path=: ``data`` (bytes, or a str written as UTF-8) written to ``path``, replacing
        a file that is there and creating missing parent folders. ``mode`` sets its permission bits ("644", "0755", or
        an int such as 0o644). At most 12517376 bytes (12 MiB less 64 KiB): a larger one is refused (ValueError) before
        anything is sent. Not sent again by the client on a lost answer (writing the same bytes again is safe)."""
        return self._t.run(self._f.write_file(sandbox_id, path, data, mode))

    # -- background commands -------------------------------------------------------------------------------------------

    def start_command(
        self, sandbox_id: str, command: Optional[str] = None, *, argv: Optional[Sequence[str]] = None,
        env: Optional[Mapping[str, str]] = None, cwd: Optional[str] = None, stdin: Optional[str] = None,
        timeout_ms: Optional[int] = None, idempotency_key: Optional[str] = None, max_attempts: int = 4,
    ) -> StartedCommand:
        """POST /v1/sandboxes/{id}/commands: a command started in the background (at most an hour, ``timeout_ms``),
        returned at once with its state. Read its output with get_command, follow_command or wait_for_command; end it
        with stop_command. At most 16 run at once per sandbox (429 sandbox_busy).

        It is sent within 30 s of its request or never, as with exec, and follows exec's rules for a lost answer and its
        Idempotency-Key: the same key never starts it twice. Every error carries ``ran`` and ``idempotency_key``."""
        return self._t.run(self._f.start_command(
            sandbox_id, command=command, argv=argv, env=env, cwd=cwd, stdin=stdin, timeout_ms=timeout_ms,
            idempotency_key=idempotency_key, max_attempts=max_attempts,
        ))

    def list_commands(self, sandbox_id: str) -> List[Command]:
        """GET /v1/sandboxes/{id}/commands: the running background commands and the last 32 that ended."""
        return self._t.run(self._f.list_commands(sandbox_id))

    def get_command(
        self, sandbox_id: str, command_id: str, *, stdout_offset: Optional[int] = None,
        stderr_offset: Optional[int] = None, wait_ms: Optional[int] = None,
    ) -> CommandOutput:
        """GET /v1/sandboxes/{id}/commands/{command_id}: the command and its output past the offsets (each stream from
        0 by default). With ``wait_ms`` (up to 20000) redu waits for output past the offsets, or the command's end. Ask
        again from ``stdout_next`` and ``stderr_next``. 404 command_not_found once it is forgotten."""
        return self._t.run(self._f.get_command(
            sandbox_id, command_id, stdout_offset=stdout_offset, stderr_offset=stderr_offset, wait_ms=wait_ms,
        ))

    def stop_command(self, sandbox_id: str, command_id: str, signal: CommandSignal = "TERM") -> Command:
        """DELETE /v1/sandboxes/{id}/commands/{command_id}: ``signal`` (TERM by default) sent to the command and what it
        started. Its end then shows in get_command. A command that has ended is answered as it is."""
        return self._t.run(self._f.stop_command(sandbox_id, command_id, signal))

    def follow_command(
        self, sandbox_id: str, command_id: str, *, stdout_offset: int = 0, stderr_offset: int = 0,
        wait_ms: int = COMMAND_WAIT_MAX_MS, timeout: Optional[float] = None,
    ) -> Iterator[CommandOutput]:
        """A background command's output as it comes: get_command again and again from where the last answer ended,
        each waiting up to ``wait_ms`` for more, until the command has ended and all its output is read. Yields each
        answer that carries output, and the last one. ``timeout`` (seconds) stops following with WaitTimeoutError
        while the command runs on."""
        f = Follower(stdout_offset, stderr_offset, wait_ms, timeout, self._f.command_path(sandbox_id, command_id))
        while True:
            o = self._t.run(self._f.get_command(
                sandbox_id, command_id, stdout_offset=f.stdout_offset, stderr_offset=f.stderr_offset, wait_ms=f.wait(),
            ))
            if f.take(o):
                yield o
            if f.finished():
                return

    def wait_for_command(
        self, sandbox_id: str, command_id: str, *, stdout_offset: int = 0, stderr_offset: int = 0,
        wait_ms: int = COMMAND_WAIT_MAX_MS, timeout: Optional[float] = None,
    ) -> CommandEnd:
        """follow_command to the command's end, with its output joined. The sandbox keeps the last 1 MiB of each
        stream, so output written faster than it is read can be lost: ``stdout_lost`` and ``stderr_lost`` count it."""
        return self._t.run(self._f.wait_for_command(
            sandbox_id, command_id, stdout_offset=stdout_offset, stderr_offset=stderr_offset, wait_ms=wait_ms,
            timeout=timeout,
        ))

    # -- snapshots -----------------------------------------------------------------------------------------------------

    @overload
    def take_snapshot(
        self, sandbox_id: str, name: Optional[str] = ..., *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
        idempotency_key: Optional[str] = ...,
    ) -> Snapshot: ...

    @overload
    def take_snapshot(
        self, sandbox_id: str, name: Optional[str] = ..., *, wait: bool, wait_timeout: Optional[float] = ...,
        idempotency_key: Optional[str] = ...,
    ) -> Union[Snapshot, PendingRequest]: ...

    def take_snapshot(
        self, sandbox_id: str, name: Optional[str] = None, *, wait: bool = True, wait_timeout: Optional[float] = None,
        idempotency_key: Optional[str] = None,
    ) -> Union[Snapshot, PendingRequest]:
        """POST /v1/sandboxes/{id}/snapshots: a snapshot of a running or paused sandbox (its files, memory and running
        programs), once it is taken. The sandbox pauses for about a second while it is written. ``name`` is optional (1
        to 255 characters). A 202 is waited on unless ``wait=False``. The snapshot is kept until it is deleted, also
        after the sandbox is gone, on the server the sandbox runs on: it is not a backup.

        Never sent again by the client on a lost answer: the take may still be running, and may have taken the snapshot.
        409 sandbox_busy_for_snapshot (a command or a file transfer runs in it), snapshot_not_possible (not running or
        paused), snapshot_limit_reached, snapshot_in_progress (one take per sandbox at a time). 503 snapshot_not_taken
        (SnapshotNotTakenError): nothing kept, safe to take again. 503 snapshot_outcome_unknown
        (SnapshotOutcomeUnknownError): it MAY have been taken, and if it was, it is never listed (list_snapshots() cannot
        show it), yet it counts against your snapshot limit. Wait a few minutes before you take another."""
        return self._t.run(self._f.take_snapshot(
            sandbox_id, name, wait=wait, wait_timeout=wait_timeout, idempotency_key=idempotency_key,
        ))

    def list_snapshots(self) -> List[Snapshot]:
        """GET /v1/sandboxes/snapshots: your snapshots, oldest first, each with its status."""
        return self._t.run(self._f.list_snapshots())

    def get_snapshot(self, snapshot_id: str) -> Snapshot:
        """GET /v1/sandboxes/snapshots/{snapshot_id}: one snapshot. 404 snapshot_not_found when it is not yours or is
        gone."""
        return self._t.run(self._f.get_snapshot(snapshot_id))

    @overload
    def delete_snapshot(self, snapshot_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> None: ...

    @overload
    def delete_snapshot(self, snapshot_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Optional[PendingRequest]: ...

    def delete_snapshot(self, snapshot_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Optional[PendingRequest]:
        """DELETE /v1/sandboxes/snapshots/{snapshot_id}: returns once the snapshot is gone. Sandboxes made from it keep
        running. A 202 is waited on unless ``wait=False``. 409 snapshot_deleting while it is still being taken or
        another delete holds it: try again in a minute."""
        return self._t.run(self._f.delete_snapshot(snapshot_id, wait=wait, wait_timeout=wait_timeout))

    # -- fork ----------------------------------------------------------------------------------------------------------

    @overload
    def fork(
        self, sandbox_id: str, *, name: Optional[str] = ..., timeout_s: Optional[int] = ...,
        env: Optional[Mapping[str, str]] = ..., max_spend: Optional[float] = ..., wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ..., idempotency_key: Optional[str] = ..., idle_pause_s: Optional[int] = ...,
    ) -> Sandbox: ...

    @overload
    def fork(
        self, sandbox_id: str, *, name: Optional[str] = ..., timeout_s: Optional[int] = ...,
        env: Optional[Mapping[str, str]] = ..., max_spend: Optional[float] = ..., wait: bool,
        wait_timeout: Optional[float] = ..., idempotency_key: Optional[str] = ..., idle_pause_s: Optional[int] = ...,
    ) -> Union[Sandbox, PendingRequest]: ...

    def fork(
        self, sandbox_id: str, *, name: Optional[str] = None, timeout_s: Optional[int] = None,
        env: Optional[Mapping[str, str]] = None, max_spend: Optional[float] = None, wait: bool = True,
        wait_timeout: Optional[float] = None, idempotency_key: Optional[str] = None, idle_pause_s: Optional[int] = None,
    ) -> Union[Sandbox, PendingRequest]:
        """POST /v1/sandboxes/{id}/fork: a NEW sandbox that is a running copy of a running or paused one as it is now
        (its files, memory and running programs), at its template and size, once it runs. The original goes on. The
        copy has its own id (``forked_from`` names the original), its own lifetime (``timeout_s``, 60 up to
        limits().max_lifetime_s, 3600 by default; never 0: extend the copy for no end), ``env`` and ``max_spend`` (the
        original's are not copied), and keeps the original's egress rules.
        ``idle_pause_s`` (0 to 86400) gives the copy its own idle pause; left out, the copy keeps the original's. A 202
        is waited on unless ``wait=False``.

        Never sent again by the client on a lost answer: the fork may still be running, and a second one makes a second
        copy. 409 fork_not_now (a command or a file transfer runs in it: fork it between commands), fork_unsupported,
        sandbox_not_running; 503 fork_no_room (its server is full: try again in a few minutes)."""
        return self._t.run(self._f.fork(
            sandbox_id, name=name, timeout_s=timeout_s, env=env, max_spend=max_spend, wait=wait,
            wait_timeout=wait_timeout, idempotency_key=idempotency_key, idle_pause_s=idle_pause_s,
        ))

    # -- egress: the connection log ------------------------------------------------------------------------------------

    def egress_log(self, sandbox_id: str, since: int = 0, limit: Optional[int] = None) -> EgressLogPage:
        """GET /v1/sandboxes/{id}/egress/log: one page of the sandbox's outbound connections after ``since`` (the log's
        own counter: 0 for its start, or the last page's ``next_since``), at most ``limit`` events (1 to 500, 200 by
        default). Ask again from ``next_since`` while ``more`` is True; a page can be empty while ``more`` is True."""
        return self._t.run(self._f.egress_log(sandbox_id, since, limit))

    def iter_egress_events(self, sandbox_id: str, *, since: int = 0, limit: Optional[int] = None) -> Iterator[EgressEvent]:
        """The sandbox's connection log from ``since`` to its end as it is now: egress_log page after page from each
        page's ``next_since``, each event in order. It ends at a page that says ``more`` False (or, from an answer
        without ``more``, at an empty page), and never asks twice from the same place. To read on later, start from the
        last event's ``seq``."""
        f = EgressFollower(since, limit)
        while True:
            page = self._t.run(self._f.egress_log(sandbox_id, f.since, f.limit))
            yield from f.take(page)
            if f.finished():
                return

    # -- resize --------------------------------------------------------------------------------------------------------

    @overload
    def resize(
        self, sandbox_id: str, *, vcpus: Optional[int] = ..., memory_mb: Optional[int] = ..., wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ...,
    ) -> ResizedSandbox: ...

    @overload
    def resize(
        self, sandbox_id: str, *, vcpus: Optional[int] = ..., memory_mb: Optional[int] = ..., wait: bool,
        wait_timeout: Optional[float] = ...,
    ) -> Union[ResizedSandbox, PendingRequest]: ...

    def resize(
        self, sandbox_id: str, *, vcpus: Optional[int] = None, memory_mb: Optional[int] = None, wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> Union[ResizedSandbox, PendingRequest]:
        """POST /v1/sandboxes/{id}/resize: a running sandbox's vCPUs (1 to 4) and memory (1024 to 8192 MB, in 2 MB steps
        within the range its template allows), live: nothing restarts, and its files and programs stay. Returns the
        sandbox at its new size, with ``resized_from``, ``resized_to`` and its ``price`` at that size; it is billed at
        the new size from then on. A 202 is waited on through sandbox-resize-{id} unless ``wait=False``.

        The size is a target, not a step, so calling it again for the same size is safe; the client never sends it
        twice by itself, and never with an Idempotency-Key. 409 resize_not_available (its template cannot be resized),
        resize_busy (one is under way), resize_refused (no room right now: try again in a minute), sandbox_not_running
        (resume it first), quota_exceeded; 400 resize_out_of_range; 429 resize_limit_reached; 502 resize_failed
        (ResizeFailedError: nothing changed), resize_incomplete and resize_outcome_unknown (ResizeIncompleteError,
        ResizeOutcomeUnknownError: get() shows the size it has, which is what it is billed at). The free sandbox keeps
        its size: 403 free_sandbox_size (a paid sandbox, or a paid fork of it, can be any size)."""
        return self._t.run(self._f.resize(sandbox_id, vcpus=vcpus, memory_mb=memory_mb, wait=wait, wait_timeout=wait_timeout))

    # -- a change of egress rules --------------------------------------------------------------------------------------

    @overload
    def change_egress(
        self, sandbox_id: str, egress: Union[EgressPolicy, Mapping[str, Any]], *, wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ...,
    ) -> EgressChanged: ...

    @overload
    def change_egress(
        self, sandbox_id: str, egress: Union[EgressPolicy, Mapping[str, Any]], *, wait: bool,
        wait_timeout: Optional[float] = ...,
    ) -> Union[EgressChanged, PendingRequest]: ...

    def change_egress(
        self, sandbox_id: str, egress: Union[EgressPolicy, Mapping[str, Any]], *, wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> Union[EgressChanged, PendingRequest]:
        """PUT /v1/sandboxes/{id}/egress: replaces the egress rules of a running or paused sandbox, live, with the same
        body, rules and limits as create's ``egress`` (an EgressPolicy, or a dict as the API takes it). Nothing
        restarts; the open connections the new rules refuse are closed. ``EgressPolicy("allow")`` removes every rule.
        Returns an EgressChanged: the sandbox's id, its ``egress`` as every read shows it from now on, and
        ``connections_closed``. A 202 is waited on through sandbox-egress-rules-{id} unless ``wait=False``.

        Sending the same rules again is safe, but the client never sends them twice by itself. One change of a
        sandbox's rules runs at a time: 409 egress_change_busy. 409 egress_change_unavailable (the platform cannot
        change a running sandbox's rules yet: create one with the rules you need), egress_change_unsupported (it
        started before its rules could be changed), egress_not_filtered, sandbox_suspended (resume it first),
        sandbox_changing (another change of it is under way: try again in a moment), sandbox_ending,
        sandbox_not_running; 400 egress_rules_refused; 502 egress_change_outcome_unknown
        (EgressChangeOutcomeUnknownError: the change may have been made, send the same rules again)."""
        return self._t.run(self._f.change_egress(sandbox_id, egress, wait=wait, wait_timeout=wait_timeout))

    # -- the audit log -------------------------------------------------------------------------------------------------

    def audit_log(
        self, sandbox_id: str, since: int = 0, limit: Optional[int] = None, *, kind: Union[str, Sequence[str], None] = None,
    ) -> AuditLogPage:
        """GET /v1/sandboxes/{id}/audit: one page of the sandbox's own event log after ``since`` (0 for its start, or
        the last page's ``next_since``), oldest first, at most ``limit`` records (1 to 500, 200 by default): each
        command and file read or write sent to it through the API, its outbound connections, the programs started and
        ended inside it, the rule decisions that refuse something, and the machine's own life. Each event's ``raw`` is
        the record as the sandbox service wrote it, unchanged, with its chain fields ``prev`` and ``h``
        (verify_audit_chain checks them); a record redu cannot answer whole comes withheld in its place.

        ``kind``: a kind or a family of kinds (exec, exec.request, file, file.write, egress, proc, rule, vm), or a list
        of up to 10; left out, every kind. With it only each record's own h can be checked (``chain=False``). A read
        changes nothing, so a 202, a lost answer or a 429 too_many_log_reads is read again. 502 event_log_unreadable
        (EventLogUnreadableError): the log cannot be read past that since. Read only while the sandbox exists."""
        return self._t.run(self._f.audit_log(sandbox_id, since, limit, kind))

    def iter_audit_events(
        self, sandbox_id: str, *, since: int = 0, limit: Optional[int] = None, kind: Union[str, Sequence[str], None] = None,
    ) -> Iterator[AuditEvent]:
        """The sandbox's audit log from ``since`` to its end as it is now: audit_log page after page from each page's
        ``next_since``, each event in order. It ends at a page that says ``more`` False, and never asks twice from the
        same place. To read on later, start from the last event's ``seq``."""
        f = AuditFollower(since, limit)
        while True:
            page = self._t.run(self._f.audit_log(sandbox_id, f.since, f.limit, kind))
            yield from f.take(page)
            if f.finished():
                return

    # -- lifecycle: idle pause, lifetime and spend cap in one place ----------------------------------------------------

    def get_lifecycle(self, sandbox_id: str) -> SandboxLifecycle:
        """GET /v1/sandboxes/{id}/lifecycle: what puts the sandbox to sleep and what ends it: its idle pause
        (``idle_pause_s``, and whether it can be changed now), its end (``expires_at``, ``max_expires_at``), and its
        spend against its cap (``spend``, ``max_spend``, and the API key's monthly cap). A read: a 202 or a lost answer
        is read again (still_pending after three tries). 404 sandbox_not_found."""
        return self._t.run(self._f.get_lifecycle(sandbox_id))

    @overload
    def set_lifecycle(
        self, sandbox_id: str, *, timeout_s: Optional[int] = ..., max_spend: Union[float, None, _Unset] = ...,
        idle_pause_s: Optional[int] = ..., wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
    ) -> LifecycleChanged: ...

    @overload
    def set_lifecycle(
        self, sandbox_id: str, *, timeout_s: Optional[int] = ..., max_spend: Union[float, None, _Unset] = ...,
        idle_pause_s: Optional[int] = ..., wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[LifecycleChanged, PendingRequest]: ...

    def set_lifecycle(
        self, sandbox_id: str, *, timeout_s: Optional[int] = None, max_spend: Union[float, None, _Unset] = _UNSET,
        idle_pause_s: Optional[int] = None, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[LifecycleChanged, PendingRequest]:
        """PUT /v1/sandboxes/{id}/lifecycle: changes what ends the sandbox in one place, each field by its own rule, a
        field left out staying as it is: ``timeout_s`` as extend does (60 up to limits().max_lifetime_s, never 0: no
        end is asked with extend; it never shortens its life), ``max_spend`` a new cap in GBP above what it has cost so
        far (0.10 to 1000; ``max_spend=None`` removes the cap, while leaving it out keeps it), ``idle_pause_s`` a new
        idle pause (0 to 86400; 0 never pauses it). At least one of them, else ValueError before sending. Answered with
        the lifecycle after the change and ``changed``, what it did. A 202 is waited on through
        GET /v1/sandboxes/requests/sandbox-lifecycle-{id} unless ``wait=False``.

        Sending the same change again is safe; the client never sends it twice by itself, and never with an
        Idempotency-Key. One change of a sandbox's lifecycle runs at a time: 409 lifecycle_busy. 409
        max_spend_below_spend, idle_pause_not_changeable, idle_pause_change_unsupported, sandbox_deleting; 402
        max_spend_reached, spend_cap_reached; 503 usage_not_current (try again in a few minutes); 502
        idle_pause_outcome_unknown (IdlePauseOutcomeUnknownError). A change that failed after its idle pause or its cap
        was applied says so in the error's ``details["applied"]``. The free sandbox costs nothing, so it takes no
        ``max_spend``, a cap or None (403 free_sandbox_options), and its ``timeout_s`` stays within its 30 days from its
        create (400 validation_error past them)."""
        return self._t.run(self._f.set_lifecycle(
            sandbox_id, timeout_s=timeout_s, max_spend=max_spend, idle_pause_s=idle_pause_s, wait=wait,
            wait_timeout=wait_timeout,
        ))

    # -- the account's limits and its ended sandboxes ----------------------------------------------------------------

    def limits(self) -> SandboxLimits:
        """GET /v1/sandboxes/limits: the account's sandbox limits (sandboxes, vCPUs, memory, disk, snapshots), what
        counts against them now and what is left; how long its sandboxes may live (``max_lifetime_s``, and ``no_end``:
        whether it may ask for a sandbox with no end now); and its free sandbox (``free_sandbox``: whether it can have
        it now, its hours used and left this month, and its own longest life, 30 days, never no end). Those three are
        None when redu does not answer them, and so is each field of ``free_sandbox`` that redu leaves out. A read: a
        202 or a lost answer is read again."""
        return self._t.run(self._f.limits())

    def list_ended(self, *, limit: Optional[int] = None, cursor: Optional[str] = None) -> EndedSandboxPage:
        """GET /v1/sandboxes?state=ended: one page of the sandboxes that ended in the last 7 days, newest end first,
        from redu's own record: each with when and why it ended (``end_reason``: deleted, expired, max_spend,
        key_spend_cap, lost for a sandbox with no end that a hardware failure ended, or None) and what it cost.
        ``limit`` 1 to 100 (ENDED_PAGE_MAX_LIMIT; 50 by default); ``cursor`` the last page's ``next_cursor``, which is
        None on the last page."""
        return self._t.run(self._f.list_ended(limit, cursor))

    def get_ended(self, sandbox_id: str) -> EndedSandbox:
        """GET /v1/sandboxes/{id}?state=ended: one sandbox that ended in the last 7 days. 404 sandbox_not_found
        otherwise (also for a live one)."""
        return self._t.run(self._f.get_ended(sandbox_id))

    # -- templates built from container images ------------------------------------------------------------------------

    @overload
    def build_template(
        self, name: str, image: str, *, vcpus: Optional[int] = ..., memory_mb: Optional[int] = ...,
        disk_gb: Optional[int] = ..., registry_auth: RegistryAuthInput = ..., wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ...,
    ) -> TemplateBuild: ...

    @overload
    def build_template(
        self, name: str, image: str, *, vcpus: Optional[int] = ..., memory_mb: Optional[int] = ...,
        disk_gb: Optional[int] = ..., registry_auth: RegistryAuthInput = ..., wait: bool,
        wait_timeout: Optional[float] = ...,
    ) -> Union[TemplateBuild, PendingRequest]: ...

    def build_template(
        self, name: str, image: str, *, vcpus: Optional[int] = None, memory_mb: Optional[int] = None,
        disk_gb: Optional[int] = None, registry_auth: RegistryAuthInput = None, wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> Union[TemplateBuild, PendingRequest]:
        """POST /v1/sandboxes/templates/builds: a private template of your account built from a container image.

        ``name``: 1 to 100 letters, digits, '.', '_' and '-', starting with a letter or a digit. ``image``:
        [registry/]repository[:tag][@sha256:digest], Docker Hub when no registry is named, such as python:3.12 or
        ghcr.io/owner/app:1.0; never credentials in it. ``vcpus`` (1 to 4), ``memory_mb`` (one of SANDBOX_MEMORY_MB,
        1024 when left out) and ``disk_gb`` (1 to 10, enough for what the image unpacks to) are its sandboxes' defaults.
        ``registry_auth`` (a RegistryAuth, or a dict with username and password) is for a private image: sent once, for
        this build, never stored, logged or answered by redu, and never echoed by this client.

        Answered with the build (status queued) once redu has accepted it; it then goes on by itself (pulling,
        unpacking, building, uploading, registering) to done, with its ``template_id``, or failed, with its ``error``:
        get_template_build reads it with its log. A 202 is waited on through
        GET /v1/sandboxes/requests/sandbox-template-build-{uuid} unless ``wait=False``. Once it is done,
        create(build.template_id) makes sandboxes from it. A built template is billed as stored data, as a snapshot
        is, from when its build is done until delete_template deletes it; the build itself costs nothing.

        One build runs at a time per account (409 template_build_in_progress), so a repeat never starts two; the client
        never repeats it by itself. 409 template_name_taken, template_limit_reached, template_builds_unavailable; 429
        template_build_rate_limited (never sent again by the client); 400 template_build_refused; 402
        spend_cap_reached."""
        return self._t.run(self._f.build_template(
            name, image, vcpus=vcpus, memory_mb=memory_mb, disk_gb=disk_gb, registry_auth=registry_auth, wait=wait,
            wait_timeout=wait_timeout,
        ))

    def list_template_builds(self) -> List[TemplateBuild]:
        """GET /v1/sandboxes/templates/builds: your template builds, newest first, as redu last recorded them."""
        return self._t.run(self._f.list_template_builds())

    def get_template_build(self, build_id: str) -> TemplateBuild:
        """GET /v1/sandboxes/templates/builds/{build_id}: one build as it is now, with its log. 404
        template_build_not_found."""
        return self._t.run(self._f.get_template_build(build_id))

    def cancel_template_build(self, build_id: str) -> TemplateBuildCancel:
        """DELETE /v1/sandboxes/templates/builds/{build_id}: a build still running is cancelled ("cancelling": it stops
        at its next step, cleans up and then reads failed; cancel it again to forget it), one that is registering its
        template can no longer be stopped ("finishing"), and one that ended is forgotten ("forgotten": no longer listed;
        the template it made stays, billed until delete_template deletes it). "pending": redu had no answer within its
        wait; cancel it again in a moment (list_template_builds shows the build until it is forgotten). 404
        template_build_not_found."""
        return self._t.run(self._f.cancel_template_build(build_id))

    @overload
    def delete_template(self, template_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> None: ...

    @overload
    def delete_template(self, template_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Optional[PendingRequest]: ...

    def delete_template(self, template_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Optional[PendingRequest]:
        """DELETE /v1/sandboxes/templates/{template_id}: one of your built templates deleted, and its storage charge
        ended. Sandboxes made from it keep running. Returns once it is gone (204); a 202 is waited on through
        GET /v1/sandboxes/requests/sandbox-template-delete-{template_id}-{uuid} unless ``wait=False``. 404
        template_not_found for a template your account did not build; 409 template_in_use while snapshots need it (the
        error's ``details["snapshots"]`` names them: delete those first)."""
        return self._t.run(self._f.delete_template(template_id, wait=wait, wait_timeout=wait_timeout))

    # -- secrets bound to hosts ----------------------------------------------------------------------------------------

    @overload
    def set_secrets(
        self, sandbox_id: str, secrets: SecretsInput, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
    ) -> SandboxSecrets: ...

    @overload
    def set_secrets(
        self, sandbox_id: str, secrets: SecretsInput, *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[SandboxSecrets, PendingRequest]: ...

    def set_secrets(
        self, sandbox_id: str, secrets: SecretsInput, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[SandboxSecrets, PendingRequest]:
        """PUT /v1/sandboxes/{id}/secrets: the sandbox's secrets bound to hosts replaced by ``secrets`` (each a
        SecretInput, or a dict with name, value and hosts), values included: a value is never shown back, so a change
        sends them all, and [] removes them. Answered with the secrets it has now, names and hosts only. A value is
        never echoed by this client, in an answer or an error. The values live in the sandbox's own memory; to keep the
        sandbox through the platform's maintenance (an update or a planned restart) they are written into its saved
        state on the server it runs on, readable by the platform only, and removed when it is brought back. A 202 is
        waited on through GET /v1/sandboxes/requests/sandbox-secrets-{id} unless ``wait=False``. One change at a time:
        409 secrets_change_busy. 409 secrets_unavailable, secrets_unsupported, secrets_need_egress_filtering,
        sandbox_not_running; 400 secrets_refused; 502 secrets_failed, secrets_outcome_unknown
        (SecretsOutcomeUnknownError: send the same list again)."""
        return self._t.run(self._f.set_secrets(sandbox_id, secrets, wait=wait, wait_timeout=wait_timeout))

    @overload
    def remove_secrets(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxSecrets: ...

    @overload
    def remove_secrets(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Union[SandboxSecrets, PendingRequest]: ...

    def remove_secrets(
        self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[SandboxSecrets, PendingRequest]:
        """DELETE /v1/sandboxes/{id}/secrets: every secret of the sandbox removed. It always works, whatever the
        account's billing state. Answered and waited on as set_secrets."""
        return self._t.run(self._f.remove_secrets(sandbox_id, wait=wait, wait_timeout=wait_timeout))

    # -- SSH -----------------------------------------------------------------------------------------------------------

    def get_ssh(self, sandbox_id: str) -> SandboxSsh:
        """GET /v1/sandboxes/{id}/ssh: whether the sandbox's SSH server runs, its authorized keys (type, fingerprint,
        comment), its host keys with the known_hosts lines that pin them, and how to connect (``connect``: an
        ssh_config block and the ssh command). A read: a 202 or a lost answer is read again. 409 ssh_unavailable."""
        return self._t.run(self._f.get_ssh(sandbox_id))

    @overload
    def add_ssh_key(self, sandbox_id: str, key: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxSsh: ...

    @overload
    def add_ssh_key(self, sandbox_id: str, key: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Union[SandboxSsh, PendingRequest]: ...

    def add_ssh_key(
        self, sandbox_id: str, key: str, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[SandboxSsh, PendingRequest]:
        """POST /v1/sandboxes/{id}/ssh/keys: one public key (the one line of a .pub file) added, and the sandbox's SSH
        server started with it (keys only, root). Answered with the sandbox's SSH; a key already there is answered as
        it is. A 202 is waited on through GET /v1/sandboxes/requests/sandbox-ssh-keys-{id} unless ``wait=False``. An API
        key needs sandbox:ssh. 409 ssh_keys_busy, ssh_unavailable, ssh_unsupported (its template has no SSH server),
        ssh_keys_revoked; 400 ssh_key_refused; 403 denied_by_sandbox_rules; 502 ssh_failed, ssh_outcome_unknown
        (SshOutcomeUnknownError: get_ssh, then add it again)."""
        return self._t.run(self._f.add_ssh_key(sandbox_id, key, wait=wait, wait_timeout=wait_timeout))

    @overload
    def remove_ssh_key(
        self, sandbox_id: str, fingerprint: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
    ) -> SandboxSsh: ...

    @overload
    def remove_ssh_key(
        self, sandbox_id: str, fingerprint: str, *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[SandboxSsh, PendingRequest]: ...

    def remove_ssh_key(
        self, sandbox_id: str, fingerprint: str, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[SandboxSsh, PendingRequest]:
        """DELETE /v1/sandboxes/{id}/ssh/keys?fingerprint=: one key removed by its SHA256 fingerprint (as get_ssh lists
        it, or ssh-keygen -lf prints it). A key already gone is answered as it is. It always works, whatever the
        account's billing state. Answered and waited on as add_ssh_key."""
        return self._t.run(self._f.remove_ssh_key(sandbox_id, fingerprint, wait=wait, wait_timeout=wait_timeout))

    @overload
    def remove_all_ssh_keys(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxSsh: ...

    @overload
    def remove_all_ssh_keys(
        self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[SandboxSsh, PendingRequest]: ...

    def remove_all_ssh_keys(
        self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[SandboxSsh, PendingRequest]:
        """DELETE /v1/sandboxes/{id}/ssh/keys?all=true: every key removed and the SSH server stopped, which also ends
        the SSH sessions open through the platform. It never waits behind another change of the keys. A 202 is waited
        on through GET /v1/sandboxes/requests/sandbox-ssh-revoke-{id} unless ``wait=False``."""
        return self._t.run(self._f.remove_all_ssh_keys(sandbox_id, wait=wait, wait_timeout=wait_timeout))

    @overload
    def open_ssh(self, sandbox_id: str, *, idle_timeout_s: Optional[int] = ..., wait: Literal[True] = ...) -> SshSession: ...

    @overload
    def open_ssh(self, sandbox_id: str, *, idle_timeout_s: Optional[int] = ..., wait: bool) -> Union[SshSession, PendingRequest]: ...

    def open_ssh(
        self, sandbox_id: str, *, idle_timeout_s: Optional[int] = None, wait: bool = True,
    ) -> Union[SshSession, PendingRequest]:
        """POST /v1/sandboxes/{id}/ssh: ONE SSH connection to the sandbox through the platform, any live sandbox of
        yours, private ones included: a websocket ``url`` and a one-time ``token`` (60 seconds, once), the
        ``known_hosts`` lines to pin, and ``ssh``, a ready command for that one connection (it needs websocat). The
        sandbox's SSH server still asks for one of its keys (add_ssh_key). ``idle_timeout_s``: 60 to 3600 seconds with
        no byte either way before it closes. When redu answers 202 (a suspended sandbox is woken first), it keeps no
        token for later, so the client asks again, up to SESSION_OPEN_ATTEMPTS requests in all (then
        StillPendingError); ``wait=False`` hands the 202 back. An API key needs sandbox:ssh_connect. The token is left
        out of ``repr()`` and never put in an error by this client. 409 ssh_unavailable, sandbox_not_running."""
        return self._t.run(self._f.open_ssh(sandbox_id, idle_timeout_s=idle_timeout_s, wait=wait))

    # -- requests ------------------------------------------------------------------------------------------------------

    def get_request(self, workflow_id: str) -> RequestState:
        """GET /v1/sandboxes/requests/{workflow_id}, read once: still running (``done`` False), or how it ended. A
        request that ended in a failure is raised as the ReduError it ended with, with ``workflow_id`` set."""
        return self._t.run(self._f.get_request(workflow_id))

    def wait_for_request(self, workflow_id: str, timeout: Optional[float] = None) -> RequestState:
        """get_request until the request has ended (default: the longest that kind of request can run). Raises
        WaitTimeoutError (code wait_timeout) when it is still running at the end of the wait."""
        return self._t.run(self._f.wait_for_request(workflow_id, timeout))


class AsyncSandboxes:
    """The async form of Sandboxes: the same methods, awaited. See Sandboxes for what each one does."""

    def __init__(self, transport: AsyncTransport) -> None:
        self._t = transport
        self._f = Flows(transport.o)

    async def templates(self) -> List[Template]:
        return await self._t.run(self._f.templates())

    async def list(self) -> List[Sandbox]:
        return await self._t.run(self._f.list())

    async def get(self, sandbox_id: str) -> Sandbox:
        return await self._t.run(self._f.get(sandbox_id))

    @overload
    async def create(
        self, template: Optional[str] = ..., *, snapshot: Optional[str] = ..., name: Optional[str] = ...,
        timeout_s: Optional[int] = ..., env: Optional[Mapping[str, str]] = ..., public: Optional[bool] = ...,
        max_spend: Optional[float] = ..., egress: EgressInput = ..., wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ..., idempotency_key: Optional[str] = ...,
        vcpus: Optional[int] = ..., memory_mb: Optional[int] = ..., disk_gb: Optional[int] = ...,
        network_id: Optional[str] = ..., volumes: VolumesInput = ..., idle_pause_s: Optional[int] = ...,
        secrets: Optional[SecretsInput] = ..., free: Optional[bool] = ...,
    ) -> Sandbox: ...

    @overload
    async def create(
        self, template: Optional[str] = ..., *, snapshot: Optional[str] = ..., name: Optional[str] = ...,
        timeout_s: Optional[int] = ..., env: Optional[Mapping[str, str]] = ..., public: Optional[bool] = ...,
        max_spend: Optional[float] = ..., egress: EgressInput = ..., wait: bool, wait_timeout: Optional[float] = ...,
        idempotency_key: Optional[str] = ...,
        vcpus: Optional[int] = ..., memory_mb: Optional[int] = ..., disk_gb: Optional[int] = ...,
        network_id: Optional[str] = ..., volumes: VolumesInput = ..., idle_pause_s: Optional[int] = ...,
        secrets: Optional[SecretsInput] = ..., free: Optional[bool] = ...,
    ) -> Union[Sandbox, PendingRequest]: ...

    async def create(
        self, template: Optional[str] = None, *, snapshot: Optional[str] = None, name: Optional[str] = None,
        timeout_s: Optional[int] = None, env: Optional[Mapping[str, str]] = None, public: Optional[bool] = None,
        max_spend: Optional[float] = None, egress: EgressInput = None, wait: bool = True,
        wait_timeout: Optional[float] = None, idempotency_key: Optional[str] = None,
        vcpus: Optional[int] = None, memory_mb: Optional[int] = None, disk_gb: Optional[int] = None,
        network_id: Optional[str] = None, volumes: VolumesInput = None, idle_pause_s: Optional[int] = None,
        secrets: Optional[SecretsInput] = None, free: Optional[bool] = None,
    ) -> Union[Sandbox, PendingRequest]:
        return await self._t.run(self._f.create(
            template, snapshot=snapshot, name=name, timeout_s=timeout_s, env=env, public=public, max_spend=max_spend,
            egress=egress, wait=wait, wait_timeout=wait_timeout, idempotency_key=idempotency_key, vcpus=vcpus,
            memory_mb=memory_mb, disk_gb=disk_gb, network_id=network_id, volumes=volumes, idle_pause_s=idle_pause_s,
            secrets=secrets, free=free,
        ))

    async def exec(
        self, sandbox_id: str, command: Optional[str] = None, *, argv: Optional[Sequence[str]] = None,
        env: Optional[Mapping[str, str]] = None, cwd: Optional[str] = None, stdin: Optional[str] = None,
        timeout_ms: Optional[int] = None, idempotency_key: Optional[str] = None, max_attempts: int = 4,
    ) -> ExecResult:
        return await self._t.run(self._f.exec(
            sandbox_id, command=command, argv=argv, env=env, cwd=cwd, stdin=stdin, timeout_ms=timeout_ms,
            idempotency_key=idempotency_key, max_attempts=max_attempts,
        ))

    @overload
    async def delete(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> None: ...

    @overload
    async def delete(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Optional[PendingRequest]: ...

    async def delete(self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Optional[PendingRequest]:
        return await self._t.run(self._f.delete(sandbox_id, wait=wait, wait_timeout=wait_timeout))

    @overload
    async def add_public_name(
        self, sandbox_id: str, port: int, *, domain: Optional[str] = ..., wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ..., idempotency_key: Optional[str] = ...,
    ) -> PublicName: ...

    @overload
    async def add_public_name(
        self, sandbox_id: str, port: int, *, domain: Optional[str] = ..., wait: bool,
        wait_timeout: Optional[float] = ..., idempotency_key: Optional[str] = ...,
    ) -> Union[PublicName, PendingRequest]: ...

    async def add_public_name(
        self, sandbox_id: str, port: int, *, domain: Optional[str] = None, wait: bool = True,
        wait_timeout: Optional[float] = None, idempotency_key: Optional[str] = None,
    ) -> Union[PublicName, PendingRequest]:
        return await self._t.run(self._f.add_public_name(
            sandbox_id, port, domain=domain, wait=wait, wait_timeout=wait_timeout, idempotency_key=idempotency_key,
        ))

    @overload
    async def remove_public_name(
        self, sandbox_id: str, dns_id: Union[str, int], *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
    ) -> None: ...

    @overload
    async def remove_public_name(
        self, sandbox_id: str, dns_id: Union[str, int], *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Optional[PendingRequest]: ...

    async def remove_public_name(
        self, sandbox_id: str, dns_id: Union[str, int], *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Optional[PendingRequest]:
        return await self._t.run(self._f.remove_public_name(sandbox_id, dns_id, wait=wait, wait_timeout=wait_timeout))

    @overload
    async def open_terminal(
        self, sandbox_id: str, *, cols: Optional[int] = ..., rows: Optional[int] = ..., idle_timeout_s: Optional[int] = ...,
        wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
    ) -> OpenedTerminal: ...

    @overload
    async def open_terminal(
        self, sandbox_id: str, *, cols: Optional[int] = ..., rows: Optional[int] = ..., idle_timeout_s: Optional[int] = ...,
        wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[OpenedTerminal, PendingTerminal, PendingRequest]: ...

    async def open_terminal(
        self, sandbox_id: str, *, cols: Optional[int] = None, rows: Optional[int] = None,
        idle_timeout_s: Optional[int] = None, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[OpenedTerminal, PendingTerminal, PendingRequest]:
        return await self._t.run(self._f.open_terminal(
            sandbox_id, cols=cols, rows=rows, idle_timeout_s=idle_timeout_s, wait=wait, wait_timeout=wait_timeout,
        ))

    @overload
    async def close_terminal(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> TerminalClosed: ...

    @overload
    async def close_terminal(
        self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[TerminalClosed, PendingRequest]: ...

    async def close_terminal(
        self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[TerminalClosed, PendingRequest]:
        return await self._t.run(self._f.close_terminal(sandbox_id, wait=wait, wait_timeout=wait_timeout))

    @overload
    async def extend(
        self, sandbox_id: str, timeout_s: int, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
        idempotency_key: Optional[str] = ...,
    ) -> ExtendedSandbox: ...

    @overload
    async def extend(
        self, sandbox_id: str, timeout_s: int, *, wait: bool, wait_timeout: Optional[float] = ...,
        idempotency_key: Optional[str] = ...,
    ) -> Union[ExtendedSandbox, PendingRequest]: ...

    async def extend(
        self, sandbox_id: str, timeout_s: int, *, wait: bool = True, wait_timeout: Optional[float] = None,
        idempotency_key: Optional[str] = None,
    ) -> Union[ExtendedSandbox, PendingRequest]:
        return await self._t.run(self._f.extend(
            sandbox_id, timeout_s, wait=wait, wait_timeout=wait_timeout, idempotency_key=idempotency_key,
        ))

    @overload
    async def pause(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxStateResult: ...

    @overload
    async def pause(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Union[SandboxStateResult, PendingRequest]: ...

    async def pause(self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Union[SandboxStateResult, PendingRequest]:
        return await self._t.run(self._f.change_state(sandbox_id, "pause", wait=wait, wait_timeout=wait_timeout))

    @overload
    async def resume(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxStateResult: ...

    @overload
    async def resume(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Union[SandboxStateResult, PendingRequest]: ...

    async def resume(self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Union[SandboxStateResult, PendingRequest]:
        return await self._t.run(self._f.change_state(sandbox_id, "resume", wait=wait, wait_timeout=wait_timeout))

    @overload
    async def suspend(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxStateResult: ...

    @overload
    async def suspend(self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Union[SandboxStateResult, PendingRequest]: ...

    async def suspend(self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Union[SandboxStateResult, PendingRequest]:
        return await self._t.run(self._f.change_state(sandbox_id, "suspend", wait=wait, wait_timeout=wait_timeout))

    async def read_file(self, sandbox_id: str, path: str) -> bytes:
        return await self._t.run(self._f.read_file(sandbox_id, path))

    async def read_file_range(self, sandbox_id: str, path: str, offset: int = 0, length: Optional[int] = None) -> FileRange:
        return await self._t.run(self._f.read_file_range(sandbox_id, path, offset, length))

    async def iter_file_ranges(
        self, sandbox_id: str, path: str, *, offset: int = 0, chunk_size: int = FILE_READ_MAX_BYTES,
    ) -> AsyncIterator[FileRange]:
        off: Optional[int] = offset
        chunk = min(chunk_size, FILE_READ_MAX_BYTES)
        while off is not None:
            part = await self._t.run(self._f.next_file_range(sandbox_id, path, off, chunk))
            if part is None:
                return
            yield part
            off = next_offset(part, off)

    async def read_large_file(
        self, sandbox_id: str, path: str, *, offset: int = 0, chunk_size: int = FILE_READ_MAX_BYTES,
    ) -> bytes:
        return await self._t.run(self._f.read_large_file(sandbox_id, path, offset, chunk_size))

    async def write_file(self, sandbox_id: str, path: str, data: FileData, *, mode: Union[str, int, None] = None) -> WrittenFile:
        return await self._t.run(self._f.write_file(sandbox_id, path, data, mode))

    async def start_command(
        self, sandbox_id: str, command: Optional[str] = None, *, argv: Optional[Sequence[str]] = None,
        env: Optional[Mapping[str, str]] = None, cwd: Optional[str] = None, stdin: Optional[str] = None,
        timeout_ms: Optional[int] = None, idempotency_key: Optional[str] = None, max_attempts: int = 4,
    ) -> StartedCommand:
        return await self._t.run(self._f.start_command(
            sandbox_id, command=command, argv=argv, env=env, cwd=cwd, stdin=stdin, timeout_ms=timeout_ms,
            idempotency_key=idempotency_key, max_attempts=max_attempts,
        ))

    async def list_commands(self, sandbox_id: str) -> List[Command]:
        return await self._t.run(self._f.list_commands(sandbox_id))

    async def get_command(
        self, sandbox_id: str, command_id: str, *, stdout_offset: Optional[int] = None,
        stderr_offset: Optional[int] = None, wait_ms: Optional[int] = None,
    ) -> CommandOutput:
        return await self._t.run(self._f.get_command(
            sandbox_id, command_id, stdout_offset=stdout_offset, stderr_offset=stderr_offset, wait_ms=wait_ms,
        ))

    async def stop_command(self, sandbox_id: str, command_id: str, signal: CommandSignal = "TERM") -> Command:
        return await self._t.run(self._f.stop_command(sandbox_id, command_id, signal))

    async def follow_command(
        self, sandbox_id: str, command_id: str, *, stdout_offset: int = 0, stderr_offset: int = 0,
        wait_ms: int = COMMAND_WAIT_MAX_MS, timeout: Optional[float] = None,
    ) -> AsyncIterator[CommandOutput]:
        f = Follower(stdout_offset, stderr_offset, wait_ms, timeout, self._f.command_path(sandbox_id, command_id))
        while True:
            o = await self._t.run(self._f.get_command(
                sandbox_id, command_id, stdout_offset=f.stdout_offset, stderr_offset=f.stderr_offset, wait_ms=f.wait(),
            ))
            if f.take(o):
                yield o
            if f.finished():
                return

    async def wait_for_command(
        self, sandbox_id: str, command_id: str, *, stdout_offset: int = 0, stderr_offset: int = 0,
        wait_ms: int = COMMAND_WAIT_MAX_MS, timeout: Optional[float] = None,
    ) -> CommandEnd:
        return await self._t.run(self._f.wait_for_command(
            sandbox_id, command_id, stdout_offset=stdout_offset, stderr_offset=stderr_offset, wait_ms=wait_ms,
            timeout=timeout,
        ))

    @overload
    async def take_snapshot(
        self, sandbox_id: str, name: Optional[str] = ..., *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
        idempotency_key: Optional[str] = ...,
    ) -> Snapshot: ...

    @overload
    async def take_snapshot(
        self, sandbox_id: str, name: Optional[str] = ..., *, wait: bool, wait_timeout: Optional[float] = ...,
        idempotency_key: Optional[str] = ...,
    ) -> Union[Snapshot, PendingRequest]: ...

    async def take_snapshot(
        self, sandbox_id: str, name: Optional[str] = None, *, wait: bool = True, wait_timeout: Optional[float] = None,
        idempotency_key: Optional[str] = None,
    ) -> Union[Snapshot, PendingRequest]:
        return await self._t.run(self._f.take_snapshot(
            sandbox_id, name, wait=wait, wait_timeout=wait_timeout, idempotency_key=idempotency_key,
        ))

    async def list_snapshots(self) -> List[Snapshot]:
        return await self._t.run(self._f.list_snapshots())

    async def get_snapshot(self, snapshot_id: str) -> Snapshot:
        return await self._t.run(self._f.get_snapshot(snapshot_id))

    @overload
    async def delete_snapshot(self, snapshot_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> None: ...

    @overload
    async def delete_snapshot(self, snapshot_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Optional[PendingRequest]: ...

    async def delete_snapshot(self, snapshot_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Optional[PendingRequest]:
        return await self._t.run(self._f.delete_snapshot(snapshot_id, wait=wait, wait_timeout=wait_timeout))

    @overload
    async def fork(
        self, sandbox_id: str, *, name: Optional[str] = ..., timeout_s: Optional[int] = ...,
        env: Optional[Mapping[str, str]] = ..., max_spend: Optional[float] = ..., wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ..., idempotency_key: Optional[str] = ..., idle_pause_s: Optional[int] = ...,
    ) -> Sandbox: ...

    @overload
    async def fork(
        self, sandbox_id: str, *, name: Optional[str] = ..., timeout_s: Optional[int] = ...,
        env: Optional[Mapping[str, str]] = ..., max_spend: Optional[float] = ..., wait: bool,
        wait_timeout: Optional[float] = ..., idempotency_key: Optional[str] = ..., idle_pause_s: Optional[int] = ...,
    ) -> Union[Sandbox, PendingRequest]: ...

    async def fork(
        self, sandbox_id: str, *, name: Optional[str] = None, timeout_s: Optional[int] = None,
        env: Optional[Mapping[str, str]] = None, max_spend: Optional[float] = None, wait: bool = True,
        wait_timeout: Optional[float] = None, idempotency_key: Optional[str] = None, idle_pause_s: Optional[int] = None,
    ) -> Union[Sandbox, PendingRequest]:
        return await self._t.run(self._f.fork(
            sandbox_id, name=name, timeout_s=timeout_s, env=env, max_spend=max_spend, wait=wait,
            wait_timeout=wait_timeout, idempotency_key=idempotency_key, idle_pause_s=idle_pause_s,
        ))

    async def egress_log(self, sandbox_id: str, since: int = 0, limit: Optional[int] = None) -> EgressLogPage:
        return await self._t.run(self._f.egress_log(sandbox_id, since, limit))

    async def iter_egress_events(
        self, sandbox_id: str, *, since: int = 0, limit: Optional[int] = None,
    ) -> AsyncIterator[EgressEvent]:
        f = EgressFollower(since, limit)
        while True:
            page = await self._t.run(self._f.egress_log(sandbox_id, f.since, f.limit))
            for e in f.take(page):
                yield e
            if f.finished():
                return

    @overload
    async def resize(
        self, sandbox_id: str, *, vcpus: Optional[int] = ..., memory_mb: Optional[int] = ..., wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ...,
    ) -> ResizedSandbox: ...

    @overload
    async def resize(
        self, sandbox_id: str, *, vcpus: Optional[int] = ..., memory_mb: Optional[int] = ..., wait: bool,
        wait_timeout: Optional[float] = ...,
    ) -> Union[ResizedSandbox, PendingRequest]: ...

    async def resize(
        self, sandbox_id: str, *, vcpus: Optional[int] = None, memory_mb: Optional[int] = None, wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> Union[ResizedSandbox, PendingRequest]:
        return await self._t.run(self._f.resize(sandbox_id, vcpus=vcpus, memory_mb=memory_mb, wait=wait, wait_timeout=wait_timeout))

    @overload
    async def change_egress(
        self, sandbox_id: str, egress: Union[EgressPolicy, Mapping[str, Any]], *, wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ...,
    ) -> EgressChanged: ...

    @overload
    async def change_egress(
        self, sandbox_id: str, egress: Union[EgressPolicy, Mapping[str, Any]], *, wait: bool,
        wait_timeout: Optional[float] = ...,
    ) -> Union[EgressChanged, PendingRequest]: ...

    async def change_egress(
        self, sandbox_id: str, egress: Union[EgressPolicy, Mapping[str, Any]], *, wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> Union[EgressChanged, PendingRequest]:
        return await self._t.run(self._f.change_egress(sandbox_id, egress, wait=wait, wait_timeout=wait_timeout))

    async def audit_log(
        self, sandbox_id: str, since: int = 0, limit: Optional[int] = None, *, kind: Union[str, Sequence[str], None] = None,
    ) -> AuditLogPage:
        return await self._t.run(self._f.audit_log(sandbox_id, since, limit, kind))

    async def iter_audit_events(
        self, sandbox_id: str, *, since: int = 0, limit: Optional[int] = None, kind: Union[str, Sequence[str], None] = None,
    ) -> AsyncIterator[AuditEvent]:
        f = AuditFollower(since, limit)
        while True:
            page = await self._t.run(self._f.audit_log(sandbox_id, f.since, f.limit, kind))
            for e in f.take(page):
                yield e
            if f.finished():
                return

    async def get_lifecycle(self, sandbox_id: str) -> SandboxLifecycle:
        return await self._t.run(self._f.get_lifecycle(sandbox_id))

    @overload
    async def set_lifecycle(
        self, sandbox_id: str, *, timeout_s: Optional[int] = ..., max_spend: Union[float, None, _Unset] = ...,
        idle_pause_s: Optional[int] = ..., wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
    ) -> LifecycleChanged: ...

    @overload
    async def set_lifecycle(
        self, sandbox_id: str, *, timeout_s: Optional[int] = ..., max_spend: Union[float, None, _Unset] = ...,
        idle_pause_s: Optional[int] = ..., wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[LifecycleChanged, PendingRequest]: ...

    async def set_lifecycle(
        self, sandbox_id: str, *, timeout_s: Optional[int] = None, max_spend: Union[float, None, _Unset] = _UNSET,
        idle_pause_s: Optional[int] = None, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[LifecycleChanged, PendingRequest]:
        return await self._t.run(self._f.set_lifecycle(
            sandbox_id, timeout_s=timeout_s, max_spend=max_spend, idle_pause_s=idle_pause_s, wait=wait,
            wait_timeout=wait_timeout,
        ))

    async def limits(self) -> SandboxLimits:
        return await self._t.run(self._f.limits())

    async def list_ended(self, *, limit: Optional[int] = None, cursor: Optional[str] = None) -> EndedSandboxPage:
        return await self._t.run(self._f.list_ended(limit, cursor))

    async def get_ended(self, sandbox_id: str) -> EndedSandbox:
        return await self._t.run(self._f.get_ended(sandbox_id))

    @overload
    async def build_template(
        self, name: str, image: str, *, vcpus: Optional[int] = ..., memory_mb: Optional[int] = ...,
        disk_gb: Optional[int] = ..., registry_auth: RegistryAuthInput = ..., wait: Literal[True] = ...,
        wait_timeout: Optional[float] = ...,
    ) -> TemplateBuild: ...

    @overload
    async def build_template(
        self, name: str, image: str, *, vcpus: Optional[int] = ..., memory_mb: Optional[int] = ...,
        disk_gb: Optional[int] = ..., registry_auth: RegistryAuthInput = ..., wait: bool,
        wait_timeout: Optional[float] = ...,
    ) -> Union[TemplateBuild, PendingRequest]: ...

    async def build_template(
        self, name: str, image: str, *, vcpus: Optional[int] = None, memory_mb: Optional[int] = None,
        disk_gb: Optional[int] = None, registry_auth: RegistryAuthInput = None, wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> Union[TemplateBuild, PendingRequest]:
        return await self._t.run(self._f.build_template(
            name, image, vcpus=vcpus, memory_mb=memory_mb, disk_gb=disk_gb, registry_auth=registry_auth, wait=wait,
            wait_timeout=wait_timeout,
        ))

    async def list_template_builds(self) -> List[TemplateBuild]:
        return await self._t.run(self._f.list_template_builds())

    async def get_template_build(self, build_id: str) -> TemplateBuild:
        return await self._t.run(self._f.get_template_build(build_id))

    async def cancel_template_build(self, build_id: str) -> TemplateBuildCancel:
        return await self._t.run(self._f.cancel_template_build(build_id))

    @overload
    async def delete_template(self, template_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> None: ...

    @overload
    async def delete_template(self, template_id: str, *, wait: bool, wait_timeout: Optional[float] = ...) -> Optional[PendingRequest]: ...

    async def delete_template(self, template_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None) -> Optional[PendingRequest]:
        return await self._t.run(self._f.delete_template(template_id, wait=wait, wait_timeout=wait_timeout))

    @overload
    async def set_secrets(
        self, sandbox_id: str, secrets: SecretsInput, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
    ) -> SandboxSecrets: ...

    @overload
    async def set_secrets(
        self, sandbox_id: str, secrets: SecretsInput, *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[SandboxSecrets, PendingRequest]: ...

    async def set_secrets(
        self, sandbox_id: str, secrets: SecretsInput, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[SandboxSecrets, PendingRequest]:
        return await self._t.run(self._f.set_secrets(sandbox_id, secrets, wait=wait, wait_timeout=wait_timeout))

    @overload
    async def remove_secrets(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxSecrets: ...

    @overload
    async def remove_secrets(
        self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[SandboxSecrets, PendingRequest]: ...

    async def remove_secrets(
        self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[SandboxSecrets, PendingRequest]:
        return await self._t.run(self._f.remove_secrets(sandbox_id, wait=wait, wait_timeout=wait_timeout))

    async def get_ssh(self, sandbox_id: str) -> SandboxSsh:
        return await self._t.run(self._f.get_ssh(sandbox_id))

    @overload
    async def add_ssh_key(self, sandbox_id: str, key: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxSsh: ...

    @overload
    async def add_ssh_key(
        self, sandbox_id: str, key: str, *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[SandboxSsh, PendingRequest]: ...

    async def add_ssh_key(
        self, sandbox_id: str, key: str, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[SandboxSsh, PendingRequest]:
        return await self._t.run(self._f.add_ssh_key(sandbox_id, key, wait=wait, wait_timeout=wait_timeout))

    @overload
    async def remove_ssh_key(
        self, sandbox_id: str, fingerprint: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...,
    ) -> SandboxSsh: ...

    @overload
    async def remove_ssh_key(
        self, sandbox_id: str, fingerprint: str, *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[SandboxSsh, PendingRequest]: ...

    async def remove_ssh_key(
        self, sandbox_id: str, fingerprint: str, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[SandboxSsh, PendingRequest]:
        return await self._t.run(self._f.remove_ssh_key(sandbox_id, fingerprint, wait=wait, wait_timeout=wait_timeout))

    @overload
    async def remove_all_ssh_keys(self, sandbox_id: str, *, wait: Literal[True] = ..., wait_timeout: Optional[float] = ...) -> SandboxSsh: ...

    @overload
    async def remove_all_ssh_keys(
        self, sandbox_id: str, *, wait: bool, wait_timeout: Optional[float] = ...,
    ) -> Union[SandboxSsh, PendingRequest]: ...

    async def remove_all_ssh_keys(
        self, sandbox_id: str, *, wait: bool = True, wait_timeout: Optional[float] = None,
    ) -> Union[SandboxSsh, PendingRequest]:
        return await self._t.run(self._f.remove_all_ssh_keys(sandbox_id, wait=wait, wait_timeout=wait_timeout))

    @overload
    async def open_ssh(self, sandbox_id: str, *, idle_timeout_s: Optional[int] = ..., wait: Literal[True] = ...) -> SshSession: ...

    @overload
    async def open_ssh(
        self, sandbox_id: str, *, idle_timeout_s: Optional[int] = ..., wait: bool,
    ) -> Union[SshSession, PendingRequest]: ...

    async def open_ssh(
        self, sandbox_id: str, *, idle_timeout_s: Optional[int] = None, wait: bool = True,
    ) -> Union[SshSession, PendingRequest]:
        return await self._t.run(self._f.open_ssh(sandbox_id, idle_timeout_s=idle_timeout_s, wait=wait))

    async def get_request(self, workflow_id: str) -> RequestState:
        return await self._t.run(self._f.get_request(workflow_id))

    async def wait_for_request(self, workflow_id: str, timeout: Optional[float] = None) -> RequestState:
        return await self._t.run(self._f.wait_for_request(workflow_id, timeout))
