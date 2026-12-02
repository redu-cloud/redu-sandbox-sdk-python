"""The shapes /v1/sandboxes answers with, as the redu API defines them (the API of 19 Nov 2026; snapshots, fork,
egress rules and the connection log from the API of 20 Nov 2026; sizes, private networks, resize and the audit log from
the API of 21 Nov 2026; a running sandbox's egress change, volumes at create, the resize range and the storage prices
from the later API of 21 Nov 2026; a sandbox's lifecycle, the account's limits, ended sandboxes, templates built from
container images, secrets bound to hosts, SSH and the terminal over the platform's websocket from the API of 27 Nov
2026; a sandbox with no end, and the account's free sandbox, from the API of 1 Dec 2026). The limits in these comments
are the server's; it checks them, this client does not repeat them.

A sandbox with no end (created or extended with ``timeout_s=0``) reads ``expires_at`` None and ``max_expires_at`` None:
None there never means it has ended.

Each answer is a frozen dataclass with the fields this version knows, plus ``raw``: the whole JSON object as redu
answered it, so a field redu adds later is never lost.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from typing import Any, Dict, List, Literal, Mapping, Optional, Sequence, Union

#: What a request that answered 202 is, read from its workflow id. A terminal's open and its close share one id per
#: sandbox ("terminal"); once it has ended, its RequestState says which it was ("open_terminal" or "close_terminal").
#: A sandbox's pause, suspend and resume share one id per sandbox too ("state").
#: A snapshot's take has one id per sandbox too ("take_snapshot": the sandbox's latest take), and so have a resize
#: ("resize": the sandbox's latest resize) and a change of its egress rules ("change_egress": the latest change).
#: From the API of 27 Nov 2026: a change of a sandbox's lifecycle ("lifecycle", one id per sandbox), a change of its
#: secrets ("secrets", one id per sandbox), a change of its SSH keys ("ssh_keys": an add or a removal of one key, and a
#: removal of every key, under two ids per sandbox), a template build's start ("template_build") and a template's delete
#: ("delete_template").
RequestKind = Literal[
    "create", "delete", "add_public_name", "remove_public_name", "terminal", "open_terminal", "close_terminal",
    "extend", "state", "fork", "take_snapshot", "delete_snapshot", "resize", "change_egress",
    "lifecycle", "secrets", "ssh_keys", "template_build", "delete_template",
]

#: A template build's status: under way (queued to registering), or ended (done or failed). An answer may carry a
#: status this version does not know; TemplateBuild.status is a str.
TemplateBuildStatus = Literal["queued", "pulling", "unpacking", "building", "uploading", "registering", "done", "failed"]

#: What cancel_template_build did: "forgotten" (a build that had ended is no longer listed; the template it made stays),
#: "cancelling" (a running build stops at its next step and then reads failed), "finishing" (too late to stop: it is
#: registering its template), or "pending" (redu had no answer within its wait: cancel it again in a moment).
TemplateBuildCancelStatus = Literal["forgotten", "cancelling", "finishing", "pending"]

#: Why an ended sandbox ended, as far as redu's record tells (None when no reason was recorded):
#: "deleted", "expired", "max_spend", "key_spend_cap", or "lost" (a sandbox with no end that a hardware failure ended;
#: the platform deleted it). An answer may carry a reason this version does not know; EndedSandbox.end_reason is a str.
SandboxEndReason = Literal["deleted", "expired", "max_spend", "key_spend_cap", "lost"]

#: What an egress rule, or a policy's default, does with a connection.
EgressAction = Literal["allow", "deny"]

#: A TCP port of an egress rule: a number 1 to 65535, or a range such as "8000-8999".
EgressPort = Union[int, str]

#: A change of a sandbox's state.
SandboxStateAction = Literal["pause", "resume", "suspend"]

#: The signals stop_command sends (TERM by default).
CommandSignal = Literal["TERM", "KILL", "INT", "HUP", "QUIT", "USR1", "USR2"]

#: What a terminal's close found: "stopped" (one was running and is stopped), "none" (none was running), or
#: "not_stopped" (the sandbox could not be reached, or the terminal would not stop: it may run again).
TerminalStopOutcome = Literal["stopped", "none", "not_stopped"]


def _opt_str(v: Any) -> Optional[str]:
    return v if isinstance(v, str) else None


def _opt_num(v: Any) -> Optional[float]:
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _opt_int(v: Any) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _opt_float(v: Any) -> Optional[float]:
    """A number the API may send with a fraction (duration_ms), as a float."""
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _opt_bool(v: Any) -> Optional[bool]:
    """A boolean the API may leave out: None when it does (or sends something else)."""
    return v if isinstance(v, bool) else None


@dataclass(frozen=True)
class SandboxPrice:
    """What a template's size costs, in GBP. Needs the API version with
    sandbox billing; absent before it."""

    currency: str
    #: Per vCPU-hour of busy CPU time: an idle CPU costs nothing.
    cpu_per_vcpu_hour_busy: Optional[float]
    #: Per GB-hour of memory while the sandbox runs (a paused or suspended one costs storage only).
    memory_per_gb_hour: Optional[float]
    #: Disk included in the price.
    included_disk_gb: Optional[float]
    #: An hour running with its CPU idle: its memory only.
    idle_per_hour: Optional[float]
    #: An hour with every vCPU busy all the time, and its memory.
    busy_per_hour: Optional[float]
    #: The storage rate, GBP per GB-month (a GB is 2^30 bytes, a month 730 hours): what a paused or suspended sandbox's
    #: memory, and a snapshot's size, cost. This and the two below need the API version of 21 Nov 2026 (None before).
    storage_per_gb_month: Optional[float] = None
    #: An hour paused or suspended: storage only, its memory at the storage rate, never CPU or memory by the hour.
    paused_or_suspended_per_hour: Optional[float] = None
    #: A month (730 hours) paused or suspended, at the same rate: what the hour rounds away shows here.
    paused_or_suspended_per_month: Optional[float] = None

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SandboxPrice":
        return cls(
            currency=str(d.get("currency", "GBP")),
            cpu_per_vcpu_hour_busy=_opt_num(d.get("cpu_per_vcpu_hour_busy")),
            memory_per_gb_hour=_opt_num(d.get("memory_per_gb_hour")),
            included_disk_gb=_opt_num(d.get("included_disk_gb")),
            idle_per_hour=_opt_num(d.get("idle_per_hour")),
            busy_per_hour=_opt_num(d.get("busy_per_hour")),
            storage_per_gb_month=_opt_num(d.get("storage_per_gb_month")),
            paused_or_suspended_per_hour=_opt_num(d.get("paused_or_suspended_per_hour")),
            paused_or_suspended_per_month=_opt_num(d.get("paused_or_suspended_per_month")),
        )


@dataclass(frozen=True)
class SnapshotPrice:
    """What a snapshot costs to keep, in GBP."""

    currency: str
    #: The storage rate: GBP per GB-month of its size (a GB is 2^30 bytes, a month 730 hours).
    per_gb_month: Optional[float]
    #: A month of keeping it at its size; None while its size is not known (nothing is charged for it then).
    per_month: Optional[float]

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SnapshotPrice":
        return cls(currency=str(d.get("currency", "GBP")), per_gb_month=_opt_num(d.get("per_gb_month")),
                   per_month=_opt_num(d.get("per_month")))


@dataclass(frozen=True)
class SandboxResizeRange:
    """A sandbox's own resize range, set by the size it was created at and fixed while it
    lives: vcpus from min_vcpus to max_vcpus, memory_mb from min_memory_mb to max_memory_mb in steps of memory_step_mb
    from min_memory_mb. A resize outside it is 400 resize_out_of_range."""

    min_vcpus: Optional[int]
    max_vcpus: Optional[int]
    min_memory_mb: Optional[int]
    max_memory_mb: Optional[int]
    memory_step_mb: Optional[int]

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SandboxResizeRange":
        return cls(
            min_vcpus=_opt_int(d.get("min_vcpus")), max_vcpus=_opt_int(d.get("max_vcpus")),
            min_memory_mb=_opt_int(d.get("min_memory_mb")), max_memory_mb=_opt_int(d.get("max_memory_mb")),
            memory_step_mb=_opt_int(d.get("memory_step_mb")),
        )


@dataclass(frozen=True)
class SandboxVolume:
    """A volume attached to a sandbox, as every read shows it."""

    volume_id: str
    #: Where it is mounted in the sandbox.
    mount_path: Optional[str]
    #: "attaching", "attached", "detaching" or "error".
    status: str

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SandboxVolume":
        return cls(volume_id=str(d.get("volume_id", "")), mount_path=_opt_str(d.get("mount_path")), status=str(d.get("status", "")))


@dataclass(frozen=True)
class VolumeInput:
    """One of your volumes to attach and mount at create (strict). When the
    sandbox is deleted, or ends, its volumes are unmounted and detached and keep their data; a volume is never deleted
    with it.

    ``id``: a volume id from GET /v1/volumes/list. ``mount_path``: an absolute path of at most 255 characters, with no
    "..", outside the system's own directories (/proc, /sys, /dev, /run, /etc, /usr, /bin, /sbin, /lib, /lib64, /boot,
    /var, /tmp) and not "/"; no two volumes at the same place or one inside the other; default /mnt/volumes/<id>.
    ``format``: default True, a volume with no filesystem, partition table or other signature is formatted (its data is
    gone), one with a signature is mounted as it is; False, a volume with none fails the create instead. The server
    checks these and answers 400 validation_error with its reason.
    """

    id: str
    mount_path: Optional[str] = None
    format: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        """The volume as the API takes it: only the fields given."""
        out: Dict[str, Any] = {"id": self.id}
        if self.mount_path is not None:
            out["mount_path"] = self.mount_path
        if self.format is not None:
            out["format"] = self.format
        return out


@dataclass(frozen=True)
class SecretView:
    """A secret bound to hosts as redu shows it: its name and the hosts it may be sent to, never its value."""

    name: str
    hosts: List[str]

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SecretView":
        return cls(name=str(d.get("name", "")), hosts=_str_list(d.get("hosts")) or [])


@dataclass(frozen=True)
class SecretInput:
    """One secret bound to hosts, for create's ``secrets`` and set_secrets.

    ``name``: the env variable it is placed in: capitals, digits and _, not starting with a digit, at most 64.
    ``value``: 1 to 8192 printable ASCII characters. ``hosts``: 1 to 16 host names it may be sent to, such as
    api.anthropic.com (no wildcards, no addresses). The sandbox sees a placeholder in that variable, and the platform
    puts the real value into requests to those hosts only, so code in the sandbox never reads it. A value is never shown
    back: it lives in the sandbox's own memory, and to keep the sandbox through the platform's maintenance (an update or
    a planned restart) it is written into the sandbox's saved state on the server it runs on, readable by the platform
    only, and removed when the sandbox is brought back. The value is left out of ``repr()``, and this client never puts
    it in an error. The server checks these and answers 400 validation_error with its reason, which never quotes the
    value.
    """

    name: str
    value: str = field(repr=False)
    hosts: Sequence[str]

    def to_dict(self) -> Dict[str, Any]:
        """The secret as the API takes it."""
        return {"name": self.name, "value": self.value, "hosts": list(self.hosts)}


@dataclass(frozen=True)
class Template:
    """A template: the size every sandbox made from it gets."""

    id: str
    name: str
    vcpus: Optional[int]
    memory_mb: Optional[int]
    disk_gb: Optional[int]
    price: Optional[SandboxPrice] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "Template":
        p = d.get("price")
        return cls(
            id=str(d.get("id", "")), name=str(d.get("name", "")),
            vcpus=_opt_int(d.get("vcpus")), memory_mb=_opt_int(d.get("memory_mb")), disk_gb=_opt_int(d.get("disk_gb")),
            price=SandboxPrice.from_dict(p) if isinstance(p, dict) else None,
            raw=dict(d),
        )


@dataclass(frozen=True)
class PublicName:
    """A public name of a sandbox: its id (for remove_public_name), the name, the port it reaches, its url."""

    id: str
    domain: str
    port: int
    url: str

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "PublicName":
        return cls(id=str(d.get("id", "")), domain=str(d.get("domain", "")), port=int(d.get("port") or 0), url=str(d.get("url", "")))


@dataclass(frozen=True)
class Sandbox:
    """A sandbox as /v1/sandboxes answers it. The account's free sandbox (create's ``free``)
    reads ``raw["free"]`` True."""

    id: str
    name: Optional[str]
    template: str
    #: "running" once it can run commands; other values come from the sandbox service.
    status: str
    created_at: Optional[str]
    #: When it is deleted by itself, unless it is extended. None: it has no end (created or extended with
    #: ``timeout_s=0``), and runs until it is deleted, or until a spend cap or a suspended account ends it.
    expires_at: Optional[str]
    ip_address: Optional[str] = None
    #: Made with ``public=True``: it can have public names and a web terminal.
    public: bool = False
    #: The address inside redu its names forward to, once it has a name. Not reachable from the internet.
    public_address: Optional[str] = None
    #: Its public names, on a public sandbox.
    dns: List[PublicName] = field(default_factory=list)
    #: What it has cost so far, in GBP (needs the API version with spend caps; None before it).
    spend: Optional[float] = None
    #: Its own spend cap in GBP, when it was made with one.
    max_spend: Optional[float] = None
    #: When the usage ``spend`` comes from was read (ISO 8601), or None before the first read.
    spend_updated_at: Optional[str] = None
    #: The latest it can live, however often it is extended, as the platform holds it: the platform's longest life after
    #: it was created. An account with no card, and the free sandbox, are held to 30 days after it all the same (an
    #: extend that this cuts reads ``capped``). None when the platform holds no latest end: a sandbox with no end, or a
    #: platform whose extends have no cap (and from an API before extend).
    max_expires_at: Optional[str] = None
    #: The snapshot it was created from (create with ``snapshot``), when it was.
    from_snapshot: Optional[str] = None
    #: The sandbox it is a copy of (fork), when it is one.
    forked_from: Optional[str] = None
    #: What it may connect out to. A sandbox created without rules reads allow-all with ``updated_at`` None. None from
    #: an API before egress rules.
    egress: Optional["SandboxEgress"] = None
    #: Its size now, which is what it is billed at: its template's, or what its create asked for; a resize changes
    #: vcpus and memory_mb. None when the API does not report it (an API from before 21 Nov 2026 reports none).
    vcpus: Optional[int] = None
    memory_mb: Optional[int] = None
    disk_gb: Optional[int] = None
    #: The private network it was created on (create's ``network_id``), when it was.
    network_id: Optional[str] = None
    #: The volumes attached to it (create's ``volumes``); empty when it has none (or from an API before 21 Nov 2026).
    volumes: List[SandboxVolume] = field(default_factory=list)
    #: The sizes a resize of it may ask, when the platform reports its own range. None in two cases: the platform
    #: reports nothing (the field is absent, as the API answers today, and from an API before 21 Nov 2026: the general
    #: bounds of resize apply), or it reports null, which means this sandbox cannot be resized. ``"resize_range" in
    #: sandbox.raw`` tells them apart.
    resize_range: Optional[SandboxResizeRange] = None
    #: Seconds without activity before it is paused by itself (create's ``idle_pause_s``; 0 never pauses it), as the
    #: platform reports it. None when it reports none (and from an API before 27 Nov 2026).
    idle_pause_s: Optional[int] = None
    #: Its secrets bound to hosts: each one's name and hosts, never a value. Empty when it has none, or when the
    #: platform says nothing of secrets (``"secrets" in sandbox.raw`` tells them apart).
    secrets: List[SecretView] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "Sandbox":
        dns = d.get("dns")
        eg = d.get("egress")
        vols = d.get("volumes")
        rr = d.get("resize_range")
        sec = d.get("secrets")
        return cls(
            id=str(d["id"]), name=_opt_str(d.get("name")), template=str(d.get("template", "")),
            status=str(d.get("status", "")), created_at=_opt_str(d.get("created_at")), expires_at=_opt_str(d.get("expires_at")),
            ip_address=_opt_str(d.get("ip_address")), public=d.get("public") is True,
            public_address=_opt_str(d.get("public_address")),
            dns=[PublicName.from_dict(n) for n in dns if isinstance(n, dict)] if isinstance(dns, list) else [],
            spend=_opt_num(d.get("spend")), max_spend=_opt_num(d.get("max_spend")),
            spend_updated_at=_opt_str(d.get("spend_updated_at")), max_expires_at=_opt_str(d.get("max_expires_at")),
            from_snapshot=_opt_str(d.get("from_snapshot")), forked_from=_opt_str(d.get("forked_from")),
            egress=SandboxEgress.from_dict(eg) if isinstance(eg, dict) else None,
            vcpus=_opt_int(d.get("vcpus")), memory_mb=_opt_int(d.get("memory_mb")), disk_gb=_opt_int(d.get("disk_gb")),
            network_id=_opt_str(d.get("network_id")),
            volumes=[SandboxVolume.from_dict(v) for v in vols if isinstance(v, dict)] if isinstance(vols, list) else [],
            resize_range=SandboxResizeRange.from_dict(rr) if isinstance(rr, dict) else None,
            idle_pause_s=_opt_int(d.get("idle_pause_s")),
            secrets=[SecretView.from_dict(x) for x in sec if isinstance(x, dict)] if isinstance(sec, list) else [],
            raw=dict(d),
        )


@dataclass(frozen=True)
class ExtendedSandbox(Sandbox):
    """The answer of an extend: the sandbox with its new ``expires_at``, None when it has
    no end now (``timeout_s=0``)."""

    #: When it would have ended before this extend (None: it had no end).
    previous_expires_at: Optional[str] = None
    #: True when a longest life from its create cut the ask: the platform's (``max_expires_at``), or 30 days for an
    #: account with no card and for the free sandbox.
    capped: bool = False
    #: False when it already lived longer than asked, so its end did not change (an extend of a sandbox that already
    #: had no end too).
    extended: bool = False

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "ExtendedSandbox":
        base = Sandbox.from_dict(d)
        return cls(
            **{f.name: getattr(base, f.name) for f in fields(Sandbox)},
            previous_expires_at=_opt_str(d.get("previous_expires_at")), capped=d.get("capped") is True,
            extended=d.get("extended") is True,
        )


@dataclass(frozen=True)
class SandboxSize:
    """A sandbox's vCPUs and memory: what a resize changes."""

    vcpus: Optional[int]
    memory_mb: Optional[int]

    @classmethod
    def from_dict(cls, d: Any) -> "SandboxSize":
        d = d if isinstance(d, Mapping) else {}
        return cls(vcpus=_opt_int(d.get("vcpus")), memory_mb=_opt_int(d.get("memory_mb")))


@dataclass(frozen=True)
class ResizedSandbox(Sandbox):
    """The answer to a resize: the sandbox at its new size, its size before and after (the
    API's ``resize: {from, to}``), and what an hour of it costs at the new size. It is billed at the new size from then
    on."""

    #: Its size before the resize (``resize.from``).
    resized_from: Optional[SandboxSize] = None
    #: Its size after it (``resize.to``).
    resized_to: Optional[SandboxSize] = None
    #: What an hour of it costs at its new size.
    price: Optional[SandboxPrice] = None

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "ResizedSandbox":
        base = Sandbox.from_dict(d)
        r = d.get("resize")
        p = d.get("price")
        return cls(
            **{f.name: getattr(base, f.name) for f in fields(Sandbox)},
            resized_from=SandboxSize.from_dict(r.get("from")) if isinstance(r, dict) else None,
            resized_to=SandboxSize.from_dict(r.get("to")) if isinstance(r, dict) else None,
            price=SandboxPrice.from_dict(p) if isinstance(p, dict) else None,
        )


@dataclass(frozen=True)
class SandboxStateResult:
    """The answer of a pause, a suspend or a resume (SandboxStateResult).

    "paused": its CPUs stop and it keeps its memory (billed for that memory, never for CPU; it runs no commands).
    "suspended": its memory and disk are saved and its memory freed (no memory charge; its next command or a resume
    brings it back). "running": it runs again. Paused or suspended, it is still deleted at ``expires_at``.
    """

    id: str
    action: str
    status: str
    #: It was in that state already: nothing changed.
    already: bool
    #: "disk" for a resume of a suspended sandbox, else None (the API's field ``from``).
    from_: Optional[str]
    #: When it is deleted by itself; None: it has no end.
    expires_at: Optional[str]
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SandboxStateResult":
        return cls(
            id=str(d.get("id", "")), action=str(d.get("action", "")), status=str(d.get("status", "")),
            already=d.get("already") is True, from_=_opt_str(d.get("from")), expires_at=_opt_str(d.get("expires_at")),
            raw=dict(d),
        )


@dataclass(frozen=True)
class FileRange:
    """A part of a file read from a sandbox: ``data`` (at most 8 MiB) starting at ``offset``; ``next`` is where the
    next part starts; ``size`` is the file's size, or None while the sandbox does not know it."""

    data: bytes = field(repr=False)
    offset: int
    next: int
    size: Optional[int]


@dataclass(frozen=True)
class WrittenFile:
    """The answer of a file's write: its path and how many bytes were written."""

    path: str
    bytes: int
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "WrittenFile":
        return cls(path=str(d.get("path", "")), bytes=_opt_int(d.get("bytes")) or 0, raw=dict(d))


@dataclass(frozen=True)
class Command:
    """A background command: ``status`` is "running", "exited" (``exit_code``, or ``signal`` when a signal ended it)
    or "lost" (its connection to the sandbox ended without an exit: ``error`` says how)."""

    id: str
    status: str
    #: Its command line, as it runs.
    cmdline: str
    #: Its process id in the sandbox, once known.
    pid: Optional[int]
    exit_code: Optional[int]
    signal: Optional[int]
    error: Optional[str]
    started_at: Optional[str]
    ended_at: Optional[str]
    #: In milliseconds; it can carry a fraction.
    duration_ms: Optional[float]
    #: Bytes written to stdout and stderr so far (the sandbox keeps the last 1 MiB of each).
    stdout_bytes: int
    stderr_bytes: int
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @staticmethod
    def _fields(d: Mapping[str, Any]) -> Dict[str, Any]:
        return dict(
            id=str(d.get("id", "")), status=str(d.get("status", "")), cmdline=str(d.get("cmdline") or ""),
            pid=_opt_int(d.get("pid")), exit_code=_opt_int(d.get("exit_code")), signal=_opt_int(d.get("signal")),
            error=_opt_str(d.get("error")), started_at=_opt_str(d.get("started_at")), ended_at=_opt_str(d.get("ended_at")),
            duration_ms=_opt_float(d.get("duration_ms")), stdout_bytes=_opt_int(d.get("stdout_bytes")) or 0,
            stderr_bytes=_opt_int(d.get("stderr_bytes")) or 0, raw=dict(d),
        )

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "Command":
        return cls(**cls._fields(d))


@dataclass(frozen=True)
class StartedCommand(Command):
    """A command started in the background, with the Idempotency-Key it started under and how many requests it took."""

    idempotency_key: str = ""
    attempts: int = 0

    @classmethod
    def started(cls, d: Mapping[str, Any], idempotency_key: str, attempts: int) -> "StartedCommand":
        return cls(**Command._fields(d), idempotency_key=idempotency_key, attempts=attempts)


@dataclass(frozen=True)
class CommandOutput:
    """One read of a background command: its state and its output past the offsets asked for. Ask again from
    ``stdout_next`` and ``stderr_next``; ``*_more`` says more is ready at once; ``*_lost`` counts bytes dropped before
    the offset asked for (the sandbox keeps the last 1 MiB of each stream)."""

    command: Command
    stdout: str
    stderr: str
    stdout_offset: int
    stdout_next: int
    stdout_lost: int
    stdout_more: bool
    stderr_offset: int
    stderr_next: int
    stderr_lost: int
    stderr_more: bool
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "CommandOutput":
        c = d.get("command")
        return cls(
            command=Command.from_dict(c if isinstance(c, dict) else {}),
            stdout=str(d.get("stdout") or ""), stderr=str(d.get("stderr") or ""),
            stdout_offset=_opt_int(d.get("stdout_offset")) or 0, stdout_next=_opt_int(d.get("stdout_next")) or 0,
            stdout_lost=_opt_int(d.get("stdout_lost")) or 0, stdout_more=d.get("stdout_more") is True,
            stderr_offset=_opt_int(d.get("stderr_offset")) or 0, stderr_next=_opt_int(d.get("stderr_next")) or 0,
            stderr_lost=_opt_int(d.get("stderr_lost")) or 0, stderr_more=d.get("stderr_more") is True,
            raw=dict(d),
        )


@dataclass(frozen=True)
class CommandEnd:
    """wait_for_command's answer: the command once it has ended, and all of its output read while following it."""

    command: Command
    stdout: str
    stderr: str
    #: Bytes of each stream dropped before they were read (the sandbox keeps the last 1 MiB of each).
    stdout_lost: int
    stderr_lost: int


@dataclass(frozen=True)
class ExecResult:
    """One command's end, with the key it ran under and how many requests it took.
    stdout and stderr are cut at 64 KiB each."""

    exit_code: Optional[int]
    signal: Optional[int]
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    #: In milliseconds; it can carry a fraction (the API passes the sandbox's own figure through).
    duration_ms: Optional[float]
    #: The Idempotency-Key the command ran under: yours, or the client's own.
    idempotency_key: str
    #: How many requests this call sent.
    attempts: int
    #: The command resumed the sandbox from suspend before it ran.
    resumed: bool = False
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any], idempotency_key: str, attempts: int) -> "ExecResult":
        return cls(
            exit_code=_opt_int(d.get("exit_code")), signal=_opt_int(d.get("signal")),
            stdout=str(d.get("stdout") or ""), stderr=str(d.get("stderr") or ""),
            stdout_truncated=d.get("stdout_truncated") is True, stderr_truncated=d.get("stderr_truncated") is True,
            duration_ms=_opt_float(d.get("duration_ms")), idempotency_key=idempotency_key, attempts=attempts,
            resumed=d.get("resumed") is True, raw=dict(d),
        )


@dataclass(frozen=True)
class PendingRequest:
    """The 202 of a request with no answer within redu's wait (about 40 s). Its
    ``workflow_id`` is read with get_request or wait_for_request."""

    workflow_id: str
    message: str
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def status(self) -> str:
        return "pending"

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "PendingRequest":
        return cls(workflow_id=str(d["workflow_id"]), message=str(d.get("message", "")), raw=dict(d))


@dataclass(frozen=True)
class PendingTerminal:
    """The 202 of a web terminal's open (``kind`` "web"): the request's workflow id, and the terminal's username and
    password, which redu answers here and only here. The url comes with the request's end (get_request or
    wait_for_request)."""

    workflow_id: str
    message: str
    username: str
    password: str = field(repr=False)
    note: str = ""
    kind: str = "web"
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def status(self) -> str:
        return "pending"

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "PendingTerminal":
        return cls(
            workflow_id=str(d["workflow_id"]), message=str(d.get("message", "")), username=str(d.get("username", "")),
            password=str(d.get("password", "")), note=str(d.get("note", "")), kind=str(d.get("kind") or "web"),
            raw=dict(d),
        )


@dataclass(frozen=True)
class Terminal:
    """A sandbox's web terminal (``kind`` "web", a root shell in the browser): open ``url`` and sign in with
    ``username`` and ``password``. The password is answered once and kept nowhere by redu: to get a new one, open the
    terminal again (the old one stops working, the url stays). ``password`` is None only on a Terminal read from a
    request's end (get_request), which never carries it."""

    url: str
    username: str
    password: Optional[str] = field(repr=False)
    #: The terminal's public name (the sandbox's name for port 7681).
    dns_id: str
    domain: str
    port: int
    note: str = ""
    #: "web" (an answer from before the field leaves it out: "web" then too).
    kind: str = "web"
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any], password: Optional[str] = None, note: Optional[str] = None) -> "Terminal":
        pw = d.get("password")
        return cls(
            url=str(d.get("url", "")), username=str(d.get("username", "")),
            password=pw if isinstance(pw, str) else password,
            dns_id=str(d.get("dns_id", "")), domain=str(d.get("domain", "")), port=int(d.get("port") or 0),
            note=str(d.get("note") or note or ""), kind=str(d.get("kind") or "web"), raw=dict(d),
        )


@dataclass(frozen=True)
class TerminalClosed:
    """What a terminal's close found. Only ``terminal == "stopped"`` says a running
    terminal was stopped; on "not_stopped" it may run again with its old password once the sandbox runs (``hint``)."""

    id: str
    terminal: str
    stopped: bool
    #: The public name removed, or None when it had none.
    dns_id: Optional[str]
    note: str = ""
    hint: Optional[str] = None
    #: The terminals opened through the platform (kind "websocket"): "ended" when the close ended them (how many in
    #: ``platform_terminals_ended``; a token handed out before no longer opens one), "not_closed" when it could not
    #: (they end when their connection closes, after their idle_timeout_s, or when the sandbox is deleted). None from an
    #: API before 27 Nov 2026.
    platform_terminals: Optional[str] = None
    platform_terminals_ended: Optional[int] = None
    platform_terminals_note: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "TerminalClosed":
        dns_id = d.get("dns_id")
        return cls(
            id=str(d.get("id", "")), terminal=str(d.get("terminal", "")), stopped=d.get("stopped") is True,
            dns_id=str(dns_id) if dns_id is not None else None, note=str(d.get("note", "")),
            hint=_opt_str(d.get("hint")), platform_terminals=_opt_str(d.get("platform_terminals")),
            platform_terminals_ended=_opt_int(d.get("platform_terminals_ended")),
            platform_terminals_note=_opt_str(d.get("platform_terminals_note")), raw=dict(d),
        )


@dataclass(frozen=True)
class StreamSession:
    """A session through the platform's websocket: open ``url`` within 60 seconds, once, with
    ``token`` as a bearer token or offering ``subprotocols``. The token is answered once and good for one session: it
    is left out of ``repr()`` (so are ``subprotocols``, which carry it), and this client never puts it in an error."""

    id: str
    session_id: str
    url: str
    token: str = field(repr=False)
    #: The platform's protocol for this session.
    protocol: str
    #: The websocket subprotocols to offer: the protocol, and one that carries the token.
    subprotocols: List[str] = field(repr=False)
    #: When the token stops opening a session (60 seconds after it was answered).
    expires_at: Optional[str]
    #: Seconds with no byte either way before the session closes.
    idle_timeout_s: Optional[int]
    #: "websocket".
    kind: str = "websocket"
    note: str = ""
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @staticmethod
    def _fields(d: Mapping[str, Any]) -> Dict[str, Any]:
        return dict(
            id=str(d.get("id", "")), session_id=str(d.get("session_id", "")), url=str(d.get("url", "")),
            token=str(d.get("token", "")), protocol=str(d.get("protocol", "")),
            subprotocols=_str_list(d.get("subprotocols")) or [], expires_at=_opt_str(d.get("expires_at")),
            idle_timeout_s=_opt_int(d.get("idle_timeout_s")), kind=str(d.get("kind") or "websocket"),
            note=str(d.get("note") or ""), raw=dict(d),
        )


@dataclass(frozen=True)
class TerminalSession(StreamSession):
    """A root shell in the sandbox over the platform's websocket (open_terminal's ``kind`` "websocket"): any live
    sandbox, private ones included. Binary messages are the terminal's input and output."""

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "TerminalSession":
        return cls(**cls._fields(d))


@dataclass(frozen=True)
class SshSession(StreamSession):
    """ONE SSH connection to the sandbox through the platform: the session, the
    ``known_hosts`` lines that pin the sandbox's host keys, and ``ssh``, a ready command for this one connection (it
    needs websocat). The sandbox's SSH server still asks for one of its keys (add_ssh_key). ``ssh`` carries the token,
    so it is left out of ``repr()`` too."""

    user: str = "root"
    host_key_alias: str = ""
    known_hosts: List[str] = field(default_factory=list)
    ssh: str = field(default="", repr=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SshSession":
        return cls(
            **cls._fields(d), user=str(d.get("user") or "root"), host_key_alias=str(d.get("host_key_alias") or ""),
            known_hosts=_str_list(d.get("known_hosts")) or [], ssh=str(d.get("ssh") or ""),
        )


def _str_list(v: Any) -> Optional[List[str]]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else None


@dataclass(frozen=True)
class EgressRule:
    """One egress rule: an action, and what it matches: host names or
    IPv4 networks (never both in one rule: write two rules), either with ports or not, or ports alone.

    ``hosts``: exact names ("pypi.org"), or "*.example.com" for every name under it (not example.com itself); a host
    rule matches the name a TLS or HTTP connection carries. ``cidrs``: IPv4 addresses or networks ("203.0.113.7",
    "198.51.100.0/24"). ``ports``: numbers or ranges ("8000-8999"). At most 32 rules, 256 names and 128 ranges in all,
    and 32 ports per rule: the server checks these and answers 400 validation_error with its reason.
    """

    action: EgressAction
    hosts: Optional[Sequence[str]] = None
    cidrs: Optional[Sequence[str]] = None
    ports: Optional[Sequence[EgressPort]] = None

    def to_dict(self) -> Dict[str, Any]:
        """The rule as the API takes it: only the fields given. A rule that gives both hosts and cidrs, or none of
        hosts, cidrs and ports, is refused here (ValueError) before anything is sent, as the TypeScript SDK's types
        refuse it; so is a single str where a list goes (TypeError: ``list("pypi.org")`` would send one name per
        character)."""
        for what, v in (("hosts", self.hosts), ("cidrs", self.cidrs), ("ports", self.ports)):
            if isinstance(v, (str, bytes)):
                raise TypeError(f"{what} is a list, such as [{v!r}], not a single str.")
        if self.hosts is not None and self.cidrs is not None:
            raise ValueError("A rule gives hosts or cidrs, not both: write two rules.")
        if self.hosts is None and self.cidrs is None and self.ports is None:
            raise ValueError("A rule matches something: give hosts, cidrs or ports.")
        out: Dict[str, Any] = {"action": self.action}
        if self.hosts is not None:
            out["hosts"] = list(self.hosts)
        if self.cidrs is not None:
            out["cidrs"] = list(self.cidrs)
        if self.ports is not None:
            out["ports"] = list(self.ports)
        return out

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "EgressRule":
        ports = d.get("ports")
        return cls(
            action="deny" if d.get("action") == "deny" else "allow",
            hosts=_str_list(d.get("hosts")), cidrs=_str_list(d.get("cidrs")),
            ports=[p for p in ports if isinstance(p, (int, str)) and not isinstance(p, bool)] if isinstance(ports, list) else None,
        )


@dataclass(frozen=True)
class EgressPolicy:
    """What a sandbox may connect out to (create's ``egress``): its rules, tried in order with the
    first match deciding, and ``default_action`` for a connection no rule matches. Left out of a create, everything is
    allowed. A rule may be an EgressRule, or a dict as the API takes it."""

    default_action: EgressAction
    rules: Sequence[Union[EgressRule, Mapping[str, Any]]] = ()

    def to_dict(self) -> Dict[str, Any]:
        """The policy as the API takes it."""
        return {
            "default_action": self.default_action,
            "rules": [r.to_dict() if isinstance(r, EgressRule) else dict(r) for r in self.rules],
        }


@dataclass(frozen=True)
class SandboxEgress:
    """A sandbox's egress rules as every read answers them: the names lowercased, the
    networks canonical, a single port as an int and a range as "a-b". ``updated_at`` is when they were set, or None:
    the sandbox has had no rules, so everything is allowed."""

    default_action: str
    rules: List[EgressRule]
    updated_at: Optional[str]
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SandboxEgress":
        rules = d.get("rules")
        return cls(
            default_action=str(d.get("default_action", "allow")),
            rules=[EgressRule.from_dict(r) for r in rules if isinstance(r, dict)] if isinstance(rules, list) else [],
            updated_at=_opt_str(d.get("updated_at")), raw=dict(d),
        )


@dataclass(frozen=True)
class EgressChanged:
    """The answer to change_egress: the sandbox, its rules as every read shows them
    from now on, and how many of its open connections the new rules closed (None when the platform did not say)."""

    id: str
    egress: SandboxEgress
    connections_closed: Optional[int]
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "EgressChanged":
        eg = d.get("egress")
        return cls(
            id=str(d.get("id", "")), egress=SandboxEgress.from_dict(eg if isinstance(eg, dict) else {}),
            connections_closed=_opt_int(d.get("connections_closed")), raw=dict(d),
        )


@dataclass(frozen=True)
class EgressEvent:
    """One entry of a sandbox's connection log. ``type`` says which fields it has:

    - "connect": a connection it opened: ``host`` (the name it carried, when the sandbox's name lookup knows it),
      ``claimed_host`` (a name it carried that the lookup did not know: never matched by a rule), ``address``,
      ``requested_address``, ``port``, ``protocol`` ("tls", "http" or "tcp");
    - "denied": a rule denied it: ``connect_seq`` and ``rule`` (the rule's number, 1 for the first, or "default");
    - "closed": it closed: ``connect_seq``, ``bytes_out``, ``bytes_in``, ``duration_ms``;
    - "failed": it failed: ``connect_seq``;
    - "refused": refused before any rule: ``reason`` ("too_many_open", "too_fast" or "local_address"), ``counts``, and
      ``address`` and ``port`` when known.

    ``seq`` is the log's own counter (a later event has a larger one); ``at`` is ISO 8601 with milliseconds, or None.
    """

    type: str
    seq: int
    at: Optional[str]
    host: Optional[str] = None
    claimed_host: Optional[str] = None
    address: Optional[str] = None
    requested_address: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None
    connect_seq: Optional[int] = None
    rule: Union[int, str, None] = None
    bytes_out: Optional[float] = None
    bytes_in: Optional[float] = None
    duration_ms: Optional[float] = None
    reason: Optional[str] = None
    counts: Optional[Dict[str, int]] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "EgressEvent":
        rule = d.get("rule")
        counts = d.get("counts")
        return cls(
            type=str(d.get("type", "")), seq=_opt_int(d.get("seq")) or 0, at=_opt_str(d.get("at")),
            host=_opt_str(d.get("host")), claimed_host=_opt_str(d.get("claimed_host")), address=_opt_str(d.get("address")),
            requested_address=_opt_str(d.get("requested_address")), port=_opt_int(d.get("port")),
            protocol=_opt_str(d.get("protocol")), connect_seq=_opt_int(d.get("connect_seq")),
            rule=rule if isinstance(rule, (int, str)) and not isinstance(rule, bool) else None,
            bytes_out=_opt_num(d.get("bytes_out")), bytes_in=_opt_num(d.get("bytes_in")),
            duration_ms=_opt_num(d.get("duration_ms")), reason=_opt_str(d.get("reason")),
            counts={k: v for k, v in counts.items() if isinstance(v, int)} if isinstance(counts, dict) else None,
            raw=dict(d),
        )


@dataclass(frozen=True)
class EgressLogPage:
    """One page of a sandbox's connection log: ask again with ``since=next_since`` while
    ``more`` is True. A page can be empty while ``more`` is True: the log also holds records that are not connections,
    which are never shown. ``more`` is None when an answer did not say."""

    events: List[EgressEvent]
    next_since: int
    more: Optional[bool]
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "EgressLogPage":
        events = d.get("events")
        more = d.get("more")
        return cls(
            events=[EgressEvent.from_dict(e) for e in events if isinstance(e, dict)] if isinstance(events, list) else [],
            next_since=_opt_int(d.get("next_since")) or 0, more=more if isinstance(more, bool) else None, raw=dict(d),
        )


@dataclass(frozen=True)
class AuditEvent:
    """One event of a sandbox's audit log: a record as the sandbox service wrote it, passed through
    unchanged in ``raw`` with its chain fields ``prev`` and ``h`` (what verify_audit_chain checks), or a record redu
    withheld in its place (``withheld`` set: "platform_detail", "too_large" or "not_json"), which keeps its seq, prev
    and h so that the order across it can be checked, though its own h cannot.

    ``source`` is "api", "net", "rule", "engine" or "guest"; ``trust`` "host" (written by the host from what it saw) or
    "guest" (reported from inside the sandbox: a program with root there can stop or forge it). ``t_ns`` and
    ``mono_ns`` are the host's wall and monotonic clocks in nanoseconds; a withheld record has ``at`` (ISO 8601 with
    milliseconds) and ``bytes`` (the size of its text) instead.
    """

    seq: int
    kind: Optional[str]
    source: Optional[str]
    trust: Optional[str]
    prev: Optional[str]
    h: Optional[str]
    t_ns: Optional[int] = None
    mono_ns: Optional[int] = None
    sandbox_id: Optional[str] = None
    data: Dict[str, Any] = field(default_factory=dict)
    withheld: Optional[str] = None
    at: Optional[str] = None
    bytes: Optional[int] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "AuditEvent":
        data = d.get("data")
        return cls(
            seq=_opt_int(d.get("seq")) or 0, kind=_opt_str(d.get("kind")), source=_opt_str(d.get("source")),
            trust=_opt_str(d.get("trust")), prev=_opt_str(d.get("prev")), h=_opt_str(d.get("h")),
            t_ns=_opt_int(d.get("t_ns")), mono_ns=_opt_int(d.get("mono_ns")), sandbox_id=_opt_str(d.get("sandbox_id")),
            data=dict(data) if isinstance(data, dict) else {}, withheld=_opt_str(d.get("withheld")),
            at=_opt_str(d.get("at")), bytes=_opt_int(d.get("bytes")), raw=dict(d),
        )


@dataclass(frozen=True)
class AuditLogPage:
    """One page of a sandbox's audit log, oldest first: ask again with ``since=next_since`` while ``more`` is True."""

    events: List[AuditEvent]
    next_since: int
    more: bool
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "AuditLogPage":
        events = d.get("events")
        return cls(
            events=[AuditEvent.from_dict(e) for e in events if isinstance(e, dict)] if isinstance(events, list) else [],
            next_since=_opt_int(d.get("next_since")) or 0, more=d.get("more") is True, raw=dict(d),
        )


@dataclass(frozen=True)
class Snapshot:
    """A snapshot of a sandbox: its files, memory and running programs at one moment.
    It is kept until it is deleted, also after the sandbox is gone, on the server the sandbox ran on: it is not a
    backup. ``status`` is "creating", "available" (sandboxes can start from it), "deleting" or "error"."""

    id: str
    #: The name given when it was taken, or None.
    name: Optional[str]
    #: The sandbox it was taken of.
    sandbox_id: str
    #: That sandbox's template: a sandbox created from the snapshot is recorded with it.
    template: str
    status: str
    vcpus: Optional[int]
    memory_mb: Optional[int]
    disk_gb: Optional[int]
    #: Bytes it holds on its server: its memory, and the blocks of its disk it used.
    size_bytes: Optional[int]
    created_at: Optional[str]
    #: What it costs to keep: storage by its size, from when it is taken until it is deleted. None from an API before
    #: the API of 21 Nov 2026.
    price: Optional[SnapshotPrice] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "Snapshot":
        p = d.get("price")
        return cls(
            id=str(d.get("id", "")), name=_opt_str(d.get("name")), sandbox_id=str(d.get("sandbox_id") or ""),
            template=str(d.get("template", "")), status=str(d.get("status", "")), vcpus=_opt_int(d.get("vcpus")),
            memory_mb=_opt_int(d.get("memory_mb")), disk_gb=_opt_int(d.get("disk_gb")),
            size_bytes=_opt_int(d.get("size_bytes")), created_at=_opt_str(d.get("created_at")),
            price=SnapshotPrice.from_dict(p) if isinstance(p, dict) else None, raw=dict(d),
        )


# -- a sandbox's lifecycle (GET and PUT /v1/sandboxes/{id}/lifecycle) ---------------------------------------------------


@dataclass(frozen=True)
class KeySpendCap:
    """An API key's monthly sandbox spend cap, and what its sandboxes and snapshots have cost of it this month, in GBP."""

    cap: Optional[float]
    spent: Optional[float]

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "KeySpendCap":
        return cls(cap=_opt_num(d.get("cap")), spent=_opt_num(d.get("spent")))


@dataclass(frozen=True)
class SandboxLifecycle:
    """What puts a sandbox to sleep and what ends it, in one place."""

    id: str
    status: str
    #: Seconds without activity before it is paused by itself, or None when none was set. 0 never pauses it.
    idle_pause_s: Optional[int]
    #: Whether set_lifecycle can change its idle pause on this platform now.
    idle_pause_changeable: bool
    created_at: Optional[str]
    #: When it is deleted by itself, unless it is extended. None: it has no end.
    expires_at: Optional[str]
    #: The latest it can live, however often it is extended, as the platform holds it (an account with no card, and the
    #: free sandbox, are held to 30 days after its create all the same). None when the platform holds no latest end (a
    #: sandbox with no end, or a platform whose extends have no cap).
    max_expires_at: Optional[str]
    #: What it has cost so far, in GBP.
    spend: Optional[float]
    #: Its own spend cap in GBP, or None when it has none.
    max_spend: Optional[float]
    spend_updated_at: Optional[str]
    #: The monthly cap of the API key that made it, when it has one.
    key_spend_cap: Optional[KeySpendCap]
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SandboxLifecycle":
        k = d.get("key_spend_cap")
        return cls(
            id=str(d.get("id", "")), status=str(d.get("status", "")), idle_pause_s=_opt_int(d.get("idle_pause_s")),
            idle_pause_changeable=d.get("idle_pause_changeable") is True, created_at=_opt_str(d.get("created_at")),
            expires_at=_opt_str(d.get("expires_at")), max_expires_at=_opt_str(d.get("max_expires_at")),
            spend=_opt_num(d.get("spend")), max_spend=_opt_num(d.get("max_spend")),
            spend_updated_at=_opt_str(d.get("spend_updated_at")),
            key_spend_cap=KeySpendCap.from_dict(k) if isinstance(k, dict) else None, raw=dict(d),
        )


@dataclass(frozen=True)
class IdlePauseChange:
    """A lifecycle change's ``changed.idle_pause_s``: the idle pause before (None: none was set) and after."""

    from_: Optional[int]
    to: Optional[int]


@dataclass(frozen=True)
class MaxSpendChange:
    """A lifecycle change's ``changed.max_spend``: the cap before and after, in GBP (None: no cap)."""

    from_: Optional[float]
    to: Optional[float]


@dataclass(frozen=True)
class ExpiresAtChange:
    """A lifecycle change's ``changed.expires_at``: its end before and after (None: no end, which a lifecycle change
    keeps), ``capped`` (a longest life from its create cut the ask: the platform's, or 30 days for an account with no
    card and for the free sandbox) and ``extended`` (False when it already lived longer)."""

    from_: Optional[str]
    to: Optional[str]
    capped: bool
    extended: bool


@dataclass(frozen=True)
class LifecycleChanges:
    """What a lifecycle change did (its ``changed``), each part only when it changed it."""

    idle_pause_s: Optional[IdlePauseChange] = None
    max_spend: Optional[MaxSpendChange] = None
    expires_at: Optional[ExpiresAtChange] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "LifecycleChanges":
        i, m, e = d.get("idle_pause_s"), d.get("max_spend"), d.get("expires_at")
        return cls(
            idle_pause_s=IdlePauseChange(_opt_int(i.get("from")), _opt_int(i.get("to"))) if isinstance(i, dict) else None,
            max_spend=MaxSpendChange(_opt_num(m.get("from")), _opt_num(m.get("to"))) if isinstance(m, dict) else None,
            expires_at=ExpiresAtChange(
                _opt_str(e.get("from")), _opt_str(e.get("to")), e.get("capped") is True, e.get("extended") is True,
            ) if isinstance(e, dict) else None,
            raw=dict(d),
        )


@dataclass(frozen=True)
class LifecycleChanged(SandboxLifecycle):
    """set_lifecycle's answer: the lifecycle after the change, and ``changed``, what it did."""

    changed: LifecycleChanges = field(default_factory=LifecycleChanges)
    #: True: the change was made but the read of the sandbox just after it failed, so this view is the platform's
    #: record (get_lifecycle again for the live one).
    as_recorded: bool = False

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "LifecycleChanged":
        base = SandboxLifecycle.from_dict(d)
        c = d.get("changed")
        return cls(
            **{f.name: getattr(base, f.name) for f in fields(SandboxLifecycle)},
            changed=LifecycleChanges.from_dict(c if isinstance(c, dict) else {}), as_recorded=d.get("as_recorded") is True,
        )


# -- the account's limits (GET /v1/sandboxes/limits) -------------------------------------------------------------------


@dataclass(frozen=True)
class SandboxResourceCounts:
    """Sandboxes, vCPUs, memory (MB) and disk (GB): a limit, what is used of it, or what is left."""

    sandboxes: int
    vcpus: int
    memory_mb: int
    disk_gb: int

    @classmethod
    def from_dict(cls, d: Any) -> "SandboxResourceCounts":
        d = d if isinstance(d, Mapping) else {}
        return cls(
            sandboxes=_opt_int(d.get("sandboxes")) or 0, vcpus=_opt_int(d.get("vcpus")) or 0,
            memory_mb=_opt_int(d.get("memory_mb")) or 0, disk_gb=_opt_int(d.get("disk_gb")) or 0,
        )


@dataclass(frozen=True)
class SandboxStatusCounts:
    """The sandboxes that count against the limits, by state ("starting" is a sandbox being made)."""

    starting: int
    running: int
    paused: int
    suspended: int

    @classmethod
    def from_dict(cls, d: Any) -> "SandboxStatusCounts":
        d = d if isinstance(d, Mapping) else {}
        return cls(
            starting=_opt_int(d.get("starting")) or 0, running=_opt_int(d.get("running")) or 0,
            paused=_opt_int(d.get("paused")) or 0, suspended=_opt_int(d.get("suspended")) or 0,
        )


@dataclass(frozen=True)
class SnapshotCounts:
    """How many snapshots the account may hold, and holds."""

    limit: int
    used: int

    @classmethod
    def from_dict(cls, d: Any) -> "SnapshotCounts":
        d = d if isinstance(d, Mapping) else {}
        return cls(limit=_opt_int(d.get("limit")) or 0, used=_opt_int(d.get("used")) or 0)


@dataclass(frozen=True)
class FreeSandboxReason:
    """Why the account cannot have its free sandbox now, in redu's words: a code, a message and a hint."""

    code: str
    message: str
    hint: Optional[str] = None

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "FreeSandboxReason":
        return cls(code=str(d.get("code") or ""), message=str(d.get("message") or ""), hint=_opt_str(d.get("hint")))


@dataclass(frozen=True)
class FreeSandbox:
    """The account's free sandbox as GET /v1/sandboxes/limits shows it: one sandbox of
    1 vCPU and 1 GB of memory from a template, never charged, one at a time, with 50 hours a calendar month (UTC) of
    running and paused time (suspended time does not count). It never has no end, and it lives at most 30 days after its
    create, extends included, whatever the account. Each field is None when redu does not say it; ``raw`` keeps the
    whole object."""

    #: Whether the account can have its free sandbox now (False: ``reason`` says why).
    available: Optional[bool] = None
    #: Why it cannot, or None.
    reason: Optional[FreeSandboxReason] = None
    #: Its size: 1 vCPU and 1024 MB.
    size: Optional[SandboxSize] = None
    #: Its hours in a calendar month (UTC): 50.
    hours_per_month: Optional[float] = None
    #: The hours counted this calendar month (UTC), and the hours left of them.
    hours_used: Optional[float] = None
    hours_left: Optional[float] = None
    #: The calendar month counted (UTC), as YYYY-MM.
    month: Optional[str] = None
    #: When the hours count from 0 again: the start of the next calendar month (UTC), ISO 8601.
    resets_at: Optional[str] = None
    #: The id of the account's live free sandbox, or None when it has none.
    sandbox_id: Optional[str] = None
    #: What counts toward the hours, and what happens when they are used, in redu's words.
    counted: Optional[str] = None
    at_limit: Optional[str] = None
    #: The longest it lives after its create, extends included, in seconds (2592000, 30 days): the free sandbox never
    #: has no end, whatever SandboxLimits.no_end says of the account's other sandboxes.
    max_lifetime_s: Optional[int] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "FreeSandbox":
        r = d.get("reason")
        size = d.get("size")
        return cls(
            available=_opt_bool(d.get("available")),
            reason=FreeSandboxReason.from_dict(r) if isinstance(r, dict) else None,
            size=SandboxSize.from_dict(size) if isinstance(size, dict) else None,
            hours_per_month=_opt_num(d.get("hours_per_month")),
            hours_used=_opt_float(d.get("hours_used")), hours_left=_opt_float(d.get("hours_left")),
            month=_opt_str(d.get("month")), resets_at=_opt_str(d.get("resets_at")),
            sandbox_id=_opt_str(d.get("sandbox_id")), counted=_opt_str(d.get("counted")),
            at_limit=_opt_str(d.get("at_limit")), max_lifetime_s=_opt_int(d.get("max_lifetime_s")), raw=dict(d),
        )


@dataclass(frozen=True)
class SandboxLimits:
    """The account's sandbox limits and what counts against them now, how long its
    sandboxes may live, and its free sandbox."""

    limits: SandboxResourceCounts
    used: SandboxResourceCounts
    #: limits less used, never below 0.
    available: SandboxResourceCounts
    by_status: SandboxStatusCounts
    snapshots: SnapshotCounts
    #: What counts against the limits, in redu's words.
    counted: str
    #: How to have them raised, in redu's words (the API's field ``raise``).
    raise_: str
    #: The largest ``timeout_s`` above 0 a create, a fork, an extend or a lifecycle change may give, in seconds (2592000,
    #: 30 days, for an account with no card; at most 31536000, 365 days), and while ``no_end`` is not True also the
    #: longest a sandbox lives from its start, extends included. None when redu does not say.
    max_lifetime_s: Optional[int] = None
    #: True when the account may ask for a sandbox with no end now (``timeout_s=0`` at a create or an extend: the
    #: platform offers it and the account has a card), False when it may not, None when redu does not say.
    no_end: Optional[bool] = None
    #: The account's free sandbox: whether it can have it now, its hours used and left this month, when they reset, and
    #: its own longest life (30 days, never no end). None when redu does not say.
    free_sandbox: Optional[FreeSandbox] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SandboxLimits":
        fs = d.get("free_sandbox")
        return cls(
            limits=SandboxResourceCounts.from_dict(d.get("limits")), used=SandboxResourceCounts.from_dict(d.get("used")),
            available=SandboxResourceCounts.from_dict(d.get("available")),
            by_status=SandboxStatusCounts.from_dict(d.get("by_status")), snapshots=SnapshotCounts.from_dict(d.get("snapshots")),
            counted=str(d.get("counted") or ""), raise_=str(d.get("raise") or ""),
            max_lifetime_s=_opt_int(d.get("max_lifetime_s")), no_end=_opt_bool(d.get("no_end")),
            free_sandbox=FreeSandbox.from_dict(fs) if isinstance(fs, dict) else None, raw=dict(d),
        )


# -- ended sandboxes (GET /v1/sandboxes?state=ended, GET /v1/sandboxes/{id}?state=ended) --------------------------------


@dataclass(frozen=True)
class EndedSandbox:
    """A sandbox that ended in the last 7 days, from redu's own record."""

    id: str
    name: Optional[str]
    template: str
    #: "ended".
    status: str
    vcpus: Optional[int]
    memory_mb: Optional[int]
    disk_gb: Optional[int]
    created_at: Optional[str]
    ended_at: Optional[str]
    #: "deleted", "expired", "max_spend", "key_spend_cap", "lost" (a sandbox with no end that a hardware failure ended;
    #: the platform deleted it) (SandboxEndReason), or None when no reason was recorded.
    end_reason: Optional[str]
    #: What it cost in all, in GBP.
    spend: Optional[float]
    max_spend: Optional[float]
    #: Until when it can be read here: 7 days after it ended.
    readable_until: Optional[str]
    from_snapshot: Optional[str] = None
    forked_from: Optional[str] = None
    network_id: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "EndedSandbox":
        return cls(
            id=str(d.get("id", "")), name=_opt_str(d.get("name")), template=str(d.get("template", "")),
            status=str(d.get("status", "")), vcpus=_opt_int(d.get("vcpus")), memory_mb=_opt_int(d.get("memory_mb")),
            disk_gb=_opt_int(d.get("disk_gb")), created_at=_opt_str(d.get("created_at")), ended_at=_opt_str(d.get("ended_at")),
            end_reason=_opt_str(d.get("end_reason")), spend=_opt_num(d.get("spend")), max_spend=_opt_num(d.get("max_spend")),
            readable_until=_opt_str(d.get("readable_until")), from_snapshot=_opt_str(d.get("from_snapshot")),
            forked_from=_opt_str(d.get("forked_from")), network_id=_opt_str(d.get("network_id")), raw=dict(d),
        )


@dataclass(frozen=True)
class EndedSandboxPage:
    """One page of ended sandboxes, newest end first. ``next_cursor`` asks for the next page; None on the last one."""

    sandboxes: List[EndedSandbox]
    next_cursor: Optional[str]
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "EndedSandboxPage":
        s = d.get("sandboxes")
        return cls(
            sandboxes=[EndedSandbox.from_dict(x) for x in s if isinstance(x, dict) and isinstance(x.get("id"), str)] if isinstance(s, list) else [],
            next_cursor=_opt_str(d.get("next_cursor")) or None, raw=dict(d),
        )


# -- templates built from container images ----------------------------------------------------------------------------


@dataclass(frozen=True)
class RegistryAuth:
    """The credentials of a private image's registry (build_template's ``registry_auth``), each 1 to 4096 characters:
    used for that one build, kept nowhere by redu, and never echoed by this client. The password (or the access token,
    where the registry takes one) is left out of ``repr()``."""

    username: str
    password: str = field(repr=False)

    def to_dict(self) -> Dict[str, Any]:
        return {"username": self.username, "password": self.password}


@dataclass(frozen=True)
class TemplateBuild:
    """A template build as redu answers it."""

    id: str
    #: The template's name.
    name: str
    #: The container image it is built from.
    image: str
    #: queued, pulling, unpacking, building, uploading, registering, then done or failed (TemplateBuildStatus).
    status: str
    #: The template it made, once it is done: create a sandbox with it as ``template``.
    template_id: Optional[str]
    digest: Optional[str]
    #: Why it failed, when it did.
    error: Optional[str]
    #: The size of the template it made: what it is billed for while it is kept.
    size_bytes: Optional[int]
    vcpus: Optional[int]
    memory_mb: Optional[int]
    disk_gb: Optional[int]
    cancel_requested: bool
    created_at: Optional[str]
    started_at: Optional[str]
    finished_at: Optional[str]
    #: What a month of keeping its template costs: a built template is billed as a snapshot is, until it is deleted.
    price: Optional[SnapshotPrice] = None
    #: Its log, from get_template_build only (None in a list).
    log: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "TemplateBuild":
        p = d.get("price")
        return cls(
            id=str(d.get("id", "")), name=str(d.get("name", "")), image=str(d.get("image", "")),
            status=str(d.get("status", "")), template_id=_opt_str(d.get("template_id")), digest=_opt_str(d.get("digest")),
            error=_opt_str(d.get("error")), size_bytes=_opt_int(d.get("size_bytes")), vcpus=_opt_int(d.get("vcpus")),
            memory_mb=_opt_int(d.get("memory_mb")), disk_gb=_opt_int(d.get("disk_gb")),
            cancel_requested=d.get("cancel_requested") is True, created_at=_opt_str(d.get("created_at")),
            started_at=_opt_str(d.get("started_at")), finished_at=_opt_str(d.get("finished_at")),
            price=SnapshotPrice.from_dict(p) if isinstance(p, dict) else None, log=_opt_str(d.get("log")), raw=dict(d),
        )


@dataclass(frozen=True)
class TemplateBuildCancel:
    """What cancel_template_build did: ``status`` is "forgotten", "cancelling", "finishing" or "pending"
    (TemplateBuildCancelStatus)."""

    id: str
    status: str
    message: Optional[str] = None
    hint: Optional[str] = None
    #: On "pending": the request's id. It is not read at /v1/sandboxes/requests: cancel again instead.
    workflow_id: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any], build_id: str) -> "TemplateBuildCancel":
        bid = d.get("id")
        return cls(
            id=bid if isinstance(bid, str) and bid else build_id, status=str(d.get("status", "")),
            message=_opt_str(d.get("message")), hint=_opt_str(d.get("hint")), workflow_id=_opt_str(d.get("workflow_id")),
            raw=dict(d),
        )


# -- secrets bound to hosts --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class SandboxSecrets:
    """PUT and DELETE /v1/sandboxes/{id}/secrets's answer: the secrets the sandbox has now, names and hosts only."""

    id: str
    secrets: List[SecretView]
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SandboxSecrets":
        s = d.get("secrets")
        return cls(
            id=str(d.get("id", "")),
            secrets=[SecretView.from_dict(x) for x in s if isinstance(x, dict)] if isinstance(s, list) else [], raw=dict(d),
        )


# -- SSH ---------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class SshKey:
    """One authorized key of a sandbox (public data)."""

    type: str
    #: Its SHA256 fingerprint, as ssh-keygen -lf prints it: remove_ssh_key takes it.
    fingerprint: str
    comment: str

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SshKey":
        return cls(type=str(d.get("type", "")), fingerprint=str(d.get("fingerprint", "")), comment=str(d.get("comment") or ""))


@dataclass(frozen=True)
class SshHostKey:
    """One host key of a sandbox's SSH server."""

    type: str
    fingerprint: str
    key: str

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SshHostKey":
        return cls(type=str(d.get("type", "")), fingerprint=str(d.get("fingerprint", "")), key=str(d.get("key", "")))


@dataclass(frozen=True)
class SshConnect:
    """How to connect to a sandbox over SSH through the platform."""

    #: "root".
    user: str
    host_key_alias: str
    #: The ssh command, with ``ssh_config``'s block in ~/.ssh/config.
    ssh: str
    #: An ssh_config block whose ProxyCommand opens a new session for each connection.
    ssh_config: str
    note: str

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SshConnect":
        return cls(
            user=str(d.get("user") or "root"), host_key_alias=str(d.get("host_key_alias", "")), ssh=str(d.get("ssh", "")),
            ssh_config=str(d.get("ssh_config", "")), note=str(d.get("note") or ""),
        )


@dataclass(frozen=True)
class SandboxSsh:
    """GET /v1/sandboxes/{id}/ssh, and a change of its keys: its SSH server, keys, host keys and how to connect."""

    id: str
    #: "running" or "stopped".
    server: str
    keys: List[SshKey]
    host_keys: List[SshHostKey]
    #: The known_hosts lines that pin its host keys, naming the sandbox's id.
    known_hosts: List[str]
    connect: Optional[SshConnect]
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SandboxSsh":
        keys, hk, c = d.get("keys"), d.get("host_keys"), d.get("connect")
        return cls(
            id=str(d.get("id", "")), server=str(d.get("server", "")),
            keys=[SshKey.from_dict(k) for k in keys if isinstance(k, dict)] if isinstance(keys, list) else [],
            host_keys=[SshHostKey.from_dict(k) for k in hk if isinstance(k, dict)] if isinstance(hk, list) else [],
            known_hosts=_str_list(d.get("known_hosts")) or [],
            connect=SshConnect.from_dict(c) if isinstance(c, dict) else None, raw=dict(d),
        )


@dataclass(frozen=True)
class RequestState:
    """One read of a request that answered 202: still running (``done`` False), or how it ended. A request that ended
    in a failure is raised as the ReduError it ended with, never returned."""

    done: bool
    kind: Optional[RequestKind]
    workflow_id: str
    #: While it runs: redu's sentence about where its outcome shows.
    message: Optional[str] = None
    #: A create's sandbox, a fork's new sandbox, an extend's (an ExtendedSandbox) or a resize's (a ResizedSandbox).
    sandbox: Optional[Sandbox] = None
    #: A public name's add: the name.
    name: Optional[PublicName] = None
    #: A terminal's open: the terminal (its password is not in a request's end: see Terminal).
    terminal: Optional[Terminal] = None
    #: A terminal's close: what it found.
    closed: Optional[TerminalClosed] = None
    #: A pause, a suspend or a resume: the sandbox's state.
    state: Optional[SandboxStateResult] = None
    #: A snapshot's take: the snapshot. (A fork's new sandbox is in ``sandbox``.)
    snapshot: Optional[Snapshot] = None
    #: A change of egress rules: the rules the sandbox has now, and how many connections they closed.
    changed: Optional[EgressChanged] = None
    #: A lifecycle change: the lifecycle after it, and what it changed.
    lifecycle: Optional[LifecycleChanged] = None
    #: A change of secrets: the secrets the sandbox has now (names and hosts).
    secrets: Optional[SandboxSecrets] = None
    #: A change of SSH keys: the sandbox's SSH now.
    ssh: Optional[SandboxSsh] = None
    #: A template build's start: the build once redu accepted it (it then goes on by itself). A template's delete
    #: carries nothing.
    build: Optional[TemplateBuild] = None
