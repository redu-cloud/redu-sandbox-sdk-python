"""A Python client for the redu.cloud API. Version 0.1 covers sandboxes.

    from redu_sandbox import Redu

    with Redu() as redu:                      # REDU_API_KEY from the environment
        sandbox = redu.sandboxes.create("ubuntu-node", timeout_s=600)
        try:
            print(redu.sandboxes.exec(sandbox.id, "node -v").stdout)
        finally:
            redu.sandboxes.delete(sandbox.id)
"""

from ._flows import (
    AUDIT_LOG_MAX_LIMIT, COMMAND_WAIT_MAX_MS, EGRESS_LOG_MAX_LIMIT, FILE_READ_MAX_BYTES, FILE_WRITE_MAX_BYTES,
    REQUEST_LIMIT_S, REQUEST_READ_MIN_TIMEOUT_S, SANDBOX_ANSWER_CODES, SANDBOX_VOLUMES_MAX, is_pending, request_kind_of,
    ENDED_PAGE_MAX_LIMIT, SANDBOX_MEMORY_MB, SESSION_OPEN_ATTEMPTS, SecretsInput,
)
from .audit import (
    AUDIT_CHAIN_START, AuditChainLink, AuditChainProblem, AuditChainProblemReason, AuditChainResult, audit_record_hash,
    verify_audit_chain,
)
from ._http import DEFAULT_BASE_URL, TokenSource
from ._version import __version__
from .client import AsyncRedu, Redu
from .errors import (
    STATUS_CODE_NAMES, AuthenticationError, BadRequestError, ConflictError, NetworkError, NotFoundError,
    PaymentRequiredError, PermissionDeniedError, Ran, RateLimitError, ReduError, RedusError, ServerError,
    SnapshotNotTakenError, SnapshotOutcomeUnknownError, StillPendingError, UnexpectedAnswerError, WaitTimeoutError,
    code_for_status, EventLogUnreadableError, ResizeFailedError, ResizeIncompleteError, ResizeOutcomeUnknownError,
    TooManyLogReadsError, EgressChangeOutcomeUnknownError, VolumeAttachFailedError, IdlePauseOutcomeUnknownError,
    SecretsOutcomeUnknownError, SshOutcomeUnknownError,
)
from .sandboxes import AsyncSandboxes, EgressInput, OpenedTerminal, RegistryAuthInput, Sandboxes, VolumesInput
from .types import (
    AuditEvent, AuditLogPage, ResizedSandbox, SandboxSize, Command, CommandEnd, CommandOutput, CommandSignal, EgressAction, EgressEvent, EgressLogPage, EgressPolicy, EgressPort,
    EgressRule, ExecResult, ExtendedSandbox, FileRange, PendingRequest, PendingTerminal, PublicName, RequestKind,
    RequestState, Sandbox, SandboxEgress, SandboxPrice, SandboxStateAction, SandboxStateResult, Snapshot, StartedCommand,
    Template, Terminal, TerminalClosed, TerminalStopOutcome, WrittenFile, EgressChanged, SandboxResizeRange,
    SandboxVolume, SnapshotPrice, VolumeInput,
    EndedSandbox, EndedSandboxPage, ExpiresAtChange, IdlePauseChange, KeySpendCap, LifecycleChanged, LifecycleChanges,
    MaxSpendChange, RegistryAuth, SandboxEndReason, SandboxLifecycle, SandboxLimits, SandboxResourceCounts,
    SandboxSecrets, SandboxSsh, SandboxStatusCounts, SecretInput, SecretView, SnapshotCounts, SshConnect, SshHostKey,
    SshKey, SshSession, StreamSession, TemplateBuild, TemplateBuildCancel, TemplateBuildCancelStatus,
    TemplateBuildStatus, TerminalSession, FreeSandbox, FreeSandboxReason,
)

__all__ = [
    "AsyncRedu", "AsyncSandboxes", "AuthenticationError", "BadRequestError", "COMMAND_WAIT_MAX_MS", "Command",
    "CommandEnd", "CommandOutput", "CommandSignal", "ConflictError", "DEFAULT_BASE_URL", "ExtendedSandbox",
    "FILE_READ_MAX_BYTES", "FILE_WRITE_MAX_BYTES", "FileRange", "SandboxStateAction", "SandboxStateResult",
    "StartedCommand", "WrittenFile",
    "EGRESS_LOG_MAX_LIMIT", "EgressAction", "EgressEvent", "EgressInput", "EgressLogPage", "EgressPolicy", "EgressPort",
    "EgressRule", "REQUEST_READ_MIN_TIMEOUT_S", "SandboxEgress", "Snapshot", "SnapshotNotTakenError",
    "SnapshotOutcomeUnknownError",
    "ExecResult", "NetworkError", "NotFoundError", "PaymentRequiredError", "PendingRequest", "PendingTerminal",
    "PermissionDeniedError", "PublicName", "REQUEST_LIMIT_S", "Ran", "RateLimitError", "Redu", "ReduError", "RedusError",
    "RequestKind", "RequestState", "SANDBOX_ANSWER_CODES", "STATUS_CODE_NAMES", "Sandbox", "SandboxPrice", "Sandboxes",
    "ServerError", "StillPendingError", "Template", "Terminal", "TerminalClosed", "TerminalStopOutcome", "TokenSource",
    "UnexpectedAnswerError", "WaitTimeoutError", "__version__", "code_for_status", "is_pending", "request_kind_of",
    "AUDIT_CHAIN_START", "AUDIT_LOG_MAX_LIMIT", "AuditChainLink", "AuditChainProblem", "AuditChainProblemReason",
    "AuditChainResult", "AuditEvent", "AuditLogPage", "EventLogUnreadableError", "ResizeFailedError",
    "ResizeIncompleteError", "ResizeOutcomeUnknownError", "ResizedSandbox", "SandboxSize", "TooManyLogReadsError",
    "audit_record_hash", "verify_audit_chain",
    "EgressChangeOutcomeUnknownError", "EgressChanged", "SANDBOX_VOLUMES_MAX", "SandboxResizeRange", "SandboxVolume",
    "SnapshotPrice", "VolumeAttachFailedError", "VolumeInput", "VolumesInput",
    "ENDED_PAGE_MAX_LIMIT", "SANDBOX_MEMORY_MB", "SESSION_OPEN_ATTEMPTS", "SecretsInput", "IdlePauseOutcomeUnknownError",
    "SecretsOutcomeUnknownError", "SshOutcomeUnknownError", "OpenedTerminal", "RegistryAuthInput", "EndedSandbox",
    "EndedSandboxPage", "ExpiresAtChange", "IdlePauseChange", "KeySpendCap", "LifecycleChanged", "LifecycleChanges",
    "MaxSpendChange", "RegistryAuth", "SandboxEndReason", "SandboxLifecycle", "SandboxLimits", "SandboxResourceCounts",
    "SandboxSecrets", "SandboxSsh", "SandboxStatusCounts", "SecretInput", "SecretView", "SnapshotCounts", "SshConnect",
    "SshHostKey", "SshKey", "SshSession", "StreamSession", "TemplateBuild", "TemplateBuildCancel",
    "TemplateBuildCancelStatus", "TemplateBuildStatus", "TerminalSession", "FreeSandbox", "FreeSandboxReason",
]
