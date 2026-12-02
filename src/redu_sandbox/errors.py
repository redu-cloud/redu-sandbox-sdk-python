"""The one error family this client raises for a refusal or a failure.

redu answers every error of /v1 as ``{"error": {"code", "message", "hint"?}}``, so ``code`` is the stable thing to
branch on; ``message`` and ``hint`` are sentences for a person or an agent to read. A few answers come from in front of
that envelope and are not JSON (a signed-in session's refused token is a plain-text 403 "Access denied" from the auth
layer, a proxy's 502 or 504 is an HTML page): those get a code from their status, with the words the error envelope
gives a bare status (STATUS_CODE_NAMES below).

Every error is a :class:`ReduError`. Its subclass says what kind of answer it was (by the client's own code first,
then by HTTP status), so ``except NotFoundError`` and ``except ReduError as e: if e.code == "sandbox_not_found"`` both
work.
"""

from __future__ import annotations

from typing import Any, Dict, Literal, Mapping, Optional, Type

#: Whether a command ran, as far as its answer says. Only set on errors of ``sandboxes.exec``.
Ran = Literal["yes", "no", "unknown"]

#: The codes this client gives an error that did not come from redu's envelope.
#:  - ``network_error``: no HTTP answer at all (the connection failed, or the request was cut at the timeout).
#:  - ``wait_timeout``: a create, a delete, a name's or a terminal's change, a fork, a snapshot's take or delete, a
#:    resize, a change of egress rules, a lifecycle change, a change of secrets or SSH keys, a template build's start
#:    or a template's delete was still running when the client stopped waiting for it.
#:  - ``still_pending``: a read (templates, list, get, snapshots, the connection log, the audit log, the lifecycle, the
#:    limits, ended sandboxes, template builds, SSH), or a command, kept answering "pending" after every retry; or a
#:    session through the platform (open_ssh, a websocket terminal) was not ready after every open.
#:  - ``unexpected_answer``: redu answered 2xx with a body this client does not recognise.
CLIENT_ERROR_CODES = frozenset({"network_error", "wait_timeout", "still_pending", "unexpected_answer"})

#: What redu's error envelope calls a bare status (its STATUS_CODE_NAMES), for an answer that has no envelope.
STATUS_CODE_NAMES: Mapping[int, str] = {
    400: "bad_request",
    401: "unauthorized",
    402: "payment_required",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    422: "validation_error",
    429: "rate_limited",
    500: "internal_error",
    502: "bad_gateway",
    503: "service_unavailable",
    504: "gateway_timeout",
}


def code_for_status(status: int) -> str:
    """The code of a bare status, as the API names it, or ``"error"``."""
    return STATUS_CODE_NAMES.get(status, "error")


class ReduError(Exception):
    """A refusal or failure of a redu request.

    Attributes:
        status: the HTTP status, or 0 when no answer came back (code ``network_error``).
        code: redu's stable code (``sandbox_not_found``, ``quota_exceeded``, ...), or one of the client's own
            (``network_error``, ``wait_timeout``, ``still_pending``, ``unexpected_answer``).
        message, hint: redu's own sentences, unchanged.
        details: the rest of redu's ``error`` object (a validation error's issues, a scope error's required_scope).
        retry_after_s: from Retry-After, in seconds.
        workflow_id: set when the error is how a request ended after it answered 202 (a create, a delete, a name's
            or a terminal's change, an extend, a pause, suspend or resume, a fork, a snapshot's take or delete, a
            resize, a change of egress rules, a lifecycle change, a change of secrets or SSH keys, a template build's
            start or a template's delete).
        ran, idempotency_key: set on a command's error, so a caller knows whether running it again is safe, and under
            which key it was tried.
        method, path: the request this error answers.
    """

    def __init__(
        self,
        *,
        status: int,
        code: str,
        message: str,
        hint: Optional[str] = None,
        details: Any = None,
        retry_after_s: Optional[float] = None,
        workflow_id: Optional[str] = None,
        ran: Optional[Ran] = None,
        idempotency_key: Optional[str] = None,
        method: Optional[str] = None,
        path: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.hint = hint
        self.details = details
        self.retry_after_s = retry_after_s
        self.workflow_id = workflow_id
        self.ran: Optional[Ran] = ran
        self.idempotency_key = idempotency_key
        self.method = method
        self.path = path

    def __str__(self) -> str:
        where = f"HTTP {self.status}" if self.status else "no answer"
        text = f"[{self.code}] {self.message} ({where})"
        return f"{text} Hint: {self.hint}" if self.hint else text

    def __repr__(self) -> str:
        return f"{type(self).__name__}(status={self.status!r}, code={self.code!r}, message={self.message!r})"

    def __reduce__(self) -> Any:
        return (_rebuild, (type(self), self.to_dict(include_request=True)))

    def with_context(
        self,
        *,
        workflow_id: Optional[str] = None,
        ran: Optional[Ran] = None,
        idempotency_key: Optional[str] = None,
    ) -> "ReduError":
        """The same error, of the same class, with more of what the caller needs to know."""
        e = type(self)(
            status=self.status, code=self.code, message=self.message, hint=self.hint, details=self.details,
            retry_after_s=self.retry_after_s, method=self.method, path=self.path,
            workflow_id=workflow_id if workflow_id is not None else self.workflow_id,
            ran=ran if ran is not None else self.ran,
            idempotency_key=idempotency_key if idempotency_key is not None else self.idempotency_key,
        )
        e.__cause__ = self.__cause__
        return e

    def to_dict(self, include_request: bool = False) -> Dict[str, Any]:
        """The fields a log needs (never a credential: redu's error bodies carry none)."""
        out: Dict[str, Any] = {"name": type(self).__name__, "status": self.status, "code": self.code, "message": self.message}
        for k in ("hint", "details", "retry_after_s", "workflow_id", "ran", "idempotency_key"):
            v = getattr(self, k)
            if v is not None:
                out[k] = v
        if include_request:
            out["method"] = self.method
            out["path"] = self.path
        return out


def _rebuild(cls: Type[ReduError], d: Dict[str, Any]) -> ReduError:
    d = dict(d)
    d.pop("name", None)
    return cls(**d)


#: The same class under the name the TypeScript SDK uses.
RedusError = ReduError


class NetworkError(ReduError):
    """No HTTP answer came back (status 0, code ``network_error``)."""


class WaitTimeoutError(ReduError):
    """A request that answered 202 was still running when the client stopped waiting (code ``wait_timeout``)."""


class StillPendingError(ReduError):
    """A read or a command kept answering "pending" after every retry (code ``still_pending``)."""


class UnexpectedAnswerError(ReduError):
    """redu answered 2xx with a body this client does not recognise (code ``unexpected_answer``)."""


class BadRequestError(ReduError):
    """400 or 422: the request was refused as written (``validation_error``, ``template_not_found``, ...)."""


class AuthenticationError(ReduError):
    """401: no valid credential (``unauthorized``, ``key_expired``)."""


class PaymentRequiredError(ReduError):
    """402: a billing gate (``billing_inactive``, ``spend_cap_reached``, ``max_spend_reached``, ...)."""


class PermissionDeniedError(ReduError):
    """403: ``insufficient_scope``, ``sandboxes_not_available``, the auth layer's ``forbidden``, ..."""


class NotFoundError(ReduError):
    """404: ``sandbox_not_found``, ``sandbox_request_not_found``, ``sandbox_dns_not_found``, ..."""


class ConflictError(ReduError):
    """409: the sandbox's state refuses the request (``sandbox_not_running``, ``port_already_named``, ...)."""


class RateLimitError(ReduError):
    """429: ``rate_limited`` (redu's limiters), ``sandbox_busy`` (too many commands at once), or
    ``template_build_rate_limited`` (the account's template builds of the last 24 hours: never sent again by the
    client)."""


class ServerError(ReduError):
    """5xx: redu's own failure codes, or a proxy's page in front of it."""


class SnapshotOutcomeUnknownError(ServerError):
    """503 ``snapshot_outcome_unknown``: a snapshot's take whose answer was lost and could not be confirmed. The
    snapshot MAY exist, and if it does, it is never listed (list_snapshots() cannot show it), yet it counts against the
    account's snapshot limit. Wait a few minutes before you take another; the error's hint says what to do if
    snapshot_limit_reached answers while fewer snapshots are listed. Never the same as SnapshotNotTakenError."""


class SnapshotNotTakenError(ServerError):
    """503 ``snapshot_not_taken``: the snapshot was not taken and nothing was kept, so it is safe to take it again."""


class ResizeFailedError(ServerError):
    """502 ``resize_failed``: the sandbox did not take the new size, and nothing changed. Resizing again is safe."""


class ResizeIncompleteError(ServerError):
    """502 ``resize_incomplete``: the sandbox was resized only in part. get() shows the size it has now, which is what
    it is billed at."""


class ResizeOutcomeUnknownError(ServerError):
    """502 ``resize_outcome_unknown``: the resize's answer was lost. get() shows the size it has now, which is what it
    is billed at; resizing again to the same size is safe."""


class EventLogUnreadableError(ServerError):
    """502 ``event_log_unreadable``: the sandbox's log cannot be read past the ``since`` asked with; asking again with
    the same since gets the same answer."""


class EgressChangeOutcomeUnknownError(ServerError):
    """502 ``egress_change_outcome_unknown``: a change of a sandbox's egress rules whose answer was lost. The rules may
    have been changed: send the same rules again (the same rules twice are one change). Until then, get() shows the
    rules last confirmed."""


class VolumeAttachFailedError(ServerError):
    """502 ``volume_attach_failed``: a create's volumes could not be attached, so no sandbox was made. The volumes are
    not changed (one with no filesystem or other signature may have been formatted, as format=True does) and stay
    available for a new sandbox or a machine."""


class IdlePauseOutcomeUnknownError(ServerError):
    """502 ``idle_pause_outcome_unknown``: a lifecycle change whose idle pause may have been changed, but whose answer
    was lost; the rest of the change was not made. Sending the same change again is safe. get_lifecycle() shows the idle
    pause the sandbox has. A part applied before it is in ``details["applied"]``."""


class SecretsOutcomeUnknownError(ServerError):
    """502 ``secrets_outcome_unknown``: a change of a sandbox's secrets whose answer was lost. They may have been
    changed: send the same list again (the same list twice is one change)."""


class SshOutcomeUnknownError(ServerError):
    """502 ``ssh_outcome_unknown``: a change of a sandbox's SSH keys whose answer was lost. get_ssh() shows its keys;
    add or remove the key again (the same change twice is one change)."""


class TooManyLogReadsError(RateLimitError):
    """429 ``too_many_log_reads``: at most 2 reads of the account's logs run at once, connection logs and audit logs
    together. The client reads again after its Retry-After before it raises this."""


_BY_CODE: Mapping[str, Type[ReduError]] = {
    "network_error": NetworkError,
    "wait_timeout": WaitTimeoutError,
    "still_pending": StillPendingError,
    "unexpected_answer": UnexpectedAnswerError,
}

_BY_STATUS: Mapping[int, Type[ReduError]] = {
    400: BadRequestError,
    401: AuthenticationError,
    402: PaymentRequiredError,
    403: PermissionDeniedError,
    404: NotFoundError,
    409: ConflictError,
    422: BadRequestError,
    429: RateLimitError,
}


#: redu's own codes that have a class of their own, so that ``except`` tells apart answers of one status: a snapshot
#: that may exist and one that was not taken (503s); a resize that changed nothing, one that changed part, and one
#: whose answer was lost, a log that cannot be read on, a change of egress rules whose answer was lost, a create
#: whose volumes could not be attached, and a change of a lifecycle's idle pause, of secrets or of SSH keys whose
#: answer was lost (502s).
_BY_REDU_CODE: Mapping[str, Type[ReduError]] = {
    "snapshot_outcome_unknown": SnapshotOutcomeUnknownError,
    "snapshot_not_taken": SnapshotNotTakenError,
    "resize_failed": ResizeFailedError,
    "resize_incomplete": ResizeIncompleteError,
    "resize_outcome_unknown": ResizeOutcomeUnknownError,
    "event_log_unreadable": EventLogUnreadableError,
    "egress_change_outcome_unknown": EgressChangeOutcomeUnknownError,
    "volume_attach_failed": VolumeAttachFailedError,
    "idle_pause_outcome_unknown": IdlePauseOutcomeUnknownError,
    "secrets_outcome_unknown": SecretsOutcomeUnknownError,
    "ssh_outcome_unknown": SshOutcomeUnknownError,
}

#: The same for a 429: a log read refused for too many at once, not redu's rate limit (rate_limited) or too many
#: commands at once (sandbox_busy).
_BY_REDU_CODE_429: Mapping[str, Type[ReduError]] = {
    "too_many_log_reads": TooManyLogReadsError,
}


def error_class(status: int, code: str) -> Type[ReduError]:
    """The ReduError subclass for an answer: by the client's own code first, then by a few of redu's codes, then by
    HTTP status."""
    if code in _BY_CODE:
        return _BY_CODE[code]
    if code in _BY_REDU_CODE and status >= 500:
        return _BY_REDU_CODE[code]
    if code in _BY_REDU_CODE_429 and status == 429:
        return _BY_REDU_CODE_429[code]
    if status in _BY_STATUS:
        return _BY_STATUS[status]
    if status >= 500:
        return ServerError
    return ReduError


def make_error(*, status: int, code: str, message: str, **kw: Any) -> ReduError:
    """A ReduError of the class its status and code call for."""
    return error_class(status, code)(status=status, code=code, message=message, **kw)
