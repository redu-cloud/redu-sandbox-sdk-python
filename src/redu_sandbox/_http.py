"""The HTTP layer: options, credentials, one exchange with redu, and how an answer becomes a ReduError.

The sandbox logic (sandboxes.py) is written once, as generators that yield what they need done (an HTTP request, a
pause) and get the answer sent back in. The sync client drives them with httpx.Client and time.sleep, the async client
with httpx.AsyncClient and asyncio.sleep, so both have the same semantics by construction.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
import time
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from typing import Any, Awaitable, Callable, Dict, FrozenSet, Generator, Mapping, Optional, TypeVar, Union

import httpx

from ._version import __version__
from .errors import ReduError, code_for_status, make_error

DEFAULT_BASE_URL = "https://console.redu.cloud"

#: A bearer token, or a function that returns a fresh one for each request (a session token expires). The async client
#: also takes a function that returns an awaitable.
TokenSource = Union[str, Callable[[], Union[str, Awaitable[str]]]]

#: The longest Retry-After this client waits out by itself, in seconds; a longer one is raised to the caller.
MAX_RETRY_AFTER_S = 60.0


def _env(name: str) -> Optional[str]:
    v = os.environ.get(name)
    return v if v else None


def _non_negative(v: Optional[float], default: float, what: str) -> float:
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or v < 0 or v == float("inf"):
        raise ValueError(f"{what} must be a number of 0 or more.")
    return float(v)


@dataclass(frozen=True)
class Options:
    """The resolved options of a client (see Redu for what each one means)."""

    base_url: str
    timeout: float
    poll_interval: float
    max_rate_limit_retries: int
    user_agent: str
    token: TokenSource = field(repr=False)


def resolve_options(
    *,
    api_key: Optional[str],
    token: Optional[TokenSource],
    base_url: Optional[str],
    timeout: Optional[float],
    poll_interval: Optional[float],
    max_rate_limit_retries: Optional[int],
    user_agent: Optional[str],
) -> Options:
    if api_key is not None and token is not None:
        raise ValueError("Give api_key or token, not both.")
    credential: TokenSource
    if token is not None:
        if not callable(token) and (not isinstance(token, str) or not token):
            raise ValueError("token must be a non-empty string, or a function that returns one.")
        credential = token
    else:
        key = api_key if api_key is not None else _env("REDU_API_KEY")
        if not isinstance(key, str) or not key:
            raise ValueError("No credential: give api_key or token, or set REDU_API_KEY.")
        credential = key
    retries = _non_negative(max_rate_limit_retries, 2, "max_rate_limit_retries")
    return Options(
        base_url=(base_url or _env("REDU_API_BASE") or DEFAULT_BASE_URL).rstrip("/"),
        timeout=_non_negative(timeout, 120.0, "timeout"),
        poll_interval=_non_negative(poll_interval, 5.0, "poll_interval"),
        max_rate_limit_retries=int(retries),
        user_agent=user_agent or f"redu-sandbox-sdk-python/{__version__}",
        token=credential,
    )


# -- what the sandbox logic yields -------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Request:
    """One HTTP exchange to make. The driver sends back an Answer, or throws the ReduError it ended in.

    ``content`` is sent as it is, as application/octet-stream (a file's bytes), instead of ``body`` as JSON. With
    ``raw``, a 2xx answer's bytes are handed back as they are (``Answer.content``) instead of being parsed as JSON.
    ``timeout`` is this request's own, in seconds, instead of the client's (a read of a request: see
    _flows.REQUEST_READ_MIN_TIMEOUT_S).
    """

    method: str
    path: str
    body: Any = None
    headers: Mapping[str, str] = field(default_factory=dict)
    content: Optional[bytes] = None
    raw: bool = False
    timeout: Optional[float] = None


@dataclass(frozen=True)
class Sleep:
    """A pause, in seconds."""

    seconds: float


@dataclass(frozen=True)
class Answer:
    """A 1xx to 3xx answer: its status, its parsed JSON body (None for an empty one, a 204) and its headers (names in
    lower case). ``content`` is the body's bytes, for a request made with ``raw`` (``body`` is None then)."""

    status: int
    body: Any
    headers: Mapping[str, str]
    content: bytes = b""


Op = Union[Request, Sleep]
T = TypeVar("T")
Flow = Generator[Op, Any, T]


# -- answers ----------------------------------------------------------------------------------------------------------


def retry_after_of(headers: Mapping[str, str]) -> Optional[float]:
    """Retry-After in seconds (redu's limiters send seconds), or None."""
    v = headers.get("retry-after")
    if v is None:
        return None
    try:
        n = float(v)
        if n >= 0 and n != float("inf"):
            return n
    except ValueError:
        pass
    try:
        at = parsedate_to_datetime(v)
    except (TypeError, ValueError, IndexError):
        return None
    if at is None:
        return None
    return max(0.0, float(int(at.timestamp() - time.time() + 0.999)))


_NOT_JSON = object()


def parse_json(text: str) -> Any:
    """The parsed body, None for an empty one, or _NOT_JSON."""
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return _NOT_JSON


def error_from_answer(status: int, text: str, headers: Mapping[str, str], method: str, path: str) -> ReduError:
    """The error of a 4xx or 5xx answer.

    redu's envelope (``{"error": {"code", "message", "hint"?}}``) is read as it is; an ``error`` that is a bare string
    gets its code from the status; an answer that is not JSON (the auth layer's plain-text 403 "Access denied", a
    proxy's page) gets its code from the status and a sentence of ours, with a short plain text kept as the message.
    """
    retry_after_s = retry_after_of(headers)
    base: Dict[str, Any] = {"status": status, "retry_after_s": retry_after_s, "method": method, "path": path}
    parsed = parse_json(text)
    if isinstance(parsed, dict) and "error" in parsed:
        err = parsed["error"]
        if isinstance(err, str):
            return make_error(code=code_for_status(status), message=err, **base)
        if isinstance(err, dict):
            rest = {k: v for k, v in err.items() if k not in ("code", "message", "hint", "details")}
            code = err.get("code")
            message = err.get("message")
            hint = err.get("hint")
            details = err["details"] if "details" in err else (rest or None)
            return make_error(
                code=code if isinstance(code, str) and code else code_for_status(status),
                message=message if isinstance(message, str) else f"redu answered HTTP {status}.",
                hint=hint if isinstance(hint, str) else None,
                details=details,
                **base,
            )
    content_type = headers.get("content-type") or ""
    plain = None
    if parsed is _NOT_JSON and re.match(r"text/plain", content_type, re.I) and 0 < len(text) <= 200:
        plain = text.strip()
    return make_error(
        code=code_for_status(status),
        message=plain or f"redu answered HTTP {status} without its own error body (for example a proxy's error page).",
        **base,
    )


def is_no_answer(e: ReduError, known_codes: FrozenSet[str]) -> bool:
    """Whether an error carries no answer of redu's: no HTTP answer at all, or a 5xx whose body was not redu's envelope."""
    if e.status == 0:
        return True
    return e.status >= 500 and e.code not in known_codes


def _answer_of(res: httpx.Response, method: str, path: str, raw: bool = False) -> Answer:
    headers = {k.lower(): v for k, v in res.headers.items()}
    if res.status_code >= 400:
        raise error_from_answer(res.status_code, res.text, headers, method, path)
    if raw:
        return Answer(status=res.status_code, body=None, headers=headers, content=res.content)
    text = res.text
    parsed = parse_json(text)
    if parsed is _NOT_JSON:
        raise make_error(
            status=res.status_code, code="unexpected_answer", method=method, path=path,
            message=f"redu answered HTTP {res.status_code} with a body that is not JSON.",
        )
    return Answer(status=res.status_code, body=parsed, headers=headers)


def _network_error(cause: BaseException, timeout: float, method: str, path: str) -> ReduError:
    """Any httpx.RequestError, not only a TransportError: an answer whose body cannot be decoded (DecodingError, a
    proxy's ``Content-Encoding: gzip`` over a body that is not gzip) reached the route all the same, so it is no
    answer of redu's (status 0), and exec repeats it under the same key like a lost answer."""
    if isinstance(cause, httpx.TimeoutException):
        message = f"No answer from redu within {round(timeout)} s."
    elif isinstance(cause, httpx.DecodingError):
        message = "redu's answer could not be read: its body could not be decoded (for example a proxy's broken compression)."
    else:
        message = "The connection to redu failed before an answer came back."
    e = make_error(status=0, code="network_error", method=method, path=path, message=message)
    e.__cause__ = cause
    return e


def _headers(o: Options, token: str, req: Request) -> Dict[str, str]:
    if not isinstance(token, str) or not token:
        raise ValueError("The token function returned no token.")
    # An API key travels as Authorization: Bearer: the API takes a 64-hex bearer as a key, and lets the request past
    # once the key is checked. A session token goes the same way.
    h = {"accept": "application/json", "user-agent": o.user_agent, "authorization": f"Bearer {token}"}
    if req.raw:
        h["accept"] = "application/octet-stream, application/json"
    h.update(req.headers)
    if req.content is not None:
        h["content-type"] = "application/octet-stream"
    elif req.body is not None:
        h["content-type"] = "application/json"
    return h


def _content(req: Request) -> Optional[bytes]:
    if req.content is not None:
        return req.content
    return None if req.body is None else json.dumps(req.body).encode("utf-8")


class SyncTransport:
    def __init__(self, o: Options, client: Optional[httpx.Client]) -> None:
        self.o = o
        self._own = client is None
        self.client = client if client is not None else httpx.Client()

    def _token(self) -> str:
        t = self.o.token
        if callable(t):
            v = t()
            if inspect.isawaitable(v):
                raise TypeError("The token function returned an awaitable: use AsyncRedu for an async token function.")
            return v
        return t

    def send(self, req: Request) -> Answer:
        headers = _headers(self.o, self._token(), req)
        timeout = req.timeout if req.timeout is not None else self.o.timeout
        try:
            res = self.client.request(
                req.method, self.o.base_url + req.path, headers=headers, content=_content(req), timeout=timeout,
            )
        except httpx.RequestError as cause:
            raise _network_error(cause, timeout, req.method, req.path) from cause
        return _answer_of(res, req.method, req.path, req.raw)

    def run(self, flow: Flow[T]) -> T:
        """Drive a flow: make each request it yields and send the answer back in, or throw its error in."""
        try:
            op = next(flow)
            while True:
                if isinstance(op, Sleep):
                    if op.seconds > 0:
                        time.sleep(op.seconds)
                    op = flow.send(None)
                    continue
                try:
                    answer = self.send(op)
                except ReduError as e:
                    op = flow.throw(e)
                    continue
                op = flow.send(answer)
        except StopIteration as stop:
            return stop.value  # type: ignore[no-any-return]
        finally:
            flow.close()

    def close(self) -> None:
        if self._own:
            self.client.close()


class AsyncTransport:
    def __init__(self, o: Options, client: Optional[httpx.AsyncClient]) -> None:
        self.o = o
        self._own = client is None
        self.client = client if client is not None else httpx.AsyncClient()

    async def _token(self) -> str:
        t = self.o.token
        if callable(t):
            v = t()
            if inspect.isawaitable(v):
                v = await v
            return v
        return t

    async def send(self, req: Request) -> Answer:
        headers = _headers(self.o, await self._token(), req)
        timeout = req.timeout if req.timeout is not None else self.o.timeout
        try:
            res = await self.client.request(
                req.method, self.o.base_url + req.path, headers=headers, content=_content(req), timeout=timeout,
            )
        except httpx.RequestError as cause:
            raise _network_error(cause, timeout, req.method, req.path) from cause
        return _answer_of(res, req.method, req.path, req.raw)

    async def run(self, flow: Flow[T]) -> T:
        try:
            op = next(flow)
            while True:
                if isinstance(op, Sleep):
                    if op.seconds > 0:
                        await asyncio.sleep(op.seconds)
                    op = flow.send(None)
                    continue
                try:
                    answer = await self.send(op)
                except ReduError as e:
                    op = flow.throw(e)
                    continue
                op = flow.send(answer)
        except StopIteration as stop:
            return stop.value  # type: ignore[no-any-return]
        finally:
            flow.close()

    async def aclose(self) -> None:
        if self._own:
            await self.client.aclose()


def request(
    o: Options, method: str, path: str, body: Any = None, headers: Optional[Mapping[str, str]] = None, *,
    content: Optional[bytes] = None, raw: bool = False, timeout: Optional[float] = None,
) -> Flow[Answer]:
    """One request, sent again after a 429 rate_limited up to max_rate_limit_retries times.

    redu's rate limits answer before any route runs (the API mounts the per-IP and per-user limiters ahead of the
    routes), so nothing was done and the same request, with the same Idempotency-Key, is safe to send again. A 429 with
    any other code (sandbox_busy is the sandbox service's) is not a rate limit and is raised.
    """
    attempt = 0
    while True:
        try:
            answer: Answer = yield Request(method, path, body, dict(headers or {}), content, raw, timeout)
            return answer
        except ReduError as e:
            if e.status != 429 or e.code != "rate_limited" or attempt >= o.max_rate_limit_retries:
                raise
            wait = e.retry_after_s if e.retry_after_s is not None else o.poll_interval
            if wait > MAX_RETRY_AFTER_S:
                raise
            attempt += 1
            yield Sleep(wait)
