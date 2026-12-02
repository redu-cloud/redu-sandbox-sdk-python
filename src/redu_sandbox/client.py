"""The clients: Redu (sync, on httpx.Client) and AsyncRedu (async, on httpx.AsyncClient)."""

from __future__ import annotations

from types import TracebackType
from typing import Any, Dict, Optional, Type

import httpx

from ._http import AsyncTransport, Options, SyncTransport, TokenSource, request, resolve_options
from .sandboxes import AsyncSandboxes, Sandboxes


def _enabled(caps: Dict[str, Any]) -> bool:
    s = caps.get("sandboxes")
    return isinstance(s, dict) and s.get("enabled") is True


class Redu:
    """A client for the redu.cloud API.

    Args:
        api_key: an API key, sent as ``Authorization: Bearer``. It reaches sandboxes only when it was granted
            ``sandbox:*`` or the route's own ``sandbox:<action>``: a full-access ``*`` key does not include them
            (403 insufficient_scope). Default: REDU_API_KEY from the environment, when no token is given.
        token: a signed-in session's access token instead (also sent as ``Authorization: Bearer``), or a function that
            returns a fresh one for each request. Give api_key or token, not both.
        base_url: where the API is. Default: REDU_API_BASE from the environment, else https://console.redu.cloud.
        timeout: how long one HTTP request may take, in seconds. Default 120: redu holds a sandbox request up to about
            40 s before it answers 202, and this leaves room for that. A read of a request that answered 202 (GET
            /v1/sandboxes/requests/{workflow_id}) is never cut before REQUEST_READ_MIN_TIMEOUT_S (60 s), whatever this
            says: redu holds that read up to 10 s while the request runs.
        poll_interval: how often a request that answered 202 is read again, in seconds. Default 5. The time a read
            took counts: the next read follows a read redu held at once.
        max_rate_limit_retries: how many times a request refused by redu's rate limits (429 rate_limited) is sent again
            after its Retry-After. Default 2.
        user_agent: sent as User-Agent.
        http_client: an httpx.Client of your own (proxies, certificates, a test transport). The client does not close
            it. The timeout above is applied to every request either way.

    Use it as a context manager, or call close(), to close the connections it opened.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        token: Optional[TokenSource] = None,
        base_url: Optional[str] = None,
        timeout: Optional[float] = None,
        poll_interval: Optional[float] = None,
        max_rate_limit_retries: Optional[int] = None,
        user_agent: Optional[str] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self._o: Options = resolve_options(
            api_key=api_key, token=token, base_url=base_url, timeout=timeout, poll_interval=poll_interval,
            max_rate_limit_retries=max_rate_limit_retries, user_agent=user_agent,
        )
        self._t = SyncTransport(self._o, http_client)
        self.sandboxes = Sandboxes(self._t)

    @property
    def base_url(self) -> str:
        """The base URL this client calls."""
        return self._o.base_url

    def capabilities(self) -> Dict[str, Any]:
        """GET /v1/capabilities: what the API offers this caller (its scopes, and which features are on for it)."""
        a = self._t.run(request(self._o, "GET", "/v1/capabilities"))
        return a.body if isinstance(a.body, dict) else {}

    def sandboxes_enabled(self) -> bool:
        """Whether sandboxes are on for this caller's account, from GET /v1/capabilities (its ``sandboxes`` block,
        which follows the same gate as the routes). A key still needs a sandbox scope."""
        return _enabled(self.capabilities())

    def close(self) -> None:
        self._t.close()

    def __enter__(self) -> "Redu":
        return self

    def __exit__(
        self, exc_type: Optional[Type[BaseException]], exc: Optional[BaseException], tb: Optional[TracebackType],
    ) -> None:
        self.close()


class AsyncRedu:
    """The async client: the same options as Redu (``http_client`` is an httpx.AsyncClient here, and ``token`` may be
    an async function), and the same methods, awaited.

        async with AsyncRedu() as redu:
            sandbox = await redu.sandboxes.create("ubuntu-node")
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        token: Optional[TokenSource] = None,
        base_url: Optional[str] = None,
        timeout: Optional[float] = None,
        poll_interval: Optional[float] = None,
        max_rate_limit_retries: Optional[int] = None,
        user_agent: Optional[str] = None,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self._o: Options = resolve_options(
            api_key=api_key, token=token, base_url=base_url, timeout=timeout, poll_interval=poll_interval,
            max_rate_limit_retries=max_rate_limit_retries, user_agent=user_agent,
        )
        self._t = AsyncTransport(self._o, http_client)
        self.sandboxes = AsyncSandboxes(self._t)

    @property
    def base_url(self) -> str:
        return self._o.base_url

    async def capabilities(self) -> Dict[str, Any]:
        a = await self._t.run(request(self._o, "GET", "/v1/capabilities"))
        return a.body if isinstance(a.body, dict) else {}

    async def sandboxes_enabled(self) -> bool:
        return _enabled(await self.capabilities())

    async def aclose(self) -> None:
        await self._t.aclose()

    async def __aenter__(self) -> "AsyncRedu":
        return self

    async def __aexit__(
        self, exc_type: Optional[Type[BaseException]], exc: Optional[BaseException], tb: Optional[TracebackType],
    ) -> None:
        await self.aclose()
