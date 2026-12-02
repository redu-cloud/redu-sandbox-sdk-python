"""Fixtures: the fake redu, and a client factory that every test runs twice, once on Redu (sync) and once on
AsyncRedu (async, driven through a small sync facade), so both clients are held to the same behaviour."""

from __future__ import annotations

import asyncio
import inspect
from typing import Any, Callable, Iterator, List

import httpx
import pytest

from redu_sandbox import AsyncRedu, Redu

from .fake_redu import KEY_OK, FakeRedu


class Blocking:
    """An async object seen through blocking calls: each coroutine method is run to its end on one event loop."""

    def __init__(self, obj: Any, loop: asyncio.AbstractEventLoop) -> None:
        self._obj = obj
        self._loop = loop

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._obj, name)
        if inspect.iscoroutinefunction(attr):
            return lambda *a, **k: self._loop.run_until_complete(attr(*a, **k))
        if inspect.isasyncgenfunction(attr):
            # an async iterator (iter_file_ranges, follow_command), run to its end: its items as a sync iterator
            async def drain(*a: Any, **k: Any) -> List[Any]:
                return [x async for x in attr(*a, **k)]
            return lambda *a, **k: iter(self._loop.run_until_complete(drain(*a, **k)))
        if hasattr(attr, "_t") and hasattr(attr, "_f"):  # AsyncSandboxes
            return Blocking(attr, self._loop)
        return attr


@pytest.fixture
def fake() -> FakeRedu:
    return FakeRedu()


@pytest.fixture(params=["sync", "async"])
def client(request: pytest.FixtureRequest, fake: FakeRedu) -> Iterator[Callable[..., Any]]:
    """client(**options) -> a Redu, or an AsyncRedu behind Blocking, wired to the fake. poll_interval defaults to 0."""
    made: List[Any] = []
    loop = asyncio.new_event_loop() if request.param == "async" else None

    def make(**kw: Any) -> Any:
        kw.setdefault("base_url", "http://fake.redu")
        kw.setdefault("poll_interval", 0)
        if "api_key" not in kw and "token" not in kw:
            kw["api_key"] = KEY_OK
        if loop is None:
            c = Redu(http_client=httpx.Client(transport=fake.transport()), **kw)
            made.append(c)
            return c
        ac = AsyncRedu(http_client=httpx.AsyncClient(transport=fake.transport()), **kw)
        made.append(ac)
        return Blocking(ac, loop)

    make.mode = request.param  # type: ignore[attr-defined]
    yield make
    for c in made:
        if loop is None:
            c._t.client.close()
        else:
            loop.run_until_complete(c._t.client.aclose())
    if loop is not None:
        loop.close()
