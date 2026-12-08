"""The gateway's call deadline is defined once, in sift_common, beside the
margin sift-mcp's own wait leaves inside it. Both backends read it when a call
is made, and the HTTP backend gives it to the SDK as its SSE read wait, so no
third timer cuts a call first (test_call_deadline.py moves it through
tests/sift_deadline.py).

The HTTP rows run the real gateway app with TLS against a wintools-shaped
streamable-HTTP remote (tests/test_sift_gateway/wintools_rig.py), with the
deadline moved to 2 s.
"""

from __future__ import annotations

import asyncio

import pytest
import sift_common
from sift_deadline import patch_deadline
from sift_gateway.backends import http_backend, stdio_backend

from .wintools_rig import (
    WINTOOLS_TOOLS,
    GatewayServer,
    Remote,
    backend_entry,
    make_cert,
    per_backend,
    until,
)

DEADLINE = 2  # the deadline the HTTP rows set (s)


def test_the_deadline_is_defined_once_in_sift_common():
    assert sift_common.DEADLINE == 300
    assert not hasattr(stdio_backend, "_TOOL_CALL_TIMEOUT")
    assert not hasattr(http_backend, "_TOOL_CALL_TIMEOUT")


def test_the_margin_leaves_a_wait_above_the_longest_poll_hold():
    assert sift_common.MARGIN > 0
    assert sift_common.DEADLINE - sift_common.MARGIN >= 60


class SlowRemote(Remote):
    """A wintools stand-in whose `slow` tool sleeps for its argument."""

    def _answer(self, tool: str):
        if tool != "slow":
            return super()._answer(tool)

        async def slow(seconds: float = 0) -> str:
            await asyncio.sleep(seconds)
            return f"slow:{self.label}"

        return slow


@pytest.fixture
def wintools(tmp_path, monkeypatch):
    """A gateway joined to one slow wintools stand-in, the deadline at 2 s, and
    every SDK connection's keyword arguments recorded."""
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    patch_deadline(monkeypatch, deadline=DEADLINE)
    opened: list[dict] = []
    real = http_backend.streamablehttp_client

    def recording(*args, **kwargs):
        opened.append(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(http_backend, "streamablehttp_client", recording)
    certs = tmp_path / "certs"
    remote = SlowRemote(
        "A", make_cert(certs, "wintools-A"), tools=[*WINTOOLS_TOOLS, "slow"]
    ).start()
    entry = backend_entry(remote, remote.token, remote.cert[0])
    gw = GatewayServer({"wintools-mcp": entry}, make_cert(certs, "gateway"))
    try:
        session = until(
            lambda: (
                (c := per_backend(gw)).call("get_share_info")["text"]
                == "get_share_info:A"
                and c
            ),
            "the wintools stand-in never answered",
        )
        yield session, opened
    finally:
        gw.stop()
        remote.stop()


@pytest.mark.timeout(120)
def test_an_http_call_past_the_deadline_is_named_at_it_and_the_next_call_answers(
    wintools,
):
    session, _ = wintools
    r = session.call("slow", timeout=30, arguments={"seconds": DEADLINE + 4})
    assert r["is_error"] is True, r
    assert r["text"] == (
        f"Backend wintools-mcp: slow gave no answer in {DEADLINE}s; it wasn't sent "
        "again, as it may still be running or waiting to start. Check the case "
        "audit before running it again."
    )
    assert DEADLINE <= r["secs"] < DEADLINE + 3, r
    after = session.call("get_share_info")
    assert (after["is_error"], after["text"]) == (False, "get_share_info:A"), after


@pytest.mark.timeout(120)
def test_the_http_connections_sse_read_wait_is_the_deadline(wintools):
    _, opened = wintools
    assert opened, "the backend opened no connection"
    assert [kw.get("sse_read_timeout") for kw in opened] == [DEADLINE] * len(opened)
