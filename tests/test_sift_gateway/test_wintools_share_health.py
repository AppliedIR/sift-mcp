"""wintools that answers but can't use the case's share is shown degraded.

It loses its audit then, and says so only in its own /health body
(``evidence_share``). The gateway reads that after a ping that answered, over
the same pinned TLS, and any failure to read it leaves the backend "ok".
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from sift_gateway.backends import http_backend
from sift_gateway.backends.http_backend import HttpMCPBackend
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse

from .wintools_rig import (
    OWNER,
    GatewayServer,
    Remote,
    answers,
    backend_entry,
    make_cert,
    until,
)

SHARE = "evidence share not accessible: access is denied"
PREFIX = "answers, but couldn't use the case share at its last try: "


class _Counting(Remote):
    """A Remote that keeps the path of every request reaching it."""

    def __init__(self, label, cert):
        super().__init__(label, cert)
        self.paths: list[str] = []
        self.sent_token = False

    def _app(self):
        inner = super()._app()

        async def app(scope, receive, send):
            if scope["type"] == "http":
                self.paths.append(scope["path"])
                self.sent_token |= b"authorization" in dict(scope["headers"])
            await inner(scope, receive, send)

        return app


@pytest.fixture
def certs(tmp_path):
    return {n: make_cert(tmp_path, n) for n in ("pinned", "other", "gateway")}


@pytest.fixture
def remote(certs):
    r = _Counting("a", certs["pinned"])
    yield r
    r.stop()


def _says(body, status: int = 200):
    async def health(request):
        return JSONResponse(body, status)

    return health


async def _pong():
    return None


def _backend(remote, pin: str, name: str = "wintools-mcp") -> HttpMCPBackend:
    """A connected backend: only its MCP session is a stand-in, which answers."""
    backend = HttpMCPBackend(name, backend_entry(remote, remote.token, pin))
    backend._started = True
    backend._session = SimpleNamespace(send_ping=_pong)
    backend._tools_cache = [object(), object()]
    return backend


OK = {"status": "ok", "type": "http", "tools": 2}


async def test_a_share_wintools_cant_use_is_degraded(remote, certs):
    remote.health = _says({"status": "ok", "evidence_share": SHARE})
    remote.start()
    health = await _backend(remote, certs["pinned"][0]).health_check()
    assert health == {**OK, "status": "degraded", "error": PREFIX + SHARE}
    assert not remote.sent_token  # /health needs none


@pytest.mark.parametrize(
    "body",
    [
        {"status": "ok"},
        {"evidence_share": ""},
        {"evidence_share": " \n"},
        {"evidence_share": None},
        {"evidence_share": {"a": 1}},
        [SHARE],
    ],
    ids=["absent", "empty", "blank", "null", "not-text", "a-list"],
)
async def test_no_problem_named_is_ok(remote, certs, body):
    remote.health = _says(body)
    remote.start()
    assert await _backend(remote, certs["pinned"][0]).health_check() == OK
    assert remote.paths == ["/health"]


async def _hangs(request):
    await asyncio.sleep(5)
    return JSONResponse({"evidence_share": SHARE})


async def _not_json(request):
    return PlainTextResponse("evidence_share")


async def _redirects(request):
    return RedirectResponse("/elsewhere")


@pytest.mark.parametrize(
    "handler",
    [
        _hangs,
        None,
        _says({"evidence_share": SHARE}, 503),
        _not_json,
        _says({"evidence_share": SHARE, "pad": "x" * 100_000}),
        _redirects,
    ],
    ids=["timeout", "404", "503", "not-json", "huge", "redirect"],
)
async def test_a_health_that_cant_be_read_leaves_it_ok(
    remote, certs, monkeypatch, handler
):
    monkeypatch.setattr(http_backend, "_REMOTE_HEALTH_TIMEOUT", 1.0)
    remote.health = handler
    remote.start()
    assert await _backend(remote, certs["pinned"][0]).health_check() == OK
    assert remote.paths == ["/health"]  # asked once, no redirect followed


async def test_the_remotes_text_is_one_short_clean_line(remote, certs):
    text = "denied\r\n\x1b[31m for\u202e share\x00 " + "x" * 1000
    remote.health = _says({"evidence_share": text})
    remote.start()
    health = await _backend(remote, certs["pinned"][0]).health_check()
    shown = health["error"].removeprefix(PREFIX)
    assert shown.startswith("denied [31m for share xxx")
    assert len(shown) == 300 and shown.isprintable()


async def test_a_ping_that_fails_is_an_error_and_health_is_not_asked(remote, certs):
    remote.health = _says({"evidence_share": SHARE})
    remote.start()
    backend = _backend(remote, certs["pinned"][0])

    async def ended():
        raise RuntimeError("Session terminated")

    backend._session.send_ping = ended
    health = await backend.health_check()
    assert health["status"] == "error" and "Session terminated" in health["error"]
    assert remote.paths == []


async def test_only_wintools_is_asked(remote, certs):
    remote.health = _says({"evidence_share": SHARE})
    remote.start()
    assert await _backend(remote, certs["pinned"][0], "other-mcp").health_check() == OK
    assert remote.paths == []


async def test_health_is_never_asked_of_a_server_with_another_cert(
    remote, certs, monkeypatch
):
    # the server's certificate is in the default CA bundle: only the pin keeps
    # the request from that server
    monkeypatch.setenv("SSL_CERT_FILE", certs["pinned"][0])
    remote.health = _says({"evidence_share": SHARE})
    remote.start()
    assert await _backend(remote, certs["other"][0]).health_check() == OK
    assert remote.paths == []


def test_the_gateway_shows_it_degraded_and_still_serves_it(
    remote, certs, tmp_path, monkeypatch
):
    monkeypatch.setenv("HOME", str(tmp_path))
    remote.health = _says({"evidence_share": SHARE})
    remote.start()
    entry = backend_entry(remote, remote.token, certs["pinned"][0])
    gw = GatewayServer({"wintools-mcp": entry}, certs["gateway"])
    try:

        def started():
            h = gw.health()
            return h["status"] != "starting" and h

        h = until(started, "the gateway never finished its start")
        assert h["status"] == "degraded"
        shown = h["backends"]["wintools-mcp"]
        assert shown["status"] == "degraded" and shown["error"] == PREFIX + SHARE
        with gw.http() as c:
            auth = {"Authorization": f"Bearer {OWNER}"}
            services = c.get("/api/v1/services", headers=auth).json()["services"]
            backends = c.get("/api/v1/backends", headers=auth).json()["backends"]
        assert services[0]["started"] is True and services[0]["health"] == shown
        assert backends[0]["health"] == shown
        answers(gw, "a")  # a call still reaches it
    finally:
        gw.stop()
