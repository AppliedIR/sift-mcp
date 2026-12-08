"""The gateway's own URL, and the join-code line built from it, name its host and port so a
client reads them back as they are configured: an IPv6 address in brackets, as a URL needs
(RFC 3986), an IPv4 address or a name as it is. A bind on all addresses ("0.0.0.0", "::")
names the box's own address on its route out, of the family it listens on. Hosts are
documentation addresses, and routes are faked: nothing is looked up on the network."""

from __future__ import annotations

import importlib
import shlex
import shutil
import socket
import subprocess
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
import sift_gateway.join as join_mod
import sift_gateway.rest as rest
from starlette.applications import Starlette
from starlette.testclient import TestClient

HOSTS = {
    "ipv6": "2001:db8::5",
    "ipv6 loopback": "::1",
    "ipv4": "192.0.2.7",
    "name": "sift.example.org",
}


@pytest.mark.parametrize("tls", [False, True], ids=["http", "https"])
@pytest.mark.parametrize("host", HOSTS.values(), ids=HOSTS.keys())
def test_the_gateway_url_reads_back_with_its_host_and_port(host, tls):
    gw = {"host": host, "port": 4508}
    if tls:
        gw["tls"] = {"certfile": "/nonexistent/cert.pem"}
    url = rest._get_gateway_url(SimpleNamespace(config={"gateway": gw}))
    read, scheme = urlsplit(url), "https" if tls else "http"
    assert (read.scheme, read.hostname, read.port) == (scheme, host, 4508), url


@pytest.fixture
def mint(tmp_path, monkeypatch):
    """The real join-code route over a gateway configured with `host`, in single-user
    mode (no keys), its state in a scratch directory."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(join_mod, "_STATE_FILE", tmp_path / ".join_state.json")
    monkeypatch.setattr(join_mod, "_STATE_DIR", tmp_path)

    def run(host: str) -> dict:
        app = Starlette(routes=rest.rest_routes())
        app.state.gateway = SimpleNamespace(
            config={"gateway": {"host": host, "port": 4508}}, _api_keys={}
        )
        r = TestClient(app).post("/api/v1/setup/join-code", json={"expires_hours": 2})
        assert r.status_code == 200, r.text
        return r.json()

    return run


def _sift_word(line: str) -> str:
    """The --sift word of a join-code line, as a POSIX shell splits it."""
    words = shlex.split(line)
    return words[words.index("--sift") + 1]


@pytest.mark.parametrize("host", HOSTS.values(), ids=HOSTS.keys())
def test_the_join_code_line_names_a_host_and_port_that_read_back(mint, host):
    """`vhir join --sift` takes host:port and reads it as a URL, https by default."""
    sift = _sift_word(mint(host)["instructions"])
    read = urlsplit(f"https://{sift}")
    assert (read.hostname, read.port) == (host, 4508), sift


# A pasted line runs in the examiner's own shell: zsh (macOS's default) and bash with
# failglob refuse a word that reads as a pattern and matches no file
SHELLS = {
    "bash failglob": ["bash", "-O", "failglob", "-c"],
    "sh": ["sh", "-c"],
    "zsh": ["zsh", "-c"],
}


@pytest.mark.parametrize("shell", SHELLS.values(), ids=SHELLS.keys())
@pytest.mark.parametrize("host", HOSTS.values(), ids=HOSTS.keys())
def test_the_join_code_line_pasted_into_a_shell_runs_vhir_join_with_its_words(
    mint, tmp_path, shell, host
):
    if shutil.which(shell[0]) is None:
        pytest.skip(f"{shell[0]} is not installed")
    reply = mint(host)
    here = tmp_path / "cwd"  # an empty folder: no file a pattern could match
    here.mkdir()
    # `vhir` here is a shell function that prints the words it was given, one a line
    script = 'vhir() { printf "%s\\n" "$@"; }\n' + reply["instructions"]
    ran = subprocess.run(
        [*shell, script], cwd=here, capture_output=True, text=True, timeout=30
    )
    assert ran.returncode == 0, ran.stderr
    sift = f"[{host}]:4508" if ":" in host else f"{host}:4508"
    assert ran.stdout.splitlines() == ["join", "--sift", sift, "--code", reply["code"]]


@pytest.mark.parametrize("host", ["192.0.2.7", "sift.example.org"])
def test_an_ipv4_or_named_host_s_join_code_line_reads_as_it_always_has(mint, host):
    reply = mint(host)
    want = f"vhir join --sift {host}:4508 --code {reply['code']}"
    assert reply["instructions"] == want


@pytest.fixture
def routes(monkeypatch, tmp_path):
    """The box's routes, as the address lookup's UDP connect sees them: `routes[family]` is
    the address it would send from, or absent for no route. `routes.asked` lists the
    families looked up. The box lists no other address and has no static IP."""
    address = importlib.import_module("sift_gateway.address")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(address, "IF_INET6", tmp_path / "no-if_inet6")
    monkeypatch.setattr(address, "_ipv4_rows", lambda: [])
    table: dict = {}
    asked: list = []

    class Udp:
        def __init__(self, family, kind):
            assert kind == socket.SOCK_DGRAM  # a lookup only: nothing is sent
            self.family = family
            asked.append(family)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def connect(self, addr):
            if self.family not in table:
                raise OSError(101, "Network is unreachable")

        def getsockname(self):
            return (table[self.family], 40000)

        def close(self):
            pass

    monkeypatch.setattr(
        address,
        "socket",
        SimpleNamespace(
            socket=Udp,
            AF_INET=socket.AF_INET,
            AF_INET6=socket.AF_INET6,
            SOCK_DGRAM=socket.SOCK_DGRAM,
        ),
    )

    def set_routes(new: dict) -> None:
        table.clear()
        table.update(new)

    return SimpleNamespace(set=set_routes, asked=asked)


def _named(host: str) -> str:
    """The host the gateway URL names for a bind on `host`."""
    url = rest._get_gateway_url(SimpleNamespace(config={"gateway": {"host": host}}))
    read = urlsplit(url)
    assert (read.scheme, read.port) == ("http", 4508), url
    return read.hostname


def test_an_all_ipv6_bind_names_the_box_s_routed_ipv6_address(routes):
    """The gateway on "::" listens on IPv6 only, so its URL names the box's IPv6
    address on its route out, not "::", which no joiner can connect to."""
    routes.set({socket.AF_INET: "192.0.2.9", socket.AF_INET6: "2001:db8::9"})
    assert _named("::") == "2001:db8::9"
    assert routes.asked == [socket.AF_INET6]


def test_an_all_ipv6_bind_with_no_ipv6_route_names_the_ipv6_loopback(routes):
    routes.set({socket.AF_INET: "192.0.2.9"})
    assert _named("::") == "::1"


def test_an_all_ipv4_bind_still_names_the_box_s_routed_ipv4_address(routes):
    routes.set({socket.AF_INET: "192.0.2.9", socket.AF_INET6: "2001:db8::9"})
    assert _named("0.0.0.0") == "192.0.2.9"
    routes.set({socket.AF_INET6: "2001:db8::9"})  # no IPv4 route
    assert _named("0.0.0.0") == "127.0.0.1"
    assert routes.asked == [socket.AF_INET, socket.AF_INET]


@pytest.mark.parametrize("host", HOSTS.values(), ids=HOSTS.keys())
def test_a_named_host_is_used_as_it_is_with_no_route_lookup(routes, host):
    routes.set({socket.AF_INET: "192.0.2.9", socket.AF_INET6: "2001:db8::9"})
    assert _named(host) == host
    assert routes.asked == []


def test_the_join_code_line_of_an_all_ipv6_bind_names_the_routed_ipv6_address(
    mint, routes
):
    routes.set({socket.AF_INET6: "2001:db8::9"})
    sift = _sift_word(mint("::")["instructions"])
    read = urlsplit(f"https://{sift}")
    assert (read.hostname, read.port) == ("2001:db8::9", 4508), sift


# The join-code reply's "host": the address a client reaches the box at, bare (IPv6 without
# brackets or a zone), as a client builds its own URL or command from it.
HOST_FIELD = {
    "ipv6 bind on all": ("::", {socket.AF_INET6: "2001:db8::9"}, "2001:db8::9"),
    "ipv4 bind on all": ("0.0.0.0", {socket.AF_INET: "192.0.2.9"}, "192.0.2.9"),
    "one ipv6 address": ("2001:db8::5", {}, "2001:db8::5"),
    "one ipv4 address": ("192.0.2.7", {}, "192.0.2.7"),
    "a name": ("sift.example.org", {}, "sift.example.org"),
}


@pytest.mark.parametrize(
    ("bind", "table", "host"), HOST_FIELD.values(), ids=HOST_FIELD.keys()
)
def test_the_join_code_reply_names_the_box_s_address_bare(
    mint, routes, bind, table, host
):
    routes.set(table)
    reply = mint(bind)
    assert reply["host"] == host, reply
    assert host in _sift_word(reply["instructions"])  # the address its line names


@pytest.mark.parametrize(
    ("bind", "table"),
    [
        ("::", {socket.AF_INET: "192.0.2.9"}),
        ("0.0.0.0", {socket.AF_INET6: "2001:db8::9"}),
    ],
    ids=["ipv6 bind, no ipv6 route", "ipv4 bind, no ipv4 route"],
)
def test_the_join_code_reply_has_no_host_when_the_box_has_no_address(
    mint, routes, bind, table
):
    """The line then names the loopback (the gateway's own URL), which no client on the
    network reaches: the reply gives no address rather than that one."""
    routes.set(table)
    reply = mint(bind)
    assert "host" not in reply, reply
