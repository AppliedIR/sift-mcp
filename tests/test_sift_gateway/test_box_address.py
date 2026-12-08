"""sift_gateway.address: the one rule that names this box for a client of its gateway.

The box's routes, interfaces and IPv6 address table are faked; the last rows run the real
lookups on this machine, read-only. Addresses are documentation addresses.
"""

from __future__ import annotations

import ipaddress
import socket
import subprocess
import sys
from types import SimpleNamespace

import pytest
import sift_gateway.address as address

TEMPORARY, DADFAILED, DEPRECATED, TENTATIVE, PERMANENT = 0x01, 0x08, 0x20, 0x40, 0x80
LINK = 0x20  # link-local scope


def _line(addr: str, dev: str, flags: int, scope: int = 0) -> str:
    hexed = ipaddress.IPv6Address(addr).exploded.replace(":", "")
    return f"{hexed} 02 40 {scope:02x} {flags:02x} {dev:>8}\n"


@pytest.fixture
def box(monkeypatch, tmp_path):
    """A box with no static IP, no routes, no interfaces and no IPv6 addresses, until set."""
    monkeypatch.setenv("HOME", str(tmp_path))
    state = SimpleNamespace(
        routes={}, v4=[], up=set(), if_inet6=tmp_path / "if_inet6", home=tmp_path
    )
    monkeypatch.setattr(address, "_routed", lambda f: state.routes.get(f))
    monkeypatch.setattr(
        address,
        "_ipv4_rows",
        lambda: [(ipaddress.IPv4Address(a), d) for a, d in state.v4],
    )
    monkeypatch.setattr(address, "_up", lambda dev: dev in state.up)
    monkeypatch.setattr(address, "IF_INET6", state.if_inet6)

    def table(*rows):
        state.if_inet6.write_text("".join(_line(*r) for r in rows))

    def static(ip):
        (tmp_path / ".vhir").mkdir(exist_ok=True)
        (tmp_path / ".vhir" / "network.yaml").write_text(f"static_ip: {ip}\n")

    state.table, state.static = table, static
    return state


V4, V6 = socket.AF_INET, socket.AF_INET6


@pytest.mark.parametrize(
    ("bind", "static"),
    [("0.0.0.0", "192.0.2.9"), ("::", "2001:db8::9")],
    ids=["ipv4", "ipv6"],
)
def test_a_static_ip_of_the_bind_s_family_wins(box, bind, static):
    box.routes = {V4: "192.0.2.5", V6: "2001:db8::5"}
    box.static(static)
    assert address.box_address(bind) == static


@pytest.mark.parametrize(
    ("bind", "static", "what"),
    [
        ("::", "fe80::1%eth0", "an address with a zone id"),
        ("::", "fe80::1", "a link-local address"),
        ("0.0.0.0", "169.254.3.4", "a link-local address"),
        ("0.0.0.0", "0.0.0.0", "an unspecified address"),
        ("::", "::", "an unspecified address"),
        ("0.0.0.0", "127.0.0.1", "a loopback address"),
        ("::", "::1", "a loopback address"),
    ],
)
def test_a_static_ip_no_client_reaches_is_said_and_the_box_s_address_named(
    box, caplog, bind, static, what
):
    box.routes = {V4: "192.0.2.5", V6: "2001:db8::5"}
    box.static(f"'{static}'")
    assert address.box_address(bind) == box.routes[address.ALL[bind]]
    assert caplog.messages == [
        f"static_ip in ~/.vhir/network.yaml is {static}, {what}:"
        " this box's address is looked up instead."
    ]


def test_an_ipv4_mapped_static_ip_is_its_ipv4_address(box, caplog):
    box.routes = {V4: "192.0.2.5", V6: "2001:db8::5"}
    box.static("'::ffff:10.0.0.5'")
    assert address.box_address("0.0.0.0") == "10.0.0.5"
    assert address.box_address("::") == "2001:db8::5"  # an IPv4 address: not for "::"
    assert caplog.messages == []


@pytest.mark.parametrize("static", ["192.0.2.9", "not an address", "''"])
def test_a_static_ip_of_the_other_family_or_not_an_address_is_ignored(box, static):
    box.routes = {V6: "2001:db8::5"}
    box.static(static)
    assert address.box_address("::") == "2001:db8::5"


@pytest.mark.parametrize("bind", ["192.0.2.7", "2001:db8::5", "sift.example.org"])
def test_a_bind_on_one_address_is_that_address_with_no_lookup(box, monkeypatch, bind):
    def looked(*_):
        raise AssertionError("looked up")

    monkeypatch.setattr(address, "_routed", looked)
    monkeypatch.setattr(address, "_static_ip", looked)
    assert address.box_address(bind) == bind


def test_an_empty_bind_is_none(box):
    assert address.box_address("") is None


def test_a_temporary_routed_address_gives_way_to_the_stable_one(box):
    """The shape measured in a network namespace with use_tempaddr=2: the kernel's routed
    source was the temporary address (flags 01), the stable one flags 80|02."""
    box.routes = {V6: "2001:db8:1:0:eccd:f0f7:63dd:7085"}
    box.table(
        ("2001:db8:1:0:eccd:f0f7:63dd:7085", "eth0", TEMPORARY),
        ("fe80::5", "eth0", PERMANENT, LINK),
        ("2001:db8:1::5", "eth0", PERMANENT | 0x02),
    )
    assert address.box_address("::") == "2001:db8:1::5"


@pytest.mark.parametrize(
    "flag",
    [DEPRECATED, DADFAILED, TENTATIVE],
    ids=["deprecated", "dad failed", "tentative"],
)
def test_an_unusable_routed_address_gives_way_to_a_stable_one_on_its_interface(
    box, flag
):
    box.routes = {V6: "2001:db8:1::7"}
    box.table(
        ("2001:db8:2::5", "eth1", PERMANENT),  # another interface: not the route's
        ("2001:db8:1::7", "eth0", flag),
        ("2001:db8:1::6", "eth0", TEMPORARY),
        ("2001:db8:1::5", "eth0", PERMANENT),
    )
    assert address.box_address("::") == "2001:db8:1::5"


def test_a_temporary_routed_address_with_no_stable_one_is_none(box):
    box.routes = {V6: "2001:db8:1::7"}
    box.table(
        ("2001:db8:1::7", "eth0", TEMPORARY), ("2001:db8:2::5", "eth1", PERMANENT)
    )
    assert address.box_address("::") is None


def test_a_routed_link_local_address_is_none(box):
    box.routes = {V6: "fe80::1"}
    assert address.box_address("::") is None


def test_with_no_address_table_the_routed_address_stands(box):
    box.routes = {V6: "2001:db8::5"}  # IF_INET6 doesn't exist
    assert address.box_address("::") == "2001:db8::5"


def test_the_routed_lookup_drops_a_zone_and_sends_nothing(monkeypatch):
    calls = []

    class Udp:
        def __init__(self, family, kind):
            assert kind == socket.SOCK_DGRAM
            self.family = family

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def connect(self, addr):
            calls.append(addr)
            if self.family == V4:
                raise OSError(101, "Network is unreachable")

        def getsockname(self):
            return ("2001:db8::5%eth0", 40000, 0, 0)

    monkeypatch.setattr(
        address,
        "socket",
        SimpleNamespace(
            socket=Udp, AF_INET=V4, AF_INET6=V6, SOCK_DGRAM=socket.SOCK_DGRAM
        ),
    )
    assert address._routed(V6) == "2001:db8::5"
    assert address._routed(V4) is None
    assert len(calls) == 2


@pytest.mark.parametrize(
    ("v4", "up", "want"),
    [
        (
            [("127.0.0.1", "lo"), ("192.168.5.20", "eth0")],
            {"lo", "eth0"},
            "192.168.5.20",
        ),
        (
            [("127.0.0.1", "lo"), ("172.17.0.1", "docker0"), ("192.168.5.20", "eth0")],
            {"lo", "docker0", "eth0"},
            "192.168.5.20",
        ),
        ([("127.0.0.1", "lo"), ("172.17.0.1", "docker0")], {"lo", "docker0"}, None),
        (
            [
                ("172.18.0.1", "br-1a2b"),
                ("192.168.122.1", "virbr0"),
                ("10.1.0.1", "veth9"),
            ],
            {"br-1a2b", "virbr0", "veth9"},
            None,
        ),
        ([("192.168.5.20", "eth0")], set(), None),
        (
            [("169.254.3.4", "eth0"), ("192.168.5.20", "eth1")],
            {"eth0", "eth1"},
            "192.168.5.20",
        ),
    ],
    ids=[
        "lan only",
        "docker0 first",
        "only docker0",
        "only bridges",
        "lan down",
        "link-local skipped",
    ],
)
def test_with_no_ipv4_route_the_first_lan_address_on_an_up_interface(box, v4, up, want):
    box.v4, box.up = v4, up
    assert address.box_address("0.0.0.0") == want


# VPN and overlay interfaces: Tailscale, WireGuard, tun, ZeroTier
OVERLAYS = ("tailscale0", "wg0", "tun0", "ztabcdef12")


@pytest.mark.parametrize("dev", OVERLAYS)
def test_with_no_ipv4_route_a_vpn_address_is_not_named(box, dev):
    """A VPN address is reached over the VPN only: with no route out, the LAN address is
    named, and a box with only a VPN address names none."""
    box.v4, box.up = [("192.0.2.77", dev), ("192.168.5.20", "eth0")], {dev, "eth0"}
    assert address.box_address("0.0.0.0") == "192.168.5.20"
    box.v4, box.up = [("192.0.2.77", dev)], {dev}
    assert address.box_address("0.0.0.0") is None


@pytest.mark.parametrize("dev", OVERLAYS)
def test_with_no_ipv6_route_a_vpn_address_is_not_named(box, dev):
    box.up = {dev, "eth0"}
    box.table(("2001:db8:7::5", dev, PERMANENT), ("fe80::5", "eth0", PERMANENT, LINK))
    assert address.box_address("::") is None
    box.table(("2001:db8:7::5", dev, PERMANENT), ("2001:db8:1::5", "eth0", PERMANENT))
    assert address.box_address("::") == "2001:db8:1::5"


def test_a_route_out_through_a_vpn_names_its_address(box):
    box.up = {"tailscale0"}
    box.routes = {V4: "192.0.2.77", V6: "2001:db8:7::5"}
    box.table(("2001:db8:7::5", "tailscale0", PERMANENT))
    assert address.box_address("::") == "2001:db8:7::5"
    assert address.box_address("0.0.0.0") == "192.0.2.77"


def test_with_no_route_a_static_ip_still_wins(box):
    box.v4, box.up = [("192.168.5.20", "eth0")], {"eth0"}
    box.static("192.0.2.9")
    assert address.box_address("0.0.0.0") == "192.0.2.9"


def test_with_no_ipv6_route_the_first_stable_global_address_on_an_up_interface(box):
    box.up = {"lo", "docker0", "veth1", "eth0", "eth1"}
    box.table(
        ("::1", "lo", PERMANENT, 0x10),
        ("2001:db8:9::1", "docker0", PERMANENT),
        ("2001:db8:8::1", "veth1", PERMANENT),
        ("fe80::5", "eth0", PERMANENT, LINK),
        ("2001:db8:1::6", "eth0", TEMPORARY),
        ("2001:db8:1::7", "eth0", DEPRECATED),
        ("2001:db8:1::8", "eth0", TENTATIVE),
        ("2001:db8:2::5", "eth2", PERMANENT),  # down
        ("2001:db8:1::5", "eth1", PERMANENT),
    )
    assert address.box_address("::") == "2001:db8:1::5"


def test_with_no_ipv6_route_and_no_stable_global_address_none(box):
    box.up = {"eth0"}
    box.table(
        ("fe80::5", "eth0", PERMANENT, LINK), ("2001:db8:1::6", "eth0", TEMPORARY)
    )
    assert address.box_address("::") is None


def test_main_prints_the_address_or_nothing(box, capsys):
    box.routes = {V4: "192.0.2.5"}
    assert address.main(["0.0.0.0"]) == 0
    assert capsys.readouterr().out == "192.0.2.5\n"
    assert address.main(["::"]) == 0
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("argv", [[], ["::", "0.0.0.0"]])
def test_main_with_other_than_one_argument_says_how(argv, capsys):
    assert address.main(argv) == 2
    assert capsys.readouterr().err.startswith("usage: python -m sift_gateway.address ")


def test_run_isolated_as_a_module_it_prints_a_one_address_bind():
    """As the installer calls it: python -I -m sift_gateway.address <bind>."""
    ran = subprocess.run(
        [sys.executable, "-I", "-m", "sift_gateway.address", "192.0.2.7"],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert (ran.returncode, ran.stdout, ran.stderr) == (0, "192.0.2.7\n", "")


def test_this_machine_s_interfaces_list_the_loopback():
    """The real interface lookup, read-only: every Linux box has 127.0.0.1 on lo."""
    assert (ipaddress.IPv4Address("127.0.0.1"), "lo") in address._ipv4_rows()
    assert address._up("lo")
