"""This box's address, as a client of its gateway reaches it.

One rule names the box for the gateway's own URL, its join-code reply and the installer (the
join text it prints, the local client's URL and the certificate a fresh install makes):

- a gateway bound to one address is reached at that address, as it is written;
- one bound to all addresses of a family ("0.0.0.0": IPv4 only, "::": IPv6 only) is reached
  at network.yaml's static IP when it is of that family, else at the box's own address of that
  family on its route out. A static IP that is IPv4-mapped IPv6 is its IPv4 address; one with
  a zone id, or a link-local, unspecified or loopback one, is said (a warning naming it) and
  passed over. For IPv6 the routed address must be a stable global one: an address the
  kernel rotates or retires (temporary or deprecated) gives way to the first stable global
  address on the same interface, and a link-local one doesn't count. With no route out of that
  family (a lab network with no default gateway, say), the first such address of that family
  on an interface that is up, other than loopback, a container or VM bridge, a veth pair, or
  a VPN or overlay interface (Tailscale, WireGuard, tun, ZeroTier). A route out through a VPN
  still names the VPN address.

None when the box has no such address. Run as ``python -m sift_gateway.address <bind>``, it
prints the address (IPv6 without brackets or a zone), or nothing, and its warnings on stderr.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import sys
from pathlib import Path

log = logging.getLogger(__name__)

ALL = {"0.0.0.0": socket.AF_INET, "::": socket.AF_INET6}
# where the route out is looked up to: a UDP connect reads the routing table and sends nothing
_OUT = {socket.AF_INET: "8.8.8.8", socket.AF_INET6: "2001:4860:4860::8888"}
# the box's IPv6 addresses: address, interface index, prefix length, scope, flags, interface
IF_INET6 = Path("/proc/net/if_inet6")
# address flags (IFA_F_*) of an address that rotates, is retired, or isn't usable yet:
# temporary, duplicate found, deprecated, tentative
_UNSTABLE = 0x01 | 0x08 | 0x20 | 0x40
_SCOPE_GLOBAL = 0x00
# each interface's flags (IFF_*, hex); IFF_UP is 0x1
SYS_NET = Path("/sys/class/net")
# interfaces a client on the network doesn't reach the box by: container and VM bridges, veth pairs
_VIRTUAL = ("docker", "br-", "virbr", "veth")
# VPN and overlay interfaces (Tailscale, WireGuard, tun, ZeroTier): only their peers reach the
# box by them, so the no-route lookup skips them
_OVERLAY = ("tailscale", "wg", "tun", "zt")
_SIOCGIFADDR = 0x8915


def _routed(family: int) -> str | None:
    """The box's address of ``family`` on its route out; None with no route."""
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((_OUT[family], 80))
            return s.getsockname()[0].split("%")[0]
    except OSError:
        return None


def _static_ip(family: int) -> str | None:
    """network.yaml's static IP, when it is an address of ``family``."""
    import yaml

    try:
        doc = yaml.safe_load((Path.home() / ".vhir" / "network.yaml").read_text())
    except (OSError, yaml.YAMLError):
        return None
    ip = doc.get("static_ip") if isinstance(doc, dict) else None
    if not ip:
        return None
    value = str(ip).strip()
    try:
        found = ipaddress.ip_address(value)
    except ValueError:
        return None
    if found.version == 6 and found.ipv4_mapped:
        found = found.ipv4_mapped
    what = _unnamed(found)
    if what:
        log.warning(
            "static_ip in ~/.vhir/network.yaml is %s, %s:"
            " this box's address is looked up instead.",
            value,
            what,
        )
        return None
    return (
        str(found) if found.version == (4 if family == socket.AF_INET else 6) else None
    )


def _unnamed(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Why a client on the network can't name the box by ``addr``; None if it can."""
    if getattr(addr, "scope_id", None):
        return "an address with a zone id"
    if addr.is_unspecified:
        return "an unspecified address"
    if addr.is_loopback:
        return "a loopback address"
    if addr.is_link_local:
        return "a link-local address"
    return None


def _ipv6_rows() -> list[tuple[ipaddress.IPv6Address, str, int, int]] | None:
    """The box's IPv6 addresses as (address, interface, scope, flags); None if unreadable."""
    try:
        text = IF_INET6.read_text()
    except OSError:
        return None
    rows = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) != 6:
            continue
        try:
            addr = ipaddress.IPv6Address(int(cols[0], 16))
            rows.append((addr, cols[5], int(cols[3], 16), int(cols[4], 16)))
        except ValueError:
            continue
    return rows


def _ipv4_rows() -> list[tuple[ipaddress.IPv4Address, str]]:
    """Each interface's IPv4 address as (address, interface), in interface order."""
    import fcntl
    import struct

    rows = []
    try:
        names = [name for _, name in socket.if_nameindex()]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for name in names:
                req = struct.pack("256s", name.encode()[:15])
                try:
                    got = fcntl.ioctl(s.fileno(), _SIOCGIFADDR, req)
                except OSError:
                    continue  # no IPv4 address
                rows.append((ipaddress.IPv4Address(got[20:24]), name))
    except OSError:
        return rows
    return rows


def _up(dev: str) -> bool:
    """The interface is up."""
    try:
        return bool(int((SYS_NET / dev / "flags").read_text(), 16) & 0x1)
    except (OSError, ValueError):
        return False


def _reachable_dev(dev: str) -> bool:
    """An interface a client on the network can reach the box by: up, not loopback, not a
    container or VM bridge, a veth pair, or a VPN or overlay interface."""
    return dev != "lo" and not dev.startswith(_VIRTUAL + _OVERLAY) and _up(dev)


def _unrouted(family: int) -> str | None:
    """With no route out of ``family``: the first address of it on a reachable interface."""
    if family == socket.AF_INET:
        for addr, dev in _ipv4_rows():
            if not (addr.is_loopback or addr.is_link_local) and _reachable_dev(dev):
                return str(addr)
        return None
    for addr, dev, scope, flags in _ipv6_rows() or ():
        if (
            scope == _SCOPE_GLOBAL
            and not flags & _UNSTABLE
            and not (addr.is_loopback or addr.is_link_local)
            and _reachable_dev(dev)
        ):
            return str(addr)
    return None


def _stable_ipv6(source: str) -> str | None:
    """``source`` if it is a stable global address, else the first stable global address
    on its interface; None if there is none."""
    addr = ipaddress.IPv6Address(source)
    if addr.is_link_local:
        return None
    rows = _ipv6_rows()
    mine = next((r for r in rows or () if r[0] == addr), None)
    if mine is None or not mine[3] & _UNSTABLE:
        return source  # stable, or the box doesn't list its addresses: as routed
    for other, dev, scope, flags in rows:
        if (
            dev == mine[1]
            and scope == _SCOPE_GLOBAL
            and not flags & _UNSTABLE
            and not other.is_link_local
        ):
            return str(other)
    return None


def box_address(bind: str) -> str | None:
    """The address a client reaches a gateway bound to ``bind`` at; None if there is none."""
    family = ALL.get(bind)
    if family is None:
        return bind or None
    static = _static_ip(family)
    if static:
        return static
    found = _routed(family)
    if not found:
        return _unrouted(family)
    if family == socket.AF_INET6:
        return _stable_ipv6(found)
    return found


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(
            "usage: python -m sift_gateway.address <gateway bind address>",
            file=sys.stderr,
        )
        return 2
    logging.basicConfig(format="  %(message)s", stream=sys.stderr)
    found = box_address(args[0])
    if found:
        print(found)
    return 0


if __name__ == "__main__":
    sys.exit(main())
