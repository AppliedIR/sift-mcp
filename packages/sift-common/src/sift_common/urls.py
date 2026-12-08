"""Hosts as URLs name them."""

from __future__ import annotations


def url_host(host: str) -> str:
    """The host as a URL names it: an IPv6 address in brackets (RFC 3986), so its colons
    aren't read as the port's; an IPv4 address or a name as it is."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host
