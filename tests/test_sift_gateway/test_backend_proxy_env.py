"""A stdio backend inherits the user's proxy settings from the gateway.

The MCP SDK starts a backend with only its default set of variables (HOME,
PATH and a few more) plus the config env, so a proxy the gateway runs with
never reaches the backend: on a proxy-only SIFT a backend that fetches (a
memory ingest's symbol download) goes direct and is refused. The gateway
passes its HTTP, HTTPS, ALL and NO proxy settings, on both branches (with and
without a config env), as its own urllib reads them (any case of the names,
in env order, an empty one unsetting its scheme), under the two canonical
names alone (HTTPS_PROXY and https_proxy, and so on), with one value each. A
scheme the config sets, in any case, takes the config's value; every bypass
list the config sets is merged; loopback always bypasses the proxy, unless
a list is exactly "*" (every host, as urllib reads it; a "*" beside other
hosts is passed as written); nothing else of the gateway's env is passed.
With no proxy in the gateway's env, the backend's env is today's.

Each row starts a real stdio child that reports its environment, and the
routing its own urllib sees, in its instructions; nothing of the SDK is
replaced. Every row also checks that the
stored config is unchanged and that no proxy value, nor a password in it
(alone, as written in the URL or decoded), reaches a log, the gateway's
output or a file. The planted-variable check, and the env of the
rows with no proxy in the gateway's env, hold without the change too; the
stored-config check didn't (the VHIR_* merge wrote into it).
"""

import asyncio
import copy
import inspect
import json
import logging
import os
import signal
import sys
import urllib.request
from urllib.parse import quote, unquote, urlsplit

import httpx
import pytest
from mcp.client.stdio import get_default_environment
from mcp.shared.exceptions import McpError
from sift_gateway.backends import create_backend
from sift_gateway.backends.base import in_own_task

PROXY = "http://proxy.example:3128"
NEW_PROXY = "http://new-proxy.example:3128"
CONFIG_PROXY = "http://config-proxy.example:8080"
SECRET_PROXY = "http://examiner:s3cret-pw@proxy.example:3128"
# A password that a URL must percent-encode: its written and decoded forms differ
PASSWORD = "p@ss:w/rd%"
ENCODED_PROXY = f"http://examiner:{quote(PASSWORD, safe='')}@proxy.example:3128"
LOOPBACK = "localhost,127.0.0.1,::1"
NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
NAMES += tuple(name.lower() for name in NAMES)
EVERY_PROXY = {name: PROXY for name in NAMES if "NO_" not in name.upper()}

CONFIG = {"CONFIG_SET": "1", "CONFIG_EMPTY": ""}  # an empty value is dropped
# Passed on the config branch, with or without the change: proves the row
# reads the child's real env
CONTROL = {"VHIR_PLANT": "case identity"}
# Never passed: the gateway's other variables stay out of every backend
PLANTED = {"GATEWAY_ONLY_PLANT": "not for backends"}

SCHEMES = ("http", "https", "all")
HOSTS = ("corp.example", "b.example", "inherited.example")
LOOPBACK_HOSTS = tuple(LOOPBACK.split(","))
ALL_HOSTS = HOSTS + LOOPBACK_HOSTS


def _routing():
    """Where this process's requests go: each scheme's proxy, and which hosts
    bypass it, as its urllib reads its env."""
    proxies = urllib.request.getproxies()
    routing = {scheme: proxies.get(scheme) for scheme in SCHEMES}
    for host in ALL_HOSTS:
        routing[host] = bool(urllib.request.proxy_bypass_environment(host))
    return routing


# The child reports its env and its routing, by the same function
CHILD = f"""
import json, os, urllib.request
from mcp.server.fastmcp import FastMCP
SCHEMES, ALL_HOSTS = {SCHEMES!r}, {ALL_HOSTS!r}
{inspect.getsource(_routing)}
report = {{"env": dict(os.environ), "routing": _routing(), "pid": os.getpid()}}
FastMCP("env", instructions=json.dumps(report)).run()
"""


def _route(proxy, scheme="https", direct=()):
    """The routing a row expects: one scheme's proxy, these hosts direct, and
    loopback direct."""
    hosts = {host: host in direct for host in HOSTS}
    return {**dict.fromkeys(SCHEMES), scheme: proxy, **hosts, **_loopback(True)}


def _loopback(direct):
    return dict.fromkeys(LOOPBACK_HOSTS, direct)


def _canon(no=LOOPBACK, **schemes):
    """The proxy env a backend gets: each scheme's value under its two
    canonical names, and the bypass list under NO_PROXY and no_proxy."""
    values = {**schemes, "no": no}
    return {
        name: value
        for scheme, value in values.items()
        for name in (f"{scheme.upper()}_PROXY", f"{scheme}_proxy")
    }


def _beyond_loopback(routing):
    return {k: v for k, v in routing.items() if k not in LOOPBACK_HOSTS}


# A row's 4th item: the child's routing also equals the gateway's own,
# loopback aside
SAME = "the gateway's own routing"

ROWS = [
    (
        CONFIG,
        [
            (
                {**EVERY_PROXY, "NO_PROXY": "corp.example"},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon(
                        "corp.example," + LOOPBACK, http=PROXY, https=PROXY, all=PROXY
                    ),
                },
            )
        ],
    ),
    (
        None,
        [
            (
                {**EVERY_PROXY, "no_proxy": "corp.example"},
                _canon("corp.example," + LOOPBACK, http=PROXY, https=PROXY, all=PROXY),
            )
        ],
    ),
    (
        {**CONFIG, "HTTPS_PROXY": CONFIG_PROXY},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(https=CONFIG_PROXY)},
            )
        ],
    ),
    (  # an empty config value is dropped, as before
        {**CONFIG, "HTTPS_PROXY": ""},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(https=PROXY)},
            )
        ],
    ),
    (  # loopback appended to the list the gateway's urllib reads
        CONFIG,
        [
            (
                {
                    "https_proxy": PROXY,
                    "NO_PROXY": "corp.example,localhost",
                    "no_proxy": "::1, lower.example",
                },
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon("::1, lower.example,localhost,127.0.0.1", https=PROXY),
                },
                _route(PROXY),
                SAME,
            )
        ],
    ),
    (
        None,
        [({"ALL_PROXY": PROXY, "NO_PROXY": LOOPBACK}, _canon(all=PROXY))],
    ),
    (  # no proxy, today's env exactly
        CONFIG,
        [({}, {"CONFIG_SET": "1", **CONTROL})],
    ),
    (
        None,
        [({}, {})],
    ),
    (  # a config NO_PROXY, no proxy in the gateway: passed as is
        {**CONFIG, "NO_PROXY": "corp.example"},
        [({}, {"CONFIG_SET": "1", **CONTROL, "NO_PROXY": "corp.example"})],
    ),
    (  # the config's own proxy and bypass spellings, all as written
        {
            **CONFIG,
            "HTTPS_PROXY": CONFIG_PROXY,
            "NO_PROXY": "b.example",
            "No_Proxy": "corp.example",
        },
        [
            (
                {},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    "HTTPS_PROXY": CONFIG_PROXY,
                    "NO_PROXY": "b.example",
                    "No_Proxy": "corp.example",
                },
            )
        ],
    ),
    (  # proxy names in the gateway's env, every one empty
        None,
        [({"https_proxy": "", "NO_PROXY": ""}, {})],
    ),
    (  # a restart sees the gateway's new value
        {**CONFIG},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(https=PROXY)},
            ),
            (
                {"HTTPS_PROXY": NEW_PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(https=NEW_PROXY)},
            ),
        ],
    ),
    (  # a proxy URL with a password, in no log and no file
        CONFIG,
        [
            (
                {"HTTPS_PROXY": SECRET_PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(https=SECRET_PROXY)},
            )
        ],
    ),
    (
        None,
        [({"HTTPS_PROXY": SECRET_PROXY}, _canon(https=SECRET_PROXY))],
    ),
    (  # a percent-encoded password, in no form
        CONFIG,
        [
            (
                {"HTTPS_PROXY": ENCODED_PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(https=ENCODED_PROXY)},
            )
        ],
    ),
    (
        None,
        [({"http_proxy": ENCODED_PROXY}, _canon(http=ENCODED_PROXY))],
    ),
    # a name the config sets, in either case, keeps the config's
    # value alone; each row also asserts the routing the child's urllib sees
    (
        {**CONFIG, "HTTPS_PROXY": CONFIG_PROXY},
        [
            (
                {"https_proxy": PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(https=CONFIG_PROXY)},
                _route(CONFIG_PROXY),
            )
        ],
    ),
    (
        {**CONFIG, "https_proxy": CONFIG_PROXY},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(https=CONFIG_PROXY)},
                _route(CONFIG_PROXY),
            )
        ],
    ),
    (
        {**CONFIG, "NO_PROXY": "corp.example"},
        [
            (
                {"HTTPS_PROXY": PROXY, "no_proxy": "inherited.example"},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon("corp.example," + LOOPBACK, https=PROXY),
                },
                _route(PROXY, direct=["corp.example"]),
            )
        ],
    ),
    (
        {**CONFIG, "no_proxy": "corp.example"},
        [
            (
                {"HTTPS_PROXY": PROXY, "NO_PROXY": "inherited.example"},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon("corp.example," + LOOPBACK, https=PROXY),
                },
                _route(PROXY, direct=["corp.example"]),
            )
        ],
    ),
    (  # a bypass list under a name in neither case still bypasses
        {**CONFIG, "No_Proxy": "corp.example"},
        [
            (
                {"HTTPS_PROXY": PROXY, "no_proxy": "inherited.example"},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon("corp.example," + LOOPBACK, https=PROXY),
                },
                _route(PROXY, direct=["corp.example"]),
            )
        ],
    ),
    (  # a plain-http proxy, config upper, gateway lower
        {**CONFIG, "HTTP_PROXY": CONFIG_PROXY},
        [
            (
                {"http_proxy": PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(http=CONFIG_PROXY)},
                _route(CONFIG_PROXY, "http"),
            )
        ],
    ),
    (  # the any-scheme proxy, config lower, gateway upper
        {**CONFIG, "all_proxy": CONFIG_PROXY},
        [
            (
                {"ALL_PROXY": PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(all=CONFIG_PROXY)},
                _route(CONFIG_PROXY, "all"),
            )
        ],
    ),
    # every bypass list the config sets, in any spelling, is merged
    # into both names: each of its hosts goes direct
    (
        {**CONFIG, "NO_PROXY": "b.example", "No_Proxy": "corp.example"},
        [
            (
                {"HTTPS_PROXY": PROXY, "no_proxy": "inherited.example"},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon("b.example,corp.example," + LOOPBACK, https=PROXY),
                },
                _route(PROXY, direct=["b.example", "corp.example"]),
            )
        ],
    ),
    (  # two spellings in neither case: b.example is under nO_pRoXy alone, and
        # corp.example, in both, is kept once
        {**CONFIG, "No_Proxy": "corp.example", "nO_pRoXy": "corp.example, b.example"},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon("corp.example,b.example," + LOOPBACK, https=PROXY),
                },
                _route(PROXY, direct=["corp.example", "b.example"]),
            )
        ],
    ),
    # a gateway proxy name in any case is passed, and the backend
    # routes as the gateway does
    (
        None,
        [
            (
                {"HTTPS_PROXY": PROXY, "No_Proxy": "corp.example"},
                _canon("corp.example," + LOOPBACK, https=PROXY),
                _route(PROXY, direct=["corp.example"]),
                SAME,
            )
        ],
    ),
    (
        CONFIG,
        [
            (
                {"Https_Proxy": PROXY, "no_proxy": "inherited.example"},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon("inherited.example," + LOOPBACK, https=PROXY),
                },
                _route(PROXY, direct=["inherited.example"]),
                SAME,
            )
        ],
    ),
    (  # the gateway's urllib reads No_proxy over NO_PROXY: the backend too
        None,
        [
            (
                {
                    "HTTPS_PROXY": PROXY,
                    "NO_PROXY": "b.example",
                    "No_proxy": "corp.example",
                },
                _canon("corp.example," + LOOPBACK, https=PROXY),
                _route(PROXY, direct=["corp.example"]),
                SAME,
            )
        ],
    ),
    (  # a name the config sets in one case takes no gateway value in another
        {**CONFIG, "https_proxy": CONFIG_PROXY},
        [
            (
                {"Https_Proxy": PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(https=CONFIG_PROXY)},
                _route(CONFIG_PROXY),
            )
        ],
    ),
    # a list that is exactly "*" bypasses every host, passed alone
    (
        None,
        [
            (
                {"HTTPS_PROXY": PROXY, "NO_PROXY": "*"},
                _canon("*", https=PROXY),
                _route(PROXY, direct=HOSTS),
                SAME,
            )
        ],
    ),
    (
        {**CONFIG, "NO_PROXY": "*"},
        [
            (
                {"HTTPS_PROXY": PROXY, "no_proxy": "inherited.example"},
                {"CONFIG_SET": "1", **CONTROL, **_canon("*", https=PROXY)},
                _route(PROXY, direct=HOSTS),
            )
        ],
    ),
    (  # one of the config's lists is "*"
        {**CONFIG, "NO_PROXY": "b.example", "No_Proxy": "*"},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon("*", https=PROXY)},
                _route(PROXY, direct=HOSTS),
            )
        ],
    ),
    # only a list that is exactly "*" bypasses every host, as urllib
    # reads it; a "*" beside a host, or with spaces, is passed as written
    (
        None,
        [
            (
                {"HTTPS_PROXY": PROXY, "NO_PROXY": "b.example,*"},
                _canon("b.example,*," + LOOPBACK, https=PROXY),
                _route(PROXY, direct=["b.example"]),
                SAME,
            )
        ],
    ),
    (
        None,
        [
            (
                {"HTTPS_PROXY": PROXY, "NO_PROXY": " * "},
                _canon(" * ," + LOOPBACK, https=PROXY),
                _route(PROXY),
                SAME,
            )
        ],
    ),
    (
        {**CONFIG, "NO_PROXY": "b.example,*"},
        [
            (
                {"HTTPS_PROXY": PROXY, "no_proxy": "inherited.example"},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon("b.example,*," + LOOPBACK, https=PROXY),
                },
                _route(PROXY, direct=["b.example"]),
            )
        ],
    ),
    (
        {**CONFIG, "NO_PROXY": " * "},
        [
            (
                {"HTTPS_PROXY": PROXY, "no_proxy": "inherited.example"},
                {"CONFIG_SET": "1", **CONTROL, **_canon("*," + LOOPBACK, https=PROXY)},
                _route(PROXY),
            )
        ],
    ),
    # an empty https_proxy unsets the scheme: direct, as the gateway
    (
        None,
        [
            (
                {"HTTPS_PROXY": PROXY, "https_proxy": ""},
                _canon(),
                _route(None),
                SAME,
            )
        ],
    ),
    (
        CONFIG,
        [
            (
                {"HTTPS_PROXY": PROXY, "https_proxy": "", "ALL_PROXY": PROXY},
                {"CONFIG_SET": "1", **CONTROL, **_canon(all=PROXY)},
                _route(PROXY, "all"),
                SAME,
            )
        ],
    ),
    # names ending in "_proxy" win, the last in env order; loopback
    # stays direct either way
    (
        None,
        [
            (
                {
                    "HTTPS_PROXY": PROXY,
                    "no_proxy": "localhost",
                    "No_proxy": "corp.example",
                },
                _canon("corp.example," + LOOPBACK, https=PROXY),
                _route(PROXY, direct=["corp.example"]),
                SAME,
            )
        ],
    ),
    (
        None,
        [
            (
                {
                    "HTTPS_PROXY": PROXY,
                    "No_proxy": "corp.example",
                    "no_proxy": "localhost",
                },
                _canon(LOOPBACK, https=PROXY),
                _route(PROXY),
                SAME,
            )
        ],
    ),
    (  # config no_proxy then No_proxy, both merged
        {**CONFIG, "no_proxy": "b.example", "No_proxy": "corp.example"},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon("b.example,corp.example," + LOOPBACK, https=PROXY),
                },
                _route(PROXY, direct=["b.example", "corp.example"]),
            )
        ],
    ),
    (  # and in the other order
        {**CONFIG, "No_proxy": "corp.example", "no_proxy": "b.example"},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **_canon("corp.example,b.example," + LOOPBACK, https=PROXY),
                },
                _route(PROXY, direct=["b.example", "corp.example"]),
            )
        ],
    ),
    # Only the http, https, all and no proxy settings reach a backend: another
    # scheme's, which the gateway's urllib also reads, stays out
    (
        None,
        [
            (
                {
                    "HTTPS_PROXY": PROXY,
                    "ftp_proxy": NEW_PROXY,
                    "SOCKS_PROXY": NEW_PROXY,
                },
                _canon(https=PROXY),
                _route(PROXY),
                SAME,
            )
        ],
    ),
    (
        CONFIG,
        [
            (
                {
                    "FTP_PROXY": NEW_PROXY,
                    "socks_proxy": NEW_PROXY,
                    "HTTPS_PROXY": PROXY,
                },
                {"CONFIG_SET": "1", **CONTROL, **_canon(https=PROXY)},
                _route(PROXY),
                SAME,
            )
        ],
    ),
]
IDS = [
    "001 config env, every proxy name",
    "002 no config env, every proxy name",
    "003 config value wins",
    "003 empty config value dropped",
    "004 loopback appended, config env",
    "004 loopback appended, no config env",
    "006 no proxy, config env as before",
    "006 no proxy, no config env as before",
    "006 no proxy, config NO_PROXY as before",
    "006 no proxy, config proxy and bypass spellings as before",
    "006 gateway proxy names all empty, as before",
    "009 restart sees the new value",
    "010 credential in no log, config env",
    "010 credential in no log, no config env",
    "010 encoded password in no log, config env",
    "010 encoded password in no log, no config env",
    "011 config HTTPS_PROXY, gateway https_proxy",
    "011 config https_proxy, gateway HTTPS_PROXY",
    "011 config NO_PROXY, gateway no_proxy",
    "011 config no_proxy, gateway NO_PROXY",
    "011 config No_Proxy, gateway no_proxy",
    "011 config HTTP_PROXY, gateway http_proxy",
    "011 config all_proxy, gateway ALL_PROXY",
    "013 config NO_PROXY and No_Proxy, both kept",
    "013 config No_Proxy and nO_pRoXy, both kept",
    "014 gateway No_Proxy, as the gateway routes",
    "014 gateway Https_Proxy, as the gateway routes",
    "014 gateway NO_PROXY and No_proxy, as the gateway routes",
    "014 config https_proxy, gateway Https_Proxy",
    "015 gateway NO_PROXY=*, every host direct",
    "015 config NO_PROXY=*, every host direct",
    "015 config * in one of two lists, every host direct",
    "015 gateway b.example,*, as the gateway routes",
    "015 gateway ' * ', as the gateway routes",
    "015 config b.example,*, as urllib reads it",
    "015 config ' * ', as urllib reads it",
    "015 gateway empty https_proxy, direct as the gateway",
    "015 gateway empty https_proxy, config env, all_proxy kept",
    "015 gateway no_proxy then No_proxy",
    "015 gateway No_proxy then no_proxy",
    "015 config no_proxy then No_proxy, both merged",
    "015 config No_proxy then no_proxy, both merged",
    "015 gateway ftp_proxy and SOCKS_PROXY not passed, no config env",
    "015 gateway FTP_PROXY and socks_proxy not passed, config env",
]


def _set_gateway_env(gateway_env, monkeypatch):
    """The gateway's env holds these proxy names alone, in any case, in this
    order."""
    for name in [n for n in os.environ if n.upper() in NAMES]:
        monkeypatch.delenv(name)
    for name, value in gateway_env.items():
        monkeypatch.setenv(name, value)


async def _envs(backend, steps, monkeypatch):
    seen = []
    for gateway_env, *_ in steps:
        _set_gateway_env(gateway_env, monkeypatch)
        gateway = _routing()  # the gateway's own, in this process
        await backend.start()
        try:
            report = json.loads(backend.instructions)
            seen.append((get_default_environment(), report, gateway))
        finally:
            await backend.close()  # in this task, as the session's scopes are
    return seen


def _start(config_env, steps, tmp_path, monkeypatch):
    """Start a backend with this config env once per step's gateway env: what
    each start saw, and the config as it was before and after."""
    for name in [n for n in os.environ if n.startswith("VHIR_")]:
        monkeypatch.delenv(name)
    for name, value in {**CONTROL, **PLANTED}.items():
        monkeypatch.setenv(name, value)
    script = tmp_path / "report_env.py"
    script.write_text(CHILD)
    config = {"type": "stdio", "command": sys.executable, "args": [str(script)]}
    if config_env is not None:
        config["env"] = dict(config_env)
    stored = copy.deepcopy(config)
    seen = asyncio.run(_envs(create_backend("probe", config), steps, monkeypatch))
    return seen, stored, config


@pytest.mark.parametrize("config_env, steps", ROWS, ids=IDS)
def test_a_backend_gets_the_gateway_s_proxy_settings(
    config_env, steps, tmp_path, monkeypatch, caplog, capfd
):
    caplog.set_level(logging.DEBUG)

    seen, stored, config = _start(config_env, steps, tmp_path, monkeypatch)

    for (default, report, gateway), step in zip(seen, steps, strict=True):
        child, expected = report["env"], step[1]
        if len(step) > 2:  # where the child's own requests go
            assert report["routing"] == step[2]
        if len(step) > 3:  # and the gateway's own go the same way
            assert step[3] == SAME
            assert _beyond_loopback(gateway) == _beyond_loopback(report["routing"])
        # Python sets LC_CTYPE in its own env when started with none (the C
        # locale is coerced): measured, the child's own doing
        if "LC_CTYPE" not in default:
            child.pop("LC_CTYPE", None)
        assert "GATEWAY_ONLY_PLANT" not in child
        assert child == {**default, **expected}
    assert config == stored
    _no_secret([env for env, *_ in steps], tmp_path, caplog, capfd)


# Over the spellings, both env orders: upper, lower, mixed (ending in
# "_proxy", which urllib's second pass reads, or not), empty and "*". Each
# case adds two entries, in one order, after the gateway's HTTPS_PROXY
GATEWAY_ITEMS = [
    ("https_proxy", "http://lower.example:3128"),
    ("Https_proxy", "http://mixed.example:3128"),
    ("Https_Proxy", "http://mixed-case.example:3128"),
    ("https_proxy", ""),
    ("Https_proxy", ""),
    ("NO_PROXY", "b.example"),
    ("no_proxy", "corp.example"),
    ("No_proxy", "inherited.example"),
    ("No_Proxy", "b.example"),
    ("no_proxy", ""),
    ("NO_PROXY", "*"),
    ("no_proxy", "*"),
]
# With a config override: the config's entries, in one order; the gateway's
# own proxy and bypass list must not show through
CONFIG_ITEMS = [
    ("HTTPS_PROXY", "http://config-upper.example:8080"),
    ("https_proxy", "http://config-lower.example:8080"),
    ("Https_proxy", "http://config-mixed.example:8080"),
    ("Https_Proxy", "http://config-mixed-case.example:8080"),
    ("NO_PROXY", "b.example"),
    ("no_proxy", "corp.example"),
    ("No_proxy", "b.example"),
    ("No_Proxy", "corp.example"),
    ("NO_PROXY", "*"),
    ("No_proxy", "*"),
]
CONFIG_GATEWAY = {
    "HTTPS_PROXY": PROXY,
    "ALL_PROXY": PROXY,
    "no_proxy": "inherited.example",
}


def _pairs(items):
    pairs = [(a, b) for a in items for b in items if a[0] != b[0]]
    ids = [
        " then ".join(f"{n}={v.removeprefix('http://') or 'empty'}" for n, v in p)
        for p in pairs
    ]
    return {"argvalues": pairs, "ids": ids}


def _canonical_only(child):
    """Only the two canonical names of each proxy setting, with one value."""
    names = {name for name in child if name.upper() in NAMES}
    assert names <= {*NAMES, *(name.lower() for name in NAMES)}, names
    for name in names:
        assert child.get(name.upper()) == child.get(name.lower()), name


@pytest.mark.parametrize("first, second", **_pairs(GATEWAY_ITEMS))
def test_a_backend_routes_as_the_gateway(first, second, tmp_path, monkeypatch):
    gateway_env = dict([("HTTPS_PROXY", PROXY), first, second])

    [(_, report, gateway)] = _start(None, [(gateway_env,)], tmp_path, monkeypatch)[0]

    assert _beyond_loopback(report["routing"]) == _beyond_loopback(gateway)
    assert report["routing"] == {**report["routing"], **_loopback(True)}
    _canonical_only(report["env"])


def _config_routing(config, gateway_routing, monkeypatch):
    """The routing a config override gives. A scheme the
    config sets goes as urllib reads the config's own names; with a bypass list
    in any config spelling, a host goes direct if any of them lists it."""
    _set_gateway_env(config, monkeypatch)
    own = urllib.request.getproxies_environment()
    expected = dict(gateway_routing)
    for scheme in SCHEMES:
        if any(name.lower() == f"{scheme}_proxy" for name in config):
            expected[scheme] = own.get(scheme)
    lists = [value for name, value in config.items() if name.lower() == "no_proxy"]
    if lists:
        for host in HOSTS:
            bypass = urllib.request.proxy_bypass_environment
            expected[host] = any(bypass(host, {"no": value}) for value in lists)
    return {**expected, **_loopback(True)}


@pytest.mark.parametrize("first, second", **_pairs(CONFIG_ITEMS))
def test_a_config_override_wins_in_any_order(first, second, tmp_path, monkeypatch):
    config_env = dict([first, second])

    [(_, report, gateway)] = _start(
        {**CONFIG, **config_env}, [(CONFIG_GATEWAY,)], tmp_path, monkeypatch
    )[0]

    assert report["routing"] == _config_routing(config_env, gateway, monkeypatch)
    _canonical_only(report["env"])


# httpx, the client backends send with, routes a backend's env as
# its own env-proxy selection reads it: a host through the proxy, the gateway
# and OpenSearch on loopback direct
PROXIED = ("https://a.example/", "http://a.example/")
DIRECT = ("http://127.0.0.1:9200/", "http://[::1]:9200/", "http://localhost:4508/")


def _httpx_routing(env, monkeypatch):
    """Where an httpx client built in this env sends each URL: its proxy, or
    None for direct. httpx picks the transport; nothing is sent."""
    for name in [n for n in os.environ if n.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)
    for name, value in env.items():
        if name.lower().endswith("_proxy"):
            monkeypatch.setenv(name, value)
    routing = {}
    with httpx.Client() as client:
        for url in PROXIED + DIRECT:
            transport = client._transport_for_url(httpx.URL(url))
            if transport is client._transport:
                routing[url] = None
            else:
                proxy = transport._pool._proxy_url
                routing[url] = (
                    f"{proxy.scheme.decode()}://{proxy.host.decode()}:{proxy.port}"
                )
    return routing


@pytest.mark.parametrize(
    "config_env, gateway_env, proxy",
    [
        (None, {**EVERY_PROXY, "NO_PROXY": "corp.example"}, PROXY),
        (
            {
                **CONFIG,
                "HTTP_PROXY": CONFIG_PROXY,
                "https_proxy": CONFIG_PROXY,
                "NO_PROXY": "b.example",
            },
            {"HTTP_PROXY": PROXY, "HTTPS_PROXY": PROXY},
            CONFIG_PROXY,
        ),
    ],
    ids=["gateway env", "config env"],
)
def test_httpx_routes_a_backend_s_env(
    config_env, gateway_env, proxy, tmp_path, monkeypatch
):
    [(_, report, _)] = _start(config_env, [(gateway_env,)], tmp_path, monkeypatch)[0]

    routing = _httpx_routing(report["env"], monkeypatch)

    print(f"httpx {httpx.__version__}")
    expected = {**dict.fromkeys(PROXIED, proxy), **dict.fromkeys(DIRECT)}
    assert routing == expected, f"httpx {httpx.__version__}"


def _no_secret(envs, tmp_path, caplog, capfd, *texts):
    """No proxy URL in envs, nor a password in it (as written in the URL and
    decoded), is in a log, the gateway's output, a file or the given texts."""
    urls = {v for env in envs for v in env.values() if v.startswith("http")}
    passwords = {urlsplit(url).password for url in urls} - {None}
    secrets = urls | passwords | {unquote(p) for p in passwords}
    written = [p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()]
    out, err = capfd.readouterr()
    for value in secrets:
        assert value not in caplog.text
        assert value not in out + err + "".join(texts)
        assert not any(value.encode() in data for data in written)


# a backend that fails to start, or loses its connection, with a
# proxy credential in its env (inherited and from its config) logs neither.
# Each row: its command, the stage it fails at, and the failure it must be
FAILURES = [
    (["/nonexistent/vhir-backend"], "start", FileNotFoundError, "/nonexistent/"),
    (  # exits before it answers
        [sys.executable, "-c", "raise SystemExit(3)"],
        "start",
        McpError,
        "Connection closed",
    ),
    # the env child, killed once it has started: the connection is lost
    (None, "killed", RuntimeError, "lost its connection"),
]
FAILURE_IDS = ["command not found", "exits before it answers", "connection lost"]


async def _failure(backend, killed):
    """The stage the backend failed at, and what it raised."""
    stage = "start"
    try:
        await in_own_task(backend.start())  # as the gateway starts one
        stage = "started"
        if killed:
            os.kill(json.loads(backend.instructions)["pid"], signal.SIGKILL)
            stage = "killed"
            await backend.list_tools()
    except Exception as exc:  # the failure under test
        return stage, exc
    finally:
        await backend.stop()
    return stage, None


@pytest.mark.parametrize("config_env", [CONFIG, None], ids=["config env", "none"])
@pytest.mark.parametrize("command, stage, kind, text", FAILURES, ids=FAILURE_IDS)
def test_a_failing_backend_logs_no_proxy_credential(
    command, stage, kind, text, config_env, tmp_path, monkeypatch, caplog, capfd
):
    caplog.set_level(logging.DEBUG)
    script = tmp_path / "report_env.py"
    script.write_text(CHILD)
    killed = command is None
    command = command or [sys.executable, str(script)]
    config = {"type": "stdio", "command": command[0], "args": command[1:]}
    gateway_env = {"HTTPS_PROXY": SECRET_PROXY}
    envs = [gateway_env]
    if config_env is not None:
        config["env"] = {**config_env, "http_proxy": ENCODED_PROXY}
        envs.append(config["env"])
    _set_gateway_env(gateway_env, monkeypatch)

    failed_at, failure = asyncio.run(_failure(create_backend("probe", config), killed))

    # the row reached its own failure, not some other error on the way
    assert failed_at == stage, (failed_at, failure)
    assert type(failure) is kind, repr(failure)
    assert text in str(failure), repr(failure)
    texts = (str(failure), repr(failure), repr(failure.__cause__))
    _no_secret(envs, tmp_path, caplog, capfd, *texts)
