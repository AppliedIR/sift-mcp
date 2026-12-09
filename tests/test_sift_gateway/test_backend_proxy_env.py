"""A stdio backend inherits the user's proxy settings from the gateway.

The MCP SDK starts a backend with only its default set of variables (HOME,
PATH and a few more) plus the config env, so a proxy the gateway runs with
never reaches the backend: on a proxy-only SIFT a backend that fetches (a
memory ingest's symbol download) goes direct and is refused. The gateway
passes HTTP_PROXY, HTTPS_PROXY, ALL_PROXY and NO_PROXY, in either case, on
both branches (with and without a config env); a config value wins; loopback
always bypasses the proxy; nothing else of the gateway's env is passed.

Each row starts a real stdio child that reports its environment in its
instructions; nothing of the SDK is replaced. Every row also checks that the
stored config is unchanged and that no proxy value, nor a password in it
(alone, as written in the URL or decoded), reaches a log, the gateway's
output or a file. The planted-variable check, and the env of the
rows with no proxy in the gateway's env, hold without the change too; the
stored-config check didn't (the VHIR_* merge wrote into it).
"""

import asyncio
import copy
import json
import logging
import os
import sys
from urllib.parse import quote, unquote, urlsplit

import pytest
from mcp.client.stdio import get_default_environment
from sift_gateway.backends import create_backend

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

CHILD = """
import json, os
from mcp.server.fastmcp import FastMCP
FastMCP("env", instructions=json.dumps(dict(os.environ))).run()
"""

ROWS = [
    (
        CONFIG,
        [
            (
                {**EVERY_PROXY, "NO_PROXY": "corp.example"},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    **EVERY_PROXY,
                    "NO_PROXY": "corp.example," + LOOPBACK,
                    "no_proxy": "corp.example," + LOOPBACK,
                },
            )
        ],
    ),
    (
        None,
        [
            (
                {**EVERY_PROXY, "no_proxy": "corp.example"},
                {
                    **EVERY_PROXY,
                    "NO_PROXY": "corp.example," + LOOPBACK,
                    "no_proxy": "corp.example," + LOOPBACK,
                },
            )
        ],
    ),
    (
        {**CONFIG, "HTTPS_PROXY": CONFIG_PROXY},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    "HTTPS_PROXY": CONFIG_PROXY,
                    "NO_PROXY": LOOPBACK,
                    "no_proxy": LOOPBACK,
                },
            )
        ],
    ),
    (  # an empty config value is dropped, as before
        {**CONFIG, "HTTPS_PROXY": ""},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    "HTTPS_PROXY": PROXY,
                    "NO_PROXY": LOOPBACK,
                    "no_proxy": LOOPBACK,
                },
            )
        ],
    ),
    (  # appended to each, never replacing it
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
                    "https_proxy": PROXY,
                    "NO_PROXY": "corp.example,localhost,127.0.0.1,::1",
                    "no_proxy": "::1, lower.example,localhost,127.0.0.1",
                },
            )
        ],
    ),
    (
        None,
        [
            (
                {"ALL_PROXY": PROXY, "NO_PROXY": LOOPBACK},
                {"ALL_PROXY": PROXY, "NO_PROXY": LOOPBACK, "no_proxy": LOOPBACK},
            )
        ],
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
    (  # a restart sees the gateway's new value
        {**CONFIG},
        [
            (
                {"HTTPS_PROXY": PROXY},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    "HTTPS_PROXY": PROXY,
                    "NO_PROXY": LOOPBACK,
                    "no_proxy": LOOPBACK,
                },
            ),
            (
                {"HTTPS_PROXY": NEW_PROXY},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    "HTTPS_PROXY": NEW_PROXY,
                    "NO_PROXY": LOOPBACK,
                    "no_proxy": LOOPBACK,
                },
            ),
        ],
    ),
    (  # a proxy URL with a password, in no log and no file
        CONFIG,
        [
            (
                {"HTTPS_PROXY": SECRET_PROXY},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    "HTTPS_PROXY": SECRET_PROXY,
                    "NO_PROXY": LOOPBACK,
                    "no_proxy": LOOPBACK,
                },
            )
        ],
    ),
    (
        None,
        [
            (
                {"HTTPS_PROXY": SECRET_PROXY},
                {
                    "HTTPS_PROXY": SECRET_PROXY,
                    "NO_PROXY": LOOPBACK,
                    "no_proxy": LOOPBACK,
                },
            )
        ],
    ),
    (  # a percent-encoded password, in no form
        CONFIG,
        [
            (
                {"HTTPS_PROXY": ENCODED_PROXY},
                {
                    "CONFIG_SET": "1",
                    **CONTROL,
                    "HTTPS_PROXY": ENCODED_PROXY,
                    "NO_PROXY": LOOPBACK,
                    "no_proxy": LOOPBACK,
                },
            )
        ],
    ),
    (
        None,
        [
            (
                {"http_proxy": ENCODED_PROXY},
                {
                    "http_proxy": ENCODED_PROXY,
                    "NO_PROXY": LOOPBACK,
                    "no_proxy": LOOPBACK,
                },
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
    "009 restart sees the new value",
    "010 credential in no log, config env",
    "010 credential in no log, no config env",
    "010 encoded password in no log, config env",
    "010 encoded password in no log, no config env",
]


async def _envs(backend, steps, monkeypatch):
    seen = []
    for gateway_env, _ in steps:
        for name in NAMES:
            monkeypatch.delenv(name, raising=False)
        for name, value in gateway_env.items():
            monkeypatch.setenv(name, value)
        await backend.start()
        try:
            seen.append((get_default_environment(), json.loads(backend.instructions)))
        finally:
            await backend.close()  # in this task, as the session's scopes are
    return seen


@pytest.mark.parametrize("config_env, steps", ROWS, ids=IDS)
def test_a_backend_gets_the_gateway_s_proxy_settings(
    config_env, steps, tmp_path, monkeypatch, caplog, capfd
):
    caplog.set_level(logging.DEBUG)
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

    for (default, child), (_, expected) in zip(seen, steps, strict=True):
        # Python sets LC_CTYPE in its own env when started with none (the C
        # locale is coerced): measured, the child's own doing
        if "LC_CTYPE" not in default:
            child.pop("LC_CTYPE", None)
        assert "GATEWAY_ONLY_PLANT" not in child
        assert child == {**default, **expected}
    assert config == stored
    urls = {v for env, _ in steps for v in env.values() if v.startswith("http")}
    # Each URL, and its password alone: as written in the URL and decoded
    passwords = {urlsplit(url).password for url in urls} - {None}
    secrets = urls | passwords | {unquote(p) for p in passwords}
    written = [p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()]
    out, err = capfd.readouterr()
    for value in secrets:
        assert value not in caplog.text
        assert value not in out + err
        assert not any(value.encode() in data for data in written)
