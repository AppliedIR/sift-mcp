"""Which triage DB build answered.

windows-triage owns the identity of the installed DB build. Both replies that
describe the DBs (get_health, get_db_stats) carry ``db_version``, taken from
the ``sources`` rows the build writes.
"""

import json
import sqlite3

import pytest
from windows_triage.config import Config
from windows_triage.server import WindowsTriageServer

SYNCED = "2026-02-24 17:52:05"


@pytest.fixture
def deployed(temp_known_good_db, temp_context_db, temp_registry_db):
    """The three DB paths, with the sources row a downloaded build carries."""
    conn = sqlite3.connect(temp_known_good_db)
    conn.execute(
        "UPDATE sources SET last_sync_time = ?, record_count = 2684993 WHERE name = ?",
        (SYNCED, "vanilla_windows_reference"),
    )
    conn.commit()
    conn.close()
    return temp_known_good_db, temp_context_db, temp_registry_db


def _server(paths, validate=True):
    kg, ctx, reg = paths
    config = Config(
        known_good_db=kg,
        context_db=ctx,
        registry_db=reg,
        skip_db_validation=not validate,
        cache_size=0,
    )
    return WindowsTriageServer(config=config)


@pytest.mark.parametrize("route", ["get_health", "get_db_stats"])
async def test_replies_name_the_installed_db_build(route, deployed):
    server = _server(deployed)
    result = await getattr(server, f"_{route}")()
    assert "db_version" in result
    named = json.dumps(result["db_version"])
    assert "vanilla_windows_reference" in named
    assert SYNCED in named


@pytest.mark.parametrize("route", ["get_health", "get_db_stats"])
async def test_replies_name_the_registry_build(route, deployed):
    conn = sqlite3.connect(deployed[2])
    conn.execute(
        "UPDATE sources SET last_sync_commit = 'c0ffee1' WHERE name = ?",
        ("vanilla_windows_registry",),
    )
    conn.commit()
    conn.close()
    result = await getattr(_server(deployed), f"_{route}")()
    named = json.dumps(result.get("db_version"))
    assert "vanilla_windows_registry commit c0ffee1" in named
