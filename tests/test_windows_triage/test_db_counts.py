"""What the triage DB counts cost.

The row counts of a read-only DB are fixed for the life of the file. The rule,
over every route that reads them: startup and health run no COUNT;
get_db_stats counts each table again only after a write to the file, not per call.
"""

import sqlite3

import pytest
from windows_triage.config import Config
from windows_triage.db.context import ContextDB
from windows_triage.db.known_good import KnownGoodDB
from windows_triage.db.registry import RegistryDB
from windows_triage.server import WindowsTriageServer

DBS = (KnownGoodDB, ContextDB, RegistryDB)


@pytest.fixture
def traced(monkeypatch):
    """Every SQL statement each DB class runs, by class name."""
    seen = {cls.__name__: [] for cls in DBS}
    for cls in DBS:
        original = cls.connect

        def connect(self, _original=original, _log=seen[cls.__name__]):
            conn = _original(self)
            conn.set_trace_callback(_log.append)
            return conn

        monkeypatch.setattr(cls, "connect", connect)
    return seen


@pytest.fixture
def deployed(temp_known_good_db, temp_context_db, temp_registry_db):
    """The three DB paths, all present, as a full install has them."""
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


def _counts(log):
    return [sql for sql in log if "COUNT(" in sql.upper()]


@pytest.mark.parametrize("db", [cls.__name__ for cls in DBS])
@pytest.mark.parametrize("route", ["startup", "get_health", "get_db_stats"])
async def test_counts_run_once_per_process_and_never_for_health(
    route, db, deployed, traced
):
    """GUARD for [startup-RegistryDB] and [get_health-RegistryDB]: startup and
    health never read the registry DB before the change either, so those two pass
    on both trees; they keep a COUNT from being added there."""
    server = _server(deployed)
    assert server.registry_db is not None  # all three DBs are on every route
    started = list(traced[db])
    if route == "startup":
        assert _counts(started) == []
        return
    call = getattr(server, f"_{route}")
    first = (await call(), list(traced[db]))[1][len(started) :]
    second = (await call(), list(traced[db]))[1][len(started) + len(first) :]
    if route == "get_health":
        assert _counts(first + second) == []
        return
    assert _counts(first), "the tracer saw no count: the probe is not firing"
    assert len(_counts(first)) == len(set(_counts(first)))
    assert _counts(second) == []


async def test_health_still_fails_when_a_db_cannot_be_read(deployed, traced):
    """Control for the health rows: a cheaper probe must still see a broken DB."""
    server = _server(deployed)
    server.known_good_db.close()
    server.known_good_db.db_path = deployed[0].with_name("missing.db")
    result = await server._get_health()
    assert result["status"] != "healthy"


# what an import writes: one more row, and the sources row it updates if given a sync commit
IMPORTS = {
    "known_good_db": (
        0,
        "INSERT INTO baseline_os (short_name, os_family) VALUES ('W11_24H2', 'Windows 11')",
        "vanilla_windows_reference",
        "os_versions",
    ),
    "context_db": (
        1,
        "INSERT INTO lolbins (filename_lower, name) VALUES ('regsvr32.exe', 'Regsvr32.exe')",
        "lolbas",
        "lolbins",
    ),
    "registry_db": (
        2,
        "INSERT INTO baseline_os (short_name, os_family) VALUES ('W11_24H2', 'Windows 11')",
        "vanilla_windows_registry",
        "os_versions",
    ),
}


@pytest.mark.parametrize(
    "sources", [True, False], ids=["sources-updated", "sources-unchanged"]
)
@pytest.mark.parametrize("db", list(IMPORTS))
async def test_an_import_while_the_server_runs_is_counted_again(db, sources, deployed):
    """GUARD: without the cache every call counts, so this passes on both trees;
    it keeps the cache from hiding an import."""
    index, insert, source, key = IMPORTS[db]
    server = _server(deployed)
    before = (await server._get_db_stats())[db][key]
    assert (await server._get_db_stats())[db][key] == before  # counted, then kept
    conn = sqlite3.connect(deployed[index])
    conn.execute(insert)
    if sources:
        conn.execute(
            "UPDATE sources SET last_sync_time = datetime('now'),"
            " record_count = record_count + 1 WHERE name = ?",
            (source,),
        )
    conn.commit()
    conn.close()
    assert (await server._get_db_stats())[db][key] == before + 1
