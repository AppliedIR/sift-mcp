"""check_pipe against a context database built from the shipped seed data.

The hand-seeded fixtures in conftest.py don't exercise the seed source, so
these build the database with `init_schema()`.
"""

from __future__ import annotations

import pytest
from windows_triage.config import Config
from windows_triage.db import ContextDB, KnownGoodDB
from windows_triage.server import WindowsTriageServer


@pytest.fixture
def server(tmp_path):
    ctx, kg = tmp_path / "context.db", tmp_path / "known_good.db"
    for db in (ContextDB(ctx), KnownGoodDB(kg)):
        db.init_schema()
        db.close()
    config = Config(
        known_good_db=kg, context_db=ctx, skip_db_validation=True, cache_size=0
    )
    return WindowsTriageServer(config=config)


@pytest.mark.parametrize("name", ["PSEXESVC", "psexesvc"])
async def test_psexec_service_pipe(server, name):
    """PsExec's service pipe is PSEXESVC; the seed had `psexecsvc`."""
    result = await server._check_pipe(name)
    assert (result["verdict"], result["tool_name"]) == ("SUSPICIOUS", "psexec")


# Sysmon logs a pipe as `\NAME` and handle listings as `\Device\NamedPipe\NAME`;
# both tables store bare names.
@pytest.mark.parametrize(
    "name, verdict, tool",
    [
        ("\\PSEXESVC", "SUSPICIOUS", "psexec"),
        ("msagent_1234", "SUSPICIOUS", "cobalt_strike"),  # anchor
        ("\\msagent_1234", "SUSPICIOUS", "cobalt_strike"),
        ("\\Device\\NamedPipe\\msagent_1234", "SUSPICIOUS", "cobalt_strike"),
        ("\\device\\namedpipe\\msagent_1234", "SUSPICIOUS", "cobalt_strike"),
        ("\\\\.\\pipe\\msagent_1234", "UNKNOWN", None),  # not a form we normalize
    ],
)
async def test_suspicious_pipe_forms(server, name, verdict, tool):
    result = await server._check_pipe(name)
    assert (result["verdict"], result.get("tool_name")) == (verdict, tool)


@pytest.mark.parametrize("name", ["lsass", "\\lsass", "\\Device\\NamedPipe\\lsass"])
async def test_windows_pipe_forms(server, name):
    result = await server._check_pipe(name)
    assert result["verdict"] == "EXPECTED"
