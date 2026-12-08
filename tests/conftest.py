"""Shared test fixtures for the Valhuntir SIFT monorepo."""

import atexit
import os
import shutil
import tempfile
from pathlib import Path

import pytest

# Tests run under a temporary HOME: some activate cases and write audit entries
# for real. Only the model cache below is reached through the real one. Product
# modules read Path.home() when imported (case-mcp's _ACTIVE_CASE_FILE, the
# gateway's state directory), so this runs when the root conftest is imported,
# before any child conftest or test module.
_ORIGINAL_HOME = os.environ.get("HOME", "")
_TEST_HOME = tempfile.mkdtemp(prefix="sift-mcp-tests-home-")
atexit.register(shutil.rmtree, _TEST_HOME, ignore_errors=True)
os.environ["HOME"] = _TEST_HOME
if _ORIGINAL_HOME:
    # forensic-rag's embedding model cache.
    os.environ.setdefault("XDG_CACHE_HOME", os.path.join(_ORIGINAL_HOME, ".cache"))
for _var in ("VHIR_CASE_DIR", "VHIR_AUDIT_DIR"):
    os.environ.pop(_var, None)

# No test runs the real `gh`: it reads the user's GitHub login and can start a
# keyring or session bus. A test that needs a token sets GITHUB_TOKEN or mocks
# its module's _github_headers; none comes from the caller's environment. A stub
# first on PATH (child processes inherit it) records each call, and a test that
# made one fails (_no_gh_calls).
for _var in ("GITHUB_TOKEN", "GH_TOKEN"):
    os.environ.pop(_var, None)
_GH_STUB = Path(tempfile.mkdtemp(prefix="sift-mcp-tests-gh-"))
atexit.register(shutil.rmtree, _GH_STUB, ignore_errors=True)
_GH_CALLS = _GH_STUB / "calls"
_GH_CALLS.touch()
(_GH_STUB / "gh").write_text(
    f"#!/bin/sh\nprintf '%s\\n' \"gh $*\" >> '{_GH_CALLS}'\nexit 1\n"
)
(_GH_STUB / "gh").chmod(0o755)
os.environ["PATH"] = os.pathsep.join(
    filter(None, [str(_GH_STUB), os.environ.get("PATH")])
)

# Tests read and write a private copy of the RAG index, never the shared one
# (rag_private_index); set here, like HOME, before any module reads it.
import rag_private_index

_RAG_SHARED = rag_private_index.isolate(Path(_TEST_HOME), home=_ORIGINAL_HOME)


@pytest.fixture(scope="session", autouse=True)
def _rag_shared_index_unchanged():
    """The session fails if a test changed a shared RAG data dir."""
    yield
    changed = rag_private_index.changed(_RAG_SHARED)
    assert not changed, (
        f"the shared RAG index changed during the tests ({len(changed)} files; "
        "a test wrote it, or a running server opened it): " + ", ".join(changed[:20])
    )


@pytest.fixture(autouse=True)
def _no_active_case_left():
    """A test that activates a case writes ~/.vhir/active_case in the suite's
    HOME. Each test starts with none, so no later test runs in that case."""
    (Path(_TEST_HOME) / ".vhir" / "active_case").unlink(missing_ok=True)


@pytest.fixture(autouse=True)
def _no_gh_calls(request):
    """A test fails if it, or a process it started, ran `gh`."""
    start = _GH_CALLS.stat().st_size
    yield
    with _GH_CALLS.open() as f:
        f.seek(start)
        calls = f.read().splitlines()
    if calls:
        pytest.fail(
            f"{request.node.nodeid} ran gh {len(calls)} time(s) ({calls[:3]}): "
            "mock its module's _github_headers or set GITHUB_TOKEN; "
            "no test runs the real gh",
            pytrace=False,
        )


@pytest.fixture(autouse=True)
def _vhir_ledger_dir(tmp_path_factory, monkeypatch):
    """vhir's case lock and signed ledger live in /var/lib/vhir/ledger/,
    which the installer and `vhir update` make. A test that reaches them
    (through vhir, or forensic-mcp's copy of the lock) gets its own folder,
    never the box's. Nothing to do with a vhir from before the ledger."""
    folder = tmp_path_factory.mktemp("vhir-ledger")
    try:  # forensic-mcp's copy of the case lock, in the same folder
        from forensic_mcp.case import manager

        monkeypatch.setattr(manager, "LEDGER_DIR", folder, raising=False)
    except ImportError:
        pass
    try:
        from vhir_cli import ledger
    except ImportError:
        return
    monkeypatch.setattr(ledger, "LEDGER_DIR", folder)
    # and the rest of /var/lib/vhir that verify and signing read: the 0.6
    # file and the keys folder (a vhir from before signing has neither)
    try:
        from vhir_cli import keys, verification
    except ImportError:
        return
    monkeypatch.setattr(
        verification, "VERIFICATION_DIR", tmp_path_factory.mktemp("vhir-0.6")
    )
    monkeypatch.setattr(keys, "KEYS_DIR", tmp_path_factory.mktemp("vhir-keys"))


@pytest.fixture
def tmp_case_dir(tmp_path):
    """Create a temporary case directory with flat structure."""
    case_dir = tmp_path / "test-case"
    case_dir.mkdir()
    (case_dir / "audit").mkdir()
    return case_dir
