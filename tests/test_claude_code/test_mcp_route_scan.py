"""A routed tool is marked wherever it runs as a command in the shell line:
after cd, set -e, a chain or a pipe, under timeout and its options, or in a
loop body after do. Arguments, quoted text and a for loop's word list are never
commands. Each line is fed to the route sidecar on stdin and, as a PostToolUse
Bash payload, through forensic-audit.sh for Codex and for Claude Code: both
audit lines carry the same route. The lines are payload strings, never
executed; values are synthetic."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HOOKS = Path(__file__).parent.parent.parent / "claude-code" / "shared" / "hooks"
VALUES = {
    "<TMP>": "/tmp/x",
    "<IMG>": "/tmp/x/img.raw",
    "<E01>": "/tmp/x/img.E01",
    "<ARCHIVE>": "/tmp/x/a.7z",
    "<N>": "4096",
}
NOT_IN_CATALOG = ("istat", "fsstat", "qemu-img", "ewfexport", "ntfsinfo")
LINES = [
    ("cd <TMP>\nicat -o 63 <IMG> <N> > <TMP>/out.bin", "icat"),
    ("timeout 600 fls -i ewf -r -p <E01> > <TMP>/e01.body", "fls"),
    ("for h in a b; do mmls <IMG> | head -12; done", "mmls"),
    ("set -e\nicat -o 63 <IMG> <N> > <TMP>/out.bin", "icat"),
    ("mkdir -p <TMP>/x && 7z x -y -o<TMP>/x <ARCHIVE>", "7z"),
    ("dd if=<IMG> bs=1 skip=<N> count=<N> status=none | strings -a -n 5", "strings"),
    ("xxd -l 80 -s <N> <IMG>; fls -b <N> -o 63 <IMG>", "fls"),
    ("fls -o 63 -r -p <IMG>", "fls"),
    ("grep -n fls <TMP>/notes.txt", None),
    ('echo "icat -o 63"', None),
    ("ls -l /usr/bin/strings", None),
    ("python3 - <<'EOF'\nprint('fls')\nEOF", None),
    ("istat -o 63 <IMG> <N>", "istat"),
    ("cd <TMP>\nfsstat -o 63 <IMG>", "fsstat"),
    ("qemu-img info <IMG>", "qemu-img"),
    ("ewfexport -t <TMP>/raw -f raw -u <E01>", "ewfexport"),
    ("ntfsinfo -m <TMP>/part.raw", "ntfsinfo"),
    ("sha256sum <IMG>", None),
    ("sqlite3 <TMP>/x.db .tables", None),
    ('echo "notes:\nicat was run"', None),
    ("for t in fls icat; do echo $t; done", None),
    ("timeout -k 5 -s KILL 600 fls -r <IMG>", "fls"),
    ("while read o; do icat <IMG> $o; done < <TMP>/l", "icat"),
]


def _plain(line):
    for name, value in VALUES.items():
        line = line.replace(name, value)
    return line


def _sidecar(command):
    p = subprocess.run(
        [sys.executable, "-I", str(HOOKS / "mcp-route.py")],
        input=command,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert p.returncode == 0 and p.stderr == "", p.stderr
    return json.loads(p.stdout) if p.stdout.strip() else None


def _hook(tmp_path, command, *args):
    case = tmp_path / "cases" / "INC-1"
    (case / "audit").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".vhir").mkdir(exist_ok=True)
    (tmp_path / ".vhir" / "active_case").write_text(str(case))
    env = {k: v for k, v in os.environ.items() if not k.startswith("VHIR_")}
    env.update(HOME=str(tmp_path), VHIR_EXAMINER="tester")
    payload = {"hook_event_name": "PostToolUse", "session_id": "s", "cwd": str(case)}
    payload.update(tool_use_id="t", tool_name="Bash", tool_response="ok")
    payload["tool_input"] = {"command": command}
    r = subprocess.run(
        ["bash", str(HOOKS / "forensic-audit.sh"), *args],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert r.returncode == 0, r.stderr
    entry = json.loads(
        (case / "audit" / "claude-code.jsonl").read_text().splitlines()[-1]
    )
    return entry.get("mcp_route"), entry.get("mcp_tool")


@pytest.mark.parametrize("line, tool", LINES)
def test_the_sidecar_marks_the_routed_command_wherever_it_runs(line, tool):
    found = _sidecar(_plain(line))
    assert (found["command"] if found else None) == tool, (line, found)


@pytest.mark.parametrize("line, tool", LINES)
def test_codex_and_claude_code_lines_carry_the_same_route(tmp_path, line, tool):
    codex = _hook(tmp_path / "codex", _plain(line), "--client", "codex")
    claude = _hook(tmp_path / "claude", _plain(line))
    catalog = "" if tool in NOT_IN_CATALOG else tool
    expected = ("sift-mcp run_command", catalog) if tool else (None, None)
    assert codex == claude == expected, (line, codex, claude)
