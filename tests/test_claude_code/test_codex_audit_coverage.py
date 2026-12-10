"""Which Codex calls reach the case audit. A call to an MCP server's tool runs
the audit hook after it completes, and its line names the server and the tool
with a sha256 of the arguments. The hooks run as codex/requirements.toml lists
them, by its matchers; values are synthetic."""

import hashlib
import json
import re

from .test_codex_audit import _case, _lines
from .test_codex_requested_line import _chain, _env, _of, _payload

AUDIT_ID = re.compile(r"hook-tester-[0-9]{8}-[0-9a-z]{26}")
ARGS = {"text": "hello"}


def _digest(args):
    """The arguments' sha256 over their canonical JSON (sorted keys, no spaces)."""
    text = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def test_an_mcp_call_is_recorded_with_its_server_tool_and_arguments_hash(tmp_path):
    case = _case(tmp_path)
    tool = "mcp__probe__echo"
    p = _payload("PostToolUse", case, "call_M", tool=tool, tool_response="hello")
    p["tool_input"] = ARGS
    runs = _chain("PostToolUse", tool, p, _env(tmp_path))
    assert runs and all(r.returncode == 0 for r in runs), runs
    (e,) = _of(_lines(case), "call_M")
    assert (e["client"], e["mcp_server"], e["tool"]) == ("codex", "probe", tool), e
    assert AUDIT_ID.fullmatch(e["audit_id"]), e
    assert e["args_sha256"] == _digest(ARGS), e
