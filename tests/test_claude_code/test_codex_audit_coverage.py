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


def _digests(args):
    """The arguments' sha256, in any of the usual JSON spellings."""
    forms = ({}, {"sort_keys": True}, {"sort_keys": True, "separators": (",", ":")})
    return {hashlib.sha256(json.dumps(args, **kw).encode()).hexdigest() for kw in forms}


def test_an_mcp_call_is_recorded_with_its_server_tool_and_arguments_hash(tmp_path):
    case = _case(tmp_path)
    tool = "mcp__probe__echo"
    p = _payload("PostToolUse", case, "call_M", tool=tool, tool_response="hello")
    p["tool_input"] = ARGS
    runs = _chain("PostToolUse", tool, p, _env(tmp_path))
    assert runs and all(r.returncode == 0 for r in runs), runs
    (e,) = _of(_lines(case), "call_M")
    assert (e["client"], e["server"]) == ("codex", "probe"), e
    assert e["tool"] in ("echo", tool) and AUDIT_ID.fullmatch(e["audit_id"]), e
    assert _digests(ARGS) & {v for v in e.values() if isinstance(v, str)}, e
