"""save_report, called through the server's call_tool with HOME isolated (no
active case resolves), saves the caller's text with every network IOC the
case records defanged and every other value live: the same rows vhir-cli's
tests state for `vhir report --save`. "The saved body" is every byte the save
writes, PROVENANCE included; each row first asserts that its value is in it,
live or defanged, then asserts which. A refusal fails the row.

The three routes put the IOC in a finding's `iocs` list ({"value", "type"}),
in its {type: [values]} form, or in an IOC record in iocs.json."""

from __future__ import annotations

import asyncio
import json
import re

import pytest
import yaml
from vhir_cli import defang, ioc_types
from vhir_signing import sign_approved

F, F2, IOC, IOC2 = "F-tester-001", "F-tester-002", "IOC-tester-001", "IOC-tester-002"
DOM, IP, URL = "evil.example.com", "10.1.2.3", "http://bad.example.com/x.php"
TABLE = {"domain-name": DOM, "ipv4-addr": IP, "url": URL}
ROUTES = ("list", "dict", "record")


def fanged(v: str) -> str:
    """`v` as a saved report defangs it: hxxp for a scheme, [.] for each dot of
    the host (a URL's path is kept)."""
    m = re.fullmatch(r"(?i)(https?)://([^/\s:?#]+)(\S*)", v)
    if m:
        return f"hxxp{m.group(1)[4:]}://{m.group(2).replace('.', '[.]')}{m.group(3)}"
    return v.replace(".", "[.]")


def _record(t, v, status="DRAFT", rid=IOC) -> dict:
    r = {"id": rid, "value": v, "type": t, "category": "network", "description": "",
         "status": status, "source_findings": [], "manually_reviewed": False,
         "tags": [], "mitre_techniques": []}  # fmt: skip
    if status == "APPROVED":
        r.update(source_findings=[F], manually_reviewed=True)
    return r


def _route(route, t, v) -> tuple:
    """The finding's `iocs` and the case's IOC records for one route."""
    if route == "list":
        return [{"value": v, "type": t}], []
    if route == "dict":
        return {str(t): [v]}, []
    return [], [_record(t, v)]


def _grounds(text) -> dict:
    """An approved timeline event whose description is `text`. A full report
    is saved only when an approved record holds each value it names; a row
    that saves a DRAFT finding's or record's value opts in (grounds=True), and
    the finding and records under test keep their status: defanging reads
    findings.json and iocs.json, not the timeline."""
    return {"id": "T-tester-900", "status": "APPROVED", "description": text,
            "timestamp": "2026-10-08T09:00:00+00:00"}  # fmt: skip


def _finding(fid, obs, iocs, status="DRAFT", title="Beacon") -> dict:
    return {"id": fid, "title": title, "observation": obs, "interpretation": "i",
            "confidence": "HIGH", "status": status, "iocs": iocs}  # fmt: skip


@pytest.fixture
def rs(tmp_path, monkeypatch):
    import report_mcp.server as rs

    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    monkeypatch.setattr(rs, "_ACTIVE_CASE_FILE", tmp_path / "no-active-case")
    return rs


def _save(rs, root, monkeypatch, findings, records, content, *, grounds=False) -> str:
    """The saved body of save_report on a case holding `findings` and
    `records`, called through call_tool. `grounds`: the case also holds an
    approved event whose description is the content (_grounds)."""
    case = root / "INC-NET"
    case.mkdir(parents=True)
    (case / "reports").mkdir()
    # one ledger chain per save: a row that saves twice signs two cases
    case_id = f"INC-NET-{root.name}"
    (case / "CASE.yaml").write_text(yaml.dump({"case_id": case_id, "name": "Net"}))
    (case / "findings.json").write_text(json.dumps(findings))
    (case / "iocs.json").write_text(json.dumps(records))
    (case / "timeline.json").write_text(
        json.dumps([_grounds(content)] if grounds else [])
    )
    if grounds or any(i.get("status") == "APPROVED" for i in [*findings, *records]):
        sign_approved(case)
    monkeypatch.setenv("VHIR_CASE_DIR", str(case))
    assert not rs._ACTIVE_CASE_FILE.exists(), "an active case resolves"
    reply = asyncio.run(
        rs.create_server().call_tool(
            "save_report", {"filename": "r.md", "content": content}
        )
    )
    saved = case / "reports" / "r.md"
    assert saved.exists(), f"the report wasn't saved: {reply}"
    return saved.read_text()


def _saved(rs, root, monkeypatch, obs, iocs, records, *, grounds=False) -> str:
    content = f"# Report\n\n{obs}\n"
    findings = [_finding(F, obs, iocs)]
    return _save(rs, root, monkeypatch, findings, records, content, grounds=grounds)


def _defanged(body, v):
    assert v in body or fanged(v) in body, f"{v} isn't in the saved report"
    assert v not in body, f"{v} is live in the saved report"


def _live(body, v):
    assert v in body, f"{v} isn't live in the saved report"
    assert fanged(v) not in body, f"{v} is defanged in the saved report"


# -- every table spelling of a network type --------------------------------------

SPELLINGS = [(cid, s) for cid in TABLE for s in (cid, *ioc_types.IDS[cid][2].split())]
VARIANTS = {
    "as-written": lambda s: s,
    "upper": str.upper,
    "underscore": lambda s: s.replace("-", "_"),
    "space": lambda s: s.replace("-", " "),
    "padded": lambda s: f"  {s} ",
}


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("variant", list(VARIANTS))
@pytest.mark.parametrize("cid,spelling", SPELLINGS, ids="-".join)
def test_every_table_spelling_is_defanged(
    rs, tmp_path, monkeypatch, cid, spelling, variant, route
):
    v = TABLE[cid]
    iocs, recs = _route(route, VARIANTS[variant](spelling), v)
    _defanged(
        _saved(rs, tmp_path, monkeypatch, f"Seen: {v} .", iocs, recs, grounds=True), v
    )


# -- the type rule and the selector are vhir-cli's, looked up through its defang ----

OBS_PORT = "Seen 10.1.2.3 first, then 10.1.2.3:443."
BARE = re.compile(r"(?<![\d.])10\.1\.2\.3(?![\d]|\.\d)")  # a whole 10.1.2.3
FLIPS = {
    # name: (attribute, patch, type, value, observation)
    "type-rule-false": ("_network_type", lambda t: False, "domain-name", DOM, None),
    "type-rule-true": ("_network_type", lambda t: True, "hostname", "ws01.corp.example", None),
    "selector-none": ("select_network_ioc", lambda v, t=None, *, network=...: None,
                      "domain-name", DOM, None),
    "selector-identity": ("select_network_ioc", lambda v, t=None, *, network=...: v,
                          "ipv4-addr", "10.1.2.3:443", OBS_PORT),
}  # fmt: skip


def _flip_outcome(body, v, obs):
    if obs == OBS_PORT:  # the bare address the selector picks
        held = bool(BARE.search(body)) or fanged(IP) in body
        assert held, f"{IP} isn't in the saved report"
        return "live" if BARE.search(body) else "defanged"
    assert v in body or fanged(v) in body, f"{v} isn't in the saved report"
    return "live" if v in body else "defanged"


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("name", list(FLIPS))
def test_patching_the_owner_flips_every_route(rs, tmp_path, monkeypatch, name, route):
    attr, patch, t, v, obs = FLIPS[name]
    obs = obs or f"Seen: {v} ."
    iocs, recs = _route(route, t, v)
    before = _saved(rs, tmp_path / "a", monkeypatch, obs, iocs, recs, grounds=True)
    with monkeypatch.context() as m:
        m.setattr(defang, attr, patch)
        after = _saved(rs, tmp_path / "b", monkeypatch, obs, iocs, recs, grounds=True)
    got = (_flip_outcome(before, v, obs), _flip_outcome(after, v, obs))
    want = ("live", "defanged") if name == "type-rule-true" else ("defanged", "live")
    assert got == want, f"{name} on {route}: {got}"


# -- what stays live, and the free-text and url:path types --------------------------

NEGATIVES = (("file:name", "a.ps1"), ("named-pipe", "svc.pipe.example"),
             ("hostname", "ws01.corp.example"))  # fmt: skip


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("t,v", NEGATIVES)
def test_a_non_network_type_stays_live(rs, tmp_path, monkeypatch, t, v, route):
    iocs, recs = _route(route, t, v)
    _live(
        _saved(rs, tmp_path, monkeypatch, f"Seen: {v} .", iocs, recs, grounds=True), v
    )


# (value, its own type, the network key another finding or record holds it under)
COLLATERAL = (("a.ps1", "file:name", "urls"), ("svc.pipe.example", "named-pipe", "urls"),
              ("ws01.corp.example", "hostname", "domain"), ("svc.backup", "user-account", "url"),
              ("rundll32.exe", "process:command-line", "domain"))  # fmt: skip


@pytest.mark.parametrize("status", ["DRAFT", "APPROVED"])
@pytest.mark.parametrize("form", ROUTES)
@pytest.mark.parametrize("v,own,key", COLLATERAL)
def test_a_value_typed_non_network_stays_live_under_a_network_key(
    rs, tmp_path, monkeypatch, v, own, key, form, status
):
    """An approved finding names `v` with its own type (title, text, iocs); a
    second finding or record, DRAFT or APPROVED, types the same string with
    that type under a network key. `v` stays live everywhere in the save,
    PROVENANCE included."""
    carrier = _finding(F2, f"ran {v} on the host", [{"value": v, "type": own}],
                       status="APPROVED", title=f"Saw {v}")  # fmt: skip
    inner = [{"value": v, "type": own}]
    iocs, recs = {"dict": ({key: inner}, []), "list": ([{key: inner}], []),
                  "record": ([], [_record(key, inner, status, IOC2)])}[form]  # fmt: skip
    second = _finding(F, "beacons to c2.example.net", iocs, status=status)
    content = f"# Report\n\nSaw {v} on the host.\n"
    body = _save(rs, tmp_path, monkeypatch, [second, carrier], recs, content)
    assert f"Saw {v}" in body.split("PROVENANCE")[-1], "the carrier isn't in PROVENANCE"
    _live(body, v)


POSITIVES = [("c2-domain", DOM), ("malicious-url", URL), ("IPv4-of-C2", IP)]
POSITIVES += [
    (s, "index.php") for s in ("url:path", *ioc_types.IDS["url:path"][2].split())
]


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("t,v", POSITIVES)
def test_a_free_text_network_type_and_every_url_path_spelling_are_defanged(
    rs, tmp_path, monkeypatch, t, v, route
):
    iocs, recs = _route(route, t, v)
    _defanged(
        _saved(rs, tmp_path, monkeypatch, f"Seen: {v} .", iocs, recs, grounds=True), v
    )


@pytest.mark.parametrize("route", ROUTES)
def test_ipv4_of_c2_with_a_port_is_kept_live(rs, tmp_path, monkeypatch, route):
    v = "10.1.2.3:443"
    iocs, recs = _route(route, "IPv4-of-C2", v)
    body = _saved(rs, tmp_path, monkeypatch, f"Seen: {v} .", iocs, recs, grounds=True)
    assert v in body, "the address isn't live in the saved report"
    assert fanged(IP) not in body, "the address is defanged in the saved report"


# -- a URL or an IPv4 address, whatever type it folds to ---------------------------

ADDR, LINK = "10.9.8.7", "http://evil.example.com/x"
# (type, value): a URL- or IPv4-shaped value under a type that folds to a
# non-network table id, and a range under one
SHAPED = (("hostname", ADDR), ("hostname", LINK), ("user-account", ADDR),
          ("file:path", LINK), ("process:command-line", LINK), ("file:name", ADDR),
          ("hostname", "10.9.8.0/24"))  # fmt: skip
NAMED = (("hostname", "ws01.corp.example"), ("user-account", "svc.backup"),
         ("file:name", "a.ps1"), ("process:command-line", "rundll32.exe"),
         ("named-pipe", "svc.pipe.example"))  # fmt: skip


def _under_key(route, t, v) -> tuple:
    """`v` typed `t`, held under a network key on one route."""
    inner = [{"value": v, "type": t}]
    return {"dict": ({"domain": inner}, []), "list": ([{"url": inner}], []),
            "record": ([], [_record("url", inner)])}[route]  # fmt: skip


@pytest.mark.parametrize("route", ROUTES)
def test_an_ipv4_typed_address_is_defanged(rs, tmp_path, monkeypatch, route):
    iocs, recs = _route(route, "ipv4-addr", ADDR)
    body = _saved(
        rs, tmp_path, monkeypatch, f"Seen: {ADDR} .", iocs, recs, grounds=True
    )
    _defanged(body, ADDR)


@pytest.mark.parametrize("held", ["own", "under-key"])
@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("t,v", SHAPED)
def test_a_url_or_ipv4_value_is_defanged_whatever_its_type(
    rs, tmp_path, monkeypatch, t, v, route, held
):
    iocs, recs = (_route if held == "own" else _under_key)(route, t, v)
    _defanged(
        _saved(rs, tmp_path, monkeypatch, f"Seen: {v} .", iocs, recs, grounds=True), v
    )


@pytest.mark.parametrize("held", ["own", "under-key"])
@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("t,v", SHAPED)
def test_a_url_or_ipv4_value_under_an_approved_finding_is_defanged(
    rs, tmp_path, monkeypatch, t, v, route, held
):
    """The cells above with the finding approved (and, on the record route, its
    record approved), signed as a case is: the finding reaches PROVENANCE, and
    the value is in the saved body, defanged."""
    iocs, recs = (_route if held == "own" else _under_key)(route, t, v)
    recs = [_record(r["type"], r["value"], status="APPROVED") for r in recs]
    obs = f"Seen: {v} ."
    finding = _finding(F, obs, iocs, status="APPROVED")
    body = _save(rs, tmp_path, monkeypatch, [finding], recs, f"# Report\n\n{obs}\n")
    assert f"[{F}] Beacon" in body.split("PROVENANCE")[-1], "not in PROVENANCE"
    _defanged(body, v)


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("t,name", NAMED)
def test_a_name_stays_live_beside_an_address_of_its_type(
    rs, tmp_path, monkeypatch, t, name, route
):
    """A name and an IPv4 address under the same non-network type, in one
    case: the address is defanged and the name stays live."""
    iocs = {"list": [{"value": name, "type": t}, {"value": ADDR, "type": t}],
            "dict": {t: [name, ADDR]}, "record": []}[route]  # fmt: skip
    recs = [_record(t, name), _record(t, ADDR, rid=IOC2)] if route == "record" else []
    obs = f"Seen: {name} and {ADDR} ."
    body = _saved(rs, tmp_path, monkeypatch, obs, iocs, recs, grounds=True)
    _live(body, name)
    _defanged(body, ADDR)


# -- nesting and records ---------------------------------------------------------

SHAPES = {
    "N0": ({"c2": [{"value": "n0.example.com", "type": "domain-name"}]}, ["n0.example.com"]),
    "N1": ([{"value": ["n1a.example.com", "n1b.example.com"], "type": "domain-name"}],
           ["n1a.example.com", "n1b.example.com"]),
    "N2": ({"domain": [["n2.example.com"]]}, ["n2.example.com"]),
    "N3": ({"domain-name": {"value": "n3.example.com"}}, ["n3.example.com"]),
    "N4": ([[{"value": "n4.example.com", "type": "domain-name"}]], ["n4.example.com"]),
    "N5": ([{"value": {"value": "n5.example.com", "type": "domain-name"}, "type": "c2"}],
           ["n5.example.com"]),
    "S1": ({"type": "domain-name", "values": ["s1.example.com"]}, ["s1.example.com"]),
    "S2": ({"domain": [{"value": "s2.example.com", "type": ""}]}, ["s2.example.com"]),
    "S3": ({"domain": [{"value": "s3.example.com", "type": None}]}, ["s3.example.com"]),
    "S4": ({"domain": {"value": "s4.example.com", "type": "c2"}}, ["s4.example.com"]),
    "S4-list": ({"domain": [{"value": "s4l.example.com", "type": "c2"}]}, ["s4l.example.com"]),
    "S5": ([{"Value": "s5.example.com", "Type": "domain"}], ["s5.example.com"]),
}  # fmt: skip
N6 = {"id": IOC, "type": "domain-name", "value": ["n6.example.com"], "status": "DRAFT"}


def depth_of(node, target, depth=0):
    """The display's depth of `target` in `node`: one level per dict or list."""
    if isinstance(node, str):
        return depth if node == target else None
    items = node.values() if isinstance(node, dict) else node
    for item in items if isinstance(node, (dict, list)) else ():
        if (found := depth_of(item, target, depth + 1)) is not None:
            return found
    return None


def nested(node, values, k):
    """`node` with each of `values` put k lists deeper (a `type` is left alone)."""
    if isinstance(node, str):
        for _ in range(k if node in values else 0):
            node = [node]
        return node
    if isinstance(node, dict):
        return {
            key: v if key == "type" else nested(v, values, k) for key, v in node.items()
        }
    if isinstance(node, list):
        return [nested(v, values, k) for v in node]
    return node


def _nesting_cells():
    for tag, (field, values) in SHAPES.items():
        own = depth_of(field, values[0])
        native = "dict" if isinstance(field, dict) else "list"
        other = "list" if native == "dict" else "dict"
        for depth in range(max(2, own), 10):
            yield tag, native, depth
            if depth - 1 >= own:
                yield tag, other, depth
    own = depth_of(N6["value"], "n6.example.com")  # a record counts from its value
    for depth in range(max(2, own), 10):
        yield "N6", "record", depth


def _nesting_case(tag, route, depth):
    """The finding's `iocs`, the records and the values for one cell."""
    if tag == "N6":
        k = depth - depth_of(N6["value"], "n6.example.com")
        rec = dict(N6, value=nested(N6["value"], {"n6.example.com"}, k))
        assert depth_of(rec["value"], "n6.example.com") == depth
        return [], [rec], ["n6.example.com"]
    field, values = SHAPES[tag]
    native = "dict" if isinstance(field, dict) else "list"
    inner = nested(
        field, set(values), depth - depth_of(field, values[0]) - (route != native)
    )
    if route != native:  # the other finding route holds it one level deeper,
        # under a non-network key: the shape's own type decides
        inner = [inner] if route == "list" else {"file:name": inner}
    iocs = inner
    assert depth_of(iocs, values[0]) == depth
    return iocs, [], values


@pytest.mark.parametrize("tag,route,depth", list(_nesting_cells()), ids=str)
def test_a_nested_value_is_walked_to_the_display_limit(
    rs, tmp_path, monkeypatch, tag, route, depth
):
    """Depths 2-8 are saved with no live value. Depth 9 is past the limit: the
    save holds the value live in the caller's text only. The save never renders
    the iocs field, so no depth limit applies and the body holds no "..."."""
    iocs, recs, values = _nesting_case(tag, route, depth)
    obs = "Seen: " + ", ".join(values) + "."
    body = _saved(rs, tmp_path, monkeypatch, obs, iocs, recs, grounds=True)
    if depth <= 8:
        for v in values:
            _defanged(body, v)
        return
    for v in values:
        assert body.count(v) == 1, body.count(v)
    assert "..." not in body, body


@pytest.mark.parametrize("depth", [7, 8, 9])
def test_a_record_value_reaches_the_limit_a_finding_iocs_field_does(
    rs, tmp_path, monkeypatch, depth
):
    """The same nested value as a finding's `iocs` field and as an IOC record's
    `value` saves the caller's text the same way: defanged through depth 8,
    live at 9 on both."""
    v = f"x{depth}.example.com"
    value = [{"value": nested(v, {v}, depth - 2), "type": "domain-name"}]
    assert depth_of(value, v) == depth
    obs = f"Seen: {v}."
    lines = []
    for where, iocs, recs in (("finding", value, []),
                              ("record", [], [_record("domain-name", value)])):  # fmt: skip
        body = _saved(rs, tmp_path / where, monkeypatch, obs, iocs, recs, grounds=True)
        lines.append([s for s in body.splitlines() if "Seen: " in s])
    want = f"Seen: {v if depth == 9 else fanged(v)}."
    assert lines[0] == lines[1], lines
    assert lines[0] == [want], lines


OTHER = [{"value": DOM, "type": "other"}]
RECORDS = {
    "uri-url": ([], [_record("uri", "http://urirec.example.com/p")], "http://urirec.example.com/p"),
    "c2-ipv4": ([], [_record("c2", "10.9.8.7")], "10.9.8.7"),
    "other-dict": ({"url": OTHER}, [], DOM),
    "other-list": ([{"url": OTHER}], [], DOM),
    "other-record": ([], [_record("url", OTHER)], DOM),
}  # fmt: skip


@pytest.mark.parametrize("name", list(RECORDS))
def test_a_uri_or_c2_record_and_an_other_type_under_url_are_defanged(
    rs, tmp_path, monkeypatch, name
):
    iocs, recs, v = RECORDS[name]
    _defanged(
        _saved(rs, tmp_path, monkeypatch, f"Seen: {v}.", iocs, recs, grounds=True), v
    )


# -- an IPv4 address with a port --------------------------------------------------

PORT = "10.1.2.3:443"
ALIASES = ioc_types.IDS["ipv4-addr"][2].split()


def _port_cells():
    for t in ("ipv4-addr", *ALIASES, ""):
        for route in ROUTES:
            yield f"{route}-{t or 'empty'}", *_route(route, t, PORT), 0
    yield "untyped-value", [{"value": PORT}], [], 0
    yield "untyped-plain", [PORT], [], 0
    yield "untyped-record", [], [{"id": IOC, "value": PORT, "status": "DRAFT"}], 0
    yield "url-holding-ip-src", {"url": [{"value": PORT, "type": "ip-src"}]}, [], 0
    yield "domain-name-values-ipv4-addr", {"type": "domain-name", "values": [
        {"value": PORT, "type": "ipv4-addr"}]}, [], 0  # fmt: skip
    # kept as before: the bare address stays live (whole occurrences counted)
    for t in ("url", "domain-name", 5):
        for route in ROUTES:
            yield f"{route}-{t}", *_route(route, t, PORT), 2
    yield "dict-indicator", {"indicator": [PORT]}, [], 2
    yield "ipv4-holding-url", {"ipv4": [{"value": PORT, "type": "url"}]}, [], 2
    yield "ipv4-addr-values-hostname", {"type": "ipv4-addr", "values": [
        {"value": PORT, "type": "hostname"}]}, [], 2  # fmt: skip


@pytest.mark.parametrize("name,iocs,recs,live", list(_port_cells()), ids=str)
def test_an_ipv4_address_with_a_port(rs, tmp_path, monkeypatch, name, iocs, recs, live):
    """Typed ipv4-addr (any spelling), typed "", or untyped: no whole 10.1.2.3
    is live. Typed otherwise, the bare address is kept live, as before."""
    body = _saved(rs, tmp_path, monkeypatch, OBS_PORT, iocs, recs, grounds=True)
    assert PORT in body or fanged(IP) + ":443" in body, "the address isn't in the save"
    assert len(BARE.findall(body)) == live, BARE.findall(body)
    if live:
        assert fanged(IP) not in body
