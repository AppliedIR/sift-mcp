"""A domain is read within a run of the characters a domain is written in.

The Domain pattern read over a whole paragraph is quadratic on a long dotted
run that never reaches a TLD ("a." * n + "invalid"): every start tries every
dot after it. save_report reads each paragraph twice, so a 32 KB one took
seconds and a 1 MB one would not finish. Read one run of [A-Za-z0-9.-] at a
time: a run of at most two DNS names (506 characters) is read whole, so it
gives the domains the whole text gave there; a longer run is not read, and
no part of it, since a part can be cut from a longer name and the check never
decides from part of a name. A report body holding one is refused, naming
the run's line and length; in a grounding source or the listing it names
nothing. The time is linear in the text. Every run up to 506 gives the
domains the whole text gave there in each shape here: in a URL, after a
backslash, defanged, before a sentence's period, in any letter case the
pattern reads. One reader serves both sides of grounding (body and sources)
and generate_report's listing. All values are synthetic (example.* domains,
and evil.com in the shapes the rows name).
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest
from report_mcp import server as rs
from report_mcp.server import _TEXT_ONLY, _extract_all_iocs, _text_iocs

from .test_report_grounded import _finding, _refused, _saved, make  # noqa: F401

DOMAIN = dict(rs._IOC_PATTERNS)["Domain"]
LONG = "x" * 250 + ".evil.example.com"  # one run of 267 characters
# The case vhir-cli's rows read too, byte for byte: the paired assembly gate
# compares the two files' sha256
FIXTURE = Path(__file__).parent.parent / "fixtures"
RUNS = json.loads((FIXTURE / "ioc_domain_runs_case.json").read_text())


def _domains(text: str) -> list[str]:
    return [v for lb, v in _text_iocs(text) if lb == "Domain"]


def _whole(text: str) -> list[str]:
    """The Domain pattern over the whole text, as it read before."""
    return [v.lower() for v in re.findall(DOMAIN, rs.refang(text))]


# --- a run of at most 506 characters is read whole ---------------------------


def test_a_run_of_up_to_506_characters_reads_as_the_whole_text_did():
    """At most two DNS names long, it is read whole: each value is the one
    the whole text gave."""
    assert _domains(f"seen {LONG} today") == [LONG]
    assert _domains(LONG) == [LONG]
    name = "a" * 236 + ".evil.example.com"  # 253 characters, the DNS limit
    assert len(name) == 253
    assert _domains(f"seen {name} today") == [name]
    assert _domains(f"seen a{name} today") == ["a" + name]  # a run of 254
    assert _domains(f"seen {'a.' * 127} today") == []  # 254, no TLD in it
    run = "a." * 200 + "evil.example.com"  # 416
    assert _domains(run) == [run]


# A domain lying across where the trailing 253 of a run of 254 to 506 start,
# or where its leading 253 end: two shapes (a fragment beside the domain, or
# in place of it), the cut after a dot or a dash, and the mirror at the head
ACROSS = "sub.domain.evil.com"
DOTTED = "sub.evil.com.example.org"
CUT = [
    ("ran " + ACROSS + "-" * 240 + " ok", [ACROSS]),
    ("x" * 100 + ".evil.com" + "-" * 200, ["x" * 100 + ".evil.com"]),
    (ACROSS + "-" * 237, [ACROSS]),
    ("sub-domain.evil.com" + "-" * 238, ["sub-domain.evil.com"]),
    ("-" * 241 + "sub.evil.comxyz" + "-" * 100, []),
    ("-" * 241 + DOTTED + "-" * 100, [DOTTED]),
    ("-" * 241 + "sub.evil.com-x.net" + "-" * 100, ["sub.evil.com-x.net"]),
]


@pytest.mark.parametrize(("text", "want"), CUT)
def test_a_domain_across_an_edge_of_a_run_up_to_506_reads_as_the_whole_text(text, want):
    assert 254 <= len(re.search(r"[A-Za-z0-9.-]{254,}", text)[0]) <= 506
    assert _domains(text) == want == _whole(text)


@pytest.mark.parametrize(("n", "want"), [(505, [ACROSS]), (506, [ACROSS]), (507, [])])
def test_a_domain_across_both_edges_is_read_up_to_506_only(n, want):
    """At 507 the run is not read, and no part of it."""
    text = "-" * 240 + ACROSS + "-" * (n - 240 - len(ACROSS))
    assert len(text) == n
    assert _domains(text) == want


# --- a longer run is not read, and no part of it ----------------------------
# Each shape the rows name past 506, where a piece of the run once gave a
# domain the whole text gives (a match at either end, wholly within 253 of
# one), or a part of a longer name cut at a piece's inner edge (the part at a
# "." or "-", a shorter name at a cut between two letters): none is given
PAST = [
    ("-" * 300 + "evil.example.com" + "-" * 300, ["evil.example.com"]),
    ("-" * 420 + "evil.example.com" + "-" * 200, ["evil.example.com"]),  # 420-436 only
    ("a." * 300 + "evil.example.com", ["a." * 300 + "evil.example.com"]),
    ("-" * 241 + "sub.evil.comxyz" + "-" * 300, []),
    ("-" * 300 + "evil.com" + "-" * 245, ["evil.com"]),
    ("-" * 245 + "evil.com" + "-" * 300, ["evil.com"]),
    ("-" * 300 + ACROSS + "-" * 237, [ACROSS]),
    ("-" * 241 + DOTTED + "-" * 300, [DOTTED]),
    ("-" * 300 + ACROSS + "-" * 240, [ACROSS]),
    (
        "-" * 60 + "evil.com." + "a" * 190 + ".net" + "-" * 300,
        ["evil.com." + "a" * 190 + ".net"],
    ),
    ("evil.com." + "a" * 241 + ".cc" + "x" * 300, ["evil.com"]),
    ("_" + "a" * 300 + "-evil.com" + "-" * 200, ["-evil.com"]),
    ("-" * 600 + "evil.com", ["evil.com"]),
    ("." * 600 + "evil.com", ["evil.com"]),
    ("a" * 600 + "..evil.com", ["evil.com"]),
    ("evil.com" + "-" * 600, ["evil.com"]),
]


@pytest.mark.parametrize(("text", "whole"), PAST)
def test_a_run_over_506_characters_gives_no_domain_nor_part_of_one(text, whole):
    """`whole` is what the whole text gives: the run gives none of it."""
    assert len(re.search(r"[A-Za-z0-9.-]{507,}", text)[0]) > 506
    assert _whole(text) == whole
    assert _domains(text) == []
    assert _domains(f"seen {text} today") == []


# The shapes the rows name, and the mirror: a domain glued to a run of 254 to
# 506, read whole
GLUED = [
    "-" * 254 + "evil.com",
    "." * 254 + "evil.com",
    "a" * 300 + "..evil.com",
    "evil.com" + "-" * 254,
]


@pytest.mark.parametrize("text", GLUED)
def test_a_domain_glued_to_either_end_of_a_run_up_to_506_is_read(text):
    assert _domains(text) == ["evil.com"]
    assert _domains(f"seen {text} today") == ["evil.com"]


def test_a_domain_in_a_long_token_of_other_characters_is_still_read():
    """The limit is on a run, not on a space-delimited token: a URL with a long
    query, a path with a long segment, a domain after long base64."""
    query = "https://evil.example.com/p?q=" + "A" * 5000 + "&r=" + "b" * 400
    assert _domains(query) == ["evil.example.com"]
    path = "y" * 400 + "/evil.example.org/" + "z" * 400
    assert _domains(path) == ["evil.example.org"]
    assert _domains("QUJD+" * 300 + "=evil.example.net") == ["evil.example.net"]


# --- every other run reads as the whole text did -----------------------------

SHAPES = [
    "http://evil.example.com/a",
    "hxxps://evil[.]example[.]com/a?b=c",
    "C:\\Users\\x\\evil.example.com",
    "\\\\evil.example.com\\share",
    "seen evil.example.com.",
    "seen evil.example.com...",
    "Evil.Example.Com and EVIL.EXAMPLE.COM and evil.EXAMPLE.com",
    "evil[.]example[.]org, evil[[.]]example.net; evil(.)example.io",
    "user@mail.example.ru",
    "x_evil.example.com and -evil.example.com and caf\u00e9.example.com",
    "evil.example.comx and evil.example.com-x and evil.example.com_x",
    "a.b.c.d.example.cn:8443/x",
    "evil.example.com/evil2.example.com\\evil3.example.biz",
    "",
    "no domain here.",
    "1.2.3.4 and 10.0.0.1.example.top",
]


@pytest.mark.parametrize("text", SHAPES)
def test_each_shape_reads_the_domains_the_whole_text_read(text):
    assert _domains(text) == _whole(text)


@pytest.mark.parametrize("text", SHAPES)
def test_each_shape_reads_alike_in_a_long_paragraph(text):
    """Long runs around the shape change nothing in it."""
    pad = "a." * 300
    assert _domains(f"{pad} {text} {pad}") == _whole(text)


# --- the time is linear ------------------------------------------------------


@pytest.mark.timeout(60)
def test_a_1_mb_dotted_run_with_no_tld_reads_within_a_second():
    text = "a." * 500_000 + "invalid"
    start = time.perf_counter()
    found = _text_iocs(text)
    took = time.perf_counter() - start
    print(f"_text_iocs on {len(text)} characters: {took:.3f} s")
    assert [v for lb, v in found if lb == "Domain"] == []
    assert took < 1.0, took


@pytest.mark.timeout(60)
def test_1_mb_of_253_character_dotted_runs_reads_within_10_s():
    """Every run is read whole, each a DNS name's length with no TLD."""
    run = "a." * 126 + "a"  # 253 characters
    text = " ".join([run] * (1_000_000 // 254 + 1))
    start = time.perf_counter()
    found = _text_iocs(text)
    took = time.perf_counter() - start
    print(f"_text_iocs on {len(text)} characters of 253-character runs: {took:.3f} s")
    assert [v for lb, v in found if lb == "Domain"] == []
    assert took < 10.0, took


@pytest.mark.timeout(60)
def test_1_mb_of_506_character_dotted_runs_reads_within_10_s():
    """The most work per character: every run is read whole, and each is the
    longest a dotted run with no TLD can be and still be read whole."""
    run = "a." * 253  # 506 characters
    text = " ".join([run] * (1_000_000 // 507 + 1))
    start = time.perf_counter()
    found = _text_iocs(text)
    took = time.perf_counter() - start
    print(f"_text_iocs on {len(text)} characters of 506-character runs: {took:.3f} s")
    assert [v for lb, v in found if lb == "Domain"] == []
    assert took < 10.0, took


@pytest.mark.timeout(60)
def test_a_1_mb_dotted_paragraph_is_refused_within_10_s(make, record_property):  # noqa: F811
    """save_report reads each paragraph twice (as written and refanged), on
    both sides of grounding: a 1 MB one with no TLD is one run, refused well
    within 10 s, naming its line and length."""
    rs_, case, tool = make(findings=[_finding("F-tester-001", observation="Ran it.")])
    para = "a." * 500_000 + "invalid"
    start = time.perf_counter()
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001 ran.\n\n{para}\n", profile="full"
    )
    took = time.perf_counter() - start
    record_property("save_report_seconds", round(took, 3))
    print(f"save_report with a {len(para)}-character paragraph: {took:.3f} s")
    _refused(got, case, [f"line 5: a run of {len(para)} characters"])
    assert took < 10.0, took


# --- one reader on both sides, and in the listing ----------------------------


def test_a_domain_in_a_long_url_grounds_on_a_finding_naming_it(make):  # noqa: F811
    url = "https://evil.example.com/p?q=" + "A" * 400
    fetched = _finding("F-tester-001", observation=f"Fetched {url}.")
    rs_, case, tool = make(findings=[fetched])
    got = tool["save_report"](
        filename="r.md",
        content="# R\n\nF-tester-001: the host fetched from evil.example.com.\n",
        profile="full",
    )
    _saved(got, case)


def test_a_domain_no_record_names_is_refused_beside_a_long_run(make):  # noqa: F811
    rs_, case, tool = make(findings=[_finding("F-tester-001", observation="Ran it.")])
    got = tool["save_report"](
        filename="r.md",
        content=f"# R\n\nF-tester-001 ran. {'a.' * 300} then evil.example.com.\n",
        profile="full",
    )
    _refused(got, case, ["evil.example.com"])


def test_a_domain_glued_to_a_long_run_no_record_names_is_refused(make):  # noqa: F811
    rs_, case, tool = make(findings=[_finding("F-tester-001", observation="Ran it.")])
    got = tool["save_report"](
        filename="r.md",
        content=f"# R\n\nF-tester-001 ran {'-' * 300}evil.example.com.\n",
        profile="full",
    )
    _refused(got, case, ["evil.example.com"])


def test_a_long_run_is_read_alike_on_both_sides(make):  # noqa: F811
    """The body names what a finding holding the same run names."""
    rs_, case, tool = make(
        findings=[_finding("F-tester-001", observation=f"Ran {LONG}.")]
    )
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001 ran {LONG}.\n", profile="full"
    )
    _saved(got, case)


# --- a run past 506 is never read in part ------------------------------------
# A report body holding one is refused, naming the run's line and length; one
# in a grounding source grounds nothing


def _ran(make, observation="Ran it."):  # noqa: F811
    return make(findings=[_finding("F-tester-001", observation=observation)])


@pytest.mark.parametrize(
    ("run", "n"),
    [
        ("-" * 300 + "evil.example.com" + "-" * 300, 616),
        ("-" * 300 + "evil[.]example[.]com" + "-" * 300, 616),  # read refanged
        ("a." * 253 + "a", 507),
    ],
)
def test_a_report_with_a_run_past_506_is_refused_naming_its_line(make, run, n):  # noqa: F811
    rs_, case, tool = _ran(make)
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001 ran.\n{run}\n", profile="full"
    )
    _refused(got, case, [f"line 4: a run of {n} characters"])


# A bracketed mark only record_finding's refang takes out of its brackets: as
# written the run is shorter (or two runs), refanged it is one run, joined
@pytest.mark.parametrize(
    ("run", "n"),
    [
        ("a[-]" + "b" * 600, 602),
        ("x" * 600 + "[-]" + "y" * 600, 1201),
    ],
)
def test_a_run_a_mark_joins_is_refused_once_as_refanged(make, run, n):  # noqa: F811
    """The body is read as written and refanged: each run is refused once, as
    the refanged reading holds it, not again as the reading as written cut it."""
    rs_, case, tool = _ran(make)
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001 ran.\n{run}\n", profile="full"
    )
    error = _refused(got, case, [f"line 4: a run of {n} characters"])
    assert error.count("a run of") == 1, error


# A run already too long as written, with a defang mark inside it: one only
# record_finding's refang takes out (the run joins what follows it), and one
# both readings refang alike
@pytest.mark.parametrize(
    ("run", "n"),
    [
        ("b" * 600 + "[-]" + "c" * 10, 611),
        ("-" * 300 + "evil[.]example[.]com" + "-" * 300, 616),
    ],
)
def test_a_run_too_long_as_written_with_a_mark_in_it_is_refused_once(make, run, n):  # noqa: F811
    rs_, case, tool = _ran(make)
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001 ran.\n{run}\n", profile="full"
    )
    error = _refused(got, case, [f"line 4: a run of {n} characters"])
    assert error.count("a run of") == 1, error


def test_two_runs_past_506_in_one_paragraph_are_each_refused(make):  # noqa: F811
    """Each run of a paragraph is named, on its own line, not only the first."""
    rs_, case, tool = _ran(make)
    runs = "-" * 600 + "\n" + "x" * 510  # one paragraph: no blank line between
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001 ran.\n{runs}\n", profile="full"
    )
    error = _refused(
        got,
        case,
        ["line 4: a run of 600 characters", "line 5: a run of 510 characters"],
    )
    assert error.count("a run of") == 2, error


def test_a_run_past_506_grounds_no_part_of_it_on_an_approved_name(make):  # noqa: F811
    """The head piece of the run once gave sub.evil.com, which the record
    holds: the run is refused, not grounded on the part of it a piece held."""
    rs_, case, tool = _ran(make, observation="Resolved sub.evil.com.")
    run = "-" * 241 + DOTTED + "-" * 300
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001 resolved {run}\n", profile="full"
    )
    _refused(got, case, ["line 3: a run of 565 characters"])


@pytest.mark.parametrize(
    ("held", "named"),
    [
        ("-" * 600 + "evil.example.com", "evil.example.com"),
        ("-" * 241 + DOTTED + "-" * 300, "sub.evil.com"),
    ],
)
def test_a_run_past_506_in_an_approved_record_grounds_nothing(make, held, named):  # noqa: F811
    rs_, case, tool = _ran(make, observation=f"Ran {held}.")
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001 named {named}.\n", profile="full"
    )
    _refused(got, case, [f"{named}: not in an approved record"])


def test_a_run_of_506_is_read_whole_and_saves(make):  # noqa: F811
    run = "-" * 245 + "evil.example.com" + "-" * 245
    assert len(run) == 506
    rs_, case, tool = _ran(make, observation=f"Ran {run} today.")
    got = tool["save_report"](
        filename="r.md", content=f"# R\n\nF-tester-001 ran {run}\n", profile="full"
    )
    _saved(got, case)


def test_the_listing_reads_domains_as_grounding_does():
    url = "https://evil.example.com/p?q=" + "A" * 400
    findings = [_finding("F-tester-001", observation=f"Fetched {url} and {LONG}.")]
    got = _extract_all_iocs(findings, [])
    values = [e["value"] for e in got.get(_TEXT_ONLY, [])]
    assert values == ["evil.example.com", LONG]  # the run LONG + "." is read whole


def test_the_shared_case_is_listed_as_vhir_lists_it():
    got = _extract_all_iocs(RUNS["findings"], RUNS["records"])
    assert {lb: [e["value"] for e in v] for lb, v in got.items()} == RUNS["list"]
    assert list(got) == list(RUNS["list"])
