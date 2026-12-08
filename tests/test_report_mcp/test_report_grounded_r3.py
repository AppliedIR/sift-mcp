"""Rule 3 counts only the verified view, so
an approved finding in a case that fails verification never unlocks a full
report. The refusal names the cause, not "no approved finding", and tells the
AI to tell the examiner. All values are synthetic."""

from __future__ import annotations

from .test_report_grounded import _finding, _refused, _saved, make  # noqa: F401

CAUSE = "the case record failed verification: only a `status` report can be saved"


def _failing_case(make):  # noqa: F811
    """An approved, signed finding; timeline.json spoiled after the signing,
    so the case fails verification and the view counts nothing."""
    rs, case, tool = make(findings=[_finding("F-tester-001")])
    (case / "timeline.json").write_text("{")
    return rs, case, tool


def test_a_case_that_fails_verification_saves_no_full_report(make):  # noqa: F811
    rs, case, tool = _failing_case(make)
    got = tool["save_report"](
        filename="r.md", content="# Report\n\nSee F-tester-001.\n", profile="full"
    )
    error = _refused(got, case, [CAUSE, "tell the examiner"])
    assert "the case has no approved finding" not in error, error


# A status report naming no record still saves on that case
def test_a_case_that_fails_verification_still_saves_a_status_report(make):  # noqa: F811
    rs, case, tool = _failing_case(make)
    got = tool["save_report"](
        filename="s.md", content="# Status\n\nWork continues.\n", profile="status"
    )
    _saved(got, case)
