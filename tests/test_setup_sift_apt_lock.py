"""setup-sift.sh waits for another package manager and says why an install failed.

A fresh or just-booted Ubuntu (a SIFT included) runs its own daily upgrade, which
holds dpkg's lock for minutes. Every package install waits a bounded time for that
lock (apt's own DPkg::Lock::Timeout) and, when it still fails, shows apt's reason
and counts as an install error. These run the installer's own lines with sudo and
apt-get stubbed and a PATH without bwrap or socat, never the installer; values are
synthetic.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest
from setup_sift_script import (
    SCRIPT,
    address_helpers,
    apt_helpers,
    fake_box,
    make_cert,
    top_level,
)

REPO = SCRIPT.parent
TEXT = SCRIPT.read_text()
LOCK_LINE = (
    "E: Could not get lock /var/lib/dpkg/lock-frontend. "
    "It is held by process 4566 (unattended-upgr)"
)
NOTICE = "waiting up to 10 min if another package manager is running"
PROLOGUE = "\n".join(
    [
        "set -euo pipefail",
        'info(){ echo "[INFO] $*"; }; ok(){ echo "[OK] $*"; }',
        'warn(){ echo "[WARN] $*"; }; err(){ echo "[ERROR] $*"; }',
        "INSTALL_ERRORS=0",
        "",
    ]
)
STUBS = {
    "sudo": '#!/bin/bash\necho "sudo $*" >> "$STATE/calls"\nexec "$@"\n',
    # apt says STUB_SAY's lines, as apt does (progress on stdout, errors on stderr),
    # and exits STUB_RC (names the installer doesn't use)
    "apt-get": (
        "#!/bin/bash\n"
        'echo "apt-get $*" >> "$STATE/calls"\n'
        'echo "Reading package lists..."\n'
        '[[ -n "${STUB_SAY:-}" ]] && printf "%b\\n" "$STUB_SAY" >&2\n'
        'exit "${STUB_RC:-0}"\n'
    ),
}
TOOLS = ["tail", "grep", "sed", "cat", "head", "tr"]


def _slice(start: str, end: str) -> str:
    """The installer's lines from start to end; "" if it has no start."""
    if start not in TEXT:
        return ""
    i = TEXT.index(start)
    return TEXT[i : TEXT.index(end, i)]


BWRAP_SOCAT = _slice("# bubblewrap + socat (kernel sandbox", "# openssl (required")
SANDBOX = _slice(
    "if command -v bwrap &>/dev/null; then\n    # Test what the sandbox",
    "\n# =====",
)
FAILED_SUMMARY = _slice(
    "# A package or a join code that didn't install", "\n# SIFT tools too old"
)


def _run(tmp_path: Path, body: str, rc: int = 0, say: str = "") -> tuple[int, list]:
    """body after the prologue and the apt block, with only the stubs and a few
    tools on PATH (no bwrap, no socat). Returns the rc and the output's lines."""
    bin_ = tmp_path / "bin"
    state = tmp_path / "state"
    for d in (bin_, state):
        d.mkdir(exist_ok=True)
    for name, text in STUBS.items():
        (bin_ / name).write_text(text)
        (bin_ / name).chmod(0o755)
    for t in TOOLS:
        if not (bin_ / t).exists():
            (bin_ / t).symlink_to(f"/usr/bin/{t}")
    p = subprocess.run(
        ["/bin/bash", "-c", PROLOGUE + apt_helpers() + body],
        env={
            "PATH": str(bin_),
            "HOME": str(tmp_path),
            "STATE": str(state),
            "STUB_RC": str(rc),
            "STUB_SAY": say,
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    return p.returncode, (p.stdout + p.stderr).splitlines()


def _calls(tmp_path: Path) -> list[str]:
    f = tmp_path / "state" / "calls"
    return f.read_text().splitlines() if f.exists() else []


def _apt_lines(n: int) -> str:
    return "\\n".join([f"W: line {i}" for i in range(1, n + 1)] + [LOCK_LINE])


# one place calls apt-get
CALL = re.compile(r"\bapt-get\b|\bapt\s+(-\S+\s+)*(install|update|upgrade)\b")
HINT = re.compile(r"^\s*(#|echo |warn |err |info |ok )")


def test_apt_install_is_the_installers_only_apt_call():
    calls = [ln for ln in TEXT.splitlines() if CALL.search(ln) and not HINT.match(ln)]
    assert len(calls) == 1, calls
    start = TEXT.index("apt_install() {")
    body = TEXT[start : TEXT.index("\n}\n", start)]
    assert calls[0] in body
    assert "DPkg::Lock::Timeout=$APT_LOCK_WAIT" in calls[0]


# one value, one notice
def test_apt_install_waits_up_to_600_s_and_says_so_once(tmp_path):
    assert top_level("APT_LOCK_WAIT").split()[0] == "APT_LOCK_WAIT=600"
    rc, lines = _run(tmp_path, 'apt_install socat; echo "rc=$?"')
    assert _calls(tmp_path) == [
        "sudo apt-get -o DPkg::Lock::Timeout=600 install -y socat",
        "apt-get -o DPkg::Lock::Timeout=600 install -y socat",
    ]
    assert [ln for ln in lines if NOTICE in ln] == [lines[0]]
    assert lines[0].startswith("[INFO] ")
    assert lines[1:] == ["rc=0"]  # a success stays quiet
    assert rc == 0


# a failure shows apt's last lines
def test_a_failed_apt_install_shows_apts_last_lines_and_its_reason(tmp_path):
    body = (
        'rc=0; apt_install socat || rc=$?; echo "rc=$rc"\n'
        'echo "reason=$(failure_reason "$APT_OUT")"\n'
    )
    rc, lines = _run(tmp_path, body, rc=100, say=_apt_lines(12))
    assert rc == 0
    assert "rc=100" in lines
    assert LOCK_LINE in lines and "W: line 12" in lines
    assert "W: line 1" not in lines and "W: line 7" not in lines
    assert f"reason={LOCK_LINE}" in lines


@pytest.mark.parametrize(
    "out, reason",
    [
        (f"x\n{LOCK_LINE}\nE: Unable to acquire the dpkg frontend lock\n", None),
        ("one\n\nError: Samba share setup failed: smbd restart failed\nFix it\n", None),
        ("one\nlast words\n\n", "last words"),
        # apt's stdout, buffered, lands after its stderr in a 2>&1 capture
        (
            f"{LOCK_LINE}\nE: Unable to acquire the dpkg frontend lock\n"
            "Reading package lists...\nBuilding dependency tree...\n",
            None,
        ),
    ],
    ids=[
        "apt's last E: line",
        "the step's Error: line",
        "the last line",
        "apt's E: line before more output",
    ],
)
def test_failure_reason_is_apts_error_else_the_steps_else_its_last_line(
    tmp_path, out, reason
):
    if reason is None:
        reason = [
            ln.removeprefix("Error: ")
            for ln in out.splitlines()
            if ln.startswith(("E: ", "Error: "))
        ][-1]
    (tmp_path / "out").write_text(out)
    rc, lines = _run(tmp_path, f'failure_reason "$(cat "{tmp_path}/out")"')
    assert (rc, lines) == (0, [reason])


def test_a_step_that_said_nothing_gives_the_callers_reason(tmp_path):
    rc, lines = _run(tmp_path, 'failure_reason "" "apt exited 100"')
    assert (rc, lines) == (0, ["apt exited 100"])


# bubblewrap and socat
def _bwrap_socat(tmp_path, rc, say=""):
    body = "\n".join(
        [
            "PLATFORM=Linux",
            *(top_level(f"{v}_FAILED") for v in ("BWRAP", "SOCAT", "JOIN", "WIN_JOIN")),
            BWRAP_SOCAT,
            FAILED_SUMMARY,
            'echo "errors=$INSTALL_ERRORS"',
        ]
    )
    return _run(tmp_path, body, rc=rc, say=say)


def test_bubblewrap_and_socat_that_wont_install_say_why_and_are_install_errors(
    tmp_path,
):
    rc, lines = _bwrap_socat(tmp_path, 100, say=_apt_lines(3))
    assert rc == 0, lines
    assert lines.count(LOCK_LINE) == 2  # apt's own lines, under each step
    errs = [ln for ln in lines if ln.startswith("[ERROR] ")]
    assert len(errs) == 2, lines
    assert "bubblewrap" in errs[0] and "(L9) is off" in errs[0]
    assert "socat" in errs[1]
    assert all(LOCK_LINE in e for e in errs)
    assert lines[-1] == "errors=2"
    assert len([c for c in _calls(tmp_path) if c.startswith("apt-get")]) == 2


def test_bubblewrap_and_socat_that_install_stay_quiet(tmp_path):
    rc, lines = _bwrap_socat(tmp_path, 0)
    assert rc == 0, lines
    assert "[OK] bubblewrap installed" in lines and "[OK] socat installed" in lines
    assert lines[-1] == "errors=0"
    assert not [ln for ln in lines if "Reading package lists" in ln]
    assert len([ln for ln in lines if NOTICE in ln]) == 2


EXIT = TEXT[TEXT.index("# Exit with error if smoke tests failed") :]


def test_on_macos_bubblewrap_and_socat_that_wont_install_are_warnings_only(tmp_path):
    # the installer lets macOS through with a warning: bubblewrap and socat that
    # don't install stay warnings there, as before, and the install exits 0
    body = "\n".join(
        [
            "PLATFORM=Darwin",
            *(top_level(f"{v}_FAILED") for v in ("BWRAP", "SOCAT", "JOIN", "WIN_JOIN")),
            BWRAP_SOCAT,
            FAILED_SUMMARY,
            'echo "errors=$INSTALL_ERRORS"',
            EXIT,
        ]
    )
    rc, lines = _run(tmp_path, body, rc=100, say=_apt_lines(3))
    assert not [ln for ln in lines if ln.startswith("[ERROR] ")], lines
    assert "errors=0" in lines, lines
    assert rc == 0, lines
    warns = [ln for ln in lines if ln.startswith("[WARN] Could not install")]
    assert len(warns) == 2 and "bubblewrap" in warns[0] and "socat" in warns[1], lines


def test_without_bwrap_the_sandbox_test_says_it_was_skipped_and_l9_is_off(tmp_path):
    body = 'ok(){ echo "[OK] $*"; }\n' + SANDBOX + "\n"
    rc, lines = _run(tmp_path, body)
    assert rc == 0, lines
    warns = [ln for ln in lines if ln.startswith("[WARN] ")]
    assert len(warns) == 1, lines
    assert "skipped" in warns[0] and "bubblewrap" in warns[0]
    assert "(L9) is off" in warns[0]


# a join code that wasn't made is named in the summary, with its reason
@pytest.mark.parametrize("which", ["JOIN", "WIN_JOIN"])
def test_a_join_code_that_wasnt_made_is_a_named_install_error(tmp_path, which):
    body = "\n".join(
        [
            "PLATFORM=Linux",
            *(top_level(f"{v}_FAILED") for v in ("BWRAP", "SOCAT", "JOIN", "WIN_JOIN")),
            f'{which}_FAILED="{LOCK_LINE}"',
            FAILED_SUMMARY,
            'echo "errors=$INSTALL_ERRORS"',
        ]
    )
    rc, lines = _run(tmp_path, body)
    assert rc == 0, lines
    errs = [ln for ln in lines if ln.startswith("[ERROR] ")]
    assert len(errs) == 1, lines
    assert "join code" in errs[0] and LOCK_LINE in errs[0]
    assert ("Windows" in errs[0]) == (which == "WIN_JOIN")
    assert "vhir setup join-code" in errs[0]
    assert lines[-1] == "errors=1"


# each join code's step shows one wait line on screen, made or not
WAIT_LINE = re.compile(r"wait(?:s|ing) up to \d+ min")
VHIR_STUB = (
    "#!/bin/bash\n"
    'n=$(cat "$STATE/joins" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$STATE/joins"\n'
    'echo "Installing samba: waiting up to 10 min if another package manager'
    ' is running..." >&2\n'
    "if [[ $n == 1 ]]; then made=$CLIENT; else made=$WIN; fi\n"
    'if [[ $made == yes ]]; then echo "Join code: ABCD-EFGH (expires in 2 hours)"; exit 0; fi\n'
    'echo "$LOCK" >&2\n'
    'echo "Error: Samba share setup failed: Failed to install samba" >&2\n'
    "exit 1\n"
)


@pytest.mark.parametrize(
    "step, made",
    [("client", "yes"), ("client", "no"), ("windows", "yes"), ("windows", "no")],
)
def test_each_join_code_step_shows_one_wait_line(tmp_path, step, made):
    (tmp_path / ".vhir").mkdir()
    (tmp_path / ".vhir" / "network.yaml").write_text("static_ip: 203.0.113.9\n")
    make_cert(tmp_path, "IP:203.0.113.9", "DNS:localhost", "IP:127.0.0.1")
    python = fake_box(tmp_path / "box", routes={"4": "203.0.113.9"})
    vhir = tmp_path / "venv" / "bin" / "vhir"
    vhir.parent.mkdir(parents=True)
    vhir.write_text(VHIR_STUB)
    vhir.chmod(0o755)
    start = TEXT.index("    # Detect host IP for join instructions")
    script = tmp_path / "join.sh"
    script.write_text(
        "set -euo pipefail\nBOLD=; NC=\n"
        'info() { echo "[INFO] $*"; }; warn() { echo "[WARN] $*"; }\n'
        'prompt_yn() { echo "[ASK] $1"; [[ $ASK_WIN == yes ]]; }\n'
        f'VENV_PYTHON="{python}"; VENV_DIR="{tmp_path / "venv"}"; AUTO_YES=false\n'
        "GATEWAY_CONFIG=/nonexistent/gateway.yaml; GATEWAY_PORT=4508\n"
        "GW_TLS=yes; GW_HOST=0.0.0.0; GATEWAY_READY=true\n"
        + address_helpers()
        + apt_helpers()
        + TEXT[start : TEXT.index("\nfi\n", start) + 1]
    )
    windows = step == "windows"
    out = subprocess.run(
        ["/bin/bash", str(script)],
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "STATE": str(tmp_path),
            "LOCK": LOCK_LINE,
            "CLIENT": "yes" if windows else made,
            "WIN": made,
            "ASK_WIN": "yes" if windows else "no",
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert out.returncode == 0, out.stdout + out.stderr
    screen = (out.stdout + out.stderr).splitlines()
    asked = [i for i, ln in enumerate(screen) if ln.startswith("[ASK] ")]
    if windows:
        assert asked, screen
        shown = screen[asked[0] + 1 :]
    else:
        shown = screen[: asked[0]] if asked else screen
    waits = [ln for ln in shown if WAIT_LINE.search(ln)]
    assert len(waits) == 1, shown
    if made == "yes":
        assert any("ABCD-EFGH" in ln for ln in shown), shown
    else:
        assert any(LOCK_LINE in ln for ln in shown), shown


def test_the_installer_starts_with_no_step_failed():
    for v in ("BWRAP", "SOCAT", "JOIN", "WIN_JOIN"):
        assert top_level(f"{v}_FAILED") == f'{v}_FAILED=""'
        assert TEXT.index(top_level(f"{v}_FAILED")) < TEXT.index("# bubblewrap + socat")


# the other shell scripts install no package
OTHER_SCRIPTS = sorted(
    p
    for p in REPO.rglob("*.sh")
    if p != SCRIPT and not {".git", ".venv", "node_modules"} & set(p.parts)
)


def test_no_other_shell_script_calls_apt():
    assert REPO / "quickstart.sh" in OTHER_SCRIPTS
    hits = [
        f"{p.relative_to(REPO)}:{n}"
        for p in OTHER_SCRIPTS
        for n, ln in enumerate(p.read_text().splitlines(), 1)
        if CALL.search(ln) and not HINT.match(ln)
    ]
    assert hits == []


# never the user's automatic updates
AUTO_UPDATES = re.compile(
    r"unattended-upgrade|apt-daily|auto-upgrades|APT::Periodic|apt\.conf\.d",
    re.IGNORECASE,
)


def test_no_installer_code_touches_the_users_automatic_updates():
    files = [
        p
        for suffix in ("*.sh", "*.py", "*.ps1")
        for p in REPO.rglob(suffix)
        if not {".git", ".venv", "node_modules", "tests"} & set(p.parts)
    ]
    assert SCRIPT in files
    hits = [
        f"{p.relative_to(REPO)}:{n}"
        for p in files
        for n, ln in enumerate(p.read_text(errors="replace").splitlines(), 1)
        if AUTO_UPDATES.search(ln)
    ]
    assert hits == []


def test_the_apt_block_comes_before_the_first_install():
    assert apt_helpers(), "setup-sift.sh has no apt block"
    first = min(TEXT.index("apt_install bubblewrap"), TEXT.index("apt_install dotnet"))
    assert TEXT.index("apt_install() {") < first
    assert os.linesep == "\n"
