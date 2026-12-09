"""setup-sift.sh --remote shows why 'vhir setup join-code' gave no code.

Only the join-code block runs, with a stub vhir; nothing is installed.
"""

import subprocess
from pathlib import Path

import pytest
from setup_sift_script import address_helpers, apt_helpers, fake_box, make_cert

TEXT = (Path(__file__).resolve().parents[1] / "setup-sift.sh").read_text()
START = "        # Generate join code for the remote LLM client machine"
END = "    fi\n    # With no answer, LLM Client Configuration says so once"
DETECT = "    # Detect host IP for join instructions"
PROLOGUE = (
    "set -euo pipefail\nBOLD=; NC=\n"
    'info() { echo "[INFO] $*"; }\n'
    'warn() { echo "[WARN] $*"; }\n'
    'prompt_yn() { [[ "$WINDOWS" == y ]]; }\n'
    'HOST_IP=192.0.2.5; HOST_URL=192.0.2.5; GATEWAY_PORT=4508; VENV_DIR="$STUB"\n'
    "JOIN_FAILED=; WIN_JOIN_FAILED=\n"  # as the installer sets them at its start
)
WINDOWS_LINE = (
    "  Set-ExecutionPolicy -Scope Process Bypass -Force; cd $env:TEMP; "
    "Invoke-WebRequest "
    "https://github.com/AppliedIR/wintools-mcp/archive/refs/heads/main.zip "
    "-OutFile wintools.zip; if ($?) { Expand-Archive wintools.zip "
    "-DestinationPath . -Force; if ($?) { "
    ".\\wintools-mcp-main\\scripts\\setup-windows.ps1 -JoinCode ABCD-EFGH "
    "-GatewayHost 192.0.2.5 -GatewayPort 4508 } }"
)
OK = (  # what join-code prints when it works
    "STUB-SETUP-TEXT\n"
    "\nJoin code: ABCD-EFGH (expires in 2 hours)\n"
    "\nOn Windows, in PowerShell as Administrator, download the current "
    "installer and run it (one line):\n"
    f"{WINDOWS_LINE}\n"
    "  Unattended: add -NonInteractive -AcknowledgeSecurityHole after the port number\n"
    "\nWhen the installer has finished: run 'vhir setup client' on each "
    "examiner machine, then /mcp in Claude Code\n"
)
STOPPED = (
    "\nError: Samba share setup failed: smbd restart failed\n"
    "No join code was shown: the Windows installer can't use this SIFT box"
    " until this step works.\n"
    "Fix the cause above, then run 'vhir setup join-code' again.\n"
)
UNSET = object()  # static_ip: STATIC_IP never set, not even empty


def _run(tmp_path, outputs, windows="n", auto_yes="false", static_ip=None):
    """Run the block; the stub vhir's Nth call prints outputs[N] (rc 1 if no code).

    With static_ip, run from the address detection to the ssh line instead: the box's
    route out is from 198.51.100.7, hostname -I says 198.51.100.7, network.yaml's static
    IP and STATIC_IP are static_ip (with UNSET: no network.yaml, and STATIC_IP isn't set
    at all), and the gateway's certificate names the address the join text shows.
    """
    stub = tmp_path / "venv"
    (stub / "bin").mkdir(parents=True)
    home = tmp_path / "home"
    home.mkdir()
    hostname = tmp_path / "bin" / "hostname"
    hostname.parent.mkdir()
    hostname.write_text('#!/bin/bash\necho "198.51.100.7 10.0.0.2 "\n')
    hostname.chmod(0o755)
    block = address_helpers() + TEXT[TEXT.index(START) : TEXT.index(END)]
    if static_ip is not None:
        given = "" if static_ip is UNSET else static_ip
        if given:
            (home / ".vhir").mkdir()
            (home / ".vhir" / "network.yaml").write_text(f"static_ip: {given}\n")
        make_cert(home, f"IP:{given or '198.51.100.7'}", "DNS:localhost")
        python = fake_box(tmp_path / "box", routes={"4": "198.51.100.7"})
        start = TEXT.index(DETECT)
        end = TEXT.index("\nfi\n", start) + 1  # the ssh line, before its fi
        set_ip = "" if static_ip is UNSET else f"; STATIC_IP={static_ip}"
        # GW_TLS: gateway.yaml has TLS, as a fresh --remote install's does
        block = (
            f'VENV_PYTHON="{python}"; GATEWAY_CONFIG=/nonexistent/gateway.yaml\n'
            f"GATEWAY_READY=true; GW_TLS=yes; GW_HOST=0.0.0.0{set_ip}\n"
            + address_helpers()
            + TEXT[start:end]
        )
    for i, text in enumerate(outputs):
        (tmp_path / f"out{i}").write_text(text)
    vhir = stub / "bin" / "vhir"
    vhir.write_text(
        "#!/bin/bash\n"
        f'n=$(cat "{tmp_path}/n" 2>/dev/null || echo 0); echo $((n + 1)) > "{tmp_path}/n"\n'
        f'echo "${{VHIR_STATIC_IP_SETTLED-unset}}" >> "{tmp_path}/settled"\n'
        f'echo "${{VHIR_ASSUME_DEFAULTS-unset}}" >> "{tmp_path}/assume"\n'
        f'cat "{tmp_path}/out$n"; grep -q "Join code:" "{tmp_path}/out$n"\n'
    )
    vhir.chmod(0o755)
    script = tmp_path / "block.sh"
    script.write_text(
        f"AUTO_YES={auto_yes}\n"
        + PROLOGUE
        + apt_helpers()
        + block
        + f'echo "${{VHIR_ASSUME_DEFAULTS-unset}}" > "{tmp_path}/after"\n'
        + 'printf "%s\\n" "${JOIN_FAILED-unset}" "${WIN_JOIN_FAILED-unset}"'
        + f' > "{tmp_path}/failed"\n'
    )
    p = subprocess.run(
        ["/bin/bash", str(script)],
        env={
            "PATH": f"{hostname.parent}:/usr/bin:/bin",
            "HOME": str(home),
            "STUB": str(stub),
            "WINDOWS": windows,
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    return p.returncode, p.stdout + p.stderr


def _reason_then_warning(out, warning):
    assert "Error: Samba share setup failed: smbd restart failed" in out, out
    assert "run 'vhir setup join-code' again" in out
    assert out.index("Samba share setup failed") < out.index(warning)


LOCK_LINE = (
    "E: Could not get lock /var/lib/dpkg/lock-frontend. "
    "It is held by process 4566 (unattended-upgr)"
)
LOCKED = (  # join-code's own lines when samba's install found the lock held
    "Installing samba: waiting up to 10 min if another package manager is running...\n"
    "\nError: Samba share setup failed: Failed to install samba: Command "
    "'['sudo', 'apt-get']' returned non-zero exit status 100.\n"
    "    Waiting for cache lock: Could not get lock ... 598s\n"
    f"    {LOCK_LINE}\n"
    "No join code was shown: the Windows installer can't use this SIFT box"
    " until this step works.\n"
    "Fix the cause above, then run 'vhir setup join-code' again.\n"
)


def _failed(tmp_path) -> list[str]:
    """JOIN_FAILED and WIN_JOIN_FAILED after the block, as the summary reads them."""
    return (tmp_path / "failed").read_text().splitlines()


@pytest.mark.parametrize(
    ("said", "reason"),
    [(STOPPED, "Samba share setup failed: smbd restart failed"), (LOCKED, LOCK_LINE)],
    ids=["the step's error", "apt's error"],
)
def test_no_client_code_keeps_its_reason_for_the_summary(tmp_path, said, reason):
    rc, out = _run(tmp_path, [said])
    assert rc == 0, out
    assert _failed(tmp_path) == [reason, ""]
    assert "Could not generate join code" in out


def test_no_windows_code_keeps_its_reason_for_the_summary(tmp_path):
    rc, out = _run(tmp_path, [OK, LOCKED], windows="y")
    assert rc == 0, out
    assert _failed(tmp_path) == ["", LOCK_LINE]


@pytest.mark.parametrize("windows", ["n", "y"])
def test_join_codes_that_are_made_leave_nothing_for_the_summary(tmp_path, windows):
    rc, out = _run(tmp_path, [OK, OK], windows=windows)
    assert rc == 0, out
    assert _failed(tmp_path) == ["", ""]


def test_the_join_code_step_says_it_may_wait_for_another_package_manager(tmp_path):
    rc, out = _run(tmp_path, [OK])
    assert rc == 0, out
    lines = out.splitlines()
    said = [ln for ln in lines if "another package manager" in ln]
    assert len(said) == 1 and said[0].startswith("[INFO] "), out
    assert "up to 10 min" in said[0]
    assert lines.index(said[0]) < lines.index("  Linux (full support):")


def test_no_client_code_shows_join_codes_reason_before_the_warning(tmp_path):
    rc, out = _run(tmp_path, [STOPPED])
    assert rc == 0
    _reason_then_warning(out, "Could not generate join code")
    assert "--code=" not in out


def test_no_windows_code_shows_join_codes_reason_and_a_warning(tmp_path):
    rc, out = _run(tmp_path, [OK, STOPPED], windows="y")
    assert rc == 0
    assert "--code=ABCD-EFGH" in out  # the client code still shows
    _reason_then_warning(out, "Could not generate the Windows join code")
    assert "Windows Workstation" not in out


@pytest.mark.parametrize("windows", ["n", "y"])
def test_a_code_shows_with_only_the_windows_lines_of_join_codes_text(tmp_path, windows):
    rc, out = _run(tmp_path, [OK, OK], windows=windows)
    assert rc == 0 and "--code=ABCD-EFGH" in out, out
    assert "STUB-SETUP-TEXT" not in out and "Could not generate" not in out
    assert (WINDOWS_LINE in out.splitlines()) == (windows == "y")
    assert "Unattended:" in out if windows == "y" else "On Windows" not in out


def test_the_windows_code_comes_with_join_codes_one_liner_not_the_old_prompt(tmp_path):
    rc, out = _run(tmp_path, [OK, OK], windows="y")
    assert rc == 0
    lines = out.splitlines()
    i = lines.index("Join code: ABCD-EFGH (expires in 2 hours)")
    assert lines[i - 1] == "Windows Workstation"
    assert WINDOWS_LINE in lines[i:]
    assert "The Windows installer will prompt for:" not in out
    assert "If the installer is not already running:" not in out


def test_the_client_lines_start_with_copying_the_ca_to_the_client(tmp_path):
    rc, out = _run(tmp_path, [OK])
    assert rc == 0
    lines = out.splitlines()
    unix = [s for s in lines if ":.vhir/tls/ca-cert.pem ~/.vhir/tls/" in s]
    assert len(unix) == 1 and "mkdir -p ~/.vhir/tls && scp " in unix[0], out
    assert "@192.0.2.5:" in unix[0]
    win = [s for s in lines if s.strip().startswith("Windows:") and "scp " in s]
    assert len(win) == 1 and win[0].endswith(":.vhir/tls/ca-cert.pem ."), out
    # before any installer line, which needs it
    assert lines.index(unix[0]) < lines.index("  Linux (full support):")


def test_both_join_code_calls_are_told_the_static_ip_is_settled(tmp_path):
    rc, out = _run(tmp_path, [OK, OK], windows="y")
    assert rc == 0 and "Windows Workstation" in out, out
    # Network Configuration asked already: neither call asks again
    assert (tmp_path / "settled").read_text().splitlines() == ["1", "1"]


@pytest.mark.parametrize("auto_yes", ["true", "false"])
def test_the_first_join_code_call_is_told_whether_y_was_given(tmp_path, auto_yes):
    rc, out = _run(tmp_path, [OK, OK], windows="y", auto_yes=auto_yes)
    assert rc == 0 and "Windows Workstation" in out, out
    # the Windows workstation's call is unchanged: -y answers its question n
    assert (tmp_path / "assume").read_text().splitlines() == [auto_yes, "unset"]
    # for that call only: the gateway started later must not inherit it
    assert (tmp_path / "after").read_text() == "unset\n"


@pytest.mark.parametrize(
    ("static_ip", "shown"),
    [("203.0.113.9", "203.0.113.9"), ("", "198.51.100.7")],
    ids=["static", "detected"],
)
def test_the_join_text_shows_the_static_ip_when_one_is_set(tmp_path, static_ip, shown):
    # the address the certificate's SAN names, not one hostname -I returns
    rc, out = _run(tmp_path, [OK], static_ip=static_ip)
    assert rc == 0, out
    lines = out.splitlines()
    url = f"https://{shown}:4508"
    assert lines.count(f"      | bash -s -- --sift={url} --code=ABCD-EFGH") == 2, out
    assert f"    .\\setup-client-windows.ps1 -Sift {url} -Code ABCD-EFGH" in lines
    scp = [s for s in lines if "scp " in s]
    assert len(scp) == 2 and all(f"@{shown}:.vhir/tls/" in s for s in scp), out
    assert lines[-1].startswith("    ssh ") and lines[-1].endswith(f"@{shown}"), out
    assert ("198.51.100.7" in out) == (not static_ip), out


def test_the_join_text_runs_under_set_u_with_no_static_ip_set(tmp_path):
    """The block runs under set -u: with STATIC_IP never set (a fresh shell
    whose Network Configuration set none), it doesn't stop on the unset
    variable, and shows the detected address."""
    rc, out = _run(tmp_path, [OK], static_ip=UNSET)
    assert rc == 0, out
    assert "unbound variable" not in out, out
    lines = out.splitlines()
    url = "https://198.51.100.7:4508"
    assert lines.count(f"      | bash -s -- --sift={url} --code=ABCD-EFGH") == 2, out
    assert lines[-1].startswith("    ssh ") and lines[-1].endswith("@198.51.100.7"), out
