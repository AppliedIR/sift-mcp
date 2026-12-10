"""setup-sift.sh configures the LLM client only after the gateway answers.

The gateway's /health says "starting" until every backend has started. 'vhir
setup client' lists the backends from it with one check, and with no answer it
configures one combined server instead of the per-backend ones (the finding
challenger then has no tools). So the installer waits for the serving gateway
to say ok or degraded before setup client on every route where it started one,
and says so once when the wait runs out; an answer that isn't the gateway's
never counts.

These tests run the installer from the gateway start, or from the Phase 13b
banner, up to setup client under bash, with a stub curl and a stub vhir that
records whether the gateway had answered when each command ran; nothing is
installed. Both ends of each block exist on the pre-fix revision, so it fails
these rows on behaviour.
"""

import shlex
import subprocess
import sys
import time
from pathlib import Path

import pytest
from setup_sift_script import address_helpers, apt_helpers, fake_box, make_cert

TEXT = (Path(__file__).resolve().parents[1] / "setup-sift.sh").read_text()
START = "# Phase 13b"
START_GATEWAY = "# Check if gateway is already running"
START_READ = "# The host and TLS gateway.yaml has"
END = 'rm -f "$CLIENT_LOG"'
SUMMARY_END = "# The backend is registered either way"
TIMEOUT = "The gateway didn't answer within"
REMEDY = (
    "[WARN] The finding challenger needs the per-backend servers. Once the "
    "gateway answers, run:\n"
)
MANUAL = (
    "[WARN] The installer didn't start the gateway (--manual-start): the AI "
    "client may be configured with a single combined server"
)
MANUAL_REMEDY = (
    "[WARN] The finding challenger needs the per-backend servers. After "
    "starting the gateway ({home}/.vhir/start-gateway.sh), run:\n"
)
CLIENT_CMD = "    vhir setup client --client=claude-code --sift=http://127.0.0.1:4508"

PROLOGUE = (
    "set -euo pipefail\n"
    "BOLD=; NC=\n"
    'info() { echo "[INFO] $*"; }; ok() { echo "[OK] $*"; }\n'
    'warn() { echo "[WARN] $*"; }; err() { echo "[ERROR] $*"; }\n'
    "header() { :; }; prompt_yn() { return 1; }; prompt() { echo 2; }\n"
    'GATEWAY_PORT=4508; VENV_DIR="$STUB"; CLIENT=claude-code\n'
    'GATEWAY_START="$HOME/.vhir/start-gateway.sh"; READ_FROM=/dev/null\n'
    'GATEWAY_CONFIG="$HOME/.vhir/gateway.yaml"\n'
    'EXAMINER_NAME=examiner; CASE_DIR="$HOME/cases"\n'
    f'VENV_PYTHON="{sys.executable}"; TIER_DISPLAY=Standard\n'
    "TOKEN=vhir_gw_0123456789abcdef01234567\n"
)

# /health bodies: the gateway's, as sift_gateway.health gives them, and a page
# from something else on the port
OK_BODY = '{"status": "ok", "backends": {"forensic-mcp": {"status": "ok"}}}'
DEGRADED_BODY = (
    '{"status": "degraded", "backends": {"forensic-rag": {"status": "error"}}}'
)
STARTING_BODY = (
    '{"status": "starting", "backends": {"forensic-mcp": {"status": "ok"},'
    ' "windows-triage": {"status": "starting"}, "forensic-rag": {"status": "starting"}}}'
)
FOREIGN_BODY = "<html><body>It works!</body></html>"
# The stub curl's answer, by kind, from its answer_from-th check on: "up" is the
# gateway with every backend started; "degraded" one with a backend in error;
# "slow" a /health that replies after 10s (its per-backend checks' cap), so an
# attempt allowed less than that times out; "starting" the gateway saying its
# backends are still starting for 2 checks, then up; "starting-forever" never
# up; "foreign" a 200 page from something that isn't the gateway.
# Each kind runs after the stub sets B (the body) to OK_BODY; one that exits
# answers without the gateway being up.
CURL_KINDS = {
    "up": "",
    "degraded": f"B='{DEGRADED_BODY}'\n",
    "slow": (
        "prev=; for a; do\n"
        '  [ "$prev" = --max-time ] && [ "${a%.*}" -lt 10 ] && exit 28\n'
        "  prev=$a\n"
        "done\n"
    ),
    "starting": (
        f"[ \"$n\" -ge $((FIRST + 2)) ] || {{ printf %s '{STARTING_BODY}'; exit 0; }}\n"
    ),
    "starting-forever": f"printf %s '{STARTING_BODY}'; exit 0\n",
    "foreign": f"printf %s '{FOREIGN_BODY}'; exit 0\n",
}


def _run(
    tmp_path,
    answer_from,
    *,
    remote=False,
    tls=None,
    manual=False,
    bound=None,
    kind="up",
    start=START,
    end=END,
    pre="",
    dies=False,
    timeout=60,
    config=None,
    client_edit=":",
    serves=None,
    holder="",
    systemd=False,
    unreadable=False,
):
    """Run the block; curl answers from its answer_from-th check on (None: never).

    Returns rc, output, the stub vhir's calls (each with ready=yes/no as the
    gateway stood then), the number of /health checks and the elapsed time.
    bound shrinks the wait for speed; on the pre-fix revision there is no local
    wait to shrink, so it is left unchanged. dies makes the direct start's
    gateway process exit at once (a gateway that crashes on start). config is
    gateway.yaml's text; client_edit is a command the stub's setup client runs.
    serves is the scheme the gateway on the port speaks ("http" or "https"): a
    check by the other scheme fails as curl's TLS failure would (None: either).
    holder is what `ss -Hltnp` prints for the port (a process still holding
    it); systemd gives the box a systemd user session; unreadable makes
    gateway.yaml unreadable once written.
    """
    if config is not None:
        (tmp_path / ".vhir").mkdir()
        (tmp_path / ".vhir" / "gateway.yaml").write_text(config)
        if unreadable:
            (tmp_path / ".vhir" / "gateway.yaml").chmod(0)
    if remote:  # the certificate a fresh --remote install makes for the box's address
        make_cert(
            tmp_path, "IP:192.0.2.10", "DNS:sift", "DNS:localhost", "IP:127.0.0.1"
        )
    # the box's address on its route out, whatever network the test machine has
    box_python = fake_box(tmp_path / "box", routes={"4": "192.0.2.10"})
    stub = tmp_path / "venv"
    (stub / "bin").mkdir(parents=True)
    vhir = stub / "bin" / "vhir"
    vhir.write_text(
        "#!/bin/bash\n"
        f'r=no; [ -e "{tmp_path}/up" ] && r=yes\n'
        f'echo "$1 $2 ready=$r" >> "{tmp_path}/calls"\n'
        'if [ "$2" = join-code ]; then\n'
        # setup's join-code, under -y or on Enter at its prompt: a gateway on
        # 127.0.0.1 with no TLS is rebound to 0.0.0.0, still without TLS, and
        # restarted
        '  g="$HOME/.vhir/gateway.yaml"\n'
        '  if [ -f "$g" ] && grep -q "host: 127.0.0.1" "$g" && ! grep -q "tls:" "$g"; then\n'
        '    sed -i "s/host: 127.0.0.1/host: 0.0.0.0/" "$g"\n'
        f'    echo "rebind and restart" >> "{tmp_path}/calls"\n'
        "  fi\n"
        '  echo "Join code: ABCD-EFGH (expires in 2 hours)"\n'
        "fi\n"
        f'if [ "$2" = client ]; then {client_edit}; fi\n'
        "exit 0\n"
    )
    vhir.chmod(0o755)
    # The direct start's gateway process: alive, answering only through curl.
    python = stub / "bin" / "python"
    python.write_text("#!/bin/bash\n" + ("exit 1\n" if dies else "exec sleep 30\n"))
    python.chmod(0o755)
    curlbin = tmp_path / "curlbin"
    curlbin.mkdir()
    first = 10**6 if answer_from is None else answer_from
    scheme = (
        f'for a; do case "$a" in http://*|https://*) [ "${{a%%://*}}" = {serves} ] || exit 35;; esac; done\n'
        if serves
        else ""
    )
    stubs = {
        "curl": (
            scheme
            + f'n=$(cat "{tmp_path}/n" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "{tmp_path}/n"\n'
            f'FIRST={first}; [ "$n" -ge "$FIRST" ] || exit 7\n'
            f"B='{OK_BODY}'\n"
            + CURL_KINDS[kind]
            + f': > "{tmp_path}/up"; printf %s "$B"; exit 0\n'
        ),
        # No systemd user session: the direct start keeps serving. A str is
        # the stub's own body (a session whose enable fails, say).
        "systemctl": systemd
        if isinstance(systemd, str)
        else ("exit 0" if systemd else "exit 1"),
        "loginctl": "exit 0",
        # the port's holder as `ss -Hltnp "sport = :4508"` lists it
        "ss": f"printf '%s' {shlex.quote(holder)}",
        # the box's addresses, whatever network the test machine has
        "hostname": '[ "${1:-}" = -I ] && echo "192.0.2.10 " || echo sift',
    }
    for name, body in stubs.items():
        (curlbin / name).write_text(f"#!/bin/bash\n{body}")
        (curlbin / name).chmod(0o755)

    block = TEXT[TEXT.index(start) : TEXT.index(end)]
    if bound is not None:
        block = block.replace("GW_WAIT_BOUND=240", f"GW_WAIT_BOUND={bound}")
    proto = "https" if remote else "http"
    script = tmp_path / "block.sh"
    script.write_text(
        PROLOGUE
        + f'VENV_PYTHON="{box_python}"\n'
        + address_helpers()
        + apt_helpers()
        + f"REMOTE_MODE={'true' if remote else 'false'}\n"
        # gateway.yaml's TLS as the installer read it: a fresh --remote install's
        # has it; tls=False is a --remote re-run that kept a local config
        + f"GW_TLS={'yes' if (remote if tls is None else tls) else 'no'}\n"
        # and its bind, as the installer writes it
        + f"GW_HOST={'0.0.0.0' if remote else '127.0.0.1'}\n"
        + f"MANUAL_START={'true' if manual else 'false'}\n"
        + f'HEALTH_URL="{proto}://127.0.0.1:4508/health"\n'
        + f'CURL_EXTRA="{"-k" if remote else ""}"\n'
        + (pre or "MODE=recommended; AUTO_YES=true\n")
        # the direct start's stub process is left running: stop it at the end
        + 'trap \'[[ -z "${GATEWAY_PID:-}" ]] || kill "$GATEWAY_PID" 2>/dev/null || :\' EXIT\n'
        + block
    )
    t0 = time.monotonic()
    p = subprocess.run(
        ["/bin/bash", str(script)],
        env={
            "PATH": f"{curlbin}:/usr/bin:/bin",
            "STUB": str(stub),
            "HOME": str(tmp_path),
            "TMPDIR": str(tmp_path),
        },
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed = time.monotonic() - t0
    calls_file = tmp_path / "calls"
    calls = calls_file.read_text().splitlines() if calls_file.exists() else []
    n_file = tmp_path / "n"
    checks = int(n_file.read_text()) if n_file.exists() else 0
    return p.returncode, p.stdout + p.stderr, calls, checks, elapsed


def _warnings(out):
    return [s for s in out.splitlines() if s.startswith("[WARN]")]


def test_local_setup_client_runs_only_after_the_gateway_answers(tmp_path):
    # The gateway answers from the 4th check on.
    rc, out, calls, _, _ = _run(tmp_path, 4)
    assert rc == 0, out
    assert calls == ["setup client ready=yes"], (calls, out)
    assert TIMEOUT not in out, out


def test_the_progress_line_prints_first_even_when_the_gateway_answers_at_once(
    tmp_path,
):
    rc, out, calls, checks, _ = _run(tmp_path, 1)
    assert rc == 0, out
    lines = out.splitlines()
    assert lines[0] == "[INFO] Waiting up to 240s for the gateway to respond...", out
    assert out.count("Waiting up to") == 1, out
    assert checks == 1, (checks, out)
    assert calls == ["setup client ready=yes"], (calls, out)


@pytest.mark.parametrize("kind", ["degraded", "slow"])
def test_a_degraded_gateway_counts_and_a_slow_health_is_not_a_timeout(tmp_path, kind):
    # A degraded gateway (a backend in error) has started every backend, so its
    # services list is complete; a /health that takes 10s to answer is up too.
    rc, out, calls, checks, _ = _run(tmp_path, 1, kind=kind, bound=4)
    assert rc == 0, out
    assert calls == ["setup client ready=yes"], (calls, out)
    assert checks == 1, (checks, out)
    assert TIMEOUT not in out, out


def test_local_timeout_warns_once_and_setup_client_still_runs(tmp_path):
    rc, out, calls, _, elapsed = _run(tmp_path, None, bound=3)
    assert rc == 0, out
    assert "[WARN] The gateway didn't answer within 3s: the AI client may be" in out, (
        out
    )
    assert REMEDY + CLIENT_CMD in out, out
    assert len(_warnings(out)) == 2, out  # one message: consequence + remedy
    # the warning comes before setup client's run, which still happens
    assert calls == ["setup client ready=no"], (calls, out)
    assert elapsed >= 2.0, f"did not wait: {elapsed:.2f}s\n{out}"
    assert elapsed <= 30.0, f"not bounded: {elapsed:.2f}s\n{out}"


def test_the_wait_never_takes_the_first_probes_answer(tmp_path):
    # The direct-start probe said ready, then that process was replaced: the
    # serving gateway never answers, so the wait must time out on its own check.
    rc, out, calls, checks, _ = _run(
        tmp_path,
        None,
        bound=3,
        pre=("MODE=recommended; AUTO_YES=true; GW_READY=true\n"),
    )
    assert rc == 0, out
    assert checks >= 2, (checks, out)
    assert TIMEOUT in out, out
    assert calls == ["setup client ready=no"], (calls, out)


def test_remote_polls_once_and_join_code_and_setup_client_follow_ready(tmp_path):
    rc, out, calls, checks, _ = _run(tmp_path, 3, remote=True)
    assert rc == 0, out
    assert calls == ["setup join-code ready=yes", "setup client ready=yes"], (
        calls,
        out,
    )
    assert out.count("Waiting up to") == 1, out  # one poll, not one per step
    assert checks == 3, (checks, out)  # no second poll after the first answer
    assert "--code=ABCD-EFGH" in out, out
    assert TIMEOUT not in out, out


def test_remote_waits_while_backends_start_then_makes_the_join_code(tmp_path):
    # /health says "starting" for 2 checks (forensic-rag booting), then ok
    rc, out, calls, checks, _ = _run(tmp_path, 1, remote=True, kind="starting")
    assert rc == 0, out
    assert calls == ["setup join-code ready=yes", "setup client ready=yes"], (
        calls,
        out,
    )
    assert checks == 3, (checks, out)
    assert "--code=ABCD-EFGH" in out, out
    assert "[WARN]" not in out, out


def test_remote_still_starting_at_the_limit_names_the_backends(tmp_path):
    rc, out, calls, _, _ = _run(
        tmp_path, 1, remote=True, kind="starting-forever", bound=3
    )
    assert rc == 0, out
    assert (
        "[WARN] The gateway was still starting after 3s (forensic-rag windows-triage"
        " hadn't started): the AI client may be configured with a single combined"
        " server, and no join code was generated."
    ) in out, out
    assert (
        "[WARN] The finding challenger needs the per-backend servers. Once they have"
        " started (vhir service status shows each one), run:\n"
        "    vhir setup join-code\n"
    ) in out, out
    assert "not as the Valhuntir gateway" not in out, out
    assert len(_warnings(out)) == 2, out
    assert calls == ["setup client ready=no"], (calls, out)


def test_a_200_from_something_else_on_the_port_is_never_the_gateway(tmp_path):
    rc, out, calls, checks, _ = _run(tmp_path, 1, remote=True, kind="foreign", bound=3)
    assert rc == 0, out
    assert (
        "[WARN] Something on port 4508 answers /health, but not as the Valhuntir"
        " gateway: the AI client may be configured with a single combined server,"
        " and no join code was generated."
    ) in out, out
    assert "ss -ltnp 'sport = :4508'" in out, out
    assert "[OK] Gateway answering" not in out, out
    assert checks >= 2, (checks, out)
    assert calls == ["setup client ready=no"], (calls, out)


def test_remote_timeout_is_one_message_covering_join_codes_and_client(tmp_path):
    # timeout 90: the pre-fix revision's own 60s remote poll can't be shrunk
    rc, out, calls, _, _ = _run(tmp_path, None, remote=True, bound=3, timeout=90)
    assert rc == 0, out
    assert (
        "[WARN] The gateway didn't answer within 3s: the AI client may be "
        "configured with a single combined server, and no join code was generated."
    ) in out, out
    assert (
        REMEDY + "    vhir setup join-code\n"
        "    vhir setup client --client=claude-code --sift=https://127.0.0.1:4508"
    ) in out, out
    assert "Gateway not responding" not in out, out
    assert len(_warnings(out)) == 2, out
    assert calls == ["setup client ready=no"], (calls, out)


def test_a_remote_rerun_on_a_gateway_without_tls_gives_the_client_http(tmp_path):
    rc, out, _, _, _ = _run(tmp_path, None, remote=True, tls=False, bound=3, timeout=90)
    assert rc == 0, out
    assert "--sift=http://127.0.0.1:4508" in out, out
    assert "--sift=https://" not in out, out


def test_manual_start_with_a_gateway_answering_carries_on_as_ready(tmp_path):
    rc, out, calls, _, _ = _run(tmp_path, 1, manual=True)
    assert rc == 0, out
    assert [c.split(" ready=")[0] for c in calls] == ["setup client"], (calls, out)
    assert "Waiting up to" not in out, out
    assert "[WARN]" not in out, out


def test_manual_start_checks_the_gateway_once_before_setup_client(tmp_path):
    rc, out, calls, checks, _ = _run(tmp_path, 1, manual=True)
    assert rc == 0, out
    assert checks == 1, (checks, out)
    assert calls == ["setup client ready=yes"], (calls, out)


def test_manual_start_with_no_gateway_checks_once_and_says_so_at_once(tmp_path):
    rc, out, calls, checks, elapsed = _run(tmp_path, None, manual=True)
    assert rc == 0, out
    assert checks == 1, (checks, out)  # one immediate check, no wait
    assert "Waiting up to" not in out, out
    assert elapsed < 5.0, f"waited: {elapsed:.2f}s\n{out}"
    assert MANUAL + "." in out, out
    assert MANUAL_REMEDY.format(home=tmp_path) + CLIENT_CMD in out, out
    assert TIMEOUT not in out and "failed" not in out, out
    assert len(_warnings(out)) == 2, out
    assert calls == ["setup client ready=no"], (calls, out)


@pytest.mark.parametrize(
    "pre",
    ["MODE=recommended; AUTO_YES=true\n", "MODE=custom; AUTO_YES=false\n"],
    ids=["no-systemd", "manual-start-choice"],
)
def test_a_cold_direct_start_is_waited_for_and_never_called_failed(tmp_path, pre):
    # The direct-start process is the serving gateway. It answers after the
    # 6s first probe gave up (check 9: the running check, 6 probes, then the
    # wait), so the wait's answer is the last word.
    rc, out, calls, _, _ = _run(tmp_path, 9, start=START_GATEWAY, pre=pre)
    assert rc == 0, out
    assert "failed" not in out.lower(), out
    assert TIMEOUT not in out, out
    assert calls == ["setup client ready=yes"], (calls, out)


@pytest.mark.parametrize(
    "pre",
    ["MODE=recommended; AUTO_YES=true\n", "MODE=custom; AUTO_YES=false\n"],
    ids=["no-systemd", "manual-start-choice"],
)
def test_a_direct_start_that_dies_ends_the_wait_and_says_it_isnt_running(tmp_path, pre):
    # The direct-start process is the serving gateway and exits at once: no
    # process is left to answer, so the wait ends then, not at the bound.
    rc, out, calls, _, elapsed = _run(
        tmp_path, None, start=START_GATEWAY, pre=pre, dies=True, bound=30
    )
    assert rc == 0, out
    assert (
        "[WARN] The gateway process isn't running (it exited after it started): "
        "the AI client may be configured with a single combined server.\n"
        "[WARN] The finding challenger needs the per-backend servers. Check "
        f"{tmp_path}/.vhir/gateway.yaml, start the gateway "
        f"({tmp_path}/.vhir/start-gateway.sh), then run:\n" + CLIENT_CMD
    ) in out, out
    assert TIMEOUT not in out, out
    assert calls == ["setup client ready=no"], (calls, out)
    assert elapsed < 15.0, f"waited for the bound: {elapsed:.2f}s\n{out}"


LOCAL_YAML = "gateway:\n  host: 127.0.0.1\n  port: 4508\n"
REMOTE_YAML = (
    "gateway:\n  host: 0.0.0.0\n  port: 4508\n  tls:\n"
    "    certfile: ~/.vhir/tls/gateway-cert.pem\n    keyfile: ~/.vhir/tls/gateway-key.pem\n"
)


def _to_summary(
    tmp_path, config, *, auto_yes=True, client_edit=":", answer_from=1, pre=None, **kw
):
    """--remote, from gateway.yaml's read to the summary's token lines."""
    return _run(
        tmp_path,
        answer_from,
        remote=True,
        start=START_READ,
        end=SUMMARY_END,
        config=config,
        pre=pre or f"MODE=recommended; AUTO_YES={'true' if auto_yes else 'false'}\n",
        client_edit=client_edit,
        **kw,
    )


@pytest.mark.parametrize("auto_yes", [True, False], ids=["-y", "enter-at-the-prompt"])
def test_a_remote_rerun_on_a_local_gateway_never_opens_it_and_says_so(
    tmp_path, auto_yes
):
    # An existing local install, setup-sift.sh --remote run again: no join-code,
    # so no rebind to 0.0.0.0 without TLS and no restart, and a true summary.
    rc, out, calls, _, _ = _to_summary(tmp_path, LOCAL_YAML, auto_yes=auto_yes)
    assert rc == 0, out
    assert [c.split(" ready=")[0] for c in calls] == ["setup client"], (calls, out)
    assert (tmp_path / ".vhir" / "gateway.yaml").read_text() == LOCAL_YAML
    assert "--code=" not in out, out
    assert "[WARN] --remote not applied:" in out, out
    assert "setup-sift.sh --uninstall" in out, out
    assert "Gateway:     http://127.0.0.1:4508\n" in out, out
    kept = "--remote not applied: the existing gateway.yaml kept its host and TLS"
    assert kept in out, out
    assert "TLS CA certificate" not in out and "Bearer token" not in out, out
    assert "--sift=https://" not in out, out


def test_a_fresh_remote_install_gets_join_codes_and_an_https_summary(tmp_path):
    rc, out, calls, _, _ = _to_summary(tmp_path, REMOTE_YAML)
    assert rc == 0, out
    assert [c.split(" ready=")[0] for c in calls] == [
        "setup join-code",
        "setup client",
    ], (calls, out)
    assert "--sift=https://" in out and "--code=ABCD-EFGH" in out, out
    assert "Gateway:     https://0.0.0.0:4508\n" in out, out
    assert "TLS CA certificate" in out, out
    assert "not applied" not in out, out


def test_the_summary_says_what_gateway_yaml_has_at_the_end(tmp_path):
    # A step after the first read changes gateway.yaml (a stand-in, run by the
    # stub's setup client): the summary shows the file as it ends.
    edit = (
        'printf "gateway:\\n  host: 192.0.2.7\\n  port: 4508\\n"'
        ' > "$HOME/.vhir/gateway.yaml"'
    )
    rc, out, _, _, _ = _to_summary(tmp_path, REMOTE_YAML, client_edit=edit)
    assert rc == 0, out
    assert "Gateway:     http://192.0.2.7:4508\n" in out, out
    assert "TLS CA certificate" not in out, out


def test_the_install_waits_as_long_as_vhir_update_does():
    """The install's bound is a copy of vhir update's 240 s /health deadline
    (vhir_cli.gateway.DEADLINE, which its own row pins): change both or neither."""
    assert "\nGW_WAIT_BOUND=240\n" in TEXT


# What `ss -Hltnp "sport = :4508"` lists for a gateway an earlier install
# started directly (no systemd), still serving plain HTTP on 127.0.0.1
OLD_GATEWAY = 'LISTEN 0 2048 127.0.0.1:4508 0.0.0.0:* users:(("python",pid=4242,fd=6))'
HELD = "[ERROR] Port 4508 is still held by python (PID 4242)"


def test_an_old_http_gateway_does_not_answer_an_https_check(tmp_path):
    # The stub speaks the scheme it's told: an https check of an HTTP gateway
    # fails, so a protocol mismatch shows as no answer.
    rc, out, calls, checks, _ = _run(
        tmp_path, 1, remote=True, serves="http", manual=True
    )
    assert rc == 0, out
    assert checks == 0, (checks, out)
    assert MANUAL in out, out
    assert calls == ["setup client ready=no"], (calls, out)


def test_a_remote_reinstall_with_the_port_held_stops_and_names_the_holder(tmp_path):
    # uninstall [6] then --remote, no systemd, the old HTTP gateway still on the
    # port: the new TLS gateway can't bind and exits; setup stops and says who
    # holds the port, before join codes, client setup or a summary.
    rc, out, calls, _, _ = _to_summary(
        tmp_path,
        REMOTE_YAML,
        answer_from=1,
        serves="http",
        dies=True,
        holder=OLD_GATEWAY,
    )
    assert rc == 1, out
    assert HELD in out and "kill 4242" in out, out
    assert calls == [], (calls, out)
    assert "Remote clients:" not in out and "Gateway:     https" not in out, out


def test_with_systemd_a_held_port_is_left_to_the_service_restart(tmp_path):
    # systemd's restart loads the new config into the unit that holds the port
    rc, out, _, _, _ = _to_summary(
        tmp_path, REMOTE_YAML, serves="http", dies=True, holder=OLD_GATEWAY,
        systemd=True, bound=3, timeout=90,
    )  # fmt: skip
    assert rc == 0, out
    assert "still held by" not in out, out


def test_an_unreadable_gateway_yaml_makes_no_join_code(tmp_path):
    rc, out, calls, _, _ = _to_summary(tmp_path, REMOTE_YAML, unreadable=True)
    assert rc == 0, out
    assert [c.split(" ready=")[0] for c in calls] == ["setup client"], (calls, out)
    assert "--code=" not in out, out
    assert "[WARN] --remote not applied:" in out, out


def test_the_not_applied_warning_names_opensearch_and_a_gateway_without_systemd(
    tmp_path,
):
    rc, out, _, _, _ = _to_summary(tmp_path, LOCAL_YAML)
    assert rc == 0, out
    assert "copy ~/.vhir/opensearch.yaml aside" in out, out
    assert "On a box without systemd" in out and "ss -ltnp 'sport = :4508'" in out, out


SYSTEMD_LINE = "Auto-start:  enabled (systemd)"


def test_with_no_systemd_the_summary_names_the_startup_script_not_systemd(tmp_path):
    rc, out, _, _, _ = _to_summary(tmp_path, REMOTE_YAML)
    assert rc == 0, out
    assert "[WARN] systemd user sessions not available" in out, out
    assert SYSTEMD_LINE not in out, out
    assert f"Start:       {tmp_path}/.vhir/start-gateway.sh\n" in out, out


def test_with_systemd_the_summary_says_the_service_starts_it(tmp_path):
    rc, out, _, _, _ = _to_summary(tmp_path, REMOTE_YAML, systemd=True)
    assert rc == 0, out
    assert "[OK] Systemd service enabled" in out, out
    assert SYSTEMD_LINE + "\n" in out, out
    assert "Start:       " not in out, out


def test_a_service_that_wasnt_enabled_isnt_named_in_the_summary(tmp_path):
    # a user session whose `systemctl --user enable` fails
    enable_fails = 'for a; do [ "$a" = enable ] && exit 1; done; exit 0'
    rc, out, _, _, _ = _to_summary(tmp_path, REMOTE_YAML, systemd=enable_fails)
    assert rc == 0, out
    assert "[OK] Systemd service enabled" not in out, out
    assert SYSTEMD_LINE not in out, out
    assert f"Start:       {tmp_path}/.vhir/start-gateway.sh\n" in out, out


@pytest.mark.parametrize(
    ("manual", "pre"),
    [(True, None), (False, "MODE=custom; AUTO_YES=false\n")],
    ids=["--manual-start", "manual-start-choice"],
)
def test_a_manual_start_names_the_startup_script_in_the_summary(tmp_path, manual, pre):
    # no service is asked for, and none from an earlier install is enabled
    rc, out, _, _, _ = _to_summary(
        tmp_path, REMOTE_YAML, manual=manual, pre=pre, systemd="exit 1"
    )
    assert rc == 0, out
    assert f"[OK] Manual start: {tmp_path}/.vhir/start-gateway.sh" in out, out
    assert SYSTEMD_LINE not in out, out
    assert f"Start:       {tmp_path}/.vhir/start-gateway.sh\n" in out, out


def test_a_manual_rerun_with_an_earlier_unit_enabled_warns_and_names_the_script(
    tmp_path,
):
    # an earlier install enabled the service; this run is --manual-start
    rc, out, _, _, _ = _to_summary(tmp_path, REMOTE_YAML, manual=True, systemd=True)
    assert rc == 0, out
    assert "[WARN] Auto-start is still on from an earlier install" in out, out
    assert SYSTEMD_LINE not in out, out
    assert f"Start:       {tmp_path}/.vhir/start-gateway.sh\n" in out, out
