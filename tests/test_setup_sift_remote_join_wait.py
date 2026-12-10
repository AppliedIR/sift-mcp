"""setup-sift.sh --remote waits for the gateway before generating join codes.

A gateway just started by systemd often does not answer /health on the first
check. The Multi-Machine Setup block must use the installer's one time-bounded
wait instead of checking once, or no join code is generated on a fresh --remote
install. With no answer, the single timeout message in LLM Client Configuration
covers join codes (test_setup_sift_client_wait), so this block warns nothing.

These tests extract the wait block from setup-sift.sh and run it under bash with
a stub curl, so nothing is installed. The block starts at the installer's one
wait, which earlier revisions don't have, so there they fail on its start
marker (structurally), not on behaviour. The behaviour they check:
  - a gateway that answers a few seconds late is found -> a join code is shown;
  - with no answer, the block waits up to its bound and warns nothing itself.
"""

import subprocess
import time
from pathlib import Path

from setup_sift_script import address_helpers, apt_helpers, fake_box, make_cert

TEXT = (Path(__file__).resolve().parents[1] / "setup-sift.sh").read_text()
START = "# Wait for the gateway serving now"
END = '\n    echo ""\n    echo -e "${BOLD}SSH Access${NC}"'

PROLOGUE = (
    "set -euo pipefail\n"
    "BOLD=; NC=\n"
    'info() { echo "[INFO] $*"; }; ok() { echo "[OK] $*"; }\n'
    "header() { :; }\n"
    'warn() { echo "[WARN] $*"; }\n'
    "prompt_yn() { return 1; }\n"  # always "no" -> skip the Windows sub-block
    'HOST_IP=192.0.2.5; GATEWAY_PORT=4508; VENV_DIR="$STUB"; AUTO_YES=false\n'
    "REMOTE_MODE=true; MANUAL_START=false\n"
    "GW_TLS=yes; GW_HOST=0.0.0.0\n"  # gateway.yaml as a fresh --remote install writes it
    'GATEWAY_START="systemctl --user start vhir-gateway"\n'
    'HEALTH_URL="https://127.0.0.1:4508/health"\n'
    'CURL_EXTRA="-k"\n'
    # gateway.yaml as the installer read it before the gateway started: a fresh
    # --remote install's has TLS
    "GW_TLS=yes\n"
)


def _run(tmp_path, curl_body, *, reduce_bound=False, timeout=90):
    """Run the wait block with a stub curl whose body decides each call's rc.

    reduce_bound shrinks the 240s elapsed bound to 4s so the no-gateway case
    finishes quickly; the substring it replaces does not exist on the pre-fix
    revision (no loop), so that revision is unaffected and still checks once.
    """
    stub = tmp_path / "venv"
    (stub / "bin").mkdir(parents=True)
    vhir = stub / "bin" / "vhir"
    vhir.write_text("#!/bin/bash\necho 'Join code: ABCD-EFGH (expires in 2 hours)'\n")
    vhir.chmod(0o755)

    curlbin = tmp_path / "curlbin"
    curlbin.mkdir()
    curl = curlbin / "curl"
    curl.write_text("#!/bin/bash\n" + curl_body)
    curl.chmod(0o755)
    # the box's addresses, whatever network the test machine has
    hostname = curlbin / "hostname"
    hostname.write_text(
        '#!/bin/bash\n[ "${1:-}" = -I ] && echo "192.0.2.5 " || echo sift\n'
    )
    hostname.chmod(0o755)

    block = TEXT[TEXT.index(START) : TEXT.index(END)]
    # Marker sanity: true on both the pre-fix and fixed revisions, so it never
    # short-circuits the behavioral assertions below (the pre-fix block must run
    # its single check and fail on behavior, not on a structural guard).
    assert "curl -s" in block and "GATEWAY_READY" in block, block
    if reduce_bound:
        # Shrink the 240s elapsed bound to 4s for speed. Best-effort: the
        # substring is absent on the pre-fix revision (no loop), so that
        # revision is left untouched and still checks /health exactly once.
        block = block.replace("GW_WAIT_BOUND=240", "GW_WAIT_BOUND=4")
    # the box's route out and the certificate a fresh --remote install makes for it
    python = fake_box(tmp_path / "box", routes={"4": "192.0.2.5"})
    make_cert(tmp_path, "IP:192.0.2.5", "DNS:localhost", "IP:127.0.0.1")
    script = tmp_path / "block.sh"
    # The block ends inside if $REMOTE_MODE: close it.
    script.write_text(
        PROLOGUE
        + f'VENV_PYTHON="{python}"; GATEWAY_CONFIG=/nonexistent/gateway.yaml\n'
        + address_helpers()
        + apt_helpers()
        + block
        + "\nfi\n"
    )

    t0 = time.monotonic()
    p = subprocess.run(
        ["/bin/bash", str(script)],
        env={
            "PATH": f"{curlbin}:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "STUB": str(stub),
            "CURLN": str(tmp_path / "n"),
        },
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return p.returncode, p.stdout + p.stderr, time.monotonic() - t0


def test_late_gateway_is_found_by_the_poll_and_a_join_code_is_shown(tmp_path):
    # curl fails the first 3 checks, then the gateway answers.
    rc, out, _ = _run(
        tmp_path,
        'n=$(cat "$CURLN" 2>/dev/null || echo 0); echo $((n + 1)) > "$CURLN"\n'
        '[ "$n" -lt 3 ] && exit 7\n'
        # the gateway's /health once every backend has started
        """printf %s '{"status": "ok", "backends": {}}'\nexit 0\n""",
    )
    assert rc == 0, out
    assert "--code=ABCD-EFGH" in out, out  # the poll found the gateway
    # the "waiting" INFO line prints exactly once, before the first check
    assert out.count("Waiting up to 240s for the gateway to respond") == 1, out
    assert "[WARN]" not in out, out


def test_no_gateway_gives_no_join_code_after_a_bounded_wait(tmp_path):
    # curl always fails: the gateway never answers.
    rc, out, elapsed = _run(tmp_path, "exit 7\n", reduce_bound=True, timeout=30)
    assert rc == 0, out
    # no join code, and no second warning here: the single timeout message
    # comes later, in LLM Client Configuration
    assert "--code=" not in out, out
    assert "Gateway not responding" not in out and "[WARN]" not in out, out
    # it waited (did not fall through on the first check) but stayed bounded
    assert elapsed >= 3.0, f"did not wait: {elapsed:.2f}s\n{out}"
    assert elapsed <= 20.0, f"not bounded: {elapsed:.2f}s\n{out}"
