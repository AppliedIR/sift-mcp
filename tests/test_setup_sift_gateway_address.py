"""setup-sift.sh reaches its gateway, and names it, at an address the gateway listens on and
its certificate names.

- The certificate a fresh --remote install makes names the address the join text names
  (sift_gateway.address's one rule), whichever address hostname -I lists first.
- The installer's health check asks the gateway on an address it listens on: [::1] for "::",
  the address itself for a one-address bind, 127.0.0.1 for "0.0.0.0". Here a real TLS
  listener stands for the gateway, and the installer's own wait decides GATEWAY_READY.
- The local LLM client's URL on a "::" gateway names an address the certificate covers, and
  connects and verifies against the certificate the installer made or kept.

The installer's blocks run under bash with stub hostname and vhir and the real address helper
on a faked box; nothing is installed. Addresses are documentation addresses, except the
loopback ones the listener binds.
"""

from __future__ import annotations

import socket
import subprocess
import sys
from pathlib import Path

import pytest
from setup_sift_script import address_helpers, apt_helpers, fake_box, make_cert

TEXT = (Path(__file__).resolve().parents[1] / "setup-sift.sh").read_text()
PHASE8 = TEXT[
    TEXT.index("# Phase 8: TLS") : TEXT.index("# Phase 9: Gateway Configuration")
]
DETECT = "    # Detect host IP for join instructions"
# the --remote block from its join address on, with its closing fi: run after "if ...; then"
JOIN = TEXT[TEXT.index(DETECT) : TEXT.index("\nfi\n", TEXT.index(DETECT)) + 4]
READ = TEXT[
    TEXT.index("# The host and TLS gateway.yaml has") : TEXT.index(
        "# Check if gateway is already running"
    )
]
WAIT = TEXT[
    TEXT.index("# Wait for the gateway serving now") : TEXT.index(
        'if $REMOTE_MODE; then\n    header "Multi-Machine Setup"'
    )
]
PHASE14 = TEXT[
    TEXT.index('header "LLM Client Configuration"\n') : TEXT.index(
        "# Prompt for client if not set"
    )
]

STUBS = (
    "set -euo pipefail\nBOLD=; NC=\n"
    'info() { echo "[INFO] $*"; }; ok() { echo "[OK] $*"; }\n'
    'warn() { echo "[WARN] $*"; }; header() { :; }; prompt_yn() { return 1; }\n'
)


def _box(tmp_path, *, gw_host=None, listed="sift", **box):
    """HOME, a stub hostname and vhir, a faked box, and the installer's settings before
    the blocks run: gateway.yaml with TLS on ``gw_host`` (None: no gateway.yaml yet)."""
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True, exist_ok=True)
    if gw_host is not None:
        (home / ".vhir" / "gateway.yaml").write_text(
            f"gateway:\n  host: '{gw_host}'\n  port: 4508\n  tls:\n"
            "    certfile: ~/.vhir/tls/gateway-cert.pem\n    keyfile: ~/.vhir/tls/gateway-key.pem\n"
        )
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    hostname = bin_ / "hostname"
    hostname.write_text(
        f'#!/bin/bash\n[ "${{1:-}}" = -I ] && echo "{listed} " || echo sift\n'
    )
    hostname.chmod(0o755)
    vhir = tmp_path / "venv" / "bin" / "vhir"
    vhir.parent.mkdir(parents=True, exist_ok=True)
    vhir.write_text(
        f'#!/bin/bash\necho "$*" >> "{tmp_path}/calls"\n'
        "echo 'Join code: ABCD-EFGH (expires in 2 hours)'\n"
    )
    vhir.chmod(0o755)
    python = fake_box(tmp_path / "box", **box)
    head = (
        STUBS
        + f'VENV_PYTHON="{python}"; VENV_DIR="{tmp_path / "venv"}"; AUTO_YES=false\n'
        + 'GATEWAY_CONFIG="$HOME/.vhir/gateway.yaml"; REMOTE_MODE=true; MANUAL_START=false\n'
        # as Network Configuration leaves it with no network.yaml (no static IP)
        + 'STATIC_IP=""\n'
        + address_helpers()
        + apt_helpers()
    )
    return home, bin_, head


def _bash(tmp_path, home, bin_, script: str, timeout=120):
    path = tmp_path / f"run{len(list(tmp_path.glob('run*.sh')))}.sh"
    path.write_text(script)
    p = subprocess.run(
        ["/bin/bash", str(path)],
        env={"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(home)},
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return p.returncode, p.stdout + p.stderr


def _join_host(out: str) -> str:
    """The host the join text's Linux line names, as the installer printed it."""
    line = next(s for s in out.splitlines() if "| bash -s -- " in s)
    word = line.split("--sift=", 1)[1].split()[0].strip("'")
    host = word.split("://", 1)[1].rsplit(":", 1)[0]
    return host[1:-1] if host.startswith("[") else host


def _checkip(cert: Path, ip: str) -> str:
    return subprocess.run(
        ["openssl", "x509", "-in", str(cert), "-noout", "-checkip", ip],
        capture_output=True, text=True, timeout=30,
    ).stdout.strip()  # fmt: skip


FRESH = {
    # hostname -I lists the IPv6 address first; the gateway listens on IPv4 only
    "ipv6 listed first, ipv4 bind": (
        None,
        {
            "listed": "2001:db8::7 192.0.2.5",
            "routes": {"4": "192.0.2.5", "6": "2001:db8::7"},
        },
        "192.0.2.5",
    ),
    "ipv6 bind": (
        "::",
        {"routes": {"4": "192.0.2.5", "6": "2001:db8::7"}},
        "2001:db8::7",
    ),
    "no route, one lan address": (
        None,
        {
            "listed": "192.168.5.20",
            "v4": (("127.0.0.1", "lo"), ("192.168.5.20", "eth0")),
            "up": ("lo", "eth0"),
        },
        "192.168.5.20",
    ),
    "no route, docker0 up and one lan address": (
        None,
        {
            "listed": "172.17.0.1 192.168.5.20",
            "v4": (
                ("127.0.0.1", "lo"),
                ("172.17.0.1", "docker0"),
                ("192.168.5.20", "eth0"),
            ),
            "up": ("lo", "docker0", "eth0"),
        },
        "192.168.5.20",
    ),
}


@pytest.mark.parametrize(("gw_host", "box", "want"), FRESH.values(), ids=FRESH.keys())
def test_a_fresh_install_s_certificate_names_the_address_its_join_text_names(
    tmp_path, gw_host, box, want
):
    home, bin_, head = _box(tmp_path, gw_host=gw_host, **box)
    run_gw = gw_host or "0.0.0.0"  # the bind a fresh gateway.yaml is written with
    rc, out = _bash(
        tmp_path,
        home,
        bin_,
        head
        + PHASE8
        + f"GATEWAY_PORT=4508; GW_TLS=yes; GW_HOST='{run_gw}'; GATEWAY_READY=true\n"
        + "if $REMOTE_MODE; then\n"
        + JOIN,
    )
    assert rc == 0, out
    assert _join_host(out) == want, out
    cert = home / ".vhir" / "tls" / "gateway-cert.pem"
    assert _checkip(cert, want).endswith(" does match certificate"), out


def test_a_fresh_install_with_a_static_ip_it_can_t_name_says_so_and_names_the_routed_one(
    tmp_path,
):
    """A static IP with a zone id can't go in a certificate or a URL: the installer says so
    and goes on with the routed address, rather than stopping in Phase 8."""
    home, bin_, head = _box(tmp_path, gw_host="::", routes={"6": "2001:db8::7"})
    (home / ".vhir" / "network.yaml").write_text("static_ip: fe80::1%eth0\n")
    rc, out = _bash(
        tmp_path,
        home,
        bin_,
        head.replace('STATIC_IP=""', 'STATIC_IP="fe80::1%eth0"')  # as Phase 7b reads it
        + PHASE8
        + "GATEWAY_PORT=4508; GW_TLS=yes; GW_HOST='::'; GATEWAY_READY=true\n"
        + "if $REMOTE_MODE; then\n"
        + JOIN,
    )
    assert rc == 0, out
    assert (
        "  static_ip in ~/.vhir/network.yaml is fe80::1%eth0, an address with a zone id:"
        " this box's address is looked up instead." in out.splitlines()
    ), out
    assert _join_host(out) == "2001:db8::7", out
    cert = home / ".vhir" / "tls" / "gateway-cert.pem"
    assert _checkip(cert, "2001:db8::7").endswith(" does match certificate"), out


def test_a_rerun_whose_kept_certificate_names_the_address_prints_the_url(tmp_path):
    home, bin_, head = _box(tmp_path, routes={"4": "192.0.2.5"})
    make_cert(home, "IP:192.0.2.5", "DNS:localhost", "IP:127.0.0.1")
    tls = home / ".vhir" / "tls"
    (tls / "ca-cert.pem").write_bytes((tls / "gateway-cert.pem").read_bytes())
    before = (tls / "gateway-cert.pem").read_bytes()
    rc, out = _bash(
        tmp_path,
        home,
        bin_,
        head
        + PHASE8
        + "GATEWAY_PORT=4508; GW_TLS=yes; GW_HOST=0.0.0.0; GATEWAY_READY=true\n"
        + "if $REMOTE_MODE; then\n"
        + JOIN,
    )
    assert rc == 0, out
    assert "[INFO] Existing TLS certificates found. Preserving." in out, out
    assert (tls / "gateway-cert.pem").read_bytes() == before
    assert _join_host(out) == "192.0.2.5", out


def test_a_rerun_whose_kept_certificate_doesn_t_name_the_address_says_so_and_prints_no_url(
    tmp_path,
):
    home, bin_, head = _box(tmp_path, routes={"4": "192.0.2.5"})
    make_cert(home, "IP:198.51.100.7", "DNS:localhost", "IP:127.0.0.1")
    tls = home / ".vhir" / "tls"
    (tls / "ca-cert.pem").write_bytes((tls / "gateway-cert.pem").read_bytes())
    rc, out = _bash(
        tmp_path,
        home,
        bin_,
        head
        + PHASE8
        + "GATEWAY_PORT=4508; GW_TLS=yes; GW_HOST=0.0.0.0; GATEWAY_READY=true\n"
        + "if $REMOTE_MODE; then\n"
        + JOIN,
    )
    assert rc == 0, out
    lines = out.splitlines()
    assert (
        "[WARN] The existing certificate doesn't cover this machine's address (192.0.2.5),"
        " so a client can't join with it."
    ) in lines, out
    assert (
        f"  To make new certificates for this address, delete {home}/.vhir/tls/"
        " and run setup-sift.sh --remote again."
    ) in lines, out
    assert "--sift=" not in out and "scp " not in out, out
    assert not (tmp_path / "calls").exists(), "a join code was made"


# A TLS listener standing for the gateway, on one bind, answering /health as the gateway
# does once its backends have started; "::" listens on IPv6 only, as the installer
# describes it
LISTENER = """\
import http.server, socket, ssl, sys
host, cert, key = sys.argv[1:4]
family = socket.AF_INET6 if ":" in host else socket.AF_INET
class Server(http.server.HTTPServer):
    address_family = family
    def server_bind(self):
        if family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()
BODY = b'{"status": "ok", "backends": {}}'
class Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", str(len(BODY)))
        self.end_headers(); self.wfile.write(BODY)
    def log_message(self, *a):
        pass
srv = Server((host, 0), Health)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(srv.server_address[1], flush=True)
srv.serve_forever()
"""


def _can_bind(host: str) -> bool:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.bind((host, 0))
    except OSError:
        return False
    return True


@pytest.fixture
def listener(tmp_path):
    procs = []

    def start(host: str, home: Path) -> int:
        if not _can_bind(host):
            pytest.skip(f"this machine can't listen on {host}")
        tls = home / ".vhir" / "tls"
        script = tmp_path / "listener.py"
        script.write_text(LISTENER)
        p = subprocess.Popen(
            [sys.executable, "-I", str(script), host, str(tls / "gateway-cert.pem"), str(tls / "gateway-key.pem")],
            stdout=subprocess.PIPE, text=True,
        )  # fmt: skip
        procs.append(p)
        return int(p.stdout.readline())

    yield start
    for p in procs:
        p.kill()
        p.wait(timeout=10)


HEALTH = {
    "ipv6 on all": ("::", {"routes": {"6": "2001:db8::7"}}, "2001:db8::7"),
    "ipv6 loopback": ("::1", {}, "::1"),
    "one ipv4 address": ("127.0.0.2", {}, "127.0.0.2"),
    "ipv4 on all": ("0.0.0.0", {"routes": {"4": "192.0.2.5"}}, "192.0.2.5"),
}


@pytest.mark.parametrize(("bind", "box", "named"), HEALTH.values(), ids=HEALTH.keys())
def test_the_health_check_reaches_the_gateway_on_its_bind_and_the_join_text_prints(
    tmp_path, listener, bind, box, named
):
    home, bin_, head = _box(tmp_path, gw_host=bind, **box)
    make_cert(home, f"IP:{named}", "DNS:localhost", "IP:127.0.0.1")
    port = listener(bind, home)
    rc, out = _bash(
        tmp_path,
        home,
        bin_,
        head
        + f"GATEWAY_PORT={port}\n"
        + READ
        + WAIT.replace("GW_WAIT_BOUND=240", "GW_WAIT_BOUND=3")
        + 'echo "GATEWAY_READY=$GATEWAY_READY"\n'
        + "if $REMOTE_MODE; then\n"
        + JOIN,
    )
    assert rc == 0, out
    assert "GATEWAY_READY=true" in out.splitlines(), out
    assert f"[OK] Gateway answering on port {port}" in out, out
    assert _join_host(out) == named, out


@pytest.mark.parametrize(
    "kept", [False, True], ids=["fresh install", "kept certificate"]
)
def test_the_local_client_url_of_an_ipv6_gateway_connects_and_verifies(
    tmp_path, listener, kept
):
    """On "::", the local client's URL names the box's address by the one rule (here the
    IPv6 loopback, the one IPv6 address a test machine is sure to listen on): one the
    certificate names, so the client verifies the gateway it reaches there."""
    home, bin_, head = _box(tmp_path, gw_host="::", routes={"6": "::1"})
    tls = home / ".vhir" / "tls"
    if kept:
        make_cert(home, "IP:::1", "DNS:localhost", "IP:127.0.0.1")
        (tls / "ca-cert.pem").write_bytes((tls / "gateway-cert.pem").read_bytes())
    rc, out = _bash(tmp_path, home, bin_, head + PHASE8)
    assert rc == 0, out
    assert ("Preserving" in out) == kept, out
    port = listener("::", home)
    rc, out = _bash(
        tmp_path,
        home,
        bin_,
        head
        + f"GATEWAY_PORT={port}; GW_HOST='::'; GW_TLS=yes\n"
        + PHASE14
        + 'echo "SIFT_URL=$SIFT_URL"\n',
    )
    assert rc == 0, out
    assert f"SIFT_URL=https://[::1]:{port}" in out.splitlines(), out
    got = subprocess.run(
        ["curl", "-sS", "--cacert", str(tls / "ca-cert.pem"), f"https://[::1]:{port}/health"],
        capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert (got.returncode, got.stdout) == (0, '{"status": "ok", "backends": {}}'), (
        got.stderr
    )


def test_the_local_client_on_an_ipv6_gateway_whose_kept_certificate_doesn_t_name_it_is_not_configured(
    tmp_path,
):
    home, bin_, head = _box(tmp_path, gw_host="::", routes={"6": "2001:db8::7"})
    make_cert(home, "IP:2001:db8::9", "DNS:localhost", "IP:127.0.0.1")
    rc, out = _bash(
        tmp_path,
        home,
        bin_,
        head
        + "GATEWAY_PORT=4508; GW_HOST='::'; GW_TLS=yes\n"
        + PHASE14
        + 'echo "SIFT_URL=$SIFT_URL"\n',
    )
    assert rc == 0, out
    lines = out.splitlines()
    assert (
        "[WARN] The existing certificate doesn't cover this machine's address (2001:db8::7),"
        " so a client can't join with it."
    ) in lines, out
    assert "  The LLM client here wasn't configured." in lines, out
    assert "SIFT_URL=" in lines, out


def test_the_local_client_on_an_ipv6_gateway_with_no_ipv6_address_is_not_configured(
    tmp_path,
):
    home, bin_, head = _box(tmp_path, gw_host="::", routes={"4": "192.0.2.5"})
    make_cert(home, "IP:192.0.2.5", "DNS:localhost", "IP:127.0.0.1")
    rc, out = _bash(
        tmp_path,
        home,
        bin_,
        head
        + "GATEWAY_PORT=4508; GW_HOST='::'; GW_TLS=yes\n"
        + PHASE14
        + 'echo "SIFT_URL=$SIFT_URL"\n',
    )
    assert rc == 0, out
    assert [s for s in out.splitlines() if s.startswith("[WARN] ")] == [
        "[WARN] This box has no IPv6 address a client can reach, and the gateway listens on ::"
        " (IPv6 only), so the LLM client here wasn't configured."
    ], out
    assert (
        "  Give this box an IPv6 address, then run setup-sift.sh --remote again."
        in out.splitlines()
    ), out
    assert "SIFT_URL=" in out.splitlines(), out
