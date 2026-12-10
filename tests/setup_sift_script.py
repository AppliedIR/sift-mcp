"""setup-sift.sh for the tests that run one of its blocks in a harness.

A harness runs a slice of the installer, not the installer, so a top-level
assignment the real install runs before that slice is copied in with
top_level(): the line as the installer writes it, never a copy in the test.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "setup-sift.sh"


def top_level(name: str) -> str:
    """The installer's one top-level assignment of ``name``, as written."""
    text = SCRIPT.read_text()
    lines = [line for line in text.splitlines() if line.startswith(f"{name}=")]
    assert len(lines) == 1, f"setup-sift.sh has {len(lines)} {name}= lines, not 1"
    return lines[0]


ADDRESS_MARK = "# This box's address for a client of its gateway"


def address_helpers() -> str:
    """The installer's address functions (gw_address, cert_covers, sh_word, ...), as written:
    top level, defined before any block that uses them. An installer without them gives
    none, so its blocks run as that installer has them."""
    text = SCRIPT.read_text()
    if ADDRESS_MARK not in text:
        return ""
    start = text.index(ADDRESS_MARK)
    return text[start : text.index("\n# ====", start) + 1]


APT_MARK = "# Every package install goes through apt_install"


def apt_helpers() -> str:
    """The installer's apt block (APT_LOCK_WAIT, apt_install, failure_reason), as
    written: top level, before any block that installs a package. An installer
    without it gives none, so its blocks run as that installer has them."""
    text = SCRIPT.read_text()
    if APT_MARK not in text:
        return ""
    start = text.index(APT_MARK)
    return text[start : text.index("\n\n", start) + 1]


# the sift_gateway package of the tree these tests are in
TREE_SRC = SCRIPT.parent / "packages" / "sift-gateway" / "src"

# Runs sift_gateway.address's own main() on a faked box: its routes, interfaces and IPv6
# address table come from the box file; network.yaml is read from HOME as installed. The
# module is imported from FAKE_SRC (the tree under test), never from the interpreter's own
# install: -I ignores PYTHONPATH, so the path goes first on sys.path here.
_PRELUDE = """\
import ipaddress, json, os, sys
from pathlib import Path
src = Path(os.environ["FAKE_SRC"]).resolve()
sys.path.insert(0, str(src))
import sift_gateway.address as a
if not Path(a.__file__).resolve().is_relative_to(src):
    sys.exit(f"sift_gateway.address came from {a.__file__}, not {src}")
box = json.loads(Path(os.environ["FAKE_BOX"]).read_text())
family = {a.socket.AF_INET: "4", a.socket.AF_INET6: "6"}
a._routed = lambda f: box["routes"].get(family[f])
a._ipv4_rows = lambda: [(ipaddress.IPv4Address(x), dev) for x, dev in box["v4"]]
a._up = lambda dev: dev in box["up"]
a.IF_INET6 = Path(os.environ["FAKE_BOX"] + ".if_inet6")
sys.exit(a.main(sys.argv[1:]))
"""


def inet6(addr: str, dev: str, flags: int, scope: int = 0) -> str:
    """One /proc/net/if_inet6 line: address, interface index, prefix, scope, flags, name."""
    hexed = ipaddress.IPv6Address(addr).exploded.replace(":", "")
    return f"{hexed} 02 40 {scope:02x} {flags:02x} {dev:>8}"


def fake_box(
    where: Path,
    *,
    routes: dict | None = None,
    v4: tuple = (),
    up: tuple = (),
    if_inet6: tuple = (),
    src: Path = TREE_SRC,
) -> Path:
    """A VENV_PYTHON for a harness: this python, except that ``-I -m sift_gateway.address``
    runs the helper in ``src`` (default: this tree's) on a box whose route out of each
    family ("4", "6") is ``routes``', whose interfaces' IPv4 addresses are ``v4``
    ((address, interface), in order), whose up interfaces are ``up`` and whose IPv6 address
    table is ``if_inet6`` (inet6() lines)."""
    where.mkdir(parents=True, exist_ok=True)
    box = where / "box.json"
    box.write_text(
        json.dumps(
            {"routes": routes or {}, "v4": [list(r) for r in v4], "up": list(up)}
        )
    )
    if if_inet6:
        Path(f"{box}.if_inet6").write_text("".join(f"{line}\n" for line in if_inet6))
    (where / "prelude.py").write_text(_PRELUDE)
    stub = where / "venv-python"
    stub.write_text(
        "#!/bin/bash\n"
        'if [ "$1 $2 $3" = "-I -m sift_gateway.address" ]; then\n'
        f'  shift 3; FAKE_BOX="{box}" FAKE_SRC="{src}" exec "{sys.executable}" -I'
        f' "{where}/prelude.py" "$@"\n'
        "fi\n"
        f'exec "{sys.executable}" "$@"\n'
    )
    stub.chmod(0o755)
    return stub


def make_cert(home: Path, *sans: str) -> Path:
    """The installer's gateway certificate and key under ``home``/.vhir/tls, naming ``sans``
    (subjectAltName entries such as "IP:192.0.2.5", "DNS:localhost")."""
    tls = home / ".vhir" / "tls"
    tls.mkdir(parents=True, exist_ok=True)
    cert = tls / "gateway-cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(tls / "gateway-key.pem"), "-out", str(cert), "-days", "2",
         "-subj", "/CN=Valhuntir Gateway", "-addext", f"subjectAltName={','.join(sans)}"],
        check=True, capture_output=True, timeout=30,
    )  # fmt: skip
    return cert
