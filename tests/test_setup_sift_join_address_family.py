"""setup-sift.sh --remote names this box by the address its gateway's own URL names.

One rule (sift_gateway.address) picks it: a gateway on one address is reached at that address;
one on all addresses of a family ("0.0.0.0": IPv4 only, "::": IPv6 only) at the static IP of
that family, else at the box's address of that family on its route out (for IPv6 a stable one,
not a temporary or deprecated one), else, with no route out, at the first such address on an
interface that is up and not a container or VM bridge. With none, it says so and prints no URL.
The certificate must name the address: a kept one that doesn't gets one line and no URL. An
IPv6 address goes in brackets where a URL or scp reads it, and a word a shell would read as a
pattern is quoted. Only the join block runs, with stub hostname and vhir and the real helper
on a faked box; nothing is installed. Addresses are documentation addresses.
"""

import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
from setup_sift_script import (
    TREE_SRC,
    address_helpers,
    apt_helpers,
    fake_box,
    inet6,
    make_cert,
)

TEXT = (Path(__file__).resolve().parents[1] / "setup-sift.sh").read_text()
DETECT = "    # Detect host IP for join instructions"
JOIN = (  # what join-code prints when it works
    "\nJoin code: ABCD-EFGH (expires in 2 hours)\n"
)
TEMPORARY, PERMANENT, DEPRECATED = 0x01, 0x80, 0x20
WINDOWS = "  Windows forensic workstations join a gateway reachable at an IPv4 address."
GIVE = "  Give this box an {} address, then generate a join code with:"
# a static IP the helper doesn't use, as the installer shows it
ZONED = (
    "  static_ip in ~/.vhir/network.yaml is fe80::1%eth0, an address with a zone id:"
    " this box's address is looked up instead."
)


def _run(
    tmp_path,
    bind: str,
    *,
    listed: str = "192.0.2.5 2001:db8::7",
    routes: dict | None = None,
    v4: tuple = (),
    up: tuple = (),
    if_inet6: tuple = (),
    static_ip: str = "",
    cert: tuple | None = None,
):
    """The join block, from the address detection to the ssh line. gateway.yaml's host is
    `bind`; hostname -I prints `listed`; the box's routes, interfaces and IPv6 table are
    `routes`, `v4`, `up` and `if_inet6`; network.yaml's static IP is `static_ip`; the
    gateway's certificate names `cert` (default: the address the routes or bind give).
    prompt_yn answers yes and records its question."""
    home = tmp_path / "home"
    home.mkdir()
    if static_ip:
        (home / ".vhir").mkdir()
        (home / ".vhir" / "network.yaml").write_text(f"static_ip: {static_ip}\n")
    if cert is None:  # a one-address bind names itself; all addresses, static or routed
        family = {"::": "6", "0.0.0.0": "4"}.get(bind)
        named = (static_ip or (routes or {}).get(family)) if family else bind
        cert = (f"IP:{named or bind}",)
    make_cert(home, *cert, "DNS:localhost", "IP:127.0.0.1")
    python = fake_box(tmp_path / "box", routes=routes, v4=v4, up=up, if_inet6=if_inet6)
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name, body in {
        "hostname": f'echo "{listed} "',
        "whoami": "echo examiner",
    }.items():
        (bin_ / name).write_text(f"#!/bin/bash\n{body}\n")
        (bin_ / name).chmod(0o755)
    stub = tmp_path / "venv"
    (stub / "bin").mkdir(parents=True)
    vhir = stub / "bin" / "vhir"
    (tmp_path / "join.txt").write_text(JOIN)
    vhir.write_text(
        f'#!/bin/bash\necho x >> "{tmp_path}/calls"\ncat "{tmp_path}/join.txt"\n'
    )
    vhir.chmod(0o755)
    start = TEXT.index(DETECT)
    end = TEXT.index("\nfi\n", start) + 1  # the ssh line, before its fi
    script = tmp_path / "block.sh"
    script.write_text(
        "set -euo pipefail\nBOLD=; NC=\n"
        'info() { echo "[INFO] $*"; }; warn() { echo "[WARN] $*"; }\n'
        f'prompt_yn() {{ echo "$1" >> "{tmp_path}/asked"; }}\n'
        f'GATEWAY_PORT=4508; VENV_DIR="{stub}"; AUTO_YES=false; VENV_PYTHON="{python}"\n'
        "GATEWAY_CONFIG=/nonexistent/gateway.yaml; GW_TLS=yes; GATEWAY_READY=true\n"
        f"GW_HOST='{bind}'\n" + address_helpers() + apt_helpers() + TEXT[start:end]
    )
    p = subprocess.run(
        ["/bin/bash", str(script)],
        env={"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(home)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    return p.returncode, p.stdout + p.stderr


def _calls(tmp_path) -> int:
    calls = tmp_path / "calls"
    return len(calls.read_text().splitlines()) if calls.exists() else 0


def _names(out: str, url_host: str, ssh_host: str) -> None:
    """The join text names the box as `url_host` in every URL and scp, `ssh_host` for ssh."""
    lines = out.splitlines()
    url = f"https://{url_host}:4508"
    sift = shlex.quote(f"--sift={url}")  # a pattern-looking word is quoted
    assert lines.count(f"      | bash -s -- {sift} --code=ABCD-EFGH") == 2, out
    assert f"    .\\setup-client-windows.ps1 -Sift {url} -Code ABCD-EFGH" in lines, out
    scp = [s for s in lines if "scp " in s]
    assert len(scp) == 2 and all(f"@{url_host}:.vhir/tls/" in s for s in scp), out
    assert lines[-1].startswith("    ssh ") and lines[-1].endswith(f"@{ssh_host}"), out


def _no_url(out: str, tmp_path) -> None:
    assert "--sift=" not in out and "-Sift " not in out and "scp " not in out, out
    assert _calls(tmp_path) == 0, "a join code was made"


def test_an_ipv4_bind_names_the_routed_address_not_the_first_listed(tmp_path):
    """docker0's 172.17.0.1, listed first, is not the address a client reaches."""
    rc, out = _run(
        tmp_path,
        "0.0.0.0",
        listed="172.17.0.1 192.0.2.5 2001:db8::7",
        routes={"4": "192.0.2.5", "6": "2001:db8::7"},
    )
    assert rc == 0, out
    _names(out, "192.0.2.5", "192.0.2.5")
    assert "172.17.0.1" not in out and "2001:db8::7" not in out


def test_an_ipv4_join_text_reads_as_it_always_has(tmp_path):
    rc, out = _run(tmp_path, "0.0.0.0", routes={"4": "198.51.100.7"})
    assert rc == 0, out
    lines = out.splitlines()
    assert (
        lines.count(
            "      | bash -s -- --sift=https://198.51.100.7:4508 --code=ABCD-EFGH"
        )
        == 2
    )
    unix = "    Linux, macOS: mkdir -p ~/.vhir/tls && scp examiner@198.51.100.7:.vhir/tls/ca-cert.pem ~/.vhir/tls/"
    assert unix in lines, out


def test_an_ipv6_bind_names_the_routed_ipv6_address_in_brackets(tmp_path):
    rc, out = _run(tmp_path, "::", routes={"4": "192.0.2.5", "6": "2001:db8::7"})
    assert rc == 0, out
    _names(out, "[2001:db8::7]", "2001:db8::7")
    assert "192.0.2.5" not in out


def test_a_temporary_routed_ipv6_address_gives_way_to_the_stable_one(tmp_path):
    """With privacy addresses on, the kernel sends from the temporary address (measured in a
    network namespace with use_tempaddr=2); a client needs the stable one, which stays."""
    rc, out = _run(
        tmp_path,
        "::",
        routes={"6": "2001:db8:1:0:eccd:f0f7:63dd:7085"},
        if_inet6=(
            inet6("2001:db8:1:0:eccd:f0f7:63dd:7085", "eth0", TEMPORARY),
            inet6("fe80::5", "eth0", PERMANENT, scope=0x20),
            inet6("2001:db8:1::5", "eth0", PERMANENT | 0x02),
        ),
        cert=("IP:2001:db8:1::5",),
    )
    assert rc == 0, out
    _names(out, "[2001:db8:1::5]", "2001:db8:1::5")
    assert "eccd" not in out


def test_a_deprecated_routed_ipv6_address_with_no_stable_one_names_none(tmp_path):
    rc, out = _run(
        tmp_path,
        "::",
        listed="192.0.2.5 2001:db8:1::5",
        routes={"6": "2001:db8:1::5"},
        if_inet6=(inet6("2001:db8:1::5", "eth0", DEPRECATED),),
    )
    assert rc == 0, out
    _no_url(out, tmp_path)
    assert "no IPv6 address" in out


@pytest.mark.parametrize(
    ("bind", "url_host"),
    [("192.0.2.7", "192.0.2.7"), ("2001:db8::5", "[2001:db8::5]")],
    ids=["ipv4", "ipv6"],
)
def test_a_bind_on_one_address_names_that_address(tmp_path, bind, url_host):
    """The gateway listens on that address only: the same one its own URL names."""
    rc, out = _run(
        tmp_path,
        bind,
        listed="198.51.100.7 2001:db8::7 192.0.2.7 2001:db8::5",
        routes={"4": "198.51.100.7", "6": "2001:db8::7"},
    )
    assert rc == 0, out
    _names(out, url_host, bind)


def test_a_static_ip_of_the_bind_s_family_wins(tmp_path):
    rc, out = _run(tmp_path, "::", routes={"6": "2001:db8::7"}, static_ip="2001:db8::9")
    assert rc == 0, out
    _names(out, "[2001:db8::9]", "2001:db8::9")


def test_a_static_ip_with_a_zone_id_is_said_and_the_routed_address_named(tmp_path):
    rc, out = _run(
        tmp_path,
        "::",
        routes={"6": "2001:db8::7"},
        static_ip="fe80::1%eth0",
        cert=("IP:2001:db8::7",),
    )
    assert rc == 0, out
    lines = out.splitlines()
    assert lines.count(ZONED) == 1, out
    lines.remove(ZONED)  # said on stderr, which follows the join text here
    _names("\n".join(lines), "[2001:db8::7]", "2001:db8::7")


def test_the_harness_runs_the_address_helper_of_the_tree_it_is_given(tmp_path):
    """A helper changed in the tree under test is the one the installer's blocks run."""
    src = tmp_path / "src"
    shutil.copytree(TREE_SRC / "sift_gateway", src / "sift_gateway")
    helper = src / "sift_gateway" / "address.py"
    helper.write_text(
        helper.read_text() + "\n\ndef box_address(bind):\n    return '198.51.100.250'\n"
    )
    for n, (given, want) in enumerate(
        ((src, "198.51.100.250\n"), (TREE_SRC, "192.0.2.5\n"))
    ):
        python = fake_box(tmp_path / f"box{n}", routes={"4": "192.0.2.5"}, src=given)
        ran = subprocess.run(
            [str(python), "-I", "-m", "sift_gateway.address", "0.0.0.0"],
            capture_output=True, text=True, timeout=60,
        )  # fmt: skip
        assert (ran.returncode, ran.stdout, ran.stderr) == (0, want, ""), given


def test_a_static_ip_of_the_other_family_is_not_named(tmp_path):
    """An IPv4 static IP can't reach a gateway listening on IPv6 only."""
    rc, out = _run(
        tmp_path,
        "::",
        routes={"4": "192.0.2.5", "6": "2001:db8::7"},
        static_ip="192.0.2.9",
        cert=("IP:2001:db8::7", "IP:192.0.2.9"),
    )
    assert rc == 0, out
    _names(out, "[2001:db8::7]", "2001:db8::7")


@pytest.mark.parametrize(
    ("v4", "up"),
    [
        ((("127.0.0.1", "lo"), ("192.168.5.20", "eth0")), ("lo", "eth0")),
        (
            (("127.0.0.1", "lo"), ("172.17.0.1", "docker0"), ("192.168.5.20", "eth0")),
            ("lo", "docker0", "eth0"),
        ),
    ],
    ids=["one lan address", "docker0 up, listed first"],
)
def test_with_no_route_out_the_lan_address_is_named(tmp_path, v4, up):
    """A lab network with no default gateway: the box's own address on it."""
    rc, out = _run(
        tmp_path,
        "0.0.0.0",
        listed=" ".join(a for a, _ in v4 if a != "127.0.0.1"),
        v4=v4,
        up=up,
        cert=("IP:192.168.5.20",),
    )
    assert rc == 0, out
    _names(out, "192.168.5.20", "192.168.5.20")


@pytest.mark.parametrize(
    ("bind", "listed", "routes", "family", "extra"),
    [
        ("::", "192.0.2.5 10.0.0.2", {"4": "192.0.2.5"}, "IPv6", {}),
        ("::", "192.0.2.5 fe80::1", {"4": "192.0.2.5", "6": "fe80::1"}, "IPv6", {}),
        ("0.0.0.0", "2001:db8::7", {"6": "2001:db8::7"}, "IPv4", {}),
        (
            "0.0.0.0",
            "172.17.0.1",
            {},
            "IPv4",
            {"v4": (("172.17.0.1", "docker0"),), "up": ("docker0",)},
        ),
        (
            "::",
            "192.0.2.5 2001:db8:7::5",
            {"4": "192.0.2.5"},
            "IPv6",
            {
                "up": ("tailscale0",),
                "if_inet6": (inet6("2001:db8:7::5", "tailscale0", 0x80),),
            },
        ),
    ],
    ids=[
        "ipv6 bind, ipv4 only",
        "ipv6 bind, link-local only",
        "ipv4 bind, ipv6 only",
        "no route, only docker0",
        "no ipv6 route, ipv6 only on tailscale0",
    ],
)
def test_no_address_of_the_bind_s_family_prints_no_url_and_says_why(
    tmp_path, bind, listed, routes, family, extra
):
    rc, out = _run(
        tmp_path, bind, listed=listed, routes=routes, cert=("IP:192.0.2.1",), **extra
    )
    assert rc == 0, out
    _no_url(out, tmp_path)
    warned = [s for s in out.splitlines() if s.startswith("[WARN] ")]
    assert len(warned) == 1 and f"no {family} address" in warned[0], out
    lines = out.splitlines()
    said = lines[lines.index(warned[0]) + 1].split(" (")[0]  # what hostname -I lists
    assert said == f"  hostname -I lists: {listed}", out
    assert lines[lines.index(warned[0]) + 2] == GIVE.format(family), out
    first = listed.split()[0]  # ssh reaches the box by any address it has
    assert out.splitlines()[-1].endswith(f"@{first}"), out


def test_a_kept_certificate_that_doesn_t_name_the_address_gives_one_line_and_no_url(
    tmp_path,
):
    """A re-run that kept a certificate made for another address: a client couldn't verify
    the gateway at this one, so no URL and no join code, and one line that says so."""
    rc, out = _run(
        tmp_path, "0.0.0.0", routes={"4": "192.0.2.5"}, cert=("IP:198.51.100.7",)
    )
    assert rc == 0, out
    _no_url(out, tmp_path)
    warned = [s for s in out.splitlines() if s.startswith("[WARN] ")]
    assert warned == [
        "[WARN] The existing certificate doesn't cover this machine's address"
        " (192.0.2.5), so a client can't join with it."
    ], out
    home = tmp_path / "home"
    assert (
        f"  To make new certificates for this address, delete {home}/.vhir/tls/"
        " and run setup-sift.sh --remote again."
    ) in out.splitlines(), out


def test_an_ipv6_address_makes_no_windows_join_code_and_says_why(tmp_path):
    rc, out = _run(tmp_path, "::", routes={"6": "2001:db8::7"})
    assert rc == 0, out
    assert WINDOWS in out.splitlines(), out
    assert not (tmp_path / "asked").exists(), "the Windows question was asked"
    assert _calls(tmp_path) == 1 and "-GatewayHost" not in out, out


def test_an_ipv4_address_still_offers_the_windows_join_code(tmp_path):
    rc, out = _run(tmp_path, "0.0.0.0", routes={"4": "192.0.2.5"})
    assert rc == 0, out
    assert (tmp_path / "asked").read_text() == (
        "Will you connect a Windows forensic workstation?\n"
    )
    assert _calls(tmp_path) == 2 and WINDOWS not in out, out


# The printed lines run in the examiner's own shell: zsh (macOS's default) and bash with
# failglob refuse a word that reads as a pattern and matches no file
SHELLS = {
    "bash failglob": ["bash", "-O", "failglob", "-c"],
    "sh": ["sh", "-c"],
    "zsh": ["zsh", "-c"],
}


@pytest.mark.parametrize("shell", SHELLS.values(), ids=SHELLS.keys())
def test_the_ipv6_join_lines_pasted_into_a_shell_give_their_words(tmp_path, shell):
    if shutil.which(shell[0]) is None:
        pytest.skip(f"{shell[0]} is not installed")
    rc, out = _run(tmp_path, "::", routes={"6": "2001:db8::7"})
    assert rc == 0, out
    lines = out.splitlines()
    unix = next(s for s in lines if s.startswith("    Linux, macOS: "))
    linux = lines.index("  Linux (full support):")
    pasted = {
        "scp": unix.split(": ", 1)[1],
        "curl": lines[linux + 1].strip().rstrip("\\") + lines[linux + 2].strip(),
    }
    here = tmp_path / "cwd"  # an empty folder: no file a pattern could match
    here.mkdir()
    # each command is a shell function that prints the words it was given, one a line
    fns = "".join(
        f'{c}() {{ printf "%s\\n" {c} "$@"; }}\n'
        for c in ("mkdir", "scp", "curl", "bash")
    )
    got = {}
    for name, line in pasted.items():
        ran = subprocess.run(
            [*shell, fns + line], cwd=here, capture_output=True, text=True, timeout=30
        )
        assert ran.returncode == 0, (line, ran.stderr)
        got[name] = ran.stdout.splitlines()
    assert got["scp"][-3:-1] == [
        "scp",
        "examiner@[2001:db8::7]:.vhir/tls/ca-cert.pem",
    ], got
    assert got["scp"][-1].endswith("/.vhir/tls/"), got
    assert got["curl"][-5:] == [
        "bash",
        "-s",
        "--",
        "--sift=https://[2001:db8::7]:4508",
        "--code=ABCD-EFGH",
    ], got
