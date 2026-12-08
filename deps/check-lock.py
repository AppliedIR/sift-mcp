"""Check a Valhuntir venv against the dependency lock.

Run it with the venv's own python, so the lock's markers are evaluated for
that interpreter:

    <venv>/bin/python deps/check-lock.py --installed  before the first locked install
    <venv>/bin/python deps/check-lock.py --strict     after the locked installs
    <venv>/bin/python deps/check-lock.py --final      right after --strict
    <venv>/bin/python deps/check-lock.py --cuda-leftovers
    <venv>/bin/python deps/check-lock.py --opencti-leftovers

--opencti-leftovers prints pycti and what it brought in (at any depth) that
nothing else installed requires, one name per line: what `vhir update` offers
to remove, and what --final's command removes.

--cuda-leftovers prints the CUDA-family packages (nvidia-*, cuda-*, triton)
the lock doesn't pin and nothing outside them requires, one "name bytes" line
each, requirers first: what a switch to CPU PyTorch leaves behind. --final
prints them with their size and the commands that remove them; nothing here
deletes them (`vhir update` offers to, asking first).

--installed prints the installed packages the lock names (pip's seeds, what
an earlier OpenCTI install pulled in). The first locked install takes them
as requirements, so -c moves them to the lock along with everything it
installs; nothing else would touch them. Every released `vhir update` runs it
before installing anything and stops when it fails, so it fails at once,
starting no process, while another install or update holds
~/.vhir/install.lock, or when the venv's python is older than 3.11 or a
pre-release: then it names the setup-sift.sh run that moves the venv to a
Python 3.11 or later, with the install's tier and examiner, and exits 3, its
own code, on which quickstart-lite.sh prints nothing more. quickstart-lite.sh
runs it with --lite: the text then moves the venv aside and names Lite's own
re-run.

The contract for every caller (setup-sift.sh, quickstart-lite.sh, `vhir
update`): --strict and then --final pass after the locked installs.

--strict first removes leftovers: packages `uv pip check` names that are
installed, not editable, not in the lock, and required by no installed
package (under any marker). An earlier install's plugin for a version the
lock moved away from is one; each removed is named. Then it fails when any
installed package is at a version other than the lock's, naming each one
and the command that repairs it. Both run `uv pip check`, which must pass.
Both list installed packages the lock doesn't name, for information.

OpenCTI's old client, pycti, is no longer used. An install from before may
still have it, and what it brought in (fastapi; boto3 and what boto3 brought
in): none is removed here, their own unmet requirements don't fail the check,
and --final prints the one command that removes them all.
"""

from __future__ import annotations

import argparse
import fcntl
import importlib.metadata
import json
import os
import platform
import re
import shlex
import subprocess
import sys
import sysconfig
import time
from pathlib import Path

PIN = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)\s*(?:;\s*([^\\]+?))?\s*\\?$"
)
# OpenCTI's old client: left installed by earlier installs, used by nothing.
PYCTI = "pycti"
# What GPU PyTorch brings; the CPU build needs none of it.
CUDA_FAMILY = re.compile(r"^(nvidia-.+|cuda-.+|triton)$")
LOCK_HELD = (
    "Another Valhuntir install or update is running (~/.vhir/install.lock)."
    " Let it finish, then re-run: {}"
)
# --installed's exit code for the Python refusal: quickstart-lite.sh prints
# nothing more on it (a released vhir update still prefixes its own line)
PYTHON_REFUSED = 3


def _name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _marker_holds(marker: str) -> bool:
    # Imported here, not at the top: --installed's lock and Python checks run
    # first, and a venv setup-sift.sh didn't make can hold neither of these
    try:
        from packaging.markers import Marker
    except ImportError:  # not every venv has packaging; pip's copy is the same code
        from pip._vendor.packaging.markers import Marker
    return Marker(marker).evaluate()


def locked_versions(lock: Path) -> dict[str, str]:
    """The lock's version of each package, for this interpreter."""
    pins = {}
    for line in lock.read_text().splitlines():
        m = PIN.match(line)
        if m and (m.group(3) is None or _marker_holds(m.group(3))):
            pins[_name(m.group(1))] = m.group(2)
    return pins


def _editable(dist: importlib.metadata.Distribution) -> bool:
    try:
        url = json.loads(dist.read_text("direct_url.json") or "{}")
    except ValueError:
        return False
    return bool(url.get("dir_info", {}).get("editable"))


def installed_versions(site: list[str]) -> dict[str, str]:
    """Every non-editable package in the venv (the first-party ones are editable)."""
    found = {}
    for dist in importlib.metadata.distributions(path=site):
        name = dist.metadata["Name"]
        if name and not _editable(dist):
            found.setdefault(_name(name), dist.version)
    return found


def _required_names(site: list[str]) -> set[str]:
    """Every name any installed package requires, under any marker or extra."""
    names = set()
    for dist in importlib.metadata.distributions(path=site):
        for req in dist.requires or []:
            m = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", req)
            if m:
                names.add(_name(m.group(0)))
    return names


def _brought_by_pycti(site: list[str], pins: dict) -> set[str]:
    """What pycti requires outside any extra, and what those require, at any
    depth: installed with it. A locked package's requirements are the lock's,
    so the walk doesn't go through one (it may itself be in the set)."""
    reqs: dict[str, list[str]] = {}
    for dist in importlib.metadata.distributions(path=site):
        reqs.setdefault(_name(dist.metadata["Name"] or ""), [
            _name(m.group(0)) for r in dist.requires or []
            if "extra" not in r.partition(";")[2]
            and (m := re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", r))])  # fmt: skip
    found: set[str] = set()
    todo = list(reqs.get(PYCTI, []))
    while todo:
        n = todo.pop()
        if n in found or n == PYCTI or n not in reqs:  # not installed: adds nothing
            continue
        found.add(n)
        if n not in pins:
            todo += reqs[n]
    return found


def _requirers(site: list[str], names, but) -> dict[str, list[str]]:
    """Which installed packages (but `but`) require each of `names` outside any
    extra (one asked for only with an extra isn't installed for it)."""
    by: dict[str, list[str]] = {}
    for dist in importlib.metadata.distributions(path=site):
        who = dist.metadata["Name"] or ""
        for req in dist.requires or [] if _name(who) not in but else []:
            if "extra" in req.partition(";")[2]:
                continue
            m = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", req)
            if (
                m
                and _name(m.group(0)) in names
                and who not in by.get(_name(m.group(0)), [])
            ):
                by.setdefault(_name(m.group(0)), []).append(who)
    return {n: sorted(w) for n, w in by.items()}


def opencti_leftovers(site: list[str], pins: dict, have: dict) -> tuple[list, dict]:
    """pycti and what it brought in that nothing else installed requires
    (outside any extra), and {name: what else requires it} for the rest (for
    pycti alone when something else requires it)."""
    if PYCTI not in have:
        return [], {}
    brought = (_brought_by_pycti(site, pins) & set(have)) - set(pins)
    gone = set(brought)
    while True:  # one kept because something needs it keeps what it requires too
        used = _requirers(site, gone | {PYCTI}, but={PYCTI} | gone)
        if PYCTI in used:  # something else needs pycti: none of it is left over
            return [], {PYCTI: used[PYCTI]}
        if not gone & set(used):
            break
        gone -= set(used)
    return [PYCTI, *sorted(gone)], _requirers(site, brought - gone, but={PYCTI} | gone)


def _cpu_lock(lock: Path) -> bool:
    """The CPU-PyTorch variant (regen-lock.sh marks it in the header)."""
    return any(
        x.startswith("# variant") and " cpu" in x for x in lock.read_text().splitlines()
    )


def cuda_leftovers(site: list[str], pins: dict[str, str], have: dict) -> list[str]:
    """CUDA-family packages the lock doesn't pin and that no installed package
    outside the set requires (repeated until stable), requirers first, so
    stopping a single uninstall partway still leaves consistent requirements."""
    reqs: dict[str, set[str]] = {}
    for dist in importlib.metadata.distributions(path=site):
        if dist.metadata["Name"]:
            names = reqs.setdefault(_name(dist.metadata["Name"]), set())
            for req in dist.requires or []:
                m = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", req)
                if m:
                    names.add(_name(m.group(0)))
    left = {n for n in have if CUDA_FAMILY.match(n) and n not in pins}
    while True:
        needed = {r for n, rs in reqs.items() if n not in left for r in rs}
        if not left & needed:
            break
        left -= needed
    order = []
    while left:
        inner = {r for n in left for r in reqs.get(n, ())}
        step = sorted(left - inner) or sorted(left)  # a cycle: any order
        order += step
        left -= set(step)
    return order


def _size(site: list[str], names: list[str]) -> int:
    """Bytes the named packages' RECORDs list."""
    total = 0
    for dist in importlib.metadata.distributions(path=site):
        if dist.metadata["Name"] and _name(dist.metadata["Name"]) in names:
            total += sum(f.size or 0 for f in dist.files or [])
    return total


def remove_leftovers(site: list[str], pins: dict[str, str], have: dict) -> list[str]:
    """Uninstall what conflicts, isn't the lock's and nothing needs."""
    check = subprocess.run(
        ["uv", "pip", "check", "--python", sys.executable],
        capture_output=True,
        text=True,
    )
    named = {
        _name(n)
        for n in re.findall(
            r"The package `([^`]+)` requires `[^`]+`, but `[^`]+` is installed",
            check.stdout + check.stderr,
        )
    }
    stale = sorted((named & set(have)) - set(pins) - _required_names(site) - {PYCTI})
    if stale:
        subprocess.run(
            ["uv", "pip", "uninstall", "--python", sys.executable, *stale], check=True
        )
        # It may be the user's own package: say how to put it back.
        specs = [f"{n}=={have[n]}" for n in stale]
        rule = "=" * 66
        print(
            f"\n  {rule}\n  REMOVED {', '.join(specs)}: it conflicted with the"
            " dependency lock and nothing installed needs it.\n  If you added it"
            " yourself, reinstall it (this moves locked packages off the lock, and"
            " the next install or update removes it again):\n"
            f"    uv pip install --python {shlex.quote(sys.executable)}"
            f" {' '.join(shlex.quote(x) for x in specs)}\n  {rule}",
            file=sys.stderr,
            flush=True,
        )
    return stale


def _uv_version() -> str:
    try:
        out = subprocess.run(
            ["uv", "--version"], capture_output=True, text=True, timeout=30
        )
        return out.stdout.split()[1] if out.returncode == 0 else "unknown"
    except (OSError, IndexError, subprocess.SubprocessError):
        return "unknown"


def _holder_is_ancestor() -> bool:
    """VHIR_INSTALL_LOCK_PID, the lock holder's pid, is this process or an
    ancestor of it: setup-sift.sh and update run --installed under their lock."""
    holder = os.environ.get("VHIR_INSTALL_LOCK_PID", "")
    if not holder.isdigit():
        return False
    pid = os.getpid()
    for _ in range(256):
        if pid == int(holder):
            return True
        if pid <= 1:
            return False
        try:  # the parent pid is the second field after the ")" of the name
            stat = Path(f"/proc/{pid}/stat").read_text()
            pid = int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            return False
    return False


def _lock_held() -> bool:
    """Another install or update holds ~/.vhir/install.lock. The file is never
    made here, and the shared lock taken to test it goes with the close."""
    try:
        fd = os.open(Path.home() / ".vhir" / "install.lock", os.O_RDONLY)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return not _holder_is_ancestor()
    except OSError:
        return False
    finally:
        os.close(fd)


def _path_flags(manifest: dict) -> list[str]:
    """--install-dir, --venv and --port for each the install records with a
    value other than setup-sift.sh's default. A key the manifest lacks is
    taken as the default."""
    vhir = Path.home() / ".vhir"
    flags = []
    for flag, key, default in (
        ("--install-dir", "source", vhir / "src" / "sift-mcp"),
        ("--venv", "venv", vhir / "venv"),
    ):
        # setup-sift.sh records each path as realpath -m gives it
        value = manifest.get(key)
        if not isinstance(value, str) or not value:
            continue
        if os.path.realpath(value) != os.path.realpath(default):
            flags.append(f"{flag}={value}")
    port = manifest.get("gateway_port")
    if port is not None and str(port) != "4508":
        flags.append(f"--port={port}")
    return flags


def _rerun() -> str:
    """The setup-sift.sh run that keeps the install's choices, which setup
    would ask again: its tier, config.yaml's examiner, and the paths and port
    it was made with (the same re-run vhir update's stop texts print; the
    lock-held text and the Python refusal here print it too). Never
    -y: under --custom it would answer the package questions with their
    defaults."""
    vhir = Path.home() / ".vhir"
    try:
        manifest = json.loads((vhir / "manifest.json").read_text())
    except (OSError, ValueError):
        manifest = {}
    source = manifest.get("source") or Path(__file__).resolve().parent.parent
    parts = [f"{source}/setup-sift.sh"]
    if tier := manifest.get("tier"):
        parts.append(f"--{tier}")
    try:
        config = (vhir / "config.yaml").read_text()
    except OSError:
        config = ""
    for line in config.splitlines():  # the examiner line setup-sift.sh writes
        key, sep, value = line.partition(":")
        if sep and key == "examiner":
            if examiner := value.split(" #")[0].strip().strip("'\""):
                parts.append(f"--examiner={examiner}")
            break
    parts += _path_flags(manifest)
    return " ".join(shlex.quote(p) for p in parts)


def _has_opencti(site: list[str]) -> bool:
    return any(
        _name(dist.metadata["Name"] or "") == "opencti-mcp"
        for dist in importlib.metadata.distributions(path=site)
    )


def _lite_rerun(site: list[str]) -> str:
    """Moving this venv aside, then the quickstart-lite.sh run that makes a new
    one: with the PyTorch build lite-install.json records (a new venv has none
    to keep), and --opencti when this venv has it (a new one gets it only when
    asked; its .mcp.json entry stays either way)."""
    venv = sys.prefix
    # the time in the name: it can't exist already, so mv doesn't move into it
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    aside = f"{venv}.py{platform.python_version()}-{stamp}"
    parts = [f"{Path(__file__).resolve().parent.parent}/quickstart-lite.sh"]
    try:
        marker = json.loads((Path.home() / ".vhir" / "lite-install.json").read_text())
    except (OSError, ValueError):
        marker = {}
    torch = marker.get("torch_variant") if isinstance(marker, dict) else None
    if torch in ("cpu", "gpu"):
        parts.append(f"--{torch}")
    if _has_opencti(site):
        parts.append("--opencti")
    run = " ".join(shlex.quote(p) for p in parts)
    return f"mv {shlex.quote(venv)} {shlex.quote(aside)} && {run}"


def _python_refusal(site: list[str], lite: bool = False) -> str | None:
    """Why this venv can't take this release (older than 3.11, or a
    pre-release), with the setup-sift.sh re-run, or under --lite with Lite's;
    None when it can."""
    v = sys.version_info
    if tuple(v[:2]) >= (3, 11) and v[3] == "final":
        return None
    if lite:  # quickstart-lite.sh keeps an existing venv: a new one is made
        return (
            f"This environment runs Python {platform.python_version()}, and"
            " Valhuntir Lite now needs a released Python 3.11 or later. Stop"
            " using Valhuntir Lite until quickstart-lite.sh has made a new"
            " environment: a new Claude Code session would start its tools with"
            " the new code on the old Python. Move this environment aside and"
            " re-run quickstart-lite.sh, which makes a new one on a released"
            f" Python 3.11 or later: {_lite_rerun(site)}"
        )
    # vhir update's own stop text minus "The update stopped.". An older update
    # runs it after it pulled the new code, so that code is already on this
    # old Python
    return (
        f"This environment runs Python {platform.python_version()}, and"
        " Valhuntir now needs a released Python 3.11 or later. Stop using"
        " Valhuntir until setup-sift.sh has run: its tools would start the new"
        " code on the old Python. Don't restart the gateway or reboot meanwhile."
        f" Re-run setup-sift.sh, which sets that up: {_rerun()}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--strict", action="store_true")
    mode.add_argument("--final", action="store_true")
    mode.add_argument("--installed", action="store_true")
    mode.add_argument("--cuda-leftovers", action="store_true")
    mode.add_argument("--opencti-leftovers", action="store_true")
    parser.add_argument(
        "--lock", type=Path, default=Path(__file__).with_name("vhir.lock")
    )
    # The site-packages to read; the running interpreter's by default.
    parser.add_argument("--site", action="append")
    # quickstart-lite.sh's --installed: the Python refusal names Lite's re-run
    parser.add_argument("--lite", action="store_true")
    args = parser.parse_args(argv)

    lock = args.lock.resolve()
    site = args.site or sorted(
        {sysconfig.get_paths()["purelib"], sysconfig.get_paths()["platlib"]}
    )
    if args.installed:  # before anything is read: one line, at once, no process
        if _lock_held():
            print(LOCK_HELD.format(_rerun()), file=sys.stderr)
            return 1
        if refusal := _python_refusal(site, lite=args.lite):
            print(refusal, file=sys.stderr)
            return PYTHON_REFUSED
    pins = locked_versions(lock)
    have = installed_versions(site)
    if args.installed:
        print(" ".join(sorted(n for n in have if n in pins)))
        return 0
    if args.opencti_leftovers:  # what update offers to remove, one per line
        for n in opencti_leftovers(site, pins, have)[0]:
            print(n)
        return 0
    if args.cuda_leftovers:
        for n in cuda_leftovers(site, pins, have):
            print(n, _size(site, [n]))
        return 0
    print(f"  Dependency check against {lock} (uv {_uv_version()})", flush=True)
    if args.strict and remove_leftovers(site, pins, have):
        have = installed_versions(site)
    differ = {
        n: (v, pins[n]) for n, v in sorted(have.items()) if n in pins and pins[n] != v
    }
    extra = sorted(n for n in have if n not in pins)
    py = sys.executable

    failed = False
    pycti = have.get(PYCTI)
    check = subprocess.run(
        ["uv", "pip", "check", "--python", py], capture_output=True, text=True
    )
    output = (check.stdout + check.stderr).rstrip()
    # Only pycti's own requirements unmet, and those of what it brought in
    # (fastapi, botocore): leftovers nothing here uses. Any other conflict
    # still fails.
    conflicted = {
        _name(n) for n in re.findall(r"The package `([^`]+)` requires", output)
    }
    pycti_tree = {PYCTI} | _brought_by_pycti(site, pins) - set(pins) if pycti else set()
    pycti_only = bool(conflicted) and conflicted <= pycti_tree
    if check.returncode != 0 and not pycti_only:
        print(
            "  DEPENDENCY CHECK FAILED: installed packages conflict:",
            file=sys.stderr,
        )
        print(output, file=sys.stderr)
        failed = True
    if pycti and args.final:
        held = (
            ", and pycti 6 requires starlette and uvicorn below the lock's versions"
            if pycti.split(".")[0] == "6"
            else ""
        )
        # The one command, for the list `vhir update` offers: removing pycti
        # alone would leave what it brought in, and their conflicts, behind.
        removable, used_by = opencti_leftovers(site, pins, have)
        todo = (
            " To remove it and what only it brought in: uv pip uninstall --python"
            f" {shlex.quote(py)} {' '.join(shlex.quote(n) for n in removable)}"
            if removable
            else f" It is also required by {', '.join(used_by[PYCTI])}, so nothing"
            " is offered for removal."
        )
        print(
            f"  pycti {pycti} is installed but no longer needed: opencti-mcp talks"
            f" to OpenCTI directly{held}.{todo}"
        )
        for n, by in sorted(used_by.items()):  # never advised away: something uses it
            unmet = "; its own requirements aren't met" if n in conflicted else ""
            if n != PYCTI:
                print(f"  {n}: also required by {', '.join(by)}{unmet}")

    if differ:
        print(
            f"  DEPENDENCY CHECK FAILED: {len(differ)} package(s) differ from the lock:",
            file=sys.stderr,
        )
        for n, (v, want) in differ.items():
            print(f"    {n} installed {v}, lock {want}", file=sys.stderr)
        repair = " ".join(
            shlex.quote(f"{n}=={want}") for n, (_, want) in differ.items()
        )
        # 2.14.0+cpu satisfies ==2.14.0, and the CPU lock's torch is on the
        # PyTorch index: without these the line repairs nothing.
        repair += "".join(f" --reinstall-package {shlex.quote(n)}" for n in differ)
        if _cpu_lock(lock):
            repair += " --torch-backend cpu"
        print("  Repair:", file=sys.stderr)
        print(
            f"    uv pip install --python {shlex.quote(py)} -c {shlex.quote(str(lock))}"
            f" -b {shlex.quote(str(lock))} {repair}",
            file=sys.stderr,
        )
        failed = True

    if extra:
        print(
            f"  Installed but not in the lock (earlier installs or added by hand): {', '.join(extra)}"
        )
    leftovers = cuda_leftovers(site, pins, have) if args.final else []
    if leftovers:
        names = " ".join(shlex.quote(n) for n in leftovers)
        # The venv's files are links into uv's cache: the disk comes back
        # only once the cache copies go too. Only these names: cleaning
        # torch's would break a venv that links its CPU torch into the cache.
        print(
            "  CUDA-family packages this lock doesn't install (check none are"
            f" yours): {', '.join(leftovers)}"
            f" ({_size(site, leftovers) / 1e9:.1f} GB in the venv, freed on disk only"
            " after the cache clean). Nothing removed them; to remove them:\n"
            f"    uv pip uninstall --python {shlex.quote(py)} {names}\n"
            f"    uv cache clean {names}"
        )
    if not failed and args.strict:  # every caller runs --final next: once per run
        print(
            f"  Dependencies match the lock: {len(have) - len(extra) - len(differ)} packages"
        )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
