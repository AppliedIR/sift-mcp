"""Stand-ins for the tests of deps/python-choice.sh and setup's venv block.

A fake interpreter is a shell script that runs FAKEPY with this test's
python: it answers -I, -c CODE (with sys.version_info and sys.version
replaced) and --version as the release it stands for would. The fake uv
logs every call with the two uv variables the helper must export, finds and
installs a private 3.12 under UV_PYTHON_INSTALL_DIR, and makes a venv by
copying the --python interpreter. With STUB_UV_MARK and STUB_UV_PIP_SLEEP,
`pip install` writes its pid to the mark and becomes `sleep N` until a
signal or the end of N. With STUB_UV_TRACK set it keeps which
packages each venv has, in VENV/.stub-pkgs: `pip install -e .../<name>`
adds <name>-mcp, and `pip show NAME` answers from it (without, pip show
always finds the package). The fake systemctl keeps vhir-gateway's
state in a file. Nothing here reaches the network or the real ~/.vhir.
"""

from __future__ import annotations

import sys
from pathlib import Path

HELPER = Path(__file__).parent.parent / "deps" / "python-choice.sh"
SETUP = Path(__file__).parent.parent / "setup-sift.sh"

FAKEPY = """\
import collections
import sys

version, level, args = sys.argv[1], sys.argv[2], sys.argv[3:]
while args and args[0] in ("-I", "-E", "-s"):
    args.pop(0)
major, minor, micro = (int(x) for x in version.split("."))
if args[:1] == ["--version"]:
    print(f"Python {version}")
    sys.exit(0)
if args[:1] == ["-c"] and len(args) > 1:
    VersionInfo = collections.namedtuple(
        "VersionInfo", "major minor micro releaselevel serial"
    )
    sys.version_info = VersionInfo(major, minor, micro, level, 0)
    sys.version = f"{version} (stand-in)"
    sys.argv = ["-c", *args[2:]]
    exec(compile(args[1], "<string>", "exec"), {"__name__": "__main__"})
    sys.exit(0)
sys.exit(2)
"""

UV = r"""#!/bin/bash
echo "uv $* | DIR=${UV_PYTHON_INSTALL_DIR-} BIN=${UV_PYTHON_INSTALL_BIN-}" >> "$UVLOG"
[[ ${1-} == --version ]] && { echo "uv ${STUB_UV_VERSION:-0.9.2}"; exit 0; }
_venv_of() {  # the venv whose python --python names
  local a prev=
  for a; do [[ $prev == --python ]] && { echo "${a%/bin/python}"; return; }; prev=$a; done
}
case "${1-} ${2-}" in
  "python find")
    for p in "${UV_PYTHON_INSTALL_DIR:-/nonexistent}"/cpython-3.12*/bin/python3.12; do
      [[ -x $p ]] && { echo "$p"; exit 0; }
    done
    exit 2 ;;
  "python install")
    [[ -n ${STUB_UV_INSTALL_SLEEP-} ]] && exec sleep "$STUB_UV_INSTALL_SLEEP"
    [[ -n ${STUB_UV_FAIL_INSTALL-} ]] && { echo "error: download failed" >&2; exit 1; }
    d="$UV_PYTHON_INSTALL_DIR/cpython-3.12.8-linux-x86_64-gnu/bin"
    mkdir -p "$d" && cp "$STUB_PY312" "$d/python3.12"
    exit 0 ;;
  "pip install")
    # The mark gets this process's pid; with a sleep it then becomes `sleep N`,
    # so a signal meets the install itself, never a shell between commands.
    [[ -n ${STUB_UV_MARK-} ]] && echo "$$" > "$STUB_UV_MARK"
    [[ -n ${STUB_UV_PIP_SLEEP-} ]] && exec sleep "$STUB_UV_PIP_SLEEP"
    [[ -n ${STUB_UV_FAIL_PIP-} ]] && exit 1
    if [[ -n ${STUB_UV_TRACK-} ]]; then
      v=$(_venv_of "$@") prev=
      for a; do
        [[ $prev == -e ]] && mkdir -p "$v/.stub-pkgs" && touch "$v/.stub-pkgs/${a##*/}-mcp"
        prev=$a
      done
    fi
    exit 0 ;;
  "pip show")
    [[ -n ${STUB_UV_TRACK-} ]] || exit 0
    [[ -e "$(_venv_of "$@")/.stub-pkgs/${!#}" ]]
    exit ;;
esac
if [[ ${1-} == venv ]]; then
  shift; dest=$1; shift; py=
  while (($#)); do
    [[ $1 == --python ]] && { py=$2; shift; }
    shift
  done
  [[ -n ${STUB_UV_KILL_PARENT_ON_VENV-} ]] && kill -9 "$PPID"
  [[ -n ${STUB_UV_FAIL_VENV-} ]] && exit 1
  mkdir -p "$dest/bin" && cp "$py" "$dest/bin/python"
  exit 0
fi
exit 0
"""

SYSTEMCTL = r"""#!/bin/bash
echo "systemctl $*" >> "$SYSTEMCTL_LOG"
state=$(cat "$STUB_GW_STATE" 2>/dev/null || echo inactive)
for a; do
  case $a in
    is-active) [[ $state == active ]]; exit ;;
    stop)
      [[ -n ${STUB_RECORD-} && -f $STUB_RECORD ]] && echo "record-present" >> "$SYSTEMCTL_LOG"
      echo inactive > "$STUB_GW_STATE"; exit 0 ;;
    start) echo active > "$STUB_GW_STATE"; exit 0 ;;
  esac
done
exit 0
"""


class Fakes:
    """One test's stand-ins: a stub dir for PATH, a system dir, a HOME."""

    def __init__(self, root: Path):
        self.root = root
        self.stub = root / "stub"
        self.system = root / "usr-bin"
        self.home = root / "home"
        self.uvlog = root / "uv.log"
        self.sclog = root / "systemctl.log"
        self.gw = root / "gateway.state"
        for d in (self.stub, self.system, self.home / ".vhir"):
            d.mkdir(parents=True, exist_ok=True)
        self.fakepy = root / "fakepy.py"
        self.fakepy.write_text(FAKEPY)
        self._script(self.stub / "uv", UV)
        self._script(self.stub / "systemctl", SYSTEMCTL)
        self.py312 = self.python(root / "templates" / "python3.12", "3.12.8")
        self.uvlog.write_text("")
        self.sclog.write_text("")

    @staticmethod
    def _script(path: Path, text: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)
        return path

    def python(self, path: Path, version: str, level: str = "final") -> Path:
        """A stand-in interpreter at `path` that reports `version` `level`."""
        return self._script(
            path,
            f'#!/bin/bash\nexec "{sys.executable}" -I "{self.fakepy}"'
            f' {version} {level} "$@"\n',
        )

    def private(self) -> Path:
        """A private 3.12 already in ~/.vhir/python, as uv installs it."""
        d = self.home / ".vhir" / "python" / "cpython-3.12.8-linux-x86_64-gnu"
        return self.python(d / "bin" / "python3.12", "3.12.8")

    def env(self, **extra: str) -> dict[str, str]:
        env = {
            "PATH": f"{self.stub}:/usr/bin:/bin",
            "HOME": str(self.home),
            "UVLOG": str(self.uvlog),
            "SYSTEMCTL_LOG": str(self.sclog),
            "STUB_GW_STATE": str(self.gw),
            "STUB_PY312": str(self.py312),
        }
        env.update(extra)
        return env

    def uv_calls(self) -> list[str]:
        return self.uvlog.read_text().splitlines()

    def systemctl_calls(self) -> list[str]:
        return self.sclog.read_text().splitlines()
