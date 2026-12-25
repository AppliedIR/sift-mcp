"""setup-sift.sh's source step on real git repos: which commits it installs.

The step runs as written in the installer, with GitHub's addresses pointed at
local bare repos. The release reader is the vhir repo's own release.py.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import vhir_cli.release

SCRIPT = (Path(__file__).parent.parent / "setup-sift.sh").read_text()
START = SCRIPT.index('INSTALL_DIR=$(realpath -m "$INSTALL_DIR")')
STEP = SCRIPT[START : SCRIPT.index("# ====", START)]
READER = Path(vhir_cli.release.__file__).read_text()
PUBLIC = {
    "sift-mcp": "sift-mcp",
    "vhir": "Valhuntir",
    "opensearch-mcp": "opensearch-mcp",
}


class World:
    def __init__(self, tmp):
        self.tmp, self.src = tmp, tmp / "home" / ".vhir" / "src"
        (tmp / "home").mkdir()
        self.config = tmp / "gitconfig"
        self.config.write_text(
            "[user]\n\tname = t\n\temail = t@example.com\n"
            f'[url "{tmp}/public/"]\n\tinsteadOf = https://github.com/AppliedIR/\n'
        )
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(tmp / "home"),
            "GIT_CONFIG_GLOBAL": str(self.config),
            "GIT_CONFIG_SYSTEM": os.devnull,
        }
        for name, public in PUBLIC.items():
            (tmp / "dev" / name).mkdir(parents=True)
            self.git(tmp, "init", "-q", "--bare", "-b", "main", f"public/{public}.git")
            self.git(tmp / "dev" / name, "init", "-q", "-b", "main")
            url = str(tmp / "public" / f"{public}.git")
            self.git(tmp / "dev" / name, "remote", "add", "origin", url)

    def git(self, path, *args):
        r = subprocess.run(
            ["git", "-C", str(path), *args],
            capture_output=True,
            text=True,
            env=self.env,
        )
        assert r.returncode == 0, r.stderr
        return r.stdout.strip()

    def commit(self, name, files):
        for file, text in files.items():
            path = self.tmp / "dev" / name / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.git(self.tmp / "dev" / name, "add", "-A")
        self.git(self.tmp / "dev" / name, "commit", "-q", "-m", "x")

    def push(self, name, tag=""):
        dev = self.tmp / "dev" / name
        self.git(dev, "push", "-q", "origin", "main")
        if tag:
            self.git(dev, "tag", tag)
            self.git(dev, "push", "-q", "origin", tag)

    def publish(self, version, skip=()):
        for name in ("sift-mcp", "opensearch-mcp"):
            self.commit(name, {"code.txt": version})
            if name not in skip:
                self.push(name, f"v{version}")
        commits = {
            n: self.git(self.tmp / "dev" / n, "rev-parse", "HEAD")
            for n in ("sift-mcp", "opensearch-mcp")
        }
        manifest = {
            "schema": 1,
            "version": version,
            "min_update_from": "0.6.7",
            "commits": {**commits, "wintools-mcp": "a" * 40},
        }
        self.commit(
            "vhir",
            {
                "release.json": json.dumps(manifest),
                "src/vhir_cli/release.py": READER,
                "pyproject.toml": f'version = "{version}"\n',
            },
        )
        self.push("vhir", f"v{version}")
        self.released = self.dev_heads()

    def later_work(self):
        for name in PUBLIC:
            self.commit(name, {"code.txt": "later"})
            self.push(name)

    def dev_heads(self):
        return {n: self.git(self.tmp / "dev" / n, "rev-parse", "HEAD") for n in PUBLIC}

    def heads(self):
        return {
            n: self.git(self.src / n, "rev-parse", "HEAD")
            for n in PUBLIC
            if (self.src / n / ".git").exists()
        }

    def install(self, opensearch=True, from_main=False):
        script = "\n".join(
            [
                "set -euo pipefail",
                'realpath() { python3 -c "import os,sys;print(os.path.realpath(sys.argv[1]))" "${@: -1}"; }',
                *(
                    f'{f}() {{ echo "{f}: $*"; }}'
                    for f in ("info", "ok", "warn", "err")
                ),
                'INSTALL_DIR="$HOME/.vhir/src/sift-mcp"',
                f"INSTALL_OPENSEARCH_FLAG={str(opensearch).lower()}",
                f"FROM_MAIN={str(from_main).lower()}",
                STEP,
                "echo REACHED THE INSTALL",
            ]
        )
        r = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, env=self.env
        )
        out = r.stdout + r.stderr
        assert (r.returncode == 0) == ("REACHED THE INSTALL" in out), out
        return r.returncode, out


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def test_a_new_install_is_the_release_not_main(world):
    world.publish("0.6.7")
    world.later_work()
    rc, out = world.install()
    assert rc == 0 and "Valhuntir 0.6.7 is the latest release" in out
    assert world.heads() == world.released
    for name in PUBLIC:  # vhir update needs the branch, and a clean checkout
        assert world.git(world.src / name, "symbolic-ref", "--short", "HEAD") == "main"
        assert world.git(world.src / name, "status", "--short") == ""


def test_opensearch_is_cloned_only_when_asked_for(world):
    world.publish("0.6.7")
    assert world.install(opensearch=False)[0] == 0
    assert set(world.heads()) == {"sift-mcp", "vhir"}


def test_a_second_run_moves_to_the_new_release(world):
    world.publish("0.6.7")
    world.install()
    world.publish("0.6.8")
    rc, _ = world.install(opensearch=False)  # there already: updated without the flag
    assert rc == 0 and world.heads() == world.released


def test_a_release_still_being_published_installs_nothing_then_works(world):
    world.publish("0.6.7", skip=["opensearch-mcp"])
    world.later_work()
    for _ in range(2):  # the clones left by the first run aren't taken as an install
        rc, out = world.install()
        assert rc == 1 and "opensearch-mcp has no v0.6.7 yet" in out
        assert "Nothing was installed" in out
    dev = world.tmp / "dev" / "opensearch-mcp"
    world.git(dev, "tag", "v0.6.7", world.released["opensearch-mcp"])
    world.git(dev, "push", "-q", "origin", "v0.6.7")
    assert world.install()[0] == 0 and world.heads() == world.released


def test_no_numbered_release_stops_unless_main_is_asked_for(world):
    for name in PUBLIC:
        world.commit(name, {"code.txt": "one"})
        world.push(name)
    rc, out = world.install()
    assert rc == 1 and "No numbered release is published yet" in out
    rc, out = world.install(from_main=True)
    assert rc == 0 and "development code" in out
    assert world.heads() == world.dev_heads()


def test_from_main_follows_main(world):
    world.publish("0.6.7")
    world.install()
    world.later_work()
    assert world.install(from_main=True)[0] == 0
    assert world.heads() == world.dev_heads()
    # and the plain installer doesn't take it back
    rc, out = world.install()
    assert rc == 0 and "newer than the latest release" in out
    assert world.heads() == world.dev_heads()


def test_checked_out_commits_are_left_alone(world):
    # how the Workstation image and test machines place their own code
    world.publish("0.6.7")
    world.install()
    for name in PUBLIC:
        world.git(world.src / name, "checkout", "-q", "--detach")
    before = world.heads()
    world.publish("0.6.8")
    rc, out = world.install()
    assert rc == 0 and world.heads() == before and "development code" in out


@pytest.mark.parametrize("name", list(PUBLIC))
def test_local_changes_in_one_repo_keep_all_of_them(world, name):
    world.publish("0.6.7")
    world.install()
    before = world.heads()
    world.publish("0.6.8")
    (world.src / name / "code.txt").write_text("mine")
    if name == "vhir":  # it has no code.txt
        (world.src / name / "pyproject.toml").write_text("mine")
    rc, out = world.install()
    assert rc == 0 and world.heads() == before
    assert f"local changes in {name}" in out and "existing code" in out


def test_offline_keeps_the_existing_code(world):
    world.publish("0.6.7")
    world.install()
    before = world.heads()
    (world.tmp / "public" / "sift-mcp.git").rename(world.tmp / "away")
    rc, out = world.install()
    assert rc == 0 and world.heads() == before
    assert "Could not fetch sift-mcp" in out


def test_a_folder_that_is_not_a_repo_stops(world):
    world.publish("0.6.7")
    (world.src / "vhir").mkdir(parents=True)
    rc, out = world.install()
    assert rc == 1 and "exists but is not a git repository" in out


def test_the_recorded_packages_are_the_installed_ones():
    record = SCRIPT[SCRIPT.index("packages = {}\npkg_list = [") :]
    record = record[: record.index("git_hashes = {}")]
    assert '("case-dashboard", "case_dashboard")' in record
