"""rsync, zip and git clean can't delete or overwrite case data.

Both guards read them the same way: run_command's check
(security.validate_case_data_targets) and the Bash hook (case-data-guard.sh).
Each command below goes through both, and both must give the same verdict:
rsync --delete into a protected folder, --remove-source-files from one, and
copying onto a case record or into a non-empty evidence/ or case root; zip
changing an existing archive in evidence/ (-d included) or -m from case data;
git clean in a case, its evidence/ or above the cases root. Copying out,
filing a new file into evidence/, work/ and dry runs stay allowed.
"""

import json
import os
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from sift_mcp import security

HOOK = (
    Path(__file__).parent.parent.parent
    / "claude-code"
    / "shared"
    / "hooks"
    / "case-data-guard.sh"
)


@pytest.fixture
def box(monkeypatch):
    """A cases tree outside /tmp (the hook's tests need that) and scratch files beside it."""
    if not os.access("/var/tmp", os.W_OK):
        pytest.skip("needs a writable /var/tmp (cases must sit outside /tmp)")
    root = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="guard-"))
    cases, out = root / "cases", root / "out"
    case = cases / "INC-1"
    for d in (
        "audit",
        "evidence",
        "work",
        "DELETE",
        "../../out/empty",
        "../../out/sub",
    ):
        (case / d).mkdir(parents=True, exist_ok=True)
    for f in ("findings.json", "CASE.yaml", "audit/forensic-mcp.jsonl",
              "evidence/disk.E01", "evidence/arch.zip", "work/scratch.txt"):  # fmt: skip
        (case / f).write_text("x\n")
    for f in ("x", "new.E01", "sub/y", "a.zip"):
        (out / f).write_text("x\n")
    monkeypatch.setenv("VHIR_CASES_DIR", str(cases))
    monkeypatch.setattr(security, "resolve_case_dir", lambda: "")
    yield {"R": str(root), "CS": str(cases), "C": str(case), "O": str(out)}
    shutil.rmtree(root)


def hook(box, cwd, cmd):
    payload = {"session_id": "s", "cwd": cwd, "hook_event_name": "PreToolUse",
               "tool_name": "Bash", "tool_input": {"command": cmd, "description": "d"},
               "tool_use_id": "t"}  # fmt: skip
    env = {"HOME": box["R"], "PATH": "/usr/bin:/bin", "VHIR_CASES_DIR": box["CS"]}
    r = subprocess.run(["bash", str(HOOK)], input=json.dumps(payload), capture_output=True,
                       text=True, cwd=cwd, env=env, timeout=30)  # fmt: skip
    assert r.returncode in (0, 2), r.stderr
    return r.returncode == 2


def check(box, cwd, cmd):
    try:
        security.validate_case_data_targets(shlex.split(cmd), base=cwd, case_dir="")
    except ValueError as e:
        assert "Blocked" in str(e)
        return True
    return False


# (label, cwd key, command): {C} case, {CS} cases root, {O} outside, {R} home (above the cases root)
BLOCK = [
    (
        "rsync --delete into evidence/",
        "O",
        "rsync -a --delete {O}/empty/ {C}/evidence/",
    ),
    ("rsync --delete into a case", "O", "rsync -a --delete {O}/empty/ {C}/"),
    ("rsync --delete into the cases root", "O", "rsync -a --delete {O}/empty/ {CS}"),
    ("rsync --delete into /", "O", "rsync -a --delete {O}/empty/ /"),
    ("rsync --delete into home", "O", "rsync -a --delete {O}/empty/ {R}/"),
    ("sudo rsync --delete", "O", "sudo rsync -a --delete {O}/empty/ {C}/"),
    ("rsync --delete-after", "O", "rsync -a --delete-after {O}/empty/ {C}/evidence"),
    ("rsync --del", "O", "rsync -av --del {O}/empty/ {C}/audit/"),
    ("rsync -e value, then --delete", "O", "rsync -e ssh -a --delete {O}/empty/ {C}/"),
    ("rsync -avze value", "O", "rsync -avze ssh --delete {O}/empty/ {C}/"),
    ("rsync onto a record", "O", "rsync -a {O}/x {C}/findings.json"),
    ("rsync a same-named file into a case", "O", "rsync -a {O}/sub/../x {C}/CASE.yaml"),
    ("rsync contents into evidence/", "O", "rsync -a {O}/sub/ {C}/evidence/"),
    (
        "rsync --remove-source-files from evidence",
        "O",
        "rsync -a --remove-source-files {C}/evidence/disk.E01 {O}/",
    ),  # fmt: skip
    ("zip -d an evidence archive", "O", "zip -d {C}/evidence/arch.zip member"),
    ("zip -d without .zip", "O", "zip -d {C}/evidence/arch member"),
    ("zip adds to an evidence archive", "O", "zip {C}/evidence/arch.zip {O}/x"),
    ("zip -m a record", "O", "zip -m {O}/new.zip {C}/findings.json"),
    ("zip -rm evidence/", "O", "zip -rm {O}/new.zip {C}/evidence"),
    ("git clean in a case", "C", "git clean -fdx"),
    ("git -C case clean", "O", "git -C {C} clean -fdx"),
    ("git clean pathspec evidence/", "O", "git clean -fd {C}/evidence"),
    ("git --work-tree= clean", "O", "git --work-tree={C} clean -fd"),
    ("git clean -xdf in evidence/", "C", "git clean -xdf evidence"),
]

ALLOW = [
    ("rsync into work/", "O", "rsync -a {O}/x {C}/work/"),
    ("rsync --delete into work/", "O", "rsync -a --delete {O}/empty/ {C}/work/"),
    ("rsync a new file into evidence/", "O", "rsync -a {O}/new.E01 {C}/evidence/"),
    ("rsync evidence out", "O", "rsync -a {C}/evidence/disk.E01 {O}/"),
    ("rsync --delete to a remote", "O", "rsync -a --delete {C}/ backup:/srv/cases/"),
    (
        "rsync --remove-source-files from outside",
        "O",
        "rsync -a --remove-source-files {O}/x {C}/work/",
    ),  # fmt: skip
    ("rsync --exclude value", "O", "rsync -a --exclude evidence {O}/sub/ {C}/work/"),
    ("zip a case into an archive outside", "O", "zip -r {O}/case.zip {C}"),
    ("zip a new archive into evidence/", "O", "zip {C}/evidence/new.zip {O}/x"),
    ("zip -d outside", "O", "zip -d {O}/a.zip member"),
    ("git clean -n", "C", "git clean -n -fdx"),
    ("git clean -fdn", "C", "git clean -fdn"),
    ("git clean in work/", "C", "git -C work clean -fdx"),
    ("git status", "C", "git status"),
    ("git clean -e value", "O", "git -C {C}/work clean -fd -e evidence"),
]


@pytest.mark.parametrize(("label", "at", "cmd"), BLOCK, ids=[b[0] for b in BLOCK])
def test_both_guards_block(box, label, at, cmd):
    cmd = cmd.format(**box)
    assert check(box, box[at], cmd), f"run_command allowed: {cmd}"
    assert hook(box, box[at], cmd), f"Bash hook allowed: {cmd}"


@pytest.mark.parametrize(("label", "at", "cmd"), ALLOW, ids=[a[0] for a in ALLOW])
def test_both_guards_allow(box, label, at, cmd):
    cmd = cmd.format(**box)
    assert not check(box, box[at], cmd), f"run_command blocked: {cmd}"
    assert not hook(box, box[at], cmd), f"Bash hook blocked: {cmd}"


def test_the_two_copies_of_more_targets_are_the_same():
    """The hook can't import sift_mcp: it carries the same function, public names."""
    import inspect

    ours = inspect.getsource(security._more_targets)
    text = HOOK.read_text()
    theirs = text[text.index("def more_targets(") :].split("\n\n\ndef ", 1)[0]

    def public(source):
        for name in ("_more_targets", "_RSYNC_VALUE", "_ZIP_VALUE", "_GIT_VALUE"):
            source = source.replace(name, name[1:])
        return source.strip()

    assert public(ours) == public(theirs)
