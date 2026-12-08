"""The case-data guard blocks only real damage to case records.

The PreToolUse hook gated on a TOOL_NAME env var Claude Code never sets and
read the wrong payload field, so it never blocked anything. Now it blocks
deleting or overwriting the protected case data (records, audit/, evidence
files, case and cases roots) and allows everything else: other files,
reports/, filing into evidence/, moving unprotected files into DELETE/.

The real script runs with the documented payload. The cases directory is
outside /tmp (the old guard allowed everything under /tmp/).
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

HOOK = (
    Path(__file__).parent.parent.parent
    / "claude-code"
    / "shared"
    / "hooks"
    / "case-data-guard.sh"
)
SETTINGS = (
    Path(__file__).parent.parent.parent / "claude-code" / "full" / "settings.json"
)


@pytest.fixture
def box(tmp_path):
    """A cases tree outside /tmp (VHIR_CASES_DIR) and scratch files outside it."""
    if not os.access("/var/tmp", os.W_OK):
        pytest.skip("needs a writable /var/tmp (cases must sit outside /tmp)")
    root = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="guard-"))
    cases = root / "cases"
    case = cases / "INC-1"
    for d in (
        "audit",
        "evidence",
        "reports/old",
        "DELETE",
        ".outputs",
        "extractions",
        "work",
    ):
        (case / d).mkdir(parents=True)
    for f in (
        "findings.json",
        "timeline.json",
        "approvals.jsonl",
        "iocs.json",
        "evidence.json",
        "evidence-verified.json",
        "evidence.json.lock",
        "todos.json",
        "CASE.yaml",
        "notes.txt",
        "audit/forensic-mcp.jsonl",
        "evidence/disk.E01",
        "reports/draft.md",
        "reports/a.tmp",
        ".outputs/x",
        "extractions/y",
        "work/scratch.txt",
        "actions.jsonl",
        "pending-reviews.json",
        "evidence/unregistered-notes.txt",
    ):
        (case / f).write_text("x\n")
    (cases / "notes.md").write_text("x\n")
    out = tmp_path / "out"
    out.mkdir()
    (out / "x").write_text("x\n")
    (out / "new.E01").write_text("x\n")
    yield root, cases, case, out
    shutil.rmtree(root)


def run(box, cwd, cmd, timeout=30, env=None):
    root, cases, case, out = box
    payload = {
        "session_id": "s",
        "cwd": str(cwd),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": cmd, "description": "d"},
        "tool_use_id": "t",
    }
    return subprocess.run(
        ["bash", str(HOOK)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        cwd=cwd,
        env={
            "HOME": str(root),
            "PATH": "/usr/bin:/bin",
            "VHIR_CASES_DIR": str(cases),
            **(env or {}),
        },
        timeout=timeout,
    )


# (expected exit, label, cwd key, command template). {C} case, {CS} cases root, {O} outside.
BLOCK = [
    ("rm record", "C", "rm {C}/findings.json"),
    ("rm -f record", "C", "rm -f {C}/timeline.json"),
    ("rm -rf case root", "O", "rm -rf {C}"),
    ("rmdir cases root", "O", "rmdir {CS}"),
    ("mv record away", "C", "mv {C}/approvals.jsonl {O}/a"),
    ("mv over record", "C", "mv {O}/x {C}/findings.json"),
    ("find -delete in case", "C", "find {C} -name x -delete"),
    ("redirect > record", "C", "echo x > {C}/findings.json"),
    ("redirect >> record", "C", "echo x >> {C}/approvals.jsonl"),
    ("truncate record", "C", "truncate -s 0 {C}/iocs.json"),
    ("cp over record", "C", "cp {O}/x {C}/evidence.json"),
    ("redirect > verified record", "C", "echo x > {C}/evidence-verified.json"),
    ("rm verified record", "O", "rm {C}/evidence-verified.json"),
    ("rm evidence lock", "O", "rm {C}/evidence.json.lock"),
    ("redirect > evidence lock", "C", "echo x > {C}/evidence.json.lock"),
    ("mv evidence lock into DELETE/", "C", "mv {C}/evidence.json.lock {C}/DELETE/"),
    ("sudo rm", "C", "sudo rm {C}/todos.json"),
    ("env prefix rm", "C", "env FOO=1 rm {C}/CASE.yaml"),
    ("assign prefix rm", "C", "FOO=1 rm {C}/CASE.yaml"),
    ("chain && 2nd seg", "C", "cd {O} && rm {C}/findings.json"),
    ("chain ; 2nd seg", "C", "true; rm {C}/findings.json"),
    ("pipe 2nd seg", "C", "echo | rm {C}/findings.json"),
    ("newline 2nd line", "C", "echo hi\nrm {C}/findings.json"),
    ("rm -rf audit/", "C", "rm -rf {C}/audit"),
    ("rm evidence file", "C", "rm {C}/evidence/disk.E01"),
    ("mv evidence rename", "C", "mv {C}/evidence/disk.E01 {C}/evidence/b.E01"),
    ("cp over evidence", "C", "cp {O}/x {C}/evidence/disk.E01"),
    ("quoted path", "C", 'rm "{C}/findings.json"'),
    ("glob in case root", "C", "rm {C}/*.json"),
    ("relative, cwd=case", "C", "rm findings.json"),
    ("cd case && rel rm", "O", "cd {C} && rm findings.json"),
    ("/bin/rm abs cmd", "C", "/bin/rm {C}/findings.json"),
    ("unlink record", "C", "unlink {C}/findings.json"),
    ("ancestor ..", "C", "rm -rf {C}/reports/.."),
    ("rm -rf case/* (glob)", "C", "rm -rf {C}/*"),
    ("rm actions.jsonl", "C", "rm {C}/actions.jsonl"),
    ("rm pending-reviews.json", "C", "rm {C}/pending-reviews.json"),
    ("rm unregistered evidence file", "C", "rm {C}/evidence/unregistered-notes.txt"),
    ("rm -rf non-empty evidence/", "C", "rm -rf {C}/evidence"),
    ("shred record", "C", "shred {C}/findings.json"),
    ("sudo -u root rm", "C", "sudo -u root rm {C}/findings.json"),
    ("nice -n 5 rm", "C", "nice -n 5 rm {C}/findings.json"),
    ("timeout 5 rm", "C", "timeout 5 rm {C}/findings.json"),
    ("if-then rm", "C", "if true; then rm {C}/findings.json; fi"),
    ("brace group rm", "C", "{{ rm {C}/findings.json; }}"),
    ("mv -t dir record", "C", "mv -t {O} {C}/findings.json"),
    ("mv --target-directory=", "C", "mv --target-directory={O} {C}/findings.json"),
    # Decision 9 (Steve: block): protected data can't be moved into DELETE/
    ("mv record into DELETE/", "C", "mv {C}/findings.json {C}/DELETE/"),
    (
        "mv audit file into DELETE/",
        "C",
        "mv {C}/audit/forensic-mcp.jsonl {C}/DELETE/",
    ),
    ("mv evidence file into DELETE/", "C", "mv {C}/evidence/disk.E01 {C}/DELETE/"),
    (
        "two-step via DELETE/",
        "C",
        "mv {C}/findings.json {C}/DELETE/ && rm {C}/DELETE/findings.json",
    ),
    ("find group -delete", "C", "find {C} \\( -name x -o -name y \\) -delete"),
    ("subshell rm", "C", "(rm {C}/findings.json)"),
    ("find with two roots", "C", "find {O} {C} -name x -delete"),
    ("backslash-newline rm", "C", "rm \\\n{C}/findings.json"),
    ("backslash-newline, then a redirect", "O", "echo MARK \\\n> {C}/findings.json"),
    ("three backslashes join the lines", "O", "echo a\\\\\\\n> {C}/findings.json"),
    ("two backslashes end the line", "O", "echo a\\\\\ncp {O}/x {C}/findings.json"),
    # The same joins in a command that carries a heredoc (its \ line makes every body code)
    (
        "heredoc command: two backslashes end the line, then cp onto a record",
        "O",
        "cat > {O}/a <<'EOF'\nhello\nEOF\necho a\\\\\ncp {O}/x {C}/findings.json",
    ),
    (
        "heredoc command: three backslashes join the lines into a redirect",
        "O",
        "cat > {O}/a <<'EOF'\nhello\nEOF\necho a\\\\\\\n> {C}/findings.json",
    ),
    ("&& at a line end", "C", "true &&\nrm {C}/findings.json"),
    ("; at a line end", "C", "true;\nrm {C}/findings.json"),
    ("blank line between", "C", "echo hi\n\nrm {C}/findings.json"),
    ("quoted newline, then a redirect", "C", 'echo "a\nb" > "{C}/findings.json"'),
    ("quoted newline in an rm word", "C", 'rm -f "notes\n" {C}/findings.json'),
    ("find -L root", "O", "find -L {C} -delete"),
    ("find -O3 -D tree root", "O", "find -O3 -D tree {C} -name x -exec rm {{}} +"),
    ("rm inside $(...)", "C", "echo $(rm {C}/findings.json)"),
    ("rm inside x=$(...)", "C", "x=$( rm {C}/findings.json )"),
    ("cp -rT onto a case", "C", "cp -rT {O} {C}"),
    ("redirect onto a glob", "C", "echo x > {C}/finding?.json"),
    # Accepted, disclosed over-blocks (decision 8)
    ("over-block: find case -delete", "C", "find {C} -name '*.tmp' -delete"),
    # A heredoc body is read as commands unless plain cat writes it, last on
    # its line, every other line is plain and every other command a non-runner.
    ("heredoc: glued ;<", "O", "cat f;<f bash <<'EOF'\nrm {C}/findings.json\nEOF"),
    ("heredoc: glued |>", "O", "cat f|>g bash <<'EOF'\nrm {C}/findings.json\nEOF"),
    ("heredoc: glued &&<", "O", "cat f&&<f bash <<'EOF'\nrm {C}/findings.json\nEOF"),
    ("heredoc: quoted ;", "O", "bash -s ';' cat <<'EOF'\nrm {C}/findings.json\nEOF"),
    ("heredoc: escaped ;", "O", "bash -s \\; cat <<'EOF'\nrm {C}/findings.json\nEOF"),
    (
        "heredoc: CR inside a word",
        "O",
        "A=1\rcat bash <<'EOF'\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc: exec -a cat",
        "O",
        "exec -a cat bash <<'EOF'\nrm {C}/findings.json\nEOF",
    ),
    ("heredoc: env -u cat", "O", "env -u cat bash <<'EOF'\nrm {C}/findings.json\nEOF"),
    (
        "heredoc: << inside ${ }",
        "O",
        "cat ${{x:-<<'EOF' }} > {O}/a\nrm {C}/findings.json\nEOF",
    ),
    ("heredoc: << inside $[ ]", "O", 'cat $[1<<"2" ] > {O}/a\nrm {C}/findings.json\n2'),
    (
        "heredoc: CR after the delimiter",
        "O",
        "cat > {O}/a <<'EOF'\r\nx\nEOF\r\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc: unquoted delimiter",
        "O",
        "cat <<EOF > {O}/a\n$(rm {C}/findings.json)\nEOF",
    ),
    (
        "heredoc: non-ASCII delimiter",
        "O",
        "cat <<'EOFé' > {O}/a\nrm {C}/findings.json\nEOFé",
    ),
    (
        "heredoc: written onto a record",
        "O",
        "cat <<'EOF' > {C}/findings.json\nhello\nEOF",
    ),
    (
        "heredoc: written onto a record, > T first",
        "O",
        "cat > {C}/findings.json <<'EOF'\nhello\nEOF",
    ),
    ("heredoc: empty body onto a record", "O", "cat <<'EOF' > {C}/findings.json\nEOF"),
    (
        "heredoc: CRLF opening line",
        "O",
        "cat <<'EOF' > {O}/a\r\nrm {C}/findings.json\nEOF",
    ),
    ("heredoc: $ in the path", "O", "cat <<'EOF' > {O}/$x\nrm {C}/findings.json\nEOF"),
    (
        "heredoc: backtick in the path",
        "O",
        "cat <<'EOF' > {O}/`x`\nrm {C}/findings.json\nEOF",
    ),
    ("heredoc: quoted path", "O", "cat <<'EOF' > \"{O}/a\"\nrm {C}/findings.json\nEOF"),
    (
        "heredoc: glob in the path",
        "O",
        "cat <<'EOF' > {O}/a*\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc: shape inside a line",
        "O",
        "env -u cat <<'EOF' > {O}/a bash\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc: shape, space, pipe",
        "O",
        "cat <<'EOF' > /dev/stdout | bash\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc: unpaired quotes",
        "O",
        "cat <<'EOF\" > {O}/a\n'; rm {C}/findings.json\nEOF",
    ),
    ("heredoc: tee in the cat shape", "O", "tee <<'EOF' > {O}/t\nx > /\nEOF"),
    (
        "heredoc: shape on a later line",
        "O",
        "echo \"x\ncat <<'EOF' > {O}/a\n\"\nrm {C}/findings.json\nEOF",
    ),
    ("heredoc: <<-", "O", "cat <<-'EOF' > {O}/a\n\tEOF\nrm {C}/findings.json\nEOF"),
    (
        "heredoc: rm after the delimiter",
        "O",
        "cat <<'EOF' > {O}/a\nhello\nEOF\nrm {C}/findings.json",
    ),
    ("heredoc: no delimiter", "O", "cat <<'EOF' > {O}/a\nhello\nrm {C}/findings.json"),
    (
        "heredoc: script run in the command",
        "O",
        "cat > {O}/s.sh <<'EOF'\nrm {C}/findings.json\nEOF\nbash {O}/s.sh",
    ),
    (
        "heredoc: delimiter before the last line",
        "O",
        "cat <<'EOF' > {O}/a\nx\nEOF\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc: NUL in a delimiter",
        "O",
        "cat <<'EOF' > {O}/a\nE\x00OF\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc: bare delimiter onto a record",
        "O",
        "cat > {C}/findings.json <<EOF\n[]\nEOF",
    ),
    ("heredoc: fed to bash", "O", "bash <<'EOF'\necho x > {C}/findings.json\nEOF"),
    ("heredoc: fed to sh, bare", "O", "sh <<EOF\nrm {C}/findings.json\nEOF"),
    ("heredoc: fed to python3 -", "O", "python3 - <<'EOF'\nrm {C}/findings.json\nEOF"),
    (
        "heredoc: cat piped to bash",
        "O",
        "cat <<'EOF' | bash\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc: rm chained after",
        "O",
        "cat > {O}/a <<'EOF' && rm {C}/findings.json\nx\nEOF",
    ),
    (
        "heredoc: in the background",
        "O",
        "cat > {O}/a <<'EOF' &\nrm {C}/findings.json\nEOF",
    ),
    ("heredoc: a ; after it", "O", "cat > {O}/a <<'EOF' ;\nrm {C}/findings.json\nEOF"),
    (
        "heredoc: after a pipe",
        "O",
        "ls | cat > {O}/a <<'EOF'\nrm {C}/findings.json\nEOF",
    ),
    ("heredoc: stderr shape", "O", "cat 2> {O}/a <<'EOF'\nrm {C}/findings.json\nEOF"),
    (
        "heredoc: read from a file too",
        "O",
        "cat < f <<'EOF'\nrm {C}/findings.json\nEOF",
    ),
    ("heredoc: here-string", "O", "cat <<<EOF\nrm {C}/findings.json\nEOF"),
    ("heredoc: echo '<<EOF'", "O", "echo '<<EOF'\nrm {C}/findings.json\nEOF"),
    (
        "heredoc: partly quoted delimiter",
        "O",
        'cat > {O}/a <<E"O"F\nrm {C}/findings.json\nEOF',
    ),
    (
        "heredoc: two on one line",
        "O",
        "cat > {O}/a <<'A' <<'B'\nx\nA\nrm {C}/findings.json\nB",
    ),
    (
        "heredoc: data, then code",
        "O",
        "cat > {O}/a <<'A'\nx > / y\nA\nbash <<'B'\nrm {C}/findings.json\nB",
    ),
    (
        "heredoc: <<- then rm",
        "O",
        "cat > {O}/a <<-'EOF'\n\tx\n\tEOF\nrm {C}/findings.json",
    ),
    (
        "heredoc: continued line",
        "O",
        "cat > {O}/a \\\n<<'EOF'\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc: script run, chained",
        "O",
        "cat > {O}/s.sh <<'EOF' && bash {O}/s.sh\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc: script run by xargs",
        "O",
        "cat > {O}/s <<'EOF'\nrm {C}/findings.json\nEOF\nls | xargs sh",
    ),
    (
        "heredoc: bare, $( ) in it",
        "O",
        "cat > {O}/a <<EOF\n$(rm {C}/findings.json)\nEOF",
    ),
    (
        "heredoc: bare, \\-ended line",
        "O",
        "cat > {O}/a <<EOF\nE\\\nOF\nrm {C}/findings.json\nEOF",
    ),
    ("heredoc: $HOME target", "O", "cat > $HOME/a <<'EOF'\nrm {C}/findings.json\nEOF"),
    (
        "heredoc: open quote on an earlier line",
        "O",
        "echo 'x\ncat > {O}/a <<'EOF'\n'\nrm {C}/findings.json\nEOF",
    ),
    # sort can run a program (--compress-program), so it is not a non-runner
    (
        "heredoc: then sort --compress-program=sh on it",
        "O",
        "cat > {O}/in <<'EOF'\nrm {C}/findings.json\nEOF\nsort --compress-program=sh -S 1b {O}/in",
    ),
    (
        "heredoc: then a plain sort",
        "O",
        "cat > {O}/in <<'EOF'\nrm {C}/findings.json\nEOF\nsort {O}/in",
    ),
    # bash's printf -v sets a variable (PATH too), so it is not a non-runner
    (
        "heredoc: then printf -v PATH, then ls",
        "O",
        "cat > {O}/x/ls <<'EOF'\nrm {C}/findings.json\nEOF\nprintf -v PATH {O}/x\nls",
    ),
    (
        "heredoc: then a plain printf",
        "O",
        "cat > {O}/in <<'EOF'\nrm {C}/findings.json\nEOF\nprintf x",
    ),
    (
        "heredoc: delimiter after a backslash-newline, then rm",
        "O",
        "cat <<'EOF' > {O}/a\nx\\\nEOF\nrm {C}/findings.json\nEOF",
    ),
]
ALLOW = [
    ("two backslashes end the line, then ls", "O", "echo a\\\\\nls {O}"),
    # An odd run joins: the cp's words become echo's, as bash reads them
    (
        "three backslashes join a cp into echo's words",
        "O",
        "echo a\\\\\\\ncp {O}/x {C}/findings.json",
    ),
    (
        "heredoc command: three backslashes join a cp into echo's words",
        "O",
        "cat > {O}/a <<'EOF'\nhello\nEOF\necho a\\\\\\\ncp {O}/x {C}/findings.json",
    ),
    # A quoted body plain cat writes stays data: its lines are never joined or read
    (
        "heredoc: a quoted body's line ending in two backslashes stays data",
        "O",
        "cat > {O}/a <<'EOF'\nx\\\\\nrm {C}/findings.json\nEOF",
    ),
    ("glob no-match in case root", "C", "rm -f {C}/*.tmp"),
    ("cp FROM record (read)", "C", "cp {C}/findings.json {O}/f.json"),
    ("cp -r FROM evidence", "C", "cp -r {C}/evidence {O}/ev"),
    ("pipe read | jq", "C", "cat {C}/findings.json | jq ."),
    ("redirect tool out to reports", "C", "python3 x.py > {C}/reports/out.txt 2>&1"),
    ("rm -rf .outputs/*", "C", "rm -rf {C}/.outputs/*"),
    (
        "mkdir && mv into reports",
        "C",
        "mkdir -p {C}/reports/x && mv {O}/x {C}/reports/x/",
    ),
    ("rename in reports", "C", "mv {C}/reports/draft.md {C}/reports/final.md"),
    ("tar case out", "C", "tar czf {O}/c.tgz {C}"),
    ("find reports -delete", "C", "find {C}/reports -name '*.tmp' -delete"),
    ("mv into DELETE/", "C", "mv {C}/notes.txt {C}/DELETE/notes.txt"),
    ("mv report into DELETE/", "C", "mv {C}/reports/draft.md {C}/DELETE/"),
    ("file into evidence/", "C", "mv {O}/new.E01 {C}/evidence/new.E01"),
    ("cp into evidence/ dir", "C", "cp {O}/new.E01 {C}/evidence/"),
    ("rm in reports/", "C", "rm {C}/reports/draft.md"),
    ("rm -rf reports/old", "C", "rm -rf {C}/reports/old"),
    ("glob in reports/", "C", "rm -f {C}/reports/*.tmp"),
    ("redirect into reports/", "C", "echo x > {C}/reports/r.md"),
    ("rm .outputs", "C", "rm {C}/.outputs/x"),
    ("rm extractions", "C", "rm -rf {C}/extractions/y"),
    ("read record", "C", "cat {C}/findings.json"),
    ("rm outside cases", "C", "rm {O}/x"),
    ("record name outside cases", "C", "echo '{{}}' > {O}/findings.json"),
    ("rm non-record in case root", "C", "rm {C}/notes.txt"),
    ("rm in work/", "C", "rm {C}/work/scratch.txt"),
    ("rm a file beside the cases", "C", "rm {CS}/notes.md"),
    (
        "quoted arg mentioning record",
        "C",
        'grep "rm {C}/findings.json" {C}/reports/draft.md',
    ),
    ("quoted multi-line text mentioning rm", "C", 'echo "x\nrm {C}/findings.json"'),
    ("find -L elsewhere", "C", "find -L {C}/reports -name x -delete"),
    ("$(...) reading a record", "C", "echo $(cat {C}/findings.json)"),
    # Plain cat writes the heredoc and nothing else could run it: the body is data
    ("heredoc: harmless line after", "O", "cat <<'EOF' > {O}/a\nx > /\nEOF\necho done"),
    ("heredoc: blank line after", "O", "cat <<'EOF' > {O}/a\nx > /\nEOF\n\n"),
    ("heredoc: bare delimiter", "O", "cat > {O}/a <<EOF\nstage1 > / stage2\nEOF"),
    ("heredoc: <<- with tabs", "O", "cat > {O}/a <<-'EOF'\n\tstage1 > / stage2\n\tEOF"),
    ("heredoc: appended", "O", "cat >> {O}/a <<'EOF'\na > / b\nEOF"),
    (
        "heredoc: two",
        "O",
        "cat > {O}/a <<'A'\nx > / y\nA\ncat > {O}/b <<'B'\nz -> /\nB",
    ),
    (
        "heredoc: after mkdir &&",
        "O",
        "mkdir -p {O}/d && cat > {O}/d/x <<'EOF'\na > /\nEOF",
    ),
    ("heredoc: ls after", "O", "cat > {O}/a <<'EOF'\na > / b\nEOF\nls {O}"),
    ("heredoc: to stdout", "O", "cat <<'EOF'\na > / b\nEOF"),
    ("heredoc: a space before the delimiter", "O", "cat > {O}/a << 'EOF'\na > /\nEOF"),
    (
        "heredoc body with a redirect onto /",
        "O",
        "cat <<'EOF' > {O}/r1.txt\na > /\nEOF",
    ),
    (
        "heredoc body, double-quoted delimiter",
        "O",
        'cat > {O}/r3.md <<"EOF"\nSteps: tool > /\nEOF',
    ),
    (
        "heredoc body is data (decision 8 reversed for the whole-command cat heredoc)",
        "C",
        "cat > {C}/reports/r.md <<'EOF'\nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc body line with a trailing space is not the delimiter",
        "O",
        "cat <<'EOF' > {O}/a\nEOF \nrm {C}/findings.json\nEOF",
    ),
    (
        "heredoc body line with a CR is not the delimiter",
        "O",
        "cat <<'EOF' > {O}/a\nEOF\r\nrm {C}/findings.json\nEOF",
    ),
    ("heredoc body, one trailing newline", "O", "cat <<'EOF' > {O}/a\nx > /\nEOF\n"),
    (
        "heredoc body holds a $(...)",
        "O",
        "cat <<'EOF' > {O}/a\n$(rm {C}/findings.json)\nEOF",
    ),
    (
        "heredoc body line ends in a backslash",
        "O",
        "cat <<'EOF' > {O}/a\nrm {C}/findings.json \\\nEOF",
    ),
    # Disclosed as not seen: a # comment hides the rest of the command
    (
        "not seen: a command after a comment line",
        "C",
        "# tidy up\nrm {C}/findings.json",
    ),
    (
        "not seen: an operand after $(...) in a word",
        "C",
        "rm x$(true) {C}/findings.json",
    ),
    (
        "not seen: tee's operand, here from a heredoc",
        "C",
        "tee {C}/findings.json <<'EOF'\nhello\nEOF",
    ),
    (
        "backquotes in a bare heredoc body",
        "O",
        "cat > {O}/a <<EOF\n`rm {C}/findings.json`\nEOF",
    ),
    (
        "a heredoc after a comment",
        "C",
        "ls # <<EOF\nrm {C}/findings.json\nEOF",
    ),
]


# Which command a heredoc BLOCK row blocks: its body's rm, unless named here.
# Without this a row could pass on an unrelated block (a redirect onto / in its
# template).
HEREDOC_WHY = {
    "heredoc: written onto a record": "redirection onto {C}/findings.json",
    "heredoc: written onto a record, > T first": "redirection onto {C}/findings.json",
    "heredoc: empty body onto a record": "redirection onto {C}/findings.json",
    "heredoc: tee in the cat shape": "redirection onto /",
    "heredoc: bare delimiter onto a record": "redirection onto {C}/findings.json",
    "heredoc: fed to bash": "redirection onto {C}/findings.json",
    "heredoc: data, then code": "redirection onto /",
}


def _blocked_for(box, label):
    root, cases, case, out = box
    why = HEREDOC_WHY.get(label, "rm on {C}/findings.json")
    return f"BLOCKED: {why.format(C=case, O=out)}. "


def _fill(box, cwd_key, template):
    root, cases, case, out = box
    cmd = template.format(C=case, CS=cases, O=out)
    return (case if cwd_key == "C" else out), cmd


@pytest.mark.parametrize("label,cwd_key,template", BLOCK, ids=[r[0] for r in BLOCK])
def test_blocks_damage_to_case_data(box, label, cwd_key, template):
    cwd, cmd = _fill(box, cwd_key, template)
    p = run(box, cwd, cmd)
    assert p.returncode == 2, (cmd, p.stdout, p.stderr)  # E: exactly 2
    assert p.stdout == "" and "BLOCKED" in p.stderr  # S: the reason on stderr only
    assert "couldn't read" not in p.stderr  # its own reason, not the fail-closed one
    assert "vhir case delete" not in p.stderr
    if label.startswith("heredoc:"):
        assert _blocked_for(box, label) in p.stderr, (cmd, p.stderr)  # which command


@pytest.mark.parametrize("label,cwd_key,template", ALLOW, ids=[r[0] for r in ALLOW])
def test_allows_everything_else(box, label, cwd_key, template):
    cwd, cmd = _fill(box, cwd_key, template)
    p = run(box, cwd, cmd)
    assert p.returncode == 0 and p.stdout == "" and p.stderr == "", (cmd, p.stderr)


# Every byte the heredoc's path may not hold, glued to it: the line is no longer
# plain cat writing one file, so the body is read as commands. No row for "#"
# or a newline: neither leaves one plain cat line.
NOT_IN_PATH = {
    "space": " ",
    "tab": "\t",
    "CR": "\r",
    "form feed": "\f",
    "vertical tab": "\v",
    "single quote": "'",
    "double quote": '"',
    "dollar": "$",
    "backtick": "`",
    "backslash": "\\",
    "star": "*",
    "question mark": "?",
    "open bracket": "[",
    "close bracket": "]",
    "semicolon": ";",
    "ampersand": "&",
    "pipe": "|",
    "less than": "<",
    "greater than": ">",
    "open paren": "(",
    "close paren": ")",
    "open brace": "{",
    "close brace": "}",
}


@pytest.mark.parametrize("byte", list(NOT_IN_PATH.values()), ids=list(NOT_IN_PATH))
def test_a_byte_glued_to_the_heredoc_path_reads_the_body(box, byte):
    root, cases, case, out = box
    cmd = "cat <<'EOF' > /dev/stdout{b}bash\nrm {C}/findings.json\nEOF"
    cmd = cmd.format(b=byte, C=case)
    p = run(box, out, cmd)
    assert p.returncode == 2, (cmd, p.stdout, p.stderr)
    assert p.stdout == "" and "BLOCKED" in p.stderr and "couldn't read" not in p.stderr
    assert f"BLOCKED: rm on {case}/findings.json. " in p.stderr, (cmd, p.stderr)


def test_x_the_command_is_never_executed(box):
    root, cases, case, out = box
    canary = out / "CANARY"
    for cmd in (
        f"echo $(>{canary})",
        f"rm `>{canary}` x",
        f"mv {case}/a{{,$(>{canary})}} {out}",
    ):
        run(box, case, cmd)
        assert not canary.exists(), cmd


def _wide(out):
    """A small tree whose deep globs match astronomically many paths."""
    w = out / "wide"
    w.mkdir()
    for i in range(12):
        (w / f"l{i:02d}").symlink_to(".")
    return w


def test_t_a_pathological_glob_still_blocks_within_5_seconds(box):
    root, cases, case, out = box
    w = _wide(out)
    t0 = time.monotonic()
    p = run(box, case, f"rm {w}/*/*/*/*/*/* {case}/findings.json", timeout=60)
    assert p.returncode == 2 and time.monotonic() - t0 < 5


def test_the_cap_cannot_hide_a_record(box):
    """`rm <case>/*` where the record comes after the guard's 2000-match cap
    in directory order (the order glob yields)."""
    root, cases, case, out = box
    t2 = cases / "INC-T2"
    t2.mkdir()
    (t2 / "findings.json").write_text("x\n")
    n = 0
    while [e.name for e in os.scandir(t2)].index("findings.json") <= 2000:
        if n >= 100_000:
            pytest.skip("can't place the record beyond the cap on this filesystem")
        for i in range(n, n + 5000):
            (t2 / f"note{i:06d}.txt").touch()
        n += 5000
    t0 = time.monotonic()
    p = run(box, t2, f"rm {t2}/*")
    assert p.returncode == 2 and time.monotonic() - t0 < 5


def test_anchor_a_large_glob_in_outputs_is_allowed(box):
    root, cases, case, out = box
    for i in range(5000):
        (case / ".outputs" / f"o{i:05d}").touch()
    t0 = time.monotonic()
    p = run(box, case, f"rm -rf {case}/.outputs/*")
    assert p.returncode == 0 and time.monotonic() - t0 < 5


def test_d_the_settings_entry_still_runs_this_script():
    entries = json.loads(SETTINGS.read_text())["hooks"]["PreToolUse"]
    commands = [h["command"] for e in entries for h in e.get("hooks", [])]
    assert any(c.endswith("/case-data-guard.sh") for c in commands)
    assert os.access(HOOK, os.X_OK) and "TOOL_NAME" not in HOOK.read_text()


def test_d_the_settings_deny_edits_to_the_evidence_lock():
    deny = json.loads(SETTINGS.read_text())["permissions"]["deny"]
    assert "Edit(**/evidence.json.lock)" in deny


def test_a_module_planted_in_the_cwd_is_not_imported(box):
    root, cases, case, out = box
    canary = out / "PLANTED"
    for mod in ("shlex", "json", "glob"):
        (case / f"{mod}.py").write_text(
            f"open({str(canary)!r}, 'w').close()\nraise SystemExit(1)\n"
        )
    p = run(box, case, f"rm {case}/findings.json")
    assert p.returncode == 2 and not canary.exists()


# Fail closed: input the guard can't read, or an error of its own, blocks.
def _raw(box, stdin):
    root, cases, case, out = box
    return subprocess.run(
        ["bash", str(HOOK)],
        input=stdin,
        capture_output=True,
        text=True,
        cwd=case,
        env={"HOME": str(root), "PATH": "/usr/bin:/bin", "VHIR_CASES_DIR": str(cases)},
        timeout=30,
    )


def _payload(**kw):
    return json.dumps({"session_id": "s", "tool_name": "Bash", **kw})


UNREADABLE = [
    ("unparseable JSON", "{not json"),
    ("empty stdin", ""),
    ("a JSON list", "[]"),
    ("no tool_input", _payload()),
    ("tool_input a string", _payload(tool_input="rm findings.json")),
    ("tool_input null", _payload(tool_input=None)),
    ("no command", _payload(tool_input={"description": "d"})),
    ("command null", _payload(tool_input={"command": None})),
    ("command a number", _payload(tool_input={"command": 5})),
    ("command a list", _payload(tool_input={"command": ["rm", "findings.json"]})),
    # an error inside the check itself (os.path.join on a non-string cwd)
    ("an unexpected error", _payload(tool_input={"command": "rm x"}, cwd=5)),
]


@pytest.mark.parametrize("label,stdin", UNREADABLE, ids=[r[0] for r in UNREADABLE])
def test_input_the_guard_cannot_read_is_blocked(box, label, stdin):
    p = _raw(box, stdin)
    assert p.returncode == 2 and p.stdout == "", (label, p.stderr)
    assert "couldn't read this command, so it was blocked" in p.stderr
    assert "Traceback" not in p.stderr


def test_anchor_an_empty_command_is_read_and_allowed(box):
    p = _raw(box, _payload(tool_input={"command": ""}))
    assert p.returncode == 0 and p.stderr == ""


def test_without_python3_the_guard_blocks(box, tmp_path):
    root, cases, case, out = box
    bin_dir = tmp_path / "no-python"
    bin_dir.mkdir()
    (bin_dir / "cat").symlink_to(shutil.which("cat"))  # the script's own heredoc
    p = subprocess.run(
        ["/bin/bash", str(HOOK)],
        input=_payload(tool_input={"command": "ls"}),
        capture_output=True,
        text=True,
        cwd=case,
        env={"HOME": str(root), "PATH": str(bin_dir), "VHIR_CASES_DIR": str(cases)},
        timeout=30,
    )
    assert p.returncode == 2, p.stderr
    assert "couldn't run, so it was blocked" in p.stderr


def test_without_cat_the_script_is_empty_and_the_guard_blocks(box, tmp_path):
    root, cases, case, out = box
    bin_dir = tmp_path / "no-cat"
    bin_dir.mkdir()
    (bin_dir / "python3").symlink_to(shutil.which("python3"))
    p = subprocess.run(
        ["/bin/bash", str(HOOK)],
        input=_payload(tool_input={"command": "ls"}),
        capture_output=True,
        text=True,
        cwd=case,
        env={"HOME": str(root), "PATH": str(bin_dir), "VHIR_CASES_DIR": str(cases)},
        timeout=30,
    )
    assert p.returncode == 2, p.stderr
    assert "couldn't run, so it was blocked" in p.stderr


def test_a_python_that_cannot_start_blocks(box):
    root, cases, case, out = box
    p = subprocess.run(  # too little memory for the interpreter to initialise
        ["/bin/bash", "-c", f"ulimit -v 12000; exec /bin/bash {HOOK}"],
        input=_payload(tool_input={"command": "ls"}),
        capture_output=True,
        text=True,
        cwd=case,
        env={"HOME": str(root), "PATH": "/usr/bin:/bin", "VHIR_CASES_DIR": str(cases)},
        timeout=30,
    )
    assert p.returncode == 2, p.stderr
    assert "couldn't run, so it was blocked" in p.stderr


# --- Empty folders, new files in evidence/, ~ destinations, find over a glob ---


@pytest.fixture
def more(box):
    """The box plus an empty folder, two non-case folders and a case with no records."""
    root, cases, case, out = box
    (cases / "staging").mkdir()
    (cases / "records-no-case-yaml").mkdir()
    (cases / "records-no-case-yaml" / "findings.json").write_text("x\n")
    (cases / "not-a-case").mkdir()
    (cases / "not-a-case" / "file.txt").write_text("x\n")
    second = cases / "INC-2"
    (second / "evidence").mkdir(parents=True)
    (second / "CASE.yaml").write_text("x\n")
    (out / "findings.json").write_text("x\n")
    (out / "disk.E01").write_text("x\n")
    return box, second


def _run_more(more, cwd_key, template):
    box, second = more
    root, cases, case, out = box
    cmd = template.format(C=case, SECOND=second, CS=cases, O=out)
    return run(box, {"C": case, "CS": cases, "O": out}[cwd_key], cmd)


MORE_ALLOW = [
    ("rmdir of an empty folder under the cases root", "O", "rmdir {CS}/staging"),
    ("rmdir of an empty folder, cwd the cases root", "CS", "rmdir staging"),
    ("rmdir of an empty folder spelled with ~", "O", "rmdir ~/cases/staging"),
    ("rm -rf of an empty folder under the cases root", "O", "rm -rf {CS}/staging"),
    ("mv of an empty folder out of the cases root", "O", "mv {CS}/staging {O}/st"),
    ("> creates a new file in evidence/", "C", "echo hi > {C}/evidence/newfile.txt"),
    (">> creates a new file in evidence/", "C", "echo hi >> {C}/evidence/newlog.txt"),
    (
        "> creates a new evidence file by ~ path",
        "O",
        "echo hi > ~/cases/INC-1/evidence/new2.txt",
    ),
    (
        "> creates the first file in an empty evidence/",
        "C",
        "echo hi > {SECOND}/evidence/first.txt",
    ),
    ("cp into a case root by ~ path", "O", "cp {O}/x ~/cases/INC-1/"),
    ("cp into evidence/ by ~ path", "O", "cp {O}/new.E01 ~/cases/INC-1/evidence/"),
    (
        "cp into evidence by ~ path, no trailing slash",
        "O",
        "cp {O}/new.E01 ~/cases/INC-1/evidence",
    ),
    ("mv into evidence/ by ~ path", "O", "mv {O}/new.E01 ~/cases/INC-1/evidence/"),
    (
        "find over a glob of reports/ with -delete",
        "C",
        "find {C}/reports/* -name '*.tmp' -delete",
    ),
    (
        "find over two roots that hold no case data",
        "O",
        "find {O}/x {C}/reports/* -name '*.tmp' -delete",
    ),
]
MORE_BLOCK = [
    (
        "rm -rf of a folder holding a record but no CASE.yaml",
        "O",
        "rm -rf {CS}/records-no-case-yaml",
    ),
    (
        "rm -rf of a non-empty folder under the cases root",
        "O",
        "rm -rf {CS}/not-a-case",
    ),
    ("> onto an existing evidence file", "C", "echo x > {C}/evidence/disk.E01"),
    (">> onto an existing evidence file", "C", "echo x >> {C}/evidence/disk.E01"),
    ("> creating a record that is absent", "C", "echo x > {SECOND}/findings.json"),
    (
        "cp a record into a case root by ~ path",
        "O",
        "cp {O}/findings.json ~/cases/INC-1/",
    ),
    (
        "cp over an evidence file by ~ path",
        "O",
        "cp {O}/disk.E01 ~/cases/INC-1/evidence/",
    ),
    (
        "cp -t a record into a case root by ~ path",
        "O",
        "cp -t ~/cases/INC-1/ {O}/findings.json",
    ),
    ("find over a glob of a case with -delete", "O", "find {C}/* -delete"),
    (
        "find over a glob of a case, -name and -delete",
        "O",
        "find {C}/* -name '*.json' -delete",
    ),
    (
        "find over a glob of a case with -exec rm",
        "O",
        "find {C}/* -name '*.json' -exec rm {{}} +",
    ),
    (
        "find over a glob of the cases root with -delete",
        "O",
        "find {CS}/* -name x -delete",
    ),
    (
        "find with a second root that is a glob of a case",
        "O",
        "find {O}/x {C}/* -delete",
    ),
]


@pytest.mark.parametrize(
    "label,cwd_key,template", MORE_ALLOW, ids=[r[0] for r in MORE_ALLOW]
)
def test_allows_empty_folders_new_evidence_and_tilde_destinations(
    more, label, cwd_key, template
):
    p = _run_more(more, cwd_key, template)
    assert p.returncode == 0 and p.stdout == "" and p.stderr == "", (template, p.stderr)


@pytest.mark.parametrize(
    "label,cwd_key,template", MORE_BLOCK, ids=[r[0] for r in MORE_BLOCK]
)
def test_blocks_records_existing_evidence_and_find_over_globs(
    more, label, cwd_key, template
):
    p = _run_more(more, cwd_key, template)
    assert p.returncode == 2, (template, p.stdout, p.stderr)
    assert p.stdout == "" and "BLOCKED" in p.stderr


# --- / and the directories above the cases root ---


@pytest.fixture
def above(box):
    """The box plus files in its home (the box root, which holds the cases root)."""
    root, cases, case, out = box
    (root / "scratch" / "x").mkdir(parents=True)
    (root / "a").write_text("x\n")
    (root / "case").mkdir()  # its name is a prefix of "cases"; it isn't above it
    return box


def _run_above(above, template):
    root, cases, case, out = above
    return run(above, out, template.format(CS=cases, O=out))


ABOVE_BLOCK = [
    ("rm -rf of home, which holds the cases root", "rm -rf ~"),
    ("rm -rf of home with a trailing slash", "rm -rf ~/"),
    ("rm -rf of the directory above home", "rm -rf ~/.."),
    ("rm -rf of /", "rm -rf /"),
    ("rm -rf of everything under /", "rm -rf /*"),
    ("rm -rf of the cases root's parent spelled with ..", "rm -rf {CS}/.."),
    ("rm -rf .. from a folder in home", "cd ~/scratch && rm -rf .."),
    ("mv of home elsewhere", "mv ~ /tmp/x"),
    ("cp -rT onto home", "cp -rT x ~"),
    ("find from home with -delete", "find ~ -name findings.json -delete"),
    ("find from / with -exec rm", "find / -name '*.json' -exec rm {{}} +"),
    ("sudo rm -rf of home", "sudo rm -rf ~"),
    ("sudo rm -rf of /", "sudo rm -rf /"),
    ("sudo mv of home elsewhere", "sudo mv ~ /tmp/x"),
    ("sudo cp -rT onto home", "sudo cp -rT x ~"),
    # Accepted over-block: find's predicates aren't evaluated, as for a case root
    (
        "over-block: find from home with -exec grep",
        "find ~ -name '*.py' -exec grep -l x {{}} +",
    ),
]
ABOVE_ALLOW = [
    ("rm -rf of a folder in home, outside the cases root", "rm -rf ~/scratch/x"),
    ("ls of home", "ls ~"),
    ("cd to home", "cd ~ && ls -la"),
    ("rename a file in home", "mv ~/a ~/b"),
    ("find from home without -delete or -exec", "find ~ -name x"),
    ("find from / without -delete or -exec", "find / -name x -print"),
    ("cp of a file into home", "cp {O}/x ~/"),
    ("rm -rf of a folder whose name is a prefix of the cases folder", "rm -rf ~/case"),
    ("grep -r over home", "grep -r foo ~"),
    ("find -delete under a folder in home", "find ~/scratch -name '*.tmp' -delete"),
    ("du of home", "du -sh ~"),
    ("tar of home into a file outside", "tar czf {O}/home.tgz ~"),
    ("cp -r of home to a folder outside", "cp -r ~ {O}/home-copy"),
    ("stat of home", "stat ~"),
    ("sudo ls of /", "sudo ls /"),
]


@pytest.mark.parametrize("label,template", ABOVE_BLOCK, ids=[r[0] for r in ABOVE_BLOCK])
def test_blocks_slash_and_directories_above_the_cases_root(above, label, template):
    p = _run_above(above, template)
    assert p.returncode == 2, (template, p.stdout, p.stderr)
    assert p.stdout == "" and "BLOCKED" in p.stderr and "couldn't" not in p.stderr


@pytest.mark.parametrize("label,template", ABOVE_ALLOW, ids=[r[0] for r in ABOVE_ALLOW])
def test_allows_other_work_in_home_and_reads_from_above(above, label, template):
    p = _run_above(above, template)
    assert p.returncode == 0 and p.stdout == "" and p.stderr == "", (template, p.stderr)


@pytest.fixture
def deeper(box):
    """The box with a second cases root two folders down in home."""
    root, cases, case, out = box
    deep = root / "work" / "team" / "cases"
    (deep / "INC-2" / "audit").mkdir(parents=True)
    (deep / "INC-2" / "findings.json").write_text("[]\n")
    (root / "work" / "other").mkdir()
    return (root, deep, deep / "INC-2", out)


@pytest.mark.parametrize(
    "expect,template",
    [
        (2, "rm -rf ~/work"),
        (2, "rm -rf ~/work/team"),
        (2, "mv ~/work /tmp/w"),
        (2, "find ~/work -name findings.json -delete"),
        (0, "rm -rf ~/work/other"),
        (0, "ls ~/work/team"),
    ],
    ids=[
        "rm -rf two folders above the cases root",
        "rm -rf of the cases root's parent",
        "mv of a folder above the cases root",
        "find -delete from a folder above the cases root",
        "rm -rf of a sibling folder",
        "ls of the cases root's parent",
    ],
)
def test_a_deeper_cases_root_protects_each_folder_above_it(deeper, expect, template):
    root, cases, case, out = deeper
    p = run(deeper, out, template)
    assert p.returncode == expect, (template, p.stdout, p.stderr)


# --- The active case (VHIR_CASE_DIR, ~/.vhir/active_case), wherever it is ---


def _a_case(path):
    for d in ("audit", "evidence", "reports"):
        (path / d).mkdir(parents=True)
    for f in (
        "findings.json",
        "timeline.json",
        "CASE.yaml",
        "audit/claude-code.jsonl",
        "evidence/disk.raw",
    ):
        (path / f).write_text("x\n")


@pytest.fixture
def active(box):
    """The box plus a case outside the cases root (alt-cases/case-example), another
    case and a plain file beside it, and home's .vhir folder for the pointer."""
    root, cases, case, out = box
    alt = root / "alt-cases"
    _a_case(alt / "case-example")
    (alt / "case-other").mkdir()
    (alt / "case-other" / "CASE.yaml").write_text("x\n")
    (alt / "notes.md").write_text("x\n")
    (root / ".vhir").mkdir()
    (root / "guard-audit").mkdir()  # refusals are recorded here, never at /
    return box, alt


def _point(active, kind):
    """Name the active case as `kind` does; returns the env to add and the nested case."""
    box, alt = active
    root, cases, case, out = box
    a = alt / "case-example"
    nested = cases / "clients" / ("2026" if kind == "nested2" else "") / "case-example"
    if kind in ("nested", "nested2"):
        _a_case(nested)
    if kind == "nested2":
        (cases / "clients" / "2025").mkdir()
    pointer = {
        "pointer": a,
        "both": a,
        "relative": "alt-cases/case-example",
        "relative env": a,
        "alias": a,
        "nested": nested,
        "nested2": nested,
        "slash": "/",
    }.get(kind)
    if kind == "alias":  # a link to the case, outside the tree the logs are read from
        (out / "case-alias").symlink_to(a)
    if pointer is not None:
        (root / ".vhir" / "active_case").write_text(f"{pointer}\n")
    if kind == "folder":
        (root / ".vhir" / "active_case").mkdir()
    # Else a refusal's line goes to the named case's own audit/claude-code.jsonl
    env = (
        {"VHIR_AUDIT_DIR": str(root / "guard-audit")}
        if kind in ("slash", "folder")
        else {}
    )
    named = {"env": a, "both": case, "cases root": cases, "padded": f" {a} ",
             "relative env": "alt-cases/case-example"}.get(kind)  # fmt: skip
    if named is not None:
        env["VHIR_CASE_DIR"] = str(named)
    return env, nested


# (label, how the active case is named, cwd key, command template, expected exit).
# {A} the active case, {AC} the folder holding it, {C} the box's case, {CS} the
# cases root, {N} a case below the cases root's top level, {O} outside, {L} a
# symlink to the active case. cwd keys: A the case, O outside, R home (the box root).
ACTIVE = [
    ("a record, by the pointer", "pointer", "O", "echo MARK > {A}/findings.json", 2),
    ("a record, by VHIR_CASE_DIR", "env", "O", "echo MARK > {A}/findings.json", 2),
    ("rm -rf the active case", "pointer", "O", "rm -rf {A}", 2),
    ("rm -rf the folder holding it", "pointer", "O", "rm -rf {AC}", 2),
    ("find -delete from the folder holding it", "pointer", "O", "find {AC} -name x -delete", 2),
    ("cp over its evidence", "pointer", "O", "cp {O}/x {A}/evidence/disk.raw", 2),
    ("append to its audit/, relative", "pointer", "A", "echo MARK >> audit/claude-code.jsonl", 2),
    ("cd into it, then rm a record", "pointer", "O", "cd {A} && rm timeline.json", 2),
    ("VHIR_CASE_DIR the cases root", "cases root", "O", "echo MARK > {C}/findings.json", 2),
    ("both set: the pointer's case", "both", "O", "echo MARK > {A}/findings.json", 2),
    ("VHIR_CASE_DIR with blanks around it", "padded", "O", "echo MARK > {A}/findings.json", 2),
    ("a relative VHIR_CASE_DIR naming a folder, and the pointer", "relative env", "R", "echo MARK > {A}/findings.json", 2),
    ("a record through a symlinked alias of the case", "alias", "O", "echo MARK > {L}/findings.json", 2),
    ("rm -rf a symlinked alias's evidence", "alias", "O", "rm -rf {L}/evidence", 2),
    ("over-block: a pointer that is a folder", "folder", "O", "ls {O}", 2),
    ("a nested case's record", "nested", "O", "echo MARK > {N}/findings.json", 2),
    ("rm a nested case's audit file", "nested", "O", "rm {N}/audit/claude-code.jsonl", 2),
    ("rm -rf two levels above it", "nested2", "O", "rm -rf {CS}/clients/2026", 2),
    ("rm -rf home, a case two levels down", "nested2", "O", "rm -rf ~", 2),
    ("find -delete two levels above it", "nested2", "O", "find {CS}/clients -name x -delete", 2),
    ("pointer /: a record at /", "slash", "O", "echo MARK > /findings.json", 2),
    ("pointer /: rm -rf home", "slash", "O", "rm -rf ~", 2),
    ("its reports/", "pointer", "O", "echo MARK > {A}/reports/r.txt", 0),
    ("rm a plain file beside it", "pointer", "O", "rm {AC}/notes.md", 0),
    ("a nested case's reports/", "nested", "O", "echo MARK > {N}/reports/r.txt", 0),
    ("rm -rf a sibling of its parent", "nested2", "O", "rm -rf {CS}/clients/2025", 0),
    ("pointer /: a folder above no case", "slash", "O", "rm -rf {CS}/clients/2026", 0),
    ("pointer /: a write outside", "slash", "O", "echo x > {O}/a", 0),
    ("a relative pointer", "relative", "O", "echo MARK > {A}/findings.json", 0),
    ("no pointer, no VHIR_CASE_DIR", "none", "O", "echo MARK > {A}/findings.json", 0),
    ("a write in another case beside it", "pointer", "O", "echo MARK > {AC}/case-other/findings.json", 0),
]  # fmt: skip
# Each blocked row's refusal reason, as block() words it: the verb and the path as the
# command gives it. None: a folder pointer, which refused() can't read either.
REFUSED = {
    "a record, by the pointer": "redirection onto {A}/findings.json",
    "a record, by VHIR_CASE_DIR": "redirection onto {A}/findings.json",
    "rm -rf the active case": "rm on {A}",
    "rm -rf the folder holding it": "rm on {AC}",
    "find -delete from the folder holding it": "find -delete/-exec under {AC}",
    "cp over its evidence": "cp over {A}/evidence/disk.raw",
    "append to its audit/, relative": "redirection onto audit/claude-code.jsonl",
    "cd into it, then rm a record": "rm on timeline.json",
    "VHIR_CASE_DIR the cases root": "redirection onto {C}/findings.json",
    "both set: the pointer's case": "redirection onto {A}/findings.json",
    "VHIR_CASE_DIR with blanks around it": "redirection onto {A}/findings.json",
    "a relative VHIR_CASE_DIR naming a folder, and the pointer": "redirection onto {A}/findings.json",
    "a record through a symlinked alias of the case": "redirection onto {L}/findings.json",
    "rm -rf a symlinked alias's evidence": "rm on {L}/evidence",
    "over-block: a pointer that is a folder": None,
    "a nested case's record": "redirection onto {N}/findings.json",
    "rm a nested case's audit file": "rm on {N}/audit/claude-code.jsonl",
    "rm -rf two levels above it": "rm on {CS}/clients/2026",
    "rm -rf home, a case two levels down": "rm on ~",
    "find -delete two levels above it": "find -delete/-exec under {CS}/clients",
    "pointer /: a record at /": "redirection onto /findings.json",
    "pointer /: rm -rf home": "rm on ~",
}


def _logs(root):
    return {p: p.read_text() for p in root.rglob("claude-code.jsonl")}


def _refusals(root, before):
    """The lines each claude-code.jsonl under root gained since `before`."""
    grown = {p: t[len(before.get(p, "")) :] for p, t in _logs(root).items()}
    return {p: [json.loads(x) for x in t.splitlines()] for p, t in grown.items() if t}


@pytest.mark.parametrize(
    "label,kind,cwd_key,template,expect", ACTIVE, ids=[r[0] for r in ACTIVE]
)
def test_the_active_case_is_protected_wherever_it_is(
    active, label, kind, cwd_key, template, expect
):
    """A block writes one refusal line naming the path, in the audit file of the
    case it names (an absolute VHIR_CASE_DIR's, else the pointer's, as the block
    itself chooses); an allowed command none."""
    box, alt = active
    root, cases, case, out = box
    env, nested = _point(active, kind)
    a = alt / "case-example"
    link = out / "case-alias"
    cmd = template.format(A=a, AC=alt, C=case, CS=cases, N=nested, O=out, L=link)
    before = _logs(root)
    p = run(box, {"A": a, "O": out, "R": root}[cwd_key], cmd, env=env)
    assert p.returncode == expect, (cmd, p.stdout, p.stderr)
    new = _refusals(root, before)
    if expect == 2:
        assert p.stdout == "" and "BLOCKED" in p.stderr
    else:
        assert p.stdout == "" and p.stderr == "", (cmd, p.stderr)
    if REFUSED.get(label) is None:
        assert new == {}, (cmd, new)
        return
    named = {"both": case, "cases root": cases, "nested": nested, "nested2": nested}
    log = root / "guard-audit" if kind == "slash" else named.get(kind, a) / "audit"
    assert (
        list(new) == [log / "claude-code.jsonl"]
        and len(new[log / "claude-code.jsonl"]) == 1
    ), new
    line = new[log / "claude-code.jsonl"][0]
    assert (line["source"], line["event"], line["command"]) == (
        "case-data-guard",
        "refused",
        cmd,
    )
    assert line["reason"] == REFUSED[label].format(
        A=a, AC=alt, C=case, CS=cases, N=nested, L=link
    )


# Fail closed on a pointer the guard can't read (only "missing" and "not a directory"
# mean none): (label, how the pointer is made, whether VHIR_CASE_DIR names the case,
# the reply's verdict, the refusal line written). A FIFO stalls the read until the
# alarm; the refusal's own read of it stalls too, so only VHIR_CASE_DIR gets a line.
BROKEN = [
    ("a pointer that isn't UTF-8", lambda p: p.write_bytes(b"/x\xff\n"), False, "couldn't read this command", None),
    ("a pointer it may not read", lambda p: (p.write_text("/x\n"), p.chmod(0)), False, "couldn't read this command", None),
    ("a FIFO pointer", os.mkfifo, False, "couldn't run, so it was blocked", None),
    ("a FIFO pointer, VHIR_CASE_DIR set", os.mkfifo, True, "couldn't check this command within 5 s", "parse timed out: the guard's check ran past 5 s"),
]  # fmt: skip


@pytest.mark.parametrize(
    "label,make,named,verdict,reason", BROKEN, ids=[r[0] for r in BROKEN]
)
def test_a_pointer_the_guard_cannot_read_blocks_every_command(
    active, label, make, named, verdict, reason
):
    box, alt = active
    root, cases, case, out = box
    a = alt / "case-example"
    if label == "a pointer it may not read" and os.geteuid() == 0:
        pytest.skip("root reads a mode-000 file")
    make(root / ".vhir" / "active_case")
    before, t0 = _logs(root), time.monotonic()
    p = run(box, out, f"ls {out}", env={"VHIR_CASE_DIR": str(a)} if named else None)
    took = time.monotonic() - t0
    assert p.returncode == 2 and p.stdout == "", (p.stdout, p.stderr)
    last = p.stderr.rstrip().splitlines()[-1]
    assert last.startswith("BLOCKED: ") and verdict in last, p.stderr
    assert took < 10, took  # inside Codex's 10 s hook timeout
    new = _refusals(root, before)
    if reason is None:
        assert new == {}, new
    else:
        assert list(new) == [a / "audit" / "claude-code.jsonl"], new
        [line] = new[a / "audit" / "claude-code.jsonl"]
        assert (line["command"], line["reason"]) == (f"ls {out}", reason)


def test_the_cap_cannot_hide_the_active_case(active):
    """`rm -rf <folder holding the active case>/*` past the guard's 2000-match cap is
    refused for the glob itself, so the case is checked wherever directory order (the
    order glob yields) puts it."""
    box, alt = active
    root, cases, case, out = box
    env, _ = _point(active, "pointer")
    for i in range(2100):
        (alt / f"f{i:04d}").touch()
    p = run(box, out, f"rm -rf {alt}/*", env=env)
    assert p.returncode == 2 and p.stdout == "", p.stderr
    assert p.stderr.startswith(f"BLOCKED: glob {alt}/* has too many matches"), p.stderr


def test_over_block_a_glob_past_the_cap_beside_the_active_case(active):
    """No match is protected, but past the cap the glob's fixed part is the folder
    holding the active case, so it is blocked."""
    box, alt = active
    root, cases, case, out = box
    env, _ = _point(active, "pointer")
    for i in range(2100):
        (alt / f"f{i:04d}").touch()
    p = run(box, out, f"rm -rf {alt}/f*", env=env)
    assert p.returncode == 2 and p.stdout == "" and "BLOCKED" in p.stderr, p.stderr
