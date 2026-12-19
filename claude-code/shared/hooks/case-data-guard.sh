#!/usr/bin/env bash
#
# PreToolUse hook (Bash, and Codex's apply_patch): refuse commands that would
# delete or overwrite case records. A best-effort check of the commands listed
# below, not a security boundary. An apply_patch is checked by the paths its
# headers name (*** Add File, Update File, Delete File, Move to), never read
# as shell: a patch's lines are text, not commands. A shell heredoc
# apply_patch is checked the same way, with absolute header paths or after a
# cd to an absolute directory.
#
# Protected, under ${VHIR_CASES_DIR:-~/cases} and in the active case
# (VHIR_CASE_DIR and the folder ~/.vhir/active_case names, when absolute;
# it may sit outside the cases root): the case records at a case root
# (findings.json, timeline.json, approvals.jsonl, iocs.json, evidence.json,
# evidence-verified.json, evidence.json.lock, todos.json, CASE.yaml,
# actions.jsonl, pending-reviews.json, host-observations.jsonl,
# host-decisions.jsonl, host-ops.json, host-dictionary.yaml), everything in
# audit/, every existing file in evidence/ (and evidence/ while non-empty),
# each non-empty case root and the cases root. Everything else is allowed:
# other files, reports/, work/, .outputs/, extractions/, filing new files into
# evidence/, and moving unprotected files into DELETE/. / and every directory
# above the cases root or the active case (such as ~) are protected as
# wholes: find with -exec or -delete rooted at one is blocked whatever its
# predicates.
#
# Blocked on a protected path: rm, rmdir, shred, unlink, truncate; mv from or
# onto it; cp, install or ln onto it; > >> >| &> &>> onto it; find rooted at it
# (or at a case or the cases root) with -delete or -exec; rsync onto it, with
# --delete* into it or --remove-source-files from it; zip changing an archive
# there (or -m from it); git clean in it (not -n). Blocked to be safe:
# every command while ~/.vhir/active_case exists but can't be read (a folder,
# no permission, not UTF-8; a FIFO, once the 5-s limit is reached), and a glob
# past 2000 matches whose fixed part could reach the cases root or the active
# case. Seen through: sudo, env, VAR=val, nice, nohup, time, timeout, stdbuf,
# exec, command, if/then/do/{/!, ; && || | & and newlines (a backslash-newline
# joins lines only after an odd run of backslashes: \\ is one backslash),
# $(...), cd, quoting, .., ~ and ~user, absolute command paths, mv -t,
# find -H/-L/-P/-O/-D. apply_patch or applypatch run through the shell
# is checked by its paths only as the whole command apply_patch <<'EOF' ... EOF,
# after at most one cd DIR &&; every other shell form of it, and codex
# --codex-run-as-apply-patch, is refused.
# A heredoc's body is data, never read, when plain cat writes it: its command
# is "cat <<D", "cat <<D > T" or "cat > T <<D" (or >>, <<-; D of letters,
# digits and _, in ' or " or bare; T a plain word), last on its line, at its
# start or after ; && ||, ended by a line equal to D, and for a bare D a body
# with no $ or backquote and no line ending in \. And then every line outside
# the bodies is plain (no quote, $, backquote, \, glob, brace, parenthesis, #
# or CR) and every other command is mkdir, ls, echo, true, cat, wc, head,
# tail, diff, cmp or sha256sum. Otherwise, or when one heredoc is
# code (bash, tee, a pipe after it, ...), every body is read as commands (a
# protected path or a '>' in it can false-block; decision 8). The target is
# always checked. A script the guard sees run is never read, whatever wrote it
# (a heredoc in an earlier command too). Not seen: a cat that is another
# program (an alias, a function, a PATH or hash entry).
#
# The command is tokenized only: it is never run, evaluated or expanded by a
# shell. A block exits 2 with the reason on stderr (Claude Code shows it to
# the model), and appends an "event": "refused" line to the active case's
# audit file (Claude Code records no other trace of it); anything else exits
# 0. A payload it can't read, or an error of its own, is blocked too (fail
# closed): a check that can't reach a verdict mustn't look like one that
# passed. So is a check still running after 5 s: Codex runs a call whose
# hook times out.
#
GUARD=$(
    cat <<'PY'
import glob, itertools, json, os, re, shlex, signal, sys

signal.signal(signal.SIGALRM, signal.SIG_DFL)  # an inherited "ignore" would void the alarm
signal.alarm(5)  # well inside the hook's timeout: Codex runs a call whose hook times out, so past
# 5 s timed_out() below blocks, with its audit line (before it's set, the default action ends
# this and the wrapper blocks)

RECORDS = {"findings.json", "timeline.json", "approvals.jsonl", "iocs.json", "evidence.json",
           "evidence-verified.json", "evidence.json.lock", "todos.json", "CASE.yaml",
           "actions.jsonl", "pending-reviews.json", "host-observations.jsonl",
           "host-decisions.jsonl", "host-ops.json", "host-dictionary.yaml"}
# "(" opens a subshell or a find group: stripped like a keyword, so a find
# expression stays in one segment; ")" is dropped.
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "{", "}", "!", "fi", "done", "("}
SEPS = {";", "&&", "||", "|", "&", "|&"}
REDIRS = {">", ">>", ">|", "&>", "&>>"}
WRAP = {"sudo", "env", "command", "nice", "nohup", "time", "timeout", "stdbuf", "exec"}
CAP = 2000  # glob matches checked per argument (the 5-second bound)
HD_OP = re.compile(r"(?<!<)<<(-?)[ \t]*(?:'([A-Za-z_]\w*)'|\"([A-Za-z_]\w*)\"|([A-Za-z_]\w*))(?=[ \t]|$)", re.ASCII)
PLAIN = re.compile(r"[^'\"$`\\*?\[\]{}()#\r]*")  # nothing quoted, expanded, globbed or commented: split as bash does
DATA_SHAPES = {"<<", "<< > W", "<< >> W", "> W <<", ">> W <<"}  # after "cat"; W a word
NONRUN = {"mkdir", "ls", "echo", "true", "cat", "wc", "head", "tail", "diff", "cmp", "sha256sum"}


def pointer():
    """~/.vhir/active_case's text ("" if there is none). Any other error propagates: fail closed."""
    try:
        with open(os.path.expanduser("~/.vhir/active_case")) as f:
            return f.read().strip()
    except (FileNotFoundError, NotADirectoryError):
        return ""


def refused(why, payload=None):
    """The refusal's own line in the active case's audit file (no audit_id:
    the command never ran). Best effort: the block stands whatever happens."""
    try:
        import datetime

        case = os.environ.get("VHIR_CASE_DIR", "").strip()
        if not (case.startswith("/") and os.path.isdir(case)):  # as the block chooses
            case = pointer()
        if not (case.startswith("/") and os.path.isdir(case)):
            return
        audit = os.environ.get("VHIR_AUDIT_DIR", "")
        if not (audit and os.path.isdir(audit)):
            audit = os.path.join(case, "audit")
            os.makedirs(audit, exist_ok=True)
        p = payload if isinstance(payload, dict) else {}
        ti = p.get("tool_input") if isinstance(p.get("tool_input"), dict) else {}
        entry = {
            "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": "case-data-guard",
            "event": "refused",
            "command": str(ti.get("command", ""))[:2000],
            "reason": why,
            "cwd": str(p.get("cwd", "")),
            "session_id": str(p.get("session_id", "")),
            "tool_use_id": str(p.get("tool_use_id", "")),
        }
        os.umask(0o027)  # a new file is 0640 whatever the umask
        with open(os.path.join(audit, "claude-code.jsonl"), "a") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass


def last_words():
    # a deadline for the audit write too: a stalled destination ends in the
    # default action (rc 142), which the wrapper blocks on, inside the hook's
    # timeout, which the client would let pass. The default action, not
    # timed_out(), so a refusal never writes a second line
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(2)


def block(why):
    last_words()
    refused(why, globals().get("payload"))
    print(f"BLOCKED: {why}. Case records, audit/ and evidence files are protected; "
          "move other files to the case's DELETE/ directory instead.", file=sys.stderr)
    sys.exit(2)


def unreadable():
    last_words()
    refused("the guard couldn't read the command", globals().get("payload"))
    print("BLOCKED: the case-data guard couldn't read this command, so it was blocked "
          "to be safe. If every command is blocked, the hook's input may have changed; "
          "tell the examiner.", file=sys.stderr)
    sys.exit(2)


def timed_out(signum, frame):
    last_words()
    refused("parse timed out: the guard's check ran past 5 s", globals().get("payload"))
    print("BLOCKED: the case-data guard couldn't check this command within 5 s, so it was "
          "blocked to be safe.", file=sys.stderr, flush=True)
    os._exit(2)  # not SystemExit, which the code it interrupts could catch


signal.signal(signal.SIGALRM, timed_out)


try:
    payload = json.load(sys.stdin)
    cmd = payload["tool_input"]["command"]  # not a string: the check below fails
    base = payload.get("cwd") or os.getcwd()
    cases = os.path.realpath(os.path.expanduser(os.environ.get("VHIR_CASES_DIR", "~/cases")))
    active = [os.path.realpath(r) for r in (os.environ.get("VHIR_CASE_DIR", "").strip(), pointer())
              if r.startswith("/") and os.path.isdir(r)]  # the active case, wherever it is
except Exception:
    unreadable()


def rel(p):
    """p's components under each root holding it (the cases root; the active case, as
    ["case", ...]), and the real path."""
    p = os.path.realpath(os.path.join(base, os.path.expanduser(p)))
    return [h + [x for x in p[len(r):].split("/") if x] for r, h in [(cases, [])] + [(a, ["case"]) for a in active]
            if p == r or p.startswith(r.rstrip("/") + "/")], p


def damage(p, new_ok=False):
    """Whether deleting or overwriting p touches protected case data, under any root holding it."""
    readings, real = rel(p)  # / and every directory above the cases root or the active case, always
    return (real == "/" or any(r.startswith(real.rstrip("/") + "/") for r in [cases] + active)
            or any(harm(parts, real, new_ok) for parts in readings))


def harm(parts, real, new_ok):
    if not parts:  # the cases root
        return True
    if len(parts) == 1:  # a case root (a plain file beside the cases isn't one)
        return os.path.isdir(real) and bool(os.listdir(real))
    top = parts[1]
    if top == "audit" or (top in RECORDS and len(parts) == 2):
        return True
    if top == "evidence":
        if len(parts) == 2:  # evidence/ itself, while it holds anything
            return bool(os.listdir(real)) if os.path.isdir(real) else False
        return os.path.lexists(real) or not new_ok
    return False


def could_hold_protected(pattern):
    """Whether a glob's fixed prefix (up to its first wildcard) could reach protected data."""
    fixed = []
    for c in os.path.join(base, os.path.expanduser(pattern)).split("/"):
        if any(ch in c for ch in "*?["):
            break
        fixed.append(c)
    prefix = os.path.realpath("/".join(fixed) or "/")
    if any(r == prefix or r.startswith(prefix.rstrip("/") + "/") for r in [cases] + active):
        return True
    return any(len(parts) <= 1 or parts[1] in ("audit", "evidence") or (len(parts) == 2 and parts[1] in RECORDS)
               for parts in rel(prefix)[0])


def expand(a):
    """Glob matches (stdlib only, at most CAP), or the word itself."""
    if not any(c in a for c in "*?["):
        return [a]
    hits = list(itertools.islice(glob.iglob(os.path.join(base, os.path.expanduser(a))), CAP + 1))
    if len(hits) > CAP:
        if could_hold_protected(a):
            block(f"glob {a} has too many matches to check under the cases directory")
        hits = hits[:CAP]
    return hits or [a]


# --- rsync, zip and git clean ------------------------------------------------
# The same function (private names) is in packages/sift-mcp/src/sift_mcp/security.py;
# a test holds the two to the same verdicts.
RSYNC_VALUE = {"--rsh", "--filter", "--exclude", "--include", "--exclude-from", "--include-from",
               "--files-from", "--backup-dir", "--suffix", "--log-file", "--log-file-format",
               "--partial-dir", "--temp-dir", "--compare-dest", "--copy-dest", "--link-dest",
               "--chmod", "--chown", "--usermap", "--groupmap", "--rsync-path", "--password-file",
               "--out-format", "--max-size", "--min-size", "--bwlimit", "--timeout", "--contimeout",
               "--port", "--sockopts", "--iconv", "--remote-option", "--modify-window", "--block-size",
               "--max-delete", "--checksum-choice", "--compress-choice", "--compress-level",
               "--skip-compress", "--info", "--debug", "--stop-after", "--stop-at", "--outbuf",
               "--max-alloc", "--write-batch", "--only-write-batch", "--read-batch", "--address",
               "--protocol", "--copy-as", "--early-input", "--zc", "--zl"}
ZIP_VALUE = {"-b", "-n", "-t", "-tt", "-P", "-O", "-Z", "-s", "-sp", "--temp-path", "--suffixes",
             "--from-date", "--before-date", "--password", "--output-file", "--compression-method",
             "--split-size", "--logfile-path"}
GIT_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}


def more_targets(name, words, isdir):
    """(path, new_ok, what) for each path rsync, zip or git clean would delete
    (new_ok False) or overwrite (new_ok True): rsync's destination with any
    --del* option, each source with --remove-source-files, and what it copies
    onto; the archive zip changes (or its -O file) and, with -m, its sources;
    the folder git clean runs in, or its pathspecs (unless -n). A word with a
    colon before any slash, or rsync://, is a remote rsync path, not checked."""
    out = []
    if name == "rsync":
        pos, opts, it, dd = [], set(), iter(words), False
        for a in it:
            if dd or a == "-" or not a.startswith("-"):
                pos.append(a)
            elif a == "--":
                dd = True
            elif a.startswith("--"):
                k = a.split("=", 1)[0]
                opts.add(k)
                if "=" not in a and k in RSYNC_VALUE:
                    next(it, None)
            else:
                for i, c in enumerate(a[1:]):
                    # takes a value: the rest of the word, or the next one
                    if c in "efTMB":
                        if i == len(a) - 2:
                            next(it, None)
                        break
        local = [
            p for p in pos if not (p.startswith("rsync://") or re.match(r"[^/]*:", p))
        ]
        if len(pos) >= 2 and pos[-1] in local:
            *srcs, dst = pos
            if any(o.startswith("--del") for o in opts):
                out.append((dst, False, "rsync --delete in"))
            into = isdir(dst)
            for s in srcs:  # src/ copies its contents into dst itself
                base_name = "" if s.endswith("/") else os.path.basename(s)
                out.append(
                    (os.path.join(dst, base_name) if into else dst, True, "rsync onto")
                )
        if "--remove-source-files" in opts:
            out += [
                (s, False, "rsync --remove-source-files on")
                for s in local[:-1]
                if len(pos) >= 2
            ]
    elif name == "zip":
        pos, it, move, other = [], iter(words), False, None
        for a in it:
            if a in ZIP_VALUE:
                v = next(it, None)
                if a in ("-O", "--output-file"):
                    other = v
            elif a.startswith("--output-file="):
                other = a.split("=", 1)[1]
            elif a == "--move" or (a[:1] == "-" and a[:2] != "--" and "m" in a[1:]):
                move = True
            elif a == "-" or not a.startswith("-"):
                pos.append(a)
        if pos and pos[0] != "-":
            archive = other or pos[0]
            out.append((archive, True, "zip changes"))
            # zip adds .zip to a name without one
            if "." not in os.path.basename(archive):
                out.append((archive + ".zip", True, "zip changes"))
            if move:
                out += [(s, False, "zip -m removes") for s in pos[1:]]
    elif name == "git":
        cur, tree, it, sub = ".", None, iter(words), None
        for a in it:
            if a in GIT_VALUE:
                v = next(it, None) or ""
                if a == "-C":
                    cur = os.path.join(cur, v)
                elif a == "--work-tree":
                    tree = v
            elif a.startswith("--work-tree="):
                tree = a.split("=", 1)[1]
            elif not a.startswith("-"):
                sub = a
                break
        if sub == "clean":
            dry, specs, dd = False, [], False
            for a in it:
                if dd or not a.startswith("-"):
                    specs.append(a)
                elif a == "--":
                    dd = True
                elif a == "--dry-run":
                    dry = True
                elif a == "--exclude":
                    next(it, None)
                elif not a.startswith("--"):
                    for i, c in enumerate(a[1:]):
                        if c == "e":
                            if i == len(a) - 2:
                                next(it, None)
                            break
                        dry = dry or c == "n"
            if not dry:
                top = os.path.join(cur, tree) if tree else cur
                out += [
                    (
                        os.path.join(top, "" if s.startswith(":") else s),
                        False,
                        "git clean in",
                    )
                    for s in specs
                ] or [(top, False, "git clean in")]
    return out


def check(seg):
    global base
    seg = [t for t in seg if t != ")"]
    for i, t in enumerate(seg[:-1]):
        if t in REDIRS and any(damage(x, new_ok=True) for x in expand(seg[i + 1])):
            block(f"redirection onto {seg[i + 1]}")
    seg = [t for i, t in enumerate(seg) if t not in REDIRS and (i == 0 or seg[i - 1] not in REDIRS)]
    while len(seg) > 1 and seg[0] in ("<", "<<", "<<-", "<<<"):  # an input redirection before the command
        seg = seg[2:]
    while seg and (seg[0] in WRAP or seg[0] in KEYWORDS or ("=" in seg[0] and not seg[0].startswith("-"))):
        w = seg.pop(0)
        while seg and (seg[0].startswith("-") or "=" in seg[0] or (w == "timeout" and seg[0][:1].isdigit())):
            o = seg.pop(0)
            if (w, o) in (("sudo", "-u"), ("sudo", "-g"), ("nice", "-n")) and seg:
                seg.pop(0)
    if not seg:
        return
    name = os.path.basename(seg[0])
    if name == "cd":
        base = os.path.join(base, os.path.expanduser(seg[1] if len(seg) > 1 else "~"))
        return
    if name in ("apply_patch", "applypatch") or (  # Codex applies it natively, past the apply_patch hook
        name == "codex" and "--codex-run-as-apply-patch" in seg
    ):
        block("apply_patch run through the shell is checked only as the whole command apply_patch <<'EOF' ... EOF, after at most one cd DIR &&")
    args, dd, tdir, it, no_t = [], False, None, iter(seg[1:]), False
    for a in it:
        if a == "--" and not dd:
            dd = True
        elif not dd and (a == "--no-target-directory" or (a[:2] != "--" and a[:1] == "-" and "T" in a)):
            no_t = True
        elif not dd and a in ("-t", "--target-directory"):
            tdir = next(it, None)
        elif not dd and a.startswith("--target-directory="):
            tdir = a.split("=", 1)[1]
        elif dd or not a.startswith("-"):
            args += expand(a)
    if tdir is not None:
        args.append(tdir)
    if name in ("rm", "rmdir", "shred", "unlink", "truncate"):
        for a in args:
            if damage(a):
                block(f"{name} on {a}")
    elif name in ("mv", "cp", "install", "ln") and len(args) >= 2:
        dst = args[-1]
        for s in args[:-1]:
            if name == "mv" and damage(s):
                block(f"mv away {s}")
            into = not no_t and os.path.isdir(os.path.join(base, os.path.expanduser(dst)))
            tgt = os.path.join(dst, os.path.basename(s)) if into else dst
            if damage(tgt, new_ok=True):
                block(f"{name} over {tgt}")
    elif name == "find" and ("-delete" in seg or any(t in ("-exec", "-execdir") for t in seg)):
        rest = seg[1:]
        while rest and (rest[0] in ("-H", "-L", "-P", "-D") or rest[0].startswith("-O")):
            if rest.pop(0) == "-D" and rest:  # find's options come before its roots
                rest.pop(0)
        roots = itertools.takewhile(lambda a: not a.startswith("-") and a not in ("!", "("), rest)
        for r in [x for a in roots for x in expand(a)] or ["."]:  # every starting point
            if damage(r):
                block(f"find -delete/-exec under {r}")
    elif name in ("rsync", "zip", "git"):
        isdir = lambda p: os.path.isdir(os.path.join(base, os.path.expanduser(p)))
        for p, new_ok, what in more_targets(name, seg[1:], isdir):
            if damage(p, new_ok=new_ok):
                block(f"{what} {p}")


HEADER = r"(?m)^[^\S\n]*\*\*\* (Add File|Update File|Delete File|Move to):[^\S\n]*(.+?)[^\S\n]*$"
EXACT = ("*** Add File:", "*** Update File:", "*** Delete File:", "*** Move to:", "*** Begin Patch",
         "*** End Patch", "*** End of File")
MARKER = r"(?i)\*\*\*(?!\*)\s*(add\s*file|update\s*file|delete\s*file|move\s*to|begin\s*patch|end\s*patch|end\s*of\s*file)"


def check_patch(text, at):
    """Block a patch naming protected data in a header, or one Codex's grammar can't be read from."""
    global base
    base = at  # the headers' paths are relative to where the patch is applied
    lines = [x.rstrip("\r") for x in text.strip().split("\n")]  # Codex: trim, then lines
    if len(lines) >= 4 and lines[0] in ("<<EOF", "<<'EOF'", '<<"EOF"') and lines[-1].endswith("EOF"):
        lines = lines[1:-1]  # Codex's lenient heredoc wrapper
    if not lines or lines[0].strip() != "*** Begin Patch" or lines[-1].strip() != "*** End Patch":
        block("apply_patch without *** Begin Patch and *** End Patch lines can't be checked")
    for x in lines:  # a near-miss marker: Codex refuses it, a looser parser might not
        s = x.strip()
        if re.match(MARKER, s) and not s.startswith(EXACT):  # an empty header is a context line to Codex
            block(f"apply_patch line {s[:40]!r} can't be read as a header")
    for kind, path in re.findall(HEADER, text):  # Codex splits lines at LF only, and trims
        path = path.replace("\t", "").replace("\r", "")  # any other white space; drops TAB and CR inside
        if damage(path, new_ok=kind in ("Add File", "Move to")):
            block(f"apply_patch {kind} {path}")


OPEN = re.compile(r"[ \t]*(?:cd[ \t]+(?P<cd>(?!-)[\w@%+=:,./-]+|'[^'\n]*'|\"[^\"$`\\\n]*\")[ \t]*&&[ \t]*)?"
                  r"(?:apply_patch|applypatch)[ \t]*<<(?P<q>['\"]?)(?P<d>[A-Za-z_][A-Za-z0-9_]*)(?P=q)[ \t]*", re.ASCII)

try:  # a block exits through SystemExit, which this doesn't catch
    if payload.get("tool_name") == "apply_patch":  # by its headers' paths, never as shell
        check_patch(cmd, base)
        sys.exit(0)
    first, _, rest = cmd.partition("\n")
    m = OPEN.fullmatch(first)  # the two forms Codex itself applies: the whole command, nothing else
    if m and "\0" not in cmd:  # a NUL: bash and Codex may not agree where the text ends
        body = rest.split("\n")
        end = next((i for i, x in enumerate(body) if x == m["d"]), None)  # the FIRST delimiter line
        if end is not None and not any(x.strip() for x in body[end + 1:]) and (
            m["q"] or not re.search(r"[$`\\]", "\n".join(body[:end]))  # unquoted: the shell might expand it
        ):
            text, cdp = "\n".join(body[:end]), m["cd"] or ""
            if len(cdp) > 1 and cdp[0] == cdp[-1] and cdp[0] in "'\"":  # its own pair only: OPEN
                cdp = cdp[1:-1]  # admits no quote in a bare word, so a quote inside is the path's
            if not cdp.startswith("/") and any(  # Codex reads a relative path against exec_command's workdir,
                not p.replace("\t", "").replace("\r", "").startswith("/")  # which the hook is never sent
                for _, p in re.findall(HEADER, text)
            ):
                block("apply_patch run through the shell names a relative path the guard can't place: use absolute"
                      " paths in the *** headers, or cd to an absolute directory first")
            check_patch(text, os.path.join(base, cdp or "."))
            sys.exit(0)
except Exception:
    unreadable()


def data_bodies(cmd):
    """cmd without the body and delimiter lines of its data heredocs (the header's rule); cmd unchanged, so
    every body is read as commands, when a heredoc is code or anything is unsure."""
    if "\0" in cmd or "<<" not in cmd:
        return cmd
    lines, kept, i, data = cmd.split("\n"), [], 0, False
    while i < len(lines):
        line, ops, nxt = lines[i], list(HD_OP.finditer(lines[i])), i + 1
        flat = HD_OP.sub(" << ", line)
        if line.count("<<") != len(ops) or len(ops) > 1 or not PLAIN.fullmatch(flat):
            return cmd  # <<<, E"O"F, two heredocs on a line, or a line bash may split differently
        segs, cur, sep = [], [], ";"
        for t in re.findall(r"<<|>>|&&|\|\||[;&|<>]|[^\s;&|<>]+", flat) + [None]:
            if t is None or t in SEPS:
                segs.append((sep, cur, t))
                sep, cur = t, []
            else:
                cur.append(t)
        for before, seg, after in segs:
            if "<<" not in seg:
                if seg and seg[0] not in NONRUN:
                    return cmd  # a command that could run what a heredoc wrote
                continue
            dash, *names = ops[0].groups()
            delim = next(n for n in names if n)
            end = next((k for k in range(i + 1, len(lines)) if (lines[k].lstrip("\t") if dash else lines[k]) == delim),
                       None)
            shape = " ".join(t if t in ("<<", ">>", "<", ">") else "W" for t in seg[1:])
            if end is None or seg[0] != "cat" or shape not in DATA_SHAPES or after or before not in (";", "&&", "||"):
                return cmd  # code: no delimiter, or not plain cat writing a file at the end of its line
            if names[2] and any("$" in b or "`" in b or b.endswith("\\") for b in lines[i + 1 : end]):
                return cmd  # bare delimiter: bash expands $( ) and backquotes, and joins a \-ended line
            nxt, data = end + 1, True
        kept.append(line)
        i = nxt
    return "\n".join(kept) if data else cmd


# A backslash-newline joins lines (after an odd run of backslashes: \\ is one
# literal backslash); any other newline separates commands (in quotes it
# stays part of the word). Spaced, so "&&;" or ";;" can't form.
try:  # a block exits through SystemExit, which this doesn't catch
    text = re.sub(r"(?<!\\)((?:\\\\)*)\\\n", r"\1", data_bodies(cmd)).replace("\n", " ; ")
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        tokens = list(lex) + [";"]
    except ValueError:  # unbalanced quotes: fall back to plain words
        tokens = text.split() + [";"]
    seg = []
    for t in tokens:
        if t == "(" and seg and seg[-1].endswith("$"):  # $( starts a command
            seg[-1] = seg[-1][:-1]
            check(seg)
            seg = []
        elif t in SEPS:
            check(seg)
            seg = []
        else:
            seg.append(t)
except Exception:
    unreadable()
sys.exit(0)
PY
)
couldnt_run() {
    echo "BLOCKED: the case-data guard couldn't run, so it was blocked to be safe." >&2
    exit 2
}
# Fail closed: only the guard's own verdicts pass through. No script (cat
# failed), no python3, or a Python that can't start all block.
[ -n "$GUARD" ] || couldnt_run
# -I: isolated, so nothing in the cwd (a planted shlex.py) or PYTHON* runs.
python3 -I -c "$GUARD"
rc=$?
case $rc in 0 | 2) exit $rc ;; esac
couldnt_run
