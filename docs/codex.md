# Codex on the SIFT workstation

## Opt-out

`vhir setup client --client=codex` installs Codex's managed requirements as
`/etc/codex/requirements.toml`, with root-owned copies of Valhuntir's hooks in
`/etc/codex/vhir-hooks/`. They apply to **every Codex session on this
machine**, whoever starts it and from whatever folder.

With them on, non-forensic use of Codex still works from any folder:

- Codex's own sandbox stays on (`danger-full-access` and the bypass flag are
  refused);
- its shell can't read the signing and approval store (`/var/lib/vhir`), the
  gateway's tokens or the Valhuntir profile;
- each command is recorded in the **active case's** audit file, marked
  `"outside_case": true` with the folder it ran in.

To turn them off (for example on a machine that's also used for other work):

```
sudo mv /etc/codex/requirements.toml /etc/codex/requirements.toml.off
```

This removes every Codex control at once: the sandbox limits above, the
case-data guard and the audit. `vhir setup test`, `vhir setup client` and
`vhir update` then say **CODEX CONTROLS OFF** in a framed warning, and
sift-mcp's run_command and suggest_tools replies carry a line saying Codex's
audit controls aren't installed on this machine. Codex sessions already
running, and the Codex app-server if it runs, keep the old rules until
they're restarted.

To turn them back on, move the file back, or run
`vhir setup client --client=codex` again.

An administrator's own `/etc/codex/requirements.toml` is never changed by
Valhuntir: setup prints the block to merge into it, and reports the Codex
controls as not in effect until it's merged.

## What the managed requirements hold

Valhuntir is tested with Codex 0.158 or later; `vhir setup client` says so in one
line when an older, unreadable or silent `codex` is on PATH, and carries on. The
managed permission profile needs Codex 0.138 or later.

- **The sandbox can't be turned off.** Only the `vhir` permissions profile
  (the default) and `:read-only` are allowed, so a request for full access,
  or a profile's `sandbox_mode`, runs under `vhir`: the workspace, with
  `~/.vhir` read-only. The shell can't change the active case, the hooks, the
  configuration or the venv, even started from `~`.
- **The shell can't read** the signing and approval store, the gateway's
  tokens or the Valhuntir profile. If one of those files is missing, Codex
  can't set up its sandbox and every shell command fails (fails closed).
- **Web search is off.** A hosted tool fires no hook, so nothing would audit
  it.
- **The case-data guard runs before a shell command and before an
  apply_patch.** A patch is checked by the paths its headers name (`*** Add
  File`, `Update File`, `Delete File`, `Move to`), never read as shell.
  Through the shell, only the whole command `apply_patch <<'EOF' ... EOF`
  (after at most one `cd DIR &&`) is checked the same way; other shell forms
  are refused. Codex doesn't send the shell's working directory to hooks, so
  a shell patch names absolute paths in its `***` headers or cds to an
  absolute directory first; any other relative path is refused with that
  advice. A refusal is recorded in the case's audit.
- **Each shell command and apply_patch gets a "requested" audit line before
  it runs**, with no audit_id, as nothing has run yet; one that completes
  gets its completion line too, with the same `tool_use_id`. Requested and
  completed: it ran. Requested and refused: the guard blocked it. Requested
  alone: it never completed (still running, killed, denied or rejected).
  The hook adds about 0.25 s to each call.
- **A permission prompt gets its own "requested" line**, marked
  `"hook_event": "PermissionRequest"`: the examiner was asked. A patch you
  decline shows its requested lines and no completion line.
- **A shell command's completion line records that it ran and its output.**
  Codex doesn't report an exit status, and the line says so:
  `"exit_status": "not given by Codex"`.
- **Each MCP tool call gets an audit line when it completes**, marked
  `"event": "mcp"`, with its `audit_id`, the server (`mcp_server`), the
  tool's full name in `tool` (`mcp__<server>__<tool>`), the sha256 of its
  arguments (`args_sha256`), and its output's sha256 and size
  (`output_hash`, `output_bytes`).
- **The finding-skeptic reads and queries only.** Codex applies no tool list
  from an agent file, so a hook checks each call the skeptic makes: an MCP
  tool off Claude Code's skeptic list (`agents/finding-skeptic/claude.md`),
  apply_patch, the shell, or spawning or messaging another agent is refused.
- **Each prompt gets the forensic-rules reminder** Claude Code's hook prints.

## Sandbox

Codex runs its shell commands in a sandbox built with bubblewrap (`bwrap`)
and unprivileged user namespaces. On a kernel that restricts those
namespaces (`kernel.apparmor_restrict_unprivileged_userns=1`, the default
on Ubuntu 24.04 and later), Codex's sandbox needs two things:

- `/usr/bin/bwrap` (the `bubblewrap` package)
- an AppArmor profile that lets `/usr/bin/bwrap` create user namespaces

Codex uses `/usr/bin/bwrap` when it exists. Otherwise it uses its own
bundled copy, which the profile doesn't cover. Without both, **every shell
command fails**: Codex fails closed rather than run unconfined.

SIFT's installer installs `bubblewrap` when it's missing. When the
restriction is on and its own bwrap test fails, it offers to add the profile
at `/etc/apparmor.d/bwrap` and load it (the default answer is yes). If that
was declined, or writing or loading the profile failed, add the profile as
described below. Setup prints a notice when the restriction is on and
either is missing.

On another client, an administrator adds the same profile. This is the
profile setup-sift.sh writes, without its comment lines:

```
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
```

Save it as `/etc/apparmor.d/bwrap`, then load it with
`sudo apparmor_parser -r /etc/apparmor.d/bwrap`. Other programs keep the
restriction, but any program that runs `/usr/bin/bwrap` gets user
namespaces through it.

## An open-weight model server

Codex can run against a model server on your network instead of OpenAI's
service:

```
vhir setup client --client=codex --provider-url http://SERVER:PORT/v1 --model MODEL
```

- `--provider-url` is the server's `/v1` URL.
- `--model` names a model the server serves. Give it more than once to keep
  several; the first one is used.

Setup writes these into the Valhuntir profile (`model`, `model_provider`
and a `model_providers.valhuntir-local` table) and keeps them. Rerunning
`vhir setup client --client=codex` without the flags, as setup-sift.sh does,
and `vhir update` write the same values again. A flag you give replaces
only its own value. The flags are refused for any other client.

Tables you add after the profile's instructions are kept, but one that redefines
a key the profile sets (such as `[tools]`) stops setup and update from changing
the profile until you move those settings out of it.

Codex speaks only the Responses API (`/v1/responses`). Setup asks the server
for it once and prints a line when the server doesn't serve it; Codex can't
use such a server.

Codex needs each model's context window. Setup takes it from the server's
model listing (`max_model_len`), else from the server's limit error to one
over-long request, and prints it with its source. With neither, setup stops:
give `--model-context-window MODEL=TOKENS` (a value above the server's own is
refused). The windows go in `~/.codex/valhuntir-models.json`, which replaces
Codex's own model list in the Valhuntir profile; a newer Codex may reject it
and not start with the profile. `vhir update` measures them again, except ones
you gave, and keeps the file when it can't.

A server that requires a key isn't supported in this version: setup prints
"requires a key", Valhuntir sets no key, and the window must be given.

With `--remote`, the flags are written into this computer's profile only
and nothing is kept. To change them, rerun setup with the new flags; to
remove the model list, delete `~/.codex/valhuntir-models.json`.

### Measuring the context window

It is the server's maximum model length (vLLM's `--max-model-len`). Or ask
the server as setup does, and read N from `max_model_len=N` in the error:

```
curl -s http://SERVER:PORT/v1/responses -H 'Content-Type: application/json' \
  -d '{"model": "MODEL", "input": "hi", "max_output_tokens": 100000000}'
```
