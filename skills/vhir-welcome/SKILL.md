---
name: vhir-welcome
description: 'Post-install verification and onboarding for Valhuntir: checks the gateway, backends, tools, knowledge base, report profiles and this client''s controls, then explains how to work and how to start a case. Use right after installing, or when asked to verify the installation.'
---

# Post-Install Verification and Onboarding

Follow these phases in order. Report results as you go. Stop on failure.

---

## Phase 1: Your Arsenal

### Step 1: Backend Inventory

When this session is Codex, skip the rest of this step and do this
instead. Don't run `vhir setup test`: Codex's shell has no network,
and a remote Codex client has no vhir CLI. Make one MCP call for each
backend this session has:
- case-mcp `case_status`
- forensic-mcp `get_investigation_framework`
- opensearch-mcp `idx_status`
- sift-mcp, forensic-rag, windows-triage and report-mcp: the calls in
  Steps 2-4
- threatintel-mcp `get_health` and remnux-mcp `check_tools`, only when
  this session has their tools

M is the number of backends this session has; a backend that isn't
configured has no tools here and doesn't count. N is how many
answered. Name each backend whose call fails, and go on with the
others. Stop with "Gateway not reachable" only when every call fails.
The summary says "Backends: N of M answered".

Run `vhir setup test` via Bash. If `vhir` is not in PATH (common on
fresh installs before shell restart), use `~/.vhir/venv/bin/vhir`
instead. Do NOT warn about PATH — the installer already told the user
to restart their shell.

It hits the gateway `/health` endpoint and returns per-backend status
with tool counts. Report the results. A backend it shows as still
starting is in the gateway's own start: report it as starting, not as
a failure.

If the gateway is not responding, stop immediately:
"Gateway not reachable. Check: `vhir service status`"

### Step 2: Forensic Capabilities

Call `list_available_tools` on sift-mcp. Do NOT display the raw tool list.
Summarize as a single line with count and categories:

```
Forensic tools:   N available (memory, filesystem, registry, timeline, network, imaging)
```

Only mention tools that are MISSING from expected categories. Do not
list individual tools unless they are absent. Do NOT show install
commands for missing tools — missing tools are a SIFT distribution
issue, not a Valhuntir problem.

SrumECmd, the Zimmerman tool that only runs on Windows, is not
expected on Linux. Do not flag it as missing. If the examiner needs
SRUM parsing, mention WinTools MCP as the solution.

### Step 3: Knowledge and Baselines

Call `get_knowledge_stats` on forensic-rag and `get_health` on windows-triage:
```
Knowledge base:   N records across M sources
Triage baselines: known_good.db (X entries), context.db (Y entries)
```

### Step 4: Report Profiles

Call `list_profiles` on report-mcp. List profiles with descriptions
as returned by the tool.

---

## Phase 2: How to Work

### Step 5: The Interaction Model

Explain:
```
Valhuntir is conversation driven. Ask the AI to do anything:
- "Create a case called incident-001"
- "Register this evidence file"
- "Run volatility on this memory dump"
- "What artifacts indicate credential dumping?"
- "Generate an executive report"

The AI handles almost everything through MCP tools. No need to
memorize lots of commands or tool names.

The only CLI-only operations:
  vhir approve            Approve findings (signed with your key; your passphrase unlocks it)
  vhir reject             Reject findings with reason (signed the same way)
  vhir exec               Run forensic command with TTY confirmation
  vhir config --setup-password Set your passphrase and signing key
  vhir config --reset-password Change your passphrase

These are for YOU at the terminal: your passphrase is read from it.
Claude Code: its settings deny it vhir approve and vhir reject.
Codex: requirements.toml's deny_read keeps it from the signing key.
```

Do NOT add PATH warnings, export suggestions, or notes about `vhir`
not being in PATH. The installer already handles PATH messaging.

### Step 6: The Finding Workflow

Explain the approval workflow:
```
How findings work:
1. The AI discovers evidence and presents it to you
2. You discuss and refine the interpretation
3. The AI calls record_finding() — staged as DRAFT
4. Open the Examiner Portal to review: `vhir portal` or http://localhost:4508/portal/
5. Approve, edit, or reject findings from the portal
6. Sign: `vhir approve --review` or the portal's Commit (your passphrase)
   - Lists every decision first, then signs exactly those
   - Each decision is a signed line in the case's ledger
   - Status: DRAFT → APPROVED

The AI proposes, the human validates. No finding is final
until you sign it.
```

### Step 7: Getting Started

Explain case creation and the sandbox model:
```
To begin your first investigation:

1. Create a case — ask the AI: "Create a case called incident-001"
2. Exit this session
3. cd into the case directory: cd cases/incident-001
4. Start your client again there:
Claude Code: /exit or Ctrl+C, then claude. claude --continue resumes
your most recent session; claude --resume lets you pick one.
Codex: codex -p valhuntir. codex resume lets you pick a past session.

*** IMPORTANT: Always start your client from within the case    ***
*** directory. The sandbox restricts all commands to this        ***
*** directory tree. Launching from elsewhere bypasses case       ***
*** isolation and forensic controls.                            ***

5. You do not need to run /welcome again.

Place evidence in the evidence/ subdirectory before starting.
```

---

## Phase 3: Infrastructure Confirmation

### Claude Code

#### Step 8: Sandbox Test

Run via Bash:
```bash
bwrap --ro-bind / / --unshare-net -- /bin/true
```
- Exit code 0: sandbox functional
- If fails: this is common on fresh installs (AppArmor may need a
  reboot). Do NOT display a warning. Do NOT create a separate section
  about sandbox fixes. Do NOT suggest AppArmor commands or action
  items. Just note "Sandbox: needs reboot" in the summary block.
  The installer already informed the user.

#### Step 9: Controls Summary

Read settings.json (both `~/.claude/settings.json` and project
`.claude/settings.json`). Verify:
- **Deny rules** present (report actual count found)
- **Sandbox denyWrite** paths present (gateway.yaml, config.yaml, etc.)
- **Audit hook** present
- **Prompt hook** present

If no case is active, note that the audit hook activates once a
case is created. This is informational, not a failure.

#### Step 10: Config Conflicts

Don't read `~/.claude.json`: the settings deny it by design. `vhir setup
client` removes `mcpServers` entries there that duplicate gateway backends
and lists them ("removed (duplicates)"); if tools load twice, suggest it.

### Codex

When this session is Codex, check these instead of the Claude Code steps
above, and show them in place of its control lines in the summary.

#### Step 8c: Profile and launch folder

- `~/.codex/valhuntir.config.toml` exists, and this session has the
  Valhuntir MCP servers (it was started with `codex -p valhuntir`).
  If not: "Start Codex with `codex -p valhuntir`."
- The working directory is a case folder (it holds `CASE.yaml`). If not:
  "Start Codex in the case folder: `cd <case folder> && codex -p valhuntir`."

#### Step 9c: Managed controls

- `/etc/codex/requirements.toml` exists and its first line is
  `# managed-by: valhuntir`, and `/etc/codex/vhir-hooks/` holds the hooks.
  Report "Codex controls: OK".
- If `/etc/codex/requirements.toml` is missing and
  `/etc/codex/requirements.toml.off` exists, report "CODEX CONTROLS OFF".
  The examiner chose it; do not suggest turning them back on.
- Otherwise, if the file is missing or doesn't carry that line, report "Codex
  controls: NOT in effect" and the command `vhir setup client
  --client=codex`.

#### Step 10c: Sandbox

Run `test -r /var/lib/vhir/passwords` via the shell. It must fail
(the managed `deny_read`): report "deny_read: OK". If it succeeds,
report "deny_read: NOT in effect".

### Step 11: REMnux Integration

Check whether this session has remnux-mcp tools, as in Step 1.
- If it does: call `check_tools` on remnux-mcp. Only a call reaches
  the REMnux system; an error means REMnux is set up but not
  answering: name the error as in Step 1, and tell the user that
  the examiner starts the REMnux VM on its host; the
  vhir-malware-escalation skill says what follows a failed call.
- If not: REMnux isn't set up for this client, or its connection
  dropped. Tell the user both: if the session's /mcp panel lists
  remnux-mcp, it's set up but not answering (as above); if not,
  REMnux (200+ malware analysis tools) is optional and is added when
  setting up the client: the setup-client section of the CLI
  reference has the REMnux endpoint.

---

## Phase 4: Summary

### Step 12: Status Block

Produce:
```
Valhuntir Full — Installation Verified
===================================
Gateway:          OK (X tools, Y backends)
  forensic-mcp:   OK    case-mcp:       OK
  sift-mcp:       OK    report-mcp:     OK
  forensic-rag:   OK (N records)
  windows-triage: OK (databases loaded)
  threatintel-mcp: [OK/NOT CONFIGURED]

Forensic tools:   N available (memory, filesystem, registry, ...)
Knowledge base:   N records across M sources

Controls:
  Sandbox:        [OK/needs reboot]
  Deny rules:     OK (N)
  Audit hook:     OK
  Sandbox denyWrite: OK (N paths)

To start: ask the AI to create a case, then exit, cd into the
case directory, and restart your client there.
```

Under Codex, the Gateway lines are "Backends: N of M answered", then
each backend with OK or the failure its call returned. The Controls
lines are Step 9c's and Step 10c's results:
```
Controls:
  Codex controls: [OK/CODEX CONTROLS OFF/NOT in effect]
  Sandbox:        deny_read [OK/NOT in effect]
```
Codex has no Step 8, so its summary never says "needs reboot".

The summary block above is the COMPLETE output for Phase 4. Do NOT
add Action Items, PATH instructions, sandbox fix commands, or any
other sections after the summary.
