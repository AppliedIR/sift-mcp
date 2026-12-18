---
name: vhir-start-case
description: 'Starting a case or adding evidence: context and depth, opening every layer of the evidence, the inventory and the examiner''s go-ahead, ingest at the depth, then one coverage item per host and artifact. Use at case start, when new evidence arrives, or when resuming a case.'
---

This procedure owns the case start, from the examiner's first request until every host and artifact is examined or shown as not examined. Follow the steps in order. Case state, never memory, says where you are.

## Resume

Before anything else, call `list_todos(status="all")`.
- A "Case depth:" TODO exists: the case was started before. Resume from case state (`list_todos`, `evidence_list`, `case_status`), never from memory.
- A "Case depth:" TODO and an open "Checkpoint: inventory shown" TODO: show the inventory again and wait for the examiner's go-ahead.
- Neither: start at Context and evidence.

## Context and evidence

1. Ask the examiner what triggered the investigation, what they suspect and what they want answered.
2. Call `case_status`. For its host list, follow the Host list section of the vhir-ingest procedure.
3. Call `evidence_list`. Register anything under evidence/ that isn't registered (`evidence_register`), and wait until its hashing finishes.
4. The evidence you see comes from recorded runs (an audit_id): `evidence_list`, and listings made with `run_command`. A listing from a client shell is not part of the inventory.

## Depth

- **standard** (the default): the ingest defaults, then the post-ingest triage.
- **comprehensive**: every tool tier, every event log, the shadow copies on disk images, and an answer for every coverage item. Runs take longer.

Ask "standard or comprehensive?" once, and only when the request doesn't name one. Left to you, it is standard. Record it with `add_todo`, description "Case depth: <depth>", and with `log_reasoning` quoting the examiner's words. A later change is the examiner's, recorded the same way: `update_todo` on the "Case depth:" TODO, plus `log_reasoning`.

## Unpack

Each object is ingested exactly once. One rule per object:
- An archive idx_ingest opens as it stands goes to `idx_ingest` as the archive: a zip, 7z, tar or tgz whose members are triage files, a Velociraptor or KAPE package, or disk images. Don't extract its members first. idx_ingest recognises a Velociraptor collection only when it is given the archive.
- An archive whose members include further archives is the only layer extracted with `run_command`. Peel it one layer at a time, until each remaining archive is one idx_ingest opens as it stands; each of those goes to `idx_ingest` as the archive. An extracted folder that holds no archive is ingested as a folder. A recorded run's output traces to its registered root, so the ingest accepts it.
- The extractor is 7z through `run_command`; plain unzip into a folder is also allowed for a zip. tar is never used for extraction. The extract syntax comes from `get_tool_help`, or from 7z's own help.
- A refused command is shown to the examiner with the refusal. It is never re-spelled or split into parts (a bundled switch, another tool, the shell, one command per call) to get past it.

Before each extraction, list the archive (7z's list command, through `run_command`) and decide from the listing alone:
- Members or headers that are encrypted: the item becomes a row (see Passwords). Nothing is tested or extracted with `run_command`.
- Absolute paths, ".." in a path, links, device names, or an expansion ratio above 100 to 1: the item becomes a row shown to the examiner, and it is not extracted. Archive members are attacker-controlled data.
- **Space:** add up every layer still to be made, plus idx_ingest's temporary copy, and compare the sum with the free space on the case's filesystem and on the one that holds idx_ingest's temporary folder. Too little free space on either stops the step: tell the examiner.
- **Integrity:** `evidence_verify` once, before the first extraction: it rereads and hashes every registered file in full, so it is not run again for each layer. If it answers PENDING with a job_id (a large file still hashing), call it again later, and extract only once it reports a result. Each layer gets the format's own check: the listing's errors for an archive, ewfinfo (through `run_command`) for EWF.

### Passwords

- A tool run through `run_command` can't answer a password prompt: 7z without its password fails. A password for `run_command` could only go on the command line, and the command lands in the case audit.
- A protected archive of one layer: after the examiner's go-ahead, `idx_ingest` takes it with password=. The password stays out of idx_ingest's audit; tell the examiner it stays in this conversation's transcript. It goes in no other call either: not `log_reasoning`, `add_todo`, `update_todo`, `record_finding` or `run_command` (apart from the nested case below, which the examiner accepts), and not the client's own task and plan tools (TaskCreate, TaskUpdate, TodoWrite, update_plan). Where the examiner's words hold it, quote them with "<password>" in its place. Its row reads "contents unknown until extracted". This is the one exception the checkpoint names.
- A protected archive with further layers inside: stop and tell the examiner. Go on only if the examiner accepts the password on 7z's command line after being told that it lands in the case audit. There is no other path.

### Long runs

- In a case, a `run_command` that doesn't finish within the call returns a run to follow: follow it with `get_sift_run`, and never send the command again while it runs.
- The command's own limit defaults to 600 seconds. Give a large extraction a timeout sized to it (run_command's timeout).
- Runs go one at a time. A server restart loses a running run: after a restart, read the case audit for that run before running it again.

### Disk and memory images

- Disk images go to `idx_ingest`, which mounts them itself: E01, Ex01 and split EWF segments, VHD, VHDX, VMDK, dd, raw, img, iso, dmg and sparseimage. Its dry_run scan lists their volumes before the checkpoint. That scan needs passwordless sudo, except for dmg. When its result carries a warning that mounting needs sudo, the image's row is "refused" with that warning, shown at the checkpoint and never "planned". The examiner chooses: passwordless sudo, or the read-only mount the warning describes.
- Don't mount an image through `run_command` by hand (ewfmount, bdemount, ntfs-3g, mount). Raw-image analysis uses tools that read the image directly (the Sleuth Kit), syntax from `get_tool_help`.
- The one exception is `vhir-mount-image`, for a disk `idx_ingest` can't open (BitLocker) or files to read in place. It takes E01, VHDX, VHD and raw images. A KAPE triage VHDX is read only this way: the Sleuth Kit and 7-Zip can't read KAPE's NTFS volume, even converted to raw, so don't convert it. Register the image and its BitLocker recovery key file first (both, or the files under the mount don't trace). Then run it through `run_command` with full paths: the image, a new folder under the case's mnt/ and the key file; its syntax comes from `get_tool_help`. The key only ever goes in a file: never on a command line, in a call or in your notes. Unmount it with its own unmount option when done, and before the examiner runs a backup. If it fails, unmount, then tell the examiner what it said (a missing sudo or FUSE setting is theirs to fix).
- Memory images go to `idx_ingest_memory`.
- Evidence that isn't Windows, or a format with no handler, gets the row "no parser: <reason>", unless idx_ingest's dry_run scan finds artifacts in it.

## Inventory

One row per registered root (`evidence_list`), per unpacked layer (with the audit_id of the run that made it), and per leaf handed to a parser:

| path | kind | host | size | parent | integrity | handler | status |
|------|------|------|------|--------|-----------|---------|--------|

- kind: archive, disk image, volume, memory, event logs, triage package, delimited or log file, or other.
- host: when known.
- integrity: the `evidence_verify` result and the format's own check.
- handler: the planned handler at the depth: idx_ingest as archive, idx_ingest as folder, idx_ingest_memory, idx_ingest_delimited, or "no parser: <reason>".
- status: planned, waiting for a password, not extracted (with the reason), refused (with the message), ingested, or failed (with the error).

For each extracted layer, compare the listing's member count with the regular files found after extraction (a file count made with `run_command`). A mismatch is a row, shown, never dropped.

An item the ingest refuses stays a row with the refusal's message. This procedure never moves, splits, renames or regroups evidence to get past a refusal. The one exception is the Kansa copy the vhir-ingest procedure describes.

## Checkpoint

Call `add_todo` with "Checkpoint: inventory shown, waiting for the examiner's go-ahead" first, then show the inventory in full in the same turn, and stop: the turn ends on the inventory.

ALLOWED before the go-ahead: `case_status`, `evidence_list`, `evidence_register` and waiting on its hashing, `evidence_verify`, archive listing, extraction with `run_command`, space checks, ewfinfo, file counting, any `idx_ingest` or `idx_ingest_memory` call with dry_run true, `suggest_tools`, `get_tool_help`, `add_todo`, `log_reasoning`. Each `run_command` here is list-form, no shell wrapper: never `bash -c` or `sh -c`.

FORBIDDEN before the go-ahead: any parser or analysis tool run, any `idx_ingest` or `idx_ingest_memory` call without dry_run, `idx_search`, `idx_aggregate`, `idx_timeline` and the other queries, reading the content of any evidence file, `record_finding`, `record_timeline_event`, and the client's own shell or file tools on anything under evidence/ (a listing, `file`, a read): listings and checks go through `run_command`, so each has an audit_id.

On the go-ahead: `log_reasoning` quoting the examiner's words (a password replaced by "<password>") with the inventory's audit_ids, then `complete_todo` on the checkpoint TODO. A change the examiner asks for (an item dropped, the depth changed) is recorded the same way before ingest.

No tool enforces this checkpoint, apart from idx_ingest's host confirmation and DRAFT staging: it holds because you follow it.

## Ingest

At the depth, with each parameter passed explicitly:
- standard: `idx_ingest` with its defaults (tiers 1 and 2, and the Plaso artifacts). `idx_ingest_memory` with tier=2.
- comprehensive: `idx_ingest` with full=true and all_logs=true, plus vss=true on disk images, and no include. `idx_ingest_memory` with tier=3. Two plugins stay out of tier 3 on purpose: vadinfo runs only on demand, for a process of interest, through `run_command`; hashdump is not run (it errors on the installed Volatility).
- `idx_ingest_memory`'s own default is tier 1, so the tier is always passed.
- Text evidence (CSV, TSV, log): `idx_ingest_delimited`, as the vhir-ingest procedure describes.
- An ingest run waits for the examiner's host confirmation before it writes: tell the examiner, as the vhir-ingest procedure says. A host named only by hostname= needs its own Confirm in the Hosts tab: Confirm all skips it. Tell the examiner which hosts those are.
- No `idx_*` tools (an install without OpenSearch): skip this step and proceed with file-based analysis. There is no idx_ingest to take an archive, so Unpack extracts every archive layer with `run_command`, under its listing, space and integrity checks. Each row's handler is `run_command` with the SIFT tools, syntax from `get_tool_help`.

## Coverage

After the ingest runs end, read `idx_ingest_status` and `idx_case_summary`. Add one TODO per host and ingested artifact, plus one per inventory row that is registered or unpacked but not indexed, each unpacked archive layer included: "Coverage: <host, or unknown host>: <path> (unpacked)". Such an item closes as "not examined: container, its contents are rows of their own" once each of those rows has its item. The description starts "Coverage: <host>: <artifact>".

Without the `idx_*` tools, add one TODO per host and inventory row instead. Such an item counts as examined when an audit entry for a successful parser or analysis `run_command`, run after the go-ahead, names that row's path. The checkpoint's listing, counting and ewfinfo runs never close an item.

The list comes from what was ingested, not from `suggest_tools`: it resolves only some artifact names and returns nothing for the rest.

An item counts as examined only when an audit entry for a successful search, parser or analysis call on that host's data, made after the go-ahead, names that host and that index or artifact in its parameters. An ingest entry (an `idx_ingest*` call) never closes an item. A failed or skipped artifact in `idx_ingest_status` keeps its item open, with the error. A row whose ingest run failed keeps its item open with the run's error, quoted from the tool's reply or `idx_ingest_status`. An examiner's deferral is added to the error, never written in place of it. An item closes as examined, as "examined, nothing found" with its audit_ids, or as "not examined: <reason>".

## Analysis

- standard: the post-ingest sequence in the vhir-ingest procedure, and the SCOPE, TRIAGE PRIORITIES and RECORD AS YOU GO steps in your instructions. Items left open are shown at close-out.
- comprehensive: every coverage item gets an answer, not only those the triage reaches. Where `suggest_tools` resolves the artifact, its what_it_reveals list is the item's list of questions. Where it doesn't, the vhir-tool-reference procedure picks the tools. Each tool (for Volatility, each plugin) runs at most once per host per item, with its syntax from `get_tool_help`. A failure is noted on the item and not retried.
- Deep analysis beyond the indexed data: `run_command` with the SIFT tools.
- A finding goes through the skeptic and is recorded as it is found.

## Close-out

Before you say analysis is complete, call `list_todos(status="open")`. No "Coverage:" item may stay open without having been shown. Show each open item to the examiner as "not examined", with its reason. Ruling something out stays a checkpoint: the examiner decides. Coverage items left open appear in the report's Open Items.
