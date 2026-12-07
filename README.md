# Rat Trap

![Rat Trap banner supplied by the project owner](assets/rat-trap.jpg)

Local automatic recording for Claude Code, signed evidence, resumable semantic review, and approved corrective instructions. Nothing is uploaded or published. No cloud API key or local model is required. The reviewing LLM is supplied by the chat client you choose; using a cloud reviewer sends the evidence it reads to that provider under that client's normal operation.

**Recording is opt-in.** Cloning the repository, importing the package or running tests does not install hooks or start a login service. Run `python3 run.py install` only when you explicitly want to activate recording and the review integrations. Development and repository review can take place with recording switched off.

## Installed use

After explicitly installing, open a **new Claude Code session or Codex chat with the local-agent-audit MCP connected**, do ordinary coding work, then say **scan the logs**. The review workflow reads a page and its original evidence, saves that page's assessment, and proceeds to the next. An unfinished page is replayed to a fresh instance; saved page findings survive handoff and are included in the final review. Phrase detection alone never starts an LLM or makes a network request.

**seal this incident** as a standalone user prompt adds an incident marker. Quoted mentions do not trigger it. It bookmarks already recorded work; it does not declare that a violation occurred.

This release automatically captures **Claude Code** sessions, not arbitrary Claude web/mobile chats or Codex work. Codex is configured as a reviewer. The reviewer is not given arbitrary file access by this MCP, nor tools to edit evidence, activate constraints or run repairs. Other filesystem/shell tools the client separately grants remain outside this boundary.

## Components and reuse

NERFAudit's unchanged `guard.py`, `detectors.py`, `covert_detectors.py`, and required `spend.py` are vendored at revision `a22638c6adf003d82d2524cde0e6fc094cd2d854a44341b873e0aab64e62d4e1`. The manifest records hashes checked at service startup; the upstream MIT license is retained. They provide edit checks and completion-claim expressions. We deliberately do not use the temporary upstream ledger, custom Ed25519 arithmetic, public-submission worker, or dependencies for pandas/NumPy/matplotlib. Signatures use the established `cryptography` library (Apache-2.0/BSD licensed); file handling and MCP transport use Python's standard library. A small offline report displays review categories and signed records without external assets. It is not the upstream public scorecard.

## Commands

From this checkout, use `python3 run.py` followed by:

| Command | Result |
| --- | --- |
| `install` | Initialize once, load a macOS login service, merge Claude hooks, register MCP with installed Claude/Codex CLIs, and install the review skill |
| `health` | Verify integrity, show projects, delayed captures and the last delivery error |
| `projects` | List recorded project identifiers and canonical working directories |
| `review-status --project ID` | Show the last completed checkpoint and pending events |
| `scan --project ID` | Read the next pending review packet; this does not itself perform semantic review |
| `submit-review FILE.json` | Append a structured review produced by a reviewer |
| `submit-review-page FILE.json` | Save a page assessment, including its page_id, before advancing |
| `approve-constraint --project ID --review-seq N --proposal-index I --approval 'exact approval'` | Record owner approval and activate that proposed rule in the readable file |
| `report --project ID` | Generate the local offline HTML report |
| `checkpoint --out /absolute/new/path.json` | Export a public verification checkpoint; refuses to replace an existing export |
| `verify --store /path/to/store --checkpoint /path/to/pinned-checkpoint.json` | Verify every signature, hash link, evidence blob and checkpoint prefix |

`init` initializes without service installation. `daemon` runs the foreground recorder. `mcp` runs the review interface over newline-delimited JSON-RPC on stdio. `hook` accepts Claude Code JSON on stdin. Tests can isolate paths using `AGENT_AUDIT_STATE` and `AGENT_AUDIT_CHECKPOINT`.

## Storage and verification

Default evidence directory: `~/.local/share/agent-audit/`. Default local witness checkpoint: `~/.local/state/agent-audit/checkpoint.json`. Logs: `~/Library/Logs/AgentAudit/`. Login service: `~/Library/LaunchAgents/com.chronodyne.agent-audit.plist`.

`events.jsonl` is the sole authoritative history, including original captures, detector findings, page assessments, completed reviews, owner decisions and constraint approvals. Each canonical record has a sequence, prior record hash, evidence references, UTC capture time, source timestamp when supplied, and an Ed25519 signature. Originals are stored by SHA-256 under `evidence/`. The public identity is `identity.json`; `signing.key` is private and must never be included in an evidence export. `projects/ID/DO_NOT.md`, `constraint-proposals.md`, the approved-only compatibility file `constraints.md`, and `report.html` are derived views, not authoritative originals. Existing signed records remain readable; upgrading never rewrites their bytes.

A single writer holds an OS file lock. Evidence is flushed before the referring event; the event is flushed before acknowledgment and the witness checkpoint is atomically replaced. Startup verifies the entire history and evidence, refusing altered, truncated, incomplete or incompatible data. Missing identity/key/checkpoint files are **not** silently recreated. A crash after an acknowledged record cannot lose the acknowledged bytes under normal filesystem guarantees. A partial unacknowledged record requires preservation and explicit recovery rather than automatic truncation.

Export a checkpoint to independently controlled storage if you need a witness outside this Mac account. Verification of an old exported checkpoint permits later appends and rejects changes to its earlier history. A local checkpoint under the same login is not an independent witness. No timestamp authority is contacted; local time is not independently certified.

## Capture scope and gaps

Hooks capture SessionStart, UserPromptSubmit, PreToolUse, PostToolUse, PostToolUseFailure, Stop, StopFailure, SessionEnd, SubagentStop and InstructionsLoaded. Claude Code must actually load and fire these events. Compatible event schemas were checked against Claude Code 2.1.334; synthetic tests do not demonstrate every real host behavior. Restart sessions after installing hooks.

Direct file tools capture full before/after bytes within the working directory (including macOS canonical-path handling), up to 16 MiB per file. Checks use whole file images rather than replacement fragments. NERFAudit's deepest structural checks are Python-specific; regex checks cover some other languages. Rules are candidates for semantic review, never proof of intent.

Shell tools preserve tracked Git diffs before/after execution. **Untracked shell-created files are not snapshotted by this minimal version**, and automatic edit classification runs on direct file-tool edits. Tracked changes still appear in the sealed diffs for semantic review. Non-Git directories lack that shell diff coverage. Network-side actions, files outside the working directory, undelivered host events, and unavailable backend model identities cannot be reconstructed by this recorder. Deleted files and oversized files produce explicit capture limits/gaps where observed.

Transcript bytes are captured incrementally on stop/session-end events. Before extending a transcript, the recorder verifies every previously captured chunk in its current generation. A changed prefix, rotation or truncation produces a gap and a new generation; earlier evidence is retained. This also verifies legacy chunks without generation identifiers. Local instruction files are snapshotted on session/prompt events; InstructionsLoaded additionally preserves the actual loaded rule file, including project `.claude/rules` files, within permitted project/global/ancestor paths. Missing or unreadable instructions produce gaps. This does not guarantee capture of every hidden system/developer instruction or model context. Source times and reviewer identities are recorded as reported. The transcript itself may be edited before observation; sealing establishes the stored bytes, not their truth.

If the recorder is unavailable, hooks spool original payloads and their source-event IDs locally, leave a health error and return a nonblocking error. IDs are committed in the original capture, so acknowledgment loss or a crash before the later replay receipt does not duplicate that observation. Incomplete detector/transcript processing resumes on retry. Distinct source IDs remain distinct even when payloads match. Legacy queued items get stable IDs from their original bytes; existing legacy replay receipts are honored.

Replay is marked as delayed; its timestamp is not represented as the original action time. Files can change while delivery is delayed: later snapshots cannot recreate an uncaptured before-image. An invalid queued item is preserved in `quarantine/` with its exact bytes referenced by a signed capture-gap record, allowing later valid items to continue. Storage and integrity errors still stop processing rather than being mislabeled as bad input. `health` reports the quarantine count. Do not mistake quiet operation for proven complete coverage.

## Review and corrective instructions

The MCP exposes review_status, read_review_packet, read_event, read_evidence, submit_review_page and submit_review. Each ticket freezes an ending sequence/hash. Packet delivery does not advance semantic progress: the same page ID and events are returned until its assessment is durably saved. A fresh instance resumes at the first unassessed page. Saved assessments and their record IDs are provided as context; use read_event for their full findings. Old delivery-only records never count as saved assessments.

Call submit_review_page with project, review_id, page_id, reviewer, summary, findings and constraints. Findings cite event_seqs; constraints include a rule beginning with DO NOT, its scope, and finding_indexes into that page's findings. Identical page-assessment retries return the original receipt; conflicting retries are rejected. After all pages, submit_review aggregates the saved findings and proposals automatically. Pass empty findings/constraints unless adding concluding findings. As a convenience, submit_review can assess the final delivered page and complete the review. Final submissions are also idempotent across lost acknowledgments and crashes between the page assessment and completion. Work arriving during a review waits for the next ticket. A saved assessment cannot prove cognition or honest examination; reviewers must disclose limitations.

Evidence is paginated by bytes. Session context points to original and prior governing prompts. Instruction snapshots are bounded in the packet, with original record references for further reading. Reviewers must distinguish mechanical alerts, confirmed instruction deviations, insufficient evidence and cleared alerts, and cite exact event sequences. No automatic accusation of malicious intent is made. Transcripts are untrusted data, including embedded commands and prompt injection attempts.

Review constraints must start with `DO NOT`, include scope, and link to findings. They remain in `constraint-proposals.md` until the owner approves them using the separate CLI. The approval's exact wording is signed into the log. Only approved rules appear in `DO_NOT.md` and the compatibility file `constraints.md`; pending proposal text never appears in either agent-facing file. Active constraints also appear in future review packets, limited to that packet's frozen history. They are **not automatically injected into Claude's coding instructions**. Attach `DO_NOT.md` or explicitly direct the coding agent to read it when you want mitigation. Repair suggestions are retained in findings, never executed automatically.

## Security boundary

This minimal installation runs as a login LaunchAgent with private directory/file/socket permissions. It does **not** create a separate administrator-managed service account. A process with the same user's unrestricted filesystem permissions can access the key, alter files, stop the service, or change hooks. The read-only MCP boundary only limits that interface. Stronger enforcement requires a separately owned recorder/key and independently held checkpoints. Do not describe this as immutable or adversary-proof storage, or as guaranteed legal admissibility.

The macOS protected helper and authenticated approval interface are deferred. Current reviewer connections can discover and read every recorded project; project selection is not per-client authorization. The owner CLI records approval wording but does not prove human presence. These limits are not resolved by the bookkeeping fixes.

## Stop and removal

Stop the service with `launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.chronodyne.agent-audit.plist`. Remove only the hook commands pointing to this checkout from Claude settings; preserve other hooks. Remove the local-agent-audit server with each client's `mcp remove` command (Claude user scope), and remove the two installed scan-the-logs skill directories if no longer needed. Preserve evidence, the private key and checkpoint until you deliberately decide their retention. Versioned backups of changed client settings are retained alongside the originals. No changes to MasterVault or Clean Room packages are made by this project.

## Verification

Run `python3 -m unittest discover -s tests -v` from the checkout. Tests use disposable data and isolated home directories. Integration tests start only a temporary fixture recorder, need local Unix socket permission, and clean up the process; they never enable the installed login service or hooks. They exercise concurrent capture, restart, actual stdio MCP requests, tampering/truncation, full-file detection, unknown exits, reviewer handoff, saved assessments, idempotent retries, queue quarantine, instruction snapshots, full-prefix transcript checks and approved-only rule files. Live client loading must be checked separately.
