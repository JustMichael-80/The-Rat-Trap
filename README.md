# The Rat Trap

![Rat Trap banner supplied by the project owner](assets/rat-trap.jpg)

AI coding agents can report a task complete while leaving missing work, weakened tests, or changes you never requested—and reconstructing what happened from a long chat is painful. Rat Trap keeps a local, tamper-evident record of the prompts, tool activity, and code changes its integrations can observe, then lets a fresh reviewer “scan the logs” and resume from the last saved review. It reuses selected MIT-licensed detectors from [NERFAudit](https://github.com/nanogenomic/NERFAudit), adding protected signing, authenticated approvals, and evidence-linked corrective DO NOT rules so recurring failures can become concrete safeguards. Alerts are leads to investigate, not proof of deliberate sabotage.

Rat Trap does not upload or publish evidence by itself. A cloud reviewer may send the evidence its chat client reads to that provider.

The source checkout also includes opt-in privacy artifact triage for Umber Finch, Glistening Summit, Sift and a generic fingerprinting pattern. It produces local findings, optional evidence copies and a manual containment plan. See [privacy artifact triage](#privacy-artifact-triage) below.

**Recording is off by default.** The production recorder uses a root-owned macOS helper. The helper and approval app have been installed and tested on the development Mac with recording disabled. Capture hooks and automatic startup remain disabled.

## Commands

Use `rat-trap` after installing the Python package, or `python3 run.py` from this checkout:

| Command | Result |
| --- | --- |
| `native-status` | Read the protected helper's status. |
| `recording-permission --enable` | Open the protected approval app and authenticate a recording-permission change. Does not install hooks. |
| `recording-permission --disable` | Authenticate a request to disable recording. |
| `install` | After recording is enabled and the protected helper is live, install the unprivileged capture service and client hooks/integrations. |
| `health`, `projects`, `review-status --project ID` | Inspect recorder health, projects, and review progress. |
| `scan --project ID` | Read the next pending review packet. |
| `submit-review FILE.json`, `submit-review-page FILE.json` | Save reviewer findings and page assessments. |
| `approve-constraint --project ID --review-seq N --proposal-index I --approval 'exact approval'` | Request authenticated approval for a proposed rule. |
| `report --project ID` | Generate the local offline report. |
| `checkpoint --out /absolute/path.json` | Export a checkpoint without replacing an existing file. |
| `verify --store PATH --checkpoint PATH` | Verify supported legacy v1 and protected v2 records. |
| `privacy-scan --root PATH --out NEW_DIRECTORY` | Inspect explicitly selected local directories for privacy artifact indicators; write a private report and manual containment plan. |
| `privacy-plan` | Print component-specific containment guidance without changing settings. |

`init` refuses to create a plaintext user-owned signing key. A fresh v2 log and event-signing key are created by the root helper during `--provision`. Existing user-key history is preserved in place; it is not migrated or retroactively protected.

The protected backend is the default. `AGENT_AUDIT_BACKEND=legacy` selects explicit offline or fixture compatibility only. Legacy mode cannot authorize sensitive actions and is not an installation fallback. Old history remains under `~/.local/share/agent-audit`; unprivileged views default to `~/.local/share/rat-trap`.

## Privacy artifact triage

The opt-in offline scanner covers **Umber Finch**, **Glistening Summit**, and **Sift** separately, plus a generic multi-signal fingerprinting candidate. It looks for names, symbols, domains and cookie markers in explicitly selected regular files. Stored artifacts do not establish execution, transmission, malicious intent or provider retention. An unmatched scan does not certify absence.

`privacy-scan` is independent of the protected recorder: it does not require or enable recording, append to its ledger, install hooks, execute collected code, contact external services, or apply repairs. Reports are unsigned local observations. Use `--preserve-matches` to copy matched raw bytes into a new private output directory with SHA-256 hashes. These copies may contain credentials and chat data; keep them out of GitHub. A generated containment plan describes reversible controls and their limits for each component. Remediation is manual in this first version; the Sift hostname filter does not cover the other two components.

### Quick start from the source checkout

Close the affected app if practical and select an existing directory deliberately. For example, on macOS:

```sh
python3 run.py privacy-scan \
  --root "$HOME/Library/Application Support/Claude" \
  --out "$HOME/rat-trap-private-check-001" \
  --preserve-matches
```

Choose a fresh output name outside the checkout and scan roots. Omit `--preserve-matches` for a report-only scan. Keep output private and outside synced/shared locations; raw copies may include credentials or conversations. The scanner never overwrites an existing output directory. Symlinked roots/ancestors are refused; deliberately select a canonical path if necessary.

| Output | Purpose |
| --- | --- |
| `report.json` | Findings, source references, catalog version, limits and coverage gaps. No matched payload excerpts or cookie values; paths and hashes remain private. |
| `containment-plan.json` | Separate guidance for each component, including reversible controls, verification and limitations. Nothing is applied automatically. |
| `MANIFEST.sha256` | Hashes for exported report, plan and optional matched-file copies; unsigned and not an authenticity proof. |
| `evidence/<sha256>.bin` | Matched bytes, only with `--preserve-matches`. This is not a complete forensic image. |

Exit status `0` means traversal completed within the selected scope, `2` means gaps or a stopped scan, and `1` means a command/export failure. Defaults are 16 MiB/file, 256 MiB total, 10,000 file entries/directories and depth 64. Oversize files, symlinks and special files are reported as gaps. The first read/traversal/change error stops scanning without retry; partial output is retained. Packed/encrypted content is not decoded. macOS/Linux POSIX APIs are required; Windows is unsupported.

Validation for this update on December 31, 2026: `python3 -m unittest discover -s tests -v` ran 74 tests: **73 passed, one skipped** because an exported real Swift fixture was unavailable. All 15 new privacy tests passed using synthetic data. This does not establish real-world detection completeness, successful traffic blocking or a newly validated native installation.

See [privacy scanning and evidence-preserving containment](docs/privacy-scanning.md) for source references and verification. This feature is unreleased; existing 0.3.2 helper acceptance claims remain historical. No native helper, signing protocol or production installation change is included.

## Native build and checks

Build and stage the helper and approval app with:

```sh
scripts/build-macos.sh
```

Run the 21 native protocol/security fixture checks with SwiftPM's executable runner (there is no XCTest dependency):

```sh
swift run --package-path native RatTrapSecurityTests
```

All 21 standalone checks have passed on this Mac. They use software P-256 fixtures and do not prove Secure Enclave or human authentication behavior.

These build-only app commands do not require installation:

```sh
native/dist/RatTrapApproval.app/Contents/MacOS/RatTrapApproval --capabilities
native/dist/RatTrapApproval.app/Contents/MacOS/RatTrapApproval --authentication-test
```

The authentication self-test requires a human to complete Touch ID or the account-password prompt. It uses an ephemeral key, persists no key, approves no real operation, and does not start recording. The self-test passed on the development Mac, including successful authorization and signature verification. It does not independently establish that both Touch ID and password fallback were exercised. Development builds use ad-hoc signing unless `CODESIGN_IDENTITY` is set; signing is not notarization.

## Protected authority

The root-owned helper keeps its authoritative v2 ledger and Ed25519 event-signing key at `/Library/Application Support/RatTrap/private`, with public metadata at `/Library/Application Support/RatTrap/public.json`. Python handles unprivileged detection and review views; it does not hold the authoritative signing key. The default unprivileged view/cache directory is `~/.local/share/rat-trap`.

The approval app holds a Secure Enclave P-256 key protected by per-operation `userPresence`. The helper pins the installed app's code-directory hash and checks the peer audit token on live redemption. Each approval binds a nonce, expiry, exact action, and precondition. The only sensitive operations are `approve_constraint` and `set_recording`; there is no key rotation or deletion endpoint, arbitrary signing method, file-read method, or command-execution method.

Native v2 records preserve the exact canonical body bytes as base64 before signing, avoiding cross-language float and Unicode reserialization differences. The verifier supports both v1 legacy records and v2 protected records. The root-owned log/key provide protection from same-account rewrites after installation; same-account callers can still submit untrusted events. Root or administrator compromise is outside this boundary.

The helper listens on `/var/run/com.chronodyne.rattrap.sock`. The Python review interface can read every project; there is no per-project authorization. Do not run the helper from a Python checkout or run Python as root.

The root-only installer, `scripts/install-macos-helper.sh --operator-uid UID`, provisions the approval identity and writes a LaunchDaemon plist with `Disabled=true`, `RunAtLoad=false`, and `KeepAlive=false`. It does not load or start the helper. The helper's `--serve` mode refuses to run as a non-root user. Installation and 16 live acceptance checks passed on the development Mac: protected ownership, denial of signing-key reads and capture attempts, rejection of unauthenticated and duplicate approvals, an authenticated synthetic corrective-rule approval, signature verification, and generation of the corrective file. Recording remained disabled throughout. These checks do not certify other Macs. Subsequent disposable-project checks exercised authenticated temporary recording, exact file snapshots, the standalone scan trigger, separate fresh MCP review clients, recorder restart, review completion, and capture refusal after disabling. Native helper restart preserved the signing identity, sealed head, review checkpoint and approved rules. Recording was restored to off; no global hooks were installed.

## Python capture and review

Claude Code hooks capture prompt, tool, session, transcript, and instruction observations when those host events fire. Direct file-tool edits capture before/after bytes in the working tree, up to 16 MiB. Shell capture covers tracked Git diffs; untracked shell-created files are not snapshotted. Network-side actions, files outside the working directory, unavailable host events, and hidden model context cannot be reconstructed. Transcript bytes establish what was stored, not the transcript's origin or completeness.

NERFAudit's unchanged `guard.py`, `detectors.py`, `covert_detectors.py`, and required `spend.py` are vendored at revision `a22638c6adf003d82d2524cde0e6fc094cd2d854a44341b873e0aab64e62d4e1`; the upstream MIT license is retained. The Python legacy backend uses the established `cryptography` package, licensed under Apache-2.0/BSD. Native signing uses Apple's CryptoKit. The project does not use NERFAudit's temporary ledger, custom Ed25519 arithmetic, public-submission worker, or pandas/NumPy/matplotlib dependencies.

Reviewers can see all projects through the connected review interface. Findings are evidence-linked assessments, not guarantees of actual provider intent or transcript origin. Proposed `DO NOT` rules remain inactive until authenticated approval. Approved rules are saved as derived files and are not automatically injected into coding instructions. No repair is executed automatically.

Run Python tests with `python3 -m unittest discover -s tests -v`. Tests use disposable state; integration tests need permission to bind a local Unix socket. They do not install hooks or start the installed helper.

## Disposable-project validation

The Python regression suite passed 59 checks on the development Mac. Live recording tests found and fixed a protected-store snapshot compatibility issue and disabled-hook queue behavior. Protected hooks now check recording permission before reading payloads and before queuing failed delivery; unavailable permission fails closed. The recorder rejects disabled capture before processing it and leaves pending spool data untouched while disabled.

Fresh-reviewer tests used separate MCP client processes with synthetic assessments. They verify saved progress and read-only evidence access, not the quality of an independent model’s semantic judgment. Native preview cancellation was also tested: no approval or signed-log change was committed. Cancellation at the macOS authentication sheet and both authentication routes remain separate checks.

## Release status and operations

Version 0.3.2 is an experimental source alpha for public review. Its installer and authenticated approval flow passed in a separate installation namespace on the development Mac, with recording kept off and existing logs and keys preserved. Installation of the unchanged release artifacts on a clean Mac remains untested; this is not a fully validated, ready-to-install macOS release. The previous production installation has not been replaced. Ad-hoc signatures do not provide notarization or a verified publisher identity.

See [security and privacy](SECURITY.md), [installation, recovery and evidence-preserving removal](docs/operations.md), and [0.3.2 release notes](docs/release-0.3.2.md). Signed records remain unmodified when malformed historical records are excluded from derived views; diagnostics identify those records, and raw reads remain available. New generic events are validated before signing.

Protected storage defaults to 512 MiB of logical private-file data, 100,000 records and 10,000 evidence files. Normal writes leave 4 MiB and 128 record slots reserved for an authenticated recording-off action, and require at least 64 MiB free disk space. Pending challenges are limited to 32 plus one reused off-only slot, each at most 128 KiB; expired and already-committed unsigned challenge files are pruned on preparation. Signed approval events retain the challenge and signature. Existing signed logs/evidence are never evicted. Legacy stores without explicit limits use these defaults when opened by the new helper.

The unprivileged delayed-delivery queue is separately bounded to 64 MiB and 128 files. A full queue reports a capture gap without overwriting or discarding existing queued evidence. Invalid or unavailable recording permission prevents payload persistence. These are application-level limits, not an operating-system quota on other files a same-account process could create.

## Names and compatibility

The product, Python distribution, primary command and MCP server are **Rat Trap**, `rat-trap`, `rat-trap` and `rat-trap`. The repository is [The Rat Trap](https://github.com/JustMichael-80/The-Rat-Trap). New recorder LaunchAgents use `com.chronodyne.rattrap.recorder` and log under `~/Library/Logs/RatTrap`.

The internal `agent_audit` import package, `AGENT_AUDIT_*` environment variables, legacy `agent-audit` command alias and old evidence locations remain compatibility identifiers. The signed schemas (`agent-audit.event.v1/v2`) and signing-domain bytes (`local-agent-audit/event/v1/v2`) are part of existing verification; changing them would invalidate signatures. They are intentionally preserved. Earlier `local-agent-audit` MCP registrations and legacy recorder LaunchAgents require explicit retirement before switching integrations; recording stays off during that maintenance. No existing store is renamed or erased.
