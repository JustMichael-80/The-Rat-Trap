# Security and privacy

Rat Trap is experimental source alpha software, not a security certification or a guarantee that a captured transcript is complete or authentic. The earlier 0.3.0 helper was installed and exercised on the development Mac with human authorization, disposable capture, review resumption, native restart and preview cancellation. The 0.3.2 installer and human-authenticated approval flow passed in an isolated path/identifier build on that Mac; existing logs and keys were verified unchanged. The unchanged release artifacts have not been tested on a clean Mac, and have not replaced the production installation. See [acceptance results and limitations](docs/release-0.3.2.md). Recording remains off. Development signing is ad-hoc and not notarized.

## Data and boundaries

Raw evidence can contain prompts, transcripts, source code, paths, tool input, credentials, and other sensitive material. Protect local stores and backups accordingly. Do not attach raw evidence, keys, or unredacted logs to public issues. A cloud reviewer may receive the evidence its chat client reads.

When deployed, the root-owned helper holds the authoritative event key and v2 log. Sensitive actions use the installed approval app, a pinned code-directory hash, the peer audit token, and per-operation Secure Enclave user-presence signatures bound to the challenge and current preconditions. The 21 native fixture checks use software keys; passing them does not establish Secure Enclave behavior or prove a human completed authentication. The 59 Python checks cover capture/review logic, historical validation and queue behavior, including verification of a real Swift-produced fixture. Six installer locking checks and six isolated installer transaction checks exercise failure cleanup without modifying system paths. These are not certification of a deployed 0.3.2 installation.

The intended boundary protects the authoritative log against same-account rewrites after installation. Same-account callers may still append untrusted events. Root or administrator compromise is outside scope. Review access currently spans all projects; there is no per-project authorization. A locally captured timestamp is not an external timestamp proof. Rat Trap cannot guarantee actual provider intent, hidden model context, transcript origin, or complete host-event delivery.

Raw event and evidence records are not evicted to satisfy storage limits. Preserve the protected private store when updating or removing binaries. Existing user-key history remains in its original location and is not retroactively protected or migrated.

## Offline privacy scanning

The explicit `privacy-scan` command reads only operator-selected directories. It is a separate, unprivileged triage/export operation, not protected recording and not an alternate native ingestion endpoint. It has no network client and makes no system configuration changes. Findings and their SHA-256 manifest are unsigned local observations, not sealed ledger events or proof that a component ran. No native authorization or signing protocol changes accompany this feature.

Reports omit matched payload excerpts and cookie values, but retain private source paths and content hashes. Optional matched-file copies can contain credentials and conversations. Never commit these exports or attach them to public issues. The output is a new mode-700 directory containing mode-600 files; these modes do not establish protection against the same account, existing inherited ACLs, administrator access, or backup/sync software. Preserve full profiles separately when forensic completeness matters. The scanner reads source files without intentionally writing them; filesystem access times may change. It does not decode compressed/encrypted caches, query live cookie databases, inspect memory, capture traffic or guarantee an atomic filesystem snapshot.

Symlink roots/ancestors are rejected; symlink entries and special files are skipped and reported as coverage gaps. File reads use directory-relative descriptors, `O_NOFOLLOW`, regular-file checks and before/after metadata checks. Limits bound payload reads and traversal; first read/traversal/change errors stop the scan without retry. Previously written evidence is retained. Changes by a hostile same-account process and metadata restoration can defeat change detection. A failed export may leave partial output; preserve it and investigate rather than overwriting it.

The containment plan is advisory and manual. It never injects fake telemetry, disables security checks, deletes caches, changes host settings, or claims comprehensive egress control. Browser rules and Claude Code opt-outs have separate scopes. Verify controls independently before calling a component contained.

## Reporting a security concern

No dedicated security email or reporting contact is configured for this source alpha release. Do not publish exploit details or sensitive evidence. If the repository host offers private vulnerability reporting, use that channel; otherwise contact the maintainers privately through an already established channel. Do not include credentials, private keys, or raw user evidence in a report unless a maintainer has arranged a secure transfer.

## Storage and historical data

The native store has a 512 MiB logical-data ceiling, 100,000-record ceiling and 10,000-evidence-file ceiling. Normal writes reserve 4 MiB and 128 records for an authenticated OFF action and require 64 MiB free filesystem space. Pending approvals are capped at 32 normal slots plus one reused OFF slot; challenges are at most 128 KiB and expire after 120 seconds. Expired or already-committed unsigned pending files may be removed; a committed approval's challenge and signature remain in its sealed event. Application budgets do not impose an OS quota on arbitrary files created by the operator, and reserves cannot guarantee writes on a disk filled externally or an already-over-limit legacy store.

New generic events are structurally validated before signing. Invalid historical records are excluded from derived progress and corrective files, with bounded diagnostics; original signed events/evidence remain readable and unmodified. This establishes structural safety, not the truth of a caller's claims. Delayed delivery has a separate 64 MiB/128-file cap and never evicts existing queued evidence. An unavailable recording permission fails closed instead of saving a new payload.

Native preview cancellation was exercised successfully. Cancellation within the macOS authentication sheet and independent tests of both Touch ID and password fallback remain distinct from the successful authorization test. No independent security audit is claimed.

Recording-off gates new native ingestion; it is not data erasure. Previously captured evidence, existing queues, and in-flight data still require explicit retention and privacy handling.

## Installer serialization and evidence work

Installation and unprovisioned recovery share `/Library/Application Support/.com.chronodyne.rattrap.install.lock`. The installer acquires its exclusive macOS `lockf` lock before shared-state checks and holds its descriptor through rollback and exit. The file remains in place after exit; do not unlink or recreate it, even when idle. Kernel ownership releases automatically on process exit. Lock files must be root-owned, mode 600, singly linked, and have no extended ACL. All ancestors must be root-owned, nonsymlinked, free of extended ACLs, and not group/world writable. An unsafe path fails closed; an overlapping invocation reports busy before mutation.

New events are limited to 128 raw evidence references and 64 MiB of unique evidence before content reads; each blob is at most 16 MiB. References are validated and deduplicated first. Each unique blob is read and hash-verified once per commit and once across history when reopening. This bounds evidence work per new event; it is not a global RPC rate limit. The in-process Swift reader injection is a trusted test seam and is never exposed through the helper protocol.
