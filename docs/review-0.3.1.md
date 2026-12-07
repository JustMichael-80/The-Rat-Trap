# Rat Trap 0.3.1 private release review

Historical review: the two blockers below are addressed in [0.3.2](release-0.3.2.md). This record preserves the original findings; installed-path acceptance remains pending.

Status: hold publication. Recording remains off. This review started from commit `0bb83fe628ddb6632529c776777bc3d018982d77`; visible-name and README changes are reviewed separately below. The installed helper was not replaced or activated.

## Event validation and historical views

The native harness rejects malformed generic payloads before signing, and the historical-view tests preserve raw signed bytes while excluding malformed records from progress and corrective instructions. Review-prefix and approved-proposal checks pass. The current Python regression suite has 59 passing checks, including two name-transition checks; the native suite has 18 passing checks on the development Mac. These results are not proof that every adversarial payload is covered.

One nonblocking consistency gap remains: historical `detector_finding` data has no dedicated structural branch, so an empty legacy detector payload can appear as raw review data although the new native validator rejects that shape. It does not acquire approval authority, but parity would improve diagnostics.

## Interrupted installation

All six isolated transaction tests pass, including canceled enrollment, empty/file-only rollback, existing artifacts and uncertain/provisioned state preservation. Under one invocation, the original cancellation failure is addressed.

**Release blocker: concurrent installation/recovery is not serialized.** The installer checks for absent markers/artifacts before writing the shared journal and installed paths. Two root invocations can pass those checks together. Pathname-based rollback by one invocation can then remove artifacts or the journal used by the other. A root-free replay with two transaction contexts reproduces shared-artifact removal; no system installation or evidence was touched.

Acquire one exclusive root-owned lock before any install/recovery marker checks, and hold it through success or rollback. Add an overlapping-invocation regression test. Relevant code: `scripts/install-macos-helper.sh` marker checks and journal/copy sequence, and `scripts/install-transaction.sh` rollback.

## Storage and request work

Byte, record, evidence-file and pending-challenge budgets pass the native tests, including quota persistence through macOS path aliases and reserved recording-off capacity. The delayed-delivery queue tests also pass. Stored-data growth is bounded as intended.

**Release blocker: duplicate evidence verification amplifies work.** `Ledger.commit` reads and hashes every submitted evidence reference before the body is deduplicated for storage. The request-size limit still permits many copies of the same valid hash, potentially rereading a large blob repeatedly and monopolizing the sequential helper. This path is available to an allowed local caller even while recording is off, through review events referencing already stored evidence. This finding is from code ordering; no large I/O stress test was run.

Cap the incoming reference count before I/O, deduplicate early, and verify each unique blob once. Test both the rejection bound and duplicate behavior. Relevant code: `native/Sources/RatTrapCore/Ledger.swift` evidence verification and body construction.

## Names and introduction

The distribution/primary CLI/MCP names now use `rat-trap`, new recorder labels use `com.chronodyne.rattrap.recorder`, and status messages/generated instructions use Rat Trap. Name-transition preflight preserves unrelated or custom client configuration. Old import paths, environment variables, storage and signing-format identifiers remain documented compatibility names; sealed identifiers must not be rewritten merely for branding.

The README introduction describes incomplete/unrequested coding work and reconstructing long sessions, credits selected MIT-licensed NERFAudit detectors, and distinguishes observable evidence from intent. Upstream is https://github.com/nanogenomic/NERFAudit; the vendored revision and license remain recorded in the repository. The private repository was renamed to `rat-trap`; GitHub confirmed the new name and private visibility.

## Validation still needed

The updated 0.3.1 privileged installation/enrollment flow has not been exercised on a fresh protected installation. Earlier live human-authenticated and recording/review/restart checks applied to 0.3.0. Before a ready-to-install release, fix the two blockers and exercise the updated installed flow with recording disabled except for a separately authorized disposable capture test. No notarization or independent security certification is claimed.
