# The Rat Trap 0.3.2 release candidate

Experimental source candidate for owner review. The repository remains private. This update does not install binaries, enable recording, or contact upstream.

## Fixes

- Installation and unprovisioned recovery acquire the same exclusive macOS file lock before checking or mutating shared state. The lock stays held through rollback and process exit. The persistent lock inode is never removed. Unsafe ownership, writable ancestors, symlinks, hardlinks, and extended ACLs are rejected.
- New events accept at most 128 incoming evidence references, deduplicate before content reads, and reject more than 64 MiB of unique evidence before reading content. Each blob remains limited to 16 MiB. Each unique blob is read and hash-verified once per event; reopening a store verifies each distinct blob once across history. Existing signed records are unchanged, and corrupt evidence still prevents reopening.
- The private GitHub repository is now `JustMichael-80/The-Rat-Trap`; the display title is The Rat Trap. CLI, signing schemas, import names, and existing storage identities remain compatible.

## Validation

On the development Mac: 21 native fixture tests, 59 Python tests, six installer locking checks, and six installer transaction checks. Native fixtures use disposable stores and software keys. Python interoperability checks consume a fresh Swift-produced public fixture. The locking tests use the real macOS lock facility and cover overlap, cancellation cleanup, process death, failed exits, persistent inode identity, symlinks, hardlinks, writable parents, and ACLs. Evidence tests count actual content reads, check raw-reference and aggregate-byte limits, and verify restart tamper detection.

The helper and approval app build and pass development signature verification. These are ad-hoc signatures, not notarization. The installed 0.3.0 helper/app have not been replaced. The updated installed enrollment/approval flow still needs acceptance testing on a fresh protected installation before calling this a ready-to-install release. Do not overwrite existing protected state to perform that check.

Recording remains off. No automatic upgrade, key rotation, independent audit, external timestamp attestation, or legal evidentiary guarantee is claimed. See [security](../SECURITY.md) and [operations](operations.md). Selected NERFAudit detector code remains credited with its upstream revision and MIT license; no upstream notification is sent before launch.
