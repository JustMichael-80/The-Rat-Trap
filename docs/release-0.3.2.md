# The Rat Trap 0.3.2 experimental source alpha

Experimental source alpha for public source review. This release does not claim a fully validated, ready-to-install macOS product. Publication does not install binaries, enable recording, or upload captured evidence.

## Fixes

- Installation and unprovisioned recovery acquire the same exclusive macOS file lock before checking or mutating shared state. The lock stays held through rollback and process exit. The persistent lock inode is never removed. Unsafe ownership, writable ancestors, symlinks, hardlinks, and extended ACLs are rejected.
- New events accept at most 128 incoming evidence references, deduplicate before content reads, and reject more than 64 MiB of unique evidence before reading content. Each blob remains limited to 16 MiB. Each unique blob is read and hash-verified once per event; reopening a store verifies each distinct blob once across history. Existing signed records are unchanged, and corrupt evidence still prevents reopening.
- The GitHub repository is now `JustMichael-80/The-Rat-Trap`; the display title is The Rat Trap. CLI, signing schemas, import names, and existing storage identities remain compatible.

## Validation

On the development Mac: 21 native fixture tests, 59 Python tests, six installer locking checks, and six installer transaction checks. Native fixtures use disposable stores and software keys. Python interoperability checks consume a fresh Swift-produced public fixture. The locking tests use the real macOS lock facility and cover overlap, cancellation cleanup, process death, failed exits, persistent inode identity, symlinks, hardlinks, writable parents, and ACLs. Evidence tests count actual content reads, check raw-reference and aggregate-byte limits, and verify restart tamper detection.

The helper and approval app build and pass development signature verification. These are ad-hoc signatures, not notarization.

## Installed acceptance results

The 0.3.2 installation flow passed on the development Mac using a separate, disposable installation namespace. The acceptance build changed only installation paths, service/bundle identifiers, socket location, and approval-key location; production paths and keys were preserved. The test exercised real administrator-owned installation and human-authenticated Secure Enclave enrollment/approval, rather than substituting software approval keys.

- Canceled enrollment rolled back the new installation artifacts.
- Successful enrollment provisioned a fresh sealed store with recording off; reinstalling over that state was refused.
- The LaunchDaemon remained unloaded and disabled. Evidence ingestion and capture while off, unauthenticated permission changes, arbitrary file access, and an unprivileged signing-key read were rejected.
- Signed history verified, an authenticated OFF action succeeded while remaining off, and helper restart preserved the identity and checkpoint.
- Two administrator-run post-test comparisons matched the baseline hashes, ownership, and permissions of the existing production private store, public configuration, and operator approval-key representation. The harness exited successfully. Both helpers were stopped afterward.

## Clean-Mac limitation

This was an isolated path/identifier rebuild on the existing development Mac, not installation of the unchanged release artifacts on a clean Mac or clean macOS environment. That clean-environment acceptance test remains outstanding before claiming a fully validated, ready-to-install macOS release. It does not block publication of this experimental source alpha. The existing 0.3.0 production helper/app were not replaced. Preserve existing protected state; do not overwrite it to perform acceptance testing.

Recording remains off. No automatic upgrade, key rotation, independent audit, external timestamp attestation, or legal evidentiary guarantee is claimed. See [security](../SECURITY.md) and [operations](operations.md). Selected NERFAudit detector code remains credited with its upstream revision and MIT license. Upstream notification is separate from publishing this source alpha.
