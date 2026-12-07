# Native macOS authority

The Swift package targets macOS 13 or later and has no external Swift dependencies. Build and stage the helper and approval app with `scripts/build-macos.sh`; artifacts go to `native/dist/`.

The standalone native harness contains 21 protocol/security fixture checks and does not depend on XCTest:

```sh
swift run --package-path native RatTrapSecurityTests
```

All 21 checks passed on this Mac. They use software P-256 keys and do not prove Secure Enclave or human authentication behavior.

Build-only app checks, which do not require installation:

```sh
native/dist/RatTrapApproval.app/Contents/MacOS/RatTrapApproval --capabilities
native/dist/RatTrapApproval.app/Contents/MacOS/RatTrapApproval --authentication-test
```

The authentication self-test opens a human Touch ID or account-password prompt. It uses an ephemeral key, persists no key, and does not approve an operation or start recording. The self-test passed on the development Mac; both authentication routes were not independently tested. Development signing is ad-hoc unless `CODESIGN_IDENTITY` is provided; it is not notarization.

## Installation and state

**Installation and 16 live acceptance checks passed on the development Mac; recording remains off.** The root-only installer is `scripts/install-macos-helper.sh --operator-uid UID`. It installs the root-owned helper and approval app, enrolls the operator, then pipes the enrollment to `RatTrapHelper --provision --operator-uid UID` for a fresh v2 log/key and public metadata. It refuses to replace existing protected state. The helper creates the private store at provisioning time; Python `init` does not create a plaintext user key.

The installer writes a LaunchDaemon plist with `Disabled=true`, `RunAtLoad=false`, and `KeepAlive=false`. It never starts or loads the helper. `RatTrapHelper --serve` requires root. The installed ownership and authenticated approval boundary were tested on the deployed paths. A synthetic rule was approved through the protected app, its signature verified against the pinned public key, and its corrective file generated. Signing-key reads, capture attempts while off, direct unauthenticated approvals, and duplicate approvals were rejected. No capture hooks were installed; automatic startup remains disabled. The helper was started manually for this test. The ad-hoc development signer is not notarized.

- Helper: `/Library/PrivilegedHelperTools/com.chronodyne.rattrap`
- Approval app: `/Library/Application Support/RatTrap/RatTrapApproval.app`
- Root-owned private ledger and Ed25519 event key: `/Library/Application Support/RatTrap/private`
- Root-owned public metadata: `/Library/Application Support/RatTrap/public.json`
- Helper socket: `/var/run/com.chronodyne.rattrap.sock`
- Inert LaunchDaemon plist: `/Library/LaunchDaemons/com.chronodyne.rattrap.plist`
- Default unprivileged views: `~/.local/share/rat-trap`

Old user-key history remains under `~/.local/share/agent-audit`. It is preserved, not migrated or retroactively protected. `AGENT_AUDIT_BACKEND=legacy` is explicit offline/fixture compatibility only and has no sensitive-approval or installation fallback.

## Approval boundary

The operator's approval app stores a Secure Enclave P-256 key protected by per-operation `userPresence`. The helper pins the installed app's code-directory hash and checks its peer audit token for live redemption. Signatures bind the nonce, expiry, exact action, and precondition. The two sensitive operations are `approve_constraint` and `set_recording`. There is no rotate/delete endpoint, arbitrary signing, arbitrary file-read, or command-execution method.

The helper alone owns the authoritative log and event-signing key. V2 records preserve the exact canonical body bytes as base64 for signing, avoiding cross-language float/Unicode reserialization differences; the verifier accepts v1 and v2. Once installed, same-account callers may append untrusted events but cannot rewrite protected authority. Root or administrator compromise is outside scope. The Python review interface can read every project; there is no per-project authorization.

## Recovery and disposable capture

A disposable project exercised authenticated enable/disable, exact before/after evidence reads, separate fresh MCP review clients, saved-page resumption across recorder restart, and post-disable refusal without queuing payloads. Native helper restart preserved its identity, sealed head, completed review progress and existing approvals. Recording was restored to off; no global capture integration was installed. These client fixtures do not assess independent model reasoning. Interactive cancellation is a separate check.

## Release candidate hardening

The 0.3.2 experimental source alpha validates generic payloads and review snapshot hashes before signing. Storage budgets persist in the protected identity; existing identities without a budget use the built-in defaults. Pending files may expire, but sealed log records and evidence are never automatically removed. OFF uses reserved byte/record capacity and a reused pending slot. The reserve cannot compensate for an externally exhausted filesystem or an already-over-limit legacy store; stop the helper and arrange evidence-preserving maintenance in that case.

The new native fixture checks cover malformed payloads, byte/record/evidence limits, deduplication, pending-count caps, challenge expiry cleanup, reserved OFF capacity, and persisted budgets/evidence counts after reopening. These fixture keys are software keys, not proof of a new hardware authorization or a deployed upgrade. See [operations](../docs/operations.md) and [release notes](../docs/release-0.3.2.md).

The 0.3.2 installer and real human-authenticated approval flow passed with a separate installation namespace on the development Mac. Recording stayed off and existing logs and keys matched their baseline after testing. The unchanged release artifacts remain untested on a clean Mac; see the [acceptance results and clean-Mac limitation](../docs/release-0.3.2.md).
