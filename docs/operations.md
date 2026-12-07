# Operations

Rat Trap is experimental source alpha. Version 0.3.2 passed 21 native fixture checks, 59 Python checks, six installer locking checks and six isolated installer transaction checks on the development Mac. Its installer and human-authenticated approval flow also passed in a separate disposable installation namespace, with recording off and original logs and keys verified unchanged. This path/identifier rebuild does not establish clean-Mac acceptance for unchanged release artifacts; the production installation was not replaced. See [0.3.2 acceptance results](release-0.3.2.md). The earlier 0.3.0 installation passed live human-authenticated approval, disposable capture/review, restart and native-preview cancellation checks. Recording remains off. Ad-hoc development signatures are not notarization.

## Build and local checks

Build artifacts only:

```sh
scripts/build-macos.sh
```

Run the standalone native protocol/format/authority harness:

```sh
swift run --package-path native RatTrapSecurityTests
```

Inspect platform authentication capability or run the ephemeral authentication prompt:

```sh
native/dist/RatTrapApproval.app/Contents/MacOS/RatTrapApproval --capabilities
native/dist/RatTrapApproval.app/Contents/MacOS/RatTrapApproval --authentication-test
```

The self-test requires a human and uses a temporary Secure Enclave key. It persists no key, changes no permission, and does not start recording. It does not require installation.

## Installation and activation

The root-only installer is `scripts/install-macos-helper.sh --operator-uid UID`. It verifies staged hashes and strict code signatures, installs the root-owned helper/app, enrolls the operator, and asks `RatTrapHelper --provision` to create a fresh v2 log/key and public metadata. Provisioning starts with recording off. The installer writes a LaunchDaemon plist with `Disabled=true`, `RunAtLoad=false`, and `KeepAlive=false`; it does not load or start the helper. The helper's `--serve` mode refuses non-root execution.

For an already provisioned, compatible installation, the manual foreground helper procedure tested on the development Mac is:

```sh
sudo /Library/PrivilegedHelperTools/com.chronodyne.rattrap --serve
```

Leave that Terminal open. Control-C stops the foreground helper. The helper alone does not turn recording on or install hooks. Do not treat a successful build or provisioning as an active recorder. To activate capture deliberately, from a second Terminal:

1. Run `python3 run.py native-status` to inspect helper status.
2. Run `python3 run.py recording-permission --enable` and complete the protected app's human authorization prompt. This changes helper recording permission only; it does not install hooks.
3. Run `python3 run.py install` to install the unprivileged capture service and client hooks/integrations. This command requires both the live helper and authenticated enabled permission.

To turn recording off, use `python3 run.py recording-permission --disable` and complete the approval prompt. This does not remove hooks. The live checks above apply to 0.3.0. The 0.3.2 installer also passed isolated installed acceptance on this Mac with separate paths and identifiers; it was not installed over existing protected state and remains untested as unchanged artifacts on a clean Mac.

## Interrupted enrollment recovery

Enrollment happens before provisioning. If the operator cancels or enrollment exits before the helper receives a provisioning request, the install transaction removes only binaries, app bundle, plist, and directories this attempt created. It refuses to replace any existing installation or protected state.

For a process interruption with a valid root-owned journal, an administrator may run:

```sh
sudo scripts/install-macos-helper.sh --recover-unprovisioned
```

Recovery proceeds only when the journal says provisioning was not attempted and no private store, public config, or helper socket exists. It removes only paths named by that journal and removes directories only when empty. If provisioning was attempted, its outcome is uncertain, or private/public state exists, recovery refuses and preserves all files and evidence for manual inspection. Never delete or replace the private ledger, signing key, `public.json`, or evidence as a recovery step.

## Updates and removal

There is no automatic updater, migration, or uninstaller. The installer refuses to replace existing binaries or provisioned configuration; do not rerun it as an upgrade. Existing user-key history remains at `~/.local/share/agent-audit`; it is not migrated or converted to protected history.

Before any manual update or removal, an administrator must verify whether the exact RatTrap LaunchDaemon is loaded and stop only that service using the machine's approved service procedure. Confirm the helper process is no longer running. Preserve `/Library/Application Support/RatTrap/private` and `/Library/Application Support/RatTrap/public.json` as authoritative state, with a separately protected backup if retention requires one. Remove only the verified RatTrap helper binary, approval app, and plist when the service is stopped. Treat deletion of private state or evidence as a separate, explicit retention decision. No manual update/removal procedure has been tested.

## Evidence-preserving removal procedure

This is a manual administrator procedure, not an automated uninstaller, and was not executed during release testing:

1. While the helper is available, authenticate `python3 run.py recording-permission --disable` and confirm `native-status` reports false. Do not enable recording to remove the app.
2. Inspect the Claude and Codex configuration files and remove only the Rat Trap hook/MCP entries, keeping unrelated entries and configuration backups. Stop the foreground Python test recorder if one exists. If the user LaunchAgent is loaded, unload only `gui/UID/com.chronodyne.rattrap.recorder` with `launchctl bootout`, then remove its exact plist at `~/Library/LaunchAgents/com.chronodyne.rattrap.recorder.plist`. Earlier versions used `com.chronodyne.agent-audit`; inspect and retire that exact legacy job/plist as well if present.
3. Stop the foreground native helper with Control-C. If it was separately loaded as a LaunchDaemon, inspect and unload only `system/com.chronodyne.rattrap` with `sudo launchctl bootout`. Verify no Rat Trap helper is running before removing executables.
4. Preserve `/Library/Application Support/RatTrap/private` and `/Library/Application Support/RatTrap/public.json` intact. Protect any backup with equivalent ownership/access controls; do not place signing keys or raw evidence in Git, a public issue or an unprotected cloud folder. Preserve independently exported checkpoints and any legacy store, queue/quarantine data and per-user approval-key reference as well.
5. Remove only the verified helper executable `/Library/PrivilegedHelperTools/com.chronodyne.rattrap`, app bundle `/Library/Application Support/RatTrap/RatTrapApproval.app`, and plist `/Library/LaunchDaemons/com.chronodyne.rattrap.plist`. Never recursively remove the RatTrap support directory as an uninstall shortcut.

A later reinstall will intentionally refuse the preserved state until an explicit maintenance/migration procedure is reviewed. Rebuilding changes code identity: do not manually bypass the pinned approval-app hash or replace keys to force an update. Automatic upgrades, migration and key rotation are not implemented.

## Name transition

New installs register the MCP server as `rat-trap`. If an older `local-agent-audit` MCP entry exists, preserve a configuration backup, add and check the new entry with the client’s own MCP commands, then remove only the verified old Rat Trap entry. Do not overwrite another checkout or an unrelated server. Likewise retire an old `com.chronodyne.agent-audit` user LaunchAgent before installing the new `com.chronodyne.rattrap.recorder` job. This maintenance does not require recording to be enabled; do not run `install` merely to rename an integration while recording should remain off. `agent_audit` import names, signing identifiers and legacy storage remain compatible as explained in the README.

## Installer serialization and evidence work

Installation and unprovisioned recovery share `/Library/Application Support/.com.chronodyne.rattrap.install.lock`. The installer acquires its exclusive macOS `lockf` lock before shared-state checks and holds its descriptor through rollback and exit. The file remains in place after exit; do not unlink or recreate it, even when idle. Kernel ownership releases automatically on process exit. Lock files must be root-owned, mode 600, singly linked, and have no extended ACL. All ancestors must be root-owned, nonsymlinked, free of extended ACLs, and not group/world writable. An unsafe path fails closed; an overlapping invocation reports busy before mutation.

New events are limited to 128 raw evidence references and 64 MiB of unique evidence before content reads; each blob is at most 16 MiB. References are validated and deduplicated first. Each unique blob is read and hash-verified once per commit and once across history when reopening. This bounds evidence work per new event; it is not a global RPC rate limit. The in-process Swift reader injection is a trusted test seam and is never exposed through the helper protocol.
