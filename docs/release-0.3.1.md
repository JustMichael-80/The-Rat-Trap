# Rat Trap 0.3.1 release candidate

This is an experimental source candidate. Publication remains subject to owner review. No binary update, recording activation, or public release is performed by building this version.

## Changes

- The root helper rejects malformed event payloads and incorrect review snapshot hashes before signing. Signed historical bytes are preserved; derived review views exclude invalid records with bounded, explicit diagnostics. Raw event and evidence reads remain available.
- Installation captures and validates enrollment before provisioning. Cancellation before provisioning rolls back only newly created installation artifacts. A journal supports recovery of an interrupted, unprovisioned attempt. Once provisioning is attempted or protected state exists, cleanup preserves state for manual inspection.
- Protected logs, evidence, pending challenges and delayed delivery have bounded growth. Authenticated OFF has reserved capacity. No automatic retention policy removes signed evidence.
- Security and operations guidance explains privacy, threat boundaries, recovery, and evidence-preserving removal.

## Validation and limits

The updated code is tested on the development Mac using disposable fixtures. Tests cover schema rejection, safe historical rendering, queue limits, quota exhaustion, OFF reserves, durable budgets, challenge pruning, and isolated installer cancellation/recovery. Earlier live tests covered authenticated approvals, disposable hook delivery, fresh MCP clients, native helper restart, and native preview cancellation. These earlier live tests do not replace installed-path testing of the updated binaries.

The installed helper is not automatically upgraded. The installer intentionally refuses to replace a provisioned installation. See the operations guide before any maintenance; preserve keys, identity, sealed history, evidence and independent checkpoints. Automatic upgrades/key rotation are not implemented. Do not bypass signature pinning to force an update.

Builds are ad-hoc signed unless a signing identity is supplied. No notarization, independent security audit, cross-Mac certification, external timestamp attestation, legal evidentiary guarantee, or independent-model semantic-quality validation is claimed. Detector alerts and reviewer findings do not establish intent or transcript authenticity.
