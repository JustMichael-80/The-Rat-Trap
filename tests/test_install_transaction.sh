#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$ROOT/scripts/install-transaction.sh"
FIXTURE="$(mktemp -d "${TMPDIR:-/tmp}/rat-trap-install-transaction.XXXXXXXX")"
trap 'rm -rf "$FIXTURE"' EXIT

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

expect_absent() {
    [[ ! -e "$1" && ! -L "$1" ]] || fail "expected path to be absent: $1"
}

expect_file_text() {
    [[ -f "$1" ]] || fail "expected preserved file: $1"
    [[ "$(cat "$1")" == "$2" ]] || fail "contents changed: $1"
}

# Empty and file-only transactions exercise Bash 3.2 with nounset enabled.
rattrap_transaction_begin
empty_root="$FIXTURE/empty"
mkdir -p "$empty_root"
if ! rattrap_transaction_rollback_unprovisioned "$empty_root/private" "$empty_root/public.json"; then
    fail "empty transaction rollback failed"
fi
printf '%s\n' "PASS empty transaction rollback"

rattrap_transaction_begin
file_only_root="$FIXTURE/file-only"
mkdir -p "$file_only_root"
printf 'temporary\n' > "$file_only_root/staged"
rattrap_transaction_track_file "$file_only_root/staged"
if ! rattrap_transaction_rollback_unprovisioned "$file_only_root/private" "$file_only_root/public.json"; then
    fail "file-only transaction rollback failed"
fi
expect_absent "$file_only_root/staged"
printf '%s\n' "PASS file-only transaction rollback"

# Simulated canceled enrollment: all recorded install artifacts are rolled back.
rattrap_transaction_begin
cancel_root="$FIXTURE/cancel"
mkdir -p "$cancel_root/support" "$cancel_root/helper-tools" "$cancel_root/launch-daemons"
rattrap_transaction_track_directory "$cancel_root/support"
rattrap_transaction_track_directory "$cancel_root/helper-tools"
rattrap_transaction_track_directory "$cancel_root/launch-daemons"
printf 'helper\n' > "$cancel_root/helper-tools/rattrap"
rattrap_transaction_track_file "$cancel_root/helper-tools/rattrap"
mkdir "$cancel_root/support/Approval.app"
printf 'approval\n' > "$cancel_root/support/Approval.app/executable"
rattrap_transaction_track_tree "$cancel_root/support/Approval.app"
printf 'plist\n' > "$cancel_root/launch-daemons/rattrap.plist"
rattrap_transaction_track_file "$cancel_root/launch-daemons/rattrap.plist"
if ! rattrap_transaction_rollback_unprovisioned "$cancel_root/support/private" "$cancel_root/support/public.json"; then
    fail "canceled enrollment did not roll back its transaction"
fi
expect_absent "$cancel_root/helper-tools/rattrap"
expect_absent "$cancel_root/support/Approval.app"
expect_absent "$cancel_root/launch-daemons/rattrap.plist"
expect_absent "$cancel_root/support"
expect_absent "$cancel_root/helper-tools"
expect_absent "$cancel_root/launch-daemons"
printf '%s\n' "PASS canceled enrollment rollback"

# Existing artifacts are refused without being rewritten or removed.
rattrap_transaction_begin
existing_root="$FIXTURE/existing"
mkdir -p "$existing_root"
printf 'original helper\n' > "$existing_root/helper"
if rattrap_transaction_refuse_existing "$existing_root/helper"; then
    fail "preexisting helper was not refused"
fi
expect_file_text "$existing_root/helper" "original helper"
printf '%s\n' "PASS preexisting artifact preserved"

# Any provisioning attempt has an uncertain outcome, even before its config appears.
rattrap_transaction_begin
uncertain_root="$FIXTURE/uncertain"
mkdir -p "$uncertain_root/tools"
printf 'helper\n' > "$uncertain_root/tools/rattrap"
rattrap_transaction_track_file "$uncertain_root/tools/rattrap"
if rattrap_transaction_rollback_unprovisioned "$uncertain_root/private" "$uncertain_root/public.json" 1; then
    fail "transaction rolled back after provisioning was attempted"
else
    status=$?
    [[ "$status" -eq 2 ]] || fail "unexpected provisioning-attempt rollback result: $status"
fi
expect_file_text "$uncertain_root/tools/rattrap" "helper"
printf '%s\n' "PASS uncertain provisioning preserved"

# A provisioning partial commit protects the ledger/evidence and prevents any rollback.
rattrap_transaction_begin
partial_root="$FIXTURE/partial"
mkdir -p "$partial_root/support/private/evidence" "$partial_root/tools" "$partial_root/launch-daemons"
printf 'original evidence bytes\n' > "$partial_root/support/private/evidence/original"
printf 'helper\n' > "$partial_root/tools/rattrap"
rattrap_transaction_track_file "$partial_root/tools/rattrap"
mkdir "$partial_root/support/Approval.app"
printf 'approval\n' > "$partial_root/support/Approval.app/executable"
rattrap_transaction_track_tree "$partial_root/support/Approval.app"
printf 'plist\n' > "$partial_root/launch-daemons/rattrap.plist"
rattrap_transaction_track_file "$partial_root/launch-daemons/rattrap.plist"
if rattrap_transaction_rollback_unprovisioned "$partial_root/support/private" "$partial_root/support/public.json"; then
    fail "transaction rolled back after protected state existed"
else
    status=$?
    [[ "$status" -eq 2 ]] || fail "unexpected protected-state rollback result: $status"
fi
expect_file_text "$partial_root/support/private/evidence/original" "original evidence bytes"
expect_file_text "$partial_root/tools/rattrap" "helper"
expect_file_text "$partial_root/support/Approval.app/executable" "approval"
expect_file_text "$partial_root/launch-daemons/rattrap.plist" "plist"
printf '%s\n' "PASS evidence and provisioned state preserved"

printf '%s\n' "6/6 installer transaction checks passed"
