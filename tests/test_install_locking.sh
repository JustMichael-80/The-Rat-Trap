#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$ROOT/scripts/install-transaction.sh"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/rattrap-locking.XXXXXXXX")"
FIXTURE="$(cd -- "$TMP_ROOT" && pwd -P)"
HOLDER_PID=""
cleanup() {
    if [[ -n "$HOLDER_PID" ]]; then
        kill "$HOLDER_PID" 2>/dev/null || true
        wait "$HOLDER_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT
OWNER="$(id -u)"
LOCK="$FIXTURE/install.lock"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
wait_for_file() {
    local path="$1" attempt
    for ((attempt=0; attempt<500; attempt++)); do
        [[ -e "$path" ]] && return 0
        sleep 0.01
    done
    fail "timed out waiting for $path"
}
expect_busy_without_mutation() {
    local role="$1" mutation="$2" status
    if bash -c '
        set -euo pipefail
        source "$1/scripts/install-transaction.sh"
        if rattrap_transaction_acquire_lock "$2" "$3"; then
            : > "$4"
        else
            status=$?
            [[ "$status" -eq 2 ]] || exit "$status"
            exit 0
        fi
    ' _ "$ROOT" "$LOCK" "$OWNER" "$mutation"; then
        [[ ! -e "$mutation" ]] || fail "$role contender mutated state despite contention"
    else
        fail "$role contender did not fail busy cleanly"
    fi
}
start_holder() {
    local role="$1" ready="$2" release="$3"
    bash -c '
        set -euo pipefail
        source "$1/scripts/install-transaction.sh"
        rattrap_transaction_acquire_lock "$2" "$3" || exit $?
        : > "$4"
        while [[ ! -e "$5" ]]; do sleep 0.01; done
    ' _ "$ROOT" "$LOCK" "$OWNER" "$ready" "$release" &
    HOLDER_PID=$!
    wait_for_file "$ready"
}

# A successful acquisition leaves a root-free fixture lock persistent, private,
# singly linked, and on the same inode after FD 9 is closed.
rattrap_transaction_acquire_lock "$LOCK" "$OWNER" || fail "could not acquire fixture lock"
LOCK_INODE="$(stat -f '%d:%i' "$LOCK")"
[[ "$(stat -f '%Lp' "$LOCK")" == 600 ]] || fail "lock file is not mode 600"
[[ "$(stat -f '%l' "$LOCK")" == 1 ]] || fail "lock file is not singly linked"
exec 9>&-
[[ -f "$LOCK" && "$(stat -f '%d:%i' "$LOCK")" == "$LOCK_INODE" ]] || fail "lock inode was removed or replaced"
printf '%s\n' 'PASS persistent lock inode and permissions'

# A simultaneous install/recovery pair uses separate processes and the same
# lock file. The losing process returns busy before its mutation point.
install_ready="$FIXTURE/install-ready"
install_release="$FIXTURE/install-release"
install_mutation="$FIXTURE/recovery-mutated"
start_holder install "$install_ready" "$install_release"
expect_busy_without_mutation recovery "$install_mutation"
: > "$install_release"
wait "$HOLDER_PID"
HOLDER_PID=""

recovery_ready="$FIXTURE/recovery-ready"
recovery_release="$FIXTURE/recovery-release"
install_mutation="$FIXTURE/install-mutated"
start_holder recovery "$recovery_ready" "$recovery_release"
expect_busy_without_mutation install "$install_mutation"
: > "$recovery_release"
wait "$HOLDER_PID"
HOLDER_PID=""
printf '%s\n' 'PASS concurrent install/recovery exclusion'

# The lock remains held while rollback cleanup executes, then the persistent
# inode can be acquired again when the process exits.
cleanup_ready="$FIXTURE/cleanup-ready"
cleanup_go="$FIXTURE/cleanup-go"
cleanup_done="$FIXTURE/cleanup-done"
cleanup_release="$FIXTURE/cleanup-release"
cleanup_file="$FIXTURE/cleanup-artifact"
printf 'temporary\n' > "$cleanup_file"
bash -c '
    set -euo pipefail
    source "$1/scripts/install-transaction.sh"
    rattrap_transaction_acquire_lock "$2" "$3"
    rattrap_transaction_begin
    rattrap_transaction_track_file "$4"
    : > "$5"
    while [[ ! -e "$6" ]]; do sleep 0.01; done
    rattrap_transaction_rollback_unprovisioned "$7/private" "$7/public.json"
    : > "$8"
    while [[ ! -e "$9" ]]; do sleep 0.01; done
' _ "$ROOT" "$LOCK" "$OWNER" "$cleanup_file" "$cleanup_ready" "$cleanup_go" "$FIXTURE" "$cleanup_done" "$cleanup_release" &
HOLDER_PID=$!
wait_for_file "$cleanup_ready"
: > "$cleanup_go"
wait_for_file "$cleanup_done"
[[ ! -e "$cleanup_file" ]] || fail "rollback did not remove its fixture artifact"
expect_busy_without_mutation recovery "$FIXTURE/during-cleanup-mutated"
: > "$cleanup_release"
wait "$HOLDER_PID"
HOLDER_PID=""
rattrap_transaction_acquire_lock "$LOCK" "$OWNER" || fail "lock was not released after cleanup process exit"
exec 9>&-
printf '%s\n' 'PASS lock held through cancellation cleanup'

# Process death releases the kernel lock without deleting the persistent file.
kill_ready="$FIXTURE/kill-ready"
bash -c '
    set -euo pipefail
    source "$1/scripts/install-transaction.sh"
    rattrap_transaction_acquire_lock "$2" "$3"
    : > "$4"
    exec /bin/sleep 60
' _ "$ROOT" "$LOCK" "$OWNER" "$kill_ready" &
HOLDER_PID=$!
wait_for_file "$kill_ready"
kill -KILL "$HOLDER_PID"
wait "$HOLDER_PID" 2>/dev/null || true
HOLDER_PID=""
[[ -f "$LOCK" && "$(stat -f '%d:%i' "$LOCK")" == "$LOCK_INODE" ]] || fail "killed process removed or replaced lock inode"
rattrap_transaction_acquire_lock "$LOCK" "$OWNER" || fail "lock not released after process kill"
exec 9>&-

# Nonzero exit also releases the inherited-FD lock.
bash -c 'set -euo pipefail; source "$1/scripts/install-transaction.sh"; rattrap_transaction_acquire_lock "$2" "$3"; exit 37' _ "$ROOT" "$LOCK" "$OWNER" && fail "failure fixture unexpectedly returned success" || status=$?
[[ "${status:-0}" -eq 37 ]] || fail "failure fixture returned unexpected status ${status:-unset}"
rattrap_transaction_acquire_lock "$LOCK" "$OWNER" || fail "lock not released after failed process"
exec 9>&-
printf '%s\n' 'PASS lock released after kill and failure'

# Refuse a symlink or multiply-linked lock inode rather than locking an
# attacker-controlled/replaced pathname.
symlink_lock="$FIXTURE/symlink.lock"
ln -s "$LOCK" "$symlink_lock"
if rattrap_transaction_acquire_lock "$symlink_lock" "$OWNER"; then
    exec 9>&-
    fail "symlink lock path was accepted"
fi
mkdir "$FIXTURE/real-directory"
ln -s "$FIXTURE/real-directory" "$FIXTURE/symlink-directory"
if rattrap_transaction_acquire_lock "$FIXTURE/symlink-directory/lock" "$OWNER"; then
    exec 9>&-
    fail "symlink lock ancestor was accepted"
fi
ln "$LOCK" "$FIXTURE/hardlink.lock"
if rattrap_transaction_acquire_lock "$FIXTURE/hardlink.lock" "$OWNER"; then
    exec 9>&-
    fail "multiply-linked lock path was accepted"
fi
printf '%s\n' 'PASS symlink and hardlink rejection'

# Parent permissions and ACLs must not permit replacing the persistent inode.
mkdir "$FIXTURE/writable-parent"
chmod 770 "$FIXTURE/writable-parent"
if rattrap_transaction_acquire_lock "$FIXTURE/writable-parent/lock" "$OWNER"; then
    exec 9>&-
    fail "group-writable lock parent accepted"
fi
chmod 700 "$FIXTURE/writable-parent"
acl_lock="$FIXTURE/acl.lock"
(umask 077; : > "$acl_lock")
/bin/chmod +a "user:$(id -un) allow read,write,append" "$acl_lock"
/usr/bin/xattr -w com.chronodyne.rattrap.test fixture "$acl_lock"
if rattrap_transaction_acquire_lock "$acl_lock" "$OWNER"; then
    exec 9>&-
    fail "ACL lock file accepted with extended attributes"
fi
mkdir "$FIXTURE/acl-parent"
/bin/chmod +a "user:$(id -un) allow write,append,delete_child" "$FIXTURE/acl-parent"
if rattrap_transaction_acquire_lock "$FIXTURE/acl-parent/lock" "$OWNER"; then
    exec 9>&-
    fail "ACL lock parent accepted"
fi
printf '%s\n' 'PASS writable parent and ACL rejection'

printf '%s\n' '6/6 installer locking checks passed'

