#!/usr/bin/env bash

set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: sudo scripts/install-macos-helper.sh --operator-uid UID
       sudo scripts/install-macos-helper.sh --recover-unprovisioned

Installs the already-built native/dist artifacts, enrolls the operator through
RatTrapApproval, and provisions the protected helper. Run as root; this script
never invokes sudo to elevate itself. It writes an inert LaunchDaemon plist but
does not bootstrap, kickstart, or start the service. Recording remains off.

The source bundle must be owned by the operator UID and not writable by group
or other users. Its SHA256SUMS manifest and strict code signatures are checked.
An existing installation or protected state is preserved and causes refusal;
this script never replaces provisioned keys/configuration. If enrollment exits
before private state is created, transaction cleanup removes only artifacts
and directories created by that attempt. A root-only recovery option is
available for a journaled interrupted, unprovisioned install.
USAGE
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

OPERATOR_UID=""
RECOVER_UNPROVISIONED=0
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --operator-uid)
            [[ "$#" -ge 2 && -z "$OPERATOR_UID" ]] || die "--operator-uid requires one numeric UID"
            OPERATOR_UID="$2"
            shift 2
            ;;
        --recover-unprovisioned)
            [[ "$RECOVER_UNPROVISIONED" -eq 0 ]] || die "--recover-unprovisioned may only be specified once"
            RECOVER_UNPROVISIONED=1
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
done

[[ "$EUID" -eq 0 ]] || die "run this script as root; it will not invoke sudo to elevate itself"
if [[ "$RECOVER_UNPROVISIONED" -eq 1 ]]; then
    [[ -z "$OPERATOR_UID" ]] || die "do not combine --recover-unprovisioned with --operator-uid"
else
    [[ "$OPERATOR_UID" =~ ^[0-9]+$ ]] || die "provide --operator-uid with a numeric, nonzero UID"
    (( 10#$OPERATOR_UID > 0 )) || die "operator UID must be nonzero"
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
source "$SCRIPT_DIR/install-transaction.sh"
DIST_DIR="$REPO_DIR/native/dist"
HELPER_SOURCE="$DIST_DIR/RatTrapHelper"
APP_SOURCE="$DIST_DIR/RatTrapApproval.app"
MANIFEST_SOURCE="$DIST_DIR/SHA256SUMS"

HELPER_DEST="/Library/PrivilegedHelperTools/com.chronodyne.rattrap"
SUPPORT_DIR="/Library/Application Support/RatTrap"
APP_DEST="$SUPPORT_DIR/RatTrapApproval.app"
PRIVATE_DIR="$SUPPORT_DIR/private"
PUBLIC_JSON="$SUPPORT_DIR/public.json"
SOCKET_PATH="/var/run/com.chronodyne.rattrap.sock"
DAEMON_PLIST="/Library/LaunchDaemons/com.chronodyne.rattrap.plist"
INSTALL_LOCK_PATH="/Library/Application Support/.com.chronodyne.rattrap.install.lock"
TRANSACTION_MARKER="$SUPPORT_DIR/.install-transaction"
TRANSACTION_MARKER_TMP="$SUPPORT_DIR/.install-transaction.tmp"
APP_EXECUTABLE="$APP_DEST/Contents/MacOS/RatTrapApproval"

RATTRAP_TRANSACTION_ACTIVE=0
RATTRAP_INSTALL_COMPLETE=0
RATTRAP_PROVISION_ATTEMPTED=0
STAGE=""

for tool in /usr/bin/codesign /usr/bin/shasum /usr/bin/plutil /bin/launchctl /usr/bin/sudo /usr/bin/stat /usr/bin/lockf /usr/bin/find /usr/bin/awk /usr/bin/mktemp /bin/chmod /usr/sbin/chown /bin/mkdir /bin/cp /bin/cat /bin/ls /bin/rm /bin/rmdir /bin/mv /usr/bin/ditto; do
    [[ -x "$tool" ]] || die "required macOS tool is missing: $tool"
done

assert_no_symlink_components() {
    local path="$1" component current=""
    local -a components
    IFS='/' read -r -a components <<< "${path#/}"
    for component in "${components[@]}"; do
        [[ -n "$component" ]] || continue
        current="$current/$component"
        [[ ! -L "$current" ]] || die "refusing symlink path component: $current"
    done
}

assert_safe_source_item() {
    local path="$1" expected_owner="$2" owner mode
    [[ ! -L "$path" && -e "$path" ]] || die "missing or symlink source item: $path"
    owner="$(/usr/bin/stat -f '%u' "$path")"
    mode="$(/usr/bin/stat -f '%Lp' "$path")"
    [[ "$owner" == "$expected_owner" ]] || die "source item is not owned by operator UID $expected_owner: $path"
    (( (8#$mode & 0022) == 0 )) || die "source item is writable by group or other users: $path"
}

assert_safe_source_ancestors() {
    local path="$1" current="" component owner mode
    local -a components
    IFS='/' read -r -a components <<< "${path#/}"
    for component in "${components[@]}"; do
        [[ -n "$component" ]] || continue
        current="$current/$component"
        [[ ! -L "$current" ]] || die "refusing symlink source ancestor: $current"
        if [[ -e "$current" ]]; then
            owner="$(/usr/bin/stat -f '%u' "$current")"
            mode="$(/usr/bin/stat -f '%Lp' "$current")"
            [[ "$owner" == 0 || "$owner" == "$OPERATOR_UID" ]] || die "source ancestor has an untrusted owner: $current"
            (( (8#$mode & 0022) == 0 )) || die "source ancestor is writable by group or other users: $current"
        fi
    done
}

assert_source_tree() {
    local path owner mode
    while IFS= read -r -d '' path; do
        [[ ! -L "$path" ]] || die "refusing symlink in source bundle: $path"
        owner="$(/usr/bin/stat -f '%u' "$path")"
        mode="$(/usr/bin/stat -f '%Lp' "$path")"
        [[ "$owner" == "$OPERATOR_UID" ]] || die "source bundle item is not owned by operator UID $OPERATOR_UID: $path"
        (( (8#$mode & 0022) == 0 )) || die "source bundle item is writable by group or other users: $path"
    done < <(/usr/bin/find "$APP_SOURCE" -print0)
}

assert_safe_destination_ancestors() {
    local path="$1" current="" component owner mode
    local -a components
    IFS='/' read -r -a components <<< "${path#/}"
    for component in "${components[@]}"; do
        [[ -n "$component" ]] || continue
        current="$current/$component"
        [[ ! -L "$current" ]] || die "refusing symlink destination/ancestor: $current"
        if [[ -e "$current" ]]; then
            owner="$(/usr/bin/stat -f '%u' "$current")"
            mode="$(/usr/bin/stat -f '%Lp' "$current")"
            [[ "$owner" == 0 ]] || die "destination ancestor is not root-owned: $current"
            (( (8#$mode & 0022) == 0 )) || die "destination ancestor is writable by group or other users: $current"
        fi
    done
}

assert_safe_install_lock_ancestors() {
    local path="${INSTALL_LOCK_PATH%/*}" current="" component owner mode
    local -a components
    [[ "$(/usr/bin/stat -f '%u' /)" == 0 ]] || die "installer lock root is not root-owned"
    mode="$(/usr/bin/stat -f '%Lp' /)"
    (( (8#$mode & 0022) == 0 )) || die "installer lock root is group/other-writable"
    rattrap_transaction_no_acl / || die "installer lock root has unsupported extended ACLs"
    IFS='/' read -r -a components <<< "${path#/}"
    for component in "${components[@]}"; do
        [[ -n "$component" ]] || continue
        current="$current/$component"
        [[ ! -L "$current" && -d "$current" ]] || die "refusing unsafe installer lock ancestor: $current"
        owner="$(/usr/bin/stat -f '%u' "$current")"
        mode="$(/usr/bin/stat -f '%Lp' "$current")"
        [[ "$owner" == 0 ]] || die "installer lock ancestor is not root-owned: $current"
        (( (8#$mode & 0022) == 0 )) || die "installer lock ancestor is group/other-writable: $current"
        rattrap_transaction_no_acl "$current" || die "installer lock ancestor has unsupported extended ACLs: $current"
    done
}

ensure_root_directory() {
    local path="$1" owner mode parent="${1%/*}"
    RATTRAP_DIRECTORY_CREATED=0
    assert_safe_destination_ancestors "$path"
    if [[ -e "$path" ]]; then
        [[ -d "$path" && ! -L "$path" ]] || die "expected a trusted directory: $path"
        owner="$(/usr/bin/stat -f '%u' "$path")"
        mode="$(/usr/bin/stat -f '%Lp' "$path")"
        [[ "$owner" == 0 ]] || die "existing directory is not root-owned: $path"
        (( (8#$mode & 0022) == 0 )) || die "existing directory is writable by group or other users: $path"
        return
    fi
    [[ -d "$parent" && ! -L "$parent" ]] || die "required parent directory is missing or unsafe: $parent"
    /bin/mkdir "$path"
    rattrap_transaction_track_directory "$path"
    RATTRAP_DIRECTORY_CREATED=1
    /usr/sbin/chown root:wheel "$path"
    /bin/chmod 755 "$path"
}

cleanup_transaction() {
    local status="$?" rollback_status
    trap - EXIT
    if [[ "$RATTRAP_TRANSACTION_ACTIVE" -eq 1 && "$RATTRAP_INSTALL_COMPLETE" -eq 0 ]]; then
        if [[ "$RATTRAP_PROVISION_ATTEMPTED" -eq 1 ]]; then
            printf '%s\n' "Provisioning was attempted; preserving binaries, journal, private state, public configuration, and all evidence for manual recovery." >&2
        elif rattrap_transaction_rollback_unprovisioned "$PRIVATE_DIR" "$PUBLIC_JSON" "$RATTRAP_PROVISION_ATTEMPTED"; then
            printf '%s\n' "Incomplete pre-provision install rolled back; protected state was not present." >&2
        else
            rollback_status="$?"
            if [[ "$rollback_status" -eq 2 ]]; then
                printf '%s\n' "Protected private/public state exists; preserving all installation files and evidence for manual recovery." >&2
            else
                printf '%s\n' "Rollback stopped on an unexpected tracked path; inspect before retrying. Recovery journal retained when possible." >&2
            fi
        fi
    fi
    if [[ -n "$STAGE" && -d "$STAGE" ]]; then /bin/rm -rf "$STAGE"; fi
    exit "$status"
}

read_recovery_journal() {
    local owner mode key value
    [[ -f "$TRANSACTION_MARKER" && ! -L "$TRANSACTION_MARKER" ]] || die "no safe interrupted-install journal exists"
    assert_safe_destination_ancestors "$TRANSACTION_MARKER"
    owner="$(/usr/bin/stat -f '%u' "$TRANSACTION_MARKER")"
    mode="$(/usr/bin/stat -f '%Lp' "$TRANSACTION_MARKER")"
    [[ "$owner" == 0 && "$mode" == 600 ]] || die "recovery journal must be root-owned mode 0600"
    /usr/bin/awk -F= '
        NF != 2 { exit 1 }
        $1 !~ /^(format|created_support|created_helper_tools|created_launch_daemons|created_helper|created_app|created_plist|provision_attempted)$/ { exit 1 }
        $2 !~ /^(0|1)$/ { exit 1 }
        seen[$1]++
        END {
            required = "format created_support created_helper_tools created_launch_daemons created_helper created_app created_plist provision_attempted"
            n = split(required, keys, " ")
            if (NR != n) exit 1
            for (i = 1; i <= n; i++) if (seen[keys[i]] != 1) exit 1
        }
    ' "$TRANSACTION_MARKER" || die "invalid recovery journal; no paths were changed"
    while IFS='=' read -r key value; do
        case "$key" in
            format) [[ "$value" == 1 ]] || die "unsupported recovery journal version" ;;
            created_support) RATTRAP_JOURNAL_SUPPORT="$value" ;;
            created_helper_tools) RATTRAP_JOURNAL_HELPER_TOOLS="$value" ;;
            created_launch_daemons) RATTRAP_JOURNAL_LAUNCH_DAEMONS="$value" ;;
            created_helper) RATTRAP_JOURNAL_HELPER="$value" ;;
            created_app) RATTRAP_JOURNAL_APP="$value" ;;
            created_plist) RATTRAP_JOURNAL_PLIST="$value" ;;
            provision_attempted) RATTRAP_JOURNAL_PROVISION_ATTEMPTED="$value" ;;
            *) die "invalid recovery journal key" ;;
        esac
    done < "$TRANSACTION_MARKER"
    [[ "$RATTRAP_JOURNAL_PROVISION_ATTEMPTED" == 0 ]] || die "journal records a provisioning attempt; no automatic recovery will touch files or evidence"
}

recover_unprovisioned_install() {
    local target owner mode
    for target in "$PRIVATE_DIR" "$PUBLIC_JSON" "$SOCKET_PATH"; do
        [[ ! -e "$target" && ! -L "$target" ]] || die "protected state or socket exists; refusing automatic recovery: $target"
    done
    if [[ ! -e "$TRANSACTION_MARKER" && -e "$TRANSACTION_MARKER_TMP" ]]; then
        [[ -f "$TRANSACTION_MARKER_TMP" && ! -L "$TRANSACTION_MARKER_TMP" ]] || die "temporary journal is not a regular file"
        assert_safe_destination_ancestors "$TRANSACTION_MARKER_TMP"
        owner="$(/usr/bin/stat -f '%u' "$TRANSACTION_MARKER_TMP")"
        mode="$(/usr/bin/stat -f '%Lp' "$TRANSACTION_MARKER_TMP")"
        [[ "$owner" == 0 && "$mode" == 600 ]] || die "temporary journal must be root-owned mode 0600"
        for target in "$HELPER_DEST" "$APP_DEST" "$DAEMON_PLIST"; do
            [[ ! -e "$target" && ! -L "$target" ]] || die "install artifact exists without a recovery journal: $target"
        done
        /bin/rm -f "$TRANSACTION_MARKER_TMP"
        printf '%s\n' "Removed an incomplete journal. No install artifacts or protected state existed; any empty directory remains untouched."
        return
    fi
    [[ ! -e "$TRANSACTION_MARKER_TMP" && ! -L "$TRANSACTION_MARKER_TMP" ]] || die "both journal paths exist; inspect them manually before recovery"
    read_recovery_journal
    for target in "$HELPER_DEST" "$APP_DEST" "$DAEMON_PLIST"; do
        assert_safe_destination_ancestors "$target"
    done

    rattrap_transaction_begin
    rattrap_transaction_track_file "$TRANSACTION_MARKER"
    if [[ "$RATTRAP_JOURNAL_HELPER" == 1 ]]; then rattrap_transaction_track_file "$HELPER_DEST"; fi
    if [[ "$RATTRAP_JOURNAL_APP" == 1 ]]; then rattrap_transaction_track_tree "$APP_DEST"; fi
    if [[ "$RATTRAP_JOURNAL_PLIST" == 1 ]]; then rattrap_transaction_track_file "$DAEMON_PLIST"; fi
    if [[ "$RATTRAP_JOURNAL_SUPPORT" == 1 ]]; then rattrap_transaction_track_directory "$SUPPORT_DIR"; fi
    if [[ "$RATTRAP_JOURNAL_HELPER_TOOLS" == 1 ]]; then rattrap_transaction_track_directory /Library/PrivilegedHelperTools; fi
    if [[ "$RATTRAP_JOURNAL_LAUNCH_DAEMONS" == 1 ]]; then rattrap_transaction_track_directory /Library/LaunchDaemons; fi

    if rattrap_transaction_rollback_unprovisioned "$PRIVATE_DIR" "$PUBLIC_JSON" "$RATTRAP_JOURNAL_PROVISION_ATTEMPTED"; then
        printf '%s\n' "Removed only artifacts named by the unprovisioned install journal. Protected evidence was not touched."
    else
        die "recovery refused because protected state or an unexpected path exists; no evidence was removed"
    fi
}

assert_safe_install_lock_ancestors
if rattrap_transaction_acquire_lock "$INSTALL_LOCK_PATH" 0; then
    : # FD 9 holds this persistent inode through normal exit and rollback traps.
else
    lock_status="$?"
    if [[ "$lock_status" -eq 2 ]]; then
        die "another install or recovery transaction is active"
    fi
    die "installer lock path is unsafe or could not be locked"
fi
assert_safe_install_lock_ancestors

if [[ "$RECOVER_UNPROVISIONED" -eq 1 ]]; then
    recover_unprovisioned_install
    exit 0
fi

if [[ -e "$TRANSACTION_MARKER" || -L "$TRANSACTION_MARKER" ]]; then
    die "interrupted install journal exists; run --recover-unprovisioned before retrying"
fi
if [[ -e "$TRANSACTION_MARKER_TMP" || -L "$TRANSACTION_MARKER_TMP" ]]; then
    die "incomplete journal exists; run --recover-unprovisioned before retrying"
fi

assert_safe_source_ancestors "$DIST_DIR"
assert_safe_source_item "$DIST_DIR" "$OPERATOR_UID"
assert_safe_source_item "$MANIFEST_SOURCE" "$OPERATOR_UID"
assert_safe_source_item "$HELPER_SOURCE" "$OPERATOR_UID"
assert_safe_source_item "$APP_SOURCE" "$OPERATOR_UID"
assert_source_tree

[[ -x "$HELPER_SOURCE" && -f "$HELPER_SOURCE" ]] || die "helper must be a regular executable: $HELPER_SOURCE"
[[ -d "$APP_SOURCE" && -f "$APP_SOURCE/Contents/MacOS/RatTrapApproval" && -x "$APP_SOURCE/Contents/MacOS/RatTrapApproval" ]] || die "approval app executable is missing or not a regular executable"
[[ -f "$APP_SOURCE/Contents/Info.plist" ]] || die "approval app Info.plist is missing"

if ! rattrap_transaction_refuse_existing \
    "$HELPER_DEST" \
    "$APP_DEST" \
    "$PRIVATE_DIR" \
    "$PUBLIC_JSON" \
    "$DAEMON_PLIST" \
    "$SOCKET_PATH"; then
    for item in \
        "$HELPER_DEST" \
        "$APP_DEST" \
        "$PRIVATE_DIR" \
        "$PUBLIC_JSON" \
        "$DAEMON_PLIST" \
        "$SOCKET_PATH"; do
        [[ ! -e "$item" && ! -L "$item" ]] || die "refusing to overwrite existing protected state: $item"
    done
    die "refusing to overwrite existing protected state"
fi

assert_safe_destination_ancestors "$HELPER_DEST"
assert_safe_destination_ancestors "$APP_DEST"
assert_safe_destination_ancestors "$PRIVATE_DIR"
assert_safe_destination_ancestors "$PUBLIC_JSON"
assert_safe_destination_ancestors "$DAEMON_PLIST"

STAGE="$(/usr/bin/mktemp -d /private/tmp/rattrap-install.XXXXXXXX)"
/bin/chmod 700 "$STAGE"
rattrap_transaction_begin
trap cleanup_transaction EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
RATTRAP_TRANSACTION_ACTIVE=1
/bin/cp "$HELPER_SOURCE" "$STAGE/RatTrapHelper"
/usr/bin/ditto "$APP_SOURCE" "$STAGE/RatTrapApproval.app"
/bin/cp "$MANIFEST_SOURCE" "$STAGE/SHA256SUMS"
/usr/sbin/chown -R root:wheel "$STAGE/RatTrapHelper" "$STAGE/RatTrapApproval.app" "$STAGE/SHA256SUMS"
/bin/chmod -N "$STAGE/RatTrapHelper" "$STAGE/SHA256SUMS"
/bin/chmod -RN "$STAGE/RatTrapApproval.app"
/bin/chmod go-w "$STAGE/RatTrapHelper" "$STAGE/SHA256SUMS"
/bin/chmod -R go-w "$STAGE/RatTrapApproval.app"

(
    cd "$STAGE"
    /usr/bin/awk '
        NF != 2 { exit 1 }
        { files[$2]++ }
        END {
            count = 0
            for (file in files) count++
            if (count != 3 || files["RatTrapHelper"] != 1 ||
                files["RatTrapApproval.app/Contents/MacOS/RatTrapApproval"] != 1 ||
                files["RatTrapApproval.app/Contents/Info.plist"] != 1) exit 1
        }
    ' SHA256SUMS || die "SHA256SUMS must list exactly the helper, approval executable, and app Info.plist"
    /usr/bin/shasum -a 256 -c SHA256SUMS || die "staged artifact checksum verification failed"
)
/usr/bin/codesign --verify --strict --verbose=2 "$STAGE/RatTrapHelper" || die "helper code signature verification failed"
/usr/bin/codesign --verify --strict --deep --verbose=2 "$STAGE/RatTrapApproval.app" || die "approval app code signature verification failed"

ensure_root_directory "$SUPPORT_DIR"
created_support="$RATTRAP_DIRECTORY_CREATED"
created_helper_tools=0
created_launch_daemons=0
[[ -e /Library/PrivilegedHelperTools ]] || created_helper_tools=1
[[ -e /Library/LaunchDaemons ]] || created_launch_daemons=1
rattrap_transaction_track_file "$TRANSACTION_MARKER"
rattrap_transaction_track_file "$TRANSACTION_MARKER_TMP"
( umask 077
  cat > "$TRANSACTION_MARKER_TMP" <<JOURNAL
format=1
created_support=$created_support
created_helper_tools=$created_helper_tools
created_launch_daemons=$created_launch_daemons
created_helper=1
created_app=1
created_plist=1
provision_attempted=0
JOURNAL
)
/bin/chmod 600 "$TRANSACTION_MARKER_TMP"
/bin/mv "$TRANSACTION_MARKER_TMP" "$TRANSACTION_MARKER"
ensure_root_directory /Library/PrivilegedHelperTools
[[ "$RATTRAP_DIRECTORY_CREATED" == "$created_helper_tools" ]] || die "PrivilegedHelperTools directory creation state changed unexpectedly"
ensure_root_directory /Library/LaunchDaemons
[[ "$RATTRAP_DIRECTORY_CREATED" == "$created_launch_daemons" ]] || die "LaunchDaemons directory creation state changed unexpectedly"
rattrap_transaction_track_file "$HELPER_DEST"
/bin/cp "$STAGE/RatTrapHelper" "$HELPER_DEST"
rattrap_transaction_track_tree "$APP_DEST"
/usr/bin/ditto "$STAGE/RatTrapApproval.app" "$APP_DEST"
/usr/sbin/chown -R root:wheel "$HELPER_DEST" "$APP_DEST"
/bin/chmod -N "$HELPER_DEST"
/bin/chmod -RN "$APP_DEST"
/bin/chmod 755 "$HELPER_DEST" "$APP_EXECUTABLE"
/bin/chmod -R go-w "$APP_DEST"

printf 'Enroll approval for operator UID %s in that user’s logged-in session.\n' "$OPERATOR_UID"
if ! /bin/launchctl asuser "$OPERATOR_UID" \
    /usr/bin/sudo -u "#$OPERATOR_UID" "$APP_EXECUTABLE" --enroll > "$STAGE/enrollment.json"; then
    die "operator enrollment failed or was canceled; the unprovisioned install will be rolled back"
fi
[[ -s "$STAGE/enrollment.json" ]] || die "approval app returned no enrollment data; the unprovisioned install will be rolled back"

[[ ! -e "$TRANSACTION_MARKER_TMP" && ! -L "$TRANSACTION_MARKER_TMP" ]] || die "transaction marker update path already exists"
( umask 077
  cat > "$TRANSACTION_MARKER_TMP" <<JOURNAL
format=1
created_support=$created_support
created_helper_tools=$created_helper_tools
created_launch_daemons=$created_launch_daemons
created_helper=1
created_app=1
created_plist=1
provision_attempted=1
JOURNAL
)
/bin/chmod 600 "$TRANSACTION_MARKER_TMP"
/bin/mv "$TRANSACTION_MARKER_TMP" "$TRANSACTION_MARKER"
RATTRAP_PROVISION_ATTEMPTED=1
/bin/cat "$STAGE/enrollment.json" | "$HELPER_DEST" --provision --operator-uid "$OPERATOR_UID"

[[ -d "$PRIVATE_DIR" && ! -L "$PRIVATE_DIR" ]] || die "helper did not create protected private storage"
[[ "$(/usr/bin/stat -f '%u' "$PRIVATE_DIR")" == 0 ]] || die "private storage is not root-owned"
[[ "$(/usr/bin/stat -f '%Lp' "$PRIVATE_DIR")" == 700 ]] || die "private storage permissions are not 0700"
[[ -f "$PUBLIC_JSON" && ! -L "$PUBLIC_JSON" ]] || die "helper did not create root public metadata"
[[ "$(/usr/bin/stat -f '%u' "$PUBLIC_JSON")" == 0 ]] || die "public metadata is not root-owned"

DAEMON_TEMP="$STAGE/com.chronodyne.rattrap.plist"
cat > "$DAEMON_TEMP" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.chronodyne.rattrap</string>
	<key>ProgramArguments</key>
	<array>
		<string>/Library/PrivilegedHelperTools/com.chronodyne.rattrap</string>
		<string>--serve</string>
	</array>
	<key>RunAtLoad</key>
	<false/>
	<key>KeepAlive</key>
	<false/>
	<key>Disabled</key>
	<true/>
</dict>
</plist>
PLIST
/usr/bin/plutil -lint "$DAEMON_TEMP" || die "generated LaunchDaemon plist is invalid"
rattrap_transaction_track_file "$DAEMON_PLIST"
/bin/cp "$DAEMON_TEMP" "$DAEMON_PLIST"
/usr/sbin/chown root:wheel "$DAEMON_PLIST"
/bin/chmod 644 "$DAEMON_PLIST"
/bin/rm -f "$TRANSACTION_MARKER"
RATTRAP_INSTALL_COMPLETE=1

printf 'Installed protected helper: %s\n' "$HELPER_DEST"
printf 'Installed approval app: %s\n' "$APP_DEST"
printf 'Created inert LaunchDaemon plist: %s\n' "$DAEMON_PLIST"
printf '%s\n' "Provisioning completed. The service was not loaded or started; recording remains off."
