#!/usr/bin/env bash

set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: sudo scripts/install-macos-helper.sh --operator-uid UID

Installs the already-built native/dist artifacts, enrolls the operator through
RatTrapApproval, and provisions the protected helper. Run as root; this script
never invokes sudo to elevate itself. It writes an inert LaunchDaemon plist but
does not bootstrap, kickstart, or start the service. Recording remains off.

The source bundle must be owned by the operator UID and not writable by group
or other users. Its SHA256SUMS manifest and strict code signatures are checked.
An existing installation or protected state is preserved and causes refusal;
this script never removes evidence or replaces provisioned keys/configuration.
USAGE
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

OPERATOR_UID=""
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --operator-uid)
            [[ "$#" -ge 2 && -z "$OPERATOR_UID" ]] || die "--operator-uid requires one numeric UID"
            OPERATOR_UID="$2"
            shift 2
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
[[ "$OPERATOR_UID" =~ ^[0-9]+$ ]] || die "provide --operator-uid with a numeric, nonzero UID"
(( 10#$OPERATOR_UID > 0 )) || die "operator UID must be nonzero"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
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
APP_EXECUTABLE="$APP_DEST/Contents/MacOS/RatTrapApproval"

for tool in /usr/bin/codesign /usr/bin/shasum /usr/bin/plutil /bin/launchctl /usr/bin/sudo /usr/bin/stat /usr/bin/find /usr/bin/awk /usr/bin/mktemp /bin/chmod /usr/sbin/chown /bin/mkdir /bin/cp /bin/rm /usr/bin/ditto; do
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

ensure_root_directory() {
    local path="$1" owner mode parent="${1%/*}"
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
    /usr/sbin/chown root:wheel "$path"
    /bin/chmod 755 "$path"
}

assert_safe_source_ancestors "$DIST_DIR"
assert_safe_source_item "$DIST_DIR" "$OPERATOR_UID"
assert_safe_source_item "$MANIFEST_SOURCE" "$OPERATOR_UID"
assert_safe_source_item "$HELPER_SOURCE" "$OPERATOR_UID"
assert_safe_source_item "$APP_SOURCE" "$OPERATOR_UID"
assert_source_tree

[[ -x "$HELPER_SOURCE" && -f "$HELPER_SOURCE" ]] || die "helper must be a regular executable: $HELPER_SOURCE"
[[ -d "$APP_SOURCE" && -f "$APP_SOURCE/Contents/MacOS/RatTrapApproval" && -x "$APP_SOURCE/Contents/MacOS/RatTrapApproval" ]] || die "approval app executable is missing or not a regular executable"
[[ -f "$APP_SOURCE/Contents/Info.plist" ]] || die "approval app Info.plist is missing"

for item in \
    "$HELPER_DEST" \
    "$APP_DEST" \
    "$PRIVATE_DIR" \
    "$PUBLIC_JSON" \
    "$DAEMON_PLIST" \
    "$SOCKET_PATH"; do
    [[ ! -e "$item" && ! -L "$item" ]] || die "refusing to overwrite existing protected state: $item"
done

assert_safe_destination_ancestors "$HELPER_DEST"
assert_safe_destination_ancestors "$APP_DEST"
assert_safe_destination_ancestors "$PRIVATE_DIR"
assert_safe_destination_ancestors "$PUBLIC_JSON"
assert_safe_destination_ancestors "$DAEMON_PLIST"

STAGE="$(/usr/bin/mktemp -d /private/tmp/rattrap-install.XXXXXXXX)"
cleanup() {
    /bin/rm -rf -- "$STAGE"
}
trap cleanup EXIT
/bin/chmod 700 "$STAGE"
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
ensure_root_directory /Library/PrivilegedHelperTools
ensure_root_directory /Library/LaunchDaemons
/bin/cp "$STAGE/RatTrapHelper" "$HELPER_DEST"
/usr/bin/ditto "$STAGE/RatTrapApproval.app" "$APP_DEST"
/usr/sbin/chown -R root:wheel "$HELPER_DEST" "$APP_DEST"
/bin/chmod -N "$HELPER_DEST"
/bin/chmod -RN "$APP_DEST"
/bin/chmod 755 "$HELPER_DEST" "$APP_EXECUTABLE"
/bin/chmod -R go-w "$APP_DEST"

printf 'Enroll approval for operator UID %s in that user’s logged-in session.\n' "$OPERATOR_UID"
/bin/launchctl asuser "$OPERATOR_UID" \
    /usr/bin/sudo -u "#$OPERATOR_UID" "$APP_EXECUTABLE" --enroll \
    | "$HELPER_DEST" --provision --operator-uid "$OPERATOR_UID"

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
/bin/cp "$DAEMON_TEMP" "$DAEMON_PLIST"
/usr/sbin/chown root:wheel "$DAEMON_PLIST"
/bin/chmod 644 "$DAEMON_PLIST"

printf 'Installed protected helper: %s\n' "$HELPER_DEST"
printf 'Installed approval app: %s\n' "$APP_DEST"
printf 'Created inert LaunchDaemon plist: %s\n' "$DAEMON_PLIST"
printf '%s\n' "Provisioning completed. The service was not loaded or started; recording remains off."
