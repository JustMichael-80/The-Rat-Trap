#!/usr/bin/env bash

set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: scripts/build-macos.sh [--help]

Builds the RatTrap Swift package in release mode and stages the binaries and
RatTrapApproval.app under native/dist/. This is a build and packaging step
only: it does not install or launch RatTrap, enable any service, or initiate
recording.

Code signing uses ad-hoc development signing by default. Set
CODESIGN_IDENTITY to a local signing identity to sign with that identity.
Signing does not notarize the app.
USAGE
}

if [[ "${1-}" == "--help" || "${1-}" == "-h" ]]; then
    usage
    exit 0
fi

if [[ "$#" -ne 0 ]]; then
    usage >&2
    exit 2
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
NATIVE_DIR="$REPO_DIR/native"
DIST_DIR="$NATIVE_DIR/dist"
RELEASE_DIR="$NATIVE_DIR/.build/release"
APP_DIR="$DIST_DIR/RatTrapApproval.app"

command -v swift >/dev/null 2>&1 || {
    printf '%s\n' "error: swift is required to build RatTrap" >&2
    exit 1
}
command -v codesign >/dev/null 2>&1 || {
    printf '%s\n' "error: codesign is required to sign the staged artifacts" >&2
    exit 1
}
command -v shasum >/dev/null 2>&1 || {
    printf '%s\n' "error: shasum is required to write the SHA-256 manifest" >&2
    exit 1
}

swift build --package-path "$NATIVE_DIR" --configuration release

[[ -x "$RELEASE_DIR/RatTrapHelper" ]] || {
    printf '%s\n' "error: release executable not found: $RELEASE_DIR/RatTrapHelper" >&2
    exit 1
}
[[ -x "$RELEASE_DIR/RatTrapApproval" ]] || {
    printf '%s\n' "error: release executable not found: $RELEASE_DIR/RatTrapApproval" >&2
    exit 1
}
[[ -f "$NATIVE_DIR/Approval-Info.plist" ]] || {
    printf '%s\n' "error: app property list not found: $NATIVE_DIR/Approval-Info.plist" >&2
    exit 1
}

mkdir -p "$DIST_DIR" "$APP_DIR/Contents/MacOS"
cp "$RELEASE_DIR/RatTrapHelper" "$DIST_DIR/RatTrapHelper"
cp "$RELEASE_DIR/RatTrapApproval" "$APP_DIR/Contents/MacOS/RatTrapApproval"
cp "$NATIVE_DIR/Approval-Info.plist" "$APP_DIR/Contents/Info.plist"

identity="${CODESIGN_IDENTITY:--}"
codesign --force --options runtime --sign "$identity" --timestamp=none "$DIST_DIR/RatTrapHelper"
codesign --force --options runtime --sign "$identity" --timestamp=none "$APP_DIR"

MANIFEST="$DIST_DIR/SHA256SUMS"
(
    cd "$DIST_DIR"
    shasum -a 256 RatTrapHelper RatTrapApproval.app/Contents/MacOS/RatTrapApproval \
        RatTrapApproval.app/Contents/Info.plist > "$MANIFEST"
)

printf 'Staged artifacts under %s\n' "$DIST_DIR"
printf 'SHA-256 manifest: %s\n' "$MANIFEST"
cat "$MANIFEST"
