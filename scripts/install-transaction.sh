#!/usr/bin/env bash

# Small, path-agnostic transaction helpers shared by the installer and its
# root-free failure-injection tests. Callers must track only paths they proved
# absent immediately before creating them.

rattrap_transaction_begin() {
    RATTRAP_CREATED_FILES=()
    RATTRAP_CREATED_TREES=()
    RATTRAP_CREATED_DIRS=()
    RATTRAP_CREATED_FILES_COUNT=0
    RATTRAP_CREATED_TREES_COUNT=0
    RATTRAP_CREATED_DIRS_COUNT=0
}

rattrap_transaction_track_file() {
    RATTRAP_CREATED_FILES+=("$1")
    RATTRAP_CREATED_FILES_COUNT=$((RATTRAP_CREATED_FILES_COUNT + 1))
}

rattrap_transaction_track_tree() {
    RATTRAP_CREATED_TREES+=("$1")
    RATTRAP_CREATED_TREES_COUNT=$((RATTRAP_CREATED_TREES_COUNT + 1))
}

rattrap_transaction_track_directory() {
    RATTRAP_CREATED_DIRS+=("$1")
    RATTRAP_CREATED_DIRS_COUNT=$((RATTRAP_CREATED_DIRS_COUNT + 1))
}

rattrap_transaction_refuse_existing() {
    local path
    for path in "$@"; do
        if [[ -e "$path" || -L "$path" ]]; then
            return 1
        fi
    done
    return 0
}

# Returns 2 without changing anything if provisioning has created or exposed
# protected state. Returns 3 if a tracked path is unsafe or has unexpected
# contents. Returns 0 after removing only tracked artifacts and empty dirs.
rattrap_transaction_rollback_unprovisioned() {
    local private_dir="$1" public_json="$2" provision_attempted="${3:-0}" path index

    if [[ "$provision_attempted" != 0 || -e "$private_dir" || -L "$private_dir" || -e "$public_json" || -L "$public_json" ]]; then
        return 2
    fi

    for ((index=0; index<RATTRAP_CREATED_FILES_COUNT; index++)); do
        path="${RATTRAP_CREATED_FILES[$index]}"
        [[ ! -L "$path" && ( ! -e "$path" || -f "$path" ) ]] || return 3
    done
    for ((index=0; index<RATTRAP_CREATED_TREES_COUNT; index++)); do
        path="${RATTRAP_CREATED_TREES[$index]}"
        [[ ! -L "$path" && ( ! -e "$path" || -d "$path" ) ]] || return 3
    done
    for ((index=0; index<RATTRAP_CREATED_DIRS_COUNT; index++)); do
        path="${RATTRAP_CREATED_DIRS[$index]}"
        [[ ! -L "$path" && ( ! -e "$path" || -d "$path" ) ]] || return 3
    done

    for ((index=RATTRAP_CREATED_TREES_COUNT - 1; index >= 0; index--)); do
        path="${RATTRAP_CREATED_TREES[$index]}"
        [[ ! -e "$path" ]] || /bin/rm -rf "$path" || return 3
    done
    for ((index=RATTRAP_CREATED_FILES_COUNT - 1; index >= 0; index--)); do
        path="${RATTRAP_CREATED_FILES[$index]}"
        [[ ! -e "$path" ]] || /bin/rm -f "$path" || return 3
    done
    for ((index=RATTRAP_CREATED_DIRS_COUNT - 1; index >= 0; index--)); do
        path="${RATTRAP_CREATED_DIRS[$index]}"
        [[ ! -e "$path" ]] || /bin/rmdir "$path" || return 3
    done
    return 0
}
