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

# Conservative ACL policy for the lock namespace: even inherited deny ACLs
# require explicit review rather than admitting an unseen delete/write grant.
rattrap_transaction_no_acl() {
    local listing
    listing="$(LC_ALL=C /bin/ls -lde "$1")" || return 1
    [[ "${listing%% *}" != *+* && "$listing" != *$'\n'* ]]
}

# Acquire an exclusive BSD lock on a persistent file. The caller chooses the
# path and expected UID so the same primitive can be exercised in root-free
# fixtures; production supplies its fixed root-owned Library path and UID 0.
# On success FD 9 remains open in the caller and keeps the lock through cleanup.
# Return 2 for contention, 1 for an unsafe path or lock error, 0 when acquired.
rattrap_transaction_acquire_lock() {
    local lock_path="$1" expected_owner="$2" lockf_path="${3:-/usr/bin/lockf}"
    local parent current component owner mode links file_id fd_id status
    local -a components

    [[ "$lock_path" == /* && "$expected_owner" =~ ^[0-9]+$ && -x "$lockf_path" ]] || return 1
    parent="${lock_path%/*}"
    [[ -n "$parent" ]] || parent="/"
    current=""
    IFS='/' read -r -a components <<< "${parent#/}"
    for component in "${components[@]}"; do
        [[ -n "$component" ]] || continue
        current="$current/$component"
        [[ ! -L "$current" ]] || return 1
    done
    [[ -d "$parent" && ! -L "$parent" ]] || return 1
    owner="$(/usr/bin/stat -f '%u' "$parent")" || return 1
    mode="$(/usr/bin/stat -f '%Lp' "$parent")" || return 1
    [[ "$owner" == "$expected_owner" ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
    rattrap_transaction_no_acl "$parent" || return 1

    if [[ ! -e "$lock_path" && ! -L "$lock_path" ]]; then
        ( umask 077; set -C; : > "$lock_path" ) 2>/dev/null || {
            [[ -e "$lock_path" || -L "$lock_path" ]] || return 1
        }
    fi
    [[ ! -L "$lock_path" && -f "$lock_path" ]] || return 1
    rattrap_transaction_no_acl "$lock_path" || return 1
    owner="$(/usr/bin/stat -f '%u' "$lock_path")" || return 1
    mode="$(/usr/bin/stat -f '%Lp' "$lock_path")" || return 1
    links="$(/usr/bin/stat -f '%l' "$lock_path")" || return 1
    [[ "$owner" == "$expected_owner" && "$mode" == 600 && "$links" == 1 ]] || return 1

    exec 9>>"$lock_path" || return 1
    file_id="$(/usr/bin/stat -f '%i' "$lock_path")" || { exec 9>&-; return 1; }
    fd_id="$(/usr/bin/stat -L -f '%i' /dev/fd/9)" || { exec 9>&-; return 1; }
    [[ "$file_id" == "$fd_id" ]] || { exec 9>&-; return 1; }
    owner="$(/usr/bin/stat -f '%u' "$lock_path")" || { exec 9>&-; return 1; }
    mode="$(/usr/bin/stat -f '%Lp' "$lock_path")" || { exec 9>&-; return 1; }
    links="$(/usr/bin/stat -f '%l' "$lock_path")" || { exec 9>&-; return 1; }
    [[ "$owner" == "$expected_owner" && "$mode" == 600 && "$links" == 1 ]] || { exec 9>&-; return 1; }

    if "$lockf_path" -s -t 0 9; then
        file_id="$(/usr/bin/stat -f '%i' "$lock_path")" || { exec 9>&-; return 1; }
        fd_id="$(/usr/bin/stat -L -f '%i' /dev/fd/9)" || { exec 9>&-; return 1; }
        [[ "$file_id" == "$fd_id" ]] || { exec 9>&-; return 1; }
        return 0
    else
        status="$?"
        exec 9>&-
        [[ "$status" -eq 75 ]] && return 2
        return 1
    fi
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
