#!/bin/sh
set -eu

repo=/Users/daniel/.codex/worktrees/issue-14-direct-fat32-publication/NSCB
candidate=f486ec06e1380d7ff135932ff05f788aac0ccf18
fixture_root="$repo/target/issue14-native-qualification-20261130"
root="$repo/target/issue14-native-qualification-rerun-61598569c6587357"
mount="$repo/target/issue14-native-qualification-d11a23f/mount"
source="$fixture_root/qualification-source.nsp"
binary="$repo/target/release/nscb"
raw="$repo/docs/testing/evidence/issue-14/candidate-f486ec06/native/rerun-61598569c6587357/macos/raw"
bundle="$mount/nscb-f486ec06.bundle"
inner="$bundle/qualification-source.nsp"
manifest="$bundle/qualification-source.nsp.nscb-split.json"

mkdir -p "$root/home" "$raw"
if [ -e "$bundle" ]; then
    printf '%s\n' 'selected destination already exists' > "$raw/preflight-error.txt"
    exit 3
fi

{
    date -u '+%Y-%m-%dT%H:%M:%SZ'
    sw_vers
    uname -a
    id
    diskutil info "$mount"
    df -Pk "$source" "$mount"
    stat -f '%z %N' "$source"
    shasum -a 256 "$source" "$binary"
    "$binary" --version
} > "$raw/preflight.txt" 2>&1

source_size=$(stat -f '%z' "$source")
source_sha256=$(shasum -a 256 "$source" | awk '{print $1}')
binary_sha256=$(shasum -a 256 "$binary" | awk '{print $1}')
volume_uuid=$(diskutil info "$mount" | sed -n 's/.*Volume UUID: *//p' | tr -d '[:space:]')
available_kib=$(df -Pk "$mount" | awk 'NR == 2 { print $4 }')

if [ "$source_size" -ne 4294967296 ] || [ "$source_sha256" != 49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94 ]; then
    printf '%s\n' 'source fixture identity mismatch' > "$raw/preflight-error.txt"
    exit 4
fi
if [ "$binary_sha256" != e07ceaaa2ab602cc4b9932635a2ad096097a5c7f8aea3a14313d728beef4955f ]; then
    printf '%s\n' 'candidate binary digest mismatch' > "$raw/preflight-error.txt"
    exit 5
fi
if [ "$volume_uuid" != EA89EC7F-F34B-3AF5-A65E-AAB3A456FA2F ] || [ "$available_kib" -lt 5242880 ]; then
    printf '%s\n' 'FAT32 fixture identity or free-space check failed' > "$raw/preflight-error.txt"
    exit 6
fi

export HOME="$root/home"
export XDG_CONFIG_HOME="$root/home/.config"

if "$binary" split "$source" "$bundle" --json > "$raw/split-result.json" 2> "$raw/split-stderr.txt"; then
    split_status=0
else
    split_status=$?
fi
printf '%s\n' "$split_status" > "$raw/split-exit-status.txt"

resolve_status=not_run
readback_status=not_run
if [ "$split_status" -eq 0 ]; then
    if "$binary" resolve --json "$bundle" > "$raw/resolve-result.json" 2> "$raw/resolve-stderr.txt"; then
        resolve_status=0
    else
        resolve_status=$?
    fi
    printf '%s\n' "$resolve_status" > "$raw/resolve-exit-status.txt"

    if python3 -B "$repo/docs/testing/evidence/issue-14/candidate-f486ec06/native/rerun-61598569c6587357/independent-logical-stream-readback.py" \
        --candidate "$candidate" --source "$source" --inner-dir "$inner" --manifest "$manifest" \
        --report "$raw/independent-readback.json" > "$raw/readback-summary.txt" 2> "$raw/readback-stderr.txt"; then
        readback_status=0
    else
        readback_status=$?
    fi
    printf '%s\n' "$readback_status" > "$raw/readback-exit-status.txt"
fi

if [ -e "$bundle" ]; then
    find "$bundle" -type f -exec shasum -a 256 {} \; > "$raw/output-inventory.txt"
else
    printf '%s\n' 'destination absent' > "$raw/output-inventory.txt"
fi
find "$mount" -type f -name '.nscb-split-direct-*.journal' -print > "$raw/journal-paths.txt"
journal_path=$(find "$mount" -type f -name '.nscb-split-direct-*.journal' -print -quit)
if [ -n "$journal_path" ]; then
    cp "$journal_path" "$raw/transaction-journal.bin"
fi
trust_state="$HOME/Library/Application Support/NSCB"
if [ -d "$trust_state" ]; then
    cp -R "$trust_state" "$raw/trust-state"
fi
{
    date -u '+%Y-%m-%dT%H:%M:%SZ'
    diskutil info "$mount"
    df -Pk "$mount"
} > "$raw/postflight.txt" 2>&1

if [ "$split_status" -ne 0 ]; then exit "$split_status"; fi
if [ "$resolve_status" -ne 0 ]; then exit "$resolve_status"; fi
exit "$readback_status"
