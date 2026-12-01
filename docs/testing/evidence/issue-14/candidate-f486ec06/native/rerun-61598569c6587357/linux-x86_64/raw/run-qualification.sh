#!/bin/sh
set -eu

# Run the candidate as the ordinary user and record the mounted-volume evidence.
candidate=f486ec06e1380d7ff135932ff05f788aac0ccf18
fixture_root=/home/daniel/nscb-fat32-a2.7q6co7/qualification-f486ec06
root=/home/daniel/nscb-fat32-a2.7q6co7/qualification-rerun-61598569c6587357
mount=/home/daniel/nscb-fat32-a2.7q6co7/mount
bundle="$mount/nscb-f486ec06.bundle"
inner="$bundle/qualification-source.nsp"
manifest="$bundle/qualification-source.nsp.nscb-split.json"
expected_binary_sha256=8d819a7abf17bd5b1b1b57037f16fbe7a16e57f939ecdc8302f761d39005f478
expected_source_sha256=49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94

mkdir -p "$root/home"

record_output_and_mount() {
    if [ -e "$bundle" ]; then
        ls -laR "$bundle" > "$root/output-inventory.txt"
    else
        printf '%s\n' 'destination absent' > "$root/output-inventory.txt"
    fi
    {
        date -Is
        findmnt -n -o SOURCE,FSTYPE,UUID,TARGET -T "$mount"
        df -B1 --output=avail,size "$mount"
        stat -c '%t:%T %n' /dev/loop28
        readlink -f /sys/dev/block/7:28
        cat /sys/block/loop28/loop/backing_file
    } > "$root/postflight.txt"
}

{
    date -Is
    uname -m
    id
    findmnt -n -o SOURCE,FSTYPE,UUID,TARGET -T "$mount"
    df -B1 --output=avail,size "$mount"
    stat -c '%t:%T %n' /dev/loop28
    readlink -f /sys/dev/block/7:28
    cat /sys/block/loop28/loop/backing_file
    findmnt -n -o SOURCE,FSTYPE,TARGET -T "$root"
    df -B1 --output=avail,size "$root"
    sha256sum "$fixture_root/nscb" "$fixture_root/qualification-source.nsp"
} > "$root/preflight.txt"

if [ -e "$bundle" ]; then
    printf '%s\n' 'destination already exists' > "$root/preflight-error.txt"
    exit 3
fi
if [ "$(sha256sum "$fixture_root/nscb" | awk '{print $1}')" != "$expected_binary_sha256" ]; then
    printf '%s\n' 'candidate binary digest mismatch' > "$root/preflight-error.txt"
    exit 4
fi
if [ "$(sha256sum "$fixture_root/qualification-source.nsp" | awk '{print $1}')" != "$expected_source_sha256" ]; then
    printf '%s\n' 'source fixture digest mismatch' > "$root/preflight-error.txt"
    exit 5
fi

set +e
HOME="$root/home" USERPROFILE="$root/home" XDG_CONFIG_HOME="$root/home/.config" \
    "$fixture_root/nscb" split "$fixture_root/qualification-source.nsp" "$bundle" --json \
    > "$root/split-result.json" 2> "$root/split-stderr.txt"
split_status=$?
set -e
printf '%s\n' "$split_status" > "$root/split-exit-status.txt"
if [ "$split_status" -ne 0 ]; then
    record_output_and_mount
    exit "$split_status"
fi

set +e
HOME="$root/home" USERPROFILE="$root/home" XDG_CONFIG_HOME="$root/home/.config" \
    "$fixture_root/nscb" resolve --json "$bundle" \
    > "$root/resolve-result.json" 2> "$root/resolve-stderr.txt"
resolve_status=$?
set -e
printf '%s\n' "$resolve_status" > "$root/resolve-exit-status.txt"

set +e
python3 -B "$fixture_root/independent-logical-stream-readback.py" \
    --candidate "$candidate" \
    --source "$fixture_root/qualification-source.nsp" \
    --inner-dir "$inner" \
    --manifest "$manifest" \
    --report "$root/independent-readback.json" \
    > "$root/readback-summary.txt" 2> "$root/readback-stderr.txt"
readback_status=$?
set -e
printf '%s\n' "$readback_status" > "$root/readback-exit-status.txt"

record_output_and_mount

if [ "$resolve_status" -ne 0 ]; then
    exit "$resolve_status"
fi
exit "$readback_status"
