#!/bin/sh
set -eu

# Run the candidate as the ordinary user and record the mounted-volume evidence.
candidate=f2e4b3464e615cff609211df2e3b0368d93a0296
root=/home/daniel/nscb-fat32-a2.7q6co7/qualification-f2e4b34
mount=/home/daniel/nscb-fat32-a2.7q6co7/mount
bundle="$mount/nscb-f2e4b34.bundle"
inner="$bundle/qualification-source.nsp"
manifest="$bundle/qualification-source.nsp.nscb-split.json"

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
    sha256sum "$root/nscb" "$root/qualification-source.nsp"
} > "$root/preflight.txt"

if [ -e "$bundle" ]; then
    printf '%s\n' 'destination already exists' > "$root/preflight-error.txt"
    exit 3
fi

set +e
HOME="$root/home" USERPROFILE="$root/home" XDG_CONFIG_HOME="$root/home/.config" \
    "$root/nscb" split "$root/qualification-source.nsp" "$bundle" --json \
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
    "$root/nscb" resolve --json "$bundle" \
    > "$root/resolve-result.json" 2> "$root/resolve-stderr.txt"
resolve_status=$?
set -e
printf '%s\n' "$resolve_status" > "$root/resolve-exit-status.txt"

set +e
python3 -B "$root/independent-logical-stream-readback.py" \
    --candidate "$candidate" \
    --source "$root/qualification-source.nsp" \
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
