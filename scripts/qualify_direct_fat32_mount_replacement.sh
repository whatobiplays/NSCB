#!/usr/bin/env bash
set -Eeuo pipefail

: "${GITHUB_WORKSPACE:?}"
: "${NSCB_DIRECT_FAT32_ROOT:?}"
: "${NSCB_DIRECT_FAT32_LOOP:?}"
: "${RUNNER_TEMP:?}"

root="$NSCB_DIRECT_FAT32_ROOT"
mountpoint="$root/mount"
inspect_mount="$root/mount-replacement-inspect"
binary="$GITHUB_WORKSPACE/target/release/nscb"
source="$root/mount-replacement-source.nsp"
bundle="$mountpoint/nscb-mount-replacement.bundle"
segment="$bundle/$(basename "$source")/00"
replacement_image="$root/replacement-fat32.img"
original_loop="$NSCB_DIRECT_FAT32_LOOP"
uid="$(id -u)"
gid="$(id -g)"
marker="$root/mount-replaced"

test "$root" = "$RUNNER_TEMP/nscb-direct-fat32-qualification"
test -d "$root"
test ! -L "$root"
test ! -e "$source"
test ! -e "$replacement_image"
test ! -e "$bundle"
test ! -e "$inspect_mount"
test "$(id -u)" -ne 0
test "$(findmnt --noheadings --output SOURCE --mountpoint "$mountpoint")" = "$original_loop"
test "$(findmnt -T "$mountpoint" --noheadings --output FSTYPE)" = vfat

truncate -s 2G "$source"
truncate -s 512M "$replacement_image"
replacement_loop="$(sudo losetup --find --show "$replacement_image")"
sudo mkfs.fat -F 32 -s 8 "$replacement_loop"

XDG_STATE_HOME="$root/mount-replacement-state" \
  "$binary" split "$source" "$bundle" --json \
  > "$root/evidence/mount-replacement-result.json" \
  2> "$root/evidence/mount-replacement-stderr.txt" &
split_pid=$!

(
  stopped=0
  trap 'if [[ "$stopped" -eq 1 ]]; then kill -CONT "$split_pid" 2>/dev/null || true; kill -TERM "$split_pid" 2>/dev/null || true; fi' EXIT
  while kill -0 "$split_pid" 2>/dev/null; do
    if [[ -f "$segment" ]] && (( $(stat -c %s "$segment") >= 1048576 )); then
      if ! kill -STOP "$split_pid" 2>/dev/null; then
        echo 'The split process exited after writing its first segment block and before it could be paused.' >&2
        exit 1
      fi
      stopped=1
      for _ in {1..100}; do
        process_state="$(ps -o state= -p "$split_pid" 2>/dev/null || true)"
        [[ "$process_state" == *T* ]] && break
        sleep 0.001
      done
      if [[ "$process_state" != *T* ]]; then
        echo 'The split process did not enter the stopped state.' >&2
        exit 1
      fi
      sudo umount --lazy "$mountpoint"
      if findmnt --noheadings --mountpoint "$mountpoint" >/dev/null; then
        echo 'The original mount remains attached at the replacement path.' >&2
        exit 1
      fi
      sudo mount -t vfat \
        -o "uid=$uid,gid=$gid,umask=077" \
        "$replacement_loop" "$mountpoint"
      test "$(findmnt --noheadings --output SOURCE --mountpoint "$mountpoint")" = "$replacement_loop"
      test "$(findmnt -T "$mountpoint" --noheadings --output FSTYPE)" = vfat
      printf 'original_loop=%s\nreplacement_loop=%s\nmountpoint=%s\ntrigger=segment_00_one_mib\nsplit_state_at_replacement=%s\n' \
        "$original_loop" "$replacement_loop" "$mountpoint" "$process_state" \
        > "$root/evidence/mount-replacement-mounts.txt"
      kill -CONT "$split_pid"
      stopped=0
      touch "$marker"
      exit 0
    fi
    sleep 0.001
  done
  echo 'The split process exited before the mount replacement trigger.' >&2
  exit 1
) &
watcher_pid=$!

set +e
wait "$watcher_pid"
watcher_status=$?
if [[ "$watcher_status" -ne 0 ]]; then
  kill -TERM "$split_pid" 2>/dev/null || true
fi
wait "$split_pid"
split_status=$?
set -e

printf 'split_exit_status=%s\nwatcher_exit_status=%s\nordinary_user=%s uid=%s\n' \
  "$split_status" "$watcher_status" "$(id -un)" "$uid" \
  >> "$root/evidence/mount-replacement-mounts.txt"
test "$split_status" -ne 0
test "$watcher_status" -eq 0
test -f "$marker"
test "$(findmnt --noheadings --output SOURCE --mountpoint "$mountpoint")" = "$replacement_loop"

journal_name="$(python3 - "$root/evidence/mount-replacement-result.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    document = json.load(stream)
assert document["kind"] == "job.result", document
result = document["result"]
assert result["state"] == "failed", result
assert result["outcome"] is None, result
assert result["split_publication_state"] == "visible_incomplete", result
assert result["split_receipt_commit"] == "not_attempted", result
assert result["split_receipt_attribution"] == "not_attempted", result
assert "provisional_output_visible" in result["milestones"], result
assert "published" not in result["milestones"], result
journals = [
    artifact
    for artifact in result["artifacts"]
    if artifact["relative_name"].startswith(".nscb-split-direct-")
    and artifact["relative_name"].endswith(".journal")
]
assert len(journals) == 1, journals
journal_artifact = journals[0]
assert journal_artifact["role"] == "uncertain_entry", journal_artifact
assert journal_artifact["parent_identity_matches"] is False, journal_artifact
assert journal_artifact["path_identity_matches"] is None, journal_artifact
assert journal_artifact["retained"] is False, journal_artifact
journal = journal_artifact["relative_name"]
assert journal.startswith(".nscb-split-direct-") and journal.endswith(".journal"), journal
print(journal)
PY
)"

mkdir "$inspect_mount"
sudo umount "$mountpoint"
sudo mount -t vfat -o ro "$original_loop" "$inspect_mount"
partial_bundle="$inspect_mount/nscb-mount-replacement.bundle"
partial_segment="$partial_bundle/$(basename "$source")/00"
test -d "$partial_bundle"
test -f "$partial_segment"
test ! -e "$partial_bundle/$(basename "$source").nscb-split.json"
test -f "$inspect_mount/$journal_name"
partial_bytes="$(stat -c %s "$partial_segment")"
test "$partial_bytes" -ge 1048576
test "$partial_bytes" -lt 2147483648
{
  printf 'retained_journal=%s\n' "$journal_name"
  printf 'retained_partial_segment_bytes=%s\n' "$partial_bytes"
  printf 'manifest_present=false\nreceipt_issued=false\n'
} | tee "$root/evidence/mount-replacement-preservation.txt"
sudo umount "$inspect_mount"
sudo mount -t vfat \
  -o "uid=$uid,gid=$gid,umask=077" \
  "$original_loop" "$mountpoint"
test "$(findmnt --noheadings --output SOURCE --mountpoint "$mountpoint")" = "$original_loop"
test "$(findmnt -T "$mountpoint" --noheadings --output FSTYPE)" = vfat
sudo losetup --detach "$replacement_loop"
