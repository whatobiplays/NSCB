#!/usr/bin/env python3
"""Verify exact Split inventories and source bytes without traversing symlinks or ``..`` paths."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path


def hash_file(path: Path) -> tuple[int, str]:
    """Hash a regular file and reject reported changes during the read."""
    path_identity = _checked_path_identity(path, directory=False)
    digest = hashlib.sha256()
    length = 0
    with path.open("rb") as stream:
        descriptor_identity = _metadata_identity(os.fstat(stream.fileno()))
        if descriptor_identity != path_identity:
            differences = _identity_differences(path_identity, descriptor_identity)
            raise ValueError(f"source changed before readback ({differences})")
        while block := stream.read(8 * 1024 * 1024):
            digest.update(block)
            length += len(block)
        if _metadata_identity(os.fstat(stream.fileno())) != descriptor_identity:
            raise ValueError("source changed during readback")
    _require_path_identity(
        path,
        descriptor_identity,
        directory=False,
        description="source",
    )
    return length, digest.hexdigest()


def _metadata_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int]:
    """Return stable path metadata for detecting replacement during readback."""
    stable_timestamp_ns = metadata.st_ctime_ns
    if os.name == "nt":
        stable_timestamp_ns = getattr(metadata, "st_birthtime_ns", stable_timestamp_ns)
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_size,
        metadata.st_mtime_ns,
        stable_timestamp_ns,
    )


def _identity_differences(
    expected: tuple[int, int, int, int, int, int],
    actual: tuple[int, int, int, int, int, int],
) -> str:
    """List fields that differ between expected and actual file identities."""
    fields = ("device", "inode", "mode", "size", "mtime_ns", "stable_timestamp_ns")
    return ", ".join(
        f"{name}: expected={expected_value} actual={actual_value}"
        for name, expected_value, actual_value in zip(fields, expected, actual, strict=True)
        if expected_value != actual_value
    )


def _checked_path_identity(path: Path, *, directory: bool) -> tuple[int, int, int, int, int, int]:
    metadata = path.lstat()
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected_type(metadata.st_mode):
        description = "directory" if directory else "regular file"
        raise ValueError(f"readback path must remain a {description}")
    return _metadata_identity(metadata)


def _require_path_identity(
    path: Path,
    expected: tuple[int, int, int, int, int, int],
    *,
    directory: bool,
    description: str,
) -> None:
    if _checked_path_identity(path, directory=directory) != expected:
        raise ValueError(f"{description} changed during readback")


def exact_entries(directory: Path, expected: set[str], description: str) -> list[str]:
    actual = sorted(entry.name for entry in directory.iterdir())
    expected_names = sorted(expected)
    if len(actual) != len(expected_names) or actual != expected_names:
        raise ValueError(
            f"{description} entries mismatch: expected {expected_names}, found {actual}"
        )
    return actual


def reject_symlinked_ancestors(path: Path, description: str) -> None:
    if ".." in path.parts:
        raise ValueError(f"{description} path must not contain parent traversal components")
    absolute = path if path.is_absolute() else Path.cwd() / path
    current = Path(absolute.anchor)
    for component in absolute.parts[1:]:
        if component in ("", "."):
            continue
        if component == "..":
            current = current.parent
            continue
        current /= component
        try:
            is_symlink = stat.S_ISLNK(current.lstat().st_mode)
        except OSError as error:
            raise ValueError(f"cannot inspect {description} path components") from error
        if is_symlink:
            raise ValueError(f"{description} path must not traverse a symbolic link")


def checked_layout(
    bundle_dir: Path, inner_dir: Path, manifest_path: Path
) -> tuple[Path, Path, list[str], list[str]]:
    reject_symlinked_ancestors(bundle_dir, "outer bundle")
    if bundle_dir.is_symlink():
        raise ValueError("outer bundle directory must not be a symbolic link")
    bundle_root = bundle_dir.resolve(strict=True)
    if not bundle_root.is_dir():
        raise ValueError("outer bundle path must be a directory")
    if inner_dir.parent.resolve(strict=True) != bundle_root:
        raise ValueError("Split directory must be a direct child of the outer bundle")
    if manifest_path.parent.resolve(strict=True) != bundle_root:
        raise ValueError("manifest must be a direct child of the outer bundle")

    outer_entries = exact_entries(
        bundle_root,
        {inner_dir.name, manifest_path.name},
        "outer bundle",
    )
    if inner_dir.is_symlink():
        raise ValueError("Split directory must not be a symbolic link")
    resolved_inner = inner_dir.resolve(strict=True)
    if not resolved_inner.is_dir() or resolved_inner.parent != bundle_root:
        raise ValueError("Split directory must be a directory inside the outer bundle")
    if manifest_path.is_symlink():
        raise ValueError("manifest must not be a symbolic link")
    resolved_manifest = manifest_path.resolve(strict=True)
    if not resolved_manifest.is_file() or resolved_manifest.parent != bundle_root:
        raise ValueError("manifest must be a regular file inside the outer bundle")
    expected_outer_entries = sorted({inner_dir.name, manifest_path.name})
    return resolved_inner, resolved_manifest, outer_entries, expected_outer_entries


def checked_segments(
    manifest: object, inner_dir: Path
) -> tuple[
    list[tuple[dict[str, object], Path, tuple[int, int, int, int, int, int]]],
    list[str],
    list[str],
]:
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    segments = manifest.get("segments")
    if not isinstance(segments, list) or not segments or len(segments) > 100:
        raise ValueError("manifest must declare between 1 and 100 segments")

    expected_names: list[str] = []
    for index, member in enumerate(segments):
        if not isinstance(member, dict):
            raise ValueError("each manifest segment must be an object")
        name = member.get("name")
        expected_name = f"{index:02d}"
        if name != expected_name:
            raise ValueError("manifest segment names must be sequential canonical basenames")
        expected_names.append(expected_name)

    inner_root = inner_dir.resolve(strict=True)
    actual_names = sorted(entry.name for entry in inner_root.iterdir())
    if actual_names != expected_names:
        raise ValueError(
            "Split directory entries mismatch: "
            f"expected {sorted(expected_names)}, found {actual_names}"
        )

    checked: list[
        tuple[dict[str, object], Path, tuple[int, int, int, int, int, int]]
    ] = []
    for member, expected_name in zip(segments, expected_names, strict=True):
        if type(member.get("size_bytes")) is not int or member["size_bytes"] < 0:
            raise ValueError(f"manifest segment {expected_name} has an invalid size")
        digest = member.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64 or any(
            char not in "0123456789abcdef" for char in digest
        ):
            raise ValueError(f"manifest segment {expected_name} has an invalid SHA-256 digest")

        member_path = inner_root / expected_name
        resolved_path = member_path.resolve(strict=True)
        if (
            member_path.is_symlink()
            or resolved_path.parent != inner_root
            or not resolved_path.is_file()
        ):
            raise ValueError(
                f"manifest segment {expected_name} is not a regular file inside the Split directory"
            )
        checked.append(
            (member, member_path, _checked_path_identity(resolved_path, directory=False))
        )
    return checked, actual_names, expected_names


def read_back(
    source: Path,
    bundle_dir: Path,
    inner_dir: Path,
    manifest_path: Path,
    candidate: str,
) -> dict[str, object]:
    reject_symlinked_ancestors(source, "source")
    inner_root, manifest_file, outer_entries, expected_outer_entries = checked_layout(
        bundle_dir, inner_dir, manifest_path
    )
    bundle_identity = _checked_path_identity(inner_root.parent, directory=True)
    inner_identity = _checked_path_identity(inner_root, directory=True)
    manifest_identity = _checked_path_identity(manifest_file, directory=False)
    source_identity = _checked_path_identity(source, directory=False)
    with manifest_file.open("rb") as manifest_stream:
        descriptor_identity = _metadata_identity(os.fstat(manifest_stream.fileno()))
        if descriptor_identity != manifest_identity:
            differences = _identity_differences(manifest_identity, descriptor_identity)
            raise ValueError(f"manifest changed before readback ({differences})")
        manifest_bytes = manifest_stream.read()
        if _metadata_identity(os.fstat(manifest_stream.fileno())) != manifest_identity:
            raise ValueError("manifest changed during readback")
    manifest = json.loads(manifest_bytes)
    segments, inner_entries, expected_inner_entries = checked_segments(manifest, inner_root)
    source_length, source_hash = hash_file(source)
    logical_hash = hashlib.sha256()
    logical_length = 0
    parts: list[dict[str, object]] = []

    segment_identities = []
    for member, member_path, expected_identity in segments:
        member_digest = hashlib.sha256()
        member_length = 0
        with member_path.open("rb") as stream:
            descriptor_identity = _metadata_identity(os.fstat(stream.fileno()))
            if descriptor_identity != expected_identity:
                differences = _identity_differences(expected_identity, descriptor_identity)
                raise ValueError(
                    f"manifest segment {member['name']} changed before readback ({differences})"
                )
            while block := stream.read(8 * 1024 * 1024):
                member_digest.update(block)
                logical_hash.update(block)
                member_length += len(block)
                logical_length += len(block)
            if _metadata_identity(os.fstat(stream.fileno())) != expected_identity:
                raise ValueError(f"manifest segment {member['name']} changed during readback")
        _require_path_identity(
            member_path,
            expected_identity,
            directory=False,
            description=f"manifest segment {member['name']}",
        )
        segment_identities.append((member_path, expected_identity, member["name"]))
        member_hash = member_digest.hexdigest()
        parts.append(
            {
                "name": member["name"],
                "length": member_length,
                "manifest_length": member["size_bytes"],
                "sha256": member_hash,
                "manifest_sha256": member["sha256"],
                "matches_manifest": member_length == member["size_bytes"]
                and member_hash == member["sha256"],
            }
        )

    manifest_length = len(manifest_bytes)
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    for member_path, identity, name in segment_identities:
        _require_path_identity(
            member_path,
            identity,
            directory=False,
            description=f"manifest segment {name}",
        )
    _require_path_identity(
        manifest_file,
        manifest_identity,
        directory=False,
        description="manifest",
    )
    _require_path_identity(
        inner_root.parent,
        bundle_identity,
        directory=True,
        description="outer bundle",
    )
    _require_path_identity(
        inner_root,
        inner_identity,
        directory=True,
        description="Split directory",
    )
    outer_entries = exact_entries(
        inner_root.parent, set(expected_outer_entries), "outer bundle"
    )
    inner_entries = exact_entries(inner_root, set(expected_inner_entries), "Split directory")
    _require_path_identity(
        source,
        source_identity,
        directory=False,
        description="source",
    )
    source_manifest = manifest.get("source") if isinstance(manifest, dict) else None
    if not isinstance(source_manifest, dict):
        raise ValueError("manifest source record must be a JSON object")
    source_matches_manifest = (
        source_manifest.get("size_bytes") == source_length
        and source_manifest.get("sha256") == source_hash
    )
    stream_hash = logical_hash.hexdigest()
    stream_matches_source = logical_length == source_length and stream_hash == source_hash
    parts_match_manifest = all(part["matches_manifest"] for part in parts)
    inventories_match = (
        outer_entries == expected_outer_entries
        and inner_entries == expected_inner_entries
    )

    return {
        "candidate": candidate,
        "source_length": source_length,
        "source_sha256": source_hash,
        "reconstructed_length": logical_length,
        "reconstructed_sha256": stream_hash,
        "reconstructed_matches_source": stream_matches_source,
        "segments_match_manifest": parts_match_manifest,
        "manifest_matches_source": source_matches_manifest,
        "manifest_length": manifest_length,
        "manifest_sha256": manifest_hash,
        "outer_entries": outer_entries,
        "expected_outer_entries": expected_outer_entries,
        "split_entries": inner_entries,
        "expected_split_entries": expected_inner_entries,
        "inventories_match": inventories_match,
        "segments": parts,
        "method": "Independent ordered stream readback with Python standard-library hashing",
        "matches": inventories_match
        and stream_matches_source
        and parts_match_manifest
        and source_matches_manifest,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--bundle-dir", type=Path, required=True)
    parser.add_argument("--inner-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()

    try:
        report = read_back(
            args.source,
            args.bundle_dir,
            args.inner_dir,
            args.manifest,
            args.candidate,
        )
    except (OSError, ValueError, json.JSONDecodeError) as error:
        report = {
            "candidate": args.candidate,
            "matches": False,
            "failure": str(error),
        }
        try:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        except OSError as report_error:
            parser.exit(
                2,
                f"readback failed: {error}; failure report could not be written: {report_error}\n",
            )
        print(f"readback failed: {error}", file=sys.stderr)
        return 1

    report_text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    try:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(report_text, encoding="utf-8")
    except OSError as report_error:
        parser.exit(
            2,
            f"readback result report could not be written: {report_error}\n",
        )
    print(f"candidate={args.candidate[:8]} match={report['matches']}")
    return 0 if report["matches"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
