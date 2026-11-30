#!/usr/bin/env python3
"""Verify a canonical Split bundle against its original source bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def hash_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    length = 0
    with path.open("rb") as stream:
        while block := stream.read(8 * 1024 * 1024):
            digest.update(block)
            length += len(block)
    return length, digest.hexdigest()


def read_back(source: Path, inner_dir: Path, manifest_path: Path, candidate: str) -> dict[str, object]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    source_length, source_hash = hash_file(source)
    logical_hash = hashlib.sha256()
    logical_length = 0
    parts: list[dict[str, object]] = []

    # Read destination members in the manifest's declared order.
    for member in manifest["segments"]:
        member_path = inner_dir / member["name"]
        member_digest = hashlib.sha256()
        member_length = 0
        with member_path.open("rb") as stream:
            while block := stream.read(8 * 1024 * 1024):
                member_digest.update(block)
                logical_hash.update(block)
                member_length += len(block)
                logical_length += len(block)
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

    manifest_length, manifest_hash = hash_file(manifest_path)
    source_matches_manifest = manifest["source"]["size_bytes"] == source_length and manifest["source"][
        "sha256"
    ] == source_hash
    stream_hash = logical_hash.hexdigest()
    stream_matches_source = logical_length == source_length and stream_hash == source_hash
    parts_match_manifest = all(part["matches_manifest"] for part in parts)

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
        "segments": parts,
        "method": "Independent ordered stream readback with Python standard-library hashing",
        "matches": stream_matches_source and parts_match_manifest and source_matches_manifest,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--inner-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()

    report = read_back(args.source, args.inner_dir, args.manifest, args.candidate)
    report_text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(report_text, encoding="utf-8")
    print(f"candidate={args.candidate[:8]} match={report['matches']}")
    return 0 if report["matches"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
