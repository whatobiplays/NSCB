import hashlib
import json
import pathlib
import sys

source = pathlib.Path(sys.argv[1])
bundle = pathlib.Path(sys.argv[2])
split_result_path = pathlib.Path(sys.argv[3])
resolve_result_path = pathlib.Path(sys.argv[4])
active_result_path = pathlib.Path(sys.argv[5])
report_path = pathlib.Path(sys.argv[6])
inner = bundle / "qualification-source.nsp"
manifest = bundle / "qualification-source.nsp.nscb-split.json"
expected_source = "49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94"
expected_segments = {
    "00": (4294901760, "7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d"),
    "01": (65536, "eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed"),
}


def measure(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            size += len(block)
            digest.update(block)
    return size, digest.hexdigest()


def load_result(path):
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["kind"] in ("job.result", "input_resolution.result"), document
    return document["result"]


result = load_result(split_result_path)
assert result["state"] == "succeeded" and result["outcome"] == "split_created", result
assert result["split_publication_state"] == "source_backed_qualified", result
assert result["split_receipt_commit"] == "confirmed_committed", result
assert result["split_receipt_attribution"] == "confirmed_after_issue_attempt", result
assert sorted(path.name for path in bundle.iterdir()) == [
    "qualification-source.nsp",
    "qualification-source.nsp.nscb-split.json",
]
assert sorted(path.name for path in inner.iterdir()) == ["00", "01"]
assert not any(path.is_symlink() or not path.is_file() for path in inner.iterdir())
source_size, source_hash = measure(source)
assert (source_size, source_hash) == (4294967296, expected_source)
segments = []
reconstructed_digest = hashlib.sha256()
reconstructed_size = 0
for name, expected in expected_segments.items():
    size, digest = measure(inner / name)
    assert (size, digest) == expected, (name, size, digest)
    with (inner / name).open("rb") as stream:
        while block := stream.read(1024 * 1024):
            reconstructed_size += len(block)
            reconstructed_digest.update(block)
    segments.append({"name": name, "bytes": size, "sha256": digest})
manifest_size, manifest_hash = measure(manifest)
assert (manifest_size, manifest_hash) == (
    526,
    "17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3",
)
assert (reconstructed_size, reconstructed_digest.hexdigest()) == (source_size, source_hash)

journal_artifacts = [
    artifact
    for artifact in result["artifacts"]
    if artifact["role"] == "split_transaction_journal"
    and artifact["relative_name"].endswith(".journal")
]
assert len(journal_artifacts) == 1, journal_artifacts
journal_artifact = journal_artifacts[0]
assert journal_artifact["parent_identity_matches"] is True
assert journal_artifact["path_identity_matches"] is True
journal = bundle.parent / journal_artifact["relative_name"]
assert pathlib.Path(journal_artifact["path"]) == journal
records = [
    json.loads(line)
    for line in journal.read_text(encoding="utf-8").splitlines()
    if line.strip()
]
assert records[0]["phase"] == records[1]["phase"] == "prepared"
assert records[0]["journal_identity"] is None
assert records[1]["journal_identity"]
assert records[1]["journal_identity"] == records[-1]["journal_identity"]
assert records[-1]["phase"] == "completed"

states = []
for record in records:
    named = {}
    for artifact in record.get("artifacts", []):
        parts = [
            bytes.fromhex(value).decode("utf-8", errors="replace")
            for value in artifact.get("relative_path_hex", [])
        ]
        if parts and parts[-1] in ("00", "01", "qualification-source.nsp.nscb-split.json"):
            named[parts[-1]] = artifact.get("state", {}).get("state")
    if named:
        states.append((record["phase"], named))
manifest_created = next(
    index
    for index, (_, state) in enumerate(states)
    if state.get("qualification-source.nsp.nscb-split.json") != "planned"
)
previous = states[manifest_created - 1][1]
assert previous.get("00") == previous.get("01") == "verified", previous
assert previous.get("qualification-source.nsp.nscb-split.json") == "planned", previous

resolved = load_result(resolve_result_path)
inputs = resolved["inputs"]
assert len(inputs) == 1, inputs
qualification = inputs[0]["qualification"]
assert qualification["kind"] == "local_split_receipt", qualification
assert qualification["original_size_bytes"] == source_size, qualification
assert qualification["original_sha256"] == source_hash, qualification
active = load_result(active_result_path)
assert active["state"] == "succeeded" and active["outcome"] == "already_up_to_date", active
assert active["split_publication_state"] == "source_backed_qualified", active
assert active["split_receipt_commit"] == "confirmed_committed", active
assert active["split_receipt_attribution"] == "existing_active_receipt", active
assert active["artifacts"] == [], active

report = {
    "state": result["state"],
    "outcome": result["outcome"],
    "publication_state": result["split_publication_state"],
    "receipt_commit": result["split_receipt_commit"],
    "receipt_attribution": result["split_receipt_attribution"],
    "archive_attribute_status": result.get("split_archive_attribute_status"),
    "source_bytes": source_size,
    "source_sha256": source_hash,
    "segments": segments,
    "reconstructed_bytes": reconstructed_size,
    "reconstructed_sha256": reconstructed_digest.hexdigest(),
    "manifest_bytes": manifest_size,
    "manifest_sha256": manifest_hash,
    "journal": journal.name,
    "journal_record_count": len(records),
    "journal_initial_unbound": True,
    "journal_final_phase": records[-1]["phase"],
    "manifest_created_after_segments_verified": True,
    "resolver_qualification": qualification["kind"],
    "existing_receipt_reuse": active["split_receipt_attribution"],
    "external_consumer_visibility": "not tested",
    "power_loss_durability": "not established",
}
report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(report, sort_keys=True))
