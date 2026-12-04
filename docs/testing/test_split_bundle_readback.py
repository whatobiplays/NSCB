"""Small synthetic checks for exact Split bundle readback."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import split_bundle_readback as readback
from split_bundle_readback import read_back


class SplitBundleReadbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory(
            dir=Path(tempfile.gettempdir()).resolve()
        )
        self.root = Path(self.temporary_directory.name)
        self.source = self.root / "source.nsp"
        self.bundle = self.root / "output.bundle"
        self.inner = self.bundle / "game.nsp"
        self.manifest = self.bundle / "game.nsp.nscb-split.json"
        self.source_bytes = b"small synthetic source stream"
        self.source.write_bytes(self.source_bytes)
        self.bundle.mkdir()
        self.inner.mkdir()
        chunks = (self.source_bytes[:11], self.source_bytes[11:])
        segments = []
        for index, content in enumerate(chunks):
            name = f"{index:02d}"
            (self.inner / name).write_bytes(content)
            segments.append(
                {
                    "name": name,
                    "size_bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
            )
        self.manifest.write_text(
            json.dumps(
                {
                    "source": {
                        "size_bytes": len(self.source_bytes),
                        "sha256": hashlib.sha256(self.source_bytes).hexdigest(),
                    },
                    "segments": segments,
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def verify(self) -> dict[str, object]:
        return read_back(
            self.source,
            self.bundle,
            self.inner,
            self.manifest,
            "synthetic",
        )

    def test_valid_bundle_matches_source_and_manifest(self) -> None:
        report = self.verify()

        self.assertTrue(report["matches"])
        self.assertTrue(report["reconstructed_matches_source"])
        self.assertTrue(report["segments_match_manifest"])
        self.assertTrue(report["manifest_matches_source"])
        self.assertEqual(report["outer_entries"], report["expected_outer_entries"])
        self.assertEqual(report["split_entries"], report["expected_split_entries"])

    def test_windows_metadata_identity_uses_birthtime(self) -> None:
        metadata = SimpleNamespace(
            st_dev=1,
            st_ino=2,
            st_mode=3,
            st_size=4,
            st_mtime_ns=5,
            st_ctime_ns=6,
            st_birthtime_ns=7,
        )

        with mock.patch.object(readback.os, "name", "nt"):
            self.assertEqual(
                readback._metadata_identity(metadata),
                (1, 2, 3, 4, 5, 7),
            )

    def test_manifest_replacement_during_readback_is_rejected(self) -> None:
        original_checked_segments = readback.checked_segments

        def replace_manifest_after_parse(manifest: object, inner_dir: Path):
            result = original_checked_segments(manifest, inner_dir)
            replacement = self.root / "replacement-manifest.json"
            replacement.write_bytes(self.manifest.read_bytes() + b"\n")
            os.replace(replacement, self.manifest)
            return result

        with mock.patch.object(
            readback,
            "checked_segments",
            side_effect=replace_manifest_after_parse,
        ):
            with self.assertRaisesRegex(ValueError, "manifest changed during readback"):
                self.verify()

    def test_manifest_mutation_before_open_reports_identity_mismatch(self) -> None:
        original_open = Path.open

        def mutate_manifest_before_open(path, *args, **kwargs):
            if path == self.manifest:
                with original_open(path, "rb") as stream:
                    replacement = stream.read() + b"\n"
                with original_open(path, "wb") as stream:
                    stream.write(replacement)
            return original_open(path, *args, **kwargs)

        with mock.patch.object(Path, "open", mutate_manifest_before_open):
            with self.assertRaisesRegex(
                ValueError,
                r"manifest changed before readback.*size",
            ):
                self.verify()

    @unittest.skipIf(os.name == "nt", "Windows cannot replace an open source file")
    def test_source_replacement_during_readback_is_rejected(self) -> None:
        original_open = Path.open
        replacement = self.root / "replacement-source.nsp"
        replacement.write_bytes(b"replacement source")

        class ReplacingReader:
            def __init__(self, stream):
                self.stream = stream
                self.replaced = False

            def __enter__(self):
                self.stream.__enter__()
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                return self.stream.__exit__(exc_type, exc_value, traceback)

            def fileno(self):
                return self.stream.fileno()

            def read(self, size=-1):
                content = self.stream.read(size)
                if content and not self.replaced:
                    os.replace(replacement, self_path)
                    self.replaced = True
                return content

        self_path = self.source

        def replace_source_when_opened(path, *args, **kwargs):
            stream = original_open(path, *args, **kwargs)
            if path == self_path:
                return ReplacingReader(stream)
            return stream

        with mock.patch.object(Path, "open", replace_source_when_opened):
            with self.assertRaisesRegex(ValueError, "source changed"):
                self.verify()

    def test_source_metadata_change_during_readback_is_rejected(self) -> None:
        original_open = Path.open
        original_fstat = os.fstat
        source_fd: int | None = None
        source_fstat_calls = 0

        def capture_source_descriptor(path, *args, **kwargs):
            nonlocal source_fd
            stream = original_open(path, *args, **kwargs)
            if path == self.source:
                source_fd = stream.fileno()
            return stream

        def change_source_descriptor_metadata(fd: int):
            nonlocal source_fstat_calls
            metadata = original_fstat(fd)
            if fd == source_fd:
                source_fstat_calls += 1
                if source_fstat_calls == 2:
                    return SimpleNamespace(
                        st_dev=metadata.st_dev,
                        st_ino=metadata.st_ino,
                        st_mode=metadata.st_mode,
                        st_size=metadata.st_size,
                        st_mtime_ns=metadata.st_mtime_ns + 2_000_000_000,
                        st_ctime_ns=metadata.st_ctime_ns,
                        st_birthtime_ns=getattr(
                            metadata,
                            "st_birthtime_ns",
                            metadata.st_ctime_ns,
                        ),
                    )
            return metadata

        with mock.patch.object(Path, "open", capture_source_descriptor):
            with mock.patch.object(
                readback.os,
                "fstat",
                change_source_descriptor_metadata,
            ):
                with self.assertRaisesRegex(ValueError, "source changed"):
                    self.verify()

    def test_source_mutation_before_open_reports_identity_mismatch(self) -> None:
        original_open = Path.open

        def mutate_source_before_open(path, *args, **kwargs):
            if path == self.source:
                with original_open(path, "wb") as stream:
                    stream.write(b"replacement source")
            return original_open(path, *args, **kwargs)

        with mock.patch.object(Path, "open", mutate_source_before_open):
            with self.assertRaisesRegex(
                ValueError,
                r"source changed before readback.*size",
            ):
                self.verify()

    def test_segment_mutation_before_open_reports_identity_mismatch(self) -> None:
        original_open = Path.open
        segment = self.inner / "00"

        def mutate_segment_before_open(path, *args, **kwargs):
            if path == segment:
                with original_open(path, "wb") as stream:
                    stream.write(b"replacement segment")
            return original_open(path, *args, **kwargs)

        with mock.patch.object(Path, "open", mutate_segment_before_open):
            with self.assertRaisesRegex(
                ValueError,
                r"manifest segment 00 changed before readback.*size",
            ):
                self.verify()

    def test_changed_segment_fails_source_and_manifest_checks(self) -> None:
        (self.inner / "00").write_bytes(b"changed bytes")

        report = self.verify()

        self.assertFalse(report["matches"])
        self.assertFalse(report["reconstructed_matches_source"])
        self.assertFalse(report["segments_match_manifest"])

    def test_cli_writes_inventory_and_readback_report(self) -> None:
        report_path = self.root / "report.json"
        verifier = Path(__file__).with_name("split_bundle_readback.py")

        result = subprocess.run(
            [
                sys.executable,
                str(verifier),
                "--candidate",
                "synthetic",
                "--source",
                str(self.source),
                "--bundle-dir",
                str(self.bundle),
                "--inner-dir",
                str(self.inner),
                "--manifest",
                str(self.manifest),
                "--report",
                str(report_path),
            ],
            capture_output=True,
            check=False,
            text=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["matches"])
        self.assertEqual(report["outer_entries"], report["expected_outer_entries"])
        self.assertEqual(report["split_entries"], report["expected_split_entries"])

    def test_cli_writes_failure_report_when_inventory_mismatches(self) -> None:
        (self.bundle / "unexpected").write_bytes(b"extra")
        report_path = self.root / "failed-report.json"
        verifier = Path(__file__).with_name("split_bundle_readback.py")

        result = subprocess.run(
            [
                sys.executable,
                str(verifier),
                "--candidate",
                "synthetic",
                "--source",
                str(self.source),
                "--bundle-dir",
                str(self.bundle),
                "--inner-dir",
                str(self.inner),
                "--manifest",
                str(self.manifest),
                "--report",
                str(report_path),
            ],
            capture_output=True,
            check=False,
            text=True,
        )

        self.assertEqual(result.returncode, 1)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["candidate"], "synthetic")
        self.assertFalse(report["matches"])
        self.assertIn("outer bundle entries mismatch", report["failure"])

    def test_cli_reports_success_report_write_failure_without_traceback(self) -> None:
        report_path = self.root / "missing-report-parent" / "readback.json"
        arguments = [
            "split_bundle_readback.py",
            "--candidate",
            "synthetic",
            "--source",
            str(self.source),
            "--bundle-dir",
            str(self.bundle),
            "--inner-dir",
            str(self.inner),
            "--manifest",
            str(self.manifest),
            "--report",
            str(report_path),
        ]
        stderr = io.StringIO()
        with (
            mock.patch.object(sys, "argv", arguments),
            mock.patch.object(Path, "mkdir", side_effect=PermissionError("denied")),
            mock.patch.object(sys, "stderr", stderr),
        ):
            with self.assertRaises(SystemExit) as result:
                readback.main()

        self.assertEqual(result.exception.code, 2)
        self.assertIn("readback result report could not be written", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_missing_outer_entry_is_rejected(self) -> None:
        self.manifest.unlink()

        with self.assertRaisesRegex(ValueError, "outer bundle entries"):
            self.verify()

    def test_extra_outer_entry_is_rejected(self) -> None:
        (self.bundle / "unexpected").write_bytes(b"extra")

        with self.assertRaisesRegex(ValueError, "outer bundle entries"):
            self.verify()

    def test_missing_inner_entry_is_rejected(self) -> None:
        (self.inner / "01").unlink()

        with self.assertRaisesRegex(ValueError, "Split directory entries"):
            self.verify()

    def test_extra_inner_entry_is_rejected(self) -> None:
        (self.inner / "02").write_bytes(b"extra")

        with self.assertRaisesRegex(ValueError, "Split directory entries"):
            self.verify()

    def test_hidden_extra_inner_entry_is_rejected(self) -> None:
        (self.inner / ".unexpected").write_bytes(b"hidden extra")

        with self.assertRaisesRegex(ValueError, "Split directory entries"):
            self.verify()

    @unittest.skipUnless(os.name == "posix", "symbolic link creation is platform-specific")
    def test_symlinked_manifest_leaf_is_rejected(self) -> None:
        target = self.root / "manifest-target.json"
        target.write_bytes(self.manifest.read_bytes())
        self.manifest.unlink()
        self.manifest.symlink_to(target)

        with self.assertRaisesRegex(ValueError, "manifest must not be a symbolic link"):
            self.verify()

    @unittest.skipUnless(os.name == "posix", "symbolic link creation is platform-specific")
    def test_symlinked_segment_leaf_is_rejected(self) -> None:
        segment = self.inner / "00"
        target = self.root / "segment-target"
        target.write_bytes(segment.read_bytes())
        segment.unlink()
        segment.symlink_to(target)

        with self.assertRaisesRegex(
            ValueError,
            "manifest segment 00 is not a regular file inside the Split directory",
        ):
            self.verify()

    @unittest.skipUnless(os.name == "posix", "symbolic link creation is platform-specific")
    def test_symlinked_bundle_ancestor_is_rejected(self) -> None:
        alias = self.root / "bundle-parent-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        aliased_bundle = alias / self.bundle.name

        with self.assertRaisesRegex(ValueError, "outer bundle path must not traverse"):
            read_back(
                self.source,
                aliased_bundle,
                aliased_bundle / self.inner.name,
                aliased_bundle / self.manifest.name,
                "synthetic",
            )

    @unittest.skipUnless(os.name == "posix", "symbolic link creation is platform-specific")
    def test_noncanonical_symlink_path_is_rejected(self) -> None:
        detour = self.root / "detour"
        nested = detour / "nested"
        nested.mkdir(parents=True)
        backing_bundle = detour / self.bundle.name
        shutil.copytree(self.bundle, backing_bundle)
        alias = self.root / "detour-alias"
        alias.symlink_to(nested, target_is_directory=True)
        aliased_bundle = alias / ".." / self.bundle.name

        with self.assertRaisesRegex(ValueError, "outer bundle path must not"):
            read_back(
                self.source,
                aliased_bundle,
                aliased_bundle / self.inner.name,
                aliased_bundle / self.manifest.name,
                "synthetic",
            )

    @unittest.skipUnless(os.name == "posix", "symbolic link creation is platform-specific")
    def test_symlinked_source_ancestor_is_rejected(self) -> None:
        alias = self.root / "source-parent-alias"
        alias.symlink_to(self.root, target_is_directory=True)

        with self.assertRaisesRegex(ValueError, "source path must not traverse a symbolic link"):
            read_back(
                alias / self.source.name,
                self.bundle,
                self.inner,
                self.manifest,
                "synthetic",
            )

    def test_parent_traversal_path_is_rejected(self) -> None:
        detour = self.root / "plain-detour"
        detour.mkdir()
        noncanonical_bundle = detour / ".." / self.bundle.name

        with self.assertRaisesRegex(ValueError, "parent traversal"):
            read_back(
                self.source,
                noncanonical_bundle,
                noncanonical_bundle / self.inner.name,
                noncanonical_bundle / self.manifest.name,
                "synthetic",
            )


if __name__ == "__main__":
    unittest.main()
