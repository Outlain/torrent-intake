"""Diagnostics must preserve the original review decision at every layer."""
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.models import Job, ScanFile, ScanRun
from app.scan_coordinator import ScanClaim, ScanCoordinator
from app.scanner import (
    MediaAttachment, MediaProbe, ScannerLimitError, ScannerReviewError,
    ScannerService, file_identity, parse_scan_response,
)
from test_scan_coordinator import identity, make_job


RULE = "Heuristics.Broken.Media.JPEG.JFIFdupAppMarker"
REPLY = f"stream: {RULE} FOUND".encode()


class ScanReviewTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.path = self.root / "cover.jpg"
        self.path.write_bytes(b"test payload")
        self.scanner = ScannerService()

    def test_differentiate_review_from_limits_and_detections(self):
        for name, kind in (
            (RULE, "scan_broken_media"),
            ("Heuristics.Encrypted.Zip", "scan_encrypted"),
            ("Heuristics.Broken.Executable", "scan_broken_content"),
        ):
            with self.subTest(name=name), self.assertRaises(ScannerReviewError) as caught:
                parse_scan_response(f"stream: {name} FOUND")
            self.assertEqual(caught.exception.kind, kind)
        with self.assertRaises(ScannerLimitError):
            parse_scan_response("stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND")
        self.assertEqual(parse_scan_response("stream: Test.Detection FOUND"), (True, "Test.Detection"))
        self.assertEqual(parse_scan_response("stream: OK"), (False, None))

    def test_attachment_does_not_name_temporary_file(self):
        self.path.write_bytes(b"\x1aE\xdf\xa3test")
        probe = MediaProbe("matroska", (MediaAttachment(3, 'a"\ncover.jpg', None, True),))
        with (
            patch.object(self.scanner, "_scan_descriptor_window", side_effect=[b"stream: OK", REPLY]),
            patch.object(self.scanner, "_probe_large_media_descriptor", return_value=probe),
            patch.object(self.scanner, "_run_media_tool", return_value=SimpleNamespace(stdout=b"test")),
            self.assertRaises(ScannerReviewError) as caught,
        ):
            self.scanner.scan_path(str(self.path), identity=identity())
        message = str(caught.exception)
        for value in (RULE, 'stage="attachment"', 'stream_index=3', 'extracted_bytes=4', r'a\"\ncover.jpg'):
            self.assertIn(value, message)
        self.assertNotIn("ti-attachment-", message)
        self.assertNotIn("\n", message)

    def test_native_diagnosis_only_attributes_the_same_rule_and_never_clears_a_hold(self):
        self.path.write_bytes(b"\x1aE\xdf\xa3test")
        probe = MediaProbe("matroska", (MediaAttachment(3, "poster.jpg", None, True),))
        for second, expected in (
            (REPLY, 'attachment="poster.jpg"'),
            (b"stream: OK", "no matching inner object"),
            (b"stream: Heuristics.Encrypted.Zip FOUND", "different inner warning"),
            (b"stream: Test.Detection FOUND", "additional threat reported"),
            (OSError("offline"), "inner check incomplete"),
        ):
            with (
                self.subTest(second=second),
                patch.object(self.scanner, "_scan_descriptor_window", side_effect=[REPLY, second]),
                patch.object(self.scanner, "_probe_large_media_descriptor", return_value=probe),
                patch.object(self.scanner, "_run_media_tool", return_value=SimpleNamespace(stdout=b"test")),
                self.assertRaises(ScannerReviewError) as caught,
            ):
                self.scanner.scan_path(str(self.path), identity=identity())
            self.assertIn(RULE, str(caught.exception))
            self.assertIn(expected, str(caught.exception))
            if second != REPLY:
                self.assertNotIn("poster.jpg", str(caught.exception))

    def test_window_preserves_actual_range(self):
        with (
            self.path.open("rb") as handle,
            patch.object(self.scanner, "_scan_descriptor_window", return_value=REPLY),
            self.assertRaises(ScannerReviewError) as caught,
        ):
            self.scanner._scan_large_media_range(
                handle.fileno(), str(self.path), file_identity(os.fstat(handle.fileno())),
                offset=2, length=5, deadline=time.monotonic() + 20, timeout=20,
                cancellation=threading.Event(), heartbeat=None, should_stop=None,
            )
        self.assertIn('stage="media_window" offset=2 length=5', str(caught.exception))

    def test_archive_fallback_keeps_member_and_reason(self):
        archive = self.root / "set.zip"
        archive.write_bytes(b"PK\x03\x04" + bytes(60))

        def inspect(descriptor, *, scan_member, **unused):
            return scan_member(str(self.path), "artwork/cover.jpg")

        with (
            patch("app.scanner.scan_archive", side_effect=inspect),
            patch.object(self.scanner, "_scan_descriptor_window", side_effect=[
                b"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND", REPLY,
            ]),
            self.assertRaises(ScannerReviewError) as caught,
        ):
            self.scanner.scan_path(str(archive), identity=identity())
        self.assertEqual(caught.exception.kind, "scan_broken_media")
        for value in (RULE, 'archive_member="artwork/cover.jpg"', 'native_limit="maxscansize"'):
            self.assertIn(value, str(caught.exception))

    def test_job_and_event_retain_source_after_lease_release(self):
        engine = create_engine("sqlite+pysqlite:///:memory:")
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, autoflush=False)
        coordinator = ScanCoordinator()
        album = self.root / "album"
        album.mkdir()
        for name, path, label in (
            ("single", self.path, "cover.jpg"), ("folder", album, "poster.jpg")
        ):
            if path == album:
                (album / label).write_bytes(b"test")
            job = make_job(name)
            job.staging_root_initial = str(self.root)
            job.qbt_hash = ("a" if name == "single" else "b") * 40
            torrent = SimpleNamespace(
                progress=1.0, amount_left=0, state="pausedUP", hash=job.qbt_hash,
                tags=f"{job.managed_tag},{job.unique_tag}", save_path=str(self.root), content_path=str(path),
            )
            with sessions() as db:
                db.add_all([job, ScanRun(job_id=name, worker_id="worker")])
                db.commit()
            with (
                patch("app.scan_coordinator.SessionLocal", sessions),
                patch.object(coordinator, "_find_torrent", return_value=torrent),
                patch.object(coordinator.qbt, "pause"),
                patch.object(coordinator.qbt, "get_files", return_value=[
                    {"name": label, "priority": 1, "size": 4 if path == album else self.path.stat().st_size}
                ]),
                patch.object(coordinator.scanner, "require_healthy", return_value=identity()),
                patch.object(coordinator.scanner, "_scan_descriptor_window", return_value=REPLY),
                patch("app.scan_coordinator.emit_event") as emitted,
            ):
                coordinator.run_claim(ScanClaim(name, "worker", False), threading.Event())
            with sessions() as db:
                job = db.get(Job, name)
                run = db.get(ScanRun, name)
                row = db.scalar(select(ScanFile).where(ScanFile.job_id == name))
                self.assertEqual((job.state, run.verdict, row.status), ("review_required", "review", "review"))
                self.assertFalse(job.is_terminal)
                self.assertIsNone(job.threat_name)
                self.assertIsNone(run.current_file)
                self.assertIsNone(run.worker_id)
                self.assertEqual(run.last_error, row.last_error)
                self.assertIn(row.last_error, job.last_error)
                self.assertNotIn("encrypted", job.last_error.lower())
                for value in (RULE, 'stage="native"', 'Duplicate JFIF', f'file="{label}"'):
                    self.assertIn(value, job.last_error)
                emitted.assert_called_once()
                self.assertEqual(emitted.call_args.args[0], "scan_review_required")
                self.assertEqual(emitted.call_args.kwargs["failure_kind"], "scan_broken_media")
                self.assertEqual(emitted.call_args.args[2], row.last_error)
