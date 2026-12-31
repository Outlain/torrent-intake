"""Offline file inventory, checkpoint and promotion regression tests."""
from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.integrity import InventoryMismatch, content_digest, selected_files
from app.models import ScanFile, ScanRun
from app.scan_coordinator import ScanClaim
from app.scanner import ScanInterrupted, file_identity
from app.service import JobService
from test_scan_coordinator import identity, make_job


class InventoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.staging = self.base / "staging"
        self.library = self.base / "library"
        self.library.mkdir()
        self.root = self.staging / "release"
        self.root.mkdir(parents=True)
        self.video = self.root / "movie.mkv"
        self.video.write_bytes(b"sample")
        self.engine = create_engine("sqlite+pysqlite:///:memory:")
        self.addCleanup(self.engine.dispose)
        Base.metadata.create_all(self.engine)
        self.sessions = sessionmaker(bind=self.engine, autoflush=False)
        self.db = self.sessions()
        self.addCleanup(self.db.close)
        self.job = job = make_job("inventory")
        job.qbt_hash = "f" * 40
        job.staging_root_initial = str(self.staging)
        job.final_parent = str(self.library)
        job.size_bytes = 6
        self.torrent = SimpleNamespace(
            hash=job.qbt_hash, tags=f"{job.managed_tag},{job.unique_tag}", state="pausedUP",
            progress=1.0, amount_left=0, size=6, save_path=str(self.staging), content_path=str(self.root),
        )
        self.run = ScanRun(job_id=job.id, worker_id="worker")
        self.db.add_all([job, self.run])
        self.db.commit()
        self.service = JobService()
        self.service.settings = self.service.settings.model_copy(update={
            "local_staging_root": str(self.staging), "final_parent_prefix": str(self.library),
        })
        self.coordinator = self.service.scan_coordinator
        self.coordinator.settings = self.service.settings
        self.qbt = self.coordinator.qbt = self.service.qbt = Mock()
        self.qbt.get_torrent.return_value = self.torrent
        self.qbt.get_files.return_value = [{"name": "release/movie.mkv", "size": 6, "priority": 1}]

    def scan(self):
        with (
            patch("app.scan_coordinator.SessionLocal", self.sessions),
            patch.object(self.coordinator.scanner, "require_healthy", return_value=identity()),
            patch.object(self.coordinator.scanner, "_scan_descriptor_window", return_value=b"stream: OK") as scans,
            patch.object(self.coordinator, "_emit_scan_failure"),
            patch.object(self.coordinator.logger, "exception"),
        ):
            self.coordinator.run_claim(ScanClaim("inventory", "worker", False), threading.Event())
        self.db.expire_all()
        return scans.call_count

    def test_empty_directory_never_becomes_clean(self):
        self.video.unlink()
        self.assertEqual(self.scan(), 0)
        self.assertNotEqual(self.job.state, "scan_clean")
        self.assertIn("Empty scan manifest", self.job.last_error)
        self.assertIsNone(self.run.verdict)

    def test_disappearing_checkpoint_is_preserved_even_if_folder_nonempty(self):
        (self.root / "cover.jpg").write_bytes(b"a")
        self.coordinator._prepare_manifest(self.db, self.job, self.run, str(self.root), identity())
        self.video.unlink()
        self.assertEqual(self.scan(), 0)
        self.assertIn("movie.mkv", self.job.last_error)
        self.assertEqual(self.run.total_files, 2)
        self.assertCountEqual(self.db.scalars(select(ScanFile.relative_path)), ["movie.mkv", "cover.jpg"])

    def test_selected_file_missing_from_first_inventory_prevents_clean(self):
        self.qbt.get_files.return_value.append(dict(name="release/cover.jpg", size=1, priority=6))
        self.assertEqual(self.scan(), 1)
        self.assertIn("cover.jpg", self.job.last_error)
        self.assertIsNone(self.run.verdict)

    def test_wrong_size_or_no_selected_files_prevents_clean(self):
        self.qbt.get_files.return_value[0]["size"] = 5
        self.scan()
        self.assertIn("wrong size", self.job.last_error)
        self.assertIsNone(self.run.verdict)
        with self.assertRaisesRegex(InventoryMismatch, "no selected files"):
            selected_files(self.torrent, self.root, [dict(name="release/movie.mkv", priority=0)])

    def test_rooted_and_rootless_names_skips_padding_and_extra_files(self):
        self.assertEqual(selected_files(self.torrent, self.root, [
            dict(name="movie.mkv", priority=1, size=6, progress=1.0),
        ]), {"movie.mkv": 6})
        self.assertEqual(selected_files(self.torrent, self.video, self.qbt.get_files.return_value), {".": 6})
        self.qbt.get_files.return_value.extend([
            dict(name="release/skipped", priority=0, size=12),
            dict(name="release/padding", is_pad_file=True, priority=1, size=5),
        ])
        (self.root / "cover.jpg").write_bytes(b"image")
        self.assertEqual(self.scan(), 2)
        self.assertEqual(self.job.state, "scan_clean")
        self.assertEqual(self.run.completed_files, 2)
        digest = self.db.scalar(select(ScanFile.content_sha256).where(ScanFile.relative_path == "movie.mkv"))
        self.assertEqual(digest, hashlib.sha256(b"sample").hexdigest())

    def test_invalid_selection_and_duplicate_names_are_rejected(self):
        good = dict(name="release/movie.mkv", size=6, priority=1)
        for invalid in (dict(good, name="../file"), dict(good, progress=0.7), dict(good, size=-1),
                        dict(good, name="/other/file"), good):
            with self.subTest(invalid=invalid), self.assertRaises(InventoryMismatch):
                selected_files(self.torrent, self.root, [good, invalid])

    def test_changed_file_after_clean_scan_blocks_move_and_requeues(self):
        self.scan()
        self.assertEqual(self.job.state, "scan_clean")
        self.video.write_bytes(b"edited")
        self.assertFalse(self.service._reconcile_clean_promotion(self.db, self.job))
        self.qbt.set_location.assert_not_called()
        self.assertEqual(self.job.state, "scan_pending")
        self.assertIsNone(self.job.scan_completed_at)
        self.assertIsNone(self.run.verdict)

    def test_unmodified_file_moves_but_wrong_bytes_at_destination_block_resume(self):
        self.scan()
        self.assertFalse(self.service._reconcile_clean_promotion(self.db, self.job))
        self.qbt.set_location.assert_called_once_with(self.job.qbt_hash, self.job.final_parent)
        target = self.library / self.root.name
        target.mkdir()
        self.torrent.save_path = str(self.library)
        self.torrent.content_path = str(target)
        (target / "movie.mkv").write_bytes(b"edited")
        with self.assertRaisesRegex(InventoryMismatch, "Contents differ"):
            self.service._reconcile_clean_promotion(self.db, self.job)
        self.qbt.resume.assert_not_called()
        self.assertEqual(self.job.state, "promoting")
        (target / "movie.mkv").write_bytes(b"sample")
        self.assertTrue(self.service._reconcile_clean_promotion(self.db, self.job))
        self.qbt.resume.assert_called_once_with(self.job.qbt_hash)

    def test_legacy_digest_missing_requeues_before_move(self):
        self.scan()
        item = self.db.scalar(select(ScanFile))
        item.content_sha256 = None
        self.db.commit()
        self.assertFalse(self.service._reconcile_clean_promotion(self.db, self.job))
        self.qbt.set_location.assert_not_called()
        self.coordinator._prepare_manifest(self.db, self.job, self.run, str(self.root), identity())
        self.assertEqual(item.status, "pending")

    def test_interrupted_verification_keeps_torrent_paused_and_retryable(self):
        self.scan()
        with patch("app.scan_coordinator.verify_inventory", side_effect=ScanInterrupted("stopped")):
            self.assertFalse(self.service._reconcile_clean_promotion(self.db, self.job))
        self.qbt.set_location.assert_not_called()
        self.qbt.resume.assert_not_called()
        self.assertEqual(self.job.state, "promoting")
        self.assertEqual(self.run.verdict, "clean")
        self.assertFalse(self.service._reconcile_clean_promotion(self.db, self.job))
        self.qbt.set_location.assert_called_once()

    def test_digest_rejects_changed_source_and_observes_cancellation(self):
        expected = file_identity(self.video.stat())
        with self.assertRaises(ScanInterrupted):
            content_digest(self.video, expected, should_stop=lambda: True)
        with patch("app.integrity.time.monotonic", side_effect=[0, 6]), self.assertRaises(ScanInterrupted):
            content_digest(self.video, expected, heartbeat=lambda: False)
        self.video.write_bytes(b"new")
        with self.assertRaisesRegex(InventoryMismatch, "changed"):
            content_digest(self.video, expected)
