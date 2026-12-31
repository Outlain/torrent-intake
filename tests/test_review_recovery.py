"""Regression tests for scanner failures and recovery across worker restarts."""
from datetime import datetime, timedelta
import errno
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.models import Job, ScanFile, ScanRun
from app.scan_coordinator import ScanClaim, ScanCoordinator
from app.scanner import ScanInterrupted, ScannerPolicyError, ScannerService, ScannerUnavailable
from test_scan_coordinator import identity, make_job


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite+pysqlite:///:memory:")
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        self.sessions = sessionmaker(bind=engine, autoflush=False)
        self.coordinator = ScanCoordinator()

    def test_finding_survives_event_failure_and_is_retried_after_quarantine(self):
        staging = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        source = staging / "release" / "cover.jpg"
        source.parent.mkdir()
        source.write_bytes(b"sample")
        job = make_job("finding")
        job.staging_root_initial = str(staging)
        job.qbt_hash = "a" * 40
        torrent = SimpleNamespace(
            hash=job.qbt_hash, tags=f"{job.managed_tag},{job.unique_tag}", state="pausedUP",
            progress=1.0, amount_left=0, save_path=str(staging), content_path=str(source.parent),
        )
        with self.sessions() as db:
            db.add_all([job, ScanRun(job_id=job.id, worker_id="worker")])
            db.commit()
        coordinator = self.coordinator
        with (
            patch("app.scan_coordinator.SessionLocal", self.sessions),
            patch.object(coordinator, "_find_torrent", return_value=torrent),
            patch.object(coordinator.qbt, "pause"),
            patch.object(coordinator.scanner, "require_healthy", return_value=identity()),
            patch.object(coordinator.scanner, "_scan_descriptor_window", return_value=b"stream: Test.Synthetic FOUND"),
            patch("app.scan_coordinator.emit_event", side_effect=OSError("volume offline")) as failed,
            self.assertLogs(coordinator.logger, level="ERROR"),
        ):
            coordinator.run_claim(ScanClaim("finding", "worker", False), threading.Event())
        failed.assert_called_once()
        first = failed.call_args
        self.assertEqual(first.args[0], "threat_detected")
        self.assertEqual(first.kwargs["source_path"], str(source))
        self.assertEqual(first.kwargs["threat_name"], "Test.Synthetic")
        self.assertTrue(first.kwargs["event_id"])

        restarted = ScanCoordinator()
        with self.sessions() as db, patch("app.scan_coordinator.emit_event") as retry:
            job = db.get(Job, "finding")
            run = db.get(ScanRun, "finding")
            row = db.scalars(select(ScanFile)).one()
            self.assertEqual((job.state, run.verdict, row.status), ("scan_infected", "infected", "infected"))
            self.assertEqual(job.threat_name, "Test.Synthetic")
            self.assertEqual(row.threat_name, job.threat_name)
            self.assertIsNone(run.worker_id)
            self.assertGreater(row.threat_event_due_at, datetime.utcnow())
            job.state, job.is_terminal = "infected_quarantined", True
            job.content_path = "/quarantine/release"
            db.commit()
            restarted.recover_interrupted_scans(db)
            retry.assert_not_called()
            row.threat_event_due_at = datetime.utcnow() - timedelta(seconds=1)
            db.commit()
            restarted.recover_interrupted_scans(db)
            retry.assert_called_once_with(*first.args, **first.kwargs)
        with self.sessions() as db, patch("app.scan_coordinator.emit_event") as duplicate:
            self.assertIsNone(db.scalars(select(ScanFile)).one().threat_event_due_at)
            restarted.recover_interrupted_scans(db)
            duplicate.assert_not_called()

    def assert_paused_then_resumable(self, db, job, run):
        self.assertEqual(job.state, "scan_paused")
        self.assertTrue(run.pause_requested)
        self.assertIsNone(run.worker_id)
        self.assertIsNone(run.next_attempt_at)
        with patch.object(self.coordinator.scanner, "health", return_value=SimpleNamespace(can_scan=True)):
            self.assertEqual(self.coordinator.claim_jobs(db, "scheduler"), [])
            self.assertEqual(self.coordinator.resume_jobs(db, [job.id])["processed"], 1)
            self.assertEqual(job.state, "scan_pending")
            self.assertFalse(run.pause_requested)
            claims = self.coordinator.claim_jobs(db, "scheduler")
            self.assertEqual([claim.job_id for claim in claims], [job.id])

    def test_pause_requested_during_retryable_failure_preserves_work(self):
        job = make_job("retry")
        run = ScanRun(job_id=job.id, worker_id="worker", current_file="cover.jpg")
        row = ScanFile(job_id=job.id, relative_path="cover.jpg", size_bytes=6, mtime_ns=1, status="scanning")
        self.coordinator.settings = self.coordinator.settings.model_copy(update={"scan_max_failures": 3})
        with self.sessions() as db, patch("app.scan_coordinator.emit_event"):
            db.add_all([job, run, row])
            db.commit()
            self.assertEqual(self.coordinator.pause_jobs(db, [job.id])["processed"], 1)
            self.coordinator._handle_failure(db, ScanClaim(job.id, "worker", False), RuntimeError("read error"))
            self.assertEqual(run.failure_count, 1)
            self.assertEqual(row.status, "pending")
            self.assertIn("read error", row.last_error)
            self.assert_paused_then_resumable(db, job, run)

    def test_recover_stranded_pause_from_previous_version(self):
        job = make_job("stranded", state="scan_pending")
        run = ScanRun(job_id=job.id, pause_requested=True, next_attempt_at=datetime.utcnow() + timedelta(hours=1))
        with self.sessions() as db:
            db.add_all([job, run])
            db.commit()
            self.coordinator.recover_interrupted_scans(db)
            self.assert_paused_then_resumable(db, job, run)


class StreamFailureTests(unittest.TestCase):
    def setUp(self):
        self.scanner = ScannerService()
        self.client = self.enterContext(patch("app.scanner.socket.socket")).return_value.__enter__.return_value
        self.client.recv.return_value = b"stream: OK\0"
        self.read = self.enterContext(patch("app.scanner.os.pread", return_value=b"abcde"))

    def scan(self, length=5):
        return self.scanner._scan_descriptor_window(
            42, offset=100, length=length, deadline=time.monotonic() + 10,
            timeout_description="test deadline", heartbeat=None, should_stop=None,
        )

    def assert_capacity(self, active, staged):
        self.assertEqual((self.scanner._active_requests, self.scanner._staged_bytes), (active, staged))

    def test_storage_error_reports_absolute_offset_and_releases_capacity(self):
        failure = OSError(errno.EIO, "disk read error")
        self.read.side_effect = [b"abc", failure]
        with self.assertRaisesRegex(RuntimeError, "Storage read failed at byte 103") as caught:
            self.scan()
        self.assertNotIsInstance(caught.exception, ScannerUnavailable)
        self.assertIs(caught.exception.__cause__, failure)
        self.assertEqual(self.read.call_args_list, [call(42, 5, 100), call(42, 2, 103)])
        self.assert_capacity(0, 0)

    def test_disconnected_socket_still_defers_and_releases_capacity(self):
        self.client.connect.side_effect = ConnectionRefusedError("socket offline")
        with self.assertRaisesRegex(ScannerUnavailable, "lost connection to clamd socket"):
            self.scan()
        self.read.assert_not_called()
        self.assert_capacity(0, 0)

    def test_staging_budget_counts_inflight_bytes_until_reply(self):
        self.scanner.settings = self.scanner.settings.model_copy(update={"clamd_max_inflight_requests": 2})

        def while_first_request_is_staged(_size):
            self.assert_capacity(1, 5)
            # The second request has a free slot but would exceed the byte budget.
            with (
                patch.object(self.scanner._capacity, "wait", side_effect=ScanInterrupted("cancelled")) as wait,
                self.assertRaises(ScanInterrupted),
            ):
                self.scan()
            wait.assert_called_once()
            self.assert_capacity(1, 5)
            return b"stream: OK\0"

        with patch("app.scanner.CLAMD_STAGING_BUDGET", 8):
            with self.assertRaises(ScannerPolicyError):
                self.scan(length=9)
            self.assert_capacity(0, 0)
            self.client.recv.side_effect = while_first_request_is_staged
            self.assertEqual(self.scan(), b"stream: OK")
            self.assert_capacity(0, 0)
            self.client.recv.side_effect = None
            self.assertEqual(self.scan(), b"stream: OK")
            self.assert_capacity(0, 0)
