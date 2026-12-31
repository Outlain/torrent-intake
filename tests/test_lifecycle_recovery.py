"""State transitions around interrupted submissions, storage and notification failures."""
import asyncio
from datetime import datetime, timedelta
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.config import Settings
from app.db import Base
from app.models import Job, ScanFile, ScanRun
from app.service import JobService, QBT_LINK_TIMEOUT_SECONDS
from app.storage import StorageUnavailable
from app.worker import _run_qbt_hash_retry_cycle, _run_scan_action_cycle, _run_scan_scheduler_cycle, worker_loop


class LifecycleRecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.local, self.nas = root / "local", root / "nas"
        self.local.mkdir()
        self.nas.mkdir()
        self.marker = root / ".mounted"
        self.marker.touch()
        self.service = JobService()
        self.service.settings = Settings(
            _env_file=None, local_staging_root=str(self.local), nas_staging_root=str(self.nas),
            completion_grace_seconds=900, infected_action="delete",
        )
        self.service.qbt = self.qbt = MagicMock()
        self.qbt.list_torrents.return_value = []
        self.qbt.find_by_unique_tag.return_value = None
        self.qbt.find_existing_from_magnet.return_value = None
        self.qbt.get_torrent.return_value = None
        engine = create_engine("sqlite://")
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        self.sessions = sessionmaker(bind=engine, autoflush=False)
        self.db = self.sessions()
        self.addCleanup(self.db.close)
        self.old = datetime.utcnow() - timedelta(seconds=QBT_LINK_TIMEOUT_SECONDS + 5)

    def job(self, state, label="job", **changes):
        row = Job(**{
            "id": label, "state": state, "is_terminal": state in self.service.TERMINAL_STATES,
            "magnet_uri": "magnet:?xt=urn:btih:" + "b" * 40,
            "managed_tag": "torrent_intake", "unique_tag": f"ti_job_{label}",
            "staging_root_initial": str(self.local), "staging_actual": "local",
            "staging_preference": "local", "final_parent": "/downloads/Library", **changes,
        })
        self.db.add(row)
        self.db.commit()
        return row

    @staticmethod
    def torrent(**changes):
        return SimpleNamespace(**{
            "hash": "b" * 40, "tags": "torrent_intake, ti_job_job",
            "state": "downloading", "amount_left": 10, "size": 10, "progress": 0.0, **changes,
        })

    def hash_tick(self):
        with patch("app.worker.SessionLocal", self.sessions):
            _run_qbt_hash_retry_cycle(self.service)
        self.db.expire_all()

    def test_interrupted_add_expires_without_resubmission(self):
        current = self.job("adding_to_qbt", "new")
        old = self.job("adding_to_qbt", "old", updated_at=self.old)
        self.hash_tick()
        self.assertEqual(current.state, "adding_to_qbt")
        self.assertEqual(old.state, "error")
        self.assertTrue(old.is_terminal)
        self.assertIn("Check qBittorrent", old.last_error)
        self.qbt.add_torrent.assert_not_called()

    def test_hash_wait_polls_do_not_reset_timeout(self):
        job = self.job("waiting_for_qbt_hash")
        started = job.updated_at
        self.hash_tick()
        self.assertEqual(job.updated_at, started)
        self.assertFalse(job.is_terminal)
        job.updated_at = self.old
        self.db.commit()
        self.hash_tick()
        self.assertTrue(job.is_terminal)

    def test_info_hash_lookup_requires_ownership_before_storage_actions(self):
        job = self.job("waiting_for_qbt_hash", updated_at=self.old)
        self.qbt.find_existing_from_magnet.return_value = self.torrent(tags="unrelated")
        self.hash_tick()
        self.assertEqual(job.state, "error")
        self.assertIn("ownership", job.last_error)
        with self.assertRaisesRegex(RuntimeError, "tags"):
            self.service.retry_job(self.db, job_id=job.id)
        self.qbt.pause.assert_not_called()
        self.qbt.set_save_path.assert_not_called()

    def test_matching_hash_and_tags_recover_interrupted_submission(self):
        job = self.job("adding_to_qbt", updated_at=self.old)
        self.qbt.find_existing_from_magnet.return_value = self.torrent(amount_left=0)
        self.hash_tick()
        self.assertEqual(job.qbt_hash, "b" * 40)
        self.assertEqual(job.state, "downloading")
        self.qbt.add_torrent.assert_not_called()

    def test_delayed_hash_immediately_enforces_local_capacity(self):
        job = self.job("waiting_for_qbt_hash")
        self.qbt.find_by_unique_tag.return_value = self.torrent(size=self.service.settings.local_max_bytes + 1)
        self.hash_tick()
        self.assertEqual(job.staging_actual, "nas")
        self.qbt.pause.assert_called_once_with(job.qbt_hash)
        self.qbt.set_save_path.assert_called_once_with(job.qbt_hash, str(self.nas))

    def test_delayed_link_counts_toward_space_before_its_hash_is_flushed(self):
        job = self.job("waiting_for_qbt_hash")
        self.qbt.find_by_unique_tag.return_value = self.torrent()
        with patch("app.service.shutil.disk_usage", return_value=SimpleNamespace(free=1)):
            self.hash_tick()
        self.assertEqual(job.state, "waiting_for_local_space")
        self.qbt.pause.assert_called_once_with(job.qbt_hash)

    def test_late_metadata_is_revisited_until_size_known(self):
        job = self.job("downloading", qbt_hash="b" * 40, size_bytes=0)
        self.qbt.get_torrent.return_value = self.torrent(state="metaDL", size=0)
        self.service.process_due_downloads(self.db)
        self.qbt.list_torrents.assert_not_called()
        self.qbt.get_torrent.return_value = self.torrent(size=self.service.settings.local_max_bytes + 1)
        self.service.process_due_downloads(self.db)
        self.service.process_due_downloads(self.db)
        self.assertEqual(job.staging_actual, "nas")
        self.qbt.set_save_path.assert_called_once()

    def test_callback_waits_for_grace_then_scheduler_queues_complete_torrent(self):
        job = self.job("downloading", qbt_hash="b" * 40)
        self.qbt.get_torrent.return_value = self.torrent(progress=1.0, amount_left=0, state="pausedUP")
        def callback():
            self.service.ingest_completion_event(
                self.db, qbt_hash=job.qbt_hash, qbt_hash_v2=None, unique_tag=job.unique_tag, tags=None,
                torrent_name=None, content_path=None, root_path=None, save_path=None, size_bytes=10,
            )
        start = datetime.utcnow()
        callback()
        arrived = job.completion_event_received_at
        self.assertGreaterEqual(arrived, start)
        callback()
        self.assertEqual(job.completion_event_received_at, arrived)
        self.service.process_job_immediately(self.db, job_id=job.id)
        self.service.process_nonterminal_jobs(self.db)
        self.service.process_due_downloads(self.db)
        self.qbt.get_torrent.assert_not_called()
        self.assertEqual(job.state, "completion_event_received")
        job.completion_event_received_at = arrived - timedelta(seconds=901)
        self.db.commit()
        with patch("app.worker.SessionLocal", self.sessions), patch.object(self.service.scan_coordinator, "claim_jobs"):
            _run_scan_scheduler_cycle(self.service, "scheduler")
        self.db.refresh(job)
        self.assertEqual(job.state, "scan_pending")

    def test_stale_completion_flag_is_insufficient_to_queue(self):
        job = self.job("completion_event_received", qbt_hash="b" * 40,
                       completion_event_received_at=self.old, download_complete_at=self.old)
        self.service.settings.completion_grace_seconds = 0
        self.qbt.get_torrent.return_value = self.torrent()
        self.service.process_due_downloads(self.db)
        self.assertIsNone(self.db.get(ScanRun, job.id))

    def deletion(self):
        return self.job("deleting_infected", staging_actual="nas", staging_root_actual=str(self.nas),
                        nas_staging_path=str(self.nas), nas_mount_marker=str(self.marker),
                        qbt_hash="b" * 40, content_path=str(self.nas / "payload"))

    def test_offline_mount_is_never_reported_deleted(self):
        job = self.deletion()
        self.marker.unlink()
        with patch("app.service.emit_event") as event:
            with self.assertRaises(StorageUnavailable):
                self.service._reconcile_infected_action(self.db, job)
            event.assert_not_called()
            self.assertIsNone(job.deleted_at)
            self.marker.touch()
            self.assertTrue(self.service._reconcile_infected_action(self.db, job))
            event.assert_called_once()
        self.assertEqual(job.state, "infected_deleted")

    def test_unknown_path_inaccessible_path_and_existing_file_block_deletion(self):
        job = self.deletion()
        with self.assertRaises(StorageUnavailable):
            self.service._verify_infected_removal(self.db, job, None)
        path = Path(job.content_path)
        path.write_text("fixture")
        with self.assertRaisesRegex(RuntimeError, "still exists"):
            self.service._verify_infected_removal(self.db, job, str(path))
        real_lstat = Path.lstat
        def deny_content(item):
            if item == path:
                raise PermissionError("temporarily inaccessible")
            return real_lstat(item)
        with patch.object(Path, "lstat", deny_content), self.assertRaises(PermissionError):
            self.service._verify_infected_removal(self.db, job, str(path))

    def test_unmarked_nas_requires_matching_scan_device(self):
        job = self.deletion()
        job.nas_mount_marker = None
        row = ScanFile(job_id=job.id, relative_path=".", size_bytes=7, mtime_ns=1,
                       status="infected", device=self.nas.stat().st_dev + 1)
        self.db.add(row)
        self.db.commit()
        with self.assertRaises(StorageUnavailable):
            self.service._verify_infected_removal(self.db, job, job.content_path)
        row.device = self.nas.stat().st_dev
        self.db.commit()
        self.service._verify_infected_removal(self.db, job, job.content_path)

    def test_notification_failure_does_not_stall_scheduler_and_retries_with_same_id(self):
        job = self.deletion()
        self.db.add(ScanRun(job_id=job.id, root_path=job.content_path, verdict="infected"))
        self.db.commit()
        with (
            patch("app.worker.SessionLocal", self.sessions),
            patch.object(self.service.scan_coordinator, "claim_jobs") as claims,
            patch("app.service.emit_event", side_effect=OSError("events unavailable")) as emit,
            self.assertLogs("app.service", level="ERROR"),
        ):
            _run_scan_action_cycle(self.service)
            _run_scan_scheduler_cycle(self.service, "one")
            _run_scan_action_cycle(self.service)
            _run_scan_scheduler_cycle(self.service, "two")
            self.assertEqual(claims.call_count, 2)
            self.assertEqual(emit.call_count, 2)  # critical event + warning, then backoff
            first_event = emit.call_args_list[0].kwargs["event_id"]
        self.db.refresh(job)
        self.assertEqual(job.state, "deleting_infected")
        run = self.db.get(ScanRun, job.id)
        self.assertEqual(run.verdict, "infected")
        self.assertGreater(run.next_attempt_at, datetime.utcnow())
        run.next_attempt_at = self.old
        self.db.commit()
        with patch("app.service.emit_event") as emit:
            self.service.process_scan_actions(self.db)
            self.assertEqual(emit.call_args.kwargs["event_id"], first_event)
        self.assertEqual(job.state, "infected_deleted")

    def test_forgotten_action_is_skipped_after_a_slow_predecessor(self):
        first = self.job("promoting", "first", updated_at=self.old)
        self.job("deleting_infected", "second")
        def forget_second(db, job):
            self.assertEqual(job.id, first.id)
            self.service.delete_job(db, job_id="second")
            return False
        with (
            patch.object(self.service, "_reconcile_clean_promotion", side_effect=forget_second) as promote,
            patch.object(self.service, "_reconcile_infected_action") as delete,
        ):
            self.service.process_scan_actions(self.db)
        promote.assert_called_once()
        delete.assert_not_called()

    def test_clear_history_preserves_pending_actions_and_threats(self):
        for status in ("pending", "running", "failed", "interrupted", "cancelled", "succeeded", None):
            self.job("done", status or "no-action", hook_status=status)
        self.job("infected_held", "held")
        self.job("infected_quarantined", "quarantine")
        self.job("infected_deleted", "deleted")
        self.db.add(ScanFile(job_id="deleted", relative_path=".", status="infected",
                             threat_event_due_at=self.old, size_bytes=7, mtime_ns=1))
        self.db.commit()
        result = self.service.delete_jobs_by_states(
            self.db, states={"done", "infected_held", "infected_quarantined", "infected_deleted"}
        )
        self.assertEqual(set(result["processed_ids"]), {"succeeded", "cancelled", "no-action", "quarantine"})
        self.assertEqual(set(self.db.scalars(select(Job.id))),
                         {"pending", "running", "failed", "interrupted", "held", "deleted"})
        self.service.delete_job(self.db, job_id="interrupted")
        self.assertIsNone(self.db.get(Job, "interrupted"))


class ActionWorkerTests(unittest.IsolatedAsyncioTestCase):
    async def test_slow_post_move_check_does_not_block_claims_or_overlap_on_restart(self):
        stop = asyncio.Event()
        scanner_stop = threading.Event()
        started, finished = threading.Event(), threading.Event()
        service = JobService()
        service.settings = Settings(_env_file=None, scan_scheduler_interval_seconds=1)
        loop = asyncio.get_running_loop()

        def slow_check(worker_service):
            started.set()
            try:
                return worker_service.scan_coordinator.promotion_stop.wait(10)
            finally:
                finished.set()

        progress = []
        def claims(*args):
            progress.append(started.wait(3) and not finished.is_set())
            if len(progress) >= 2:
                loop.call_soon_threadsafe(stop.set)
            return []

        with (
            patch("app.worker.get_settings", return_value=service.settings),
            patch("app.worker.JobService", return_value=service),
            patch("app.worker.PostPromotionRunner.run", new_callable=AsyncMock),
            patch("app.worker._recover_scan_state"),
            patch("app.worker._run_management_cycle"),
            patch("app.worker._run_qbt_hash_retry_cycle"),
            patch("app.worker._run_scan_action_cycle", side_effect=slow_check) as actions,
            patch("app.worker._run_scan_scheduler_cycle", side_effect=claims),
        ):
            await asyncio.wait_for(worker_loop(stop, scanner_stop), 7)
        self.assertTrue(scanner_stop.is_set())
        self.assertTrue(finished.is_set())
        self.assertEqual(progress, [True, True])
        actions.assert_called_once()
