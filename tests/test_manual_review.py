"""A JPEG report can authorize only the specific completed scan that an admin reviewed."""
from datetime import datetime
import hashlib
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app import reviews
from app.db import Base
from app.integrity import InventoryMismatch, content_digest
from app.jpeg_review import JPEG_REASONS
from app.models import Job, ScanFile, ScanRun
from app.post_promotion import PostPromotionRunner
from app.scan_coordinator import ScanClaim
from app.scanner import ScannerReviewError, ScanResult
from app.service import JobService
from test_scan_coordinator import identity, make_job


RULES = list(JPEG_REASONS)


class ManualReviewTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        base = Path(folder.name).resolve()
        self.staging = base / "staging"
        self.library = base / "library"
        self.library.mkdir()
        self.root = self.staging / "release"
        self.root.mkdir(parents=True)
        self.payloads = {"a.pdf": b"test", "b.jpg": b"cover", "c.txt": b"more content"}
        for name, data in self.payloads.items():
            (self.root / name).write_bytes(data)
        engine = create_engine("sqlite+pysqlite:///:memory:")
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        self.sessions = sessionmaker(bind=engine, autoflush=False)
        self.db = self.sessions()
        self.addCleanup(self.db.close)
        self.job = job = make_job("held")
        job.qbt_hash = "f" * 40
        job.staging_root_initial = str(self.staging)
        job.final_parent = str(self.library)
        job.size_bytes = sum(map(len, self.payloads.values()))
        self.torrent = SimpleNamespace(
            hash=job.qbt_hash, tags=f"{job.managed_tag},{job.unique_tag}", state="pausedUP",
            progress=1.0, amount_left=0, size=job.size_bytes, save_path=str(self.staging), content_path=str(self.root),
        )
        self.run = ScanRun(job_id=job.id, worker_id="worker")
        self.db.add_all([job, self.run])
        self.db.commit()
        self.service = JobService()
        self.service.settings = self.service.settings.model_copy(update={
            "local_staging_root": str(self.staging), "final_parent_prefix": str(self.library),
            "scan_yield_after_files": 1,
        })
        self.coord = self.service.scan_coordinator
        self.coord.settings = self.service.settings
        self.qbt = self.coord.qbt = self.service.qbt = Mock()
        self.qbt.get_torrent.return_value = self.torrent
        self.qbt.get_files.return_value = [
            {"name": f"release/{name}", "size": len(data), "priority": 1} for name, data in self.payloads.items()
        ]
        self.enterContext(patch("app.scan_coordinator.SessionLocal", self.sessions))
        self.events = self.enterContext(patch("app.scan_coordinator.emit_event"))
        self.enterContext(patch("app.reviews.emit_event"))
        self.health = self.enterContext(patch.object(self.coord.scanner, "require_healthy", return_value=identity()))
        self.scans = self.enterContext(patch.object(self.coord.scanner, "scan_path", side_effect=self.scan_path))
        self.warnings = dict(zip(self.payloads, RULES[:2]))
        self.infected = self.nested = self.blocked = None

    def scan_path(self, path, **kwargs):
        name = Path(path).name
        if name in self.warnings:
            rule = self.warnings[name]
            doc = name.endswith(".pdf")
            image = {"pages": [4] if doc else [], "object_id": "12 0" if doc else "JPEG", "rule": rule}
            report = {"rule": rule, "file_type": "pdf" if doc else "jpeg", "images": [image],
                      "complete": True, "eligible": True, "issues": []}
            if name == self.blocked:
                report["issues"].append("PDF action")
                report["complete"] = report["eligible"] = False
            if name == self.nested:
                image["threat"] = "Test.Detection"
            raise ScannerReviewError(f"Review: {rule}", kind="scan_broken_media", rule=rule, review=report)
        positive = name == self.infected
        return ScanResult(not positive, positive, kwargs["identity"], datetime.utcnow(), 1,
                          threat_name="Test.Detection" if positive else None)

    def scan(self):
        self.job.state = "scanning"
        self.run.worker_id = "worker"
        self.db.commit()
        self.coord.run_claim(ScanClaim("held", "worker", False), threading.Event())
        self.db.expire_all()

    def report(self):
        return reviews.review_report(self.db, "held", paused=False)

    def decide(self, revision, approve=True, reason="Checked the isolated JPEGs", confirm=True):
        return reviews.decide(self.db, self.coord, "held", revision, approve=approve, reason=reason, confirm=confirm)

    def promote(self):
        return self.service._reconcile_clean_promotion(self.db, self.job)

    def move(self):
        target = self.root.rename(self.library / self.root.name)
        self.torrent.save_path, self.torrent.content_path = str(self.library), str(target)
        return target

    def test_hold_only_after_remaining_files_and_verify_accepted_bytes_before_move_resume_and_hook(self):
        self.scan()
        self.assertEqual(self.scans.call_count, 3)
        self.assertEqual(self.job.state, "review_required")
        self.assertIsNone(self.job.scan_completed_at)
        self.service.process_scan_actions(self.db)
        self.coord.recover_interrupted_scans(self.db, force=True)
        self.qbt.set_location.assert_not_called()
        self.qbt.resume.assert_not_called()
        report = self.report()
        self.assertEqual(report["counts"], dict(total=3, clean=1, review=2, pending=0, infected=0))
        self.assertTrue(report["eligible"], report)
        self.assertEqual({f["path"] for f in report["files"]}, {"a.pdf", "b.jpg"})
        for item in report["files"]:
            self.assertEqual(item["sha256"], hashlib.sha256(self.payloads[item["path"]]).hexdigest())
        self.decide(report["revision"])
        self.assertEqual((self.job.state, self.run.verdict), ("promoting", "approved"))
        self.assertEqual(self.report()["history"][-1]["reason"], "Checked the isolated JPEGs")
        with self.assertRaises(reviews.ReviewConflict):
            self.decide(report["revision"])
        with patch("app.integrity.content_digest", wraps=content_digest) as digest:
            self.assertFalse(self.promote())
            self.assertEqual({c.args[0].name for c in digest.call_args_list}, {"a.pdf", "b.jpg"})
        self.qbt.set_location.assert_called_once()
        target = self.move()
        self.assertTrue(self.promote())
        self.qbt.resume.assert_called_once()
        self.assertEqual((self.job.state, self.job.review_status, self.run.verdict), ("done", "approved", "approved"))
        self.assertEqual(self.service.delete_jobs_by_states(self.db, states={"done"})["processed"], 0)
        self.job.hook_kind = "copy"
        self.job.hook_destination = str(self.library.parent / "copy")
        runner = PostPromotionRunner(settings=self.service.settings, qbt=self.qbt)
        with patch("app.post_promotion.validate_copy_destination"):
            self.assertEqual(runner._validate(self.db, self.job), (None, str(target)))
            (target / "a.pdf").write_bytes(b"edit")
            with self.assertRaises(InventoryMismatch):
                runner._validate(self.db, self.job)

    def test_manual_rescan_rechecks_every_file_and_expires_even_identical_review(self):
        self.scan()
        revision = self.report()["revision"]
        self.decide(revision, approve=False)
        self.assertEqual((self.job.state, self.job.review_status), ("scan_pending", "history"))
        self.assertTrue(all(item.status == "pending" and not item.review_json and not item.content_sha256
                            for item in self.db.scalars(select(ScanFile))))
        self.scan()
        self.assertEqual(self.scans.call_count, 6)
        self.assertNotEqual(revision, self.report()["revision"])
        with self.assertRaises(reviews.ReviewConflict):
            self.decide(revision)
        self.decide(self.report()["revision"], approve=False)
        self.warnings = {}
        self.scan()
        self.assertEqual(self.job.state, "scan_clean")
        self.assertEqual(self.scans.call_count, 9)
        self.assertEqual([record["action"] for record in self.report()["history"]],
                         ["required", "rescan", "required", "rescan"])

    def test_review_checkpoints_survive_yield_then_all_three_rules_can_be_reviewed(self):
        self.warnings["c.txt"] = RULES[2]
        with patch.object(self.coord, "_should_yield", return_value=True):
            self.scan()
        self.assertEqual(self.job.state, "scan_pending")
        self.assertIsNone(self.job.review_status)
        self.assertEqual(self.run.completed_files, 1)
        self.scan()
        self.assertEqual(self.scans.call_count, 3)
        self.assertEqual(self.report()["counts"]["review"], 3)
        self.assertTrue(self.report()["eligible"])

    def test_review_requires_confirmation_reason_valid_inventory_and_current_scanner(self):
        self.scan()
        revision = self.report()["revision"]
        for reason, confirm in (("1234567", True), (" " * 20, True), ("a" * 501, True), ("test reason", False)):
            with self.assertRaises(ValueError):
                self.decide(revision, reason=reason, confirm=confirm)
        self.assertFalse(reviews.review_report(self.db, "held", paused=True)["eligible"])
        self.torrent.state = "uploading"
        with self.assertRaisesRegex(RuntimeError, "paused"):
            self.decide(revision)
        self.torrent.state = "pausedUP"
        for key in ("database", "policy", "engine"):
            self.health.return_value = identity(**{key: "updated"})
            with self.assertRaisesRegex(InventoryMismatch, "Scanner"):
                self.decide(revision)
        self.health.return_value = identity()
        self.qbt.get_files.return_value[0]["priority"] = 0
        self.qbt.get_files.return_value[1]["size"] = 99
        with self.assertRaises(InventoryMismatch):
            self.decide(revision)
        self.assertEqual(self.job.state, "review_required")

    def test_malformed_evidence_or_incomplete_check_cannot_be_overridden(self):
        self.blocked = "b.jpg"
        self.scan()
        self.assertFalse(self.report()["eligible"])
        item = self.db.scalar(select(ScanFile).where(ScanFile.relative_path == self.blocked))
        data = json.loads(item.review_json)
        for extra in ({}, {"eligible": True, "complete": True}, {"eligible": True, "complete": True, "issues": [],
                                                               "images": [{"rule": "Other"}]}):
            item.review_json = json.dumps({**data, **extra})
            self.db.commit()
            with self.assertRaises(reviews.ReviewConflict):
                self.decide(self.report()["revision"])
        self.decide(self.report()["revision"], approve=False)
        self.assertEqual(self.job.state, "scan_pending")

    def test_files_changed_before_approval_rejected(self):
        self.scan()
        revision = self.report()["revision"]
        (self.root / "b.jpg").write_bytes(b"alter")
        with self.assertRaisesRegex(reviews.ReviewConflict, "Files changed"):
            self.decide(revision)
        self.qbt.set_location.assert_not_called()

    def test_tampered_review_or_changed_policy_revokes_permission_before_move(self):
        self.scan()
        self.decide(self.report()["revision"])
        item = self.db.scalar(select(ScanFile).where(ScanFile.status == "review"))
        item.review_json += " "
        self.db.commit()
        self.assertFalse(self.promote())
        self.assertEqual(self.report()["history"][-1]["action"], "invalidated")
        self.assertEqual(self.job.state, "scan_pending")
        self.scan()
        self.assertEqual(self.scans.call_count, 6)
        self.decide(self.report()["revision"])
        self.health.return_value = identity(database="new")
        self.assertFalse(self.promote())
        self.assertEqual(self.job.state, "scan_pending")
        self.qbt.set_location.assert_not_called()

    def test_destination_and_digest_are_bound_to_approval(self):
        self.scan()
        revision = self.report()["revision"]
        self.job.final_parent += "/other"
        self.db.commit()
        with self.assertRaises(reviews.ReviewConflict):
            self.decide(revision)
        self.job.final_parent = str(self.library)
        self.db.commit()
        self.decide(revision)
        with patch("app.integrity.content_digest", return_value="0" * 64):
            self.assertFalse(self.promote())
        self.qbt.set_location.assert_not_called()
        self.assertEqual(self.job.state, "scan_pending")

    def test_changed_at_destination_cannot_resume(self):
        self.scan()
        self.decide(self.report()["revision"])
        self.assertFalse(self.promote())
        (self.move() / "b.jpg").write_bytes(b"other")
        with self.assertRaises(InventoryMismatch):
            self.promote()
        self.qbt.resume.assert_not_called()

    def test_later_infection_takes_precedence(self):
        self.infected = "c.txt"
        self.scan()
        self.assertEqual(self.scans.call_count, 3)
        self.assertEqual((self.job.state, self.run.verdict), ("scan_infected", "infected"))
        self.assertFalse(self.report()["eligible"])
        self.assertEqual(len(self.report()["files"]), 2)
        with self.assertRaises((LookupError, reviews.ReviewConflict)):
            self.decide("anything")
        self.qbt.set_location.assert_not_called()

    def test_positive_inside_inspected_image_takes_precedence(self):
        self.nested = "a.pdf"
        self.scan()
        self.assertEqual((self.job.state, self.run.verdict), ("scan_infected", "infected"))
        self.assertEqual(self.job.threat_name, "Test.Detection")
        self.assertEqual(self.report()["files"][0]["threat"], "Test.Detection")
        self.qbt.set_location.assert_not_called()
