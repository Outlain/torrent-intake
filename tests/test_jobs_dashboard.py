"""The dashboard must remain correct across pages, conditional polls and old holds."""
from datetime import datetime, timedelta
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from starlette.requests import Request

from app.db import Base
from app.main import list_jobs
from app.models import Job, ScanFile, ScanRun
from test_scan_coordinator import make_job


class JobsDashboardTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite+pysqlite:///:memory:")
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        self.db = Session(engine)
        self.addCleanup(self.db.close)
        self.enterContext(patch("app.main.controller", SimpleNamespace(paused=True)))
        now = datetime.utcnow()
        for i, state in enumerate(("scan_pending", "scan_pending", "error", "infected_held", "done", "done")):
            job = make_job(str(i), state)
            job.is_terminal = i >= 2
            job.created_at = now + timedelta(seconds=i)
            job.hook_output = "private log"
            job.hook_status = "failed" if i == 4 else None
            self.db.add(job)
            if i < 2:
                self.db.add(ScanRun(job_id=job.id, queued_at=now, priority=10 * i))
        self.db.commit()

    def page(self, view="all", sort="oldest", offset=0, limit=1, tag=None):
        headers = [(b"if-none-match", tag.encode())] if tag else []
        request = Request({"type": "http", "headers": headers})
        return list_jobs(request, self.db, limit=limit, offset=offset, sort=sort, view=view)

    def test_rank_counts_privacy_and_conditionals(self):
        first = self.page("scan_queue")
        self.assertEqual(first.headers["X-Total-Count"], "2")
        self.assertEqual(first.headers["X-Clearable-Count"], "1")
        self.assertEqual(first.headers["X-Failed-Count"], "1")
        row, = json.loads(first.body)
        self.assertEqual((row["id"], row["scan_queue_position"]), ("0", 2))
        self.assertNotIn("magnet_uri", row)
        self.assertNotIn("hook_output", row)
        self.assertEqual(json.loads(self.page("scan_queue", offset=1).body)[0]["scan_queue_position"], 1)
        self.assertEqual(json.loads(self.page("completed", "newest").body)[0]["id"], "5")
        tag = first.headers["ETag"]
        same = self.page("scan_queue", tag=tag)
        self.assertEqual((same.status_code, same.body), (304, b""))
        self.db.get(Job, "0").torrent_name = "changed"
        self.db.commit()
        changed = self.page("scan_queue", tag=tag)
        self.assertEqual(json.loads(changed.body)[0]["torrent_name"], "changed")
        self.db.get(Job, "4").hook_status = "succeeded"
        self.db.commit()
        counts = self.page("scan_queue", tag=changed.headers["ETag"])
        self.assertEqual((counts.status_code, counts.headers["X-Clearable-Count"]), (200, "2"))
        self.assertEqual(len(json.loads(self.page(limit=None).body)), 6)

    def test_reviews_have_their_own_filter_and_global_count_without_leaking_reports(self):
        first = self.page("scan_queue")
        job = make_job("held", "review_required")
        job.review_status = "required"
        run = ScanRun(job_id="held", verdict="review", review_history='[{"reason":"private admin note"}]')
        self.db.add_all([job, run])
        self.db.commit()
        updated = self.page("scan_queue", tag=first.headers["ETag"])
        self.assertEqual((updated.status_code, updated.headers["X-Review-Count"]), (200, "1"))
        self.assertEqual(updated.headers["X-Total-Count"], "2")
        self.assertEqual(self.page("downloading").headers["X-Total-Count"], "0")
        response = self.page("review_required")
        row, = json.loads(response.body)
        self.assertEqual((row["id"], row["review_status"]), ("held", "required"))
        self.assertIn("Review required", row["activity_summary"])
        self.assertNotIn(b"private admin note", response.body)
        self.assertEqual(self.page("failed").headers["X-Total-Count"], "1")

    def test_old_holds_use_saved_filename_without_rewriting_the_job(self):
        original = "Scanner safety check blocked promotion: Heuristics.Broken.Media.JPEG.JFIFdupAppMarker"
        self.db.get(Job, "2").last_error = original
        self.db.add(ScanRun(job_id="2", root_path="/staging/film.mkv", verdict="error"))
        item = ScanFile(job_id="2", relative_path=".", size_bytes=10, mtime_ns=1, status="error")
        self.db.add(item)
        self.db.commit()
        for relative, label in ((".", "film.mkv"), ("extras/poster.jpg", "extras/poster.jpg")):
            item.relative_path = relative
            self.db.commit()
            row, = json.loads(self.page("failed").body)
            self.assertEqual(row["scan_failed_file"], label)
            self.assertEqual(row["last_error"], original)
            self.assertFalse(self.db.dirty)
