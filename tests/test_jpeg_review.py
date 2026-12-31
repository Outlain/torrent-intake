"""Offline diagnostic routing, isolation, continuation and fail-closed eligibility."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import PropertyMock, patch

from app.archive_tools import ArchiveError
from app.jpeg_review import document_report
from app.pdf_review import DocumentReview, ImageReview
from app.scanner import (
    MediaAttachment, MediaProbe, ScanInterrupted, ScannerReviewError,
    ScannerService, file_identity, parse_scan_response,
)
from integration_media import jpeg_warnings, picture_pdf
from test_scan_coordinator import identity


PREFIX = "Heuristics.Broken.Media.JPEG."
DUPLICATE = PREFIX + "JFIFdupAppMarker"
MISPLACED = PREFIX + "JFIFmarkerBadPosition"
SPURIOUS = PREFIX + "SpuriousBytesBeforeSegment"
OK = b"stream: OK"
THREAT = b"stream: Test.Synthetic FOUND"
LIMIT = b"stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND"


def found(rule=DUPLICATE):
    return f"stream: {rule} FOUND".encode()


class JpegReviewTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = root / "source.bin"
        self.scanner = ScannerService()
        self.scanner.settings = self.scanner.settings.model_copy(update={
            "archive_scratch_dir": None, "archive_scratch_mount_marker": None,
            "archive_enabled": True, "per_job_scan_workers": 1, "large_media_enabled": True,
        })
        self.pictures = jpeg_warnings()

    def scan_held(self, data, responses, **kwargs):
        self.path.write_bytes(data)
        with (
            patch.object(self.scanner, "_scan_descriptor_window", side_effect=responses) as request,
            self.assertRaises(ScannerReviewError) as caught,
        ):
            self.scanner.scan_path(str(self.path), identity=identity(), **kwargs)
        report = caught.exception.review
        self.assertIsNotNone(report)
        self.assertEqual(report, json.loads(json.dumps(report)))
        self.assertEqual(self.path.read_bytes(), data)
        return report, request.call_count

    def test_only_exact_rules_offer_diagnostics(self):
        for rule in (DUPLICATE, SPURIOUS, MISPLACED):
            with self.subTest(rule=rule), self.assertRaises(ScannerReviewError) as caught:
                parse_scan_response(found(rule.upper()).decode())
            report = caught.exception.with_context(stage="nested").review
            self.assertEqual(report["rule"], rule)
            self.assertFalse(report["eligible"])
        for rule in (DUPLICATE + ".Other", "Heuristics.Encrypted.PDF", PREFIX + "Other"):
            with self.subTest(rule=rule), self.assertRaises(ScannerReviewError) as caught:
                parse_scan_response(found(rule).decode())
            self.assertIsNone(caught.exception.review)

    def test_original_image_bytes_rescanned_once_without_recursive_reviews(self):
        for suffix, jpeg in self.pictures.items():
            for kind, data in (("jpeg", jpeg), ("pdf", picture_pdf(jpeg))):
                sent = []

                def record(fd, *, length, offset, **kwargs):
                    sent.append(os.pread(fd, length, offset))
                    return found(PREFIX + suffix)

                with self.subTest(kind=kind, rule=suffix):
                    report, count = self.scan_held(data, record)
                    self.assertEqual(count, 2)
                    self.assertEqual(sent, [data, jpeg])
                    self.assertEqual(report["file_type"], kind)
                    self.assertEqual(report["stage"], "native")
                    image, = report["images"]
                    self.assertEqual(image["rule"], PREFIX + suffix)
                    self.assertEqual(image["pages"], [1] if kind == "pdf" else [])
                    self.assertEqual((image["width"], image["height"], image["size_bytes"]), (64, 64, len(jpeg)))
                    if kind == "pdf" and suffix == "SpuriousBytesBeforeSegment" and report["issues"]:
                        self.assertFalse(report["eligible"])
                    else:
                        self.assertTrue(report["complete"] and report["eligible"], report)

    def test_missing_unsupported_conflicting_incomplete_and_positive_results_cannot_be_approved(self):
        report, count = self.scan_held(b"unknown data", [found()])
        self.assertFalse(report["eligible"])
        self.assertEqual(count, 1)
        for secondary in (OK, found(MISPLACED), found("Heuristics.Encrypted.Zip"), LIMIT,
                          OSError("disconnect"), THREAT):
            with self.subTest(secondary=secondary):
                report, count = self.scan_held(self.pictures["JFIFdupAppMarker"], [found(), secondary])
                self.assertEqual(count, 2)
                self.assertFalse(report["eligible"])
                self.assertTrue(report["issues"])
                self.assertEqual(report["threat"], "Test.Synthetic" if secondary == THREAT else None)

    def test_only_flagged_page_objects_stored_and_conflicts_block_approval(self):
        images = tuple(ImageReview((n,), f"{n} 0 R", 30, 32, 800, DUPLICATE if n == 880 else None)
                       for n in range(1, 1001))
        document = DocumentReview("pdf", True, (), images, 1000, 4200)
        report = document_report(DUPLICATE, document)
        self.assertTrue(report["eligible"])
        self.assertEqual(report["image_count"], 1000)
        self.assertEqual([img["pages"] for img in report["images"]], [[880]])
        conflict = ImageReview((1001,), "1001 0 R", 30, 32, 800, SPURIOUS)
        report = document_report(DUPLICATE, DocumentReview("pdf", True, (), (*images, conflict)))
        self.assertFalse(report["eligible"])
        self.assertEqual(len(report["images"]), 2)

    def test_diagnostics_honor_cancellation_and_lease_loss(self):
        self.path.write_bytes(self.pictures["JFIFdupAppMarker"])
        stop = threading.Event()

        def warn_and_stop(*args, **kwargs):
            stop.set()
            return found()

        with (
            patch.object(self.scanner, "_scan_descriptor_window", side_effect=warn_and_stop),
            self.assertRaises(ScanInterrupted),
        ):
            self.scanner.scan_path(str(self.path), identity=identity(), should_stop=stop.is_set)
        with (
            patch.object(self.scanner, "_scan_descriptor_window", return_value=found()),
            self.assertRaises(ScanInterrupted),
        ):
            self.scanner.scan_path(str(self.path), identity=identity(), heartbeat=lambda: False)

    def test_member_warning_does_not_skip_later_members_or_ignore_extraction_failure(self):
        member = self.path.parent / "one"
        member.write_bytes(self.pictures["JFIFdupAppMarker"])

        def extract(fd, *, scan_member, **kwargs):
            scan_member(str(member), "pictures/cover.jpg")
            if later == "error":
                raise ArchiveError("incomplete")
            return scan_member(str(member), "pictures/other.jpg")

        for later in ("error", THREAT, OK):
            with self.subTest(later=later), patch("app.scanner.scan_archive", side_effect=extract):
                report, count = self.scan_held(b"PK\x03\x04" + bytes(50), [found(), found(), found(), later])
                self.assertEqual(count, 3 if later == "error" else 4)
                self.assertEqual(report["file_type"], "archive")
                self.assertEqual(report["images"][0]["archive_member"], "pictures/cover.jpg")
                self.assertEqual(report["eligible"], later == OK)
                self.assertEqual(report["threat"], "Test.Synthetic" if later == THREAT else None)

    def test_native_or_extracted_warning_does_not_skip_later_media_attachments(self):
        jpeg = self.pictures["JFIFdupAppMarker"]
        probe = MediaProbe("matroska", (
            MediaAttachment(3, "cover.jpg", None, True), MediaAttachment(5, "poster.jpg", None, True),
        ))
        for native in (OK, found()):
            for later in (THREAT, OK, LIMIT, found(SPURIOUS)):
                with (
                    self.subTest(native=native, later=later),
                    patch.object(self.scanner, "_probe_large_media_descriptor", return_value=probe),
                    patch.object(self.scanner, "_run_media_tool", return_value=SimpleNamespace(stdout=jpeg)),
                ):
                    report, count = self.scan_held(b"\x1aE\xdf\xa3payload", [native, found(), found(), later, later])
                    self.assertGreaterEqual(count, 4)
                    self.assertEqual(report["file_type"], "media")
                    self.assertEqual(report["images"][0]["stream_index"], 3)
                    self.assertEqual(report["images"][0]["attachment"], "cover.jpg")
                    self.assertEqual(report["eligible"], later == OK)
                    self.assertEqual(report["threat"], "Test.Synthetic" if later == THREAT else None)

    def test_windows_continue_after_attachment_hold_or_range_warning(self):
        probe = MediaProbe("matroska", (MediaAttachment(3, "cover.jpg", None, True),))
        picture = SimpleNamespace(stdout=self.pictures["JFIFdupAppMarker"])
        properties = type(self.scanner.settings)
        for first, last in ((OK, OK), (found(), OK), (found(), THREAT), (OK, LIMIT)):
            with (
                self.subTest(first=first, last=last),
                patch.object(self.scanner, "_probe_large_media_descriptor", return_value=probe),
                patch.object(self.scanner, "_run_media_tool", return_value=picture),
                patch.object(properties, "large_media_chunk_bytes", new_callable=PropertyMock, return_value=5),
                patch.object(properties, "large_media_overlap_bytes", new_callable=PropertyMock, return_value=0),
            ):
                report, count = self.scan_held(b"0123456789", [LIMIT, found(), found(), first, last])
                self.assertEqual(count, 5)
                self.assertEqual(report["eligible"], first == last == OK)
                self.assertEqual(report["threat"], "Test.Synthetic" if last == THREAT else None)
                if first != OK:
                    self.assertIn("byte range", " ".join(report["issues"]))

    def test_adaptive_range_warning_keeps_offset_and_does_not_skip_second_half(self):
        self.path.write_bytes(b"0123456789")
        with (
            self.path.open("rb") as handle,
            patch("app.scanner.split_large_media_window", return_value=((2, 4), (5, 5))),
            patch.object(self.scanner, "_scan_descriptor_window", side_effect=[LIMIT, found(), THREAT]) as requests,
            self.assertRaises(ScannerReviewError) as caught,
        ):
            self.scanner._scan_large_media_range(
                handle.fileno(), str(self.path), file_identity(os.fstat(handle.fileno())),
                offset=2, length=8, deadline=time.monotonic() + 15, timeout=15,
                cancellation=threading.Event(), heartbeat=None, should_stop=None,
            )
        self.assertEqual(requests.call_count, 3)
        report = caught.exception.review
        self.assertEqual((report["offset"], report["length"]), (2, 4))
        self.assertEqual(report["threat"], "Test.Synthetic")
        self.assertFalse(report["eligible"])
