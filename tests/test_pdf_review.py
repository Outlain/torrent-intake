"""Real parser processes, synthetic documents, no network or live ClamD."""
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

try:
    import pikepdf as p
    from PIL import Image
except ImportError:
    if sys.platform != "darwin":
        raise
    raise unittest.SkipTest("Install the pinned document inspection wheels for local macOS tests.")

from app.jpeg_review import JPEG_REASONS, document_report
from app.pdf_review import MAX_DOCUMENT, inspect_document
from app.scanner import ScanInterrupted, ScannerLimitError, parse_scan_response

DUPLICATE, MISPLACED, SPURIOUS = JPEG_REASONS


def jpeg(*, progressive=False):
    buffer = io.BytesIO()
    Image.new("RGB", (6, 4), "green").save(buffer, format="JPEG", progressive=progressive)
    return buffer.getvalue()


def image_stream(pdf, data):
    return p.Stream(pdf, data, Type=p.Name.XObject, Subtype=p.Name.Image,
                    Width=6, Height=4, ColorSpace=p.Name.DeviceRGB,
                    BitsPerComponent=8, Filter=p.Name.DCTDecode)


def document(data, customize=None, *, encryption=False):
    with p.new() as pdf:
        page = pdf.add_blank_page()
        obj = image_stream(pdf, data)
        page.obj.Resources = p.Dictionary(XObject=p.Dictionary(Picture=obj))
        page.obj.Contents = p.Stream(pdf, b"/Picture Do")
        if customize:
            customize(pdf, page, obj)
        out = io.BytesIO()
        pdf.save(out, encryption=encryption)
        return out.getvalue()


def reply(rule=DUPLICATE):
    return parse_scan_response(f"stream: {rule} FOUND")


class DocumentInspectionTests(unittest.TestCase):
    def inspect(self, content, scan=None, *, active=lambda: None, timeout=30):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "extensionless"
            source.write_bytes(content)
            with source.open("rb") as f:
                f.seek(1)
                result = inspect_document(f.fileno(), scan_jpeg=scan or (lambda data: reply()),
                                          deadline=time.monotonic() + timeout,
                                          check_active=active)
                self.assertEqual(os.lseek(f.fileno(), 0, os.SEEK_CUR), 1)
            self.assertEqual(source.read_bytes(), content)
            self.assertEqual(list(Path(directory).iterdir()), [source])
            return result

    def test_three_standalone_warnings_require_exact_reproduction(self):
        raw = jpeg()
        for rule, sample in [
            (DUPLICATE, raw[:20] + raw[2:]),
            (MISPLACED, raw[:2] + b"\xff\xfe\x00\x03x" + raw[2:]),
            (SPURIOUS, raw[:20] + b" " + raw[20:]),
        ]:
            with self.subTest(rule=rule):
                scan = Mock(side_effect=lambda data: reply(rule))
                result = self.inspect(sample, scan)
                self.assertTrue(result.complete, result)
                self.assertEqual(result.file_type, "jpeg")
                scan.assert_called_once_with(sample)
                image, = result.images
                self.assertEqual((image.width, image.height, image.size_bytes), (6, 4, len(sample)))
                self.assertEqual(image.rule, rule.casefold())
                self.assertTrue(document_report(rule, result)["eligible"])
                other = MISPLACED if rule == DUPLICATE else DUPLICATE
                self.assertFalse(document_report(other, result)["eligible"])

    def test_pdf_nested_form_and_shared_image_rescan_original_bytes_once(self):
        raw = jpeg()
        duplicate = raw[:20] + raw[2:]
        other = jpeg(progressive=True)

        def add_pages(pdf, page, obj):
            # Only actual image draws on each page count, even for shared resources.
            form = p.Stream(pdf, b"/Shared Do", Type=p.Name.XObject, Subtype=p.Name.Form,
                            BBox=p.Array([0, 0, 6, 4]), Resources=p.Dictionary(XObject=p.Dictionary(Shared=obj)))
            page = pdf.add_blank_page()
            page.obj.Resources = p.Dictionary(XObject=p.Dictionary(Other=image_stream(pdf, other), Unused=obj))
            page.obj.Contents = p.Stream(pdf, b"/Other Do")
            page = pdf.add_blank_page()
            page.obj.Resources = p.Dictionary(XObject=p.Dictionary(Nested=form))
            page.obj.Contents = p.Stream(pdf, b"/Nested Do /Nested Do")

        scan = Mock(side_effect=lambda data: reply() if data == duplicate else (False, None))
        result = self.inspect(document(duplicate, add_pages), scan)
        self.assertTrue(result.complete, result)
        self.assertEqual((result.file_type, result.page_count), ("pdf", 3))
        self.assertGreater(result.object_count, 3)
        self.assertCountEqual([call.args[0] for call in scan.call_args_list], [duplicate, other])
        self.assertEqual(len(result.images), 2)
        by_pages = {im.pages: im for im in result.images}
        self.assertEqual(by_pages[(1, 3)].rule, DUPLICATE.casefold())
        self.assertRegex(by_pages[(1, 3)].object_id, r"^\d+ 0 R$")
        self.assertIsNone(by_pages[(2,)].rule)
        self.assertTrue(document_report(DUPLICATE, result)["eligible"])

    def test_many_page_textbook_checks_all_images(self):
        raw = jpeg()

        def add_pages(pdf, page, obj):
            for _ in range(800):
                page = pdf.add_blank_page()
                page.obj.Resources = p.Dictionary(XObject=p.Dictionary(Im=image_stream(pdf, raw)))
                page.obj.Contents = p.Stream(pdf, b"/Im Do")

        scan = Mock(return_value=(False, None))
        result = self.inspect(document(raw, add_pages), scan)
        self.assertTrue(result.complete, result.issues)
        self.assertEqual((scan.call_count, result.page_count), (801, 801))
        self.assertFalse(document_report(DUPLICATE, result)["eligible"])

    def test_actions_javascript_forms_and_attachments_block_approval(self):
        def active(pdf, page, obj):
            pdf.Root.OpenAction = p.Dictionary(S=p.Name.JavaScript, JS=p.String(""))
            pdf.Root.AcroForm = p.Dictionary(Fields=p.Array())
            pdf.attachments["readme.txt"] = b"plain text"
            page.obj.Annots = p.Array([p.Dictionary(Subtype=p.Name.Link, Rect=p.Array([0, 0, 2, 2]),
                                                   A=p.Dictionary(S=p.Name.URI, URI="https://example.invalid"))])

        result = self.inspect(document(jpeg(), active))
        self.assertFalse(result.complete)
        for reason in ("JavaScript", "action", "attachment", "forms"):
            self.assertIn(reason, " ".join(result.issues))
        self.assertFalse(document_report(DUPLICATE, result)["eligible"])

    def test_encrypted_pdf_including_empty_user_password(self):
        for password in ("", "test"):
            scan = Mock()
            result = self.inspect(document(jpeg(), encryption=p.Encryption(owner="owner", user=password)), scan)
            self.assertFalse(result.complete)
            self.assertIn("Encrypted PDF.", result.issues)
            scan.assert_not_called()

    def test_external_stream_and_unsupported_pipeline_never_supply_jpeg_data(self):
        def external(pdf, page, obj):
            obj.F = p.String("external-image")

        def compound(pdf, page, obj):
            obj.Filter = p.Array([p.Name.ASCII85Decode, p.Name.DCTDecode])

        for customize, reason in ((external, "External PDF streams"), (compound, "compound filter")):
            with self.subTest(reason=reason):
                scan = Mock()
                result = self.inspect(document(jpeg(), customize), scan)
                self.assertFalse(result.complete)
                self.assertIn(reason, " ".join(result.issues))
                scan.assert_not_called()

    def test_input_change_during_a_match_invalidates_the_report(self):
        with tempfile.TemporaryFile() as f:
            f.write(document(jpeg()))
            f.flush()

            def change_during_scan(data):
                f.write(b"changed")
                f.flush()
                return reply()

            result = inspect_document(f.fileno(), scan_jpeg=change_during_scan,
                                      deadline=time.monotonic() + 30, check_active=lambda: None)
            self.assertFalse(result.complete)
            self.assertIn("Document changed during inspection.", result.issues)
            self.assertFalse(document_report(DUPLICATE, result)["eligible"])

    def test_unsupported_and_incomplete_inputs(self):
        def inline(pdf, page, obj):
            page.obj.Contents = p.Stream(pdf, b"/Picture Do q BI /W 1 /H 1 /CS /G /BPC 8 ID 0 EI Q")

        def wrong_size(pdf, page, obj):
            obj.Width = 12

        def orphan(pdf, page, obj):
            page.obj.Contents = p.Stream(pdf, b"q Q")

        raw = jpeg()
        cases = [b"not a document", b"%PDF-1.4\n%%EOF", document(raw)[:-12], document(raw) + b"extra",
                 raw[:-5], raw + raw, raw + b"extra", b"\xff\xd8\xff\xda\x00\x02\xff\xd9",
                 document(raw, inline), document(raw, wrong_size), document(raw, orphan)]
        for i, sample in enumerate(cases):
            with self.subTest(case=i):
                result = self.inspect(sample)
                self.assertFalse(result.complete, result)
                self.assertTrue(result.issues)
                self.assertFalse(document_report(DUPLICATE, result)["eligible"])

    def test_limits_timeout_and_cancellation(self):
        with tempfile.TemporaryFile() as f:
            f.write(b"%PDF-")
            f.truncate(MAX_DOCUMENT + 1)
            f.flush()
            result = inspect_document(f.fileno(), scan_jpeg=Mock(),
                                      deadline=time.monotonic() + 60, check_active=lambda: None)
            self.assertFalse(result.complete)
            self.assertIn("size limit", " ".join(result.issues))
        self.assertFalse(self.inspect(jpeg(), timeout=-1).complete)
        with self.assertRaises(ScanInterrupted):
            self.inspect(jpeg(), active=Mock(side_effect=[None, ScanInterrupted("lease lost")]))

    def test_additional_threat_or_incomplete_scan_cannot_be_approved(self):
        result = self.inspect(document(jpeg()), lambda data: (True, "Test.Detection"))
        self.assertFalse(result.complete)
        self.assertEqual(result.images[0].threat, "Test.Detection")
        for error in (OSError("offline"), ScannerLimitError("budget exhausted")):
            result = self.inspect(jpeg(), Mock(side_effect=error))
            self.assertFalse(result.complete)
            self.assertTrue(result.issues)
        with self.assertRaises(ScanInterrupted):
            self.inspect(jpeg(), Mock(side_effect=ScanInterrupted("canceled")))
