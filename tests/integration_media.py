"""Real ffprobe + Unix-socket ClamD tests; run via run_media_integration.sh."""
from __future__ import annotations

import os
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
import zipfile
from unittest.mock import Mock, PropertyMock, patch

import pikepdf as pdf
from PIL import Image

from app.scanner import (
    ScannerIdentity, ScannerLimitError, ScannerPolicyError, ScannerReviewError, ScannerService, file_identity,
)


ROOT = Path("/test")
# The harmless, standard antivirus test string, not malware.
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
HASH_ONLY_ATTACHMENT = b"\0\xffSynthetic attachment hash test; not malware.\0" * 32
CHAPTER_HASH_TITLES = ("Synthetic chapter hash marker one", "Synthetic chapter hash marker two")
# FFmpeg's QuickTime chapter sample: 16-bit text length, text, encoding box.
# Signing the concatenation proves the separate complete-track scan is used.
CHAPTER_HASH_PAYLOAD = b"".join(
    len(title.encode()).to_bytes(2, "big") + title.encode() + b"\0\0\0\x0cencd\0\0\x01\0"
    for title in CHAPTER_HASH_TITLES
)
COVER_ART_CODECS = ("mjpeg", "png")


def jpeg_warnings() -> dict[str, bytes]:
    """Decodable fixtures with one specific marker anomaly each."""
    output = io.BytesIO()
    Image.new("RGB", (64, 64), "blue").save(output, format="JPEG")
    data = output.getvalue()
    assert data[2:11] == b"\xff\xe0\x00\x10JFIF\0" and data[20:24] == b"\xff\xdb\x00C"
    return {
        "JFIFdupAppMarker": data[:20] + data[2:],
        "JFIFmarkerBadPosition": data[:2] + data[20:89] + data[2:20] + data[89:],
        "SpuriousBytesBeforeSegment": data[:20] + b" " * 20 + data[20:],
    }


def picture_pdf(picture: bytes) -> bytes:
    with pdf.Pdf.new() as document:
        page = document.add_blank_page(page_size=(64, 64))
        photo = document.make_stream(picture, Type=pdf.Name.XObject, Subtype=pdf.Name.Image,
                                     Width=64, Height=64, ColorSpace=pdf.Name.DeviceRGB,
                                     BitsPerComponent=8, Filter=pdf.Name.DCTDecode)
        page.Resources = pdf.Dictionary(XObject=pdf.Dictionary(Photo=photo))
        page.Contents = document.make_stream(b"q 64 0 0 64 0 0 cm /Photo Do Q")
        output = io.BytesIO()
        document.save(output, compress_streams=False)
        return output.getvalue()


def prepare() -> None:
    definitions = ROOT / "defs"
    definitions.mkdir()
    (definitions / "test.ndb").write_text(f"Test.EICAR:0:*:{EICAR.hex()}\n")
    hash_definitions = (
        f"{hashlib.md5(HASH_ONLY_ATTACHMENT).hexdigest()}:{len(HASH_ONLY_ATTACHMENT)}:Test.AttachmentHash\n"
        f"{hashlib.md5(CHAPTER_HASH_PAYLOAD).hexdigest()}:{len(CHAPTER_HASH_PAYLOAD)}:Test.ChapterHash\n"
    )
    # Sign complete, valid images before ClamD starts. The MP4 containers do not
    # match these hashes: detection requires scanning each extracted cover whole.
    for codec in COVER_ART_CODECS:
        for kind, color in (("clean", "blue"), ("hash", "red")):
            content = subprocess.run([
                "ffmpeg", "-v", "error", "-nostdin", "-f", "lavfi", "-i",
                f"color=c={color}:size=32x32", "-frames:v", "1", "-threads", "1",
                "-c:v", codec, "-f", "image2pipe", "pipe:1",
            ], check=True, capture_output=True, timeout=30).stdout
            (ROOT / f"cover-{codec}-{kind}.image").write_bytes(content)
            if kind == "hash":
                hash_definitions += f"{hashlib.md5(content).hexdigest()}:{len(content)}:Test.CoverHash.{codec}\n"
    (definitions / "test.hdb").write_text(hash_definitions)
    benchmark = os.environ.get("TI_TEST_BENCHMARK_WINDOWS") == "1"
    if benchmark:
        (definitions / "test.ldb").write_text(
            "Test.WindowPCRE;Engine:81-255,Target:0;0&1;74695f706372655f74726967676572;0/ti_pcre_trigger:[A-Z]{8}/\n"
        )
    (ROOT / "clamd.conf").write_text(
        "Foreground yes\nLocalSocket /test/clamd.sock\nLocalSocketMode 600\n"
        "DatabaseDirectory /test/defs\nTemporaryDirectory /tmp\n"
        "MaxThreads 4\nMaxQueue 8\n"
        + ("StreamMaxLength 2000M\nMaxFileSize 2000M\nMaxScanSize 4000M\nDisableCache yes\n" if benchmark
           else "StreamMaxLength 8M\nMaxFileSize 8M\nMaxScanSize 16M\n")
        + "AlertExceedsMax yes\nSelfCheck 30\nPCREMaxFileSize 100M\n"
        "AlertEncrypted yes\nAlertBrokenExecutables yes\nAlertBrokenMedia yes\nHeuristicScanPrecedence no\n"
    )


def make_video(name: str, container: str, *, attachment: str | None = None,
               filename="kodi-metadata", mimetype="application/xml") -> Path:
    path = ROOT / name
    command = [
        "ffmpeg", "-v", "error", "-nostdin", "-f", "lavfi", "-i",
        "color=size=32x32:rate=1", "-t", "1", "-threads", "1", "-c:v",
        "msmpeg4v3" if container == "asf" else "ffv1",
    ]
    if attachment:
        command += [
            "-attach", str(ROOT / attachment), "-metadata:s:t", f"filename={filename}",
            "-metadata:s:t", f"mimetype={mimetype}",
        ]
    subprocess.run(command + ["-f", container, str(path)], check=True, timeout=30)
    return path


def make_chapter_video(name: str, titles: tuple[str, ...]) -> Path:
    metadata = ";FFMETADATA1\n"
    for number, title in enumerate(titles):
        for character in ("\\", "=", ";", "#"):
            title = title.replace(character, "\\" + character)
        metadata += (f"[CHAPTER]\nTIMEBASE=1/1000\nSTART={number * 1000}\n"
                     f"END={(number + 1) * 1000}\ntitle={title}\n")
    path = ROOT / name
    subprocess.run([
        "ffmpeg", "-v", "error", "-nostdin", "-f", "lavfi", "-i", "color=size=32x32:rate=1",
        "-f", "ffmetadata", "-i", "pipe:0", "-map", "0:v:0", "-map_chapters", "1",
        "-t", str(len(titles)), "-threads", "1", "-c:v", "mpeg4", str(path),
    ], input=metadata.encode(), check=True, timeout=30)
    return path


def make_cover_video(codec: str, kind: str) -> Path:
    path = ROOT / f"cover-{codec}-{kind}.mp4"
    # MP4's covr atom creates a real attached_pic video stream, but has no
    # Matroska-style filename or mimetype tags. Do not manufacture those tags.
    subprocess.run([
        "ffmpeg", "-v", "error", "-nostdin", "-f", "lavfi", "-i", "color=size=32x32:rate=1",
        "-f", "image2pipe", "-c:v", codec, "-i", str(path.with_suffix(".image")),
        "-map", "0:v:0", "-map", "1:v:0", "-t", "1", "-threads", "1",
        "-c:v:0", "mpeg4", "-c:v:1", "copy", "-disposition:v:1", "attached_pic", str(path),
    ], check=True, timeout=30)
    return path


def check_multi_file_review(scanner, identity, pictures):
    """Verify that a real ClamD finding survives the file loop and cannot hide a later detection."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import reviews
    from app.db import Base
    from app.models import Job, ScanRun
    from app.scan_coordinator import ScanClaim, ScanCoordinator
    from test_scan_coordinator import make_job

    root = ROOT / "mixed"
    root.mkdir()
    (root / "book.pdf").write_bytes(picture_pdf(pictures["JFIFdupAppMarker"]))
    (root / "cover.jpg").write_bytes(pictures["JFIFmarkerBadPosition"])
    (root / "back.jpg").write_bytes(pictures["SpuriousBytesBeforeSegment"])
    last = root / "last.txt"
    last.write_bytes(b"x" * 8192)  # The coordinator processes the smallest file first.
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, autoflush=False)
    coordinator = ScanCoordinator()
    coordinator.scanner = scanner
    qbt = coordinator.qbt = Mock()
    job = make_job("mixed")
    job.staging_root_initial = str(ROOT)
    job.qbt_hash = "f" * 40
    qbt.get_torrent.return_value = SimpleNamespace(
        hash=job.qbt_hash, tags=f"{job.managed_tag},{job.unique_tag}", state="pausedUP",
        progress=1.0, amount_left=0, save_path=str(ROOT), content_path=str(root),
    )
    qbt.get_files.return_value = [
        {"name": f"mixed/{f.name}", "size": f.stat().st_size, "priority": 1} for f in root.iterdir()
    ]
    with (patch("app.scan_coordinator.SessionLocal", sessions), patch("app.scan_coordinator.emit_event"),
          patch("app.reviews.emit_event"), patch.object(scanner, "require_healthy", return_value=identity)):
        with sessions() as db:
            db.add_all([job, ScanRun(job_id="mixed", worker_id="fixture")])
            db.commit()
        coordinator.run_claim(ScanClaim("mixed", "fixture", False), threading.Event())
        with sessions() as db:
            report = reviews.review_report(db, "mixed", paused=False)
            assert report["eligible"] and report["counts"] == dict(total=4, review=3, clean=1, infected=0, pending=0), report
            assert next(f for f in report["files"] if f["path"] == "book.pdf")["images"][0]["pages"] == [1]
            reviews.decide(db, coordinator, "mixed", report["revision"], approve=False)
            db.get(Job, "mixed").state = "scanning"
            db.get(ScanRun, "mixed").worker_id = "second"
            db.commit()
        last.write_bytes(b"x" * (8192 - len(EICAR)) + EICAR)
        coordinator.run_claim(ScanClaim("mixed", "second", False), threading.Event())
        with sessions() as db:
            report = reviews.review_report(db, "mixed", paused=False)
            assert not report["eligible"] and report["state"] == "scan_infected", report
            assert report["counts"]["review"] == 3 and report["counts"]["infected"] == 1
            assert "EICAR" in db.get(Job, "mixed").threat_name
            qbt.set_location.assert_not_called()
            qbt.resume.assert_not_called()
    engine.dispose()
    print("PASS real ClamD mixed job: 3 held, 1 clean, then full rescan with later EICAR blocking approval", flush=True)


def run() -> None:
    scanner = ScannerService()
    scanner.settings = scanner.settings.model_copy(update={
        "clamd_socket_path": "/test/clamd.sock",
        "per_job_scan_workers": 4,
        "large_media_enabled": True,
    })
    deadline = time.monotonic() + 60
    while True:
        try:
            version = scanner._clamd_request("VERSION")
            break
        except (OSError, RuntimeError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.2)
    # Tiny test signatures do not have a FreshClam version/timestamp. Production
    # freshness checks are covered separately; do not download the real database.
    identity = ScannerIdentity(
        backend="clamd", engine_version=version, database_version="test",
        database_updated_at=None, policy_version=scanner.policy_version(), raw_version=version,
    )
    print(f"Testing with {version}", flush=True)
    # Exercise the real parser, independent of the synthetic signature DB.
    pictures = jpeg_warnings()
    check_multi_file_review(scanner, identity, pictures)
    for name, picture in pictures.items():
        rule = f"Heuristics.Broken.Media.JPEG.{name}"
        for kind, payload in (("jpeg", picture), ("pdf", picture_pdf(picture))):
            original = ROOT / f"{name}.{kind}"
            original.write_bytes(payload)
            try:
                scanner.scan_path(str(original), identity=identity)
            except ScannerReviewError as exc:
                report = exc.review
                assert report and report["file_type"] == kind and report["rule"] == rule, (exc, report)
                if name == "SpuriousBytesBeforeSegment" and kind == "pdf" and report["issues"]:
                    # Some qpdf builds reject this JPEG during their independent stream decode.
                    assert not report["complete"] and not report["eligible"], report
                    assert any("stream decoding" in issue for issue in report["issues"]), report
                else:
                    assert report["complete"] and report["eligible"], report
                assert not report["threat"], report
                image, = report["images"]
                assert image["rule"] == rule and image["size_bytes"] == len(picture), report
                assert image["pages"] == ([1] if kind == "pdf" else []), report
                assert original.read_bytes() == payload
                print(f"PASS real ClamD {kind}: {name} independently localized and held", flush=True)
            else:
                raise AssertionError(f"{kind} with {name} bypassed review")
    jfif = bytes.fromhex("ff e0 00 10 4a 46 49 46 00 01 01 00 00 01 00 01 00 00")
    cover = ROOT / "duplicate-header.jpg"
    cover.write_bytes(b"\xff\xd8" + jfif * 2 + bytes.fromhex("ff da 00 08 01 01 00 00 3f 00") + bytes(300) + b"\xff\xd9")
    try:
        scanner.scan_path(str(cover), identity=identity)
    except ScannerReviewError as exc:
        assert "Duplicate JFIF" in str(exc) and 'stage="native"' in str(exc), exc
        assert not exc.review["eligible"], "Undecodable JPEG must not be approvable"
        print("PASS duplicate JFIF review with real ClamD", flush=True)
    else:
        raise AssertionError("Duplicate JFIF should require review")
    zipped = ROOT / "duplicate-header.zip"
    cover.write_bytes(pictures["JFIFdupAppMarker"])
    with zipfile.ZipFile(zipped, "w") as archive:
        archive.writestr("artwork/poster.jpg", cover.read_bytes())
        archive.writestr("artwork/poster-2.jpg", cover.read_bytes())
    scratch = Path(os.environ.get("TI_TEST_ARCHIVE_SCRATCH", str(ROOT / "external-archive-scratch")))
    scratch.mkdir(exist_ok=True)
    marker = scratch / ".mounted"
    marker.touch()
    zip_settings = scanner.settings.model_copy(update={
        "archive_scratch_dir": str(scratch), "archive_scratch_mount_marker": str(marker),
        "archive_free_space_buffer_gib": 0,  # Disposable 64 MiB test mount.
    })
    try:
        with patch.object(scanner, "settings", zip_settings):
            scanner.scan_path(str(zipped), identity=identity)
    except ScannerReviewError as exc:
        assert "Duplicate JFIF" in str(exc) and 'archive_member="artwork/poster.jpg"' in str(exc), exc
        assert exc.review["eligible"] and exc.review["file_type"] == "archive", exc.review
        assert [image["archive_member"] for image in exc.review["images"]] == [
            "artwork/poster.jpg", "artwork/poster-2.jpg",
        ], exc.review
        print("PASS duplicate JFIF located inside native ZIP with real ClamD", flush=True)
    else:
        raise AssertionError("ZIP with duplicate JFIF should require review")
    embedded = make_video("duplicate-cover.mkv", "matroska", attachment=cover.name,
                          filename="poster.jpg", mimetype="image/jpeg")
    try:
        scanner.scan_path(str(embedded), identity=identity)
    except ScannerReviewError as exc:
        assert all(detail in str(exc) for detail in (
            "Duplicate JFIF", 'stage="attachment"', "stream_index=1", "attachment=",
        )), exc
        assert exc.review["eligible"] and exc.review["images"][0]["stream_index"] == 1, exc.review
        print("PASS duplicate JFIF located in extracted MKV cover with real ClamD", flush=True)
    else:
        raise AssertionError("Attached duplicate JFIF should require review")
    (ROOT / "clean.xml").write_bytes(b"<movie><title>Fixture</title></movie>")
    (ROOT / "infected.xml").write_bytes(b"<movie><plot>" + b" " * 4096 + EICAR + b"</plot></movie>")
    clean_asf = make_video("asf-with-avi-name.avi", "asf")
    clean_mkv = make_video("kodi-clean.mkv", "matroska", attachment="clean.xml")
    infected_mkv = make_video("kodi-eicar.mkv", "matroska", attachment="infected.xml")
    (ROOT / "hash-only.bin").write_bytes(HASH_ONLY_ATTACHMENT)
    hash_mkv = make_video("hash-only.mkv", "matroska", attachment="hash-only.bin",
                          filename="../../escape.ttf", mimetype="application/x-truetype-font")
    subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "color=size=32x32",
                    "-frames:v", "1", "-threads", "1", str(ROOT / "cover.png")], check=True, timeout=30)
    picture_mkv = make_video("picture.mkv", "matroska", attachment="cover.png",
                             filename="cover.png", mimetype="image/png")
    cover_cases = tuple(
        (make_cover_video(codec, kind), codec, kind == "hash")
        for codec in COVER_ART_CODECS for kind in ("clean", "hash")
    )
    # Synthetic TTC-named objects test admission/extraction/scanning, not font
    # rendering or conformance. A filename must never exempt bytes from ClamD.
    (ROOT / "font-collection.ttc").write_bytes(b"Synthetic harmless font-collection test attachment")
    (ROOT / "font-eicar.ttc").write_bytes(EICAR)
    ttc_clean = make_video("ttc-clean.mkv", "matroska", attachment="font-collection.ttc",
                           filename="2024-01-27@16_13_58_5643_msmincho.ttc", mimetype="application/octet-stream")
    ttc_eicar = make_video("ttc-eicar.mkv", "matroska", attachment="font-eicar.ttc",
                           filename="subtitle.TTC", mimetype="application/octet-stream")
    ttc_hash = make_video("ttc-hash-only.mkv", "matroska", attachment="hash-only.bin",
                          filename="font.ttc", mimetype="application/octet-stream")
    timed_mp4 = ROOT / "timecode.mp4"
    subprocess.run(["ffmpeg", "-v", "error", "-nostdin", "-f", "lavfi", "-i",
                    "color=size=32x32:rate=25", "-t", "1", "-threads", "1", "-c:v", "mpeg4",
                    "-timecode", "00:00:00:00", str(timed_mp4)], check=True, timeout=30)
    chapter_clean = make_chapter_video("chapter-clean.mp4", ("Opening chapter", "Ending chapter"))
    chapter_eicar = make_chapter_video("chapter-eicar.mp4", ("Opening chapter", EICAR.decode()))
    chapter_hash = make_chapter_video("chapter-hash.mp4", CHAPTER_HASH_TITLES)
    chapter_broken = ROOT / "chapter-broken.mp4"
    broken = bytearray(chapter_clean.read_bytes())
    start = broken.index(b"Opening chapter") - 2
    broken[start:start + 2] = b"\xff\xff"  # Length claims more text than the sample contains.
    chapter_broken.write_bytes(broken)
    infected_asf = ROOT / "asf-eicar.avi"
    asf_bytes = clean_asf.read_bytes()
    # Put EICAR across a test-window boundary, beyond the original media data.
    boundary = ((len(asf_bytes) // (1024 - 128)) + 2) * (1024 - 128)
    infected_asf.write_bytes(asf_bytes + b"\0" * (boundary - 20 - len(asf_bytes)) + EICAR)

    def check(path: Path, *, infected: bool, method: str, threat="EICAR") -> None:
        result = scanner.scan_path(str(path), identity=identity)
        assert result.infected == infected and result.clean != infected, result
        assert result.scan_method == method, result
        if infected:
            assert threat in (result.threat_name or ""), result
        print(f"PASS {method}: {path.name}: {result.threat_name if infected else 'clean'}", flush=True)

    for path, infected in ((clean_asf, False), (infected_mkv, True)):
        check(path, infected=infected, method="clamd_native")
    for path in (clean_mkv, picture_mkv, ttc_clean):
        check(path, infected=False, method="clamd_native_with_attachments")

    descriptor = os.open(ttc_eicar, os.O_RDONLY)
    try:
        probe = scanner._probe_large_media_descriptor(descriptor, str(ttc_eicar))
        assert probe.attachments[0].filename == "subtitle.TTC"
        infected, threat, _ = scanner._scan_media_attachments(
            descriptor, str(ttc_eicar), file_identity(os.fstat(descriptor)), probe,
            deadline=time.monotonic() + 30, heartbeat=None, should_stop=None,
        )
        assert infected and "EICAR" in threat
        print("PASS extracted TTC-named attachment with generic MIME: EICAR detected", flush=True)
    finally:
        os.close(descriptor)

    descriptor = os.open(hash_mkv, os.O_RDONLY)
    try:
        native = scanner._scan_descriptor(descriptor, str(hash_mkv), file_identity(os.fstat(descriptor)), heartbeat=None, should_stop=None)
        assert not native[0], "fixture must demonstrate an attachment missed by the opaque native scan"
    finally:
        os.close(descriptor)
    check(hash_mkv, infected=True, method="clamd_native_with_attachments", threat="AttachmentHash")
    check(ttc_hash, infected=True, method="clamd_native_with_attachments", threat="AttachmentHash")

    for path, codec, expected_infected in cover_cases:
        raw_probe = json.loads(subprocess.run([
            "ffprobe", "-v", "error", "-show_streams", "-of", "json", str(path),
        ], check=True, capture_output=True, timeout=30).stdout)
        pictures = [stream for stream in raw_probe["streams"]
                    if stream.get("disposition", {}).get("attached_pic") == 1]
        assert len(pictures) == 1, raw_probe
        assert pictures[0]["codec_type"] == "video" and pictures[0]["codec_name"] == codec, pictures
        assert not {"filename", "mimetype"}.intersection(pictures[0].get("tags", {})), pictures
        descriptor = os.open(path, os.O_RDONLY)
        try:
            expected = file_identity(os.fstat(descriptor))
            probe = scanner._probe_large_media_descriptor(descriptor, str(path))
            assert len(probe.attachments) == 1 and probe.attachments[0].is_picture, probe
            assert probe.attachments[0].index == pictures[0]["index"], probe
            assert probe.attachments[0].size_bytes is None, probe
            scanned_images = []
            real_scan = scanner._scan_descriptor

            def record_image(image_descriptor, *args, **kwargs):
                scanned_images.append(os.pread(image_descriptor, os.fstat(image_descriptor).st_size, 0))
                return real_scan(image_descriptor, *args, **kwargs)

            with patch.object(scanner, "_scan_descriptor", side_effect=record_image):
                infected, threat, _ = scanner._scan_media_attachments(
                    descriptor, str(path), expected, probe,
                    deadline=time.monotonic() + 30, heartbeat=None, should_stop=None,
                )
            assert scanned_images == [path.with_suffix(".image").read_bytes()], path
            assert infected == expected_infected, (path, infected, threat)
            if expected_infected:
                assert f"CoverHash.{codec}" in (threat or ""), threat
            print(f"PASS nameless {codec} MP4 cover extracted whole: {threat or 'clean'}", flush=True)
        finally:
            os.close(descriptor)

    descriptor = os.open(chapter_hash, os.O_RDONLY)
    try:
        expected = file_identity(os.fstat(descriptor))
        probe = scanner._probe_large_media_descriptor(descriptor, str(chapter_hash))
        assert len(probe.attachments) == 1 and probe.attachments[0].chapter_samples == 2
        raw = scanner._read_mp4_chapter_track(
            descriptor, str(chapter_hash), expected, probe.attachments[0], maximum=8192,
            deadline=time.monotonic() + 30, heartbeat=None, should_stop=None,
        )
        assert raw == CHAPTER_HASH_PAYLOAD, "all chapter samples and trailing boxes must be preserved"
        native = scanner._scan_descriptor(descriptor, str(chapter_hash), expected, heartbeat=None, should_stop=None)
        assert not native[0], "fixture must distinguish whole-container and complete chapter scans"
    finally:
        os.close(descriptor)

    # A native limit below 2000 MiB must use the same verified attachment path.
    original_scan = scanner._scan_descriptor
    native_limit_paths = {str(chapter_clean), *(str(path) for path, _, _ in cover_cases)}

    def native_limit(descriptor, path, *args, **kwargs):
        if path in native_limit_paths:
            raise ScannerLimitError("synthetic native MaxScanSize limit", limit_name="maxscansize")
        return original_scan(descriptor, path, *args, **kwargs)

    with patch.object(scanner, "_scan_descriptor", side_effect=native_limit):
        check(chapter_clean, infected=False, method="media_windows_and_attachments")
        for path, codec, infected in cover_cases:
            check(path, infected=infected, method="media_windows_and_attachments", threat=f"CoverHash.{codec}")

    # Scale only routing/window sizes for tiny fixtures. Real ffprobe, opened
    # descriptors, parallel INSTREAM requests, ClamD and replies remain unmocked.
    settings_type = type(scanner.settings)
    with (
        patch.object(settings_type, "scanner_max_file_bytes", new_callable=PropertyMock, return_value=8192),
        patch.object(settings_type, "large_media_chunk_bytes", new_callable=PropertyMock, return_value=1024),
        patch.object(settings_type, "large_media_min_chunk_bytes", new_callable=PropertyMock, return_value=256),
        patch.object(settings_type, "large_media_overlap_bytes", new_callable=PropertyMock, return_value=128),
    ):
        for path in (clean_asf, clean_mkv, infected_mkv, infected_asf, hash_mkv, picture_mkv,
                     ttc_clean, ttc_eicar, ttc_hash, timed_mp4,
                     chapter_clean, chapter_eicar, chapter_hash, chapter_broken,
                     *(path for path, _, _ in cover_cases)):
            if path.stat().st_size <= 8192:
                with path.open("ab") as output:
                    output.write(b"\0" * (8193 - path.stat().st_size))
        for path, infected in (
            (clean_asf, False), (clean_mkv, False),
            (infected_asf, True), (infected_mkv, True), (ttc_clean, False), (ttc_eicar, True),
            (chapter_clean, False), (chapter_eicar, True),
        ):
            check(path, infected=infected, method="media_windows_and_attachments")
        check(hash_mkv, infected=True, method="media_windows_and_attachments", threat="AttachmentHash")
        check(ttc_hash, infected=True, method="media_windows_and_attachments", threat="AttachmentHash")
        check(picture_mkv, infected=False, method="media_windows_and_attachments")
        check(chapter_hash, infected=True, method="media_windows_and_attachments", threat="ChapterHash")
        for path, codec, infected in cover_cases:
            check(path, infected=infected, method="media_windows_and_attachments", threat=f"CoverHash.{codec}")
        try:
            scanner.scan_path(str(chapter_broken), identity=identity)
        except ScannerPolicyError as error:
            assert "chapter" in str(error), error
            print(f"PASS malformed chapter sample stays blocked: {error}", flush=True)
        else:
            raise AssertionError("malformed chapter sample was admitted")

        try:
            scanner.scan_path(str(timed_mp4), identity=identity)
        except ScannerPolicyError as error:
            message = str(error)
            for detail in ("unsupported stream type", 'stream_type="data"', 'codec_tag="tmcd"',
                           "stream_index=", "codec=", "container=", str(timed_mp4)):
                assert detail in message, message
            assert "oversized" not in message
            print(f"PASS MP4 data track remains blocked with diagnostic context: {message}", flush=True)
        else:
            raise AssertionError("unsupported MP4 data track was admitted")

        (ROOT / "not-video.mkv").write_bytes(b"not a video\n" * 1000)
        try:
            scanner.scan_path(str(ROOT / "not-video.mkv"), identity=identity)
        except ScannerPolicyError:
            print("PASS malformed media stays blocked", flush=True)
        else:
            raise AssertionError("malformed media received a verdict")

    # A ZIP marked encrypted must be held, never treated as malware or clean.
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as writer:
        writer.writestr("payload.txt", b"harmless fixture data" * 10)
    marked = bytearray(archive.getvalue())
    marked[6] |= 1
    marked[marked.index(b"PK\x01\x02") + 8] |= 1
    encrypted_path = ROOT / "encrypted.zip"
    encrypted_path.write_bytes(marked)
    try:
        scanner.scan_path(str(encrypted_path), identity=identity)
    except ScannerPolicyError as error:
        assert "Encrypted" in str(error), error
        print("PASS encrypted archive is held, not an infection", flush=True)
    else:
        raise AssertionError("encrypted archive received a verdict")
    assert not list(Path("/tmp").glob("ti-attachment-*")), "temporary attachments leaked"
    from integration_archives import run_archive_checks
    run_archive_checks(scanner, identity, ROOT, EICAR)
    if os.environ.get("TI_TEST_BENCHMARK_WINDOWS") == "1":
        benchmark_windows(scanner, clean_asf)


def benchmark_windows(scanner: ScannerService, source: Path) -> None:
    """Synthetic coverage/timing comparison, not a production throughput claim."""
    sample = ROOT / "window-benchmark.avi"
    with sample.open("wb") as output:
        output.write(source.read_bytes())
        output.seek(128 * 1024 * 1024 - 128)
        output.write(b"ti_pcre_trigger:ABCDEFGH" + b"\0" * 105)
    descriptor = os.open(sample, os.O_RDONLY)
    try:
        expected = file_identity(os.fstat(descriptor))
        for window in (512, 32):
            scanner.settings.large_media_chunk_mib = window
            scanner.settings.large_media_min_chunk_mib = min(64, window // 2)
            started = time.monotonic()
            infected, threat, _ = scanner._scan_large_media_descriptor(
                descriptor, str(sample), expected, heartbeat=None, should_stop=None,
            )
            print(f"BENCHMARK synthetic=128MiB window={window}MiB elapsed={time.monotonic()-started:.3f}s pcre_detected={infected}", flush=True)
            assert infected == (window == 32), (window, infected, threat)
    finally:
        os.close(descriptor)


if __name__ == "__main__":
    assert os.getuid() != 0, "integration tests must run non-root"
    if sys.argv[1:] == ["prepare"]:
        prepare()
    elif sys.argv[1:] == ["scan"]:
        run()
    else:
        raise SystemExit("usage: integration_media.py prepare|scan")
