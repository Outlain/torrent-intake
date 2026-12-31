"""Read-only secondary checks for native JPEG warnings. No promotion decision here.

Only the short-lived child imports document parsers. It gets a file descriptor,
never a PDF-supplied filename, and emits bounded, unmodified JPEGs over a pipe.
The owning process retains the ClamD connection, lease and cancellation policy.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import io
import json
import math
import os
import re
import resource
import selectors
import stat
import struct
import subprocess
import sys
import time
import warnings

MIB = 1024 * 1024
MAX_DOCUMENT = 512 * MIB
MAX_PAGES = 2048
MAX_OBJECTS = 50_000
MAX_IMAGES = 2048
MAX_REFERENCES = 32_768
MAX_IMAGE = 16 * MIB
MAX_TOTAL = 256 * MIB
MAX_PIXELS = 32_000_000
MAX_TOTAL_PIXELS = 2_000_000_000
MAX_HEADER = 32 * 1024
MAX_SECONDS = 240
MAX_ISSUES = 24


@dataclass(frozen=True)
class ImageReview:
    pages: tuple[int, ...]
    object_id: str
    width: int
    height: int
    size_bytes: int
    rule: str | None = None
    threat: str | None = None


@dataclass(frozen=True)
class DocumentReview:
    file_type: str
    complete: bool
    issues: tuple[str, ...]
    images: tuple[ImageReview, ...]
    page_count: int = 0
    object_count: int = 0


class _Incomplete(Exception):
    """Only application-owned messages may be returned to the dashboard."""


def _require(condition, message="Invalid document helper response."):
    if not condition:
        raise _Incomplete(message)


def _kind(fd: int) -> str:
    header = os.pread(fd, 8, 0)
    if header.startswith(b"%PDF-"):
        return "pdf"
    if header.startswith(b"\xff\xd8"):
        return "jpeg"
    return "unknown"


def _identity(fd: int):
    info = os.fstat(fd)
    _require(stat.S_ISREG(info.st_mode), "Expected a regular document file.")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def inspect_document(descriptor: int, *, scan_jpeg: Callable[[bytes], tuple[bool, str | None]],
                     deadline: float, check_active: Callable[[], None]) -> DocumentReview:
    """Scan every isolated JPEG. A complete report still requires policy review."""
    from .scanner import ScanInterrupted, ScannerReviewError

    deadline = min(time.monotonic() + MAX_SECONDS, deadline)
    kind = "unknown"
    images: list[ImageReview] = []
    issues: list[str] = []
    pages = objects = total = references = pixels = 0

    def remaining():
        check_active()
        seconds = deadline - time.monotonic()
        _require(seconds > 0, "Document inspection timed out.")
        return seconds

    def read(count: int) -> bytes:
        data = bytearray()
        while len(data) < count:
            if selector.select(timeout=min(0.25, remaining())):
                block = os.read(process.stdout.fileno(), min(65536, count - len(data)))
                _require(block, "Document helper stopped before completing inspection.")
                data.extend(block)
        return bytes(data)

    try:
        before = _identity(descriptor)
        kind = _kind(descriptor)
        _require(kind != "unknown", "Unrecognized document type. Cannot locate the JPEG reliably.")
        _require(before[2] <= MAX_DOCUMENT, "Document exceeds the inspection size limit.")
        _require(kind != "jpeg" or before[2] <= MAX_IMAGE, "JPEG exceeds the inspection size limit.")
        # Isolated Python, no working directory from the payload, credentials,
        # caller environment, stdin, app database or ClamD socket descriptors.
        command = [sys.executable, "-IB", os.path.abspath(__file__), str(descriptor),
                   str(math.ceil(remaining()))]
        with subprocess.Popen(command, cwd="/", env={}, pass_fds=(descriptor,),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, bufsize=0) as process:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    seen = set()
                    while True:
                        length, = struct.unpack("!I", read(4))
                        _require(0 < length <= MAX_HEADER)
                        packet = json.loads(read(length))
                        _require(isinstance(packet, dict))
                        if packet["type"] == "done":
                            n_pages, n_objects, reasons = packet["pages"], packet["objects"], packet["issues"]
                            _require(type(n_pages) is int and 0 <= n_pages <= MAX_PAGES
                                     and type(n_objects) is int and 0 <= n_objects <= MAX_OBJECTS
                                     and isinstance(reasons, list) and len(reasons) <= MAX_ISSUES
                                     and all(isinstance(r, str) and 0 < len(r) < 200 for r in reasons)
                                     and type(packet["count"]) is int and packet["count"] == len(images))
                            pages, objects = n_pages, n_objects
                            issues.extend(reasons)
                            break
                        _require(packet["type"] == "image" and len(images) < MAX_IMAGES)
                        label, refs = packet["object_id"], packet["pages"]
                        size, width, height = packet["size"], packet["width"], packet["height"]
                        _require(isinstance(label, str) and label not in seen and
                                 (label == "standalone" if kind == "jpeg"
                                  else re.fullmatch(r"[1-9][0-9]{0,9} [0-9]{1,5} R", label)))
                        seen.add(label)
                        _require(isinstance(refs, list) and len(refs) <= MAX_PAGES
                                 and all(type(n) is int and 1 <= n <= MAX_PAGES for n in refs)
                                 and refs == sorted(set(refs)))
                        _require(type(size) is int and 0 < size <= MAX_IMAGE and type(width) is int
                                 and type(height) is int and width > 0 and height > 0
                                 and width * height <= MAX_PIXELS)
                        references += len(refs)
                        pixels += width * height
                        total += size
                        _require(references <= MAX_REFERENCES and total <= MAX_TOTAL and pixels <= MAX_TOTAL_PIXELS)
                        data = read(size)
                        remaining()
                        rule = threat = None
                        try:
                            infected, name = scan_jpeg(data)
                            _require(type(infected) is bool and (infected or name is None),
                                     "No conclusive response for the isolated JPEG.")
                            if infected:
                                threat = name or "unknown"
                        except ScannerReviewError as exc:
                            rule = exc.rule
                        images.append(ImageReview(tuple(refs), label, width, height, size, rule, threat))
                        if threat:
                            raise _Incomplete("Additional threat detected in an isolated JPEG.")
                    while process.poll() is None:
                        try:
                            process.wait(timeout=min(remaining(), 0.25))
                        except subprocess.TimeoutExpired:
                            pass
                    _require(process.returncode == 0 and not process.stdout.read(1),
                             "Document helper did not finish successfully.")
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
        _require(before == _identity(descriptor), "Document changed during inspection.")
        if not issues:
            _require(images, "No isolated JPEG image found.")
            if kind == "pdf":
                _require(objects >= len(images) and pages > 0 and
                         all(img.pages and max(img.pages) <= pages for img in images),
                         "JPEG page attribution is incomplete.")
            else:
                _require(len(images) == 1 and images[0].size_bytes == before[2] and pages == 0)
    except ScanInterrupted:
        raise
    except _Incomplete as exc:
        issues.append(str(exc))
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        issues.append("Document inspection or isolated JPEG scan was incomplete.")
    return DocumentReview(kind, not issues, tuple(issues), tuple(images), pages, objects)


# The following functions run only in the restricted helper.
def _send(packet: dict, data: bytes = b""):
    header = json.dumps(packet, separators=(",", ":")).encode("ascii")
    _require(len(header) <= MAX_HEADER, "Image report exceeded its output limit.")
    output = sys.stdout.buffer
    output.write(struct.pack("!I", len(header)))
    output.write(header)
    output.write(data)
    output.flush()


def _check_jpeg(data: bytes):
    """Check segment framing and the true end of the first image.

    The reported JFIF anomalies can still be decoded. Do not discard any
    markers, metadata, padding or unexpected bytes before repeating the scan.
    """
    error = "Invalid or unsupported JPEG segment structure."
    _require(data.startswith(b"\xff\xd8"), error)
    pos, scans, padding = 2, 0, 0
    entropy = False
    for _ in range(100_000):
        marker = data.find(b"\xff", pos)
        _require(marker >= 0, "Missing JPEG end marker.")
        if not entropy:
            padding += marker - pos
            _require(padding <= 64, "Excessive bytes between JPEG segments.")
        pos = marker + 1
        while pos < len(data) and data[pos] == 255:
            pos += 1
        _require(pos < len(data), error)
        code = data[pos]
        pos += 1
        if entropy and (code == 0 or 0xD0 <= code <= 0xD7):
            continue
        if code == 0xD9:
            _require(scans > 0 and pos == len(data), "Missing JPEG scan or trailing JPEG data.")
            return
        _require(code in (0xC0, 0xC1, 0xC2, 0xC4, 0xDA, 0xDB, 0xDD, 0xFE)
                 or 0xE0 <= code <= 0xEF, error)
        size = int.from_bytes(data[pos:pos + 2], "big")
        _require(2 <= size <= len(data) - pos, error)
        pos += size
        entropy = code == 0xDA
        if entropy:
            scans += 1
            _require(scans <= 128, "Too many progressive JPEG scans.")
    raise _Incomplete("JPEG segment limit exceeded.")


class _Input(io.RawIOBase):
    """A private read cursor. Neither seek nor read moves the caller's cursor."""
    def __init__(self, fd: int, size: int):
        self.fd, self.size, self.pos = fd, size, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, offset, whence=os.SEEK_SET):
        pos = {os.SEEK_SET: 0, os.SEEK_CUR: self.pos, os.SEEK_END: self.size}[whence] + offset
        if not 0 <= pos <= self.size:
            raise OSError("PDF seek outside input")
        self.pos = pos
        return pos

    def readinto(self, dest):
        data = os.pread(self.fd, min(len(dest), self.size - self.pos), self.pos)
        dest[:len(data)] = data
        self.pos += len(data)
        return len(data)


class _Inspection:
    def __init__(self):
        self.issues = []
        self.count = self.total = self.pixels = self.pages = self.objects = 0
        self.references = 0

    def issue(self, reason: str):
        if reason not in self.issues and len(self.issues) < MAX_ISSUES:
            self.issues.append(reason)

    def image(self, data: bytes, object_id: str, refs=(), declared=None):
        from PIL import Image
        self.total += len(data)
        _require(self.count < MAX_IMAGES and 0 < len(data) <= MAX_IMAGE and self.total <= MAX_TOTAL,
                 "JPEG count or byte limit exceeded.")
        label = f"PDF object {object_id}, page {min(refs)}" if refs else object_id
        try:
            _check_jpeg(data)
            with Image.open(io.BytesIO(data), formats=["JPEG"]) as picture:
                _require(picture.format == "JPEG", "Unsupported multi-image JPEG.")
                width, height = picture.size
                self.pixels += width * height
                _require(0 < width * height <= MAX_PIXELS and self.pixels <= MAX_TOTAL_PIXELS,
                         "JPEG pixel limit exceeded.")
                _require(declared is None or declared == (width, height),
                         "JPEG dimensions disagree with the PDF image dictionary.")
                picture.load()
        except _Incomplete as exc:
            raise _Incomplete(f"{label}: {exc}") from exc
        except (OSError, ValueError, Image.DecompressionBombWarning, Image.DecompressionBombError) as exc:
            raise _Incomplete(f"{label}: JPEG decoding or pixel budget check failed.") from exc
        _send(dict(type="image", pages=sorted(refs), object_id=object_id,
                   width=width, height=height, size=len(data)), data)
        self.count += 1

    def inspect(self, fd: int):
        from PIL import Image, JpegImagePlugin  # Register only the JPEG reader up front.
        Image.MAX_IMAGE_PIXELS = MAX_PIXELS
        warnings.simplefilter("error")
        size = _identity(fd)[2]
        if _kind(fd) == "jpeg":
            _require(size <= MAX_IMAGE, "JPEG exceeds the inspection size limit.")
            self.objects = 1
            self.image(os.pread(fd, size, 0), "standalone")
            return
        _require(_kind(fd) == "pdf" and size <= MAX_DOCUMENT, "Unsupported document.")
        _require(os.pread(fd, 1024, max(0, size - 1024)).rstrip().endswith(b"%%EOF"),
                 "PDF has trailing data or a missing end marker.")
        import pikepdf as p
        p.settings.set_qpdf_limits(
            doc_max_warnings=32, parser_max_nesting=64, parser_max_errors=8,
            parser_max_container_size=100_000, max_stream_filters=8,
            dct_max_memory=128 * MIB, dct_max_progressive_scans=128,
            flate_max_memory=128 * MIB, png_max_memory=128 * MIB,
            run_length_max_memory=128 * MIB, tiff_max_memory=128 * MIB,
        )
        try:
            with io.BufferedReader(_Input(fd, size)) as source:
                with p.open(source, attempt_recovery=False, access_mode=p.AccessMode.stream) as pdf:
                    _require(not pdf.is_encrypted, "Encrypted PDF.")
                    self._pdf(pdf)
        except p.PasswordError as exc:
            raise _Incomplete("Encrypted PDF.") from exc
        except p.PdfError as exc:
            raise _Incomplete("PDF structure could not be validated.") from exc

    def _pdf(self, pdf):
        import pikepdf as p
        pages = len(pdf.pages)
        _require(0 < pages <= MAX_PAGES, "PDF has no pages or too many pages.")
        self.pages = pages
        objects = pdf.objects
        _require(0 < len(objects) <= MAX_OBJECTS, "PDF object count limit exceeded.")
        self.objects = len(objects)
        if pdf.get_warnings():
            self.issue("PDF parser reported structural warnings.")
        # Examine the trailer, all indirect objects (including unused ones) and
        # direct children. Never follow a file specification, URI or action.
        jpeg_streams = []
        pending = [pdf.trailer, *objects]
        visited = 0
        while pending:
            obj = pending.pop()
            visited += 1
            _require(visited <= 250_000, "PDF dictionary traversal limit exceeded.")
            if isinstance(obj, (p.Dictionary, p.Stream)):
                self._check_dictionary(obj)
                if isinstance(obj, p.Stream):
                    filters = obj.get("/Filter")
                    filters = list(filters) if isinstance(filters, p.Array) else (
                        [] if filters is None else [filters])
                    if not all(isinstance(f, p.Name) and str(f) in {
                        "/DCTDecode", "/FlateDecode", "/ASCII85Decode", "/ASCIIHexDecode",
                        "/LZWDecode", "/RunLengthDecode",
                    } for f in filters):
                        self.issue("Unsupported PDF stream filter.")
                    if p.Name.DCTDecode in filters:
                        if filters != [p.Name.DCTDecode] or obj.get("/Subtype") != p.Name.Image:
                            self.issue("Unsupported JPEG stream or compound filter.")
                        else:
                            jpeg_streams.append(obj)
                            _require(len(jpeg_streams) <= MAX_IMAGES, "JPEG count limit exceeded.")
                children = (value for _, value in obj.items())
            elif isinstance(obj, p.Array):
                children = obj
            else:
                continue
            pending.extend(x for x in children if isinstance(x, p.Object) and not x.is_indirect
                           and isinstance(x, (p.Array, p.Dictionary, p.Stream)))
        locations = self._locate_images(pdf)
        for stream in jpeg_streams:
            length = stream.get("/Length")
            _require(type(length) is int and 0 < length <= MAX_IMAGE and self.total + length <= MAX_TOTAL,
                     "JPEG stream length is invalid or exceeds the inspection limit.")
            dimensions = stream.get("/Width"), stream.get("/Height")
            _require(all(type(v) is int and v > 0 for v in dimensions), "Invalid PDF image dimensions.")
            raw = stream.read_raw_bytes()
            _require(len(raw) == length, "PDF JPEG stream length mismatch.")
            obj, generation = stream.objgen
            refs = locations.get(stream.objgen, ())
            if not refs:
                self.issue("A JPEG object has no verified page reference.")
            self.image(raw, f"{obj} {generation} R", refs, dimensions)
        problems = pdf.check_pdf_syntax() + pdf.get_warnings()
        if any("Pl_DCT" in warning or "JPEG data is corrupt" in warning for warning in problems):
            self.issue("The PDF checker reported a JPEG stream decoding error.")
        elif problems:
            self.issue("The PDF checker reported a syntax or stream decoding error.")
        if p.settings.qpdf_limit_errors():
            self.issue("PDF parser limit exceeded.")

    def _check_dictionary(self, obj):
        import pikepdf as p
        keys = set(obj.keys())
        kind, subtype, action = (obj.get(key) for key in ("/Type", "/Subtype", "/S"))
        if keys & {"/JS", "/JavaScript"} or action == p.Name.JavaScript:
            self.issue("PDF contains JavaScript.")
        if (keys & {"/OpenAction", "/AA", "/A", "/PA", "/NA", "/URI", "/Launch"}
                or kind == p.Name.Action or (isinstance(action, p.Name) and str(action) in {
                    "/GoTo", "/GoToR", "/GoToE", "/GoToDp", "/Launch", "/Thread", "/URI",
                    "/Sound", "/Movie", "/Hide", "/Named", "/SubmitForm", "/ResetForm",
                    "/ImportData", "/SetOCGState", "/Rendition", "/Trans", "/GoTo3DView",
                    "/JavaScript", "/RichMediaExecute",
                })):
            self.issue("PDF contains an action or external link.")
        if (keys & {"/EmbeddedFiles", "/EF", "/AF", "/Collection", "/FS"} or
                kind in (p.Name.EmbeddedFile, p.Name.Filespec) or subtype == p.Name.FileAttachment):
            self.issue("PDF contains an attachment or file reference.")
        if keys & {"/AcroForm", "/XFA", "/RichMediaContent", "/RichMediaSettings",
                   "/3DD", "/Movie", "/Sound"} or subtype in (
                p.Name.RichMedia, p.Name.Movie, p.Name.Sound, p.Name.Screen, p.Name("/3D"), p.Name.Widget):
            self.issue("PDF contains interactive forms or multimedia.")
        if isinstance(obj, p.Stream) and keys & {"/F", "/FFilter", "/FDecodeParms", "/Ref", "/OPI"}:
            raise _Incomplete("External PDF streams are unsupported.")

    def _locate_images(self, pdf):
        """Resolve image draws on each 1-based page, including nested Form XObjects."""
        import pikepdf as p
        locations = {}
        work = 0
        for number, page in enumerate(pdf.pages, 1):
            stack = [(page, page.obj.get("/Resources"), ())]
            while stack:
                owner, resources, ancestors = stack.pop()
                _require(len(ancestors) <= 24, "PDF form nesting limit exceeded.")
                for instruction in p.parse_content_stream(owner, operators="Do BI ID EI"):
                    work += 1
                    _require(work <= 100_000, "PDF drawing traversal limit exceeded.")
                    if isinstance(instruction, p.ContentStreamInlineImage):
                        self.issue("Inline PDF images are unsupported.")
                        continue
                    _require(str(instruction.operator) == "Do" and len(instruction.operands) == 1
                             and isinstance(instruction.operands[0], p.Name)
                             and isinstance(resources, p.Dictionary), "Malformed PDF image reference.")
                    table = resources.get("/XObject")
                    _require(isinstance(table, p.Dictionary), "Missing PDF XObject resources.")
                    obj = table.get(instruction.operands[0])
                    _require(isinstance(obj, p.Stream), "Unresolved PDF image or form object.")
                    if obj.get("/Subtype") == p.Name.Image:
                        refs = locations.setdefault(obj.objgen, set())
                        if number not in refs:
                            self.references += 1
                            _require(self.references <= MAX_REFERENCES, "PDF page reference limit exceeded.")
                            refs.add(number)
                    elif obj.get("/Subtype") == p.Name.Form:
                        _require(obj.objgen not in ancestors, "Circular PDF form references.")
                        stack.append((obj, obj.get("/Resources", resources), (*ancestors, obj.objgen)))
                    else:
                        self.issue("Unsupported PDF drawing object.")
        return locations


def _main():
    descriptor, seconds = map(int, sys.argv[1:3])
    # Process-local limits, never a pre-exec hook in the threaded controller.
    if sys.platform != "darwin":  # macOS cannot lower address space like Linux.
        resource.setrlimit(resource.RLIMIT_AS, (512 * MIB, 512 * MIB))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
    result = _Inspection()
    try:
        result.inspect(descriptor)
    except _Incomplete as exc:
        result.issue(str(exc))
    except Exception:
        # Native library errors may contain untrusted document data.
        result.issue("Document parsing or JPEG decoding failed.")
    _send(dict(type="done", count=result.count, issues=result.issues, pages=result.pages, objects=result.objects))


if __name__ == "__main__":
    _main()
