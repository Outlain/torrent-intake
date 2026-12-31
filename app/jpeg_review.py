"""Build bounded, JSON-safe JPEG review records. A report is never a clean verdict."""
from __future__ import annotations

from .pdf_review import MAX_IMAGES, MAX_REFERENCES, DocumentReview


JPEG_REASONS = {
    "Heuristics.Broken.Media.JPEG.JFIFdupAppMarker": "Duplicate JFIF header in JPEG data",
    "Heuristics.Broken.Media.JPEG.JFIFmarkerBadPosition": "Misplaced JFIF header in JPEG data",
    "Heuristics.Broken.Media.JPEG.SpuriousBytesBeforeSegment": "Unexpected bytes before a JPEG segment",
}
JPEG_RULES = {rule.casefold(): rule for rule in JPEG_REASONS}
MAX_ISSUES = 32


def blocked(rule: str, file_type: str, issue: str, *, threat: str | None = None) -> dict:
    return {
        "rule": JPEG_RULES[rule.casefold()], "file_type": file_type,
        "eligible": False, "complete": False, "issues": [issue], "images": [], "threat": threat,
    }


def document_report(rule: str, document: DocumentReview, *, threat: str | None = None) -> dict:
    """Require an exact repeat from at least one isolated image and no conflicting result."""
    expected = JPEG_RULES[rule.casefold()]
    issues = list(document.issues[:MAX_ISSUES])
    images = []
    matched = False
    conflict = False
    for image in document.images:
        image_rule = JPEG_RULES.get(image.rule.casefold(), image.rule) if image.rule else None
        if image_rule:
            if image_rule == expected:
                matched = True
            else:
                conflict = True
        threat = threat or image.threat
        if (image_rule or image.threat) and len(images) < MAX_IMAGES:
            images.append({
                "pages": list(image.pages), "object_id": image.object_id,
                "width": image.width, "height": image.height, "size_bytes": image.size_bytes,
                "rule": image_rule, "threat": image.threat,
            })
    if not matched:
        issues.append("No isolated image reproduced the original JPEG warning.")
    if conflict:
        issues.append("Another warning was reported during image inspection.")
    if len(document.images) > MAX_IMAGES:
        issues.append("Image count exceeded the review report limit.")
    if threat:
        issues.append("Additional threat reported during image inspection.")
    complete = document.complete and document.file_type in {"pdf", "jpeg"} and not issues
    return {
        "rule": expected, "file_type": document.file_type,
        "complete": complete, "eligible": complete and matched and not threat,
        "issues": issues[:MAX_ISSUES], "images": images, "threat": threat,
        "page_count": document.page_count, "object_count": document.object_count,
        "image_count": len(document.images),
    }


def combine(first: dict, other: dict) -> dict:
    """Combine all children conservatively, bounding reports even for enormous archives."""
    issues = list(dict.fromkeys(first["issues"] + other["issues"]))
    if first["rule"] != other["rule"]:
        issues.append(f'Conflicting warning: {other["rule"]}')
    images = first["images"] + other["images"]
    if len(images) > MAX_IMAGES:
        issues.append("Image count exceeded the review report limit.")
        images = images[:MAX_IMAGES]
    references = 0
    for index, image in enumerate(images):
        references += len(image["pages"])
        if references > MAX_REFERENCES:
            issues.append("Page references exceeded the review report limit.")
            images = images[:index]
            break
    threat = first["threat"] or other["threat"]
    complete = first["complete"] and other["complete"] and not issues
    return {
        **first, "complete": complete,
        "eligible": complete and first["eligible"] and other["eligible"] and not threat,
        "issues": issues[:MAX_ISSUES], "images": images, "threat": threat,
        "image_count": first.get("image_count", 0) + other.get("image_count", 0),
        "page_count": first.get("page_count", 0) + other.get("page_count", 0),
        "object_count": first.get("object_count", 0) + other.get("object_count", 0),
    }
