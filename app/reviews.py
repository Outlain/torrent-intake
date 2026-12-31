"""Administrator decisions for one immutable, fully accounted-for JPEG review."""
from __future__ import annotations

from collections import Counter
from datetime import datetime
import hashlib
import json
import logging
from pathlib import Path
import re
from typing import TYPE_CHECKING

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .event_writer import emit_event
from .integrity import InventoryMismatch, validate_selected_files
from .jpeg_review import JPEG_RULES
from .models import Job, ScanFile, ScanRun

if TYPE_CHECKING:
    from .scan_coordinator import ScanCoordinator

logger = logging.getLogger(__name__)


class ReviewConflict(RuntimeError):
    pass


def _encoded(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _history(run: ScanRun) -> list[dict]:
    try:
        records = json.loads(run.review_history or "[]")
    except ValueError as exc:
        raise ReviewConflict("Unable to validate the review history.") from exc
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        raise ReviewConflict("Unable to validate the review history.")
    return records


def _revision(job: Job, run: ScanRun, items: list[ScanFile]) -> str:
    """Bind the form and each acceptance to this attempt, evidence and planned destination."""
    value = [run.review_id, job.id, job.qbt_hash, job.unique_tag, job.final_parent,
             run.root_path, run.policy_version, run.engine_version, run.total_files, run.total_bytes]
    digest = hashlib.sha256(_encoded(value).encode())
    for f in sorted(items, key=lambda item: item.id):
        digest.update(_encoded([f.id, f.relative_path, f.size_bytes, f.device, f.inode, f.mtime_ns,
                                f.ctime_ns, f.status, f.content_sha256, f.engine_version, f.database_version,
                                f.policy_version, f.threat_name, f.last_error, f.review_json]).encode())
    return digest.hexdigest()


def _finding(item: ScanFile) -> dict:
    try:
        data = json.loads(item.review_json or "{}")
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    return data


def _eligible(item: ScanFile, data: dict) -> bool:
    # An arbitrary error message, or an asserted "eligible" flag alone, can never qualify.
    rule = str(data.get("rule", "")).casefold()
    images = data.get("images")
    return bool(
        item.status == "review" and item.scan_method == "jpeg_review"
        and rule in JPEG_RULES and rule in (item.last_error or "").casefold()
        and data.get("eligible") is True and data.get("complete") is True
        and data.get("file_type") in ("pdf", "jpeg", "archive", "media")
        and not data.get("threat") and data.get("issues") == []
        and isinstance(images, list) and images
        and all(isinstance(image, dict) and not image.get("threat")
                and str(image.get("rule", "")).casefold() == rule for image in images)
    )


def _blockers(job: Job, run: ScanRun, items: list[ScanFile]) -> list[str]:
    reasons = []
    if (not run.review_id or not job.qbt_hash or not run.root_path or run.worker_id or run.current_file
            or not run.engine_version or not run.policy_version):
        reasons.append("This job has no stable completed review.")
    if job.threat_name or any(f.threat_name or f.threat_event_due_at or f.status == "infected" for f in items):
        reasons.append("A malware finding cannot be approved.")
    if (not items or run.total_files != len(items) or run.completed_files != len(items)
            or run.completed_bytes != run.total_bytes or sum(f.size_bytes for f in items) != run.total_bytes
            or any(f.status not in {"clean", "review"} or not re.fullmatch("[0-9a-f]{64}", f.content_sha256 or "")
                   or f.engine_version != run.engine_version or f.policy_version != run.policy_version
                   or (f.status == "clean" and f.review_json is not None) for f in items)):
        reasons.append("Every file must have a complete, current checkpoint and content digest.")
    reviews = [f for f in items if f.status == "review"]
    if not reviews or any(not f.database_version or not _eligible(f, _finding(f)) for f in reviews):
        reasons.append("Only fully inspected JPEG warnings with matching isolated findings can be approved.")
    return reasons


def approved_ids(job: Job, run: ScanRun | None, items: list[ScanFile]) -> frozenset[int]:
    """Recheck the evidence at every promotion and again before any deferred action."""
    if job.review_status != "approved" and (not run or run.verdict != "approved"):
        if any(f.status == "review" or f.review_json is not None for f in items):
            raise InventoryMismatch("Unapproved scan review. Fresh review required.")
        return frozenset()
    if (not run or job.review_status != "approved" or run.verdict != "approved"
            or _blockers(job, run, items)):
        raise InventoryMismatch("Missing or invalid review evidence. Rescan required.")
    records = _history(run)
    if (not records or records[-1].get("action") != "approved"
            or records[-1].get("revision") != _revision(job, run, items)):
        raise InventoryMismatch("The approval no longer matches the scan or destination.")
    return frozenset(item.id for item in items if item.status == "review")


def _load(db: Session, job_id: str):
    job = db.get(Job, job_id, populate_existing=True)
    run = db.get(ScanRun, job_id, populate_existing=True)
    if not job or not run or not job.review_status:
        raise LookupError("No review for this job.")
    items = list(db.scalars(select(ScanFile).where(ScanFile.job_id == job_id)
                            .order_by(ScanFile.id).execution_options(populate_existing=True)))
    return job, run, items


def _source(run: ScanRun, item: ScanFile) -> str:
    return Path(run.root_path or "").name if item.relative_path == "." else item.relative_path


def review_report(db: Session, job_id: str, *, paused: bool) -> dict:
    job, run, items = _load(db, job_id)
    counts = Counter(item.status for item in items)
    files = []
    for item in items:
        if item.status != "review" and not item.review_json:
            continue
        data = _finding(item)
        files.append({
            **data, "eligible": _eligible(item, data),
            "path": _source(run, item), "threat": item.threat_name or data.get("threat"),
            "size_bytes": item.size_bytes, "sha256": item.content_sha256, "message": item.last_error,
            "engine": item.engine_version, "definitions": item.database_version,
        })
    waiting = job.state == "review_required" and run.verdict == "review" and job.review_status == "required"
    blockers = _blockers(job, run, items) if waiting else ["This report is historical."]
    if paused:
        blockers.append("Resume Intake to review a pending decision.")
    total = max(run.total_files, len(items))
    return {
        "job_id": job.id, "state": job.state, "revision": _revision(job, run, items),
        "eligible": not blockers, "blockers": blockers, "destination": job.final_parent,
        "counts": {"total": total, "clean": counts["clean"], "review": counts["review"],
                   "infected": counts["infected"],
                   "pending": total - counts["clean"] - counts["review"] - counts["infected"]},
        "files": files, "history": _history(run),
    }


def record_action(job: Job, run: ScanRun, items: list[ScanFile], action: str, reason: str) -> None:
    records = _history(run)
    records.append({
        "action": action, "at": datetime.utcnow().isoformat() + "Z", "reason": reason,
        "actor": "local administrator" if action in {"approved", "rescan"} else "intake",
        "revision": _revision(job, run, items), "destination": job.final_parent,
        "findings": [{"path": _source(run, f), "sha256": f.content_sha256, "rule": _finding(f).get("rule")}
                     for f in items if f.review_json],
    })
    run.review_history = _encoded(records)


def reset_checkpoints(run: ScanRun, items: list[ScanFile]) -> None:
    """An explicit rescan or invalidated approval must revisit even the clean siblings."""
    for item in items:
        item.status = "pending"
        item.content_sha256 = item.review_json = item.last_error = None
        item.scanned_at = item.scan_started_at = item.scan_duration_seconds = None
        item.scan_method = item.scanner_version = item.engine_version = None
        item.database_version = item.database_updated_at = item.policy_version = None
    run.completed_files = run.completed_bytes = 0


def require_current_scanner(coordinator: ScanCoordinator, run: ScanRun, items: list[ScanFile]) -> None:
    identity = coordinator.scanner.require_healthy(force=True)
    if (coordinator._identity_requires_reset(run, identity)
            or any(f.status == "review" and f.database_version != identity.database_version for f in items)):
        raise InventoryMismatch("Scanner or definitions changed. Rescan before approval.")


def decide(db: Session, coordinator: ScanCoordinator, job_id: str, revision: str, *,
           approve: bool, reason: str = "", confirm: bool = False) -> dict:
    """Only admin endpoints call this. The existing worker owns all moves and actions."""
    job, run, items = _load(db, job_id)
    if (job.state != "review_required" or job.review_status != "required" or run.verdict != "review"
            or not run.review_id or run.worker_id or revision != _revision(job, run, items)):
        raise ReviewConflict("Review has changed. Reopen the report.")
    if approve:
        if confirm is not True or not isinstance(reason, str) or not 8 <= len(reason.strip()) <= 500:
            raise ValueError("Confirm the single-job exception and provide a reason of 8–500 characters.")
        reasons = _blockers(job, run, items)
        if reasons:
            raise ReviewConflict(" ".join(reasons))
    torrent = coordinator.qbt.get_torrent(job.qbt_hash)
    if torrent is None:
        raise ReviewConflict("Torrent unavailable. Verify qBittorrent before proceeding.")
    root = coordinator.guard.validate_staging(db, job, torrent, require_paused=True)
    if str(root) != run.root_path:
        raise ReviewConflict("Staging path changed. Verify storage and the torrent.")
    if approve:
        require_current_scanner(coordinator, run, items)
        validate_selected_files(torrent, root, coordinator.qbt.get_files(job.qbt_hash), items)
        actual = {name: (dev, inode, size, mtime, ctime)
                  for name, size, mtime, ctime, dev, inode in coordinator._filesystem_manifest(root)}
        if actual != {f.relative_path: (f.device, f.inode, f.size_bytes, f.mtime_ns, f.ctime_ns) for f in items}:
            raise ReviewConflict("Files changed after inspection. Rescan before approval.")

    now = datetime.utcnow()
    # Atomically consume this specific hold. No long-running filesystem work inside the write lock.
    consumed = db.execute(update(Job).where(
        Job.id == job.id, Job.state == "review_required", Job.review_status == "required",
        Job.updated_at == job.updated_at, Job.qbt_hash == job.qbt_hash, Job.final_parent == job.final_parent,
        select(ScanRun.job_id).where(ScanRun.job_id == job.id, ScanRun.review_id == run.review_id,
                                    ScanRun.verdict == "review", ScanRun.worker_id.is_(None)).exists(),
    ).values(updated_at=now).execution_options(synchronize_session=False))
    if consumed.rowcount != 1:
        raise ReviewConflict("Review already handled. Refresh this job.")
    job, run, items = _load(db, job_id)
    if _revision(job, run, items) != revision:
        raise ReviewConflict("Review changed during verification. Reopen the report.")
    if approve:
        record_action(job, run, items, "approved", reason.strip())
        run.verdict = "approved"
        run.last_error = run.next_attempt_at = None
        run.updated_at = job.scan_completed_at = now
        job.review_status = "approved"
        job.state = "promoting"
        job.is_terminal = False
        job.last_error = None
        message = "Administrator approval recorded. Intake will recheck the approved bytes before moving."
    else:
        record_action(job, run, items, "rescan", "Full rescan requested by administrator")
        reset_checkpoints(run, items)
        job.scan_completed_at = None
        coordinator.queue_job(db, job)
        message = "Full rescan queued. Approval will require a new decision if warnings recur."
    db.commit()
    try:
        emit_event("scan_review_approved" if approve else "scan_review_rescan", "warning" if approve else "info",
                   message, job_id=job_id, review_revision=revision)
    except Exception:
        logger.exception("Review event could not be sent. Decision preserved in the local history.")
    return {"message": message}
