from __future__ import annotations
from datetime import datetime, timedelta
import logging
import os
from pathlib import Path
import shutil
import stat
from uuid import uuid4
from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from .config import get_settings
from .event_writer import emit_event
from .models import (
    FINAL_DESTINATION_EDITABLE_STATES, FINAL_DESTINATION_LOCK_MARKERS,
    FINAL_DESTINATION_PAUSED_RUN_LOCK_MARKERS, FINAL_DESTINATION_SCAN_LOCK_MARKERS,
    Job, ScanFile, ScanRun,
)
from .metainfo import parse_torrent
from .paths import canonical_final_parent, path_is_within
from .storage import StorageUnavailable, ensure_nas_choice, pin_nas_choice, require_storage, require_final_storage
from .post_promotion import queue_promotion_hook
from .qbt import QbtService, TorrentAlreadyExistsError
from .scan_coordinator import SCAN_ACTION_STATES, SCAN_QUEUE_STATES, ScanCoordinator
from .tags import encode_custom_tags, filter_selectable_custom_tags, normalize_custom_tags


QBT_LINK_TIMEOUT_SECONDS = 120


class FinalDestinationConflict(ValueError):
    """The job or its destination changed since the editor was opened."""


class JobService:
    TERMINAL_STATES = {
        "done",
        "infected_held",
        "infected_quarantined",
        "infected_deleted",
        "error",
    }
    QBT_ERROR_STATES = {"error", "missingFiles"}
    QBT_ATTENTION_STATES = {
        "allocating",
        "checkingDL",
        "checkingResumeData",
        "error",
        "forcedMetaDL",
        "metaDL",
        "missingFiles",
        "pausedDL",
        "pausedUP",
        "queuedDL",
        "stalledDL",
        "stalledUP",
        "unknown",
    }

    def __init__(self) -> None:
        self.settings = get_settings()
        self.qbt = QbtService()
        self.scan_coordinator = ScanCoordinator()
        self.logger = logging.getLogger(__name__)

    def update_final_destination(
        self, db: Session, *, job_id: str, final_parent: str, expected_final_parent: str,
    ) -> Job:
        """Change only the plan for downloading or safely paused scan jobs."""
        destination = canonical_final_parent(final_parent, self.settings)
        downloading = and_(
            Job.state.in_(FINAL_DESTINATION_EDITABLE_STATES),
            *(getattr(Job, name).is_(None) for name in FINAL_DESTINATION_LOCK_MARKERS),
            ~select(ScanRun.job_id).where(ScanRun.job_id == Job.id).exists(),
        )
        paused_scan = and_(
            Job.state == "scan_paused",
            *(getattr(Job, name).is_(None) for name in FINAL_DESTINATION_SCAN_LOCK_MARKERS),
            select(ScanRun.job_id).where(
                ScanRun.job_id == Job.id,
                ScanRun.pause_requested.is_(True),
                *(getattr(ScanRun, name).is_(None) for name in FINAL_DESTINATION_PAUSED_RUN_LOCK_MARKERS),
            ).exists(),
        )
        # Test the run and job in the same conditional write. A resume or scan
        # completion that wins the race must close the editing window.
        result = db.execute(
            update(Job)
            .where(
                Job.id == job_id,
                Job.final_parent == expected_final_parent,
                Job.is_terminal.is_(False),
                or_(downloading, paused_scan),
            )
            .values(final_parent=destination, updated_at=datetime.utcnow())
            .execution_options(synchronize_session=False)
        )
        if result.rowcount != 1:
            db.rollback()
            job = db.get(Job, job_id, populate_existing=True)
            if job is None:
                raise LookupError("Job not found")
            raise FinalDestinationConflict(
                "The destination changed or this job is no longer safely editable. "
                "Refresh the job. Edit while downloading, or use Pause After File and wait for Scan paused. "
                "Editing is locked once the scan completes or promotion begins."
            )
        db.commit()
        job = db.get(Job, job_id, populate_existing=True)
        if job is None:
            raise LookupError("Job was removed after its destination was updated")
        job.can_edit_final_destination = job.final_destination_is_editable(scan_run=db.get(ScanRun, job_id))
        return job

    def submit_job(
        self,
        db: Session,
        *,
        magnet_uri: str | None = None,
        final_parent: str,
        final_category: str | None,
        staging_preference: str,
        nas_staging_id: str | None = None,
        custom_tags: list[str] | None = None,
        torrent_file_data: bytes | None = None,
        torrent_file_name: str | None = None,
    ) -> Job:
        if torrent_file_data is not None:
            if magnet_uri is not None:
                raise ValueError("Submit either a magnet or a .torrent file for each job, not both")
            metadata = parse_torrent(torrent_file_data)
            magnet_uri = metadata.magnet_uri
            torrent_file_name = Path((torrent_file_name or "upload.torrent").replace("\\", "/")).name[:255] or "upload.torrent"
        elif not magnet_uri:
            raise ValueError("A magnet or .torrent file is required")
        final_parent = canonical_final_parent(final_parent, self.settings)
        custom_tags = normalize_custom_tags(
            custom_tags,
            reserved_tags=(self.settings.managed_tag,),
        )
        if custom_tags:
            custom_tags = normalize_custom_tags(
                custom_tags,
                reserved_tags=self._reserved_custom_tags(db, candidate_tags=custom_tags),
            )
        existing_torrent = self.qbt.find_existing_from_magnet(magnet_uri)
        if existing_torrent is not None:
            raise ValueError(
                self._duplicate_torrent_message(
                    db,
                    torrent_hash=getattr(existing_torrent, "hash", None),
                    torrent_name=getattr(existing_torrent, "name", None),
                    exclude_job_id=None,
                )
            )

        location = self.settings.nas_location(nas_staging_id)
        staging_root = self.settings.local_staging_root if staging_preference == "local" else location.path
        job = self._create_job_record(
            db,
            magnet_uri=magnet_uri,
            final_parent=final_parent,
            final_category=final_category,
            staging_preference=staging_preference,
            staging_root=staging_root,
            nas_location=location,
            custom_tags=custom_tags,
            torrent_file_data=torrent_file_data,
            torrent_file_name=torrent_file_name,
        )
        try:
            self._add_job_to_qbt(job, staging_root)
            self._resolve_hash_for_job(db, job)
            self._evaluate_staging_now(db, job)
        except StorageUnavailable as exc:
            self._mark(job, "waiting_for_nas", error=str(exc))
            db.add(job)
            db.commit()
        except TorrentAlreadyExistsError as exc:
            error_text = self._duplicate_torrent_message(
                db,
                torrent_hash=exc.torrent_hash,
                torrent_name=exc.torrent_name,
                exclude_job_id=job.id,
            )
            self.logger.warning("Rejected duplicate intake submit for job %s: %s", job.id, error_text)
            db.delete(job)
            db.commit()
            raise ValueError(error_text) from exc
        except Exception as exc:
            error_text = str(exc).strip() or repr(exc)
            self.logger.exception("Failed to submit job %s to qBittorrent", job.id)
            self._mark(job, "error", error=f"qBittorrent submission failed: {error_text}")
            db.add(job)
            db.commit()
            raise RuntimeError(f"Failed to submit to qBittorrent: {error_text}") from exc
        return job

    def _create_job_record(
        self,
        db: Session,
        *,
        magnet_uri: str,
        final_parent: str,
        final_category: str | None,
        staging_preference: str,
        staging_root: str,
        custom_tags: list[str],
        torrent_file_data: bytes | None = None,
        torrent_file_name: str | None = None,
        nas_location=None,
    ) -> Job:
        last_exc: Exception | None = None
        for _ in range(5):
            job = Job(
                id=str(uuid4()),
                magnet_uri=magnet_uri,
                torrent_file_data=torrent_file_data,
                torrent_file_name=torrent_file_name,
                final_parent=final_parent,
                final_category=final_category,
                staging_preference=staging_preference,
                staging_actual=staging_preference,
                staging_root_initial=staging_root,
                staging_root_actual=staging_root,
                managed_tag=self.settings.managed_tag,
                unique_tag=self._generate_unique_tag(db),
                custom_tags_json=encode_custom_tags(custom_tags),
                state="adding_to_qbt",
                updated_at=datetime.utcnow(),
            )
            if nas_location is not None:
                pin_nas_choice(job, nas_location)
            db.add(job)
            try:
                db.commit()
                db.refresh(job)
                return job
            except IntegrityError as exc:
                db.rollback()
                last_exc = exc
                self.logger.warning("Retrying job record creation after unique constraint collision")
        raise RuntimeError("Failed to allocate a unique intake tag after multiple attempts") from last_exc

    def _generate_unique_tag(self, db: Session) -> str:
        reserved_tags = self._reserved_unique_tags(db)
        for _ in range(20):
            candidate = f"ti_job_{uuid4().hex[:12]}"
            if candidate not in reserved_tags:
                return candidate
        raise RuntimeError("Failed to generate a unique intake tag after multiple attempts")

    def _reserved_unique_tags(self, db: Session) -> set[str]:
        db_tags = {
            tag for tag in db.scalars(select(Job.unique_tag))
            if isinstance(tag, str) and tag.startswith("ti_job_")
        }
        qbt_tags: set[str] = set()
        for torrent in self.qbt.list_torrents():
            torrent_tags = getattr(torrent, "tags", "") or ""
            for tag in torrent_tags.split(","):
                normalized = tag.strip()
                if normalized.startswith("ti_job_"):
                    qbt_tags.add(normalized)
        return db_tags | qbt_tags

    def _reserved_custom_tags(
        self,
        db: Session,
        *,
        candidate_tags: list[str] | None = None,
    ) -> set[str]:
        reserved = {self.settings.managed_tag}
        if not candidate_tags:
            return reserved

        for managed_tag in db.scalars(select(Job.managed_tag).distinct()):
            if managed_tag:
                reserved.add(managed_tag)

        # Generated unique tags are rejected by namespace before this query.
        # Check stored values case-insensitively too for compatibility with any
        # historical job that used a different private-tag format, without
        # loading every job tag into memory.
        candidates = list(dict.fromkeys(tag.casefold() for tag in (candidate_tags or [])))
        for offset in range(0, len(candidates), 500):
            chunk = candidates[offset:offset + 500]
            reserved.update(
                db.scalars(select(Job.unique_tag).where(func.lower(Job.unique_tag).in_(chunk)))
            )
        return reserved

    def list_selectable_qbt_tags(self, db: Session) -> list[str]:
        # Remove invalid/current private names before doing historical lookups.
        # A long-running installation can have thousands of ti_job_* tags, and
        # none of those should create needless database query parameters.
        qbt_tags = filter_selectable_custom_tags(
            self.qbt.list_tags(),
            reserved_tags=(self.settings.managed_tag,),
        )
        return filter_selectable_custom_tags(
            qbt_tags,
            reserved_tags=self._reserved_custom_tags(db, candidate_tags=qbt_tags),
        )

    @staticmethod
    def _qbt_tags_for_job(job: Job) -> list[str]:
        custom_tags = normalize_custom_tags(
            job.custom_tags,
            reserved_tags=(job.managed_tag, job.unique_tag),
        )
        return [job.managed_tag, job.unique_tag, *custom_tags]

    def retry_job(self, db: Session, *, job_id: str) -> Job:
        job = db.get(Job, job_id)
        if not job:
            raise LookupError("Job not found")
        if job.state != "error":
            raise ValueError("Only jobs in error state can be retried")

        staging_root = job.staging_root_actual or job.staging_root_initial or self._root_for_preference(job.staging_preference)
        self._prepare_job_for_retry(job)

        try:
            torrent = self._find_live_torrent_for_job(job)
            if torrent is None and job.qbt_hash:
                job.qbt_hash = None

            if not job.qbt_hash:
                self._add_job_to_qbt(job, staging_root)
                self._resolve_hash_for_job(db, job)
                self._evaluate_staging_now(db, job)
                return job

            self._ensure_job_can_track_torrent(db, job, torrent)
            self.scan_coordinator.guard.validate_common(
                db, job, torrent, require_paused=False, require_complete=False
            )
            self._sync_job_from_torrent(job, torrent)
            self._raise_for_qbt_error_state(torrent)
            self._apply_local_staging_policy(db, job, torrent)
            if job.state not in {"waiting_for_local_space", "waiting_for_nas"}:
                job.state = self._state_for_retry(job, torrent)
            job.is_terminal = False
            db.add(job)
            db.commit()
            db.refresh(job)
            self._queue_completed_retry(db, job)
            return job
        except StorageUnavailable as exc:
            self._mark(job, "waiting_for_nas", error=str(exc))
            db.add(job)
            db.commit()
            return job
        except TorrentAlreadyExistsError as exc:
            message = self._duplicate_torrent_message(
                db,
                torrent_hash=exc.torrent_hash,
                torrent_name=exc.torrent_name,
                exclude_job_id=job.id,
            )
            existing_torrent = self.qbt.get_torrent(exc.torrent_hash) if exc.torrent_hash else None
            tracked_job = self._find_job_by_hash(db, torrent_hash=exc.torrent_hash, exclude_job_id=job.id)

            if existing_torrent is not None and tracked_job is None:
                try:
                    self.scan_coordinator.guard.validate_common(
                        db, job, existing_torrent, require_paused=False, require_complete=False
                    )
                except RuntimeError as ownership_error:
                    self._mark(job, "error", error=str(ownership_error))
                    db.commit()
                    raise ValueError(str(ownership_error)) from ownership_error
                job.qbt_hash = getattr(existing_torrent, "hash", None) or exc.torrent_hash
                self._sync_job_from_torrent(job, existing_torrent)
                self._raise_for_qbt_error_state(existing_torrent)
                self._apply_local_staging_policy(db, job, existing_torrent)
                if job.state not in {"waiting_for_local_space", "waiting_for_nas"}:
                    job.state = self._state_for_retry(job, existing_torrent)
                job.is_terminal = False
                db.add(job)
                db.commit()
                db.refresh(job)
                self._queue_completed_retry(db, job)
                self.logger.info(
                    "Attached retry job %s to existing qBittorrent torrent %s",
                    job.id,
                    job.qbt_hash,
                )
                return job

            self.logger.warning("Retry rejected for stale duplicate job %s: %s", job.id, message)
            self._mark(job, "error", error=message)
            db.add(job)
            db.commit()
            db.refresh(job)
            raise ValueError(message) from exc
        except Exception as exc:
            error_text = str(exc).strip() or repr(exc)
            self.logger.exception("Failed to retry job %s", job.id)
            self._mark(job, "error", error=f"retry failed: {error_text}")
            db.add(job)
            db.commit()
            raise RuntimeError(f"Failed to retry job: {error_text}") from exc

    def _add_job_to_qbt(self, job: Job, staging_root: str) -> None:
        if job.staging_actual == "nas":
            ensure_nas_choice(job, self.settings)
            require_storage(staging_root, job.nas_mount_marker)
        source = {}
        if job.torrent_file_name is not None:
            metadata = parse_torrent(job.torrent_file_data)
            if metadata.magnet_uri != job.magnet_uri:
                raise ValueError("Saved .torrent metadata does not match this job")
            source["torrent_file_data"] = metadata.data
        self.qbt.add_torrent(
            magnet_uri=job.magnet_uri,
            save_path=staging_root,
            tags=self._qbt_tags_for_job(job),
            category=self.settings.intake_category,
            **source,
        )

    def delete_job(self, db: Session, *, job_id: str, clear_states: set[str] | None = None) -> None:
        job = db.get(Job, job_id)
        if not job:
            raise LookupError("Job not found")
        # Intake-only removal. Never delete, pause, or modify the qBittorrent torrent here.
        # The predicate also protects against a hook claim racing a stale UI/session.
        eligible = (
            self._clearable_jobs(clear_states) if clear_states is not None
            else or_(Job.hook_status.is_(None), Job.hook_status.not_in(("pending", "running")))
        )
        result = db.execute(delete(Job).where(Job.id == job_id, eligible))
        if result.rowcount != 1:
            db.rollback()
            if clear_states is not None:
                raise ValueError("Job status changed before clearing. Review this row before forgetting it.")
            raise ValueError(
                "Cannot remove a job with a queued or running post-promotion copy/script. "
                "Wait for it to finish; pause Intake to interrupt a running action. "
                "For an unwanted built-in copy, pause/drain Intake and use Cancel copy in its job details."
            )
        self.scan_coordinator.delete_scan_data(db, job.id)
        db.commit()

    def retry_jobs(self, db: Session, *, job_ids: list[str]) -> dict[str, object]:
        return self._bulk_apply(job_ids, lambda selected_id: self.retry_job(db, job_id=selected_id))

    def delete_jobs(self, db: Session, *, job_ids: list[str]) -> dict[str, object]:
        return self._bulk_apply(job_ids, lambda selected_id: self.delete_job(db, job_id=selected_id))

    def move_waiting_jobs_to_nas(self, db: Session, *, job_ids: list[str], nas_staging_id: str | None = None) -> dict[str, object]:
        return self._bulk_apply(job_ids, lambda selected_id: self.move_waiting_job_to_nas(db, job_id=selected_id, nas_staging_id=nas_staging_id))

    @staticmethod
    def _clearable_jobs(states: set[str]):
        # Only an explicit Forget may dismiss review history, held threats or failed actions.
        return and_(
            Job.is_terminal.is_(True),
            Job.review_status.is_(None),
            Job.state.in_(states - {"infected_held"}),
            or_(Job.hook_status.is_(None), Job.hook_status.in_(("succeeded", "cancelled"))),
            ~select(ScanFile.id).where(
                ScanFile.job_id == Job.id, ScanFile.status == "infected", ScanFile.threat_event_due_at.is_not(None)
            ).exists(),
        )

    def delete_jobs_by_states(self, db: Session, *, states: set[str]) -> dict[str, object]:
        if not states:
            return self._empty_bulk_result()
        ids = list(db.scalars(select(Job.id).where(self._clearable_jobs(states)).order_by(Job.created_at.desc())))
        return self._bulk_apply(ids, lambda job_id: self.delete_job(db, job_id=job_id, clear_states=states))

    def move_waiting_job_to_nas(self, db: Session, *, job_id: str, nas_staging_id: str | None = None) -> Job:
        job = db.get(Job, job_id)
        if not job:
            raise LookupError("Job not found")
        if job.state not in {"waiting_for_local_space", "waiting_for_nas"}:
            raise ValueError("Only jobs waiting for local space can use NAS staging")
        if job.staging_preference != "local" or job.staging_actual != "local":
            raise ValueError("Only queued local-staging jobs can switch to NAS staging")
        if not job.qbt_hash:
            raise ValueError("Queued job is not linked to a qBittorrent hash yet")
        if nas_staging_id is not None:
            pin_nas_choice(job, self.settings.nas_location(nas_staging_id))
        else:
            ensure_nas_choice(job, self.settings)

        free_bytes, safe_free_bytes, reserved_before_current, current_remaining_bytes = self._local_capacity_snapshot(
            db,
            job,
            self._find_live_torrent_for_job(job),
        )
        try:
            self._move_local_job_to_nas(
                job,
                reason="manual_move_to_nas",
                free_bytes=free_bytes,
                safe_free_bytes=safe_free_bytes,
                reserved_before_current=reserved_before_current,
                current_remaining_bytes=current_remaining_bytes,
            )
            db.add(job)
            db.commit()
            db.refresh(job)
            self.process_waiting_for_local_space(db)
            db.refresh(job)
            return job
        except Exception as exc:
            self.logger.exception("Failed to switch queued job %s to NAS staging", job.id)
            self._mark(job, "error", error=f"manual switch to NAS staging failed: {exc}")
            db.add(job)
            db.commit()
            raise RuntimeError(str(exc)) from exc

    def suggest_final_paths(self, prefix: str | None) -> list[str]:
        roots = [Path(path).resolve() for path in self.settings.allowed_final_parent_prefixes]
        default_root = Path(self.settings.final_parent_prefix.rstrip("/")).resolve()
        raw_prefix = (prefix or "").strip()
        normalized_prefix = raw_prefix or f"{default_root}/"

        suggestions: set[str] = set()
        suggestions.update(str(root) for root in roots)

        matched_root = self._matching_final_root(normalized_prefix, roots)
        if matched_root is None:
            filtered_roots = {
                suggestion for suggestion in suggestions
                if not raw_prefix or suggestion.lower().startswith(raw_prefix.lower())
            }
            return sorted(filtered_roots or suggestions)[:50]

        browse_dir, partial = self._path_lookup_context(normalized_prefix, matched_root)
        suggestions.update(self._list_child_directories(browse_dir, partial))

        exact_dir = Path(normalized_prefix.rstrip("/"))
        if normalized_prefix and exact_dir.exists() and exact_dir.is_dir() and self._is_within_root(str(exact_dir), matched_root):
            suggestions.update(self._list_child_directories(exact_dir, ""))

        filtered_suggestions = {
            suggestion for suggestion in suggestions
            if not raw_prefix or suggestion.lower().startswith(raw_prefix.lower())
        }
        return sorted(filtered_suggestions or suggestions)[:50]

    def log_local_staging_diagnostics(self, db: Session) -> None:
        disk = shutil.disk_usage(self.settings.local_staging_root)
        safe_free_bytes = max(disk.free - self.settings.local_free_space_buffer_bytes, 0)
        directory_tree_bytes = self._directory_tree_size(self.settings.local_staging_root)
        all_torrents = self.qbt.list_torrents()
        local_torrents = [torrent for torrent in all_torrents if self._torrent_uses_local_staging(torrent)]
        local_intake_jobs = list(
            db.scalars(
                select(Job)
                .where(Job.is_terminal == False)
                .where(Job.staging_preference == "local")
                .order_by(Job.created_at.asc())
            )
        )
        queued_local_jobs = [job for job in local_intake_jobs if job.state == "waiting_for_local_space"]
        active_local_jobs = [job for job in local_intake_jobs if job.staging_actual == "local"]
        total_remaining_local_bytes = sum(
            max(self._remaining_bytes_for_torrent(torrent) or 0, 0)
            for torrent in local_torrents
        )

        self.logger.info(
            "Local staging startup diagnostics root=%s filesystem_total=%s filesystem_used=%s filesystem_free=%s "
            "safe_free=%s tree_bytes=%s local_torrents=%s intake_local_jobs=%s queued_local_jobs=%s "
            "remaining_local_bytes=%s",
            self.settings.local_staging_root,
            self._format_bytes(disk.total),
            self._format_bytes(disk.used),
            self._format_bytes(disk.free),
            self._format_bytes(safe_free_bytes),
            self._format_bytes(directory_tree_bytes),
            len(local_torrents),
            len(active_local_jobs),
            len(queued_local_jobs),
            self._format_bytes(total_remaining_local_bytes),
        )

        for torrent in local_torrents:
            torrent_hash = getattr(torrent, "hash", "") or ""
            total_size = getattr(torrent, "size", None) or getattr(torrent, "total_size", None) or 0
            remaining_bytes = max(self._remaining_bytes_for_torrent(torrent, fallback_size_bytes=total_size) or 0, 0)
            downloaded_bytes = max(total_size - remaining_bytes, 0) if total_size else 0
            progress = float(getattr(torrent, "progress", 0) or 0) * 100
            fs_share_pct = (downloaded_bytes / disk.total * 100) if disk.total > 0 else 0.0
            total_share_pct = (total_size / disk.total * 100) if disk.total > 0 and total_size > 0 else 0.0
            self.logger.info(
                "Local staging torrent hash=%s name=%r state=%s progress=%.2f%% downloaded=%s remaining=%s "
                "total=%s current_fs_share=%.3f%% full_fs_share=%.3f%% save_path=%s",
                torrent_hash[:12] or "-",
                getattr(torrent, "name", None) or "unknown",
                getattr(torrent, "state", None) or "unknown",
                progress,
                self._format_bytes(downloaded_bytes),
                self._format_bytes(remaining_bytes),
                self._format_bytes(total_size),
                fs_share_pct,
                total_share_pct,
                getattr(torrent, "save_path", None) or "-",
            )

    def enrich_jobs_with_live_stats(self, jobs: list[Job]) -> list[Job]:
        for job in jobs:
            job.progress = None
            job.eta_seconds = None
            job.download_speed_bytes_per_s = None
            job.upload_speed_bytes_per_s = None
            job.activity_summary = None

        if not jobs:
            return jobs

        try:
            torrents = self.qbt.list_torrents()
        except Exception as exc:
            self.logger.warning("Unable to enrich jobs with live qB stats: %s", exc)
            return jobs

        torrents_by_hash: dict[str, object] = {}
        torrents_by_unique_tag: dict[str, object] = {}
        for torrent in torrents:
            torrent_hash = getattr(torrent, "hash", None)
            if torrent_hash:
                torrents_by_hash[torrent_hash] = torrent
            torrent_tags = getattr(torrent, "tags", "") or ""
            for tag in torrent_tags.split(","):
                normalized = tag.strip()
                if normalized.startswith("ti_job_"):
                    torrents_by_unique_tag[normalized] = torrent

        for job in jobs:
            torrent = None
            if job.qbt_hash:
                torrent = torrents_by_hash.get(job.qbt_hash)
            if torrent is None and job.unique_tag:
                torrent = torrents_by_unique_tag.get(job.unique_tag)
            if torrent is None:
                continue

            qbt_state = getattr(torrent, "state", None)
            if qbt_state:
                job.last_seen_qbt_state = str(qbt_state)

            progress = getattr(torrent, "progress", None)
            if isinstance(progress, (int, float)):
                job.progress = float(progress)

            eta_seconds = getattr(torrent, "eta", None)
            if isinstance(eta_seconds, int) and eta_seconds >= 0:
                job.eta_seconds = eta_seconds

            download_speed = getattr(torrent, "dlspeed", None)
            if download_speed is None:
                download_speed = getattr(torrent, "dl_speed", None)
            if isinstance(download_speed, int) and download_speed >= 0:
                job.download_speed_bytes_per_s = download_speed

            upload_speed = getattr(torrent, "upspeed", None)
            if upload_speed is None:
                upload_speed = getattr(torrent, "up_speed", None)
            if isinstance(upload_speed, int) and upload_speed >= 0:
                job.upload_speed_bytes_per_s = upload_speed

            job.activity_summary = self._build_activity_summary(job, torrent)
        return jobs

    def _root_for_preference(self, preference: str) -> str:
        return self.settings.local_staging_root if preference == "local" else self.settings.default_nas_location.path

    def _find_job_by_hash(self, db: Session, *, torrent_hash: str | None, exclude_job_id: str | None) -> Job | None:
        if not torrent_hash:
            return None
        jobs = list(db.scalars(select(Job).where(Job.qbt_hash == torrent_hash).order_by(Job.created_at.desc())))
        filtered = [job for job in jobs if job.id != exclude_job_id]
        if not filtered:
            return None
        for job in filtered:
            if not job.is_terminal:
                return job
        return filtered[0]

    def _duplicate_torrent_message(
        self,
        db: Session,
        *,
        torrent_hash: str | None,
        torrent_name: str | None,
        exclude_job_id: str | None,
    ) -> str:
        name_part = f"'{torrent_name}'" if torrent_name else "this torrent"
        hash_part = f" ({torrent_hash})" if torrent_hash else ""
        tracked_job = self._find_job_by_hash(db, torrent_hash=torrent_hash, exclude_job_id=exclude_job_id)
        if tracked_job is not None:
            return (
                f"{name_part}{hash_part} is already present in qBittorrent and is already tracked by intake job "
                f"{tracked_job.id}. Delete the stale intake row instead of retrying or re-adding it."
            )
        return (
            f"{name_part}{hash_part} is already present in qBittorrent. "
            "qBittorrent rejected the add because that torrent hash already exists."
        )

    def _ensure_job_can_track_torrent(self, db: Session, job: Job, torrent) -> None:
        torrent_hash = getattr(torrent, "hash", None)
        tracked_job = self._find_job_by_hash(db, torrent_hash=torrent_hash, exclude_job_id=job.id)
        if tracked_job is not None and not tracked_job.is_terminal:
            raise ValueError(
                self._duplicate_torrent_message(
                    db,
                    torrent_hash=torrent_hash,
                    torrent_name=getattr(torrent, "name", None),
                    exclude_job_id=job.id,
                )
            )

    def _empty_bulk_result(self) -> dict[str, object]:
        return {
            "requested": 0,
            "processed": 0,
            "skipped": 0,
            "failed": 0,
            "processed_ids": [],
            "skipped_ids": [],
            "failed_ids": [],
            "errors": {},
        }

    def _bulk_apply(self, job_ids: list[str], operation) -> dict[str, object]:
        unique_ids = list(dict.fromkeys(job_ids))
        result = self._empty_bulk_result()
        result["requested"] = len(unique_ids)

        for job_id in unique_ids:
            try:
                operation(job_id)
                result["processed_ids"].append(job_id)
            except (LookupError, ValueError) as exc:
                result["skipped_ids"].append(job_id)
                result["errors"][job_id] = str(exc)
            except RuntimeError as exc:
                result["failed_ids"].append(job_id)
                result["errors"][job_id] = str(exc)

        result["processed"] = len(result["processed_ids"])
        result["skipped"] = len(result["skipped_ids"])
        result["failed"] = len(result["failed_ids"])
        return result

    def _mark(self, job: Job, state: str, *, error: str | None = None) -> None:
        job.state = state
        job.updated_at = datetime.utcnow()
        job.last_error = error
        job.is_terminal = state in self.TERMINAL_STATES

    def _prepare_job_for_retry(self, job: Job) -> None:
        job.is_terminal = False
        job.last_error = None
        job.updated_at = datetime.utcnow()
        job.state = "retrying"

        # If the job failed before a successful scan/promotion, clear stale progress markers
        # so the worker doesn't jump back into a later phase with old timestamps/content paths.
        if not job.scan_completed_at:
            job.download_complete_at = None
            job.completion_event_received_at = None
            job.content_path = None
        if not job.promoted_at:
            job.scan_completed_at = None
        if not job.deleted_at:
            job.deleted_at = None
            job.threat_name = None

    def _queue_completed_retry(self, db: Session, job: Job) -> None:
        if job.state != "download_complete":
            return
        run = self.scan_coordinator.queue_job(db, job)
        db.add_all([job, run])
        db.commit()
        db.refresh(job)

    def _sync_job_from_torrent(self, job: Job, torrent) -> None:
        if torrent is None:
            return
        job.torrent_name = getattr(torrent, "name", None) or job.torrent_name
        job.last_seen_qbt_state = getattr(torrent, "state", None)
        current_path = getattr(torrent, "content_path", None)
        if current_path:
            job.content_path = current_path
        size = getattr(torrent, "size", None) or getattr(torrent, "total_size", None)
        if isinstance(size, int):
            job.size_bytes = size

    def _state_for_retry(self, job: Job, torrent) -> str:
        if job.deleted_at:
            return "infected_deleted"
        if job.promoted_at:
            return "done"
        if job.scan_completed_at:
            return "promoting"
        if torrent is not None and self._is_torrent_complete(torrent):
            if not job.download_complete_at:
                job.download_complete_at = datetime.utcnow()
            return "download_complete"
        return "downloading"

    def _resolve_hash_for_job(self, db: Session, job: Job) -> None:
        # updated_at is set on entering the wait. Polls must not extend the
        # deadline indefinitely, including after a crash during submission.
        expired = (
            job.state in {"adding_to_qbt", "waiting_for_qbt_hash"}
            and job.updated_at <= datetime.utcnow() - timedelta(seconds=QBT_LINK_TIMEOUT_SECONDS)
        )
        delayed = job.state == "waiting_for_qbt_hash" or expired
        torrent = self.qbt.find_by_unique_tag(job.unique_tag)
        if expired and not getattr(torrent, "hash", None):
            torrent = self.qbt.find_existing_from_magnet(job.magnet_uri)
        if delayed:
            db.refresh(job)
            if job.is_terminal or job.state not in {"adding_to_qbt", "waiting_for_qbt_hash"}:
                return  # A completion callback or other worker has already advanced this job.
        if not getattr(torrent, "hash", None):
            if expired:
                self._mark(job, "error", error=(
                    "Could not confirm submission to qBittorrent within "
                    f"{QBT_LINK_TIMEOUT_SECONDS}s. Check qBittorrent before retrying this job."
                ))
            elif job.state != "waiting_for_qbt_hash":
                self._mark(job, "waiting_for_qbt_hash")
        else:
            try:
                torrent_hash = self.scan_coordinator.guard.validate_common(
                    db, job, torrent, require_paused=False, require_complete=False
                )
            except RuntimeError as exc:
                # A matching info hash alone does not authorize a storage move.
                self._mark(job, "error", error=f"Cannot establish qBittorrent ownership: {exc}")
            else:
                job.qbt_hash = torrent_hash
                self._sync_job_from_torrent(job, torrent)
                self._mark(job, "downloading")
                if delayed:
                    # Initial submissions already evaluate staging immediately.
                    # Delayed replies must also enforce capacity before the slow poll.
                    self._apply_local_staging_policy(db, job, torrent)
        db.add(job)
        db.commit()
        db.refresh(job)

    def _find_live_torrent_for_job(self, job: Job):
        current_hash = job.qbt_hash
        torrent = self.qbt.get_torrent(current_hash) if current_hash else None
        if torrent is not None:
            return torrent

        if job.unique_tag:
            torrent = self.qbt.find_by_unique_tag(job.unique_tag)
            if torrent is not None:
                self._rebind_job_hash(job, torrent, source="unique_tag")
                return torrent

        torrent = self.qbt.find_existing_from_magnet(job.magnet_uri)
        if torrent is not None:
            self._rebind_job_hash(job, torrent, source="magnet_uri")
            return torrent

        return None

    def _rebind_job_hash(self, job: Job, torrent, *, source: str) -> None:
        old_hash = job.qbt_hash
        new_hash = getattr(torrent, "hash", None)
        if new_hash and new_hash != old_hash:
            self.logger.warning(
                "Recovered qB tracking for job %s via %s old_hash=%s new_hash=%s unique_tag=%s",
                job.id,
                source,
                old_hash or "-",
                new_hash,
                job.unique_tag,
            )
            job.qbt_hash = new_hash
        self._sync_job_from_torrent(job, torrent)

    def ingest_completion_event(self, db: Session, *, qbt_hash: str | None, qbt_hash_v2: str | None,
                                unique_tag: str | None, tags: str | None, torrent_name: str | None,
                                content_path: str | None, root_path: str | None,
                                save_path: str | None, size_bytes: int | None) -> Job | None:
        qbt_hash = qbt_hash.strip().lower() if qbt_hash else None
        job_tags = {tag.strip() for tag in (tags or "").split(",") if tag.strip().startswith("ti_job_")}
        if unique_tag:
            job_tags.add(unique_tag.strip())
        if len(job_tags) > 1:
            self.logger.warning("Completion event ignored: conflicting Intake job tags")
            return None
        unique_tag = next(iter(job_tags), None)
        job = None
        if unique_tag:
            # A re-added torrent keeps its hash but receives a new job tag. A
            # delayed callback for the old tag must never update the new job,
            # even when its historical Intake row has already been removed.
            job = db.scalar(select(Job).where(Job.unique_tag == unique_tag))
            if job and qbt_hash and (job.qbt_hash or "").lower() != qbt_hash:
                conflicting_job = db.scalar(select(Job.id).where(
                    Job.id != job.id, Job.is_terminal == False,
                    func.lower(Job.qbt_hash) == qbt_hash,
                ).limit(1))
                if conflicting_job is not None:
                    self.logger.warning("Completion event ignored: job tag and tracked torrent hash disagree")
                    return None
        elif qbt_hash:
            # Older callbacks may omit tags. Terminal history is not ownership:
            # use the sole current job, never an arbitrary first hash match.
            current_jobs = list(db.scalars(select(Job).where(
                func.lower(Job.qbt_hash) == qbt_hash, Job.is_terminal == False,
            ).limit(2)))
            if len(current_jobs) > 1:
                self.logger.warning("Completion event ignored: multiple active jobs match torrent hash")
                return None
            job = current_jobs[0] if current_jobs else db.scalar(select(Job).where(
                func.lower(Job.qbt_hash) == qbt_hash,
            ).order_by(Job.created_at.desc(), Job.id).limit(1))
        if not job:
            self.logger.warning(
                "Completion event ignored: no matching job found qbt_hash=%s qbt_hash_v2=%s unique_tag=%s tags=%s torrent_name=%s",
                qbt_hash,
                qbt_hash_v2,
                unique_tag,
                tags,
                torrent_name,
            )
            return None
        # Completion callbacks are download hints, not authoritative placement.
        # A delayed callback must not overwrite a scan/promotion or hook source.
        if job.is_terminal or job.state in SCAN_QUEUE_STATES or job.state in SCAN_ACTION_STATES:
            return job
        now = datetime.utcnow()
        values = {
            # Duplicated callbacks must not postpone the original deadline.
            "completion_event_received_at": func.coalesce(Job.completion_event_received_at, now),
            "state": "completion_event_received", "updated_at": now,
        }
        if qbt_hash and job.qbt_hash != qbt_hash:
            self.logger.warning(
                "Rebinding job %s from completion event old_hash=%s new_hash=%s unique_tag=%s",
                job.id,
                job.qbt_hash or "-",
                qbt_hash,
                unique_tag or job.unique_tag,
            )
            values["qbt_hash"] = qbt_hash

        if torrent_name:
            values["torrent_name"] = torrent_name
        event_path = content_path or root_path or save_path
        if event_path:
            values["content_path"] = event_path
        if isinstance(size_bytes, int) and size_bytes > 0:
            values["size_bytes"] = size_bytes
        # Also guard the write if promotion advanced while this request ran.
        db.execute(update(Job).where(
            Job.id == job.id, Job.is_terminal == False,
            Job.state.not_in(tuple(SCAN_QUEUE_STATES | SCAN_ACTION_STATES)),
        ).values(**values))
        db.commit()
        db.refresh(job)
        return job

    def process_job_immediately(self, db: Session, *, job_id: str, ignore_event_grace: bool = False) -> Job:
        job = db.get(Job, job_id)
        if not job:
            raise LookupError("Job not found")
        if job.is_terminal:
            return job
        try:
            was_local_staging = job.staging_actual == "local"
            self._process_one(db, job, ignore_event_grace=ignore_event_grace)
            db.refresh(job)
            if was_local_staging and job.is_terminal:
                self.process_waiting_for_local_space(db)
                db.refresh(job)
            return job
        except Exception as exc:
            self.logger.exception("Immediate processing failed for job %s", job.id)
            self._mark(job, "error", error=str(exc))
            db.add(job)
            db.commit()
            db.refresh(job)
            raise RuntimeError(str(exc)) from exc

    def process_nonterminal_jobs(self, db: Session) -> None:
        jobs = list(db.scalars(select(Job).where(Job.is_terminal == False).order_by(Job.created_at.asc())))
        for job in jobs:
            if job.state in SCAN_QUEUE_STATES or job.state in SCAN_ACTION_STATES:
                continue
            try:
                self._process_one(db, job, ignore_event_grace=False)
            except Exception as exc:
                self.logger.exception("Worker failed for job %s", job.id)
                self._mark(job, "error", error=str(exc))
                db.add(job)
                db.commit()

    def process_due_downloads(self, db: Session) -> None:
        """Revisit delayed callbacks and local magnet metadata on the short scheduler tick."""
        cutoff = datetime.utcnow() - timedelta(seconds=max(0, self.settings.completion_grace_seconds))
        due = select(Job.id).where(
            Job.is_terminal.is_(False),
            or_(
                and_(Job.state.in_(("completion_event_received", "download_complete", "downloading")),
                     Job.completion_event_received_at <= cutoff),
                and_(Job.state == "downloading", Job.staging_actual == "local",
                     Job.qbt_hash.is_not(None), Job.completion_event_received_at.is_(None),
                     or_(Job.size_bytes.is_(None), Job.size_bytes <= 0,
                         Job.last_seen_qbt_state.in_(("metaDL", "forcedMetaDL")))),
            ),
        ).order_by(Job.created_at)
        for job_id in list(db.scalars(due)):
            try:
                job = db.get(Job, job_id, populate_existing=True)
                if not job or job.is_terminal:
                    continue
                if job.completion_event_received_at is not None:
                    self._process_one(db, job, ignore_event_grace=False)
                elif job.state == "downloading" and job.staging_actual == "local":
                    torrent = self.qbt.get_torrent(job.qbt_hash)
                    if torrent is None or not (getattr(torrent, "size", 0) or getattr(torrent, "total_size", 0)):
                        continue  # Do not enumerate the entire qB library until metadata arrives.
                    self.scan_coordinator.guard.validate_common(
                        db, job, torrent, require_paused=False, require_complete=False
                    )
                    self._sync_job_from_torrent(job, torrent)
                    self._apply_local_staging_policy(db, job, torrent)
                    db.commit()
            except Exception:
                db.rollback()
                self.logger.exception("Deferred download check failed for job %s", job_id)

    def process_scan_actions(self, db: Session) -> bool:
        """Run post-scan actions and signal the scheduler to recheck local space."""
        job_ids = list(
            db.scalars(
                select(Job.id)
                .outerjoin(ScanRun, ScanRun.job_id == Job.id)
                .where(Job.state.in_(tuple(SCAN_ACTION_STATES)))
                .where(or_(ScanRun.next_attempt_at.is_(None), ScanRun.next_attempt_at <= datetime.utcnow()))
                .order_by(Job.updated_at.asc())
            )
        )
        released_local_capacity = False
        for job_id in job_ids:
            if self.scan_coordinator.promotion_stop.is_set():
                break
            # Earlier jobs may have taken a long time to verify. An operator
            # may have forgotten this job since we selected the batch.
            job = db.get(Job, job_id, populate_existing=True)
            if not job or job.state not in SCAN_ACTION_STATES:
                continue
            was_local = job.staging_actual == "local"
            try:
                if job.state in {"scan_clean", "promoting"}:
                    completed = self._reconcile_clean_promotion(db, job)
                else:
                    completed = self._reconcile_infected_action(db, job)
                released_local_capacity = released_local_capacity or (was_local and completed)
            except Exception as exc:
                db.rollback()
                current = db.get(Job, job_id)
                if current is None or current.state not in SCAN_ACTION_STATES:
                    continue
                message = str(exc).strip() or repr(exc)
                self.logger.exception("Post-scan action failed for job %s; it will be retried", job_id)
                # Keep the original verdict and pending action durable. A failed
                # critical notification is retried with the same deterministic ID.
                run = db.get(ScanRun, job_id) or ScanRun(job_id=job_id)
                run.failure_count = (run.failure_count or 0) + 1
                delay = min(1800, 30 * (2 ** min(6, run.failure_count - 1)))
                current.updated_at = datetime.utcnow()
                current.last_error = f"Post-scan action will retry in {delay}s: {message}"
                run.next_attempt_at = current.updated_at + timedelta(seconds=delay)
                db.add_all([current, run])
                db.commit()
                event_type = (
                    "promotion_failed"
                    if current.state in {"scan_clean", "promoting"}
                    else "quarantine_failed"
                    if current.state == "quarantining_infected"
                    else "scan_failed"
                )
                try:
                    self._emit_action_event(
                        event_type,
                        "warning",
                        f"Post-scan action failed: {message}",
                        current,
                        action_success=False,
                    )
                except Exception:
                    self.logger.exception("Could not write post-scan failure event for job %s", job_id)
        return released_local_capacity

    def _reconcile_clean_promotion(self, db: Session, job: Job) -> bool:
        canonical_destination = canonical_final_parent(job.final_parent, self.settings)
        if canonical_destination != job.final_parent:
            job.final_parent = canonical_destination
        if job.state == "scan_clean":
            self._mark(job, "promoting")
            db.add(job)
            db.commit()
            db.refresh(job)

        torrent = self._find_live_torrent_for_job(job)
        if torrent is None:
            raise RuntimeError("qBittorrent torrent is unavailable during promotion")
        self._raise_for_qbt_error_state(torrent)
        qbt_state = str(getattr(torrent, "state", "") or "")
        if qbt_state == "moving":
            job.last_error = None
            db.add(job)
            db.commit()
            return False

        self.scan_coordinator.guard.validate_common(
            db, job, torrent, require_paused=False
        )
        if not self.scan_coordinator.guard.is_paused(torrent):
            self.qbt.pause(job.qbt_hash)
            return False

        save_path = getattr(torrent, "save_path", None)
        if not self._paths_equal(save_path, job.final_parent):
            staged = self.scan_coordinator.guard.validate_staging(
                db, job, torrent, require_paused=True
            )
            require_final_storage(self.settings, job.final_parent)
            if not self.scan_coordinator.verify_promotion(db, job, torrent, staged, self.qbt, moved=False):
                return False
            self.logger.info("Starting promotion for job %s to %s", job.id, job.final_parent)
            self.qbt.set_location(job.qbt_hash, job.final_parent)
            job.last_error = None
            db.add(job)
            db.commit()
            return False

        destination = self.scan_coordinator.guard.validate_destination(db, job, torrent)
        if not self.scan_coordinator.verify_promotion(db, job, torrent, destination, self.qbt, moved=True):
            return False
        self._sync_job_from_torrent(job, torrent)

        if job.final_category:
            resolved_category = self.qbt.resolve_or_create_category(
                job.final_category,
                create_if_missing=self.settings.auto_create_final_category,
            )
            if resolved_category != job.final_category:
                self.logger.info(
                    "Mapped final category for job %s from '%s' to existing '%s'",
                    job.id,
                    job.final_category,
                    resolved_category,
                )
            job.final_category = resolved_category
            self.qbt.set_category(job.qbt_hash, resolved_category)

        self.qbt.resume(job.qbt_hash)
        job.promoted_at = job.promoted_at or datetime.utcnow()
        self._mark(job, "done")
        queue_promotion_hook(job, self.settings)
        db.add(job)
        db.commit()
        self.logger.info("Job %s promotion verified; torrent resumed for seeding", job.id)
        return True

    def _reconcile_infected_action(self, db: Session, job: Job) -> bool:
        action = self.settings.infected_action
        if action == "hold":
            torrent = self._find_live_torrent_for_job(job)
            if torrent is None:
                raise RuntimeError("infected torrent is unavailable; refusing to mark it held")
            self.scan_coordinator.guard.validate_staging(db, job, torrent, require_paused=True)
            self._emit_action_event(
                "infected_content_held",
                "critical",
                "Infected torrent remains paused in staging",
                job,
                action_success=True,
            )
            self._mark(job, "infected_held")
            db.add(job)
            db.commit()
            return True

        if action == "quarantine":
            return self._reconcile_infected_quarantine(db, job)

        if job.state == "scan_infected":
            self._mark(job, "deleting_infected")
            db.add(job)
            db.commit()
            db.refresh(job)

        torrent = self._find_live_torrent_for_job(job)
        if torrent is not None:
            self.scan_coordinator.guard.validate_staging(db, job, torrent, require_paused=True)
            self.logger.warning(
                "Deleting infected torrent for job %s threat=%s",
                job.id,
                job.threat_name or "unknown",
            )
            torrent_hash = getattr(torrent, "hash", None) or job.qbt_hash
            if not torrent_hash:
                raise RuntimeError("infected torrent has no qBittorrent hash")
            self.qbt.delete_with_files(torrent_hash)
            job.last_error = None
            db.add(job)
            db.commit()
            return False

        run = db.get(ScanRun, job.id)
        infected_path = (run.root_path if run else None) or job.content_path
        self._verify_infected_removal(db, job, infected_path)
        self._emit_action_event(
            "infected_content_deleted",
            "critical",
            "Infected torrent and staging content were deleted",
            job,
            action_success=True,
        )
        job.deleted_at = job.deleted_at or datetime.utcnow()
        self._mark(job, "infected_deleted")
        db.add(job)
        db.commit()
        self.logger.warning("Infected torrent deletion verified for job %s", job.id)
        return True

    def _reconcile_infected_quarantine(self, db: Session, job: Job) -> bool:
        torrent = self._find_live_torrent_for_job(job)
        if torrent is None:
            raise RuntimeError("infected torrent is unavailable during quarantine")
        state = str(getattr(torrent, "state", "") or "")
        if state == "moving":
            return False
        self.scan_coordinator.guard.validate_common(db, job, torrent, require_paused=False)
        if not self.scan_coordinator.guard.is_paused(torrent):
            self.qbt.pause(job.qbt_hash)
            return False

        if not job.quarantine_path:
            quarantine_configured = Path(self.settings.quarantine_root)
            if quarantine_configured.is_symlink() or not quarantine_configured.is_dir():
                raise RuntimeError("configured quarantine root is not a real directory")
            quarantine_root = quarantine_configured.resolve(strict=True)
            self.scan_coordinator.guard.validate_staging(
                db, job, torrent, require_paused=True
            )
            candidate = self._allocate_quarantine_directory(quarantine_root, job.id)
            job.quarantine_path = str(candidate)
            self._mark(job, "quarantining_infected")
            db.add(job)
            db.commit()
            self.scan_coordinator.guard.validate_staging(db, job, torrent, require_paused=True)
            self.qbt.set_location(job.qbt_hash, job.quarantine_path)
            return False

        destination = Path(job.quarantine_path).resolve(strict=True)
        quarantine_root = Path(self.settings.quarantine_root).resolve(strict=True)
        if not path_is_within(destination, quarantine_root) or destination == quarantine_root:
            raise RuntimeError("stored quarantine path escaped the configured quarantine root")
        current_save = Path(str(getattr(torrent, "save_path", "") or "")).resolve(strict=False)
        if current_save != destination:
            # A prior set-location may not have reached qBittorrent; retry only after
            # confirming the content is still in its original staging boundary.
            self.scan_coordinator.guard.validate_staging(db, job, torrent, require_paused=True)
            self.qbt.set_location(job.qbt_hash, str(destination))
            return False

        self.scan_coordinator.guard.validate_quarantine_destination(
            db, job, torrent, destination
        )
        self._emit_action_event(
            "infected_content_quarantined",
            "critical",
            "Infected torrent was moved to quarantine",
            job,
            destination_path=str(destination),
            action_success=True,
        )
        self._sync_job_from_torrent(job, torrent)
        self._mark(job, "infected_quarantined")
        db.add(job)
        db.commit()
        return True

    def _emit_action_event(
        self,
        event_type: str,
        severity: str,
        message: str,
        job: Job,
        *,
        destination_path: str | None = None,
        action_success: bool,
    ) -> None:
        emit_event(
            event_type,
            severity,
            message,
            event_id=f"{job.id}-{event_type}" if action_success else None,
            source_path=job.content_path,
            destination_path=destination_path,
            threat_name=job.threat_name,
            action_success=action_success,
            job_id=job.id,
            torrent_hash=job.qbt_hash,
        )

    @staticmethod
    def _allocate_quarantine_directory(root: Path, job_id: str) -> Path:
        for index in range(100_000):
            suffix = "" if index == 0 else f"-{index}"
            candidate = root / f"{job_id}{suffix}"
            try:
                candidate.mkdir(mode=0o700, exist_ok=False)
                return candidate
            except FileExistsError:
                continue
        raise RuntimeError(f"unable to allocate quarantine directory for job {job_id}")

    def process_waiting_for_local_space(self, db: Session) -> None:
        jobs = list(
            db.scalars(
                select(Job)
                .where(Job.is_terminal == False)
                .where(Job.state == "waiting_for_local_space")
                .order_by(Job.created_at.asc())
            )
        )
        for job in jobs:
            try:
                self._process_one(db, job, ignore_event_grace=False)
            except Exception as exc:
                self.logger.exception("Queued local-space job failed for job %s", job.id)
                self._mark(job, "error", error=str(exc))
                db.add(job)
                db.commit()

    def _process_one(self, db: Session, job: Job, *, ignore_event_grace: bool) -> None:
        if job.state in SCAN_QUEUE_STATES or job.state in SCAN_ACTION_STATES:
            return
        now = datetime.utcnow()
        if (not ignore_event_grace and job.completion_event_received_at
                and now < job.completion_event_received_at + timedelta(seconds=self.settings.completion_grace_seconds)):
            return
        if (job.state == "adding_to_qbt"
                and now < job.updated_at + timedelta(seconds=QBT_LINK_TIMEOUT_SECONDS)):
            return  # The synchronous submit request may still be running.
        ensure_nas_choice(job, self.settings)
        if job.state == "waiting_for_nas" and not job.qbt_hash:
            try:
                require_storage(job.nas_staging_path, job.nas_mount_marker)
            except StorageUnavailable as exc:
                job.last_error = str(exc)
                db.add(job)
                db.commit()
                return
            self._add_job_to_qbt(job, job.nas_staging_path)
            self._resolve_hash_for_job(db, job)
            db.commit()
            return
        if not job.qbt_hash:
            self._resolve_hash_for_job(db, job)
            return

        torrent = self._find_live_torrent_for_job(job)
        if torrent is None:
            if job.state in {"infected_deleted", "done"}:
                job.is_terminal = True
                db.add(job)
                db.commit()
                return
            self.logger.warning(
                "Unable to find live qB torrent for job %s stored_hash=%s unique_tag=%s",
                job.id,
                job.qbt_hash,
                job.unique_tag,
            )
            raise RuntimeError(f"Torrent {job.qbt_hash} not found in qBittorrent")
        self._ensure_job_can_track_torrent(db, job, torrent)

        self._sync_job_from_torrent(job, torrent)
        if job.staging_actual == "nas":
            try:
                require_storage(job.nas_staging_path, job.nas_mount_marker)
            except StorageUnavailable as exc:
                self.qbt.pause(job.qbt_hash)
                self._mark(job, "waiting_for_nas", error=str(exc))
                db.add(job)
                db.commit()
                return
            if job.state == "waiting_for_nas":
                self.qbt.resume(job.qbt_hash)
                self._mark(job, "downloading")
                db.add(job)
                db.commit()
                # The pre-resume snapshot may still say missingFiles/error.
                # Recheck qBittorrent on the next cycle before scheduling a scan.
                return
        self._raise_for_qbt_error_state(torrent)

        self._apply_local_staging_policy(db, job, torrent)
        if job.state == "waiting_for_nas":
            db.add(job)
            db.commit()
            return

        is_complete = self._is_torrent_complete(torrent)
        if is_complete and not job.download_complete_at:
            job.download_complete_at = datetime.utcnow()
            self._mark(job, "download_complete")

        if (
            is_complete and job.download_complete_at
            and job.state in {"download_complete", "completion_event_received", "downloading"}
        ):
            run = self.scan_coordinator.queue_job(db, job)
            db.add_all([job, run])
            db.commit()
            return

        db.add(job)
        db.commit()

    def _evaluate_staging_now(self, db: Session, job: Job) -> None:
        if not job.qbt_hash:
            return
        torrent = self._find_live_torrent_for_job(job)
        if torrent is None:
            return
        self._sync_job_from_torrent(job, torrent)
        self._apply_local_staging_policy(db, job, torrent)
        db.add(job)
        db.commit()
        db.refresh(job)

    def _remaining_bytes_for_torrent(self, torrent, *, fallback_size_bytes: int | None = None) -> int | None:
        amount_left = getattr(torrent, "amount_left", None)
        if isinstance(amount_left, int) and amount_left >= 0:
            return amount_left

        total_size = getattr(torrent, "size", None) or getattr(torrent, "total_size", None) or fallback_size_bytes
        if not isinstance(total_size, int) or total_size <= 0:
            return self.settings.local_max_bytes

        progress = float(getattr(torrent, "progress", 0) or 0)
        if progress <= 0:
            return total_size
        if progress >= 1.0:
            return 0
        return max(int(total_size * (1.0 - progress)), 0)

    def _directory_tree_size(self, root_path: str) -> int:
        total_bytes = 0
        for current_root, _, filenames in os.walk(root_path):
            for filename in filenames:
                file_path = os.path.join(current_root, filename)
                try:
                    if os.path.islink(file_path):
                        continue
                    total_bytes += os.path.getsize(file_path)
                except OSError:
                    continue
        return total_bytes

    @staticmethod
    def _format_bytes(value: int | None) -> str:
        if value is None:
            return "-"
        units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
        size = float(value)
        unit_index = 0
        while size >= 1024 and unit_index < len(units) - 1:
            size /= 1024
            unit_index += 1
        if unit_index == 0:
            return f"{int(size)} {units[unit_index]}"
        return f"{size:.2f} {units[unit_index]}"

    @staticmethod
    def _format_eta(seconds: int | None) -> str | None:
        if seconds is None or seconds < 0:
            return None
        if seconds >= 8640000:
            return "infinite"
        days, remainder = divmod(seconds, 86400)
        hours, remainder = divmod(remainder, 3600)
        minutes, secs = divmod(remainder, 60)
        parts: list[str] = []
        if days:
            parts.append(f"{days}d")
        if hours:
            parts.append(f"{hours}h")
        if minutes:
            parts.append(f"{minutes}m")
        if secs and not parts:
            parts.append(f"{secs}s")
        if not parts:
            return "0s"
        return " ".join(parts[:2])

    def _build_activity_summary(self, job: Job, torrent) -> str | None:
        qbt_state = str(getattr(torrent, "state", None) or job.last_seen_qbt_state or job.state or "")
        is_complete = isinstance(job.progress, float) and job.progress >= 1.0
        eta_is_infinite = isinstance(job.eta_seconds, int) and job.eta_seconds >= 8640000
        upload_states = {"uploading", "stalledUP", "forcedUP", "pausedUP", "queuedUP"}
        parts: list[str] = []
        if qbt_state in self.QBT_ATTENTION_STATES or eta_is_infinite:
            parts.append(f"qB {qbt_state}")
        if isinstance(job.progress, float):
            parts.append(f"{job.progress * 100:.2f}%")
        if isinstance(job.download_speed_bytes_per_s, int) and not is_complete:
            parts.append(f"{self._format_bytes(job.download_speed_bytes_per_s)}/s")
        eta_text = self._format_eta(job.eta_seconds) if not is_complete else None
        if eta_text:
            parts.append(f"ETA {eta_text}")
        if is_complete and qbt_state in upload_states:
            parts.append("Seeding")
        if is_complete and isinstance(job.upload_speed_bytes_per_s, int) and job.upload_speed_bytes_per_s > 0:
            parts.append(f"Up {self._format_bytes(job.upload_speed_bytes_per_s)}/s")
        if parts:
            return " | ".join(parts)
        if qbt_state:
            return f"qB {qbt_state}"
        return None

    def _raise_for_qbt_error_state(self, torrent) -> None:
        qbt_state = str(getattr(torrent, "state", "") or "")
        if qbt_state not in self.QBT_ERROR_STATES:
            return
        torrent_name = getattr(torrent, "name", None) or "unknown torrent"
        torrent_hash = getattr(torrent, "hash", None) or "unknown hash"
        raise RuntimeError(
            f"qBittorrent torrent '{torrent_name}' ({torrent_hash}) is in state '{qbt_state}'. "
            "Fix it in qBittorrent or delete the qBittorrent torrent, then retry the intake job."
        )

    def _path_within_local_staging(self, path_value: str | None) -> bool:
        if not path_value:
            return False
        local_root = self.settings.local_staging_root.rstrip("/")
        normalized = path_value.rstrip("/")
        if normalized == local_root or normalized.startswith(f"{local_root}/"):
            return True
        try:
            local_root_path = Path(local_root).resolve()
            candidate = Path(normalized).resolve()
            return candidate == local_root_path or local_root_path in candidate.parents
        except OSError:
            return False

    def _torrent_uses_local_staging(self, torrent) -> bool:
        save_path = getattr(torrent, "save_path", None)
        content_path = getattr(torrent, "content_path", None)
        return self._path_within_local_staging(save_path) or self._path_within_local_staging(content_path)

    def _local_capacity_snapshot(self, db: Session, current_job: Job, current_torrent) -> tuple[int, int, int, int]:
        local_jobs = list(
            db.scalars(
                select(Job)
                .where(Job.is_terminal == False)
                .where(Job.staging_preference == "local")
                .where(Job.staging_actual == "local")
                    # The current hash may just have resolved in this session.
                    # Keep it in FIFO order without holding a SQLite write lock
                    # during the slow qBittorrent and storage checks.
                    .where(or_(Job.qbt_hash.is_not(None), Job.id == current_job.id))
                .order_by(Job.created_at.asc())
            )
        )
        all_torrents = self.qbt.list_torrents()
        torrents_by_hash = {getattr(torrent, "hash", None): torrent for torrent in all_torrents}
        if current_job.qbt_hash:
            torrents_by_hash[current_job.qbt_hash] = current_torrent
        local_job_hashes = {job.qbt_hash for job in local_jobs if job.qbt_hash}

        free_bytes = shutil.disk_usage(self.settings.local_staging_root).free
        safe_free_bytes = max(free_bytes - self.settings.local_free_space_buffer_bytes, 0)
        reserved_before_current = 0
        current_remaining_bytes = 0
        for torrent in all_torrents:
            torrent_hash = getattr(torrent, "hash", None)
            if torrent_hash in local_job_hashes:
                continue
            if not self._torrent_uses_local_staging(torrent):
                continue
            remaining_bytes = self._remaining_bytes_for_torrent(torrent)
            if remaining_bytes is None or remaining_bytes <= 0:
                continue
            reserved_before_current += remaining_bytes

        for local_job in local_jobs:
            torrent = torrents_by_hash.get(local_job.qbt_hash)
            if (local_job.state == "waiting_for_nas"
                    and str(getattr(torrent, "state", "")) in {"pausedDL", "pausedUP", "stoppedDL", "stoppedUP"}):
                # Already-downloaded bytes are in disk_usage. A confirmed paused
                # NAS-bound job needs no reservation for future local downloads.
                continue
            remaining_bytes = self._remaining_bytes_for_torrent(torrent, fallback_size_bytes=local_job.size_bytes)
            if remaining_bytes is None or remaining_bytes <= 0:
                continue
            if local_job.id == current_job.id:
                current_remaining_bytes = remaining_bytes
                break
            reserved_before_current += remaining_bytes

        return free_bytes, safe_free_bytes, reserved_before_current, current_remaining_bytes

    def _move_local_job_to_nas(self, job: Job, *, reason: str, free_bytes: int, safe_free_bytes: int,
                               reserved_before_current: int, current_remaining_bytes: int) -> None:
        self.logger.info(
            "Moving job %s to NAS staging reason=%s free_bytes=%s safe_free_bytes=%s reserved_before_current=%s current_remaining_bytes=%s",
            job.id,
            reason,
            free_bytes,
            safe_free_bytes,
            reserved_before_current,
            current_remaining_bytes,
        )
        self.qbt.pause(job.qbt_hash)
        ensure_nas_choice(job, self.settings)
        try:
            require_storage(job.nas_staging_path, job.nas_mount_marker)
        except StorageUnavailable as exc:
            job.override_reason = reason
            self._mark(job, "waiting_for_nas", error=str(exc))
            return
        self.qbt.set_save_path(job.qbt_hash, job.nas_staging_path)
        self.qbt.resume(job.qbt_hash)
        job.staging_actual = "nas"
        job.staging_root_actual = job.nas_staging_path
        job.staging_overridden = True
        job.override_reason = reason
        self._mark(job, "downloading")

    def _queue_local_job_for_space(self, job: Job, *, reason: str, free_bytes: int, safe_free_bytes: int,
                                   reserved_before_current: int, current_remaining_bytes: int) -> None:
        self.logger.info(
            "Queueing job %s for local staging space reason=%s free_bytes=%s safe_free_bytes=%s reserved_before_current=%s current_remaining_bytes=%s",
            job.id,
            reason,
            free_bytes,
            safe_free_bytes,
            reserved_before_current,
            current_remaining_bytes,
        )
        self.qbt.pause(job.qbt_hash)
        job.staging_actual = "local"
        job.staging_root_actual = self.settings.local_staging_root
        job.staging_overridden = False
        job.override_reason = None
        self._mark(job, "waiting_for_local_space")

    def _resume_local_job_from_queue(self, job: Job) -> None:
        self.logger.info("Resuming job %s after local staging space became available", job.id)
        self.qbt.resume(job.qbt_hash)
        self._mark(job, "downloading")

    def _apply_local_staging_policy(self, db: Session, job: Job, torrent) -> None:
        if job.staging_preference != "local":
            return
        if job.staging_actual != "local":
            return
        if job.state == "waiting_for_nas":
            self._move_local_job_to_nas(job, reason=job.override_reason or "waiting_for_nas",
                                      free_bytes=0, safe_free_bytes=0, reserved_before_current=0,
                                      current_remaining_bytes=job.size_bytes or 0)
            return
        qbt_state = str(getattr(torrent, "state", "") or "")
        if job.size_bytes is not None and job.size_bytes > self.settings.local_max_bytes:
            free_bytes = shutil.disk_usage(self.settings.local_staging_root).free
            self._move_local_job_to_nas(
                job,
                reason="size_exceeds_threshold",
                free_bytes=free_bytes,
                safe_free_bytes=max(free_bytes - self.settings.local_free_space_buffer_bytes, 0),
                reserved_before_current=0,
                current_remaining_bytes=job.size_bytes,
            )
            return

        free_bytes, safe_free_bytes, reserved_before_current, current_remaining_bytes = self._local_capacity_snapshot(
            db,
            job,
            torrent,
        )
        if current_remaining_bytes <= 0:
            return
        self.logger.debug(
            "Local capacity check job=%s free_bytes=%s safe_free_bytes=%s reserved_before_current=%s current_remaining_bytes=%s",
            job.id,
            free_bytes,
            safe_free_bytes,
            reserved_before_current,
            current_remaining_bytes,
        )
        if reserved_before_current + current_remaining_bytes <= safe_free_bytes:
            if job.state == "waiting_for_local_space":
                self._resume_local_job_from_queue(job)
            return

        if self.settings.local_overflow_policy == "nas":
            self._move_local_job_to_nas(
                job,
                reason="insufficient_local_space",
                free_bytes=free_bytes,
                safe_free_bytes=safe_free_bytes,
                reserved_before_current=reserved_before_current,
                current_remaining_bytes=current_remaining_bytes,
            )
            return

        if job.state == "waiting_for_local_space" and qbt_state in {"pausedDL", "pausedUP"}:
            return

        self._queue_local_job_for_space(
            job,
            reason="insufficient_local_space",
            free_bytes=free_bytes,
            safe_free_bytes=safe_free_bytes,
            reserved_before_current=reserved_before_current,
            current_remaining_bytes=current_remaining_bytes,
        )

    def _verify_infected_removal(self, db: Session, job: Job, path_value: str | None) -> None:
        """Only confirmed absence on the expected storage can complete deletion."""
        root_value = job.staging_root_actual or job.staging_root_initial
        if not root_value or not path_value:
            raise StorageUnavailable("Cannot verify deletion without a known staging root and content path")
        nas = (job.staging_actual or job.staging_preference) == "nas"
        marker = job.nas_mount_marker if nas else None
        require_storage(root_value, marker)
        root = Path(root_value).resolve(strict=True)
        root_info = root.stat()
        if nas and not marker:
            # An unmounted NAS can leave an accessible, empty local directory.
            # For legacy jobs without markers require the scan's device identity.
            device = db.scalar(select(ScanFile.device).where(
                ScanFile.job_id == job.id, ScanFile.status == "infected",
            ))
            if device is None or device != root_info.st_dev:
                raise StorageUnavailable("Cannot verify the original NAS device for deletion")
        path = Path(path_value)
        if not path.is_absolute() or ".." in path.parts or root not in path.parents:
            raise StorageUnavailable("Cannot verify deletion outside the recorded staging root")
        current = root
        for part in path.relative_to(root).parts:
            current /= part
            try:
                info = current.lstat()  # Unlike lexists, propagate permission and I/O errors.
            except FileNotFoundError:
                break
            if not stat.S_ISDIR(info.st_mode):
                raise RuntimeError(f"Staging content still exists at {path}. Cannot verify deletion.")
        else:
            if next(path.iterdir(), None) is not None:
                raise RuntimeError(f"Staging content still exists at {path}. Cannot verify deletion.")
        require_storage(root_value, marker)
        if not os.path.samestat(root_info, Path(root_value).stat()):
            raise StorageUnavailable("Staging storage changed during deletion verification")

    @staticmethod
    def _paths_equal(left: str | None, right: str | None) -> bool:
        if not left or not right:
            return False
        try:
            return Path(left).resolve(strict=False) == Path(right).resolve(strict=False)
        except (OSError, RuntimeError):
            return False

    def _is_torrent_complete(self, torrent) -> bool:
        progress = float(getattr(torrent, "progress", 0) or 0)
        amount_left = getattr(torrent, "amount_left", None)
        completion_on = getattr(torrent, "completion_on", 0) or 0
        qbt_state = str(getattr(torrent, "state", "") or "")
        state_enum = getattr(torrent, "state_enum", None)
        self.logger.info(
            "Completion check hash=%s state=%s progress=%.5f amount_left=%s completion_on=%s",
            getattr(torrent, "hash", "unknown"),
            qbt_state,
            progress,
            amount_left,
            completion_on,
        )

        if state_enum is not None:
            if getattr(state_enum, "is_downloading", False) or getattr(state_enum, "is_checking", False):
                return False
            if qbt_state in {"moving", "allocating", "missingFiles", "error", "unknown"}:
                return False

        if isinstance(amount_left, int) and amount_left > 0:
            return False

        if progress < 1.0:
            return False

        not_ready_states = {
            "downloading",
            "stalledDL",
            "forcedDL",
            "metaDL",
            "forcedMetaDL",
            "checkingDL",
            "checkingResumeData",
        }
        if qbt_state in not_ready_states:
            return False

        return bool(completion_on or progress >= 1.0)

    def _extract_unique_tag(self, tags: str | None) -> str | None:
        if not tags:
            return None
        for raw_tag in tags.split(","):
            tag = raw_tag.strip()
            if tag.startswith("ti_job_"):
                return tag
        return None

    def _path_lookup_context(self, typed_path: str, root: Path) -> tuple[Path, str]:
        if typed_path.endswith("/"):
            candidate = Path(typed_path.rstrip("/"))
            partial = ""
        else:
            candidate = Path(typed_path).parent
            partial = Path(typed_path).name

        browse_dir = candidate
        while browse_dir != root and (not browse_dir.exists() or not browse_dir.is_dir()):
            browse_dir = browse_dir.parent

        if not browse_dir.exists() or not browse_dir.is_dir():
            browse_dir = root

        return browse_dir, partial

    def _matching_final_root(self, typed_path: str, roots: list[Path]) -> Path | None:
        typed = typed_path.rstrip("/")
        matches = [
            root for root in roots
            if typed == str(root) or typed.startswith(f"{root}/")
        ]
        if not matches:
            return None
        return max(matches, key=lambda root: len(str(root)))

    def _list_child_directories(self, directory: Path, partial: str) -> set[str]:
        matches: set[str] = set()
        if not directory.exists() or not directory.is_dir():
            return matches

        lowered_partial = partial.lower()
        try:
            for entry in directory.iterdir():
                if not entry.is_dir():
                    continue
                if lowered_partial and not entry.name.lower().startswith(lowered_partial):
                    continue
                matches.add(str(entry))
        except OSError as exc:
            self.logger.warning("Failed to list suggestion directory %s: %s", directory, exc)
        return matches

    def _is_within_root(self, candidate: str, root: Path) -> bool:
        try:
            resolved = Path(candidate.rstrip("/")).resolve()
            return resolved == root or root in resolved.parents
        except OSError:
            return False
