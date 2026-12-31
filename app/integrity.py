"""Check the selected qB inventory and tie file bytes to clean or explicitly approved checkpoints."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
import time

from .models import ScanFile
from .scanner import FileIdentity, ScanInterrupted, file_identity


class InventoryMismatch(RuntimeError):
    """The scanned inventory does not describe the expected payload."""


def selected_files(torrent, root: Path, files: Iterable) -> dict[str, int]:
    """Map qB's file names to the same root-relative names as ScanFile.

    qB normally reports paths relative to save_path, including the torrent's
    content directory. Accept a uniformly root-relative list too. Never fall
    back to matching by basename or strip arbitrary directory components.
    """
    try:
        prefix = root.relative_to(Path(torrent.save_path).resolve())
    except ValueError as exc:
        raise InventoryMismatch("torrent content is outside its reported save path") from exc
    names = {}
    for item in files:
        get = item.get if isinstance(item, Mapping) else lambda key: getattr(item, key, None)
        priority = get("priority")
        if priority == 0 or get("is_pad_file") is True or get("is_padding") is True:
            continue
        name, size, progress = get("name"), get("size"), get("progress")
        if (type(priority) is not int or priority < 1 or type(size) is not int or size < 0
                or not isinstance(name, str) or not name or "\0" in name or "\\" in name):
            raise InventoryMismatch("qBittorrent returned an invalid file list")
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or not path.parts or path in names:
            raise InventoryMismatch(f"qBittorrent returned an invalid or duplicate file path: {name!r}")
        if size and progress is not None and progress != 1:
            raise InventoryMismatch(f"qBittorrent file is incomplete: {name!r}")
        names[path] = size
    if not names:
        raise InventoryMismatch("qBittorrent reports no selected files. Check selection and force recheck.")
    if root.is_file():
        if len(names) != 1 or prefix not in names:
            raise InventoryMismatch("qBittorrent file list does not match the single-file content path")
        return {".": names[prefix]}
    if prefix.parts and all(path.is_relative_to(prefix) for path in names):
        return {path.relative_to(prefix).as_posix(): size for path, size in names.items()}
    return {path.as_posix(): size for path, size in names.items()}


def validate_selected_files(torrent, root: Path, files: Iterable, checkpoints: list[ScanFile]) -> None:
    # Extra files on disk must also have completed checkpoints. Skipped/padding
    # files are not required to exist, but they are scanned if actually present.
    expected = selected_files(torrent, root, files)
    scanned = {item.relative_path: item.size_bytes for item in checkpoints}
    for name, size in expected.items():
        if scanned.get(name) != size:
            raise InventoryMismatch(
                f"Selected file is missing or has the wrong size: {name!r} "
                f"(expected {size}, found {scanned.get(name, 'missing')}). Check storage and force recheck."
            )


def checkpoint_identity(item: ScanFile) -> FileIdentity:
    if item.device is None or item.inode is None or item.ctime_ns is None:
        raise InventoryMismatch(f"Missing file identity for {item.relative_path!r}. Rescan required.")
    return item.device, item.inode, item.size_bytes, item.mtime_ns, item.ctime_ns


def content_digest(
    path: Path, expected: FileIdentity, *, heartbeat: Callable[[], bool] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> str:
    """Hash a bounded amount per read. Refuse a changed descriptor or path."""
    digest = hashlib.sha256()
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or file_identity(info) != expected:
            raise InventoryMismatch(f"File changed before integrity check: {str(path)!r}")
        remaining = expected[2]
        next_renewal = time.monotonic() + 5
        while remaining:
            if should_stop and should_stop():
                raise ScanInterrupted("Controller stopped during file integrity check")
            if heartbeat and time.monotonic() >= next_renewal:
                if not heartbeat():
                    raise ScanInterrupted("Lease lost during file integrity check")
                next_renewal = time.monotonic() + 5
            data = os.read(descriptor, min(1024 * 1024, remaining))
            if not data:
                raise InventoryMismatch(f"File became shorter during integrity check: {str(path)!r}")
            digest.update(data)
            remaining -= len(data)
        current = path.lstat()
        if (not stat.S_ISREG(current.st_mode) or file_identity(current) != expected
                or file_identity(os.fstat(descriptor)) != expected):
            raise InventoryMismatch(f"File changed during integrity check: {str(path)!r}")
        return digest.hexdigest()
    finally:
        os.close(descriptor)


def verify_inventory(
    root: Path, actual: dict[str, FileIdentity], scanned: list[ScanFile], *,
    moved: bool, should_stop: Callable[[], bool] | None = None,
    approved: frozenset[int] = frozenset(),
) -> None:
    if not actual or actual.keys() != {item.relative_path for item in scanned}:
        raise InventoryMismatch("File paths no longer match the scan manifest")
    for item in scanned:
        if should_stop and should_stop():
            raise ScanInterrupted("Controller stopped during file integrity checks")
        name = item.relative_path
        reviewed = item.status == "review" and item.id in approved
        if (item.status != "clean" and not reviewed) or not item.content_sha256:
            raise InventoryMismatch(f"Missing clean or approved checkpoint and digest for {name!r}. Rescan required.")
        current = actual[name]
        if current[2] != item.size_bytes:
            raise InventoryMismatch(f"File size no longer matches the scan manifest: {name!r}")
        unchanged = current == checkpoint_identity(item)
        if unchanged and not reviewed:
            continue
        if not moved and not unchanged:
            raise InventoryMismatch(f"Staging file changed since scanning: {name!r}")
        # Re-read exceptions even with matching metadata: approval binds bytes.
        # Rename can update ctime. A cross-filesystem move may change every
        # attribute. Only a digest of the complete file can confirm the bytes.
        path = root if name == "." else root / name
        if content_digest(path, current, should_stop=should_stop) != item.content_sha256:
            raise InventoryMismatch(f"Contents differ from the scan manifest: {name!r}. Review required.")
