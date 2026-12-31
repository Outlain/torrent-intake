"""Multipart Intake -> real qBittorrent; only inside a --network none test container."""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from unittest.mock import patch
import urllib.error
import urllib.request

import qbittorrentapi
from sqlalchemy.orm import Session
import uvicorn

from integration_locations import wait_for


def check_jpeg_review(application, client, root, send):
    """Exercise the real review lifecycle. Only ClamD replies are synthetic."""
    from app.db import SessionLocal
    from app.models import Job, ScanFile, ScanRun
    from app.scanner import ScannerHealth
    from integration_media import jpeg_warnings
    from test_scan_coordinator import identity
    from test_torrent_files import multipart, torrent, v1_info

    service = application.service
    coordinator = service.scan_coordinator
    jpeg = jpeg_warnings()["JFIFdupAppMarker"]
    rule = "Heuristics.Broken.Media.JPEG.JFIFdupAppMarker"
    source = root / "staging" / "cover.jpg"
    final = root / "library" / "covers" / source.name
    info = v1_info(name=source.name.encode(), length=len(jpeg), pieces=hashlib.sha1(jpeg).digest())
    body = multipart([("settings", None, json.dumps({"final_parent": str(final.parent)}).encode()),
                      ("file", "cover.torrent", torrent(info))])
    status, result = send("/jobs/torrent", body, "multipart/form-data; boundary=test-boundary")
    assert status == 200, result
    job_id = result["id"]
    with SessionLocal() as db:
        job = db.get(Job, job_id)

        def resolve():
            if not job.qbt_hash:
                service._resolve_hash_for_job(db, job)
            return job.qbt_hash

        torrent_hash = wait_for(resolve, "JPEG torrent hash")

    def live():
        return service.qbt.get_torrent(torrent_hash)

    # Supply the exact single piece locally. Real qB verifies it, without peers.
    service.qbt.pause(torrent_hash)
    wait_for(lambda: coordinator.guard.is_paused(live()), "JPEG torrent pause")
    source.write_bytes(jpeg)
    client.torrents_recheck(torrent_hashes=torrent_hash)
    wait_for(lambda: coordinator.guard.is_complete(live()), "JPEG piece verification")
    service.qbt.resume(torrent_hash)
    wait_for(lambda: not coordinator.guard.is_paused(live()), "JPEG torrent resume before scan")

    def clamd_reply(fd, *, offset, length, on_chunk=None, **kwargs):
        data = os.pread(fd, length, offset)
        assert data == jpeg, "Both original and isolated image checks must inspect the exact JPEG"
        if on_chunk:
            on_chunk(data)
        return f"stream: {rule} FOUND".encode()

    health = ScannerHealth("healthy", True, "Offline test", datetime.utcnow(), identity())
    with (
        patch.object(coordinator.scanner, "_load_health", return_value=health),
        patch.object(coordinator.scanner, "_scan_descriptor_window", side_effect=clamd_reply) as scans,
    ):
        with SessionLocal() as db:
            job = service.process_job_immediately(db, job_id=job_id)
            assert job.state == "scan_pending", job.last_error
            claim, = coordinator.claim_jobs(db, "jpeg-review")
            assert claim.job_id == job_id
        coordinator.run_claim(claim, threading.Event())
        assert scans.call_count == 2
        assert coordinator.guard.is_paused(live()) and Path(live().content_path) == source
        with SessionLocal() as db:
            service.process_scan_actions(db)
            assert db.get(Job, job_id).state == "review_required"

        path = f"/admin/jobs/{job_id}/review"
        token = application.controller.token
        assert send(path, method="GET")[0] == 403
        status, report = send(path, method="GET", token=token)
        assert status == 200 and report["eligible"], report
        assert report["counts"]["review"] == report["counts"]["total"] == 1
        finding, = report["files"]
        assert finding["path"] == source.name and finding["sha256"] == hashlib.sha256(jpeg).hexdigest()
        assert finding["rule"] == finding["images"][0]["rule"] == rule

        def approve(payload, *, credential=token):
            return send(path + "/approve", json.dumps(payload).encode(), "application/json", token=credential)

        decision = {"revision": report["revision"], "reason": "Reviewed the synthetic cover image.", "confirm": True}
        assert approve(decision, credential=None)[0] == 403
        assert approve(decision, credential="incorrect")[0] == 403
        assert approve({**decision, "confirm": False})[0] == 422
        assert approve({**decision, "reason": ""})[0] == 422
        assert approve({**decision, "revision": "stale"})[0] == 409
        assert not final.exists() and coordinator.guard.is_paused(live())
        body = json.dumps({"revision": report["revision"]}).encode()
        assert send(path + "/rescan", body)[0] == 403
        assert send(path + "/rescan", body, token=token)[0] == 200
        with SessionLocal() as db:
            assert db.get(Job, job_id).state == "scan_pending"
            claim, = coordinator.claim_jobs(db, "jpeg-rescan")
        coordinator.run_claim(claim, threading.Event())
        assert scans.call_count == 4
        status, updated = send(path, method="GET", token=token)
        assert status == 200 and updated["eligible"] and updated["revision"] != report["revision"]
        assert approve(decision)[0] == 409, "A repeat warning must have its own approval"
        decision["revision"] = updated["revision"]
        status, response = approve(decision)
        assert status == 200, response
        assert approve(decision)[0] == 409, "A decision must be consumed only once"
        assert source.exists() and not final.exists() and coordinator.guard.is_paused(live())

        with SessionLocal() as db:
            def promoted():
                service.process_scan_actions(db)
                job = db.get(Job, job_id, populate_existing=True)
                assert job.state in {"promoting", "done"} and not job.last_error, job.last_error
                return job.state == "done"

            wait_for(promoted, "approved JPEG promotion")
            assert db.get(ScanRun, job_id).verdict == "approved"
            assert db.query(ScanFile).filter_by(job_id=job_id).one().status == "review"
        wait_for(lambda: not coordinator.guard.is_paused(live()), "seeding after verified move")
        assert Path(live().content_path) == final and final.read_bytes() == jpeg and not source.exists()
        status, report = send(path, method="GET", token=token)
        assert status == 200 and not report["eligible"] and report["state"] == "done"
        assert [entry["action"] for entry in report["history"]] == ["required", "rescan", "required", "approved"]
        assert report["history"][-1]["reason"] == decision["reason"]
    print("PASS JPEG review: synthetic ClamD replies, real image checks, HTTP authorization, "
          "confirmation, stale/replay rejection, audited approval and real qBittorrent pause/move/resume")


def main():
    assert os.getuid() != 0
    with tempfile.TemporaryDirectory(prefix="ti-upload-integration-") as temporary:
        root = Path(temporary)
        # Configure the shared database before importing the app. The HTTP
        # decision thread and the scanner both open their own sessions.
        os.environ.update(TI_DATA_DIR=str(root / "app-data"), TI_EVENT_DIR=str(root / "events"),
                          TI_LOCAL_STAGING_ROOT=str(root / "staging"), TI_LOCAL_FREE_SPACE_BUFFER_GIB="0",
                          TI_FINAL_PARENT_PREFIXES=str(root / "library"))
        (root / "app-data").mkdir()
        (root / "library").mkdir()
        from app.admin import Controller
        from app.db import Base, engine
        from app.metainfo import parse_torrent
        from app.models import Job
        from app.qbt import QbtService
        from test_torrent_files import multipart, torrent, v1_info, v2_info
        # Tests are offline. Disabling loopback authentication is confined to
        # this disposable profile and must never be used in a deployment.
        config = root / "qBittorrent" / "config"
        config.mkdir(parents=True)
        (config / "qBittorrent.conf").write_text(
            "[LegalNotice]\nAccepted=true\n[Preferences]\nWebUI\\LocalHostAuth=false\nWebUI\\Address=127.0.0.1\n"
            "WebUI\\HostHeaderValidation=false\nConnection\\UPnP=false\n")
        process = subprocess.Popen(["qbittorrent-nox", f"--profile={root}", "--webui-port=18082"],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        server, thread = None, None
        try:
            client = qbittorrentapi.Client(host="http://127.0.0.1:18082", REQUESTS_ARGS={"timeout": 5})
            for _ in range(100):
                try:
                    version = client.app_version()
                    break
                except qbittorrentapi.APIError:
                    assert process.poll() is None, process.stdout.read().decode()
                    time.sleep(0.1)
            else:
                raise AssertionError("qBittorrent did not start")

            import app.main as application
            Base.metadata.create_all(engine)
            (root / "staging").mkdir()
            application.controller = Controller(application.settings, fresh=False)
            application.service.qbt = QbtService.__new__(QbtService)
            application.service.qbt._with_client = lambda operation: operation(client)
            application.service.scan_coordinator.qbt = application.service.qbt
            server = uvicorn.Server(uvicorn.Config(application.app, host="127.0.0.1", port=18083,
                                                    lifespan="off", log_level="warning"))
            thread = threading.Thread(target=server.run)
            thread.start()
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.1)
            assert server.started

            def send(path, data=None, content_type="application/json", *, method="POST", token=None):
                headers = {"Content-Type": content_type}
                if token is not None:
                    headers["X-TI-Admin-Token"] = token
                request = urllib.request.Request("http://127.0.0.1:18083" + path, data=data,
                                                 headers=headers, method=method)
                try:
                    with urllib.request.urlopen(request, timeout=30) as response:
                        return response.status, json.load(response)
                except urllib.error.HTTPError as exc:
                    return exc.code, json.load(exc)

            for number, info in enumerate((v1_info(), v2_info(), {**v1_info(), **v2_info()})):
                info[b"name"] = f"example-{number}.txt".encode()
                if b"file tree" in info:
                    info[b"file tree"] = {info[b"name"]: info[b"file tree"][b"example.txt"]}
                data = torrent(info)
                settings = {"final_parent": "/downloads/Shows", "final_category": "Shows",
                            "staging_preference": "local", "custom_tags": ["Review"]}
                body = multipart([("settings", None, json.dumps(settings).encode()), ("file", "example.torrent", data)])
                status, result = send("/jobs/torrent", body, "multipart/form-data; boundary=test-boundary")
                assert status == 200, (number, result)
                identifier = result["id"]
                assert "torrent_file_data" not in result
                with Session(engine) as db:
                    job = db.get(Job, identifier)
                    assert job.torrent_file_data == data
                    # qB accepts uploads asynchronously. With the worker disabled
                    # above, exercise its existing hash-resolution retry here.
                    deadline = time.monotonic() + 10
                    while not job.qbt_hash and job.state == "waiting_for_qbt_hash" and time.monotonic() < deadline:
                        time.sleep(0.1)
                        application.service._resolve_hash_for_job(db, job)
                    assert job.qbt_hash, (number, "hash resolution failed", job.state, job.last_error)
                    matches = client.torrents_info(torrent_hashes=job.qbt_hash)
                    assert len(matches) == 1
                    assert matches[0].save_path.rstrip("/") == str(root / "staging")
                    assert {"torrent_intake", job.unique_tag, "Review"} <= set(matches[0].tags.split(", "))
                    trackers = client.torrents_trackers(job.qbt_hash)
                    assert any("private-passkey" in tracker.url for tracker in trackers)
                    torrent_hash, category, tags = job.qbt_hash, matches[0].category, matches[0].tags
                    staging, nas_choice = job.staging_root_actual, job.nas_staging_path
                edited_parent = f"/downloads/EditedShows-{number}"
                edit = {"final_parent": edited_parent, "expected_final_parent": settings["final_parent"]}
                status, updated = send(f"/jobs/{identifier}/final-destination", json.dumps(edit).encode(),
                                       "application/json", method="PATCH")
                assert status == 200, updated
                assert updated["final_parent"] == edited_parent
                assert updated["can_edit_final_destination"] is True
                with Session(engine) as db:
                    job = db.get(Job, identifier)
                    assert job.final_parent == edited_parent and job.final_category == "Shows"
                    assert (job.staging_root_actual, job.nas_staging_path) == (staging, nas_choice)
                live = client.torrents_info(torrent_hashes=torrent_hash)[0]
                assert live.save_path.rstrip("/") == staging, "Editing the final destination must not move the download"
                assert (live.category, live.tags) == (category, tags)
                status, _ = send(f"/jobs/{identifier}/final-destination", json.dumps(edit).encode(),
                                 "application/json", method="PATCH")
                assert status == 409, "A stale open editor must not overwrite another saved destination"
                status, _ = send(f"/jobs/{identifier}/final-destination", json.dumps({
                    "final_parent": "/app/data", "expected_final_parent": edited_parent,
                }).encode(), "application/json", method="PATCH")
                assert status in {409, 422}, "Operational paths must never become final destinations"
                duplicate_status, _ = send("/jobs/torrent", body, "multipart/form-data; boundary=test-boundary")
                assert duplicate_status == 409
                if b"pieces" in info:
                    status, _ = send("/jobs", json.dumps({**settings, "magnet_uri": parse_torrent(data).magnet_uri}).encode(), "application/json")
                    assert status == 409, "upload/magnet duplicates must not create a second job"
            with Session(engine) as db:
                assert db.query(Job).count() == 3
            print(f"PASS real qBittorrent {version}: v1/v2/hybrid multipart uploads, original bytes, tracker preservation, staging/tags, hash resolution, file/magnet duplicates, persisted final-destination HTTP edits without moving downloads, stale-editor rejection")
            check_jpeg_review(application, client, root, send)
        finally:
            if server:
                server.should_exit = True
            if thread:
                thread.join(timeout=15)
                assert not thread.is_alive(), "HTTP test server failed to stop"
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            process.stdout.close()
            engine.dispose()


if __name__ == "__main__":
    main()
