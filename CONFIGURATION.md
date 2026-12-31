# Torrent Intake configuration reference

There are two separate kinds of configuration:

- **Docker deployment:** where containers, disks, sockets and networks exist.
  These must be configured before uploading a backup.
- **Application settings:** how Intake manages and scans torrents. These live in
  `/app/data/settings.json` and are included in encrypted backups.

With the standard container paths, **no application environment override is
required**, including when restoring a backup. Fresh installations start paused
so you can configure or restore them first. A working ClamD sidecar is still
required by the example stack's `depends_on` before the application starts.

Before upgrading, [finish promotions and hooks and back up
Intake](README.md#upgrading-existing-installations). Staged files without
clean SHA-256 checkpoints require rescanning. An already moved torrent or
queued hook lacking that evidence requires review.

Restrict access to trusted operators or use an authenticated reverse proxy.
The admin token protects `/admin/` only. Ordinary job and scanner routes can
expose paths and errors or change jobs without that token. Job responses omit
magnet URIs and captured hook output. Unlock administration to read output
through `GET /admin/jobs/{id}/output`.

## Deployment variables

Magnet links and `.torrent` uploads share these same settings and mounts. Original
uploaded metadata is kept in the jobs database under `/app/data`, including in
encrypted backups. No upload directory or new environment variables are required.
The UI accepts up to 50 combined items, with a 32 MiB limit per metadata file
(not downloaded content); see [Adding magnets and .torrent files](README.md#adding-magnets-and-torrent-files).

These names are substitutions in [the stack example](portainer-stack.example.yml),
not UI settings. You can use literal values in YAML instead. A Portainer variable
does nothing unless the YAML refers to it. Defaults below are the YAML fallbacks;
the supplied `.env.example` explicitly selects UID/GID `3000:3000`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITHUB_OWNER` | `outlain` | GHCR owner of the two published images. |
| `IMAGE_TAG` | `latest` | Image release/tag; record the working version for recovery. |
| `INTAKE_UID`, `INTAKE_GID` | `10001`, `10001` | Numeric owners for both processes. Set **both to 3000** for the current deployment and retain matching host permissions. |
| `TI_UI_PUBLISH_IP` | `127.0.0.1` | Host interface for the UI. Localhost requires a tunnel/proxy for remote access; a host LAN address permits access through that interface. |
| `TI_UI_HOST_PORT` | `8095` | Browser-facing host port; the app still listens on container port `8000`. |
| `MEDIA_NETWORK` | `shared_media_net` | Existing external Docker network that can reach qBittorrent's API endpoint. VLAN/VPN routing is managed outside Intake. |
| `TI_DATA_HOST_DIR` | `/opt/docker/torrent-intake/data` | Local SSD/M.2 directory for SQLite, settings, token, restore work and temporary archive inspection copies. |
| `TI_ARCHIVE_SCRATCH_HOST_DIR` | no default | Optional existing local/NAS scratch folder; uncomment its `/archive-scratch:rw` bind mount on Intake only, then set the application scratch directory to `/archive-scratch`. |
| `TI_LOCAL_STAGING_HOST_DIR` | `/mnt/bulk/docker/torrent-intake/staging` | Local unfinished/intake torrent content. |
| `TI_MEDIA_HOST_DIR` | `/mnt/media` | Intentional broad media mount, including NAS staging. |
| `TI_HOOKS_HOST_DIR` | `/opt/docker/torrent-intake/hooks` | Optional existing operator-owned directory; uncomment its read-only `/hooks` mount for a post-promotion script. |
| `TI_COPY_TARGET_HOST_DIR` | no default | Optional **already mounted** copy target; uncomment its dedicated `/copy-target:rw` mount only on Intake. Built-in copying is configured in the UI, not through script environment variables. |
| `TI_EVENTS_HOST_DIR` | `/opt/docker/clamav-shared/events/torrent-intake` | Durable event spool read by the central notifier. |
| `TI_QUARANTINE_HOST_DIR` | `/opt/docker/clamav-shared/quarantine/torrent-intake` | Used for the optional `quarantine` infection action. |
| `TI_CLAMD_SOCKET_HOST_DIR` | `/opt/docker/clamav-shared/sockets/torrent-intake` | Private directory mounted into **both** app and sidecar. |
| `CLAMAV_DEFS_HOST_DIR` | `/opt/docker/clamav-shared/defs` | Same shared definitions directory used by the sole updater. Sidecar mounts it read-only. |
| `DEFINITIONS_MAX_AGE_SECONDS` | `172800` | Sidecar startup/health-check maximum definition age (48 hours). |
| `CLAMD_MAX_SCAN_SIZE_MIB` | `2000` | Sidecar cumulative parser/expanded-data budget; explicit opt-in up to `4000`. Not the raw-file size boundary. |

`DEFINITIONS_WAIT_TIMEOUT=1800` is set directly on the sidecar in the example:
it waits up to 30 minutes for readable, fresh definitions at startup.
`DEFINITIONS_DIR` and `CLAMD_SOCKET` were removed from the example because their
health-check defaults already match the image's fixed `DatabaseDirectory` and
`LocalSocket`. Leaving the old mappings at `/var/lib/clamav` and
`/run/clamav/clamd.sock` is harmless. Changing those environment values alone does
**not** change the daemon's configured paths; keep the standard container paths.

Image, network, bind mounts, `user`, port publishing, CPU/RAM/PID limits, tmpfs,
capabilities, restart policy and Docker log rotation remain in YAML. None can be
restored or provisioned by uploading the application backup. The app has no
Docker socket. Keep your actual YAML and Portainer variable values separately
in your deployment backup. The settings UI does not require pasted YAML. Any
legacy `deployment-notes.txt` is still preserved in encrypted backups/restores.

### Mounts that must exist

| App/sidecar destination | Required relationship |
| --- | --- |
| App `/app/data:rw` | Local persistent SSD, writable by the application UID. No sharing with qBittorrent. |
| App `/staging-local:rw` | qBittorrent must see the **same actual data at `/staging-local`**. |
| App `/downloads:rw` | qBittorrent must see the **same media/NAS data at `/downloads`**, including `/downloads/torrent-intake/staging`. |
| App `/events:rw` | The notifier's parent `/events` mount must include this producer directory. No private settings or backups belong here. |
| Both `/run/clamav:rw` | Exact same private socket directory and compatible ownership; no other media scanner shares this socket. |
| Sidecar `/var/lib/clamav:ro` | Updater's shared definitions; do not add a second FreshClam writer. |
| App `/quarantine:rw` | Needed for `infected_action=quarantine`; qBittorrent then needs the same actual directory at `/quarantine` too. Not needed for `hold` or `delete`. |
| App `/hooks:ro` (optional) | Trusted host scripts, readable/executable by the app UID/GID; never writable through this mount. No qBittorrent or ClamD mount needed. |
| App `/copy-target:rw` (optional) | Built-in copy destination must be at/below this dedicated mount, writable by the app UID/GID. Its selected directory needs a pre-provisioned `.intake-copy-mount` regular-file marker. No qBittorrent/ClamD mount needed. |
| Both `/tmp` tmpfs | Writable scratch for read-only-root containers; preserve sufficient bounded space for each service. |

The example includes the optional quarantine mount for convenience. It can be
removed when the restored policy is `hold` or `delete`. Resume requires the
application's operational/local staging directories. An unavailable NAS is shown
as a warning so unrelated jobs can run; jobs needing that NAS remain waiting.
Neither downloaded content nor qBittorrent's own state is in the Intake backup.

## Application settings

Priority: explicit container environment → legacy **in-container** `.env` →
`settings.json` → built-in default. Effective environment overrides are saved
locally on startup, so removing the mapping later retains the value. Blank is
an explicit value, not a request to use the saved value. The host Compose `.env`
is not automatically mounted into the application.

Use lower-case field names without `TI_` in the file: `TI_LOCAL_MAX_GIB` becomes
`"local_max_gib": 200`. Settings & Help shows active values, defaults, descriptions
and override sources, grouped into Connection, Downloads/storage, Scanning,
General, Backup/restore and Deployment sections. The legacy no-op `TI_APP_NAME`
is accepted in existing files but omitted from the editor.

Unlock with the local admin token, edit individual fields, then **Review changes**.
Nothing is saved during editing or review. **Pause and save** requests a whole-
controller pause and waits for workers to drain before saving atomically. If the
wait expires, edits stay unsaved and Intake stays paused; retry once drained.
Restart `torrent-intake` in Portainer, reopen the page, unlock and choose
**Verify & resume**. Saved-but-not-applied values are labeled separately from
active values. A stale draft from another session is rejected instead of
silently overwriting newer settings.

Scanner limits, definition ages and other advanced fields require both the
Scanning section's warning unlock and confirmation at review. Destructive
infection actions, filesystem/database boundaries, executable paths, ownership
tags, TLS policy and scanner implementation/policy identifiers remain
deployment-only, except the named NAS registry, which has its own protected
editor. Change deployment-only fields offline in the file or by explicit environment
override, not through this UI. An environment-controlled field explains which
`TI_*` mapping to **remove entirely** and redeploy before editing locally.

Secret fields are blank replacement inputs: leave blank to retain the saved
secret. Optional fields have an explicit clear checkbox. Connection testing
uses the unsaved connection fields in a separate short-lived session; it only
authenticates and reads the API version, never changes torrents or saves settings.
The test has a short fixed request timeout, independent of the normal worker's
request timeout. **Check setup** tests active qBittorrent/ClamD settings and
directory permissions. An optional NAS mount marker adds a presence check, but
neither a writable directory nor a sentinel proves that the intended export is mounted.

`TI_DATA_DIR`, if changed, must be provided in the container environment because
it locates the settings file itself.

The tables below show built-in defaults, not overrides from your deployment.

### Application and connection

| Variable | Default | Purpose |
| --- | --- | --- |
| `TI_DATA_DIR` | `/app/data` | Bootstrap container data directory. Omit for the standard mount; not the host pathname. |
| `TI_DATABASE_URL` | SQLite file in `TI_DATA_DIR` named `torrent_intake.db` | Jobs/checkpoints database. Portable restore requires local file-based SQLite within the data directory. |
| `TI_DEBUG` | `false` | Verbose application logging; normally leave off. |
| `TI_UI_TITLE` | `Torrent Intake` | Page heading. |
| `TI_APP_NAME` | `torrent-intake` | **Legacy no-op**, accepted to avoid breaking older saved files. Not UI-editable; use `TI_UI_TITLE` for the heading. |
| `TI_QBT_HOST` | `http://qbittorrent:8080` | API address reachable from Intake's Docker network. Keep your working endpoint; there is no Gluetun requirement. |
| `TI_QBT_USERNAME`, `TI_QBT_PASSWORD` | `admin`, placeholder | qBittorrent credentials; must be set correctly or restored before resuming. |
| `TI_QBT_VERIFY_CERTIFICATE` | `false` | Validate the server certificate for HTTPS. Separate from the connection URL. |
| `TI_QBT_REQUEST_TIMEOUT_SECONDS` | `20` | Time bound on a qBittorrent API request. |
| `TI_QBT_WEB_URL` | unset | Browser-facing qBittorrent link; may differ from the internal API address. |
| `TI_INTAKE_CATEGORY` | `intake` | qBittorrent category while downloading/intaking. |
| `TI_MANAGED_TAG` | `torrent_intake` | Required ownership tag, not an ordinary descriptive/custom tag. |
| `TI_AUTO_CREATE_FINAL_CATEGORY` | `true` | Allow creation of a requested final qBittorrent category. |
| `TI_COMPLETION_EVENT_TOKEN` | unset | Optional authenticated completion callback. Polling works without it. Update the callback target when moving hosts. |

### Storage and torrent placement

| Variable | Default | Purpose |
| --- | --- | --- |
| `TI_LOCAL_STAGING_ROOT` | `/staging-local` | Container-visible local intake boundary. |
| `TI_NAS_STAGING_ROOT` | `/downloads/torrent-intake/staging` | Legacy temporary NAS intake boundary; used only when `nas_staging_locations` is empty. Not a final library destination. |
| `TI_NAS_STAGING_LOCATIONS` | `[]` | JSON list of named NAS staging records: `id`, `label`, absolute `path`, optional absolute `mount_marker`. No host-mount operations are performed. |
| `TI_DEFAULT_NAS_STAGING_ID` | unset | ID of the default named NAS staging location; required with multiple records, while a single record is implicitly the default. Any explicit ID must exist in the list. |
| `TI_FINAL_PARENT_PREFIX` | `/downloads` | Primary allowed final media root. |
| `TI_FINAL_PARENT_PREFIXES` | unset | Optional additional allowed roots, comma-separated; does not replace the primary root. |
| `TI_LOCAL_OVERFLOW_POLICY` | `queue` | Wait for aggregate local capacity (`queue`) or switch eligible work to NAS staging (`nas`). |
| `TI_LOCAL_MAX_GIB` | `200` | Per-torrent local-size ceiling; larger torrents use NAS staging. Not the scan limit. |
| `TI_LOCAL_FREE_SPACE_BUFFER_GIB` | `5` | Reserve space in addition to outstanding-download capacity accounting. |
| `TI_POLLING_INTERVAL_SECONDS` | `300` | Background management/reconciliation interval. Separate from scan scheduling. |
| `TI_COMPLETION_GRACE_SECONDS` | `15` | Delay after the first matching completion callback. Duplicate callbacks do not restart the wait. The scan scheduler rechecks qBittorrent after it expires. |

Choose named locations in **Settings & Help → Downloads/storage**. These protected
path changes use the editor's warning/review and pause/save/restart workflow. In
New Intake or bulk review, a per-job NAS choice selects the location used for NAS
staging. A locally staged job pins the current default for a later NAS fallback.
Neither changes the job's final destination. The chosen ID/path/marker are pinned to that job; changing
the registry or default affects new work, not paths already assigned to jobs.
Existing jobs retain their saved staging paths after an upgrade.

Example fields within the `settings` object in `/app/data/settings.json`:

```json
{
  "nas_staging_locations": [
    {"id": "nas-primary", "label": "Primary NAS", "path": "/downloads/torrent-intake/staging", "mount_marker": "/downloads/.intake-nas-mounted"},
    {"id": "nas-secondary", "label": "Secondary NAS", "path": "/downloads-secondary/torrent-intake/staging", "mount_marker": "/downloads-secondary/.intake-nas-mounted"}
  ],
  "default_nas_staging_id": "nas-primary"
}
```

qBittorrent and Intake must see each staging location at the **same container
path** and backed by the same host data. Provision staging directories and optional
regular-file markers on the intended mounted exports first; Intake does not
create the marker. Missing paths/markers fail closed rather than silently selecting
another NAS. Keep the marker out of the underlying unmounted host directory.
The list and default, including effective environment overrides, are saved in
`settings.json` and encrypted backups. A restore does not recreate host mounts.
With an empty list, old `TI_NAS_STAGING_ROOT` deployments continue unchanged.
For infected deletion verification, an unmarked NAS must match the device
recorded for the infected file. An unavailable mount or missing device evidence
keeps deletion pending. Provision a marker on each NAS for new jobs.

### Optional post-promotion actions

| Variable | Default | Purpose |
| --- | --- | --- |
| `TI_POST_PROMOTION_COPY_ENABLED` | `false` | Built-in copy after a new verified promotion, including an approved JPEG exception. Editable after the UI's advanced unlock. Existing done jobs are not replayed automatically. |
| `TI_POST_PROMOTION_COPY_RULES` | `[]` | Up to 32 `{source, destination, enabled}` rules. Match final parent by path boundary; longest enabled source wins. No match means no copy. Advanced UI editable. |
| `TI_POST_PROMOTION_COPY_DESTINATION` | unset | Legacy compatibility value, ignored for new jobs. Previously queued copies retain their pinned destination and legacy layout. |
| `TI_POST_PROMOTION_ENABLED` | `false` | Alternative custom-script action. Cannot be enabled together with built-in copying. |
| `TI_POST_PROMOTION_SCRIPT` | unset | Deployment-only absolute executable path under read-only `/hooks`, for example `/hooks/after-promotion-copy.py`. No shell command or arbitrary UI command field. |
| `TI_POST_PROMOTION_DELAY_SECONDS` | `5` | Wait after promotion before copy/script readiness checks. Not a substitute for verifying movement finished. |
| `TI_POST_PROMOTION_TIMEOUT_SECONDS` | `7200` | Whole copy/script attempt deadline in seconds; process and normal process-group children are stopped on timeout. Increase deliberately for slow or large copies. |

For ordinary copying, mount destination storage at/below `/copy-target` and use
**Settings & Help → Downloads and storage** to add paired source/destination rules
and enable **Copy after successful promotion**.
Review, pause/save, restart in Portainer, then verify/resume. Do not add explicit
`TI_POST_PROMOTION_COPY_*` environment overrides unless you intentionally want
deployment-managed, UI-locked values. `/hooks` and `TI_POST_PROMOTION_SCRIPT` are
unnecessary for built-in copying.

Example local settings (no environment variable is needed when using the UI):

```json
{
  "post_promotion_copy_enabled": true,
  "post_promotion_copy_rules": [
    {"source": "/downloads/movies", "destination": "/copy-target/movies", "enabled": true},
    {"source": "/downloads/music", "destination": "/copy-target/music", "enabled": true}
  ]
}
```

Each source must be within the configured allowed final roots, outside staging
and operational paths. Each destination must be at/below `/copy-target`, already
exist and contain a readable regular `.intake-copy-mount` marker. Duplicate source
roots and source/destination overlap are rejected. Case-sensitive matching is by
whole directory components, not text prefix. Disabled rules are ignored; the most
specific enabled match wins. No rule means no copy, including when upgrading an
old single-destination configuration; add explicit rules to enable new copies.

The relative path below the source root is preserved without an `intake-job-*`
wrapper. `/downloads/movies/Action/Film/` becomes `/copy-target/movies/Action/Film/`.
Only that promoted torrent is copied, not siblings or the entire category. This
is not ongoing synchronization: later edits/deletions and historical jobs are not
mirrored. Existing target torrent files/folders are not merged or overwritten.
Queued jobs keep their source root, destination root and relative target even
when rules are changed. Legacy queued copies keep their old wrapper layout.

Private action records live in `.intake-copy-state` under each destination root,
outside the payload. Partial directories can be visible during copying; rely on
the job's copy success/private completion record before consuming them. Single
files are privately staged and published with a no-overwrite hard link. No
`renameat2` support is required. Failed/partial content is retained for inspection.
Copying requires additional disk space and I/O, and is not dataset replication.
Copy rules, pinned paths and status are backed up; copied media, destination-side
records, mounts, markers and permissions are not.

For the advanced custom-script alternative, the script receives an argument list,
without a shell:
`--source <actual-promoted-file-or-folder> --torrent-hash <hash>
--torrent-name=<name> --job-id <id>`. It runs as Intake's configured non-root
UID/GID (`3000:3000` in the supplied `.env.example`), with the container's existing
read-only root, dropped capabilities and limited mounts. A hook is trusted local
code with the app's filesystem access, not a security sandbox for untrusted scripts.
Scripts must stay in the foreground: deliberately detached/daemonized children
are outside the runner's process-group cleanup.

Action settings and status are durable in the existing settings file/database and
their encrypted backups. The **script file, its constants, destination payloads,
mounts and host permissions are not included**: back them up separately. Explicit
environment overrides still win and are persisted like other application settings.
Restoring an enabled setting does not install or recreate `/hooks`.

Failures/timeouts do not undo or repeat scanning, promotion or qBittorrent
management; the main job remains done and the separate action status shows the error.
Restarting during a running attempt marks it interrupted, because its external
effects are unknown. Review its output/destination before an explicit hook retry;
Intake does not automatically replay interrupted or failed attempts. **Retry copy**
and **Retry script** require unlocked administration and a paused, drained
controller. A retry queues the attempt for execution after resuming. The
worker checks the promoted source against the scan manifest before launching
either action. A changed identity can trigger an extra full read for SHA-256
verification. **Clear Completed** preserves failed and interrupted actions.
See [copy setup and recovery](README.md#optional-post-promotion-copy) and
[the recommended TrueNAS/VM category layout](docs/STORAGE_LAYOUT.md).

### Scanner and media policy

| Variable | Default | Purpose |
| --- | --- | --- |
| `TI_SCANNER_BACKEND` | `clamd` | Compatibility selector: only `clamd` is accepted. No need to set it. |
| `TI_CLAMD_SOCKET_PATH` | `/run/clamav/clamd.sock` | Application socket address; must match the sidecar. |
| `TI_SCANNER_POLICY_VERSION` | `clamav-policy-v5-media-attachments` | Checkpoint policy identity; changing it invalidates incompatible clean checkpoints. |
| `TI_SCANNER_MAX_FILE_MIB` | `2000` | Raw-size boundary for native streams (maximum 2000), not a whole-torrent limit. |
| `TI_SCANNER_HEALTH_CACHE_SECONDS` | `15` | Reuse a successful ClamD health result briefly. |
| `TI_SCANNER_CONNECT_TIMEOUT_SECONDS` | `5` | Private socket connection deadline. |
| `TI_SCANNER_SCAN_TIMEOUT_SECONDS` | `1200` | Native per-file/request deadline, not a whole-torrent deadline. |
| `TI_SCANNER_DEFINITIONS_WARN_HOURS` | `36` | Warn when the daemon-reported definition timestamp is old. |
| `TI_SCANNER_DEFINITIONS_STALE_HOURS` | `72` | Application fail-closed age. Explicit older-stack overrides such as 48 still win. |
| `TI_LARGE_MEDIA_ENABLED` | `true` | Enable validated large-video/raw-TrueHD routing; not arbitrary large-file acceptance. |
| `TI_LARGE_MEDIA_MAX_FILE_GIB` | `100` | Ceiling for one large media file, not the entire torrent. |
| `TI_LARGE_MEDIA_CHUNK_MIB` | `512` | Initial size of each independently scanned overlapping byte window. |
| `TI_LARGE_MEDIA_MIN_CHUNK_MIB` | `64` | Smallest subdivision after a raw file/stream size limit; parser/expansion failures are not bypassed. |
| `TI_LARGE_MEDIA_OVERLAP_KIB` | `1024` | Repeated edge bytes between windows. |
| `TI_LARGE_MEDIA_PROBE_TIMEOUT_SECONDS` | `120` | Deadline for each media validation/extraction helper invocation. |
| `TI_LARGE_MEDIA_SCAN_TIMEOUT_SECONDS` | `172800` | Total deadline for one large media file (two days), not the torrent's lifetime. |
| `TI_FFPROBE_BINARY` | `/usr/bin/ffprobe` | Image-provided media inspector; normally leave unchanged. |
| `TI_FFMPEG_BINARY` | `/usr/bin/ffmpeg` | Image-provided bounded attachment extractor; normally leave unchanged. |
| `TI_MEDIA_ATTACHMENT_MAX_MIB` | `16` | Per-object extraction budget (attachments, cover art, validated MP4 chapter-text tracks), hard maximum 64. |
| `TI_MEDIA_ATTACHMENT_TOTAL_MIB` | `64` | Combined extracted-object budget in one media file, hard maximum 256. Unknown-size cover art/chapter tracks reserve the full per-object allowance. |
| `TI_ARCHIVE_ENABLED` | `true` | Inspect oversized RAR4/RAR5/ZIP archives and eligible native size-limit failures using temporary copies; originals and torrent structure are preserved. |
| `TI_ARCHIVE_SCRATCH_DIR` | unset (use `TI_DATA_DIR`) | Existing absolute container directory on local/NAS storage. Intake manages only its private `archive-scan` child. Editable under advanced Scanning settings. Missing custom storage never falls back to the data disk. A Docker bind mount must be provisioned separately. |
| `TI_ARCHIVE_SCRATCH_MOUNT_MARKER` | unset | Optional existing readable regular marker file inside the custom scratch directory, e.g. `/archive-scratch/.intake-scratch-mount`. Intake never creates this file; missing markers hold archive scans. |
| `TI_ARCHIVE_MAX_FILE_GIB` | `100` | Maximum source archive size, from 1 through 1024 GiB. |
| `TI_ARCHIVE_MAX_EXPANDED_GIB` | `20` | Cumulative extraction budget per archive, including nested archive copies; 1–1024 GiB. Scratch uses `archive-scan` on the configured scratch storage, not `/tmp` or the torrent directory. |
| `TI_ARCHIVE_MAX_FILES` | `10000` | Maximum entries across the archive and its nested RAR/ZIP archives, including directories; 1–100000. |
| `TI_ARCHIVE_MAX_DEPTH` | `4` | Maximum nesting levels, counting the outer archive as level one; 1–8. |
| `TI_ARCHIVE_SCAN_TIMEOUT_SECONDS` | `7200` | Total extraction and member-scan deadline; 1–172800 seconds. |
| `TI_ARCHIVE_FREE_SPACE_BUFFER_GIB` | `1` | Free-space reserve on the selected scratch filesystem during extraction; 1–1024 GiB. Each concurrent archive job has its own extraction budget. |

App definition-age checks use the loaded daemon's reported timestamp. Sidecar
startup/health checks inspect database files on disk. They are independent checks,
not interchangeable settings; the default ages differ, and an explicit 48-hour
application policy is preserved during migration.

ClamAV review holds appear in **Activity / Error** without a debug setting.
See [diagnosing a review hold](README.md#diagnosing-a-clamav-review-hold)
for the file, attachment, archive member and media window fields.

### JPEG review limits

[Manual JPEG review](README.md#manual-jpeg-review) uses the existing local
administrator token. It requires no new environment variables, mounts or
sidecar settings. Keep Intake running and the completed torrent paused in
staging. To get a report for an older **Failed** job, select it and use
**Retry Failed Selected**. For an existing **Review required** job, choose
**Review → Rescan job** to repeat the entire scan.

The Python image includes Pillow and pikepdf. A short-lived helper checks
the JPEG data and supported PDF structures. Intake sends the original JPEG
bytes to ClamD. The following limits are fixed. Shorter scan deadlines and
stricter media, archive or native stream limits still apply.

| Check | Maximum |
| --- | --- |
| Native JPEG investigation or individual document inspection | 240 seconds within the enclosing scan deadline |
| PDF input | 512 MiB, 2,048 pages, 50,000 objects |
| JPEG data in one document | 2,048 images, 256 MiB and 2 billion pixels in total |
| One JPEG, including a standalone file | 16 MiB and 32 million pixels |
| PDF page references to images | 32,768 |
| Linux helper address space | 512 MiB |

Only supported PDF image objects with a single `DCTDecode` filter and
verified page references qualify. Encryption, scripts, actions, external
links, embedded files, interactive forms, inline images, unsupported filters
and additional PDF parser or decoder warnings block approval. For example,
a PDF with `SpuriousBytesBeforeSegment` may trigger an independent decoding
warning. The report can identify the page and image while still showing
**Incomplete**. Exceeded limits, failure to reproduce the same warning
on an isolated JPEG and malware detections all prevent approval.

Intake stores reports, decisions and reasons with the job in SQLite and
encrypted backups. Review events use the existing `TI_EVENT_DIR`. Keep
diagnostics and the data volume private.

### Scheduling, retries and actions

| Variable | Default | Purpose |
| --- | --- | --- |
| `TI_PER_JOB_SCAN_WORKERS` | `1` | Parallel large-file windows within one torrent. Set `4` to opt into four workers. |
| `TI_CLAMD_MAX_INFLIGHT_REQUESTS` | `4` | Global concurrent ClamD requests across all torrents, up to four and subject to the fixed 3 GiB byte budget. |
| `TI_MAX_CONCURRENT_SCANS` | `2` | Default torrent scan slots for a new queue or when a temporary boost ends. |
| `TI_MAX_SCAN_SLOTS` | `4` | Hard ceiling for live scan-slot controls. |
| `TI_MAX_CONCURRENT_LARGE_SCANS` | `1` | Concurrent torrents at or above the large-job threshold. |
| `TI_LARGE_SCAN_GIB` | `2` | Threshold for the previous rule; not the largest accepted torrent size. |
| `TI_SCAN_SCHEDULER_INTERVAL_SECONDS` | `3` | Interval for claiming scans, checking due callbacks and revisiting late local download metadata. |
| `TI_SCAN_LEASE_SECONDS` | `90` | Scan ownership lease; effective minimum is also three heartbeats and 30 seconds. |
| `TI_SCAN_HEARTBEAT_SECONDS` | `10` | Refresh cadence for active scan ownership/progress. |
| `TI_SCAN_RETRY_BASE_SECONDS` | `30` | Starting delay for retryable scan failures. |
| `TI_SCAN_MAX_FAILURES` | `3` | Consecutive scan failure threshold requiring an operator retry. |
| `TI_SCAN_YIELD_AFTER_FILES` | `10` | Checkpointed files per turn before yielding to other jobs. |
| `TI_PAUSE_CONFIRMATION_TIMEOUT_SECONDS` | `30` | Wait for qBittorrent to confirm pause before safety-sensitive operations. |
| `TI_INFECTED_ACTION` | `hold` | `hold`, `quarantine` or explicit `delete` after verified infection. Never editable in the UI. |
| `TI_QUARANTINE_ROOT` | `/quarantine` | Infection destination used only for `quarantine`. |
| `TI_EVENT_DIR` | `/events` | Persistent structured-event spool; central notifier handles Telegram. |

Intake caps the total bytes reserved for concurrent ClamD streams at **3 GiB**.
Keep the sidecar's `4 GiB` temporary filesystem for parser headroom. Two
`2000 MiB` requests will take turns even when scan slots are available.

The scan retry settings do not control post-scan actions. Promotion and
infection action errors retry after 30 seconds with exponential backoff up
to 30 minutes. Pending threat notifications retry after 30 seconds. Check
`TI_EVENT_DIR` for free space and permissions if delivery stalls.

Saved runtime slot/maintenance requests live in SQLite, not settings.json; a
restart does not simply discard those requests. Job-level paths, categories and
custom tags also belong to their database records, not the global settings file.

## Token and backup limit

Restore validates saved settings together with the receiving environment
overrides at upload and again before replacement on startup. Resolve conflicts
in the receiving deployment before retrying. The old data remains in place
when those checks fail.

The random administrator token is created only when `/app/data/admin-token` is
absent, then reused on subsequent starts. Read it whenever needed with:

```sh
docker exec torrent-intake cat /app/data/admin-token
```

This command **reads**, not creates or changes, the token. It authorizes only
the new administrative controls; it is not required for ordinary operation and
is not the passphrase encrypting backups. Page reloads forget the token in browser
memory. A recreated container retaining the data mount uses the same token; a
fresh data directory creates another. Restoring a backup preserves the receiving
installation's token, so the original token is not needed for recovery. The
backup passphrase **is** required and cannot be recovered by the app.

The **512 MiB ceiling applies only to portable backup/restore**, not the live
SQLite database, downloaded content or the amount a torrent can contain.
SQLite itself supports much larger databases ([SQLite limits](https://www.sqlite.org/limits.html)).
The backup budget bounds uploaded input, temporary copies, verification time,
and the browser's buffered download. Simply raising the constant would not
address every disk, timeout, proxy or browser-memory limit.

Retain 512 MiB for now unless your measured database size warrants a larger
backup design. A torrent's terabyte size does not imply a terabyte of database
data: Intake records metadata/checkpoints, not file contents. Many small files,
long retained job histories and long paths/errors can still grow the database;
there is no basis to guarantee it will never exceed 512 MiB. Unlock administration
to see its logical size (including committed WAL pages). This is a metadata-only
check, not a scan of all jobs or files. Larger databases need an offline backup
procedure until larger portable backups are implemented and tested.

## Redundancy review

- Removed default-only `TI_DATA_DIR`, `DEFINITIONS_DIR` and `CLAMD_SOCKET`
  mappings from the standard examples; old mappings at the standard paths work.
- `TI_APP_NAME` is a legacy no-op, omitted from the editor. It remains accepted
  so existing local files and backups are not broken by removal.
- `TI_SCANNER_BACKEND=clamd` is optional and retained as a compatibility guard;
  setting `clamscan` must still fail rather than silently change behavior.
- Keep native versus large-media limits/deadlines, default versus maximum slots,
  per-job versus global workers, and primary versus additional roots separate:
  they control different boundaries. Merging them would hide real behavior.
- Old `TI_CLAMDSCAN_*` and `TI_TELEGRAM_*` settings are not used by this app.
  Remove them from old stacks; ClamD scans and the central notifier sends Telegram.
- There is no Torrent Intake `APP_MODE=ui`, separate UI port variable, automatic
  host-mount restoration, backup-passphrase environment variable or admin-token
  environment variable. Do not add them to the stack.

See [the recovery procedure](README.md#download-and-restore) before simplifying
an existing stack: **run the new image with the old effective environment first**.
