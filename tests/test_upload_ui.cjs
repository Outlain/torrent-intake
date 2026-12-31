// Development-only browser test; disposable container, stubbed submission APIs.
// Backend byte preservation is covered separately by Python/integration tests.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {createHash, randomUUID} = require('node:crypto');
const puppeteer = require('puppeteer');
const docker = (...args) => execFileSync('docker', args, {encoding: 'utf8'}).trim();
const name = `ti-upload-ui-${randomUUID()}`;
let container, browser;

(async () => {
  docker('volume', 'create', name);
  try {
    container = docker('run', '-d', '--name', name, '--read-only', '--cap-drop', 'ALL',
      '--security-opt', 'no-new-privileges:true',
      '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=256m,mode=1777',
      '--tmpfs', '/events:rw,nosuid,nodev,noexec,size=16m,mode=1777',
      '-e', `TI_NAS_STAGING_LOCATIONS=${JSON.stringify([
        {id: 'main', label: 'Main NAS', path: '/nas/main/intake'},
        {id: 'archive', label: 'Archive NAS', path: '/nas/archive/intake'},
      ])}`, '-e', 'TI_DEFAULT_NAS_STAGING_ID=main',
      '-e', 'TI_POST_PROMOTION_COPY_ENABLED=false', '-e', 'TI_POST_PROMOTION_COPY_DESTINATION=/copy-target/fixed',
      '-e', `TI_POST_PROMOTION_COPY_RULES=${JSON.stringify([{source: '/downloads/<img src=x onerror=alert(1)>', destination: '/copy-target/fixed', enabled: true}])}`,
      '-v', `${name}:/app/data`, '-p', '127.0.0.1::8000',
      process.env.TI_UI_TEST_IMAGE || 'torrent-intake:test');
    const origin = `http://127.0.0.1:${docker('port', container, '8000/tcp').split(':').pop()}`;
    let ready = false;
    for (let n = 0; n < 100; n++) {
      try { ready = (await fetch(`${origin}/controller/status`)).ok; } catch (_) {}
      if (ready) break;
      await new Promise(resolve => setTimeout(resolve, 200));
    }
    assert(ready, 'test server failed to start');
    browser = await puppeteer.launch({headless: true, args: ['--no-sandbox'],
      ...(process.env.CHROME_PATH ? {executablePath: process.env.CHROME_PATH} : {})});
    const page = await browser.newPage();
    const errors = [], submitted = [], moves = [], hookRetries = [], copyCancellations = [], dialogs = [], finalDestinationEdits = [], scanResumes = [];
    const queuedJob = {id: 'queued-test', state: 'waiting_for_local_space', staging_actual: 'local',
      final_parent: '/downloads/Original', torrent_name: '<img src=x onerror=alert(1)> series', can_edit_final_destination: true,
      nas_staging_id: 'main', nas_staging_label: 'Main NAS', nas_staging_path: '/nas/main/intake'};
    const unavailableFallbackJob = {...queuedJob, id: 'unavailable-fallback-test', state: 'waiting_for_nas'};
    const unavailableNasJob = {...unavailableFallbackJob, id: 'unavailable-nas-test', staging_actual: 'nas'};
    const hookedJob = {id: 'hook-test', state: 'done', staging_actual: 'nas', nas_staging_id: 'archive',
      nas_staging_label: 'Archive NAS', nas_staging_path: '/nas/archive/intake', hook_status: 'failed',
      hook_error: 'Test hook failure', hook_exit_code: 7, hook_output: '<img src=x onerror=alert(1)> safe text'};
    const copiedJob = {...hookedJob, id: 'copy-test', hook_kind: 'copy', hook_status: 'interrupted',
      hook_error: 'Copy interrupted; inspect partial data before retrying', hook_destination: '/copy-target/Movies',
      hook_copy_source_root: '/downloads/Movies', hook_copy_relative_path: 'Action/Film'};
    const scanningJob = {...queuedJob, id: 'scanning-test', state: 'scanning', can_edit_final_destination: false};
    const pendingPauseJob = {...scanningJob, id: 'pending-pause-test', scan_pause_requested: true,
      scan_current_file: 'episode-3.mkv'};
    const pausedJob = {...queuedJob, id: 'paused-test', state: 'scan_paused', activity_summary: 'Scan paused',
      scan_pause_requested: true, scan_current_file: null, final_category: 'TV',
      scan_completed_files: 2, scan_total_files: 5, scan_completed_bytes: 400, scan_total_bytes: 1000,
      scan_progress_percent: 40};
    const warning = 'Duplicate JFIF header in JPEG data\n' + 'artwork/'.repeat(18) + 'cover.jpg' +
      ' Heuristics.Broken.Media.JPEG.JFIFdupAppMarker';
    const errorJob = {...queuedJob, id: 'error-test', state: 'error', can_edit_final_destination: false,
      last_error: warning, nas_staging_path: '/nas/' + 'long-path'.repeat(70)};
    const allJobs = [queuedJob, unavailableFallbackJob, unavailableNasJob, hookedJob, copiedJob,
      scanningJob, pendingPauseJob, pausedJob, errorJob];
    const heldJob = {...errorJob, id: 'review-test', state: 'review_required', review_status: 'required'};
    const reviewRequests = [], decisions = [];
    const rule = 'Heuristics.Broken.Media.JPEG.JFIFdupAppMarker';
    const report = {job_id: heldJob.id, revision: 'report-A', eligible: true, blockers: [],
      destination: '/downloads/Review', counts: {total: 3, clean: 2, review: 1, pending: 0, infected: 0},
      files: [{file_type: 'pdf', path: 'book/'.repeat(20) + '<img src=x onerror=alert(1)>.pdf', size_bytes: 124567,
        complete: true, eligible: true, rule, sha256: 'f'.repeat(64), message: 'JPEG warning', issues: [],
        page_count: 21, object_count: 50, image_count: 3,
        images: [{pages: [3, 12], object_id: 33, width: 492, height: 123, size_bytes: 12345, rule, threat: null}]}],
      history: [{at: '2026-01-01T12:00:00Z', action: 'rescan', reason: '<img src=x onerror=alert(1)> before release'}]};
    let staleReview = false;
    let unchangedResponses = 0;
    const outputRequests = [];
    let finalDestinationPaused = false, knownPathRequests = 0, controllerStatusOverride = null, acceptDialogs = true;
    let failOnce = true, inFlight = 0, peak = 0;
    page.on('pageerror', error => errors.push(error.message));
    page.on('dialog', dialog => { dialogs.push(dialog.message()); return acceptDialogs ? dialog.accept() : dialog.dismiss(); });
    await page.setRequestInterception(true);
    page.on('request', async request => {
      const path = new URL(request.url()).pathname;
      const respond = (body, status = 200) => request.respond({status, contentType: 'application/json', body: JSON.stringify(body)});
      if (request.method() === 'PATCH' && ['/jobs/queued-test/final-destination', '/jobs/paused-test/final-destination'].includes(path)) {
        const job = path.includes('/paused-test/') ? pausedJob : queuedJob;
        const payload = JSON.parse(request.postData()); finalDestinationEdits.push(payload);
        if (finalDestinationPaused) return respond({detail: 'Intake is paused for maintenance. Verify and resume before editing jobs.'}, 503);
        if (!job.can_edit_final_destination) return respond({detail: job === pausedJob
          ? 'Scan resumed; final location can no longer be edited.'
          : 'Scanning has begun; final location can no longer be edited.'}, 409);
        if (payload.expected_final_parent !== job.final_parent) return respond({detail: 'Final location changed in another request. Close and reopen the editor.'}, 409);
        job.final_parent = payload.final_parent;
        return respond(job);
      }
      if (path === '/jobs/bulk-scan-resume') {
        const payload = JSON.parse(request.postData()); scanResumes.push(payload);
        Object.assign(pausedJob, {state: 'scan_pending', activity_summary: 'Scan queued',
          scan_pause_requested: false, can_edit_final_destination: false});
        return respond({processed: 1, failed: 0, errors: {}, processed_ids: payload.job_ids});
      }
      if (request.method() === 'POST' && ['/jobs', '/jobs/torrent', '/jobs/bulk'].includes(path)) {
        inFlight++; peak = Math.max(peak, inFlight);
        const body = request.postData() || await request.fetchPostData();
        submitted.push({path, body});
        await new Promise(resolve => setTimeout(resolve, 150));
        inFlight--;
        if (path === '/jobs/torrent' && failOnce) {
          failOnce = false;
          return respond({detail: 'Test upload failure; retained for retry'}, 409);
        }
        return respond(path === '/jobs/bulk' ? {created: JSON.parse(body).jobs.length, failed: 0, errors: {}} : {id: randomUUID()});
      }
      if (path === '/jobs/bulk-move-to-nas') {
        const payload = JSON.parse(request.postData()); moves.push(payload);
        return respond({moved: 1, failed: 0, errors: {}, processed_ids: payload.job_ids});
      }
      if (['/admin/jobs/hook-test/retry-hook', '/admin/jobs/copy-test/retry-hook'].includes(path)) { hookRetries.push({path, headers: request.headers()}); return respond({hook_status: 'pending'}); }
      if (path === '/admin/jobs/copy-test/cancel-copy') {
        copyCancellations.push({path, headers: request.headers()});
        copiedJob.hook_status = 'cancelled';
        return respond({hook_status: 'cancelled', message: 'Copy cancelled. No files were removed.'});
      }
      if (path === '/controller/status' && controllerStatusOverride) return respond(controllerStatusOverride);
      if (path.startsWith('/admin/jobs/review-test/review')) {
        reviewRequests.push(request.headers());
        if (request.method() === 'GET') return respond({...report, state: heldJob.state});
        decisions.push({path, body: JSON.parse(request.postData())});
        if (staleReview) return respond({detail: 'Stale review revision'}, 409);
        await new Promise(resolve => setTimeout(resolve, 180));
        const approved = path.endsWith('/approve');
        heldJob.state = approved ? 'done' : 'scan_pending';
        heldJob.review_status = approved ? 'approved' : 'history';
        return respond({message: 'Request accepted'});
      }
      if (path === '/jobs') {
        const params = new URL(request.url()).searchParams;
        const offset = Number(params.get('offset')), limit = Number(params.get('limit'));
        assert.equal(limit, 50);
        const waiting = allJobs.filter(job => job.state === 'review_required');
        const filtered = params.get('filter') === 'failed' ? allJobs.filter(job => job.state === 'error')
          : params.get('filter') === 'review_required' ? [...waiting] : [...allJobs];
        if (params.get('sort') === 'oldest') filtered.reverse();
        const body = JSON.stringify(filtered.slice(offset, offset + limit).map(({hook_output, ...job}) => job));
        const etag = '"' + createHash('sha256').update(body + filtered.length + '/' + waiting.length).digest('hex') + '"';
        if (request.headers()['if-none-match'] === etag) {
          unchangedResponses++;
          return request.respond({status: 304, headers: {etag}});
        }
        return request.respond({status: 200, contentType: 'application/json', body, headers: {
          etag, 'X-Total-Count': String(filtered.length), 'X-Failed-Count': '1', 'X-Clearable-Count': '0',
          'X-Review-Count': String(waiting.length),
        }});
      }
      if (path.endsWith('/output') && path.startsWith('/admin/jobs/')) {
        outputRequests.push(request.headers());
        return respond({hook_output: hookedJob.hook_output});
      }
      if (path === '/qbt/final-path-suggestions') { knownPathRequests++; return respond({paths: ['/downloads/Shows']}); }
      if (path === '/fs/final-path-suggestions') return respond({paths: ['/downloads/Movies', '/downloads/TV']});
      if (path === '/qbt/tags') return respond({tags: ['Review']});
      if (path === '/qbt/categories') return respond({categories: []});
      if (path.startsWith('/qbt/') || path.startsWith('/fs/')) return respond({paths: []});
      return request.continue();
    });
    const fill = (selector, value) => page.$eval(selector, (node, value) => {
      node.value = value; node.dispatchEvent(new Event('input', {bubbles: true}));
    }, value);
    // Allow the browser to scroll controls into view, including within the jobs pane.
    const click = selector => page.locator(selector).click();
    const choose = names => page.$eval('#torrent-file-input', (node, names) => {
      const selection = new DataTransfer();
      for (const name of names) selection.items.add(new File(['test metadata'], name, {type: 'application/x-bittorrent'}));
      node.files = selection.files;
      node.dispatchEvent(new Event('change', {bubbles: true}));
    }, names);
    const magnet = letter => `magnet:?xt=urn:btih:${letter.repeat(40)}`;
    const finished = () => page.waitForFunction(() => !document.querySelector('#bulk-dialog-submit').disabled);

    for (const width of [1440, 390]) {
      queuedJob.final_parent = '/downloads/Original';
      Object.assign(pausedJob, {final_parent: '/downloads/Original', state: 'scan_paused', activity_summary: 'Scan paused',
        scan_pause_requested: true, can_edit_final_destination: true});
      await page.setViewport({width, height: 900});
      await page.goto(`${origin}/ui`, {waitUntil: 'networkidle0'});
      const v2 = 'magnet:?xt=urn:btmh:1220' + 'a'.repeat(64);
      assert.deepEqual(await page.evaluate(uri => {
        const hybrid = uri + '&xt=urn:btih:' + 'b'.repeat(40);
        const parsed = parseMagnetInput([uri, hybrid, uri.slice(0, -1), uri + 'a'].join('\n'));
        return [parsed.magnets[0].uri, parsed.duplicateLines, parsed.invalidHashLines];
      }, v2), [v2, [2], [3, 4]]);

      // Exercise both the conditional GET and a changed response during copy.
      const previousUnchanged = unchangedResponses;
      await page.evaluate(() => loadJobs({silent: true}));
      assert(unchangedResponses > previousUnchanged, 'unchanged page should return 304');
      await click('#jobs-activity');
      await page.waitForFunction(() => document.querySelector('#jobs-scroll').scrollLeft > 0);
      const fits = await page.evaluate(() => {
        const wrap = document.querySelector('#jobs-scroll');
        const node = document.querySelector('[data-job-id="error-test"] .scan-activity-copy');
        const rect = node.getBoundingClientRect(), box = wrap.getBoundingClientRect();
        return document.documentElement.scrollWidth <= innerWidth + 1 && wrap.scrollHeight > wrap.clientHeight
          && node.scrollWidth <= node.clientWidth + 1 && rect.left >= box.left && rect.right <= box.right;
      });
      assert(fits, `the complete Activity / Error column must fit at ${width}px`);
      await page.evaluate(() => {
        const body = document.querySelector('#jobs-tbody');
        const text = body.querySelector('tr[data-job-id="error-test"] .scan-activity-copy');
        const details = body.querySelector('details');
        details.open = true;
        const wrap = document.querySelector('#jobs-scroll');
        wrap.scrollTop = 40;
        getSelection().selectAllChildren(text);
        window.savedNodes = {text, details, left: wrap.scrollLeft, top: wrap.scrollTop,
          marker: body.querySelector('tr[data-job-id="scanning-test"] .cell-name')};
      });
      errorJob.last_error = 'A newer warning';
      scanningJob.activity_summary = 'Scanning updated file';
      await page.evaluate(() => loadJobs({silent: true}));
      assert.deepEqual(await page.evaluate(() => {
        const {text, details, marker, left, top} = window.savedNodes;
        const wrap = document.querySelector('#jobs-scroll');
        return [text.isConnected, details.isConnected && details.open, marker.isConnected,
          wrap.scrollLeft === left, wrap.scrollTop === top, getSelection().toString(),
          marker.parentElement.querySelector('.scan-activity-copy').textContent];
      }), [true, true, true, true, true, warning, 'Scanning updated file']);
      await page.evaluate(() => { getSelection().removeAllRanges(); window.savedNodes.details.open = false; });
      await page.waitForFunction(() => window.savedNodes.text.textContent === 'A newer warning');
      errorJob.last_error = warning;
      delete scanningJob.activity_summary;
      await page.evaluate(() => loadJobs({silent: true}));
      await click('#jobs-left');
      await page.select('#jobs-filter-select', 'failed');
      await page.waitForFunction(() => document.querySelector('#jobs-range').textContent === '1–1 of 1');
      assert(await page.$eval('#clear-completed-button', button => button.disabled));
      await page.select('#jobs-filter-select', 'all');
      await page.waitForFunction(() => document.querySelector('#jobs-range').textContent === '1–9 of 9');
      const editSelector = '[data-edit-final-destination="queued-test"]';
      const editsBefore = finalDestinationEdits.length;
      const suggestionsBefore = knownPathRequests;
      assert.equal(await page.$('[data-edit-final-destination="scanning-test"]'), null);
      assert.equal(await page.$('[data-edit-final-destination="pending-pause-test"]'), null, 'pause requested is not a confirmed pause');
      assert.equal(await page.$('[data-edit-final-destination="hook-test"]'), null);
      assert.equal(await page.$('#jobs-tbody img'), null, 'torrent name must remain plain text');
      await click(editSelector);
      assert.equal(await page.$eval('#edit-final-parent-input', node => node.value), '/downloads/Original');
      assert.equal(await page.$eval('#final-destination-job', node => node.textContent), queuedJob.torrent_name);
      assert.equal(await page.$('#final-destination-dialog img'), null);
      await fill('#edit-final-parent-input', '/downloads/Cancelled');
      await click('#final-destination-cancel');
      assert.equal(finalDestinationEdits.length, editsBefore, 'cancel must not send an update');
      await click(editSelector);
      await fill('#edit-final-parent-input', '/downloads/Shows');
      await page.evaluate(() => loadJobs({silent: true}));
      assert.equal(await page.$eval('#edit-final-parent-input', node => node.value), '/downloads/Shows', 'refresh must retain the edit draft');
      await page.waitForFunction(() => [...document.querySelectorAll('#edit-final-parent-suggestions option')].some(node => node.value === '/downloads/Shows'));
      const editDimensions = await page.$eval('#final-destination-dialog', node => ({client: node.clientWidth, scroll: node.scrollWidth}));
      assert(editDimensions.scroll <= editDimensions.client + 1, `destination editor overflows at ${width}px`);
      await click('#final-destination-save');
      await page.waitForFunction(() => !document.querySelector('#final-destination-dialog').open);
      assert.deepEqual(finalDestinationEdits.at(-1), {final_parent: '/downloads/Shows', expected_final_parent: '/downloads/Original'});
      assert.match(await page.$eval(editSelector, node => node.parentElement.textContent), /\/downloads\/Shows/);
      assert.equal(knownPathRequests, suggestionsBefore, 'editing must reuse known suggestions, not poll qBittorrent again');

      await click(editSelector);
      await fill('#edit-final-parent-input', '/downloads/My draft');
      queuedJob.final_parent = '/downloads/<img src=x onerror=alert(1)>';
      await page.evaluate(() => loadJobs({silent: true}));
      assert.equal(await page.$('#jobs-tbody img'), null, 'final location must also be plain text');
      await click('#final-destination-save');
      await page.waitForFunction(() => document.querySelector('#final-destination-status').textContent.includes('another request'));
      assert.equal(finalDestinationEdits.at(-1).expected_final_parent, '/downloads/Shows', 'refresh must not overwrite the captured concurrency check');
      assert.equal(await page.$eval('#edit-final-parent-input', node => node.value), '/downloads/My draft');
      await click('#final-destination-cancel');
      await click(editSelector);
      assert.equal(await page.$eval('#edit-final-parent-input', node => node.value), queuedJob.final_parent);
      queuedJob.can_edit_final_destination = false;
      await page.evaluate(() => loadJobs({silent: true}));
      await click('#final-destination-save');
      await page.waitForFunction(() => document.querySelector('#final-destination-status').textContent.includes('Scanning has begun'));
      await click('#final-destination-cancel');
      assert.equal(await page.$(editSelector), null, 'scan-start refresh must remove the edit action');
      queuedJob.can_edit_final_destination = true;
      await page.evaluate(() => loadJobs({silent: true}));
      await click(editSelector);
      finalDestinationPaused = true;
      await click('#final-destination-save');
      await page.waitForFunction(() => document.querySelector('#final-destination-status').textContent.includes('paused for maintenance'));
      assert(await page.$eval('#final-destination-dialog', node => node.open));
      await page.keyboard.press('Escape');
      assert(!(await page.$eval('#final-destination-dialog', node => node.open)));
      finalDestinationPaused = false;

      const pausedEditSelector = '[data-edit-final-destination="paused-test"]';
      const resumesBefore = scanResumes.length;
      const pausedBefore = {...pausedJob};
      await click(pausedEditSelector);
      assert.match(await page.$eval('#final-destination-help', node => node.textContent), /wait for Scan paused.*keeps its checkpoints.*Resume Scan/);
      await fill('#edit-final-parent-input', '/downloads/TV/Redirected');
      await click('#final-destination-save');
      await page.waitForFunction(() => !document.querySelector('#final-destination-dialog').open);
      assert.deepEqual(finalDestinationEdits.at(-1), {final_parent: '/downloads/TV/Redirected', expected_final_parent: '/downloads/Original'});
      assert.deepEqual(pausedJob, {...pausedBefore, final_parent: '/downloads/TV/Redirected'}, 'saving must change only the paused job destination');
      assert.equal(scanResumes.length, resumesBefore, 'saving must never resume a paused scan');
      const pausedRowText = await page.$eval(pausedEditSelector, node => node.closest('tr').textContent);
      assert.match(pausedRowText, /Scan paused/);
      assert.match(pausedRowText, /40\.0% bytes checkpointed.*2\/5 files/);
      assert.match(await page.$eval('#jobs-toolbar-status', node => node.textContent), /Scan remains paused with checkpoints preserved; choose Resume Scan/);

      await click(pausedEditSelector);
      await fill('#edit-final-parent-input', '/downloads/TV/Retained draft');
      Object.assign(pausedJob, {state: 'scan_pending', activity_summary: 'Scan queued',
        scan_pause_requested: false, can_edit_final_destination: false});
      await page.evaluate(() => loadJobs({silent: true}));
      assert.equal(await page.$(pausedEditSelector), null, 'resume must remove the edit action');
      await click('#final-destination-save');
      await page.waitForFunction(() => document.querySelector('#final-destination-status').textContent.includes('Scan resumed'));
      assert(await page.$eval('#final-destination-dialog', node => node.open), 'resume conflict must keep the editor open');
      assert.equal(await page.$eval('#edit-final-parent-input', node => node.value), '/downloads/TV/Retained draft');
      assert.equal(pausedJob.final_parent, '/downloads/TV/Redirected', 'stale edit must not change the destination');
      assert.equal(finalDestinationEdits.at(-1).expected_final_parent, '/downloads/TV/Redirected');
      await click('#final-destination-cancel');
      Object.assign(pausedJob, {state: 'scan_paused', activity_summary: 'Scan paused',
        scan_pause_requested: true, can_edit_final_destination: true});
      await page.evaluate(() => loadJobs({silent: true}));
      await click('.job-checkbox[data-job-id="paused-test"]');
      const resumed = page.waitForResponse(response => response.url().endsWith('/jobs/bulk-scan-resume'));
      await click('#resume-scan-button'); await resumed;
      assert.deepEqual(scanResumes.at(-1), {job_ids: ['paused-test']}, 'resume must be an explicit user action');
      await page.waitForFunction(() => !document.querySelector('.job-checkbox[data-job-id="paused-test"]').checked);

      assert(await page.$eval('#nas-staging-field', node => node.hidden));
      assert.equal(await page.$eval('#nas-staging-select', node => node.value), 'main');
      assert.match(await page.$eval('#jobs-tbody .cell-stage', node => node.textContent), /local.*NAS fallback: Main NAS/);
      assert.equal(await page.$eval('.job-hook-result pre', node => node.textContent), '');
      assert(await page.$eval('[data-hook-output]', node => node.hidden), 'logs require an administrator');
      assert.match(await page.$eval('.job-hook-result[data-job-id="hook-test"] summary', node => node.textContent), /Script status: failed/);
      assert.match(await page.$eval('.job-hook-result[data-job-id="copy-test"]', node => node.textContent), /Copy status: interrupted.*Copy destination: \/copy-target\/Movies\/Action\/Film.*Saved copy rule: \/downloads\/Movies → \/copy-target\/Movies.*View copy output.*Retry copy/s);
      assert.equal(await page.$('.job-hook-result[data-job-id="copy-test"] img'), null, 'copy output must also be text, never HTML');
      assert(await page.$eval('[data-retry-hook]', node => node.hidden), 'hook retry must be administration-only');
      assert(await page.$eval('[data-cancel-copy="copy-test"]', node => node.hidden), 'copy cancellation must be administration-only');
      assert.equal(await page.$('[data-cancel-copy="hook-test"]'), null, 'script requests cannot be cancelled as copies');
      assert.equal(await page.$eval('[data-state="waiting_for_nas"]', node => node.textContent), 'Waiting for NAS mount');
      assert(await page.evaluate(() => {
        const queued = getComputedStyle(document.querySelector('[data-state="waiting_for_local_space"]'));
        const waitingNas = getComputedStyle(document.querySelector('[data-state="waiting_for_nas"]'));
        return queued.backgroundColor === waitingNas.backgroundColor && queued.color === waitingNas.color;
      }), 'NAS waits must have the same amber style as local capacity waits');
      await page.select('#move-nas-staging-select', 'archive');
      await click('.job-checkbox[data-job-id="queued-test"]');
      const moved = page.waitForResponse(response => response.url().endsWith('/jobs/bulk-move-to-nas'));
      await click('#move-selected-to-nas-button'); await moved;
      assert.deepEqual(moves.at(-1), {job_ids: ['queued-test'], nas_staging_id: 'archive'});
      await page.waitForFunction(() => !document.querySelector('.job-checkbox[data-job-id="queued-test"]').checked);
      await click('.job-checkbox[data-job-id="unavailable-nas-test"]');
      assert(await page.$eval('#move-selected-to-nas-button', node => node.disabled), 'already-NAS jobs must not use the local-to-NAS action');
      await click('.job-checkbox[data-job-id="unavailable-nas-test"]');
      await click('.job-checkbox[data-job-id="unavailable-fallback-test"]');
      assert(!(await page.$eval('#move-selected-to-nas-button', node => node.disabled)), 'locally staged jobs waiting for NAS must allow another target');
      const fallbackMoved = page.waitForResponse(response => response.url().endsWith('/jobs/bulk-move-to-nas'));
      await click('#move-selected-to-nas-button'); await fallbackMoved;
      assert.deepEqual(moves.at(-1), {job_ids: ['unavailable-fallback-test'], nas_staging_id: 'archive'});
      await fill('#final-parent-input', '/downloads/Shows');
      await fill('#custom-tag-input', 'Review');
      await click('#custom-tag-add-button');
      await fill('#magnet-input', magnet('a'));
      await choose(['first.torrent']);
      await choose(['second.torrent']);
      assert.match(await page.$eval('#torrent-file-summary', node => node.textContent), /2 selected/);
      await click('#submit-button');
      assert.equal(await page.$$eval('.bulk-row', rows => rows.length), 3);
      await click('#bulk-use-same-settings');
      await fill('.bulk-row[data-index="1"] .bulk-final-parent', '/downloads/Other');
      await page.select('.bulk-row[data-index="1"] .bulk-staging-preference', 'nas');
      await page.select('.bulk-row[data-index="1"] .bulk-nas-staging', 'archive');
      const dimensions = await page.$eval('.bulk-dialog-panel', node => ({client: node.clientWidth, scroll: node.scrollWidth}));
      assert(dimensions.scroll <= dimensions.client + 1, `bulk review overflows at ${width}px`);
      failOnce = true;
      const before = submitted.length;
      await click('#bulk-dialog-submit');
      await page.waitForFunction(() => document.querySelector('#bulk-dialog-submit').disabled);
      await page.evaluate(() => document.querySelector('#bulk-dialog-submit').click()); // Cannot double submit.
      await finished();
      assert.equal(submitted.length - before, 3);
      assert.deepEqual(submitted.slice(before).map(item => item.path), ['/jobs', '/jobs/torrent', '/jobs/torrent']);
      assert(submitted.slice(before).every(item => item.body.includes('Review')));
      assert.equal(await page.$$eval('.bulk-row', rows => rows.length), 1);
      assert.equal(await page.$eval('.bulk-final-parent', node => node.value), '/downloads/Other');
      assert.equal(await page.$eval('.bulk-staging-preference', node => node.value), 'nas');
      assert.equal(await page.$eval('.bulk-nas-staging', node => node.value), 'archive');
      assert.match(await page.$eval('#bulk-dialog-status', node => node.textContent), /2 created, 1 failed/);
      await click('#bulk-dialog-submit');
      await page.waitForFunction(() => document.querySelector('#bulk-dialog').hidden);
      assert.equal(submitted.length - before, 4, 'retry must not re-add successful items');
      assert.match(submitted.at(-1).body, /\/downloads\/Other/);
      assert.match(submitted.at(-1).body, /"nas_staging_id":"archive"/);
      assert.match(await page.$eval('#torrent-file-summary', node => node.textContent), /No .torrent/);

      // Single file and unchanged all-magnet bulk both remain usable.
      await fill('#magnet-input', v2);
      await click('#submit-button');
      await page.waitForFunction(() => !document.querySelector('#submit-button').disabled);
      assert.equal(JSON.parse(submitted.at(-1).body).magnet_uri, v2);
      await choose(['single.torrent']);
      await click('#submit-button');
      await page.waitForFunction(() => !document.querySelector('#submit-button').disabled);
      assert.equal(submitted.at(-1).path, '/jobs/torrent');
      assert.match(submitted.at(-1).body, /"nas_staging_id":null/);
      await page.select('#staging-preference-select', 'nas');
      await page.select('#nas-staging-select', 'archive');
      await fill('#magnet-input', magnet('e'));
      await click('#submit-button');
      await page.waitForFunction(() => !document.querySelector('#submit-button').disabled);
      assert.equal(JSON.parse(submitted.at(-1).body).nas_staging_id, 'archive');
      await fill('#magnet-input', `${magnet('b')}\n${magnet('c')}`);
      await click('#submit-button');
      await click('#bulk-dialog-submit');
      await page.waitForFunction(() => document.querySelector('#bulk-dialog').hidden);
      assert.equal(submitted.at(-1).path, '/jobs/bulk');
      assert(JSON.parse(submitted.at(-1).body).jobs.every(job => job.nas_staging_id === 'archive'));
      await choose(['not-a-torrent.txt']);
      assert.match(await page.$eval('#form-status', node => node.textContent), /Rejected selection/);
      await choose(Array.from({length: 50}, (_, i) => `${i}.torrent`));
      await fill('#magnet-input', magnet('d'));
      await click('#submit-button');
      assert.match(await page.$eval('#form-status', node => node.textContent), /up to 50/);
      await click('#torrent-files-clear');
      assert.match(await page.$eval('#torrent-file-summary', node => node.textContent), /No .torrent/);
    }
    // The table may reveal that a job needs review, never its private report.
    const reviewSelector = '[data-review-job="review-test"]';
    allJobs.push(heldJob);
    await page.evaluate(() => loadJobs({silent: true}));
    assert.match(await page.$eval('#review-count', node => node.textContent), /1$/);
    await click('#review-count');
    await page.waitForFunction(() => document.querySelector('#jobs-range').textContent === '1–1 of 1');
    assert.equal(await page.$eval('#jobs-filter-select', node => node.value), 'review_required');
    assert(await page.$eval('[data-state="review_required"]', node => getComputedStyle(node).color === 'rgb(233, 178, 77)'));
    await click(reviewSelector);
    assert.equal(reviewRequests.length, 0);
    assert.equal(await page.$eval('#settings-dialog', node => node.hidden), false);
    const token = docker('exec', container, 'cat', '/app/data/admin-token');
    await fill('#admin-token-input', token);
    await click('#admin-unlock');
    await page.waitForFunction(() => !document.querySelector('#edit-qbt_host').disabled);
    await click('#settings-close-button');
    const reportReady = () => page.waitForSelector('#review-report section', {visible: true});
    await reportReady();
    const reportText = await page.$eval('#review-report', node => node.textContent);
    assert.match(reportText, /2 clean.*1 flagged.*3 images checked.*PDF pages 3, 12.*Object 33.*Review history.*before release/s);
    assert.equal(await page.$('#scan-review-dialog img'), null, 'untrusted report paths and history must remain text');
    await click('#review-hold');
    await page.waitForFunction(() => !document.querySelector('#scan-review-dialog').open);
    assert.equal(decisions.length, 0, 'keeping a job on hold makes no changes');
    await page.select('#jobs-filter-select', 'all');
    await page.waitForSelector('[data-retry-hook]');
    const reason = 'Reviewed the duplicate image marker';
    for (const width of [1440, 390]) {
      await page.setViewport({width, height: 900});
      Object.assign(heldJob, {state: 'review_required', review_status: 'required'});
      await page.evaluate(() => loadJobs({silent: true}));
      await click(reviewSelector);
      await reportReady();
      assert(await page.$eval('#scan-review-dialog', node => node.scrollWidth <= node.clientWidth + 1),
        `scan report overflows at ${width}px`);
      const before = decisions.length;
      await fill('#review-reason', 'short');
      await click('#review-confirm');
      assert(await page.$eval('#review-approve', node => node.disabled));
      await fill('#review-reason', '  ' + reason + '  ');
      await page.evaluate(() => getSelection().selectAllChildren(document.querySelector('#review-report h4')));
      heldJob.last_error += ' updated';
      await page.evaluate(() => loadJobs({silent: true}));
      assert.equal(await page.evaluate(() => getSelection().toString()), report.files[0].path);
      assert.equal(await page.$eval('#review-reason', node => node.value.trim()), reason);
      acceptDialogs = false;
      await click('#review-approve');
      assert.equal(decisions.length, before, 'dismissing approval must do nothing');
      acceptDialogs = true;
      staleReview = true;
      await click('#review-approve');
      await page.waitForFunction(() => document.querySelector('#review-status').textContent.includes('Stale review'));
      assert(await page.$eval('#review-approve', node => node.disabled));
      staleReview = false;
      report.revision += '-fresh';
      await click('#review-refresh');
      await reportReady();
      assert(!(await page.$eval('#review-confirm', node => node.checked)));
      await fill('#review-reason', reason);
      assert(await page.$eval('#review-approve', node => node.disabled));
      await click('#review-confirm');
      await page.$eval('#review-approve', button => { button.click(); button.click(); });
      await page.waitForFunction(() => document.querySelector('[data-review-job]').textContent.includes('Approved'));
      assert.equal(decisions.length, before + 2, 'one stale and one successful request only');
      assert.deepEqual(decisions.at(-1), {path: '/admin/jobs/review-test/review/approve',
        body: {revision: report.revision, reason, confirm: true}});
      await click(reviewSelector);
      await reportReady();
      assert(await page.$eval('#review-approve', node => node.hidden));
      assert(await page.$eval('#review-rescan', node => node.hidden));
      await page.keyboard.press('Escape');
      await page.waitForFunction(() => !document.querySelector('#scan-review-dialog').open);
      await page.waitForFunction(() => !document.querySelector('#review-report').childNodes.length);
      assert.equal(await page.$eval('#review-report', node => node.textContent), '', 'closing clears the private report');
    }
    Object.assign(heldJob, {state: 'review_required', review_status: 'required'});
    await page.evaluate(() => loadJobs({silent: true}));
    report.eligible = false;
    report.blockers = ['Cannot inspect all images'];
    report.files[0].complete = false;
    report.files[0].images[0].threat = 'Test detection';
    await click(reviewSelector);
    await reportReady();
    assert(await page.$eval('#review-approve', node => node.hidden));
    assert.match(await page.$eval('#review-report', node => node.textContent), /Cannot inspect all images.*Test detection/s);
    await click('#review-rescan');
    await page.waitForFunction(() => document.querySelector('[data-review-job]').textContent === 'Review history');
    assert.deepEqual(decisions.at(-1), {path: '/admin/jobs/review-test/review/rescan', body: {revision: report.revision}});
    assert(reviewRequests.every(headers => headers['x-ti-admin-token'] === token), 'all review requests require admin auth');

    // Deployment overrides remain read-only even after administration unlock.
    await click('#settings-open-button');
    assert.equal(await page.$('#edit-nas_staging_locations'), null);
    assert.equal(await page.$('#edit-default_nas_staging_id'), null);
    assert.equal(await page.$('#edit-post_promotion_copy_enabled'), null, 'copy environment overrides must remain read-only');
    assert.equal(await page.$('#edit-post_promotion_copy_destination'), null);
    assert.equal(await page.$('#edit-post_promotion_copy_rules'), null);
    assert(await page.$$eval('.copy-rule-row input', inputs => inputs.every(input => input.disabled)), 'rule environment overrides stay read-only');
    assert(await page.$eval('#copy-rule-add', node => node.disabled));
    assert.equal(await page.$('#copy-rule-editor img'), null, 'rule paths must never render HTML');
    assert.equal(await page.$eval('.copy-rule-source', node => node.value), '/downloads/<img src=x onerror=alert(1)>');
    assert(await page.$$eval('.nas-location-row input', inputs => inputs.every(input => input.disabled)));
    assert(!(await page.$eval('[data-retry-hook]', node => node.hidden)));
    assert(!(await page.$eval('[data-cancel-copy]', node => node.hidden)));
    const controllerState = await (await fetch(`${origin}/controller/status`)).json();
    assert.equal(await page.$eval('[data-retry-hook]', node => node.disabled), !controllerState.paused || !controllerState.drained || controllerState.restart_required, 'hook retry requires a drained pause');
    assert.equal(await page.$eval('[data-cancel-copy]', node => node.disabled), !controllerState.paused || !controllerState.drained || controllerState.restart_required, 'copy cancellation requires a drained pause');
    if (!controllerState.paused) await click('#controller-pause');
    await page.waitForFunction(() => !document.querySelector('[data-retry-hook]').disabled);
    await click('#settings-close-button');
    await click('.job-hook-result[data-job-id="hook-test"] summary');
    assert.equal(outputRequests.length, 0, 'hook output must load only when explicitly requested');
    await click('[data-hook-output="hook-test"]');
    await page.waitForFunction(() => document.querySelector('.job-hook-result pre').textContent);
    assert.equal(outputRequests[0]['x-ti-admin-token'], token);
    assert.equal(await page.$eval('.job-hook-result pre', node => node.textContent), hookedJob.hook_output);
    assert.equal(await page.$('.job-hook-result img'), null, 'hook output must be text, never HTML');
    const retried = page.waitForResponse(response => response.url().endsWith('/admin/jobs/hook-test/retry-hook'));
    await click('[data-retry-hook="hook-test"]'); await retried;
    assert(hookRetries.at(-1).headers['x-ti-admin-token'] === token, 'hook retry must use the unlocked administrator token');
    await click('.job-hook-result[data-job-id="copy-test"] summary');
    const copyRetried = page.waitForResponse(response => response.url().endsWith('/admin/jobs/copy-test/retry-hook'));
    await click('[data-retry-hook="copy-test"]'); await copyRetried;
    assert(hookRetries.at(-1).headers['x-ti-admin-token'] === token, 'copy retry must use the unlocked administrator token');
    for (const width of [1440, 390]) {
      await page.setViewport({width, height: 900});
      const selector = '[data-cancel-copy="copy-test"]';
      for (const blockedState of [
        {paused: false, drained: false, restart_required: false},
        {paused: true, drained: false, restart_required: false},
        {paused: true, drained: true, restart_required: true},
      ]) {
        controllerStatusOverride = blockedState;
        await page.evaluate(() => window.TISettings.onOpen());
        assert(await page.$eval(selector, node => node.disabled), 'cancel requires pause, drained workers and no pending restart');
      }
      controllerStatusOverride = {paused: true, drained: true, restart_required: false};
      await page.evaluate(() => window.TISettings.onOpen());
      assert(!(await page.$eval(selector, node => node.disabled)));
      for (const status of ['pending', 'failed', 'interrupted']) {
        copiedJob.hook_status = status;
        await page.evaluate(() => loadJobs({silent: true}));
        await page.$eval('.job-hook-result[data-job-id="copy-test"]', node => { node.open = true; });
        const before = copyCancellations.length;
        acceptDialogs = false;
        await click(selector);
        assert.equal(copyCancellations.length, before, 'dismissing the confirmation leaves the request unchanged');
        acceptDialogs = true;
        const cancelled = page.waitForResponse(response => response.url().endsWith('/admin/jobs/copy-test/cancel-copy'));
        await click(selector); await cancelled;
        await page.waitForFunction(() => document.querySelector('.job-hook-result[data-job-id="copy-test"] summary').textContent.includes('cancelled'));
        assert.match(dialogs.at(-1), /No files will be removed, including any partial copy/);
        assert.match(dialogs.at(-1), /cannot be retried/);
        assert.equal(copyCancellations.length, before + 1);
        assert.equal(copyCancellations.at(-1).headers['x-ti-admin-token'], token);
        assert.equal(await page.$(selector), null);
        assert.equal(await page.$('[data-retry-hook="copy-test"]'), null, 'cancelled copies have no retry action');
      }
      for (const status of ['running', 'succeeded', 'cancelled', null]) {
        copiedJob.hook_status = status;
        await page.evaluate(() => loadJobs({silent: true}));
        assert.equal(await page.$(selector), null, `copy status ${status} cannot be cancelled`);
      }
      copiedJob.hook_status = 'interrupted';
      await page.evaluate(() => loadJobs({silent: true}));
    }
    controllerStatusOverride = null;
    assert.equal(peak, 1, 'mixed bulk requests must be sequential');
    assert.deepEqual(errors, []);
    console.log('PASS desktop/mobile final-destination editing/cancel/stale/scan-start/maintenance errors, paused checkpoint preservation/explicit resume/stale resume draft, escaping, mixed intake, named NAS/default selection, manual NAS moves, per-row retry, environment locks, escaped copy/script output, authenticated copy/script retry, authenticated drained copy cancellation/confirmation/eligible states, tags and selection limits');
  } finally {
    if (browser) await browser.close();
    if (container) docker('rm', '-f', container);
    docker('volume', 'rm', name);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
