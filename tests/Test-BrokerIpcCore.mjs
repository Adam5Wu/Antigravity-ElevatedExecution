/**
 * Area 5 (Core IPC, .NET 4.8 Streaming, Cancel/Detach, FIFO Queue, Static Routes & Pure Units).
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import {
  parseSuiteArgs,
  createSuiteRunner,
  runPs,
  createWithBroker,
} from './lib/brokerTestHarness.mjs';

const opts = parseSuiteArgs(process.argv.slice(2));
const { runCase, runAndFinish } = createSuiteRunner('Test-BrokerIpcCore.mjs');
const { withBroker } = await createWithBroker(opts.repoRoot);

runCase('A5-T1-01', 'Real startBroker atomic runtime.json (64-hex token), stale sweep, and awaited data-dir ACL hardening', async () => {
  return await withBroker(
    {
      beforeStart: ({ dataDir }) => {
        fs.mkdirSync(path.join(dataDir, 'staged'), { recursive: true });
        fs.writeFileSync(path.join(dataDir, 'staged', 'stale.json'), '{}');
        fs.writeFileSync(path.join(dataDir, 'runtime.json'), '{"port":1,"token":"old"}');
      },
    },
    async ({ broker, dataDir }) => {
      const rtPath = path.join(dataDir, 'runtime.json');
      assert.equal(fs.existsSync(path.join(dataDir, 'staged', 'stale.json')), false, 'stale staged file must be swept');
      const rt = JSON.parse(fs.readFileSync(rtPath, 'utf8'));
      assert.equal(rt.port, broker.ipcPort);
      assert.match(rt.token, /^[0-9a-f]{64}$/);
      assert.equal(rt.token, broker.ipcBearerToken);
      assert.equal(rt.pid, process.pid);
      assert.equal(rt.protocolVersion, 2, 'runtime.json must advertise protocolVersion === 2');
      assert.equal(typeof rt.version, 'string', 'runtime.json must include string semver version');
      assert.match(rt.version, /^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/, `runtime.json version must be valid semver, got: ${rt.version}`);
      assert.ok(Date.parse(rt.startedAt) > 0);
      const icaclsOut = await new Promise((resolve, reject) => {
        execFile('icacls.exe', [dataDir], { encoding: 'utf8', windowsHide: true }, (err, stdout, stderr) => {
          if (err) reject(new Error(stderr || err.message));
          else resolve(String(stdout || ''));
        });
      });
      const aceLines = icaclsOut
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => /\(OI\)\(CI\)\(F\)/i.test(l));
      assert.equal(/\(I\)/i.test(icaclsOut), false, `dataDir ACL must not contain inherited (I) markers:\n${icaclsOut}`);
      assert.ok(aceLines.length >= 3, `Expected >= 3 (OI)(CI)(F) ACE lines, got ${aceLines.length}:\n${icaclsOut}`);
      return `Swept stale files, hardened ACLs, and wrote atomic runtime.json on port ${rt.port}`;
    }
  );
});

runCase('A5-T1-02', 'Real startBroker + .NET 4.8 HttpWebRequest 256 KB POST drains before 200 SSE + keepalive + outcome', async () => {
  return await withBroker({ stub: { autoApprove: true } }, async ({ broker }) => {
    const ps = `
      $url = "http://127.0.0.1:${broker.ipcPort}/ipc/requests"
      $bodyObj = @{ protocolVersion=2; mode="ScriptText"; reason="dotnet48 test"; script=("A" * 262144); args=@(); workDir="C:\\Windows"; encoding="auto" }
      $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(($bodyObj | ConvertTo-Json -Compress))
      $req = [System.Net.HttpWebRequest]::Create($url)
      $req.Method = "POST"; $req.ContentType = "application/json; charset=utf-8"
      $req.Headers.Add("Authorization", "Bearer ${broker.ipcBearerToken}")
      $req.Proxy = $null; $req.ServicePoint.Expect100Continue = $false; $req.ContentLength = $bytes.Length
      $rs = $req.GetRequestStream(); $rs.Write($bytes, 0, $bytes.Length); $rs.Close()
      $resp = $req.GetResponse()
      $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
      $lines = New-Object 'System.Collections.Generic.List[string]'
      while ($null -ne ($line = $sr.ReadLine())) { $lines.Add($line) | Out-Null }
      $resp.Close()
      Write-Output ("HAS_KEEPALIVE=" + ($lines -contains ': keepalive'))
      Write-Output ("HAS_PENDING=" + (($lines -join ',') -match 'event: pending'))
      Write-Output ("HAS_COMPLETED=" + (($lines -join ',') -match '"outcome":"COMPLETED","exitCode":0'))
    `;
    const res = await runPs(ps);
    assert.equal(res.code, 0, res.stderr + res.stdout);
    assert.match(res.stdout, /HAS_KEEPALIVE=True/);
    assert.match(res.stdout, /HAS_PENDING=True/);
    assert.match(res.stdout, /HAS_COMPLETED=True/);
    return '256 KB .NET 4.8 HttpWebRequest POST -> real startBroker SSE completed cleanly';
  });
});

runCase('A5-T1-03', "Real startBroker res.on('close') cancels QUEUED/AWAITING_CLICK1/AWAITING_UAC vs detaches RUNNING", async () => {
  return await withBroker({ stub: {} }, async ({ broker, dataDir, postUi, watchStream, openSse }) => {
    const s1 = await openSse('close-click1');
    const st1 = await watchStream(0, (sr) => sr.state.activeJob?.click1Shown === true);
    const id1 = st1.state.activeJob.requestId;

    const s2 = await openSse('close-queued');
    await watchStream(st1.seq, (sr) => sr.state.queue.length === 1);
    s2.abort();
    const stAfterQ = await watchStream(st1.seq, (sr) => sr.state.queue.length === 0 && sr.state.audit.some((a) => a.reason === 'close-queued'));
    assert.equal(stAfterQ.state.audit.find((a) => a.reason === 'close-queued').outcome, 'CANCELLED');

    s1.abort();
    const stAfterC1 = await watchStream(stAfterQ.seq, (sr) => sr.state.activeJob === null && sr.state.audit.some((a) => a.requestId === id1));
    assert.equal(stAfterC1.state.audit.find((a) => a.requestId === id1).outcome, 'CANCELLED');
    await Promise.all([s1.textPromise, s2.textPromise]);

    const s3 = await openSse('AWAIT_UAC_HANG');
    const st3 = await watchStream(stAfterC1.seq, (sr) => sr.state.activeJob?.click1Shown === true);
    const id3 = st3.state.activeJob.requestId;
    await postUi('/api/action', { action: 'approve', requestId: id3 });
    const stUac = await watchStream(st3.seq, (sr) => sr.state.activeJob?.state === 'AWAITING_UAC');
    s3.abort();
    const stAfterUac = await watchStream(stUac.seq, (sr) => sr.state.activeJob === null && sr.state.audit.some((a) => a.requestId === id3));
    assert.equal(stAfterUac.state.audit.find((a) => a.requestId === id3).outcome, 'CANCELLED');
    await s3.textPromise;

    const psAbortRun = `
      $req = [System.Net.HttpWebRequest]::Create("http://127.0.0.1:${broker.ipcPort}/ipc/requests")
      $req.Method = "POST"; $req.ContentType = "application/json; charset=utf-8"
      $req.Headers.Add("Authorization", "Bearer ${broker.ipcBearerToken}")
      $req.Proxy = $null; $req.ServicePoint.Expect100Continue = $false
      $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes('{"protocolVersion":2,"mode":"ScriptText","reason":"DELAY_EXIT detach","script":"ok","args":[],"workDir":"C:\\\\Windows","encoding":"auto"}')
      $req.ContentLength = $bytes.Length
      $rs = $req.GetRequestStream(); $rs.Write($bytes, 0, $bytes.Length); $rs.Close()
      $resp = $req.GetResponse()
      $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
      while ($null -ne ($line = $sr.ReadLine())) { if ($line -match '"state":"RUNNING"') { break } }
      $req.Abort(); $resp.Close()
    `;
    const psRunP = runPs(psAbortRun);
    const st4 = await watchStream(stAfterUac.seq, (sr) => sr.state.activeJob?.click1Shown === true);
    const id4 = st4.state.activeJob.requestId;
    await postUi('/api/action', { action: 'approve', requestId: id4 });

    const stDetached = await watchStream(st4.seq, (sr) => sr.state.activeJob?.requestId === id4 && sr.state.activeJob?.detached === true);
    assert.equal(stDetached.state.activeJob.state, 'RUNNING');
    const psRes = await psRunP;
    assert.equal(psRes.code, 0, psRes.stderr + psRes.stdout);

    const stDone = await watchStream(stDetached.seq, (sr) => sr.state.activeJob === null && sr.state.audit.some((a) => a.requestId === id4));
    assert.equal(stDone.state.audit.find((a) => a.requestId === id4).outcome, 'COMPLETED');
    const auditLines = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
    assert.equal(auditLines.find((a) => a.requestId === id4).outcome, 'COMPLETED');
    return 'Verified real broker cancel on QUEUED/AWAITING_CLICK1/AWAITING_UAC and detach-to-COMPLETED on RUNNING';
  });
});

runCase('A5-T1-04', 'Real startBroker strict 1-by-1 FIFO queue serialization (Job 1 -> Job 2)', async () => {
  return await withBroker({ stub: {} }, async ({ postUi, watchStream, openSse }) => {
    const s1 = await openSse('RUN_QUICK fifo-1');
    const st1 = await watchStream(0, (sr) => sr.state.activeJob?.click1Shown === true);
    const id1 = st1.state.activeJob.requestId;

    const s2 = await openSse('RUN_QUICK fifo-2');
    const st2 = await watchStream(st1.seq, (sr) => sr.state.queue.length === 1);
    const id2 = st2.state.queue[0].requestId;
    assert.equal(st2.state.activeJob.requestId, id1);
    assert.equal(st2.state.queue[0].state, 'QUEUED');

    await postUi('/api/action', { action: 'approve', requestId: id1 });
    assert.match(await s1.textPromise, /"outcome":"COMPLETED","exitCode":0/);

    const stNext = await watchStream(st2.seq, (sr) => sr.state.activeJob?.requestId === id2 && sr.state.activeJob?.click1Shown === true);
    assert.equal(stNext.state.activeJob.state, 'AWAITING_CLICK1');
    await postUi('/api/action', { action: 'approve', requestId: id2 });
    assert.match(await s2.textPromise, /"outcome":"COMPLETED","exitCode":0/);
    return 'Real broker FIFO serialized Job 1 -> Job 2 cleanly';
  });
});

runCase('A5-T1-05', 'Real startBroker SidecarApp GET static routes + POST /api/state, /api/stream, /api/action', async () => {
  return await withBroker({}, async ({ broker, postUi }) => {
    const staticRoutes = [
      '/',
      '/styles.css',
      '/app.js',
      '/assets/logo.svg',
      '/preload.js',
    ];
    for (const p of staticRoutes) {
      const r = await fetch(`http://127.0.0.1:${broker.webPort}${p}`);
      assert.equal(r.status, 200, `GET ${p} returned ${r.status}`);
      assert.equal((r.headers.get('content-type') || '').includes('application/json'), false, `GET ${p} must not return JSON`);
      if (p === '/' || p === '/styles.css' || p === '/app.js') {
        assert.equal(r.headers.get('cache-control'), 'no-store', `GET ${p} must return Cache-Control: no-store`);
      }
      if (p === '/') {
        const html = await r.text();
        assert.match(html, /<script\b[^>]*\bsrc="\/app\.js\?v=[0-9a-f]{12}"/i, 'GET / must serve classic stamped /app.js?v=<12-hex>');
        assert.equal(/\btype\s*=\s*["']?module\b/i.test(html), false, 'GET / must not contain type="module"');
      } else if (p === '/app.js') {
        const appBody = await r.text();
        assert.doesNotThrow(() => new vm.Script(appBody), 'GET /app.js must compile cleanly as classic JS');
      }
    }
    for (const removedRoute of ['/shared/ui/themeSync.js', '/ui/dom.js']) {
      const r = await fetch(`http://127.0.0.1:${broker.webPort}${removedRoute}`);
      assert.equal(r.status, 404, `Removed raw ESM route ${removedRoute} must return 404, got ${r.status}`);
    }
    const st = await postUi('/api/state', {});
    assert.equal(st.status, 200);
    const seq0 = st.json.seq;
    const act = await postUi('/api/action', { action: 'save-config', config: { click1TimeoutSeconds: 120 } });
    assert.equal(act.status, 200);
    assert.equal(act.json.ok, true);
    const sr = await postUi('/api/stream', { sinceSeq: seq0, waitMs: 500 });
    assert.equal(sr.status, 200);
    assert.equal(sr.json.changed, true);
    assert.equal(sr.json.state.config.click1TimeoutSeconds, 120);
    return `Verified real SidecarApp GET static (${staticRoutes.length} routes) + POST /api/* on port ${broker.webPort}`;
  });
});

runCase('A5-T1-06', 'Real startBroker canonical staged manifest SHA-256 parity', async () => {
  return await withBroker({ stub: { autoApprove: true } }, async ({ dataDir, submitIpc }) => {
    const res = await submitIpc({
      protocolVersion: 2,
      mode: 'ScriptText',
      reason: 'sha parity',
      script: "Write-Output '状态/系统/目录/未知/小'",
      args: ['-DriverName', 'AIMtkRD'],
      workDir: 'C:\\temp\\space dir',
      encoding: 'auto',
    });
    assert.equal(res.status, 200);
    const last = JSON.parse(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim());
    assert.equal(last.manifestSha256, '198aef785eb77d47707cc15e1ec0ec3298df9285dd3874e7b4438e2c7b7b4160');
    return 'Verified exact real-broker canonical manifest SHA-256 parity';
  });
});

runCase('A5-UNIT-02', 'Jobs state machine (unit): missing helper fails closed with audit + SSE outcome; helper events map to outcomes; exit codes fail closed', async () => {
  const brokerDir = path.join(opts.repoRoot, 'sidecars', 'broker');
  const { createJobs, createJob, preflightFailureBody } = await import(pathToFileURL(path.join(brokerDir, 'jobs.mjs')).href);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-jobs-unit-'));
  try {
    const appended = [];
    let changes = 0;
    const reminderCalls = [];
    const jobs = createJobs({
      config: { click1TimeoutSeconds: 0, reminderIntervalSeconds: 0 },
      helperPath: path.join(tmp, 'missing_helper.ps1'),
      runnerPath: 'C:\\runner.ps1',
      cacheDir: tmp,
      audit: { append: (e) => appended.push(e) },
      reminder: { stop: () => reminderCalls.push('stop'), schedule: () => reminderCalls.push('schedule') },
      onChange: () => {
        changes++;
      },
      onOutput: () => {},
      preflightTimeoutMs: 1000,
    });
    const fields = (id) => ({
      requestId: id,
      mode: 'ScriptText',
      reason: id,
      script: 'echo',
      args: [],
      workDir: 'C:\\Windows',
      encoding: 'auto',
      normalWindow: false,
      targetMeta: null,
      manifestFile: '',
      manifestSha256: 'ab'.repeat(32),
    });
    const fakeRes = () => {
      const r = {
        writes: [],
        writableEnded: false,
        writeHead() {},
        flushHeaders() {},
        write(s) {
          r.writes.push(String(s));
        },
        end() {
          r.writableEnded = true;
        },
      };
      return r;
    };

    const res = fakeRes();
    const j1 = createJob(fields('req-unit-1'));
    jobs.admit(j1, res);
    assert.equal(j1.finished, true);
    assert.equal(j1.outcome, 'RUNNER_INVALID');
    assert.equal(j1.exitCode, 1204);
    assert.equal(appended.length, 1);
    assert.equal(appended[0].requestId, 'req-unit-1');
    assert.equal(res.writableEnded, true);
    assert.ok(res.writes.some((w) => w.includes('event: outcome') && w.includes('RUNNER_INVALID')));
    assert.equal(jobs.active, null);
    assert.ok(changes > 0);

    const run = (event) => {
      const j = createJob({ ...fields('req-unit-ev'), state: 'AWAITING_CLICK1', click1TimeoutSeconds: 0 });
      jobs.handleHelperEvent(j, event);
      return j;
    };
    assert.deepEqual([run({ event: 'exit', exitCode: 3 })].map((j) => [j.outcome, j.exitCode])[0], ['COMPLETED', 3]);
    assert.deepEqual([run({ event: 'exit' })].map((j) => [j.outcome, j.exitCode])[0], ['RUNNER_INVALID', 1204]);
    assert.deepEqual([run({ event: 'exit', exitCode: '0' })].map((j) => [j.outcome, j.exitCode])[0], ['RUNNER_INVALID', 1204]);
    assert.deepEqual([run({ event: 'click1_decision', decision: 'deny' })].map((j) => [j.outcome, j.exitCode])[0], ['DENIED_CLICK1', 1223]);
    assert.deepEqual([run({ event: 'click1_decision', decision: 'timeout' })].map((j) => [j.outcome, j.exitCode])[0], ['TIMEOUT_CLICK1', 1460]);
    assert.deepEqual([run({ event: 'uac_denied' })].map((j) => [j.outcome, j.exitCode])[0], ['DENIED_UAC', 1223]);
    assert.deepEqual([run({ event: 'runner_error', code: 'SHA256_MISMATCH' })].map((j) => [j.outcome, j.exitCode])[0], ['SHA256_MISMATCH', 1205]);
    assert.deepEqual([run({ event: 'runner_error', code: 'OTHER' })].map((j) => [j.outcome, j.exitCode])[0], ['RUNNER_INVALID', 1204]);
    assert.deepEqual([run({ event: 'killed' })].map((j) => [j.outcome, j.exitCode])[0], ['KILLED', 1207]);
    assert.deepEqual([run({ event: 'cancelled' })].map((j) => [j.outcome, j.exitCode])[0], ['CANCELLED', 1201]);
    assert.deepEqual([run({ event: 'preflight_result', ok: false, code: 'E_SESSION_NOT_INTERACTIVE' })].map((j) => [j.outcome, j.exitCode])[0], [
      'SESSION_NOT_INTERACTIVE',
      1202,
    ]);
    assert.equal(run({ event: 'preflight_result', ok: true }).finished, false);
    assert.equal(run({ event: 'uac_started' }).state, 'AWAITING_UAC');
    const uacJob = createJob({ ...fields('req-unit-uac'), state: 'AWAITING_UAC', click1TimeoutSeconds: 0 });
    assert.equal(uacJob.uacApproved, false);
    const changesBeforeUacApproved = changes;
    jobs.handleHelperEvent(uacJob, { event: 'uac_approved' });
    assert.equal(uacJob.uacApproved, true, 'uac_approved in AWAITING_UAC sets uacApproved=true');
    assert.equal(uacJob.state, 'AWAITING_UAC', 'uac_approved must preserve AWAITING_UAC state');
    assert.equal(uacJob.finished, false);
    assert.equal(changes, changesBeforeUacApproved + 1, 'uac_approved must notify UI subscribers');
    const nonUacJob = run({ event: 'uac_approved' });
    assert.equal(nonUacJob.uacApproved, false, 'uac_approved outside AWAITING_UAC must be ignored');
    const running = run({ event: 'runner_connected' });
    assert.equal(running.state, 'RUNNING');
    assert.ok(reminderCalls.includes('schedule'));
    const withOutput = createJob({ ...fields('req-unit-out'), state: 'RUNNING' });
    jobs.handleHelperEvent(withOutput, { event: 'stdout', text: 'hello' });
    jobs.handleHelperEvent(withOutput, { event: 'stderr', text: 'oops' });
    jobs.handleHelperEvent(withOutput, { event: 'stdout', requestId: 'someone-else', text: 'ignored' });
    assert.equal(withOutput.ring.getTailText(), 'hellooops');
    const done = run({ event: 'exit', exitCode: 0 });
    jobs.handleHelperEvent(done, { event: 'killed' });
    assert.equal(done.outcome, 'COMPLETED', 'finalize is idempotent');

    assert.equal(preflightFailureBody({ exitCode: 1203, detail: 'busy' }).outcome, 'SIDECAR_UNAVAILABLE');
    assert.equal(preflightFailureBody({ code: 'E_RUNNER_INVALID' }).exitCode, 1204);
    assert.deepEqual(preflightFailureBody({ code: 'X', exitCode: 1202 }), {
      ok: false,
      outcome: 'SESSION_NOT_INTERACTIVE',
      exitCode: 1202,
      message: 'Arrival pre-flight check failed',
    });
    return 'Jobs unit: fail-closed missing helper, event-to-outcome mapping, idempotent finalize, 409 mapping';
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});


runCase('A5-UNIT-01', 'validatePayload (pure): accepts/normalizes strict IPC v2 payloads (incl. FilePath/ScriptFile), rejects malformed/unknown fields (400)', async () => {
  const { validatePayload } = await import(pathToFileURL(path.join(opts.repoRoot, 'sidecars', 'broker', 'ipc.mjs')).href);
  const good = { protocolVersion: 2, mode: 'ScriptText', reason: '  why  ', script: 'echo', workDir: 'C:\\Windows' };
  const ok = validatePayload(good);
  assert.deepEqual(ok.value, {
    protocolVersion: 2,
    mode: 'ScriptText',
    reason: 'why',
    script: 'echo',
    workDir: 'C:\\Windows',
    args: [],
    encoding: 'auto',
    normalWindow: false,
    callerPlugin: '',
  });
  assert.deepEqual(
    validatePayload({ ...good, callerPlugin: 'cached-ram-build', args: ['a', 'b'], encoding: 'utf16', normalWindow: true }).value,
    {
      protocolVersion: 2,
      mode: 'ScriptText',
      reason: 'why',
      script: 'echo',
      workDir: 'C:\\Windows',
      args: ['a', 'b'],
      encoding: 'utf16',
      normalWindow: true,
      callerPlugin: 'cached-ram-build',
    }
  );
  const fpOk = validatePayload({
    protocolVersion: 2,
    mode: 'FilePath',
    reason: 'run tool',
    workDir: 'C:\\Windows',
    targetMeta: { canonicalPath: 'C:\\Windows\\System32\\cmd.exe' },
  });
  assert.equal(fpOk.value.mode, 'FilePath');
  assert.equal(fpOk.value.script, '');
  assert.equal(validatePayload({ ...good, encoding: 'oem' }).value.encoding, 'oem');
  assert.equal(validatePayload({ ...good, script: '' }).value.script, '');
  assert.deepEqual(validatePayload({ ...good, args: null, encoding: '' }).value.args, []);
  assert.equal(validatePayload({ ...good, args: null, encoding: '' }).value.encoding, 'auto');

  const cases = [
    [null, /JSON object/],
    [[], /JSON object/],
    ['x', /JSON object/],
    [{ mode: 'ScriptText', reason: 'why', script: 'echo', workDir: 'C:\\Windows' }, /protocolVersion must be 2/],
    [{ ...good, protocolVersion: 1 }, /protocolVersion must be 2/],
    [{ ...good, protocolVersion: null }, /protocolVersion must be 2/],
    [{ ...good, protocolVersion: '2' }, /protocolVersion must be 2/],
    [{ ...good, unknownExtraKey: 123 }, /Unknown property 'unknownExtraKey' is not allowed/],
    [{ ...good, callerPlugin: '' }, /callerPlugin must match/],
    [{ ...good, callerPlugin: 'Bad_Plugin' }, /callerPlugin must match/],
    [{ ...good, callerPlugin: 123 }, /callerPlugin must match/],
    [{ ...good, normalWindow: 'yes' }, /normalWindow must be a boolean/],
    [{ ...good, normalWindow: 1 }, /normalWindow must be a boolean/],
    [{ ...good, mode: 'Nope' }, /mode must be/],
    [{ ...good, mode: undefined }, /mode must be/],
    [{ ...good, reason: '   ' }, /reason must be/],
    [{ ...good, reason: 5 }, /reason must be/],
    [{ ...good, script: 5 }, /script must be a string/],
    [{ ...good, script: undefined }, /script must be a string/],
    [{ protocolVersion: 2, mode: 'FilePath', reason: 'fp', script: 'spoof', workDir: 'C:\\Windows', targetMeta: { canonicalPath: 'C:\\Windows\\System32\\cmd.exe' } }, /script is forbidden for FilePath mode/],
    [{ protocolVersion: 2, mode: 'FilePath', reason: 'fp', workDir: 'C:\\Windows' }, /targetMeta is required for FilePath mode/],
    [{ protocolVersion: 2, mode: 'FilePath', reason: 'fp', workDir: 'C:\\Windows', targetMeta: null }, /targetMeta is required for FilePath mode/],
    [{ protocolVersion: 2, mode: 'FilePath', reason: 'fp', workDir: 'C:\\Windows', targetMeta: { canonicalPath: '  ' } }, /targetMeta\.canonicalPath must be a non-empty string/],
    [{ protocolVersion: 2, mode: 'ScriptFile', reason: 'sf', script: 'Write-Output 1', workDir: 'C:\\Windows' }, /targetMeta is required for ScriptFile mode/],
    [{ protocolVersion: 2, mode: 'ScriptFile', reason: 'sf', script: 'Write-Output 1', workDir: 'C:\\Windows', targetMeta: null }, /targetMeta is required for ScriptFile mode/],
    [{ protocolVersion: 2, mode: 'ScriptFile', reason: 'sf', script: 'Write-Output 1', workDir: 'C:\\Windows', encoding: 'oem', targetMeta: { canonicalPath: 'C:\\temp\\a.ps1' } }, /encoding "oem" is not allowed for ScriptFile mode/],
    [{ ...good, workDir: '' }, /workDir must be/],
    [{ ...good, workDir: {} }, /workDir must be/],
    [{ ...good, args: 'a' }, /args must be an array of strings/],
    [{ ...good, args: ['a', 1] }, /args must be an array of strings/],
    [{ ...good, args: [{}] }, /args must be an array of strings/],
    [{ ...good, encoding: 'latin1' }, /encoding must be/],
  ];
  for (const [payload, re] of cases) {
    const r = validatePayload(payload);
    assert.equal(r.value, undefined, JSON.stringify(payload));
    assert.equal(r.error.status, 400);
    assert.match(r.error.message, re, JSON.stringify(payload));
  }
  return 'validatePayload normalized strict IPC v2 payloads and rejected all malformed/unknown fields';
});

await runAndFinish({
  jsonReport: opts.jsonReport,
  concurrency: 4,
  priorityIds: ['A5-T1-02', 'A5-T1-03'],
});
