/**
 * Area 5 (Audit Gzip Archival, Rotation, Reminder, and Helper Transport Cache / EXE Fast Path).
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import zlib from 'node:zlib';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import {
  parseSuiteArgs,
  createSuiteRunner,
  runPs,
  createFakeHelperTransport,
  postUiJson,
  watchStreamUntil,
  createWithBroker,
} from './lib/brokerTestHarness.mjs';

const opts = parseSuiteArgs(process.argv.slice(2));
const { runCase, runAndFinish } = createSuiteRunner('Test-BrokerAuditAndCache.mjs');
const { startBroker, withBroker, mainMjsPath } = await createWithBroker(opts.repoRoot);

runCase('A5-T2-08', 'Step 3: boot -BuildCache <dataDir>\\bin (and .exe skip), idle single-preflight (200 SSE vs 409 no audit/staged), and queued -PreflightOnly', async () => {
  const { computeHelperSourceSha16 } = await import(pathToFileURL(path.join(opts.repoRoot, 'sidecars', 'broker', 'helperProc.mjs')).href);
  const helperDir = path.join(opts.repoRoot, 'sidecars', 'broker', 'helper');
  const sha16 = computeHelperSourceSha16(helperDir);
  const realTemp = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-boot-cache-'));
  const realData = path.join(realTemp, 'data');
  try {
    const tBoot0 = Date.now();
    const bReal = await startBroker({
      dataDir: realData,
      runnerPath: path.join(realTemp, 'missing_runner', 'Invoke-ElevatedRunner.ps1'),
      webPort: 0,
      uiToken: 'tc',
      registerSignalHandlers: false,
      buildCache: true,
      spawnExplorer: () => ({ unref() {} }),
      logger: { info() {}, warn() {}, error() {} },
    });
    const bootMs = Date.now() - tBoot0;
    try {
      assert.ok(bootMs < 4000, `startBroker blocked too long on -BuildCache: ${bootMs} ms`);
      assert.equal(bReal.cacheDir, path.join(realData, 'bin'));
      let builtDll = null;
      const deadline = Date.now() + 25000;
      while (Date.now() < deadline) {
        if (fs.existsSync(bReal.cacheDir)) {
          const hits = fs.readdirSync(bReal.cacheDir).filter((n) => /^AgentElevation\.Helper\.[0-9a-fA-F]{16}\.dll$/.test(n));
          if (hits.length > 0) {
            builtDll = hits[0];
            break;
          }
        }
        await new Promise((r) => setTimeout(r, 150));
      }
      assert.ok(builtDll, 'Boot -BuildCache did not produce AgentElevation.Helper.<sha16>.dll in DATA_DIR\\bin');
    } finally {
      await bReal.close();
    }

    const exePfDir = path.join(realTemp, 'exe_pf');
    const exeData = path.join(realTemp, 'exe_data');
    fs.mkdirSync(exePfDir, { recursive: true });
    fs.writeFileSync(path.join(exePfDir, `AgentElevation.Helper.${sha16}.exe`), Buffer.from('MZstub-exe'));
    const bExeSkip = await startBroker({
      dataDir: exeData,
      runnerPath: path.join(exePfDir, 'Invoke-ElevatedRunner.ps1'),
      allowNonProgramFilesHelperExe: true,
      webPort: 0,
      uiToken: 'tc-exe',
      registerSignalHandlers: false,
      buildCache: true,
      spawnExplorer: () => ({ unref() {} }),
      logger: { info() {}, warn() {}, error() {} },
    });
    try {
      await new Promise((r) => setTimeout(r, 100));
      const dlls = fs.existsSync(bExeSkip.cacheDir) ? fs.readdirSync(bExeSkip.cacheDir) : [];
      assert.equal(dlls.length, 0, `Active hash-matched .exe must skip -BuildCache, found: ${dlls.join(', ')}`);
    } finally {
      await bExeSkip.close();
    }
  } finally {
    fs.rmSync(realTemp, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }

  {
    const spawnLog = [];
    await withBroker(
      {
        stub: { spawnLog, autoApprove: true },
        brokerOpts: { buildCache: true },
      },
      async ({ broker, submitIpc }) => {
        const res = await submitIpc('idle-single-ok');
        assert.equal(res.status, 200);
        assert.match(res.text, /"outcome":"COMPLETED","exitCode":0/);
        assert.equal(spawnLog.filter((l) => l.startsWith('PREFLIGHT_ONLY|')).length, 0, `Idle request must not spawn -PreflightOnly: ${spawnLog.join(', ')}`);
        assert.deepEqual(spawnLog.filter((l) => l.startsWith('INTERACTIVE|')), [`INTERACTIVE|${broker.cacheDir}`]);
        assert.deepEqual(spawnLog.filter((l) => l.startsWith('BUILD_CACHE|')), [`BUILD_CACHE|${broker.cacheDir}`]);
      }
    );
  }

  for (const [pfOpt, expOutcome, expCode, brokerExtra] of [
    ['fail-1202', 'SESSION_NOT_INTERACTIVE', 1202, {}],
    ['fail-1204', 'RUNNER_INVALID', 1204, {}],
    [{ sleepMs: 15000 }, 'SIDECAR_UNAVAILABLE', 1203, { preflightTimeoutMs: 600 }],
  ]) {
    const spawnLog = [];
    await withBroker(
      {
        stub: { spawnLog, preflight: pfOpt },
        brokerOpts: brokerExtra,
      },
      async ({ dataDir, broker, postIpc, postUi }) => {
        const r = await postIpc({ protocolVersion: 2, mode: 'ScriptText', reason: `idle-${expCode}`, script: 'Write-Output 1', workDir: 'C:\\Windows' });
        assert.equal(r.status, 409);
        const j = await r.json();
        assert.equal(j.ok, false);
        assert.equal(j.outcome, expOutcome);
        assert.equal(j.exitCode, expCode);
        assert.equal(fs.existsSync(path.join(dataDir, 'audit.jsonl')), false, `Idle 409 (${expCode}) must not create audit.jsonl`);
        assert.deepEqual(fs.readdirSync(path.join(dataDir, 'staged')), [], `Idle 409 (${expCode}) leaked staged manifest`);
        const st = (await postUi('/api/state', {})).json;
        assert.equal(st.activeJob, null);
        assert.deepEqual(st.audit, []);
        assert.equal(spawnLog.filter((l) => l.startsWith('PREFLIGHT_ONLY|')).length, 0);
        assert.deepEqual(spawnLog, [`INTERACTIVE|${broker.cacheDir}`]);
      }
    );
  }

  {
    const spawnLog = [];
    await withBroker({ stub: { spawnLog, preflight: 'ok', preflightOnly: 'ok' } }, async ({ broker, postUi, watchStream, openSse }) => {
      const s1 = await openSse('RUN_QUICK q-idle-1');
      const st1 = await watchStream(0, (sr) => sr.state.activeJob?.click1Shown === true);
      const id1 = st1.state.activeJob.requestId;

      const s2 = await openSse('RUN_QUICK q-queued-2');
      const st2 = await watchStream(st1.seq, (sr) => sr.state.queue.length === 1);
      const id2 = st2.state.queue[0].requestId;

      await postUi('/api/action', { action: 'approve', requestId: id1 });
      assert.match(await s1.textPromise, /"outcome":"COMPLETED","exitCode":0/);

      await watchStream(st2.seq, (sr) => sr.state.activeJob?.requestId === id2 && sr.state.activeJob?.click1Shown === true);
      await postUi('/api/action', { action: 'approve', requestId: id2 });
      assert.match(await s2.textPromise, /"outcome":"COMPLETED","exitCode":0/);

      assert.deepEqual(spawnLog, [`INTERACTIVE|${broker.cacheDir}`, `PREFLIGHT_ONLY|${broker.cacheDir}`, `INTERACTIVE|${broker.cacheDir}`]);
    });
  }

  {
    const spawnLog = [];
    await withBroker({ stub: { spawnLog, preflight: 'ok', preflightOnly: 'fail-1204' } }, async ({ dataDir, broker, postIpc, postUi, watchStream, openSse }) => {
      const s1 = await openSse('RUN_QUICK keep-active');
      const st1 = await watchStream(0, (sr) => sr.state.activeJob?.click1Shown === true);
      const id1 = st1.state.activeJob.requestId;

      const r2 = await postIpc({ protocolVersion: 2, mode: 'ScriptText', reason: 'queued-bad-runner', script: '1', workDir: 'C:\\Windows' });
      assert.equal(r2.status, 409);
      const j2 = await r2.json();
      assert.equal(j2.outcome, 'RUNNER_INVALID');
      assert.equal(j2.exitCode, 1204);
      assert.equal((await postUi('/api/state', {})).json.queue.length, 0);

      await postUi('/api/action', { action: 'approve', requestId: id1 });
      assert.match(await s1.textPromise, /"outcome":"COMPLETED","exitCode":0/);

      const audits = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
      assert.equal(audits.length, 1);
      assert.equal(audits[0].requestId, id1);
      assert.deepEqual(spawnLog, [`INTERACTIVE|${broker.cacheDir}`, `PREFLIGHT_ONLY|${broker.cacheDir}`]);
    });
  }

  return 'Verified non-blocking boot -BuildCache (.exe skip + missing-runner fallback), idle single-preflight, and queued -PreflightOnly';
});

runCase('A5-REPO-04', 'Real startBroker archive-audit gzip archival (UTF-8 round-trip), truncation, active/queued preservation, and empty clear', async () => {
  return await withBroker(
    {
      stub: {},
      beforeStart: ({ dataDir }) => {
        const s1 = { requestId: 'req-seed-1', reason: '状态/测试 utf8 entry 1', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:01:00.000Z', workDir: 'C:\\Windows', manifestSha256: '11'.repeat(32) };
        const s2 = { requestId: 'req-seed-2', reason: 'seed entry 2', outcome: 'DENIED_CLICK1', exitCode: 1223, finishedAt: '2026-11-24T01:02:00.000Z', workDir: 'C:\\Windows', manifestSha256: '22'.repeat(32) };
        fs.writeFileSync(path.join(dataDir, 'audit.jsonl'), JSON.stringify(s1) + '\n' + JSON.stringify(s2) + '\n', 'utf8');
      },
    },
    async ({ dataDir, broker, postUi, watchStream, openSse }) => {
      const st0 = (await postUi('/api/state', {})).json;
      assert.equal(st0.audit.length, 2);

      const sse1 = await openSse('keep-running');
      const stC1 = await watchStream(st0.seq, (sr) => sr.state.activeJob?.click1Shown === true);
      const req1Id = stC1.state.activeJob.requestId;
      await postUi('/api/action', { action: 'approve', requestId: req1Id });
      const stRun = await watchStream(stC1.seq, (sr) => sr.state.activeJob?.state === 'RUNNING');

      const sse2 = await openSse('keep-queued');
      const stQ = await watchStream(stRun.seq, (sr) => sr.state.queue.length === 1);
      const req2Id = stQ.state.queue[0].requestId;

      const clearRes = (await postUi('/api/action', { action: 'archive-audit' })).json;
      assert.equal(clearRes.ok, true);
      assert.equal(clearRes.clearedCount, 2);
      assert.match(clearRes.archiveName, /^audit-[A-Za-z0-9._-]+\.jsonl\.gz$/);
      assert.ok(clearRes.archivePath && fs.existsSync(clearRes.archivePath));
      assert.equal(clearRes.state.audit.length, 0);
      assert.equal(clearRes.state.activeJob?.requestId, req1Id);
      assert.equal(clearRes.state.queue.length, 1);
      assert.equal(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8'), '');

      const gunzipped = zlib.gunzipSync(fs.readFileSync(clearRes.archivePath)).toString('utf8');
      assert.equal(gunzipped.includes('状态/测试 utf8 entry 1'), true);
      assert.equal(gunzipped.includes('req-seed-2'), true);
      const readBack = (await postUi('/api/action', { action: 'read-audit-archive', name: clearRes.archiveName })).json;
      assert.deepEqual(
        readBack.entries.map((e) => e.requestId),
        ['req-seed-2', 'req-seed-1']
      );

      const archivesBefore = fs.readdirSync(broker.archiveDir);
      const emptyRes = (await postUi('/api/action', { action: 'archive-audit' })).json;
      assert.equal(emptyRes.clearedCount, 0);
      assert.equal(emptyRes.archivePath, null);
      assert.deepEqual(fs.readdirSync(broker.archiveDir), archivesBefore);

      await postUi('/api/action', { action: 'cancel', requestId: req2Id });
      await postUi('/api/action', { action: 'kill', requestId: req1Id });
      await Promise.all([sse1.textPromise, sse2.textPromise]);
      assert.equal(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).filter(Boolean).length, 2);
      return 'Verified in-process gzip archive, UTF-8 round-trip, ongoing preservation, and empty clear';
    }
  );
});

runCase('A5-REPO-05', 'Real startBroker DI open-audit-archives creates ARCHIVE_DIR, enforces X-Sidecar-Token, and mocks Explorer', async () => {
  const mainNoComments = fs.readFileSync(mainMjsPath, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.equal(/(NO_EXPLORER|SKIP_EXPLORER|DISABLE_EXPLORER|MOCK_EXPLORER)/i.test(mainNoComments), false);

  const spawnCalls = [];
  let unrefCalled = 0;
  return await withBroker(
    {
      brokerOpts: {
        spawnExplorer: (cmd, args, sOpts) => {
          spawnCalls.push({ cmd, args, opts: sOpts });
          return {
            unref: () => {
              unrefCalled++;
            },
          };
        },
      },
    },
    async ({ broker, postUi }) => {
      assert.equal(fs.existsSync(broker.archiveDir), false);
      assert.equal((await postUi('/api/action', { action: 'open-audit-archives' }, '')).status, 401);
      assert.equal(spawnCalls.length, 0);

      const auth = await postUi('/api/action', { action: 'open-audit-archives' });
      assert.equal(auth.status, 200);
      assert.equal(auth.json.ok, true);
      assert.equal(auth.json.archiveDir, broker.archiveDir);
      assert.equal(fs.existsSync(broker.archiveDir), true);
      assert.equal(spawnCalls.length, 1);
      assert.equal(spawnCalls[0].cmd, 'explorer.exe');
      assert.deepEqual(spawnCalls[0].args, [broker.archiveDir]);
      assert.deepEqual(spawnCalls[0].opts, { detached: true, stdio: 'ignore', windowsHide: false });
      assert.equal(unrefCalled, 1);
      assert.equal('sidecarInfo' in (await postUi('/api/state', {})).json, false, 'snapshot must not leak sidecar paths');
      return 'Verified startBroker DI, 401 auth gate, ARCHIVE_DIR creation, and mocked explorer.exe launch';
    }
  );
});

runCase('A5-REPO-06', 'Real startBroker one-shot setTimeout reminder re-arm from last dismissal and cancel on config/finish', async () => {
  const reminderTimes = [];
  return await withBroker(
    {
      stub: { reminderTimes, dismissFirstReminderMs: 200 },
      brokerOpts: { reminderIntervalMs: 900 },
    },
    async ({ postUi, watchStream, openSse }) => {
      await postUi('/api/action', { action: 'save-config', config: { reminderIntervalSeconds: 2 } });

      const sse1 = await openSse('rem-run-1');
      const stC1 = await watchStream(0, (sr) => sr.state.activeJob?.click1Shown === true);
      const req1Id = stC1.state.activeJob.requestId;
      await postUi('/api/action', { action: 'approve', requestId: req1Id });
      const stRun = await watchStream(stC1.seq, (sr) => sr.state.activeJob?.state === 'RUNNING');

      const sse2 = await openSse('rem-queue-2');
      const stShown1 = await watchStream(stRun.seq, (sr) => sr.state.reminder?.active === true);
      const stDismiss1 = await watchStream(stShown1.seq, (sr) => sr.state.reminder?.active === false);
      const tDismiss1 = Date.now();

      await new Promise((r) => setTimeout(r, 500));
      assert.equal(reminderTimes.length, 1, '2nd reminder spawned prematurely');

      const stShown2 = await watchStream(stDismiss1.seq, (sr) => sr.state.reminder?.active === true);
      const sse3 = await openSse('rem-queue-3');
      const stQ3 = await watchStream(stShown2.seq, (sr) => sr.state.queue.length === 2);

      const tDismiss2 = Date.now();
      const dRes = await postUi('/api/action', { action: 'dismiss-reminder' });
      assert.equal(dRes.json.state.reminder.active, false);

      await new Promise((r) => setTimeout(r, 500));
      assert.equal(reminderTimes.length, 2, '3rd reminder spawned prematurely');

      await watchStream(Math.max(stQ3.seq, dRes.json.seq), (sr) => sr.state.reminder?.active === true);
      assert.equal(reminderTimes.length, 3);
      assert.ok(reminderTimes[1] - tDismiss1 >= 800, `2nd reminder early: ${reminderTimes[1] - tDismiss1}ms`);
      assert.ok(reminderTimes[2] - tDismiss2 >= 800, `3rd reminder early: ${reminderTimes[2] - tDismiss2}ms`);

      await postUi('/api/action', { action: 'dismiss-reminder' });
      await postUi('/api/action', { action: 'save-config', config: { reminderIntervalSeconds: 0 } });
      await new Promise((r) => setTimeout(r, 1100));
      assert.equal(reminderTimes.length, 3, 'reminderIntervalSeconds=0 must disable reminders even with reminderIntervalMs override');

      await postUi('/api/action', { action: 'save-config', config: { reminderIntervalSeconds: 2 } });
      for (const q of (await postUi('/api/state', {})).json.queue) {
        await postUi('/api/action', { action: 'cancel', requestId: q.requestId });
      }
      await postUi('/api/action', { action: 'kill', requestId: req1Id });
      await Promise.all([sse1.textPromise, sse2.textPromise, sse3.textPromise]);
      await new Promise((r) => setTimeout(r, 1100));
      assert.equal(reminderTimes.length, 3);
      return `Verified one-shot reminder timings (+${reminderTimes[1] - tDismiss1}ms native, +${reminderTimes[2] - tDismiss2}ms UI) & cancel`;
    }
  );
});

runCase('A5-REPO-08', 'Real startBroker list-audit-archives, auditArchiveCount, archive-audit -> read-audit-archive round-trip parity, and removed-action 400 rejections', async () => {
  const eBase = {
    requestId: 'req-rt-0',
    createdAt: '2026-11-24T00:59:50.000Z',
    startedAt: '2026-11-24T00:59:51.000Z',
    finishedAt: '2026-11-24T01:00:00.000Z',
    mode: 'ScriptText',
    reason: 'rotated utf8 状态',
    workDir: 'C:\\Windows',
    args: ['--flag'],
    encoding: 'utf8',
    normalWindow: false,
    targetMeta: null,
    attribution: { agentLabel: 'Antigravity', workspace: 'ws', conversationId: 'conv-1', stepIndex: 1 },
    manifestSha256: '00'.repeat(32),
    outcome: 'COMPLETED',
    exitCode: 0,
    message: 'done',
    scriptPreview: 'Write-Output "状态"',
    outputTail: '状态',
  };
  const eLive1 = { ...eBase, requestId: 'req-rt-1', finishedAt: '2026-11-24T01:01:00.000Z', reason: 'live entry 1' };
  const eLive2 = { ...eBase, requestId: 'req-rt-2', finishedAt: '2026-11-24T01:02:00.000Z', reason: 'live entry 2', outcome: 'DENIED_CLICK1', exitCode: 1223 };
  return await withBroker(
    {
      beforeStart: ({ dataDir }) => {
        fs.writeFileSync(path.join(dataDir, 'audit.jsonl'), JSON.stringify(eLive1) + '\n' + JSON.stringify(eLive2) + '\n', 'utf8');
      },
    },
    async ({ broker, dataDir, postUi }) => {
      assert.equal((await postUi('/api/action', { action: 'list-audit-archives' }, '')).status, 401);
      const emptyList = await postUi('/api/action', { action: 'list-audit-archives' });
      assert.deepEqual(emptyList.json, { ok: true, archives: [], auditArchiveCount: 0 });
      assert.equal(fs.existsSync(broker.archiveDir), false);

      const arch1 = await postUi('/api/action', { action: 'archive-audit' });
      assert.equal(arch1.json.clearedCount, 2);
      assert.deepEqual((await postUi('/api/action', { action: 'read-audit-archive', name: arch1.json.archiveName })).json.entries, [eLive2, eLive1]);

      const eLive3 = { ...eBase, requestId: 'req-rt-3', finishedAt: '2026-11-24T02:00:00.000Z', reason: 'second batch' };
      fs.writeFileSync(path.join(dataDir, 'audit.jsonl'), JSON.stringify(eLive3) + '\n', 'utf8');
      const arch2 = await postUi('/api/action', { action: 'archive-audit' });
      fs.writeFileSync(path.join(broker.archiveDir, 'notes.txt'), 'ignore', 'utf8');
      fs.writeFileSync(path.join(broker.archiveDir, 'bad.zip'), 'ignore', 'utf8');
      fs.utimesSync(path.join(broker.archiveDir, arch1.json.archiveName), new Date('2026-11-24T01:00:00.000Z'), new Date('2026-11-24T01:00:00.000Z'));
      fs.utimesSync(path.join(broker.archiveDir, arch2.json.archiveName), new Date('2026-11-24T02:00:00.000Z'), new Date('2026-11-24T02:00:00.000Z'));

      const listRes = await postUi('/api/action', { action: 'list-audit-archives' });
      assert.deepEqual(
        listRes.json.archives.map((a) => a.name),
        [arch2.json.archiveName, arch1.json.archiveName]
      );
      assert.deepEqual((await postUi('/api/action', { action: 'read-audit-archive', name: arch2.json.archiveName })).json.entries, [eLive3]);

      for (const removedAction of ['clear-audit', 'approve-click1']) {
        const badAct = await postUi('/api/action', { action: removedAction, requestId: 'req-rt-1' });
        assert.equal(badAct.status, 400, `Removed action ${removedAction} must return 400`);
        assert.match(String(badAct.json?.error || ''), /Unknown action/i);
      }
      return 'Verified list-audit-archives, archive-audit round-trip, filtering, newest-first sort, and removed-action 400 rejections';
    }
  );
});

runCase('A5-REPO-09', 'gzip archive reader round-trip: UTF-8, newest-first order, malformed/non-object lines skipped', async () => {
  const rec1 = { requestId: 'g-1', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:00:00.000Z', reason: 'first' };
  const rec2 = { requestId: 'g-2', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T02:00:00.000Z', reason: 'second utf8 测试' };
  const gzName = 'audit-2026-11-24T03-00-00-000Z-cafe.jsonl.gz';
  return await withBroker(
    {
      beforeStart: ({ dataDir }) => {
        const archiveDir = path.join(dataDir, 'archives');
        fs.mkdirSync(archiveDir, { recursive: true });
        const text = JSON.stringify(rec1) + '\nnot json\n[1,2]\n\n' + JSON.stringify(rec2) + '\r\n';
        fs.writeFileSync(path.join(archiveDir, gzName), zlib.gzipSync(Buffer.from(text, 'utf8')));
      },
    },
    async ({ postUi }) => {
      const r = await postUi('/api/action', { action: 'read-audit-archive', name: gzName });
      assert.equal(r.status, 200);
      assert.deepEqual(r.json.entries, [rec2, rec1]);
      assert.equal(r.json.name, gzName);
      return 'Verified gzip round-trip, newest-first ordering, and malformed-line skipping';
    }
  );
});

runCase('A5-REPO-10', 'read-audit-archive & list-audit-archives security: 401 token, traversal/regex 400, missing 404, NTFS junction rejection', async () => {
  return await withBroker(
    {
      beforeStart: ({ tempRoot, dataDir }) => {
        const outsideDir = path.join(tempRoot, 'outside');
        const archiveDir = path.join(dataDir, 'archives');
        fs.mkdirSync(archiveDir, { recursive: true });
        fs.mkdirSync(outsideDir, { recursive: true });
        fs.writeFileSync(path.join(outsideDir, 'audit-2026-11-24T00-00-00-000Z-out1.jsonl.gz'), zlib.gzipSync(Buffer.from('{"requestId":"escape"}\n')));
        fs.symlinkSync(outsideDir, path.join(archiveDir, 'audit-junction-dir.jsonl.gz'), 'junction');
      },
    },
    async ({ tempRoot, broker, postUi }) => {
      assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-valid.jsonl.gz' }, '')).status, 401);
      for (const bad of [
        undefined,
        null,
        123,
        '',
        '../audit-x.jsonl.gz',
        '..\\audit-x.jsonl.gz',
        'sub/audit-x.jsonl.gz',
        'audit-x.jsonl.gz\0.jsonl.gz',
        'not-audit.jsonl.gz',
        'audit-a b.jsonl.gz',
        'audit-x.txt',
        'audit-x.zip',
        'audit-x.jsonl',
        'audit-..jsonl.gz',
      ]) {
        assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: bad })).status, 400, `Expected 400 for ${JSON.stringify(bad)}`);
      }
      assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-2099-01-01T00-00-00-000Z-dead.jsonl.gz' })).status, 404);
      assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-junction-dir.jsonl.gz' })).status, 400);
      assert.deepEqual((await postUi('/api/action', { action: 'list-audit-archives' })).json.archives, []);

      fs.rmSync(broker.archiveDir, { recursive: true, force: true });
      fs.symlinkSync(path.join(tempRoot, 'outside'), broker.archiveDir, 'junction');
      assert.equal((await postUi('/api/action', { action: 'list-audit-archives' })).status, 400);
      assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-2026-11-24T00-00-00-000Z-out1.jsonl.gz' })).status, 400);
      return 'Verified 401 auth, 400 traversal/regex, 404 missing, and NTFS junction rejection';
    }
  );
});

runCase('A5-REPO-11', 'Anti-gzip-bomb (maxOutputLength 16 MiB, 413) and corrupt/truncated/empty gzip rejection (422) without crash', async () => {
  return await withBroker(
    {
      beforeStart: ({ dataDir }) => {
        const archiveDir = path.join(dataDir, 'archives');
        fs.mkdirSync(archiveDir, { recursive: true });
        fs.writeFileSync(path.join(archiveDir, 'audit-bomb.jsonl.gz'), zlib.gzipSync(Buffer.alloc(17 * 1024 * 1024, 0x41)));
        fs.writeFileSync(path.join(archiveDir, 'audit-edge-ok.jsonl.gz'), zlib.gzipSync(Buffer.from('{"x":1}\n')));
        fs.writeFileSync(path.join(archiveDir, 'audit-corrupt.jsonl.gz'), Buffer.from('this is not gzip data'));
        const good = zlib.gzipSync(Buffer.from('{"x":1}\n'.repeat(1000)));
        fs.writeFileSync(path.join(archiveDir, 'audit-truncated.jsonl.gz'), good.subarray(0, good.length - 12));
        const flipped = Buffer.from(good);
        flipped[flipped.length - 6] ^= 0xff;
        fs.writeFileSync(path.join(archiveDir, 'audit-bad-crc.jsonl.gz'), flipped);
        fs.writeFileSync(path.join(archiveDir, 'audit-empty.jsonl.gz'), Buffer.alloc(0));
      },
    },
    async ({ postUi }) => {
      assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-bomb.jsonl.gz' })).status, 413);
      assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-edge-ok.jsonl.gz' })).status, 200);
      for (const n of ['audit-corrupt.jsonl.gz', 'audit-truncated.jsonl.gz', 'audit-bad-crc.jsonl.gz', 'audit-empty.jsonl.gz']) {
        assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: n })).status, 422, n);
      }
      assert.equal((await postUi('/api/state', {})).status, 200);
      return 'Verified gzip bomb cap (413) and corrupt/truncated/CRC/empty rejections (422) without crash';
    }
  );
});

runCase('A5-REPO-12', 'Unified line-threshold auto-archive rotation (env & options), Live reset, SSE stream, gzip content, and restart persistence', async () => {
  const prevEnvLines = process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES;
  const prevEnvBytes = process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES;
  try {
    process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES = '3';
    delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES;

    const persistRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-rot-persist-'));
    try {
      const data1 = path.join(persistRoot, 'data1');
      const fakeTransport = createFakeHelperTransport({ cacheDir: path.join(data1, 'bin'), autoApprove: true });
      const b1 = await startBroker({
        dataDir: data1,
        helperTransport: fakeTransport,
        webPort: 0,
        uiToken: 't1',
        registerSignalHandlers: false,
        buildCache: false,
        spawnExplorer: () => ({ unref() {} }),
        logger: { info() {}, warn() {}, error() {} },
      });
      const submit = (b, reason) =>
        fetch(`http://127.0.0.1:${b.ipcPort}/ipc/requests`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${b.ipcBearerToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ protocolVersion: 2, mode: 'ScriptText', reason, script: 'Write-Output 1', args: [], workDir: 'C:\\Windows', encoding: 'auto' }),
        }).then((r) => r.text());

      await submit(b1, 'line-rot-1 状态');
      await submit(b1, 'line-rot-2 测试');
      assert.equal(fs.existsSync(b1.archiveDir), false);
      const st2 = (await postUiJson(b1.webPort, 't1', '/api/state', {})).json;
      assert.equal(st2.audit.length, 2);

      const [sr] = await Promise.all([
        watchStreamUntil(b1.webPort, 't1', st2.seq, (s) => s.state.activeJob === null && s.state.auditArchives?.length === 1),
        submit(b1, 'line-rot-3 触发'),
      ]);
      assert.deepEqual(sr.state.audit, []);
      const gzName = sr.state.auditArchives[0].name;
      assert.match(gzName, /\.jsonl\.gz$/);
      assert.equal(fs.statSync(path.join(data1, 'audit.jsonl')).size, 0);
      assert.equal(fs.readdirSync(data1).filter((n) => /^audit\..*\.jsonl$/i.test(n)).length, 0);

      const read1 = await postUiJson(b1.webPort, 't1', '/api/action', { action: 'read-audit-archive', name: gzName });
      assert.deepEqual(
        read1.json.entries.map((e) => e.reason),
        ['line-rot-3 触发', 'line-rot-2 测试', 'line-rot-1 状态']
      );

      const gunzipped = zlib.gunzipSync(fs.readFileSync(path.join(b1.archiveDir, gzName))).toString('utf8');
      assert.equal(gunzipped.includes('line-rot-1 状态'), true);

      await submit(b1, 'post-rot-4');
      await b1.close();

      const bRestart = await startBroker({
        dataDir: data1,
        helperTransport: fakeTransport,
        webPort: 0,
        uiToken: 't1',
        registerSignalHandlers: false,
        buildCache: false,
        logger: { info() {}, warn() {}, error() {} },
      });
      try {
        const stR = (await postUiJson(bRestart.webPort, 't1', '/api/state', {})).json;
        assert.equal(stR.audit.length, 1);
        assert.equal(stR.audit[0].reason, 'post-rot-4');
        assert.equal(stR.auditArchives.length, 1);
      } finally {
        await bRestart.close();
      }
    } finally {
      fs.rmSync(persistRoot, { recursive: true, force: true });
    }

    process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES = '99';
    await withBroker({ stub: { autoApprove: true }, brokerOpts: { auditRotateMaxLines: 2 } }, async ({ postUi, submitIpc }) => {
      await submitIpc('opt-line-1');
      assert.equal((await postUi('/api/state', {})).json.audit.length, 1);
      await submitIpc('opt-line-2');
      const stOpt = (await postUi('/api/state', {})).json;
      assert.deepEqual(stOpt.audit, []);
      assert.equal(stOpt.auditArchives.length, 1);
      const readOpt = await postUi('/api/action', { action: 'read-audit-archive', name: stOpt.auditArchives[0].name });
      assert.deepEqual(
        readOpt.json.entries.map((e) => e.reason),
        ['opt-line-2', 'opt-line-1']
      );
    });
    return 'Verified line-threshold auto-archive rotation (env + options), SSE stream, gzip content, and restart persistence';
  } finally {
    if (prevEnvLines === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES;
    else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES = prevEnvLines;
    if (prevEnvBytes === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES;
    else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES = prevEnvBytes;
  }
}, { serial: true });

runCase('A5-REPO-13', 'Byte-threshold auto-archive rotation below line limit, and invalid threshold fallback (200 / 5 MiB)', async () => {
  const prevEnvLines = process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES;
  const prevEnvBytes = process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES;
  try {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-rot-bytes-'));
    const openBrokers = [];
    try {
      const mk = async (name, envLines, envBytes, opt = {}) => {
        const dataDir = path.join(tempRoot, name);
        fs.mkdirSync(dataDir, { recursive: true });
        if (envLines === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES;
        else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES = envLines;
        if (envBytes === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES;
        else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES = envBytes;
        const fakeTransport = createFakeHelperTransport({ cacheDir: path.join(dataDir, 'bin'), autoApprove: true });
        const b = await startBroker({
          dataDir,
          helperTransport: fakeTransport,
          webPort: 0,
          uiToken: 'tb',
          registerSignalHandlers: false,
          buildCache: false,
          preflightTimeoutMs: 25000,
          logger: { info() {}, warn() {}, error() {} },
          ...opt.brokerOpts,
        });
        openBrokers.push(b);
        return { b, dataDir };
      };
      const submit = async (b, reason, script) => {
        const r = await fetch(`http://127.0.0.1:${b.ipcPort}/ipc/requests`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${b.ipcBearerToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ protocolVersion: 2, mode: 'ScriptText', reason, script, args: [], workDir: 'C:\\Windows', encoding: 'auto' }),
        });
        assert.equal(r.status, 200, `Expected 200 SSE for ${reason}, got ${r.status}`);
        return await r.text();
      };

      const envCtx = await mk('env', '200', '1800');
      const optCtx = await mk('opt', undefined, undefined, { brokerOpts: { auditRotateMaxLines: 200, auditRotateMaxBytes: 1500 } });
      const inv1 = await mk('inv-env', '0', '-5');
      const inv2 = await mk('inv-nan', 'abc', '', { brokerOpts: { auditRotateMaxLines: NaN, auditRotateMaxBytes: Infinity } });
      const inv3 = await mk('inv-flt', undefined, undefined, { brokerOpts: { auditRotateMaxLines: 1.5, auditRotateMaxBytes: 'abc' } });

      await Promise.all([
        (async () => {
          const big = 'B'.repeat(2200);
          await submit(envCtx.b, 'byte-rot-env', big);
          const st = (await postUiJson(envCtx.b.webPort, 'tb', '/api/state', {})).json;
          assert.equal(st.audit.length, 0);
          assert.equal(st.auditArchives.length, 1);
          assert.equal(fs.statSync(path.join(envCtx.dataDir, 'audit.jsonl')).size, 0);
        })(),
        (async () => {
          await submit(optCtx.b, 'byte-rot-opt', 'C'.repeat(1800));
          const st = (await postUiJson(optCtx.b.webPort, 'tb', '/api/state', {})).json;
          assert.equal(st.audit.length, 0);
          assert.equal(st.auditArchives.length, 1);
        })(),
        ...([inv1, inv2, inv3].map(async (ctx, i) => {
          await submit(ctx.b, `fallback-${i}-1`, 'D'.repeat(200));
          await submit(ctx.b, `fallback-${i}-2`, 'E'.repeat(200));
          assert.equal((await postUiJson(ctx.b.webPort, 'tb', '/api/state', {})).json.auditArchives.length, 0);
        })),
      ]);
      return 'Verified byte-threshold auto-archive rotation (env + options) and invalid threshold fallback';
    } finally {
      await Promise.all(openBrokers.map((b) => b.close()));
      fs.rmSync(tempRoot, { recursive: true, force: true });
    }
  } finally {
    if (prevEnvLines === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES;
    else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES = prevEnvLines;
    if (prevEnvBytes === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES;
    else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES = prevEnvBytes;
  }
}, { serial: true });

runCase('A5-INC-02', 'In-memory audit counters: seeded at load, correct across rotate/clear/restart without re-reading the file', async () => {
  const mkEntry = (n) =>
    JSON.stringify({
      requestId: `seed-${n}`,
      createdAt: '2026-11-24T00:00:00.000Z',
      finishedAt: '2026-11-24T00:00:0' + n + '.000Z',
      mode: 'ScriptText',
      reason: `seed ${n}`,
      workDir: 'C:\\Windows',
      args: [],
      encoding: 'auto',
      manifestSha256: '00'.repeat(32),
      outcome: 'COMPLETED',
      exitCode: 0,
      message: 'done',
      scriptPreview: '',
      outputTail: '',
    });
  return await withBroker(
    {
      stub: { autoApprove: true },
      brokerOpts: { auditRotateMaxLines: 3 },
      beforeStart: ({ dataDir }) => fs.writeFileSync(path.join(dataDir, 'audit.jsonl'), mkEntry(1) + '\n' + mkEntry(2) + '\n', 'utf8'),
    },
    async ({ postUi, submitIpc, dataDir }) => {
      const s0 = (await postUi('/api/state', {})).json;
      assert.equal(s0.audit.length, 2, 'seeded audit entries loaded');
      assert.equal((await submitIpc('inc02-a')).status, 200);
      const s1 = (await postUi('/api/state', {})).json;
      assert.deepEqual(s1.audit, []);
      assert.equal(s1.auditArchives.length, 1);
      assert.ok(s1.auditSeq > s0.auditSeq);
      assert.equal(fs.statSync(path.join(dataDir, 'audit.jsonl')).size, 0);
      const rd = await postUi('/api/action', { action: 'read-audit-archive', name: s1.auditArchives[0].name });
      assert.equal(rd.json.entries.length, 3);
      assert.equal((await submitIpc('inc02-b')).status, 200);
      assert.equal((await submitIpc('inc02-c')).status, 200);
      const s2 = (await postUi('/api/state', {})).json;
      assert.equal(s2.audit.length, 2);
      assert.equal(s2.auditArchives.length, 1);
      assert.equal((await submitIpc('inc02-d')).status, 200);
      const s3 = (await postUi('/api/state', {})).json;
      assert.equal(s3.audit.length, 0);
      assert.equal(s3.auditArchives.length, 2);
      assert.equal((await submitIpc('inc02-e')).status, 200);
      const clr = await postUi('/api/action', { action: 'archive-audit' });
      assert.equal(clr.json.clearedCount, 1);
      assert.ok(clr.json.state.auditSeq > s3.auditSeq);
      assert.equal((await submitIpc('inc02-f')).status, 200);
      assert.equal((await submitIpc('inc02-g')).status, 200);
      const s4 = (await postUi('/api/state', {})).json;
      assert.equal(s4.audit.length, 2, 'clear must reset the line counter');
      assert.equal(s4.auditArchives.length, 3);
      const s5 = (await postUi('/api/state', {})).json;
      assert.equal(s5.auditSeq, s4.auditSeq);
      return 'Verified seeded, rotate-reset, clear-reset line counters and auditSeq monotonicity';
    }
  );
});

runCase('A5-REPO-15', 'helperProc.mjs .exe fast-path, -BuildCache skip, ProgramFiles trust boundary, missing/ENOENT fallback, and reparse/EACCES fail-closed (1204)', async () => {
  const { computeHelperSourceSha16, createHelperTransport } = await import(
    pathToFileURL(path.join(opts.repoRoot, 'sidecars', 'broker', 'helperProc.mjs')).href
  );
  const helperDir = path.join(opts.repoRoot, 'sidecars', 'broker', 'helper');
  const helperPath = path.join(opts.repoRoot, 'sidecars', 'broker', 'broker_helper.ps1');
  const sha16 = computeHelperSourceSha16(helperDir);
  assert.match(sha16, /^[0-9a-f]{16}$/);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-exe-fastpath-'));
  let deniedExe = null;
  try {
    const pfDir = path.join(tmpRoot, 'CustomPf', 'AgentElevation');
    const cacheDir = path.join(tmpRoot, 'cache_bin');
    fs.mkdirSync(pfDir, { recursive: true });
    fs.mkdirSync(cacheDir, { recursive: true });
    const runnerPath = path.join(pfDir, 'Invoke-ElevatedRunner.ps1');
    fs.writeFileSync(runnerPath, '# dummy runner\r\n', 'utf8');
    const exeName = `AgentElevation.Helper.${sha16}.exe`;
    const exePath = path.join(pfDir, exeName);

    const stubCs = `
using System;
using System.IO;
using System.Text;
public static class StubHelperExe {
    public static int Main(string[] args) {
        Console.OutputEncoding = new UTF8Encoding(false);
        foreach (string a in args) {
            if (a == "--preflight-only") {
                Console.WriteLine("{\\"ok\\":true,\\"code\\":\\"OK\\",\\"exitCode\\":0,\\"detail\\":\\"exe-fast-path\\"}");
                return 0;
            }
        }
        string line;
        while ((line = Console.In.ReadLine()) != null) {
            if (line.Contains("\\"start_request\\"")) {
                int i = line.IndexOf("\\"requestId\\":\\"");
                string reqId = "req";
                if (i >= 0) {
                    int s = i + 13;
                    int e = line.IndexOf('"', s);
                    if (e > s) reqId = line.Substring(s, e - s);
                }
                Console.WriteLine("{\\"event\\":\\"preflight_result\\",\\"requestId\\":\\"" + reqId + "\\",\\"ok\\":true,\\"code\\":\\"OK\\",\\"exitCode\\":0,\\"detail\\":\\"exe-fast-path\\"}");
                Console.WriteLine("{\\"event\\":\\"click1_shown\\",\\"requestId\\":\\"" + reqId + "\\"}");
                Console.WriteLine("{\\"event\\":\\"uac_started\\",\\"requestId\\":\\"" + reqId + "\\"}");
                Console.WriteLine("{\\"event\\":\\"runner_connected\\",\\"requestId\\":\\"" + reqId + "\\"}");
                Console.WriteLine("{\\"event\\":\\"stdout\\",\\"requestId\\":\\"" + reqId + "\\",\\"text\\":\\"FROM_EXE_FAST_PATH\\\\n\\"}");
                Console.WriteLine("{\\"event\\":\\"exit\\",\\"requestId\\":\\"" + reqId + "\\",\\"exitCode\\":0}");
                Console.Out.Flush();
            } else if (line.Contains("\\"shutdown\\"")) {
                break;
            }
        }
        return 0;
    }
}`;
    const stubCsPath = path.join(tmpRoot, 'StubHelperExe.cs');
    fs.writeFileSync(stubCsPath, stubCs, 'utf8');
    const cscPath = path.join(process.env.SystemRoot || 'C:\\Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
    if (fs.existsSync(cscPath)) {
      await new Promise((resolve, reject) => {
        execFile(cscPath, ['/nologo', '/target:exe', `/out:${exePath}`, '/reference:System.dll', stubCsPath], { windowsHide: true, timeout: 20000 }, (err, stdout, stderr) => {
          if (err) reject(new Error(String(stderr || stdout || err.message)));
          else resolve();
        });
      });
    } else {
      const compRes = await runPs(`
        $src = [System.IO.File]::ReadAllText('${stubCsPath.replace(/'/g, "''")}', [System.Text.Encoding]::UTF8)
        $prov = New-Object Microsoft.CSharp.CSharpCodeProvider
        try {
          $cp = New-Object System.CodeDom.Compiler.CompilerParameters(@('System.dll'))
          $cp.GenerateExecutable = $true
          $cp.OutputAssembly = '${exePath.replace(/'/g, "''")}'
          $cr = $prov.CompileAssemblyFromSource($cp, $src)
          if ($cr.Errors.HasErrors) { throw ($cr.Errors[0].ToString()) }
        } finally { $prov.Dispose() }
      `);
      assert.equal(compRes.code, 0, compRes.stderr + compRes.stdout);
    }

    const dllName = `AgentElevation.Helper.${sha16}.dll`;
    const precompiledDll = process.env.AE_TEST_CACHE_DIR ? path.join(process.env.AE_TEST_CACHE_DIR, dllName) : '';
    const hasPrecompiledDll = Boolean(precompiledDll && fs.existsSync(precompiledDll));

    if (hasPrecompiledDll) fs.copyFileSync(precompiledDll, path.join(cacheDir, dllName));
    const untrustedTr = createHelperTransport({ helperPath, helperDir, runnerPath, cacheDir });
    const untrustedBuild = untrustedTr.spawnBuildCache();
    assert.ok(untrustedBuild !== null, 'Non-ProgramFiles .exe must not skip PS -BuildCache');
    await new Promise((resolve) => {
      untrustedBuild.on('close', resolve);
      setTimeout(() => {
        try {
          untrustedBuild.kill();
        } catch {}
        resolve();
      }, 25000);
    });

    const cacheDirExe = path.join(tmpRoot, 'cache_exe_skip');
    fs.mkdirSync(cacheDirExe, { recursive: true });
    const trustedTr = createHelperTransport({ helperPath, helperDir, runnerPath, cacheDir: cacheDirExe, allowNonProgramFilesHelperExe: true });
    assert.equal(trustedTr.sha16, sha16);
    assert.equal(trustedTr.exePath, exePath);
    assert.equal(trustedTr.spawnBuildCache(), null, 'Active .exe fast-path must skip PS -BuildCache');
    const pfFast = await trustedTr.runPreflightOnly(10000);
    assert.equal(pfFast.ok, true);
    assert.equal(pfFast.detail, 'exe-fast-path');

    const brokerDataExe = path.join(tmpRoot, 'broker_data_exe');
    const bExe = await startBroker({
      dataDir: brokerDataExe,
      runnerPath,
      allowNonProgramFilesHelperExe: true,
      webPort: 0,
      uiToken: 't-exe',
      registerSignalHandlers: false,
      buildCache: true,
      spawnExplorer: () => ({ unref() {} }),
      logger: { info() {}, warn() {}, error() {} },
    });
    try {
      const sseResp = await fetch(`http://127.0.0.1:${bExe.ipcPort}/ipc/requests`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${bExe.ipcBearerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ protocolVersion: 2, mode: 'ScriptText', reason: 'exe-fast-path-ipc', script: 'Write-Output 1', args: [], workDir: 'C:\\Windows', encoding: 'auto' }),
      });
      assert.equal(sseResp.status, 200);
      const sseBody = await sseResp.text();
      assert.match(sseBody, /FROM_EXE_FAST_PATH/);
      assert.match(sseBody, /"outcome":"COMPLETED","exitCode":0/);
      const binFiles = fs.existsSync(bExe.cacheDir) ? fs.readdirSync(bExe.cacheDir) : [];
      assert.equal(binFiles.filter((n) => /^AgentElevation\.Helper\./.test(n)).length, 0, 'Broker boot with active .exe must skip -BuildCache DLL creation');
    } finally {
      await bExe.close();
    }

    if (hasPrecompiledDll) fs.copyFileSync(precompiledDll, path.join(cacheDirExe, dllName));
    const savedExeBytes = fs.readFileSync(exePath);
    fs.rmSync(exePath, { force: true, maxRetries: 30, retryDelay: 100 });
    const pfFallback = await trustedTr.runPreflightOnly(25000);
    assert.notEqual(pfFallback.detail, 'exe-fast-path', 'Deleted .exe must fall back to PS');
    assert.ok(typeof pfFallback.exitCode === 'number' && [0, 1202, 1204].includes(pfFallback.exitCode));

    const juncTarget = path.join(tmpRoot, 'junc_target');
    fs.mkdirSync(juncTarget, { recursive: true });
    fs.symlinkSync(juncTarget, exePath, 'junction');
    assert.equal(trustedTr.isAvailable(), true);
    assert.equal(trustedTr.spawnBuildCache(), null, 'Fail-closed reparse .exe must not fall back to -BuildCache');
    const pfReparse = await trustedTr.runPreflightOnly(10000);
    assert.equal(pfReparse.ok, false);
    assert.equal(pfReparse.code, 'E_RUNNER_INVALID');
    assert.equal(pfReparse.exitCode, 1204);
    fs.rmSync(exePath, { recursive: true, force: true });

    fs.writeFileSync(exePath, savedExeBytes);
    const denyRes = execFileSync('icacls.exe', [exePath, '/deny', `${process.env.USERNAME}:(R,X)`], { encoding: 'utf8' });
    assert.ok(denyRes !== undefined);
    deniedExe = exePath;
    const pfEacces = await trustedTr.runPreflightOnly(10000);
    assert.equal(pfEacces.ok, false);
    assert.equal(pfEacces.code, 'E_RUNNER_INVALID');
    assert.equal(pfEacces.exitCode, 1204);
    assert.equal(trustedTr.spawnBuildCache(), null);

    return 'Verified helperProc .exe fast-path, -BuildCache skip, ProgramFiles boundary, ENOENT fallback, and reparse/EACCES 1204 fail-closed';
  } finally {
    if (deniedExe && fs.existsSync(deniedExe)) {
      try {
        execFileSync('icacls.exe', [deniedExe, '/remove:d', process.env.USERNAME], { stdio: 'ignore' });
      } catch {}
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

await runAndFinish({
  jsonReport: opts.jsonReport,
  concurrency: 4,
  priorityIds: ['A5-REPO-15', 'A5-T2-08', 'A5-REPO-04', 'A5-REPO-06'],
});
