/**
 * Area 5 (Non-blocking boot -BuildCache, .exe skip, idle single-preflight, and queued -PreflightOnly).
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import {
  parseSuiteArgs,
  createSuiteRunner,
  createWithBroker,
} from './lib/brokerTestHarness.mjs';

const opts = parseSuiteArgs(process.argv.slice(2));
const { runCase, runAndFinish } = createSuiteRunner('Test-BrokerBootCache.mjs');
const { startBroker, withBroker } = await createWithBroker(opts.repoRoot);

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
      const deadline = Date.now() + 45000;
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

await runAndFinish({
  jsonReport: opts.jsonReport,
  concurrency: 1,
  priorityIds: ['A5-T2-08'],
});
