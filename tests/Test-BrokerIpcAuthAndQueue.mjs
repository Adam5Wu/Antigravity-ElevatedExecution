/**
 * Area 5 (Auth, Adversarial Outcomes, Truncation, Shutdown Audits, Real Broker Spawn & Watchdogs).
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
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
const { runCase, runAndFinish } = createSuiteRunner('Test-BrokerIpcAuthAndQueue.mjs');
const { startBroker, withBroker, mainMjsPath } = await createWithBroker(opts.repoRoot);

runCase('A5-T2-01', 'Real startBroker rejects bad Bearer with 401 AFTER draining 256 KB .NET 4.8 POST & skips buffering unauth body', async () => {
  return await withBroker({}, async ({ broker }) => {
    const ps = `
      $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(('{"script":"' + ('X' * 262144) + '"}'))
      $req = [System.Net.HttpWebRequest]::Create("http://127.0.0.1:${broker.ipcPort}/ipc/requests")
      $req.Method = "POST"; $req.ContentType = "application/json"; $req.Headers.Add("Authorization", "Bearer wrong-token")
      $req.Proxy = $null; $req.ServicePoint.Expect100Continue = $false; $req.ContentLength = $bytes.Length
      $rs = $req.GetRequestStream(); $rs.Write($bytes, 0, $bytes.Length); $rs.Close()
      try { $null = $req.GetResponse(); throw "Expected 401" }
      catch [System.Net.WebException] {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { throw ("Dropped without 401: " + $_.Exception.Message) }
        $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
        Write-Output ("HTTP=" + [int]$resp.StatusCode + " BODY=" + $sr.ReadToEnd())
      }
    `;
    const res = await runPs(ps);
    assert.equal(res.code, 0, res.stderr + res.stdout);
    assert.match(res.stdout, /HTTP=401 BODY=\{"ok":false,"error":"unauthorized"\}/);

    const bigUnauth = await fetch(`http://127.0.0.1:${broker.ipcPort}/ipc/requests`, {
      method: 'POST',
      headers: { Authorization: 'Bearer wrong', 'Content-Type': 'application/json' },
      body: 'X'.repeat(12 * 1024 * 1024),
    });
    assert.equal(bigUnauth.status, 401);
    return '.NET 4.8 got clean 401 after 256 KB drain; 12 MB unauth got 401 (not 413)';
  });
});

runCase('A5-T2-02', 'Real startBroker SidecarApp enforces 401, 405, 400 (bad config/unknown action), and 500 (bad JSON)', async () => {
  return await withBroker({}, async ({ broker, postUi }) => {
    assert.equal((await postUi('/api/state', {}, '')).status, 401);
    assert.equal((await postUi('/api/state', {}, 'wrong')).status, 401);
    assert.equal((await fetch(`http://127.0.0.1:${broker.webPort}/api/state`)).status, 405);
    assert.equal((await postUi('/api/action', '{broken-json')).status, 500);
    assert.equal((await postUi('/api/action', { action: 'save-config', config: { click1TimeoutSeconds: -1 } })).status, 400);
    assert.equal((await postUi('/api/action', { action: 'no-such-action' })).status, 400);
    return 'SidecarApp enforced 401, 405, 400, and 500 error contracts';
  });
});

runCase('A5-T2-03', 'Real startBroker strips argumentsJson from source metadata & falls back to workDir when agentapi missing', async () => {
  const prevMeta = process.env.ANTIGRAVITY_SOURCE_METADATA;
  const prevExe = process.env.ANTIGRAVITY_AGENTAPI_EXE;
  try {
    process.env.ANTIGRAVITY_SOURCE_METADATA = JSON.stringify({
      tool: {
        conversationId: 'conv-abc-123',
        stepIndex: 7,
        toolCall: { id: 'call-99', name: 'run_command', argumentsJson: '{"CommandLine":"SUPER_SECRET_MUST_NOT_LEAK"}' },
      },
    });
    return await withBroker({ stub: { autoApprove: true } }, async ({ tempRoot, dataDir, postUi, submitIpc }) => {
      process.env.ANTIGRAVITY_AGENTAPI_EXE = path.join(tempRoot, 'missing_agentapi.exe');
      await submitIpc({
        protocolVersion: 2,
        mode: 'ScriptText',
        reason: 'meta hygiene',
        script: 'Write-Output 1',
        args: [],
        workDir: 'C:\\Windows\\System32',
        encoding: 'auto',
        sourceMeta: {
          conversationId: 'conv-abc-123',
          stepIndex: 7,
          toolCallId: 'call-99',
          argumentsJson: '{"CommandLine":"SUPER_SECRET_MUST_NOT_LEAK"}',
        },
      });
      const st = await postUi('/api/state', {});
      const stStr = JSON.stringify(st.json);
      assert.equal(stStr.includes('argumentsJson'), false);
      assert.equal(stStr.includes('SUPER_SECRET_MUST_NOT_LEAK'), false);
      const auditText = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8');
      assert.equal(auditText.includes('argumentsJson'), false);
      assert.equal(auditText.includes('SUPER_SECRET_MUST_NOT_LEAK'), false);
      const entry = JSON.parse(auditText.trim());
      assert.equal(entry.attribution.conversationId, 'conv-abc-123');
      assert.equal(entry.attribution.stepIndex, 7);
      assert.equal(entry.attribution.toolCallId, 'call-99');
      assert.equal(entry.attribution.workspace, 'System32');
      return 'Real broker stripped argumentsJson and fell back to workDir cleanly';
    });
  } finally {
    if (prevMeta === undefined) delete process.env.ANTIGRAVITY_SOURCE_METADATA;
    else process.env.ANTIGRAVITY_SOURCE_METADATA = prevMeta;
    if (prevExe === undefined) delete process.env.ANTIGRAVITY_AGENTAPI_EXE;
    else process.env.ANTIGRAVITY_AGENTAPI_EXE = prevExe;
  }
}, { serial: true });

runCase('A5-T2-04', 'Real startBroker adversarial outcomes: 409 (1202/1204), DENIED_CLICK1, DENIED_UAC, PRECONNECT_EXIT, SHA256_MISMATCH, KILLED', async () => {
  await Promise.all([
    withBroker({ stub: { preflight: 'fail-1202' } }, async ({ postIpc }) => {
      const r = await postIpc({ protocolVersion: 2, mode: 'ScriptText', reason: 'pf', script: '1', workDir: 'C:\\Windows' });
      assert.equal(r.status, 409);
      const j = await r.json();
      assert.equal(j.exitCode, 1202);
      assert.equal(j.outcome, 'SESSION_NOT_INTERACTIVE');
    }),
    withBroker({ stub: { preflight: 'fail-1204' } }, async ({ postIpc }) => {
      const r = await postIpc({ protocolVersion: 2, mode: 'ScriptText', reason: 'pf', script: '1', workDir: 'C:\\Windows' });
      assert.equal(r.status, 409);
      const j = await r.json();
      assert.equal(j.exitCode, 1204);
      assert.equal(j.outcome, 'RUNNER_INVALID');
    }),
  ]);

  const runAdvOne = (reason, expectRe, act) =>
    withBroker({ stub: {} }, async ({ postUi, watchStream, openSse }) => {
      const s = await openSse(reason);
      const st = await watchStream(0, (sr) => sr.state.activeJob?.click1Shown === true);
      const id = st.state.activeJob.requestId;
      await act(id, st.seq, postUi, watchStream);
      const txt = await s.textPromise;
      assert.match(txt, expectRe);
    });

  await Promise.all([
    runAdvOne('deny-1', /"outcome":"DENIED_CLICK1","exitCode":1223/, (id, _, postUi) => postUi('/api/action', { action: 'deny', requestId: id })),
    runAdvOne('UAC_DENY', /"outcome":"DENIED_UAC","exitCode":1223/, (id, _, postUi) => postUi('/api/action', { action: 'approve', requestId: id })),
    runAdvOne('PRECONNECT_EXIT', /"outcome":"RUNNER_PRECONNECT_EXIT","exitCode":1204/, (id, _, postUi) => postUi('/api/action', { action: 'approve', requestId: id })),
    runAdvOne('SHA_MISMATCH', /"outcome":"SHA256_MISMATCH","exitCode":1205/, (id, _, postUi) => postUi('/api/action', { action: 'approve', requestId: id })),
    runAdvOne('stay-run', /"outcome":"KILLED","exitCode":1207/, async (id, s, postUi, watchStream) => {
      await postUi('/api/action', { action: 'approve', requestId: id });
      await watchStream(s, (sr) => sr.state.activeJob?.state === 'RUNNING');
      await postUi('/api/action', { action: 'kill', requestId: id });
    }),
  ]);
  return 'Verified 409 (1202/1204), DENIED_CLICK1 (1223), DENIED_UAC (1223), PRECONNECT_EXIT (1204), SHA256_MISMATCH (1205), KILLED (1207)';
});

runCase('A5-T2-05', 'Real startBroker 4 KB UTF-8 head (scriptPreview) and TAIL (outputTail) truncation without U+FFFD', async () => {
  return await withBroker({ stub: { autoApprove: true } }, async ({ dataDir, submitIpc }) => {
    const bigScript = 'HEAD_MARK_' + '状态'.repeat(1500) + '_TAIL_DROP';
    const res = await submitIpc('BIG_OUT test', bigScript);
    assert.equal(res.status, 200);
    const rec = JSON.parse(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim());
    const spBytes = Buffer.byteLength(rec.scriptPreview, 'utf8');
    const otBytes = Buffer.byteLength(rec.outputTail, 'utf8');
    assert.ok(spBytes <= 4096 && spBytes >= 4092, `scriptPreview bytes=${spBytes}`);
    assert.ok(otBytes <= 4096 && otBytes >= 4092, `outputTail bytes=${otBytes}`);
    assert.ok(rec.scriptPreview.startsWith('HEAD_MARK_'), 'scriptPreview must keep head');
    assert.equal(rec.scriptPreview.includes('_TAIL_DROP'), false);
    assert.ok(rec.outputTail.endsWith('_FINAL_TAIL\n'), 'outputTail must keep TAIL');
    assert.equal(rec.outputTail.includes('OLD_HEAD_'), false, 'outputTail must drop old head');
    assert.equal(rec.scriptPreview.includes('\uFFFD'), false);
    assert.equal(rec.outputTail.includes('\uFFFD'), false);
    return `Verified real broker head (${spBytes} B) & tail (${otBytes} B) multi-byte UTF-8 truncation`;
  });
});

runCase('A5-T2-06', 'Step 1 regression: reject non-string args (400) & fail closed on exit without integer exitCode (1204)', async () => {
  await withBroker({ stub: { autoApprove: true } }, async ({ dataDir, postIpc, submitIpc }) => {
    for (const badArgs of [[123], [null], [{ a: 1 }], 'not-array']) {
      const r = await postIpc({ protocolVersion: 2, mode: 'ScriptText', reason: 'bad args', script: '1', args: badArgs, workDir: 'C:\\Windows' });
      assert.equal(r.status, 400, `Expected 400 for args=${JSON.stringify(badArgs)}, got ${r.status}`);
      const j = await r.json();
      assert.equal(j.outcome, 'INVALID_ARGS');
      assert.equal(j.exitCode, 1206);
    }
    const res = await submitIpc('EXIT_NO_CODE', 'Write-Output 1');
    assert.equal(res.status, 200);
    assert.match(res.text, /"outcome":"RUNNER_INVALID","exitCode":1204/);
    const audits = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].outcome, 'RUNNER_INVALID');
    assert.equal(audits[0].exitCode, 1204);
  });

  await Promise.all(
    ['EXIT_STR_CODE', 'EXIT_FLOAT_CODE'].map((tag) =>
      withBroker({ stub: { autoApprove: true } }, async ({ dataDir, submitIpc }) => {
        const res = await submitIpc(tag, 'Write-Output 1');
        assert.equal(res.status, 200);
        assert.match(res.text, /"outcome":"RUNNER_INVALID","exitCode":1204/, `Expected RUNNER_INVALID/1204 for ${tag}: ${res.text}`);
        const a = JSON.parse(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim());
        assert.equal(a.outcome, 'RUNNER_INVALID');
        assert.equal(a.exitCode, 1204);
      })
    )
  );
  return 'Rejected 4 non-string args shapes (400) and failed closed on 3 non-integer exit events (1204)';
});

runCase('A5-T2-07', 'Step 1 regression: close() audits active/queued jobs as CANCELLED (1201) & preflight timeout => 409 (1203)', async () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-shutdown-audit-'));
  const dataDir = path.join(tempRoot, 'data');
  try {
    const fakeTransport = createFakeHelperTransport({ cacheDir: path.join(dataDir, 'bin') });
    const b1 = await startBroker({
      dataDir,
      helperTransport: fakeTransport,
      webPort: 0,
      uiToken: 'tok1',
      registerSignalHandlers: false,
      buildCache: false,
      logger: { info() {}, warn() {}, error() {} },
    });
    const postReq = (reason) =>
      fetch(`http://127.0.0.1:${b1.ipcPort}/ipc/requests`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${b1.ipcBearerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ protocolVersion: 2, mode: 'ScriptText', reason, script: '1', workDir: 'C:\\Windows' }),
      })
        .then((r) => r.text())
        .catch(() => '');

    const p1 = postReq('shutdown-active');
    const st1 = await watchStreamUntil(b1.webPort, 'tok1', 0, (sr) => sr.state.activeJob !== null);
    const p2 = postReq('shutdown-queued');
    await watchStreamUntil(b1.webPort, 'tok1', st1.seq, (sr) => sr.state.queue.length === 1);

    await b1.close();
    await Promise.all([p1, p2]);

    const audits = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
    assert.equal(audits.length, 2, `Expected 2 CANCELLED audits on shutdown, got ${audits.length}`);
    assert.deepEqual(
      audits.map((a) => a.reason),
      ['shutdown-active', 'shutdown-queued']
    );
    assert.ok(audits.every((a) => a.outcome === 'CANCELLED' && a.exitCode === 1201));

    const b2 = await startBroker({
      dataDir,
      helperTransport: fakeTransport,
      webPort: 0,
      uiToken: 'tok1',
      registerSignalHandlers: false,
      buildCache: false,
      logger: { info() {}, warn() {}, error() {} },
    });
    try {
      const stReload = await postUiJson(b2.webPort, 'tok1', '/api/state', {});
      assert.equal(stReload.json.audit.length, 2);
    } finally {
      await b2.close();
    }
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }

  await withBroker({ stub: { preflight: { sleepMs: 15000 } }, brokerOpts: { preflightTimeoutMs: 1000 } }, async ({ dataDir: d2, postIpc }) => {
    const r = await postIpc({ protocolVersion: 2, mode: 'ScriptText', reason: 'pf-timeout', script: '1', workDir: 'C:\\Windows' });
    assert.equal(r.status, 409);
    const j = await r.json();
    assert.equal(j.outcome, 'SIDECAR_UNAVAILABLE');
    assert.equal(j.exitCode, 1203);
    assert.equal(fs.existsSync(path.join(d2, 'audit.jsonl')), false, '409 timeout must not write audit');
  });

  return 'Verified close() CANCELLED/1201 audit persistence and pre-flight timeout 409/1203';
});

runCase('A5-REPO-01', 'Repo sidecars\\broker\\main.mjs real child spawn (process.execArgv), runtime.json, .NET 4.8 401/409, and SidecarApp checks', async () => {
  const mainSrc = fs.readFileSync(mainMjsPath, 'utf8');
  const mainNoComments = mainSrc.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.equal(
    /\bSidecarApp\.prototype\.getConversationMetadata\b|\b(?:app|sidecar|this)\.getConversationMetadata\s*\(/.test(mainNoComments),
    false,
    'main.mjs must not call blocking SidecarApp.getConversationMetadata()'
  );

  const tempData = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-repo-broker-'));
  const stagedDir = path.join(tempData, 'staged');
  fs.mkdirSync(stagedDir, { recursive: true });
  fs.writeFileSync(path.join(stagedDir, 'stale.json'), '{"stale":true}', 'utf8');
  fs.writeFileSync(path.join(tempData, 'runtime.json'), '{"port":1,"token":"old"}', 'utf8');

  const uiToken = crypto.randomBytes(16).toString('hex');
  const child = spawn(process.execPath, [...process.execArgv, mainMjsPath], {
    cwd: path.dirname(mainMjsPath),
    env: {
      ...process.env,
      ELECTRON_RUN_AS_NODE: '1',
      ANTIGRAVITY_EXECUTABLE_DATA_DIR: tempData,
      ANTIGRAVITY_LS_ADDRESS: '127.0.0.1:1',
      ANTIGRAVITY_CSRF_TOKEN: 'test-csrf',
      ANTIGRAVITY_SIDECAR_WEB_PORT: '0',
      ANTIGRAVITY_SIDECAR_UI_TOKEN: uiToken,
      ANTIGRAVITY_SOURCE_METADATA: JSON.stringify({
        tool: { conversationId: 'conv-repo-probe-1', stepIndex: 42, toolCall: { id: 'call-repo-99', name: 'run_command', argumentsJson: '{"CommandLine":"SECRET_MUST_NOT_LEAK"}' } },
      }),
    },
    windowsHide: true,
  });

  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (d) => {
    stdout += d.toString('utf8');
  });
  child.stderr.on('data', (d) => {
    stderr += d.toString('utf8');
  });

  try {
    let webPort = 0;
    let rt = null;
    const runtimePath = path.join(tempData, 'runtime.json');
    for (let i = 0; i < 80; i++) {
      const m = stdout.match(/\[sidecar\]\s+listening on 127\.0\.0\.1:(\d+)/i);
      if (m) webPort = Number(m[1]);
      if (fs.existsSync(runtimePath)) {
        try {
          const c = JSON.parse(fs.readFileSync(runtimePath, 'utf8'));
          if (c.pid === child.pid && c.port > 0) rt = c;
        } catch {}
      }
      if (webPort > 0 && rt) break;
      if (child.exitCode !== null) throw new Error(`main.mjs exited prematurely (${child.exitCode}): stdout=${stdout} stderr=${stderr}`);
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(webPort > 0 && rt, `main.mjs did not initialize: stdout=${stdout} stderr=${stderr}`);
    assert.match(stdout, /\[broker\] Data directory ACLs hardened:/);
    assert.match(stdout, /\[broker\] IPC listening on 127\.0\.0\.1:/);
    assert.match(rt.token, /^[0-9a-f]{64}$/);
    assert.equal(fs.existsSync(path.join(stagedDir, 'stale.json')), false, 'Startup sweep must delete stale staged/');

    const r401 = await fetch(`http://127.0.0.1:${rt.port}/ipc/requests`, {
      method: 'POST',
      headers: { Authorization: 'Bearer bad', 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(r401.status, 401);

    const ipcAc = new AbortController();
    const tmr = setTimeout(() => ipcAc.abort(), 15000);
    let ipcSummary = '';
    try {
      const rIpc = await fetch(`http://127.0.0.1:${rt.port}/ipc/requests`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${rt.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          protocolVersion: 2,
          callerPlugin: 'elevated-exec',
          mode: 'ScriptText',
          reason: 'probe',
          script: 'Write-Output 1',
          args: [],
          workDir: 'C:\\Windows',
          encoding: 'auto',
          sourceMeta: { conversationId: 'conv-repo-probe-1', stepIndex: 42, toolCallId: 'call-repo-99' },
        }),
        signal: ipcAc.signal,
      });
      if (rIpc.status === 409) {
        const jIpc = await rIpc.json();
        assert.ok([1202, 1203, 1204].includes(jIpc.exitCode), `Unexpected 409 exitCode: ${JSON.stringify(jIpc)}`);
        ipcSummary = `preflight409=${jIpc.outcome}`;
      } else if (rIpc.status === 200) {
        ipcAc.abort();
        ipcSummary = 'sse200-aborted';
      } else {
        assert.fail(`Unexpected /ipc/requests status ${rIpc.status}`);
      }
    } finally {
      clearTimeout(tmr);
    }

    const st = await postUiJson(webPort, uiToken, '/api/state', {});
    assert.equal(st.status, 200);
    assert.equal(JSON.stringify(st.json).includes('SECRET_MUST_NOT_LEAK'), false);
    const stream = await postUiJson(webPort, uiToken, '/api/stream', { sinceSeq: 0, waitMs: 50 });
    assert.equal(stream.status, 200);
    assert.equal(JSON.stringify(stream.json).includes('SECRET_MUST_NOT_LEAK'), false);
    return `Live main.mjs spawn verified: ipcPort=${rt.port}, webPort=${webPort}, ${ipcSummary}`;
  } finally {
    try {
      execFileSync('taskkill.exe', ['/F', '/T', '/PID', String(child.pid)], { stdio: 'ignore', windowsHide: true });
    } catch {}
    try {
      child.kill();
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(tempData, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

runCase('A5-REPO-02', 'Real startBroker click1DeadlineAt propagation, fallback deadline, click1TimeoutSeconds immutability, and non-premature watchdog', async () => {
  return await withBroker(
    {
      stub: { sendClick1Deadline: true, click1DelayMs: 600, omitDeadlineDelayMs: 50, slowStartDelayMs: 1500 },
      brokerOpts: { click1BackupSlackStartMs: 2500, click1BackupSlackShownMs: 800 },
    },
    async ({ postUi, watchStream, openSse }) => {
      await postUi('/api/action', { action: 'save-config', config: { click1TimeoutSeconds: 8 } });
      const tReq1 = Date.now();
      const sse1 = await openSse('sync-case-1');
      const st1Init = await watchStream(0, (sr) => sr.state.activeJob !== null);
      assert.equal(st1Init.state.activeJob.click1Shown, false);
      assert.equal(st1Init.state.activeJob.click1DeadlineAt, null);
      assert.equal(st1Init.state.activeJob.click1TimeoutSeconds, 8);

      const st1Shown = await watchStream(st1Init.seq, (sr) => sr.state.activeJob?.click1Shown === true);
      const tShown1 = Date.now();
      const dl1 = st1Shown.state.activeJob.click1DeadlineAt;
      assert.ok(Number.isInteger(dl1));
      assert.ok(dl1 >= tReq1 + 8500 && dl1 <= tShown1 + 8500, `click1DeadlineAt=${dl1} not anchored near click1_shown`);

      await postUi('/api/action', { action: 'save-config', config: { click1TimeoutSeconds: 120 } });
      assert.equal((await postUi('/api/state', {})).json.activeJob.click1TimeoutSeconds, 8);
      await postUi('/api/action', { action: 'deny', requestId: st1Shown.state.activeJob.requestId });
      const sse1Text = await sse1.textPromise;
      assert.ok(sse1Text.includes(`"click1DeadlineAt":${dl1}`));
      assert.match(sse1Text, /"outcome":"DENIED_CLICK1"/);

      const tBefore2 = Date.now();
      const seq2 = (await postUi('/api/state', {})).json.seq;
      const sse2 = await openSse('OMIT_DEADLINE');
      const st2Shown = await watchStream(seq2, (sr) => sr.state.activeJob?.click1Shown === true);
      const tAfter2 = Date.now();
      const dl2 = st2Shown.state.activeJob.click1DeadlineAt;
      assert.ok(dl2 >= tBefore2 + 119000 && dl2 <= tAfter2 + 120500, `Fallback deadline ${dl2} out of range`);
      await postUi('/api/action', { action: 'deny', requestId: st2Shown.state.activeJob.requestId });
      await sse2.textPromise;

      await postUi('/api/action', { action: 'save-config', config: { click1TimeoutSeconds: 1 } });
      const seq3 = (await postUi('/api/state', {})).json.seq;
      const sse3 = await openSse('SLOW_START');
      const st3Shown = await watchStream(seq3, (sr) => sr.state.activeJob?.click1Shown === true);
      const sse3Text = await sse3.textPromise;
      const tTimeout3 = Date.now();
      assert.match(sse3Text, /"outcome":"TIMEOUT_CLICK1","exitCode":1460/);
      assert.ok(tTimeout3 >= st3Shown.state.activeJob.click1DeadlineAt + 700, 'Backup timer fired prematurely');
      return `Verified click1DeadlineAt propagation (${dl1}), fallback, and non-premature watchdog`;
    }
  );
});

await runAndFinish({
  jsonReport: opts.jsonReport,
  concurrency: 4,
  priorityIds: ['A5-T2-01', 'A5-REPO-01', 'A5-REPO-02'],
});
