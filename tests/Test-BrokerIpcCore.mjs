/**
 * Area 5 (Core IPC, Auth, Attribution, Fail-Closed ACLs, and Jobs State Machine).
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { spawn, execFile, execFileSync } from 'node:child_process';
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
const { runCase, runAndFinish } = createSuiteRunner('Test-BrokerIpcCore.mjs');
const { startBroker, withBroker, mainMjsPath } = await createWithBroker(opts.repoRoot);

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
      '/ui/dom.js',
      '/ui/theme.js',
      '/ui/api.js',
      '/ui/twoClick.js',
      '/ui/output.js',
      '/ui/audit.js',
      '/ui/activeJob.js',
      '/shared/ui/twoClickArm.js',
      '/shared/ui/sidecarClient.js',
      '/shared/ui/themeSync.js',
      '/assets/logo.svg',
      '/preload.js',
    ];
    for (const p of staticRoutes) {
      const r = await fetch(`http://127.0.0.1:${broker.webPort}${p}`);
      assert.equal(r.status, 200, `GET ${p} returned ${r.status}`);
      assert.equal((r.headers.get('content-type') || '').includes('application/json'), false, `GET ${p} must not return JSON`);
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

runCase('A5-IPC-05', 'IPC v2 adversarial rejections (400/401/405), junction ancestor rejection, and pre-stage idleInFlight non-wedging', async () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-ipc-adv-'));
  const realDir = path.join(tempRoot, 'real_dir');
  const junctionDir = path.join(tempRoot, 'junction_ancestor');
  fs.mkdirSync(realDir, { recursive: true });
  const ps1Path = path.join(realDir, 'target.ps1');
  const txtPath = path.join(realDir, 'notscript.txt');
  const exePath = path.join(realDir, 'fake.ps1');
  fs.writeFileSync(ps1Path, 'Write-Output "clean"\r\n', 'utf8');
  fs.writeFileSync(txtPath, 'plain text\r\n', 'utf8');
  fs.writeFileSync(exePath, 'MZ', 'utf8');

  // Create real NTFS directory junction (unprivileged on Windows)
  const mkRes = await runPs(`$null = cmd.exe /c mklink /J "${junctionDir}" "${realDir}" 2>&1; if ($LASTEXITCODE -ne 0) { throw "mklink failed ($LASTEXITCODE)" }`);
  assert.equal(mkRes.code, 0, mkRes.stderr + mkRes.stdout);

  const signedCmdExe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'cmd.exe');
  try {
    return await withBroker({ stub: { autoApprove: true } }, async ({ broker, dataDir, postIpc }) => {
      // 405 method_not_allowed on GET /ipc/requests
      const getIpc = await fetch(`http://127.0.0.1:${broker.ipcPort}/ipc/requests`, {
        headers: { Authorization: `Bearer ${broker.ipcBearerToken}` },
      });
      assert.equal(getIpc.status, 405);
      const getBody = await getIpc.json();
      assert.equal(getBody.ok, false);
      assert.equal(getBody.error, 'method_not_allowed');

      // 401 unauthorized shape
      const unauthIpc = await fetch(`http://127.0.0.1:${broker.ipcPort}/ipc/requests`, {
        method: 'POST',
        headers: { Authorization: 'Bearer nope', 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(unauthIpc.status, 401);
      const unauthBody = await unauthIpc.json();
      assert.equal(unauthBody.ok, false);
      assert.equal(unauthBody.error, 'unauthorized');

      const badPayloads = [
        // spoofed ScriptFile targeting cmd.exe (.exe != .ps1)
        { protocolVersion: 2, mode: 'ScriptFile', reason: 'spoof sf', script: 'Write-Output 1', workDir: tempRoot, targetMeta: { canonicalPath: signedCmdExe } },
        // spoofed FilePath carrying client script
        { protocolVersion: 2, mode: 'FilePath', reason: 'spoof fp', script: 'whoami', workDir: 'C:\\Windows', targetMeta: { canonicalPath: signedCmdExe } },
        // ScriptFile non-.ps1
        { protocolVersion: 2, mode: 'ScriptFile', reason: 'non-ps1', script: 'plain text\r\n', workDir: tempRoot, targetMeta: { canonicalPath: txtPath } },
        // ScriptFile encoding: oem
        { protocolVersion: 2, mode: 'ScriptFile', reason: 'sf oem', script: 'Write-Output "clean"\r\n', encoding: 'oem', workDir: tempRoot, targetMeta: { canonicalPath: ps1Path } },
        // ScriptFile content mismatch vs disk (LF vs CRLF / modified text)
        { protocolVersion: 2, mode: 'ScriptFile', reason: 'sf mismatch', script: 'Write-Output "clean"\n', workDir: tempRoot, targetMeta: { canonicalPath: ps1Path } },
        // FilePath disallowed extension (.ps1)
        { protocolVersion: 2, mode: 'FilePath', reason: 'fp ps1', workDir: tempRoot, targetMeta: { canonicalPath: ps1Path } },
        // ScriptFile behind junction ancestor
        { protocolVersion: 2, mode: 'ScriptFile', reason: 'junction sf', script: 'Write-Output "clean"\r\n', workDir: tempRoot, targetMeta: { canonicalPath: path.join(junctionDir, 'target.ps1') } },
        // FilePath UNC & NTFS ADS path rejected (400 INVALID_ARGS)
        { protocolVersion: 2, mode: 'FilePath', reason: 'unc fp', workDir: 'C:\\Windows', targetMeta: { canonicalPath: '\\\\server\\share\\tool.exe' } },
        { protocolVersion: 2, mode: 'ScriptFile', reason: 'ads sf', script: 'Write-Output "clean"\r\n', workDir: tempRoot, targetMeta: { canonicalPath: `${txtPath}:evil.ps1` } },
        { protocolVersion: 2, mode: 'FilePath', reason: 'ads fp', workDir: tempRoot, targetMeta: { canonicalPath: path.join(realDir, 'benign.exe:stream.exe') } },
        // missing/null targetMeta or whitespace canonicalPath
        { protocolVersion: 2, mode: 'FilePath', reason: 'no tm', workDir: 'C:\\Windows' },
        { protocolVersion: 2, mode: 'ScriptFile', reason: 'null tm', script: '1', workDir: 'C:\\Windows', targetMeta: null },
        { protocolVersion: 2, mode: 'FilePath', reason: 'blank canon', workDir: 'C:\\Windows', targetMeta: { canonicalPath: '   ' } },
        // v1/null/missing version, empty callerPlugin, string normalWindow, unknown extra field
        { protocolVersion: 1, mode: 'ScriptText', reason: 'v1', script: '1', workDir: 'C:\\Windows' },
        { protocolVersion: null, mode: 'ScriptText', reason: 'vnull', script: '1', workDir: 'C:\\Windows' },
        { mode: 'ScriptText', reason: 'vmiss', script: '1', workDir: 'C:\\Windows' },
        { protocolVersion: 2, callerPlugin: '', mode: 'ScriptText', reason: 'empty caller', script: '1', workDir: 'C:\\Windows' },
        { protocolVersion: 2, normalWindow: 'yes', mode: 'ScriptText', reason: 'str nw', script: '1', workDir: 'C:\\Windows' },
        { protocolVersion: 2, mode: 'ScriptText', reason: 'extra', script: '1', workDir: 'C:\\Windows', extraField: true },
      ];

      for (const body of badPayloads) {
        const resp = await postIpc(body);
        assert.equal(resp.status, 400, `Expected 400 for ${JSON.stringify(body)}, got ${resp.status}`);
        const errJson = await resp.json();
        assert.equal(errJson.ok, false);
        assert.equal(errJson.outcome, 'INVALID_ARGS');
        assert.equal(errJson.exitCode, 1206);
      }

      // Pre-stage verification invariant: 0 staged files written & idleInFlight NOT wedged after 400s
      const stagedFiles = fs.readdirSync(path.join(dataDir, 'staged'));
      assert.equal(stagedFiles.length, 0, `400 rejections must not leave staged manifests: ${stagedFiles.join(',')}`);
      const okAfterRejects = await postIpc({
        protocolVersion: 2,
        mode: 'ScriptText',
        reason: 'post-400 sanity',
        script: 'Write-Output "unwedged"',
        workDir: 'C:\\Windows',
      });
      assert.equal(okAfterRejects.status, 200);
      const okText = await okAfterRejects.text();
      assert.match(okText, /"outcome":"COMPLETED","exitCode":0/);
      return `Verified ${badPayloads.length} IPC v2 adversarial 400 rejections, 401/405 envelopes, junction ancestor block, and non-wedged pre-stage ordering`;
    });
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

await runAndFinish({
  jsonReport: opts.jsonReport,
  concurrency: 4,
  priorityIds: ['A5-T1-02', 'A5-T1-03', 'A5-REPO-01', 'A5-IPC-05', 'A5-T2-01'],
});
