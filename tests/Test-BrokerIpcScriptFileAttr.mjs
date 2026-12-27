/**
 * Area 5 (ScriptFile Live UTF-8 BOM Attribution & IPC v2 Adversarial Junction/ADS Rejections).
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
import {
  parseSuiteArgs,
  createSuiteRunner,
  runPs,
  createWithBroker,
} from './lib/brokerTestHarness.mjs';

const opts = parseSuiteArgs(process.argv.slice(2));
const { runCase, runAndFinish } = createSuiteRunner('Test-BrokerIpcScriptFileAttr.mjs');
const { withBroker } = await createWithBroker(opts.repoRoot);

runCase('A5-IPC-02B', 'Broker attribution: ScriptFile live UTF-8 BOM .ps1 match & real Authenticode Unsigned resolution', async () => {
  const capturedCommands = [];
  const tempScriptDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-attr-sf-'));
  const unsignedPs1 = path.join(tempScriptDir, 'unsigned_test.ps1');
  const ps1Body = 'Write-Output "unsigned"\r\n';
  fs.writeFileSync(unsignedPs1, Buffer.concat([Buffer.from([0xEF, 0xBB, 0xBF]), Buffer.from(ps1Body, 'utf8')]));
  try {
    return await withBroker({ stub: { autoApprove: true, capturedCommands } }, async ({ dataDir, postIpc }) => {
      const rUnsigned = await postIpc({
        protocolVersion: 2,
        callerPlugin: 'cached-ram-build',
        mode: 'ScriptFile',
        reason: 'verify unsigned BOM script on disk',
        script: ps1Body,
        workDir: tempScriptDir,
        targetMeta: {
          originalPath: unsignedPs1,
          canonicalPath: unsignedPs1,
          extension: '.ps1',
          subsystem: 'PS1',
          publisher: 'CN=Spoofed Trusted Corp',
        },
      });
      assert.equal(rUnsigned.status, 200);
      await rUnsigned.text();

      const startCmds = capturedCommands.filter((c) => c.cmd === 'start_request');
      assert.equal(startCmds.length, 1);
      assert.equal(startCmds[0].targetMeta.publisher, 'Unsigned', `Unsigned .ps1 must resolve 'Unsigned', got ${startCmds[0].targetMeta.publisher}`);
      const audits = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
      assert.equal(audits[0].targetMeta.publisher, 'Unsigned');
      return 'Verified ScriptFile UTF-8 BOM parity + broker Unsigned Authenticode resolution';
    });
  } finally {
    fs.rmSync(tempScriptDir, { recursive: true, force: true });
  }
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
  concurrency: 2,
  priorityIds: ['A5-IPC-02B', 'A5-IPC-05'],
});
