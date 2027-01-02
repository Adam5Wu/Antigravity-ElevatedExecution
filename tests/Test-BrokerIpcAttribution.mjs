/**
 * Area 5 (IPC v2 Contract, Attribution, Pre-Stage Validation & Fail-Closed ACLs).
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import {
  parseSuiteArgs,
  createSuiteRunner,
  createWithBroker,
} from './lib/brokerTestHarness.mjs';

const opts = parseSuiteArgs(process.argv.slice(2));
const { runCase, runAndFinish } = createSuiteRunner('Test-BrokerIpcAttribution.mjs');
const { startBroker, hardenDataDirAcls, withBroker } = await createWithBroker(opts.repoRoot);

runCase('A5-IPC-01', '/ipc/requests v2 contract, JSON Schema, shared elevatedClient.mjs parity & callerPlugin validation', async () => {
  const schemaPath = path.join(opts.repoRoot, 'docs', 'ipc-requests.v2.schema.json');
  const ipcDocPath = path.join(opts.repoRoot, 'docs', 'IPC.md');
  assert.equal(fs.existsSync(schemaPath), true, 'docs/ipc-requests.v2.schema.json must exist');
  assert.equal(fs.existsSync(ipcDocPath), true, 'docs/IPC.md must exist');
  const schema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  assert.equal(schema.properties.protocolVersion.const, 2);
  assert.equal(schema.additionalProperties, false);
  assert.deepEqual(schema.required, ['protocolVersion', 'mode', 'reason', 'workDir']);
  assert.deepEqual(schema.properties.mode.enum, ['ScriptBlock', 'ScriptText', 'ScriptFile', 'FilePath']);
  assert.equal(schema.properties.callerPlugin.pattern, '^[a-z0-9-]+$');
  assert.deepEqual(Object.keys(schema.properties.sourceMeta.properties).sort(), [
    'conversationId',
    'stepIndex',
    'toolCallId',
  ]);
  assert.equal(Array.isArray(schema.allOf), true);
  const fpBranch = schema.allOf.find((b) => b?.if?.properties?.mode?.const === 'FilePath');
  assert.ok(fpBranch, 'schema.allOf must constrain FilePath mode');
  assert.deepEqual(fpBranch.then.not, { required: ['script'] });
  assert.deepEqual(fpBranch.then.required, ['targetMeta']);
  assert.deepEqual(fpBranch.then.properties.targetMeta.required, ['canonicalPath']);
  assert.deepEqual(fpBranch.then.properties.targetMeta.properties.canonicalPath, {
    type: 'string',
    minLength: 1,
  });
  const sfBranch = schema.allOf.find((b) => b?.if?.properties?.mode?.const === 'ScriptFile');
  assert.ok(sfBranch, 'schema.allOf must constrain ScriptFile mode');
  assert.deepEqual(sfBranch.then.required, ['script', 'targetMeta']);
  assert.deepEqual(sfBranch.then.properties.encoding, { not: { const: 'oem' } });
  assert.deepEqual(sfBranch.then.properties.targetMeta.required, ['canonicalPath']);
  assert.deepEqual(sfBranch.then.properties.targetMeta.properties.canonicalPath, {
    type: 'string',
    minLength: 1,
  });

  const { createElevatedIpcClient, ELEVATED_EXIT_CODES } = await import(
    pathToFileURL(path.join(opts.repoRoot, 'shared', 'js', 'elevatedClient.mjs')).href
  );
  const expectedCodes = {
    0: 'OK',
    1201: 'CANCELLED',
    1202: 'SESSION_NOT_INTERACTIVE',
    1203: 'SIDECAR_UNAVAILABLE',
    1204: 'RUNNER_UNAVAILABLE',
    1205: 'SHA256_MISMATCH',
    1206: 'INVALID_ARGS',
    1207: 'KILLED',
    1223: 'UAC_CANCELLED',
    1460: 'TIMEOUT_CLICK1',
  };
  for (const [code, label] of Object.entries(expectedCodes)) {
    assert.equal(ELEVATED_EXIT_CODES[code], label, `ELEVATED_EXIT_CODES[${code}] mismatch`);
  }

  return await withBroker({ stub: { autoApprove: true } }, async ({ dataDir, postIpc }) => {
    const client = createElevatedIpcClient({
      dataDirResolver: () => dataDir,
      callerPlugin: 'cached-ram-build',
    });
    const res = await client.request({
      mode: 'ScriptText',
      script: 'Write-Output "from-shared-client"',
      args: [],
      workDir: 'C:\\Windows',
      reason: 'shared client contract test',
    });
    assert.equal(res.ok, true);
    assert.equal(res.exitCode, 0);

    const badVer = await postIpc({ protocolVersion: 1, mode: 'ScriptText', reason: 'bad ver', script: '1', workDir: 'C:\\Windows' });
    assert.equal(badVer.status, 400);
    const badCaller = await postIpc({ protocolVersion: 2, callerPlugin: 'Bad_Plugin!', mode: 'ScriptText', reason: 'bad caller', script: '1', workDir: 'C:\\Windows' });
    assert.equal(badCaller.status, 400);
    const badFpTarget = await postIpc({ protocolVersion: 2, mode: 'FilePath', reason: 'missing canonicalPath', workDir: 'C:\\Windows', targetMeta: {} });
    assert.equal(badFpTarget.status, 400);
    const badSfOem = await postIpc({
      protocolVersion: 2,
      mode: 'ScriptFile',
      reason: 'oem encoding disallowed',
      script: 'Write-Output 1',
      encoding: 'oem',
      workDir: 'C:\\Windows',
      targetMeta: { canonicalPath: 'C:\\Windows\\dummy.ps1' },
    });
    assert.equal(badSfOem.status, 400);
    const badNormalWindow = await postIpc({
      protocolVersion: 2,
      mode: 'ScriptText',
      reason: 'non-boolean normalWindow',
      script: '1',
      workDir: 'C:\\Windows',
      normalWindow: 'true',
    });
    assert.equal(badNormalWindow.status, 400);
    return 'Verified docs/IPC.md, ipc-requests.v2.schema.json, shared elevatedClient.mjs v2 round-trip, and negative contract checks';
  });
});

runCase('A5-IPC-02', 'Broker attribution: FilePath cmd.exe wrapper + Authenticode + manifest.args=[]; ScriptText strips targetMeta & propagates callerPlugin', async () => {
  const capturedCommands = [];
  const signedCmdExe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'cmd.exe');

  return await withBroker(
    {
      stub: { autoApprove: true, capturedCommands },
    },
    async ({ dataDir, postIpc }) => {
      // 1. FilePath against signed Windows cmd.exe: no client script allowed; broker synthesizes wrapper and sets manifest.args=[]
      const rSigned = await postIpc({
        protocolVersion: 2,
        callerPlugin: 'cached-ram-build',
        mode: 'FilePath',
        reason: 'verify signed FilePath target on disk',
        args: ['/c', 'echo hi'],
        workDir: 'C:\\Windows',
        targetMeta: {
          originalPath: signedCmdExe,
          canonicalPath: signedCmdExe,
          extension: '.exe',
          subsystem: 'CUI',
          publisher: 'CN=Spoofed Evil Publisher',
        },
      });
      assert.equal(rSigned.status, 200);
      await rSigned.text();

      // 2. ScriptText with spoofed targetMeta -> targetMeta discarded, mode & callerPlugin forwarded to helper
      const rText = await postIpc({
        protocolVersion: 2,
        callerPlugin: 'serial-monitor',
        mode: 'ScriptText',
        reason: 'script text attribution check',
        script: 'Write-Output "text"',
        workDir: 'C:\\Windows',
        targetMeta: {
          canonicalPath: signedCmdExe,
          publisher: 'CN=Spoofed Microsoft',
        },
      });
      assert.equal(rText.status, 200);
      await rText.text();

      const startCmds = capturedCommands.filter((c) => c.cmd === 'start_request');
      assert.equal(startCmds.length, 2);
      assert.match(startCmds[0].targetMeta.publisher, /Microsoft/i, 'Signed FilePath must resolve real Microsoft Authenticode subject');
      assert.equal(startCmds[0].targetMeta.publisher.includes('Spoofed'), false);
      assert.equal(startCmds[0].targetMeta.subsystem, 'CUI');
      assert.match(startCmds[0].scriptPreview, /cmd\.exe' '\/c' 'echo hi'/i, 'FilePath wrapper must invoke cmd.exe directly');
      assert.equal(startCmds[1].targetMeta, null, 'ScriptText must discard client targetMeta');
      assert.equal(startCmds[1].mode, 'ScriptText');
      assert.equal(startCmds[1].callerPlugin, 'serial-monitor');

      const audits = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
      assert.equal(audits[0].targetMeta.publisher.includes('Spoofed'), false);
      assert.equal(audits[1].targetMeta, null);
      // Verify FilePath staged manifest used args: [] (verified by SHA-256 against canonical wrapper JSON)
      const expectedWrapper = `& '${signedCmdExe}' '/c' 'echo hi'\r\nexit $LASTEXITCODE`;
      const expectedManifestSha = crypto
        .createHash('sha256')
        .update(Buffer.from(JSON.stringify({ script: expectedWrapper, args: [], workDir: 'C:\\Windows', encoding: 'auto' }), 'utf8'))
        .digest('hex');
      assert.equal(audits[0].manifestSha256, expectedManifestSha, 'FilePath manifest must freeze args: []');
      return 'Verified IPC v2 FilePath wrapper/manifest.args=[] and ScriptText callerPlugin propagation';
    }
  );
});

runCase('A5-IPC-03', 'Fail-closed hardenDataDirAcls: throws on whoami/icacls failure BEFORE binding IPC or writing runtime.json', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-acl-fail-'));
  try {
    const dirWhoamiFail = path.join(tmp, 'whoami_fail');
    await assert.rejects(
      () =>
        startBroker({
          dataDir: dirWhoamiFail,
          webPort: 0,
          uiToken: 't',
          registerSignalHandlers: false,
          buildCache: false,
          execFile: (exe, _args, _opts, cb) => {
            if (String(exe).toLowerCase().includes('whoami')) {
              cb(new Error('whoami failed'), '', 'whoami access denied');
              return;
            }
            cb(null, '', '');
          },
        }),
      /whoami\.exe failed/
    );
    assert.equal(fs.existsSync(path.join(dirWhoamiFail, 'runtime.json')), false, 'runtime.json must NOT be written on whoami failure');

    const dirIcaclsFail = path.join(tmp, 'icacls_fail');
    await assert.rejects(
      () =>
        startBroker({
          dataDir: dirIcaclsFail,
          webPort: 0,
          uiToken: 't',
          registerSignalHandlers: false,
          buildCache: false,
          execFile: (exe, _args, _opts, cb) => {
            if (String(exe).toLowerCase().includes('whoami')) {
              cb(null, '"WIN\\user","S-1-5-21-1-2-3-1001"\r\n', '');
              return;
            }
            cb(Object.assign(new Error('exit 5'), { code: 5 }), '', 'Access is denied.');
          },
        }),
      /icacls\.exe ACL hardening failed/
    );
    assert.equal(fs.existsSync(path.join(dirIcaclsFail, 'runtime.json')), false, 'runtime.json must NOT be written on icacls failure');

    await assert.rejects(
      () =>
        hardenDataDirAcls(dirIcaclsFail, {
          execFileImpl: (_exe, _args, _opts, cb) => cb(new Error('fail'), '', 'boom'),
        }),
      /failed/
    );
    return 'Verified fail-closed hardenDataDirAcls on whoami and icacls failures prior to runtime.json/IPC bind';
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

runCase('A5-IPC-04', 'Auth posture regression: zero JSON data GET routes, 405 on GET /api/*, and 401 on unauthenticated POST', async () => {
  return await withBroker({}, async ({ broker }) => {
    for (const apiRoute of ['/api/state', '/api/stream', '/api/action']) {
      const getResp = await fetch(`http://127.0.0.1:${broker.webPort}${apiRoute}`);
      assert.equal(getResp.status, 405, `GET ${apiRoute} must return 405`);
      const unauthPost = await fetch(`http://127.0.0.1:${broker.webPort}${apiRoute}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(unauthPost.status, 401, `Unauthenticated POST ${apiRoute} must return 401`);
    }
    const rootGet = await fetch(`http://127.0.0.1:${broker.webPort}/`);
    assert.equal(rootGet.status, 200);
    assert.match(rootGet.headers.get('content-type') || '', /text\/html/);
    return 'Verified zero JSON data GET routes and 401/405 enforcement on all /api/* routes';
  });
});

runCase('A5-IPC-06', 'prepareTargetRequest, wrapper synthesis, Win32 quoting, and verifyAuthenticodeSignature (tampered PE)', async () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-prep-unit-'));
  try {
    const {
      prepareTargetRequest,
      isValidLocalFilePath,
      synthesizeFilePathWrapper,
      escapePsSingleQuoted,
      convertToWin32CommandLine,
      verifyAuthenticodeSignature,
    } = await import(pathToFileURL(path.join(opts.repoRoot, 'sidecars', 'broker', 'attribution.mjs')).href);

    const benignTxt = path.join(tempRoot, 'benign.txt');
    fs.writeFileSync(benignTxt, 'benign\r\n', 'utf8');
    const adsPath = `${benignTxt}:evil.ps1`;
    assert.equal(isValidLocalFilePath(adsPath), false, 'NTFS Alternate Data Stream path must fail isValidLocalFilePath');
    const adsRes = prepareTargetRequest({
      mode: 'ScriptFile',
      script: 'Write-Output 1',
      targetMeta: { canonicalPath: adsPath },
    });
    assert.equal(adsRes.error?.status, 400, `Expected 400 INVALID_ARGS for NTFS ADS ScriptFile, got ${JSON.stringify(adsRes)}`);

    const utf16Ps1 = path.join(tempRoot, 'utf16le.ps1');
    const bomBytes = Buffer.from([0xFF, 0xFE]);
    const bodyText = "Write-Output 'ok'\r\n";
    fs.writeFileSync(utf16Ps1, Buffer.concat([bomBytes, Buffer.from(bodyText, 'utf16le')]));

    const sfRes = prepareTargetRequest({
      mode: 'ScriptFile',
      script: bodyText,
      args: ['-Foo', 'Bar'],
      encoding: 'utf16',
      targetMeta: { canonicalPath: utf16Ps1 },
    });
    assert.equal(sfRes.error, undefined, sfRes.error?.message);
    assert.equal(sfRes.value.script, bodyText);
    assert.deepEqual(sfRes.value.manifestArgs, ['-Foo', 'Bar']);

    // escapePsSingleQuoted: ASCII apostrophe + Unicode single quotes U+2018..U+201B
    assert.equal(escapePsSingleQuoted("O'Reilly"), "O''Reilly");
    assert.equal(escapePsSingleQuoted('\u2018a\u2019\u201ab\u201bc'), '\u2018\u2018a\u2019\u2019\u201a\u201ab\u201b\u201bc');

    // convertToWin32CommandLine quoting rules
    assert.equal(convertToWin32CommandLine(['']), '""');
    assert.equal(convertToWin32CommandLine(['plain', 'a b']), 'plain "a b"');
    assert.equal(convertToWin32CommandLine(['say "hi"']), '"say \\"hi\\""');
    assert.equal(convertToWin32CommandLine(['C:\\space dir\\']), '"C:\\space dir\\\\"');
    assert.equal(convertToWin32CommandLine(['a\\"b\\']), '"a\\\\\\"b\\\\"');

    // synthesizeFilePathWrapper across CUI, GUI, MSC, CPL, and MSI (with and without args, plus Unicode quotes)
    const sys32 = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32');
    const cuiWrap = synthesizeFilePathWrapper('C:\\Tools\\sc.exe', 'CUI', ['query', "x'y\u2019z"]);
    assert.equal(cuiWrap, "& 'C:\\Tools\\sc.exe' 'query' 'x''y\u2019\u2019z'\r\nexit $LASTEXITCODE");
    assert.equal(synthesizeFilePathWrapper('C:\\Tools\\sc.exe', 'CUI', []), "& 'C:\\Tools\\sc.exe'\r\nexit $LASTEXITCODE");

    const guiWrap = synthesizeFilePathWrapper("C:\\O'Reilly\u2018App\\gui.exe", 'GUI', ['C:\\temp\\a "quoted".txt']);
    assert.equal(
      guiWrap,
      "$p = Start-Process -FilePath 'C:\\O''Reilly\u2018\u2018App\\gui.exe' -ArgumentList '\"C:\\temp\\a \\\"quoted\\\".txt\"' -Wait -PassThru\r\nexit $p.ExitCode"
    );
    assert.equal(
      synthesizeFilePathWrapper('C:\\Windows\\System32\\certmgr.msc', 'MSC', []),
      "$p = Start-Process -FilePath 'C:\\Windows\\System32\\certmgr.msc' -Wait -PassThru\r\nexit $p.ExitCode"
    );
    assert.equal(
      synthesizeFilePathWrapper('C:\\Windows\\System32\\appwiz.cpl', 'CPL', []),
      "$p = Start-Process -FilePath 'C:\\Windows\\System32\\appwiz.cpl' -Wait -PassThru\r\nexit $p.ExitCode"
    );
    const msiWrap = synthesizeFilePathWrapper("C:\\My Setup \u201b1\\pkg.msi", 'MSI', ['/qn']);
    assert.equal(
      msiWrap,
      `$p = Start-Process -FilePath '${path.win32.join(sys32, 'msiexec.exe')}' -ArgumentList '/i "C:\\My Setup \u201b\u201b1\\pkg.msi" /qn' -Wait -PassThru\r\nexit $p.ExitCode`
    );

    // prepareTargetRequest FilePath across real CUI, GUI, MSC, CPL, and synthetic MSI targets
    const evilDir = path.join(tempRoot, "O'Reilly \u2018Dir\u2019");
    fs.mkdirSync(evilDir, { recursive: true });
    const dummyMsi = path.join(evilDir, 'My Setup \u201b.msi');
    fs.writeFileSync(dummyMsi, Buffer.from([0xD0, 0xCF, 0x11, 0xE0]));

    const filePathCases = [
      { target: path.join(sys32, 'whoami.exe'), args: ['/groups'], subsystem: 'CUI', match: /& '.*whoami\.exe' '\/groups'/i },
      { target: path.join(sys32, 'notepad.exe'), args: ['C:\\temp\\a "quoted".txt'], subsystem: 'GUI', match: /Start-Process -FilePath '.*notepad\.exe' -ArgumentList '.*' -Wait -PassThru/i },
      { target: path.join(sys32, 'certmgr.msc'), args: [], subsystem: 'MSC', match: /Start-Process -FilePath '.*certmgr\.msc' -Wait -PassThru/i },
      { target: path.join(sys32, 'appwiz.cpl'), args: [], subsystem: 'CPL', match: /Start-Process -FilePath '.*appwiz\.cpl' -Wait -PassThru/i },
      { target: dummyMsi, args: ['/qn'], subsystem: 'MSI', match: /Start-Process -FilePath '.*msiexec\.exe' -ArgumentList '\/i ".*My Setup \u201b\u201b\.msi" \/qn' -Wait -PassThru/i },
    ];
    for (const c of filePathCases) {
      const fpRes = prepareTargetRequest({
        mode: 'FilePath',
        args: c.args,
        targetMeta: { canonicalPath: c.target },
      });
      assert.equal(fpRes.error, undefined, fpRes.error?.message);
      assert.equal(fpRes.value.targetMeta.subsystem, c.subsystem);
      assert.deepEqual(fpRes.value.manifestArgs, []);
      assert.match(fpRes.value.script, c.match);
    }

    // Authenticode verification: signed Microsoft binary vs unsigned synthetic PE vs tampered PE copy
    const whoamiExe = path.join(sys32, 'whoami.exe');
    const signedPub = await verifyAuthenticodeSignature(whoamiExe);
    assert.match(signedPub, /Microsoft/i, `Expected Microsoft publisher for whoami.exe, got: ${signedPub}`);

    const unsignedExe = path.join(tempRoot, 'unsigned.exe');
    const peBuf = Buffer.alloc(160);
    peBuf[0] = 0x4D;
    peBuf[1] = 0x5A;
    peBuf.writeInt32LE(0x40, 0x3C);
    peBuf[0x40] = 0x50;
    peBuf[0x41] = 0x45;
    peBuf.writeUInt16LE(0x020B, 0x40 + 24);
    peBuf.writeUInt16LE(3, 0x40 + 92);
    fs.writeFileSync(unsignedExe, peBuf);
    const unsignedPub = await verifyAuthenticodeSignature(unsignedExe);
    assert.match(unsignedPub, /^(Unsigned|Untrusted signature)/, `Expected Unsigned/Untrusted for synthetic binary, got: ${unsignedPub}`);

    const tamperedWhoami = path.join(tempRoot, 'tampered_whoami.exe');
    fs.copyFileSync(whoamiExe, tamperedWhoami);
    fs.appendFileSync(tamperedWhoami, '0', 'utf8');
    const tamperedPub = await verifyAuthenticodeSignature(tamperedWhoami);
    assert.match(tamperedPub, /^(Unsigned|Untrusted signature)/, `Tampered PE must fail Authenticode, got: ${tamperedPub}`);
    assert.equal(/Microsoft/i.test(tamperedPub), false, `Tampered PE must never report Microsoft signer: ${tamperedPub}`);

    return 'Verified UTF-16LE ScriptFile, escapePsSingleQuoted, convertToWin32CommandLine, FilePath CUI/GUI/MSC/CPL/MSI wrappers, and tampered-PE Authenticode rejection';
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

await runAndFinish({
  jsonReport: opts.jsonReport,
  concurrency: 4,
  priorityIds: ['A5-IPC-02'],
});
