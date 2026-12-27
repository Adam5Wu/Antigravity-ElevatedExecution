/**
 * Area 5 (helperProc.mjs .exe fast-path, -BuildCache skip, ProgramFiles trust boundary, and reparse/EACCES fail-closed).
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import {
  parseSuiteArgs,
  createSuiteRunner,
  runPs,
  createWithBroker,
} from './lib/brokerTestHarness.mjs';

const opts = parseSuiteArgs(process.argv.slice(2));
const { runCase, runAndFinish } = createSuiteRunner('Test-BrokerExeFastPath.mjs');
const { startBroker } = await createWithBroker(opts.repoRoot);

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
  concurrency: 1,
  priorityIds: ['A5-REPO-15'],
});
