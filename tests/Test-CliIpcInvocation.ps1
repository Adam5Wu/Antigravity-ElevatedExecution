<#
.SYNOPSIS
Area 3 (part 2): Opaque-box CLI (tools\Invoke-Elevated.ps1) IPC v2 invocations,
negative CLI rejections, UNC/device/HKLM-CWD path rejections, and broker HTTP error mapping.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force
. (Join-Path $RepoRoot 'shared\test\TestCliResolvers.ps1')
if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
    $resolvedNode = Resolve-AgyNodeCommand -AllowSystemNodeFallback -Optional
    if (-not [string]::IsNullOrWhiteSpace($resolvedNode)) { $AgyNodePath = $resolvedNode }
}

$cliPath = Join-Path $RepoRoot 'tools\Invoke-Elevated.ps1'

function New-SyntheticPeFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [uint16]$Magic = 0x020B,
        [uint16]$Subsystem = 3
    )
    $buf = New-Object byte[] 160
    $buf[0] = 0x4D; $buf[1] = 0x5A
    [System.Buffer]::BlockCopy([BitConverter]::GetBytes([int32]0x40), 0, $buf, 0x3C, 4)
    $buf[0x40] = 0x50; $buf[0x41] = 0x45
    [System.Buffer]::BlockCopy([BitConverter]::GetBytes([uint16]$Magic), 0, $buf, 0x40 + 24, 2)
    [System.Buffer]::BlockCopy([BitConverter]::GetBytes([uint16]$Subsystem), 0, $buf, 0x40 + 92, 2)
    [System.IO.File]::WriteAllBytes($Path, $buf)
}

function Invoke-CliInProcess {
    param(
        [Parameter(Mandatory = $true)][hashtable]$Params,
        [hashtable]$Env,
        [string]$Location
    )
    if ([Console]::OutputEncoding.CodePage -ne 65001) {
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    }

    $savedOut = [Console]::Out
    $savedErr = [Console]::Error
    $lastExitVar = Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
    $hasSavedLastExit = ($null -ne $lastExitVar)
    $savedLastExitCode = if ($hasSavedLastExit) { $lastExitVar.Value } else { $null }
    $savedLoc = Get-Location
    $savedEnv = @{}
    if ($Env) {
        foreach ($k in $Env.Keys) {
            $savedEnv[$k] = [Environment]::GetEnvironmentVariable($k, 'Process')
        }
    }

    $swOut = New-Object System.IO.StringWriter
    $swErr = New-Object System.IO.StringWriter
    try {
        [Console]::SetOut($swOut)
        [Console]::SetError($swErr)
        if ($Env) {
            foreach ($k in $Env.Keys) {
                $val = if ($null -eq $Env[$k]) { $null } else { [string]$Env[$k] }
                [Environment]::SetEnvironmentVariable($k, $val, 'Process')
            }
        }
        if ($Location) {
            Set-Location -LiteralPath $Location
        }
        $global:LASTEXITCODE = 0
        $null = & $cliPath @Params
        $afterExitVar = Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
        $exitCode = if ($null -ne $afterExitVar -and $null -ne $afterExitVar.Value) { [int]$afterExitVar.Value } else { 0 }
        return [pscustomobject]@{
            ExitCode = $exitCode
            Stdout   = $swOut.ToString()
            Stderr   = $swErr.ToString()
        }
    }
    finally {
        [Console]::SetOut($savedOut)
        [Console]::SetError($savedErr)
        $swOut.Dispose()
        $swErr.Dispose()
        foreach ($k in $savedEnv.Keys) {
            [Environment]::SetEnvironmentVariable($k, $savedEnv[$k], 'Process')
        }
        if ($hasSavedLastExit) {
            $global:LASTEXITCODE = $savedLastExitCode
        }
        else {
            Remove-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
        }
        Set-Location -LiteralPath $savedLoc.Path
    }
}

function Start-BgChild {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$RawArguments,
        [string]$PsFile,
        [string[]]$PsArgs = @(),
        [hashtable]$Env,
        [System.Collections.Generic.List[object]]$TrackList
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    if ($PsFile) {
        $psi.FileName = 'powershell.exe'
        $psi.Arguments = Join-ArgLine (@('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $PsFile) + @($PsArgs))
    }
    else {
        $psi.FileName = $FilePath
        $psi.Arguments = if ($PSBoundParameters.ContainsKey('RawArguments')) { $RawArguments } else { Join-ArgLine $ArgumentList }
    }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    if ($Env) {
        foreach ($k in $Env.Keys) {
            if ($null -eq $Env[$k]) { $psi.EnvironmentVariables.Remove($k) }
            else { $psi.EnvironmentVariables[$k] = [string]$Env[$k] }
        }
    }
    $p = [System.Diagnostics.Process]::Start($psi)
    $handle = [pscustomobject]@{
        Process   = $p
        OutTask   = $p.StandardOutput.ReadToEndAsync()
        ErrTask   = $p.StandardError.ReadToEndAsync()
        Psi       = $psi
        Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        Collected = $false
    }
    if ($null -ne $TrackList) {
        $TrackList.Add($handle) | Out-Null
    }
    return $handle
}

function Wait-BgChild {
    param(
        [Parameter(Mandatory = $true)]$Handle,
        [int]$TimeoutMs = 30000
    )
    $p = $Handle.Process
    $remainingMs = [Math]::Max(5000, $TimeoutMs - [int]$Handle.Stopwatch.ElapsedMilliseconds)
    if (-not $p.WaitForExit($remainingMs)) {
        try { $null = & taskkill.exe /F /T /PID $p.Id 2>&1 } catch {}
        try { $p.Kill() } catch {}
        try { $null = $p.WaitForExit(5000) } catch {}
        $partial = if ($Handle.OutTask.Wait(2000)) { $Handle.OutTask.Result } else { '' }
        throw ("Background child timed out after {0} ms: {1} {2}`nstdout: {3}" -f $TimeoutMs, $Handle.Psi.FileName, $Handle.Psi.Arguments, $partial)
    }
    $p.WaitForExit()
    $Handle.Stopwatch.Stop()
    $exitCode = $p.ExitCode
    $stdout = $Handle.OutTask.Result
    $stderr = $Handle.ErrTask.Result
    $Handle.Collected = $true
    $p.Dispose()
    return [pscustomobject]@{
        ExitCode  = $exitCode
        Stdout    = $stdout
        Stderr    = $stderr
        ElapsedMs = $Handle.Stopwatch.ElapsedMilliseconds
    }
}

$tempRoot = Join-Path $env:TEMP ('ae-area3-ipc-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$origLocation = Get-Location
$bgHandles = New-Object 'System.Collections.Generic.List[object]'

try {
    $sys32 = [System.Environment]::SystemDirectory

    $mockAppData = Join-Path $tempRoot 'mock_appdata'
    $brokerData = Join-Path $mockAppData 'sidecar_data\elevated-exec\broker\data'
    $capturedPath = Join-Path $tempRoot 'captured_requests.json'
    $errAppData = Join-Path $tempRoot 'err_appdata'
    $errData = Join-Path $errAppData 'sidecar_data\elevated-exec\broker\data'
    $bgMockBrokerHandle = $null
    $bgMockErrHandle = $null

    if (Test-Path -LiteralPath $AgyNodePath -PathType Leaf) {
        New-Item -ItemType Directory -Path $brokerData, $errData -Force | Out-Null
        $mockServerJs = @'
import http from 'node:http';
import fs from 'node:fs';
import crypto from 'node:crypto';
const dataDir = process.env.MOCK_DATA_DIR;
const capturedFile = process.env.CAPTURED_FILE;
const token = crypto.randomBytes(32).toString('hex');
const captured = [];
const server = http.createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/ipc/requests') {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      if ((req.headers.authorization || '') !== `Bearer ${token}`) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
        return;
      }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      captured.push(body);
      fs.writeFileSync(capturedFile, JSON.stringify(captured, null, 2), 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache' });
      res.flushHeaders();
      if (String(body.reason || '').includes('SSE_RICH')) {
        const esc = (o) => JSON.stringify(o).replace(/[\u0080-\uffff]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
        res.write(`: keepalive\n\n`);
        res.write(`event: pending\ndata: ${JSON.stringify({ requestId: 'req-rich' })}\n\n`);
        res.write(`event: state\ndata: ${JSON.stringify({ state: 'RUNNING' })}\n\n`);
        res.write(`event: stdout\ndata: not-json{\n\n`);
        res.write(`event: stdout\ndata: ${esc({ text: 'esc-\u72b6\u6001-\ud83d\ude00\n' })}\n\n`);
        res.write(`event: stdout\ndata: ${JSON.stringify({ text: 'raw-状态-😀\n' })}\n\n`);
        res.write(`event: stderr\ndata: ${JSON.stringify({ text: 'err-状态\n' })}\n\n`);
        setTimeout(() => {
          res.write('event: stdout\nda');
          setTimeout(() => {
            res.write(`ta: ${JSON.stringify({ text: 'split-ok\n' })}\n\n`);
            res.end(`event: outcome\ndata: ${JSON.stringify({ outcome: 'FAILED', exitCode: 5, message: 'boom-状态' })}\n`);
          }, 80);
        }, 80);
        return;
      }
      res.write(`event: pending\ndata: ${JSON.stringify({ requestId: 'req-' + captured.length, state: 'AWAITING_CLICK1' })}\n\n`);
      res.write(`event: stdout\ndata: ${JSON.stringify({ text: 'MOCK_OK:' + body.mode + '\n' })}\n\n`);
      res.write(`event: outcome\ndata: ${JSON.stringify({ outcome: 'COMPLETED', exitCode: 0, message: 'done' })}\n\n`);
      res.end();
    });
    return;
  }
  res.writeHead(404);
  res.end();
});
server.listen(0, '127.0.0.1', () => {
  const port = server.address().port;
  fs.writeFileSync(`${dataDir}\\runtime.json`, JSON.stringify({ port, token, pid: process.pid, startedAt: new Date().toISOString() }), 'utf8');
  console.log(`READY:${port}`);
});
'@
        $mockServerFile = Join-Path $tempRoot 'mock_broker.mjs'
        [System.IO.File]::WriteAllText($mockServerFile, $mockServerJs, $Utf8NoBom)

        $mockErrJs = @'
import http from 'node:http';
import fs from 'node:fs';
import crypto from 'node:crypto';
const token = crypto.randomBytes(32).toString('hex');
const send = (res, code, body, type) => { res.writeHead(code, { 'Content-Type': type || 'application/json' }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };
const server = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    if ((req.headers.authorization || '') !== `Bearer ${token}`) return send(res, 401, { ok: false, error: 'unauthorized' });
    const reason = String(JSON.parse(Buffer.concat(chunks).toString('utf8')).reason || '');
    if (reason === 'E409J') return send(res, 409, { outcome: 'SESSION_NOT_INTERACTIVE', exitCode: 1202, message: 'no interactive desktop' });
    if (reason === 'E409P') return send(res, 409, 'busy-plain', 'text/plain');
    if (reason === 'E400J') return send(res, 400, { outcome: 'INVALID_ARGS', exitCode: 1206, message: 'bad-request-msg' });
    if (reason === 'E413M') return send(res, 413, { message: 'too-large-msg' });
    if (reason === 'E404') return send(res, 404, 'nope', 'text/plain');
    if (reason === 'E500') return send(res, 500, 'kaput', 'text/plain');
    if (reason === 'E401') return send(res, 401, { ok: false, error: 'x' });
    send(res, 418, 'teapot', 'text/plain');
  });
});
server.listen(0, '127.0.0.1', () => {
  const port = server.address().port;
  fs.writeFileSync(`${process.env.MOCK_DATA_DIR}\\runtime.json`, JSON.stringify({ port, token, pid: process.pid, startedAt: new Date().toISOString() }), 'utf8');
  console.log(`READY:${port}`);
});
'@
        $mockErrFile = Join-Path $tempRoot 'mock_err_broker.mjs'
        [System.IO.File]::WriteAllText($mockErrFile, $mockErrJs, $Utf8NoBom)

        $nodeLaunch = Resolve-NodeLaunchSpec -NodePath $AgyNodePath
        $psiNode1 = New-Object System.Diagnostics.ProcessStartInfo
        $psiNode1.FileName = $nodeLaunch.FilePath
        $psiNode1.Arguments = if ($nodeLaunch.UseCmd) { '/d /c "' + (Join-ArgLine @($nodeLaunch.CmdPath, $mockServerFile)) + '"' } else { Join-ArgLine @($mockServerFile) }
        $psiNode1.UseShellExecute = $false
        $psiNode1.CreateNoWindow = $true
        $psiNode1.RedirectStandardOutput = $true
        $psiNode1.RedirectStandardError = $true
        foreach ($k in $nodeLaunch.Env.Keys) { $psiNode1.EnvironmentVariables[$k] = $nodeLaunch.Env[$k] }
        $psiNode1.EnvironmentVariables['MOCK_DATA_DIR'] = $brokerData
        $psiNode1.EnvironmentVariables['CAPTURED_FILE'] = $capturedPath
        $bgMockBrokerHandle = [pscustomobject]@{ Process = [System.Diagnostics.Process]::Start($psiNode1); Collected = $false }
        $bgHandles.Add($bgMockBrokerHandle) | Out-Null

        $psiNode2 = New-Object System.Diagnostics.ProcessStartInfo
        $psiNode2.FileName = $nodeLaunch.FilePath
        $psiNode2.Arguments = if ($nodeLaunch.UseCmd) { '/d /c "' + (Join-ArgLine @($nodeLaunch.CmdPath, $mockErrFile)) + '"' } else { Join-ArgLine @($mockErrFile) }
        $psiNode2.UseShellExecute = $false
        $psiNode2.CreateNoWindow = $true
        $psiNode2.RedirectStandardOutput = $true
        $psiNode2.RedirectStandardError = $true
        foreach ($k in $nodeLaunch.Env.Keys) { $psiNode2.EnvironmentVariables[$k] = $nodeLaunch.Env[$k] }
        $psiNode2.EnvironmentVariables['MOCK_DATA_DIR'] = $errData
        $bgMockErrHandle = [pscustomobject]@{ Process = [System.Diagnostics.Process]::Start($psiNode2); Collected = $false }
        $bgHandles.Add($bgMockErrHandle) | Out-Null
    }

    Invoke-TestCase -Id 'A3-REPO-02' -Name 'Repo tools\Invoke-Elevated.ps1 opaque-box IPC v2 payloads (FilePath omits script + forwards args, ScriptFile zh-CN, rich SSE)' -Body {
        if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf) -or $null -eq $bgMockBrokerHandle) { throw "agy-node.cmd missing: $AgyNodePath" }
        $mockProc = $bgMockBrokerHandle.Process

        try {
            $readyLine = $mockProc.StandardOutput.ReadLine()
            if ($readyLine -notlike 'READY:*') {
                throw "Mock broker failed to start: out=$readyLine err=$($mockProc.StandardError.ReadToEnd())"
            }

            $rtPath = Join-Path $brokerData 'runtime.json'
            $rt = (Get-Content -LiteralPath $rtPath -Raw) | ConvertFrom-Json
            if (-not (Get-Process -Id $rt.pid -ErrorAction SilentlyContinue)) {
                $rt.pid = $mockProc.Id
                [System.IO.File]::WriteAllText($rtPath, ($rt | ConvertTo-Json -Compress), $Utf8NoBom)
            }

            $rogueDir = Join-Path $tempRoot 'rogue_cli_dir'
            New-Item -ItemType Directory -Path $rogueDir -Force | Out-Null
            New-SyntheticPeFile -Path (Join-Path $rogueDir 'whoami.exe') -Magic 0x020B -Subsystem 2

            $msiDir = Join-Path $tempRoot 'space folder'
            New-Item -ItemType Directory -Path $msiDir -Force | Out-Null
            $dummyMsi = Join-Path $msiDir 'my pkg.msi'
            [System.IO.File]::WriteAllBytes($dummyMsi, [byte[]](0xD0, 0xCF, 0x11, 0xE0))

            $zhScriptFile = Join-Path $tempRoot 'zh_nobom.ps1'
            [System.IO.File]::WriteAllText($zhScriptFile, "Write-Output '状态/系统/目录/未知/小'`r`n", $Utf8NoBom)

            $envMap = @{ ANTIGRAVITY_APP_DATA_DIR = $mockAppData; ANTIGRAVITY_EXECUTABLE_DATA_DIR = $null }
            $invocations = @(
                @{ FilePath = 'whoami.exe'; ArgumentList = @('/groups'); Encoding = 'oem'; WorkDir = $rogueDir; Reason = 'CUI test' },
                @{ FilePath = "$sys32\notepad.exe"; ArgumentList = @('C:\my docs\note 1.txt'); Reason = 'GUI spaced arg test' },
                @{ FilePath = "$sys32\certmgr.msc"; Reason = 'MSC test' },
                @{ FilePath = "$sys32\appwiz.cpl"; Reason = 'CPL test' },
                @{ FilePath = $dummyMsi; ArgumentList = @('/qn'); Reason = 'Spaced MSI test' },
                @{ ScriptFile = $zhScriptFile; Reason = 'UTF8 no-BOM zh-CN test' }
            )

            foreach ($cliParams in $invocations) {
                $r = Invoke-CliInProcess -Params $cliParams -Env $envMap
                if ($r.ExitCode -ne 0 -or $r.Stdout -notmatch 'ELEVATION_PENDING:' -or $r.Stdout -notmatch '\[elevated-exec\] OUTCOME=COMPLETED EXIT=0') {
                    throw "CLI failed for [$($cliParams.Reason)]: exit=$($r.ExitCode) out=$($r.Stdout) err=$($r.Stderr)"
                }
            }

            $reqs = (Get-Content -LiteralPath $capturedPath -Raw -Encoding UTF8) | ConvertFrom-Json
            if ($reqs.Count -ne 6) { throw "Expected 6 captured requests, got $($reqs.Count)" }
            for ($ri = 0; $ri -lt $reqs.Count; $ri++) {
                if ([int]$reqs[$ri].protocolVersion -ne 2) {
                    throw "Req $ri expected protocolVersion=2, got $($reqs[$ri].protocolVersion)"
                }
            }
            if ($reqs[0].targetMeta.canonicalPath -ine "$sys32\whoami.exe" -or $reqs[0].targetMeta.subsystem -ne 'CUI' -or $reqs[0].encoding -cne 'oem') {
                throw "Req 0 rogue isolation/CUI/oem failed: $($reqs[0] | ConvertTo-Json -Compress)"
            }
            for ($fi = 0; $fi -le 4; $fi++) {
                if ($reqs[$fi].PSObject.Properties['script']) {
                    throw "Req $fi (FilePath) must omit 'script' property under IPC v2"
                }
            }
            if (@($reqs[1].args).Count -ne 1 -or $reqs[1].args[0] -cne 'C:\my docs\note 1.txt') {
                throw "Req 1 GUI spaced-arg array mismatch: $($reqs[1].args | ConvertTo-Json -Compress)"
            }
            if ($reqs[2].targetMeta.subsystem -ne 'MSC' -or $reqs[3].targetMeta.subsystem -ne 'CPL' -or $reqs[4].targetMeta.subsystem -ne 'MSI') {
                throw 'Subsystem metadata mismatch on MSC/CPL/MSI'
            }
            if (@($reqs[4].args).Count -ne 1 -or $reqs[4].args[0] -cne '/qn') {
                throw "Req 4 spaced MSI args mismatch: $($reqs[4].args | ConvertTo-Json -Compress)"
            }
            if ($reqs[5].script -notmatch '状态/系统/目录/未知/小') {
                throw "Req 5 zh-CN BOM-less ScriptFile corrupted: $($reqs[5].script)"
            }

            $rich = Invoke-Child -PsFile $cliPath -PsArgs @('-ScriptFile', $zhScriptFile, '-Reason', 'SSE_RICH test') -Env $envMap -TimeoutMs 30000
            $emoji = [System.Char]::ConvertFromUtf32(0x1F600)
            if ($rich.ExitCode -ne 5) { throw "SSE_RICH expected exit 5, got $($rich.ExitCode) out=$($rich.Stdout) err=$($rich.Stderr)" }
            foreach ($want in @('ELEVATION_PENDING: req-rich', "esc-状态-$emoji", "raw-状态-$emoji", 'split-ok', '[elevated-exec] OUTCOME=FAILED EXIT=5')) {
                if (-not $rich.Stdout.Contains($want)) { throw "SSE_RICH stdout missing [$want]: $($rich.Stdout)" }
            }
            foreach ($bad in @('not-json', 'RUNNING', 'err-状态')) {
                if ($rich.Stdout.Contains($bad)) { throw "SSE_RICH stdout must not contain [$bad]: $($rich.Stdout)" }
            }
            if (-not $rich.Stderr.Contains('err-状态') -or -not $rich.Stderr.Contains('boom-状态')) { throw "SSE_RICH stderr mismatch: $($rich.Stderr)" }
            'Verified all 6 live opaque-box Invoke-Elevated.ps1 -> loopback IPC v2 SSE contracts and rich SSE parsing'
        }
        finally {
            $bgMockBrokerHandle.Collected = $true
            try { if (-not $mockProc.HasExited) { $null = & taskkill.exe /F /T /PID $mockProc.Id 2>&1 } } catch {}
            $mockProc.Dispose()
        }
    }

    Invoke-TestCase -Id 'A3-REPO-04' -Name 'Repo tools\Invoke-Elevated.ps1 maps broker HTTP errors (409/400/413 JSON, plain 409/404, 401, 500) to the OUTCOME/EXIT contract' -Body {
        if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf) -or $null -eq $bgMockErrHandle) { throw "agy-node.cmd missing: $AgyNodePath" }
        $mockProc = $bgMockErrHandle.Process
        try {
            if ($mockProc.StandardOutput.ReadLine() -notlike 'READY:*') { throw "Mock error broker failed to start: $($mockProc.StandardError.ReadToEnd())" }
            $rtPath = Join-Path $errData 'runtime.json'
            $rt = (Get-Content -LiteralPath $rtPath -Raw) | ConvertFrom-Json
            if (-not (Get-Process -Id $rt.pid -ErrorAction SilentlyContinue)) {
                $rt.pid = $mockProc.Id
                [System.IO.File]::WriteAllText($rtPath, ($rt | ConvertTo-Json -Compress), $Utf8NoBom)
            }

            $envMap = @{ ANTIGRAVITY_APP_DATA_DIR = $errAppData; ANTIGRAVITY_EXECUTABLE_DATA_DIR = $null }
            $cases = @(
                @{ Reason = 'E409J'; Exit = 1202; Outcome = 'SESSION_NOT_INTERACTIVE'; Diag = 'no interactive desktop' },
                @{ Reason = 'E409P'; Exit = 1206; Outcome = 'INVALID_ARGS'; Diag = 'busy-plain' },
                @{ Reason = 'E400J'; Exit = 1206; Outcome = 'INVALID_ARGS'; Diag = 'bad-request-msg' },
                @{ Reason = 'E413M'; Exit = 1206; Outcome = 'INVALID_ARGS'; Diag = 'too-large-msg' },
                @{ Reason = 'E404'; Exit = 1206; Outcome = 'INVALID_ARGS'; Diag = 'nope' },
                @{ Reason = 'E500'; Exit = 1203; Outcome = 'SIDECAR_UNAVAILABLE'; Diag = 'HTTP 500' },
                @{ Reason = 'E401'; Exit = 1203; Outcome = 'SIDECAR_UNAVAILABLE'; Diag = 'HTTP 401' },
                @{ Reason = 'OTHER'; Exit = 1206; Outcome = 'INVALID_ARGS'; Diag = 'teapot' }
            )
            foreach ($c in $cases) {
                $r = Invoke-CliInProcess -Params @{ ScriptText = 'Write-Output 1'; Reason = $c.Reason } -Env $envMap
                if ($r.ExitCode -ne $c.Exit -or $r.Stdout -notmatch "OUTCOME=$($c.Outcome) EXIT=$($c.Exit)" -or -not $r.Stderr.Contains($c.Diag)) {
                    throw "HTTP error mapping $($c.Reason): expected $($c.Outcome)/$($c.Exit) with [$($c.Diag)], got exit=$($r.ExitCode) out=$($r.Stdout) err=$($r.Stderr)"
                }
            }
            "Verified $($cases.Count) broker HTTP error mappings (JSON outcome passthrough, 401->1203, 4xx->1206, other->1203)"
        }
        finally {
            $bgMockErrHandle.Collected = $true
            try { if (-not $mockProc.HasExited) { $null = & taskkill.exe /F /T /PID $mockProc.Id 2>&1 } } catch {}
            $mockProc.Dispose()
        }
    }
    Invoke-RegisteredTestCases -Salt 'Test-CliIpcInvocation'
}
finally {
    foreach ($h in $bgHandles) {
        if (-not $h.Collected) {
            try { if (-not $h.Process.HasExited) { $null = & taskkill.exe /F /T /PID $h.Process.Id 2>&1 } } catch {}
            try { $h.Process.Dispose() } catch {}
        }
    }
    Set-Location -LiteralPath $origLocation
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

exit (Complete-TestModule -Module 'Test-CliIpcInvocation.ps1' -JsonReport $JsonReport)
