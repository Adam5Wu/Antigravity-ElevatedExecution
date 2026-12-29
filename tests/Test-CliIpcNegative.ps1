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

function Invoke-CliInProcess {
    param(
        [Parameter(Mandatory = $true)][hashtable]$Params,
        [hashtable]$Env,
        [string]$Location
    )
    $savedEncoding = [Console]::OutputEncoding
    if ($savedEncoding.CodePage -ne 65001) {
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
        [Console]::OutputEncoding = $savedEncoding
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
    $errAppData = Join-Path $tempRoot 'err_appdata'
    $errData = Join-Path $errAppData 'sidecar_data\elevated-exec\broker\data'
    $bgMockErrHandle = $null
    if (Test-Path -LiteralPath $AgyNodePath -PathType Leaf) {
        New-Item -ItemType Directory -Path $errData -Force | Out-Null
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
  fs.writeFileSync(`${process.env.MOCK_DATA_DIR}\\runtime.json`, JSON.stringify({ port, token, pid: process.pid, protocolVersion: 2, version: '2.0.0', startedAt: new Date().toISOString() }), 'utf8');
  console.log(`READY:${port}`);
});
'@
        $mockErrFile = Join-Path $tempRoot 'mock_err_broker.mjs'
        [System.IO.File]::WriteAllText($mockErrFile, $mockErrJs, $Utf8NoBom)

        $nodeLaunch = Resolve-NodeLaunchSpec -NodePath $AgyNodePath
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

    Invoke-TestCase -Id 'A3-REPO-05' -Name 'Repo tools\Invoke-Elevated.ps1 fails fast (1203) with directional remediation on missing, v1, v3, or invalid protocolVersion' -Body {
        $pvAppData = Join-Path $tempRoot 'pv_appdata'
        $pvBrokerData = Join-Path $pvAppData 'sidecar_data\elevated-exec\broker\data'
        New-Item -ItemType Directory -Path $pvBrokerData -Force | Out-Null
        $rtFile = Join-Path $pvBrokerData 'runtime.json'
        $envMap = @{ ANTIGRAVITY_APP_DATA_DIR = $pvAppData; ANTIGRAVITY_EXECUTABLE_DATA_DIR = $null }

        $pvCases = @(
            @{ Label = 'missing'; Runtime = @{ port = 54321; token = ('a' * 64); pid = $PID }; Expect = 'older IPC protocol \(v1; v2 required\)\. Update or restart the elevated-exec plugin\.' },
            @{ Label = 'v1';      Runtime = @{ port = 54321; token = ('a' * 64); pid = $PID; protocolVersion = 1 }; Expect = 'older IPC protocol \(v1; v2 required\)\. Update or restart the elevated-exec plugin\.' },
            @{ Label = 'v3';      Runtime = @{ port = 54321; token = ('a' * 64); pid = $PID; protocolVersion = 3 }; Expect = 'newer IPC protocol \(v3; v2 expected\)\. Update the calling plugin\.' },
            @{ Label = 'string';  Runtime = @{ port = 54321; token = ('a' * 64); pid = $PID; protocolVersion = '2' }; Expect = 'invalid IPC protocol version \(v2 required\)\. Update or restart the elevated-exec plugin\.' }
        )
        foreach ($c in $pvCases) {
            [System.IO.File]::WriteAllText($rtFile, ($c.Runtime | ConvertTo-Json -Compress), $Utf8NoBom)
            $r = Invoke-CliInProcess -Params @{ ScriptText = 'Write-Output 1'; Reason = "pv-$($c.Label)" } -Env $envMap
            if ($r.ExitCode -ne 1203 -or $r.Stdout -notmatch 'OUTCOME=SIDECAR_UNAVAILABLE EXIT=1203' -or $r.Stderr -notmatch $c.Expect) {
                throw "protocolVersion=$($c.Label): expected exit 1203 matching /$($c.Expect)/, got exit=$($r.ExitCode) out=$($r.Stdout) err=$($r.Stderr)"
            }
        }
        "Verified $($pvCases.Count) protocolVersion mismatch cases (missing/v1/v3/invalid) fail fast with exit 1203 and directional remediation"
    }
    Invoke-RegisteredTestCases -Salt 'Test-CliIpcNegative'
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

exit (Complete-TestModule -Module 'Test-CliIpcNegative.ps1' -JsonReport $JsonReport)
