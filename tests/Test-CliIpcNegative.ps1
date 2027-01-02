<#
.SYNOPSIS
Area 3 (CLI IPC Negative Mappings): tools\Invoke-Elevated.ps1 broker HTTP error
mapping (409/400/413/401/500) and protocolVersion mismatch fail-fast checks.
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
. (Join-Path $PSScriptRoot 'lib\CliTestHelpers.ps1')
. (Join-Path $RepoRoot 'shared\test\TestCliResolvers.ps1')
if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
    $resolvedNode = Resolve-AgyNodeCommand -AllowSystemNodeFallback -Optional
    if (-not [string]::IsNullOrWhiteSpace($resolvedNode)) { $AgyNodePath = $resolvedNode }
}

$cliPath = Join-Path $RepoRoot 'tools\Invoke-Elevated.ps1'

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
        $psiNode2.Arguments = if ($nodeLaunch.UseCmd) { '/d /c "' + (Join-NativeCommandArgs -Arguments @($nodeLaunch.CmdPath, $mockErrFile)) + '"' } else { Join-NativeCommandArgs -Arguments @($mockErrFile) }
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
                $r = Invoke-CliInProcess -CliPath $cliPath -Params @{ ScriptText = 'Write-Output 1'; Reason = $c.Reason } -Env $envMap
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
            $r = Invoke-CliInProcess -CliPath $cliPath -Params @{ ScriptText = 'Write-Output 1'; Reason = "pv-$($c.Label)" } -Env $envMap
            if ($r.ExitCode -ne 1203 -or $r.Stdout -notmatch 'OUTCOME=SIDECAR_UNAVAILABLE EXIT=1203' -or $r.Stderr -notmatch $c.Expect) {
                throw "protocolVersion=$($c.Label): expected exit 1203 matching /$($c.Expect)/, got exit=$($r.ExitCode) out=$($r.Stdout) err=$($r.Stderr)"
            }
        }
        "Verified $($pvCases.Count) protocolVersion mismatch cases (missing/v1/v3/invalid) fail fast with exit 1203 and directional remediation"
    }

    Invoke-TestCase -Id 'A3-REPO-06' -Name 'Repo tools\Invoke-Elevated.ps1 ignores foreign sidecar_data ANTIGRAVITY_EXECUTABLE_DATA_DIR while honoring own and non-sidecar_data overrides' -Body {
        $ddAppData = Join-Path $tempRoot 'dd_appdata'
        $ddFallbackDir = Join-Path $ddAppData 'sidecar_data\elevated-exec\broker\data'
        $ddForeignDir = Join-Path $tempRoot 'other_root\sidecar_data\serial-monitor\monitor\data'
        $ddOwnDir = Join-Path $tempRoot 'other_root\sidecar_data\elevated-exec\broker\data'
        $ddOwnCaseDir = Join-Path $tempRoot 'other_root\sidecar_data\ELEVATED-EXEC\broker\data'
        $ddCustomDir = Join-Path $tempRoot 'custom_override_dir'
        foreach ($d in @($ddFallbackDir, $ddForeignDir, $ddOwnDir, $ddOwnCaseDir, $ddCustomDir)) {
            New-Item -ItemType Directory -Path $d -Force | Out-Null
        }

        [System.IO.File]::WriteAllText((Join-Path $ddFallbackDir 'runtime.json'), (@{ port = 54321; token = ('a' * 64); pid = $PID; protocolVersion = 1 } | ConvertTo-Json -Compress), $Utf8NoBom)
        $overrideRtJson = (@{ port = 54321; token = ('a' * 64); pid = $PID; protocolVersion = 3 } | ConvertTo-Json -Compress)
        foreach ($d in @($ddForeignDir, $ddOwnDir, $ddOwnCaseDir, $ddCustomDir)) {
            [System.IO.File]::WriteAllText((Join-Path $d 'runtime.json'), $overrideRtJson, $Utf8NoBom)
        }

        $ddCases = @(
            @{ Label = 'foreign';           ExecDir = $ddForeignDir;             Expect = 'older IPC protocol \(v1; v2 required\)' },
            @{ Label = 'foreign-trailing';  ExecDir = ($ddForeignDir + '\');     Expect = 'older IPC protocol \(v1; v2 required\)' },
            @{ Label = 'own';               ExecDir = $ddOwnDir;                 Expect = 'newer IPC protocol \(v3; v2 expected\)' },
            @{ Label = 'own-case';          ExecDir = $ddOwnCaseDir;             Expect = 'newer IPC protocol \(v3; v2 expected\)' },
            @{ Label = 'non-sidecar_data';  ExecDir = $ddCustomDir;              Expect = 'newer IPC protocol \(v3; v2 expected\)' }
        )
        foreach ($c in $ddCases) {
            $envMap = @{ ANTIGRAVITY_APP_DATA_DIR = $ddAppData; ANTIGRAVITY_EXECUTABLE_DATA_DIR = $c.ExecDir }
            $r = Invoke-CliInProcess -CliPath $cliPath -Params @{ ScriptText = 'Write-Output 1'; Reason = "dd-$($c.Label)" } -Env $envMap
            if ($r.ExitCode -ne 1203 -or $r.Stdout -notmatch 'OUTCOME=SIDECAR_UNAVAILABLE EXIT=1203' -or $r.Stderr -notmatch $c.Expect) {
                throw "dataDir=$($c.Label): expected exit 1203 matching /$($c.Expect)/, got exit=$($r.ExitCode) out=$($r.Stdout) err=$($r.Stderr)"
            }
        }
        "Verified foreign sidecar_data override falls back to ANTIGRAVITY_APP_DATA_DIR while own and non-sidecar_data overrides remain honored ($($ddCases.Count) cases)"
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
