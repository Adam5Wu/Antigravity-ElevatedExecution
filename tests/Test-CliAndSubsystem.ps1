<#
.SYNOPSIS
Area 3: real CLI (tools\Invoke-Elevated.ps1) PE subsystem parsing, -FilePath allowlist,
System32/HKLM PATH isolation, wrapper generation (Unicode-quote & Win32 argv quoting), and
opaque-box CLI IPC / negative path verification.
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
. (Join-Path $RepoRoot 'shared\ps\TestEnvResolvers.ps1')
if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
    $resolvedNode = Resolve-AgyNodeCommand -AllowSystemNodeFallback -Optional
    if (-not [string]::IsNullOrWhiteSpace($resolvedNode)) { $AgyNodePath = $resolvedNode }
}

$cliPath = Join-Path $RepoRoot 'tools\Invoke-Elevated.ps1'
Import-ScriptFunctions -Path $cliPath -Name @(
    'Escape-PsSingleQuoted',
    'ConvertTo-Win32CommandLine',
    'Get-PeSubsystemInfo',
    'Test-LocalDriveRoot',
    'Resolve-LocalFsPath',
    'Resolve-AllowedElevatedTarget',
    'New-ElevatedWrapperScript',
    'Get-ActiveOemCodePage',
    'Read-ScriptFileStrict',
    'Get-SanitizedSourceMetadata'
)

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

function Resolve-NodeLaunchSpec {
    param([Parameter(Mandatory = $true)][string]$NodePath)
    $ext = [System.IO.Path]::GetExtension($NodePath).ToLowerInvariant()
    if ($ext -in @('.cmd', '.bat') -and [System.IO.File]::Exists($NodePath)) {
        $cmdText = [System.IO.File]::ReadAllText($NodePath)
        $envVars = @{}
        foreach ($m in [regex]::Matches($cmdText, '(?im)^\s*set\s+([A-Za-z_][A-Za-z0-9_]*)=([^\r\n]*)')) {
            $envVars[$m.Groups[1].Value] = $m.Groups[2].Value.Trim()
        }
        $exeMatch = [regex]::Match($cmdText, '(?im)^\s*(?:"([^"]+\.exe)"|([^\s"]+\.exe))\s+%\*')
        if ($exeMatch.Success) {
            $candidate = if ($exeMatch.Groups[1].Success) { $exeMatch.Groups[1].Value } else { $exeMatch.Groups[2].Value }
            if ([System.IO.File]::Exists($candidate)) {
                return [pscustomobject]@{
                    FilePath = $candidate
                    UseCmd   = $false
                    CmdPath  = $NodePath
                    Env      = $envVars
                }
            }
        }
        return [pscustomobject]@{
            FilePath = 'cmd.exe'
            UseCmd   = $true
            CmdPath  = $NodePath
            Env      = @{}
        }
    }
    return [pscustomobject]@{
        FilePath = $NodePath
        UseCmd   = $false
        CmdPath  = $NodePath
        Env      = @{}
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

$tempRoot = Join-Path $env:TEMP ('ae-area3-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$origLocation = Get-Location
$bgHandles = New-Object 'System.Collections.Generic.List[object]'

try {
    $sys32 = [System.Environment]::SystemDirectory
    $winRoot = $env:SystemRoot

    # Pre-start independent child processes early so their startup overlaps with in-process Tier 1/2 checks.
    $echoScript = Join-Path $tempRoot 'echo_win32_args.ps1'
    [System.IO.File]::WriteAllText($echoScript, "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding(`$false)`r`nforeach (`$a in `$args) { [Console]::Out.WriteLine('ARG=' + `$a) }`r`n", $Utf8Bom)
    $rtArgs = @('plain', '', 'space arg', 'say "hi"', 'C:\space dir\', 'a\"b\', "unicode’quote; echo x")
    $rawArgLine = "-NoProfile -ExecutionPolicy Bypass -File `"$echoScript`" " + (ConvertTo-Win32CommandLine -ArgList $rtArgs)
    $bgEcho = Start-BgChild -FilePath 'powershell.exe' -RawArguments $rawArgLine -TrackList $bgHandles

    $emptyAppData = Join-Path $tempRoot 'empty_appdata'
    New-Item -ItemType Directory -Path $emptyAppData -Force | Out-Null
    $noSidecarEnv = @{ ANTIGRAVITY_APP_DATA_DIR = $emptyAppData; ANTIGRAVITY_EXECUTABLE_DATA_DIR = $null }
    $bgNoSidecar = Start-BgChild -PsFile $cliPath -PsArgs @('-ScriptText', 'Write-Output 1', '-Reason', 'test no sidecar') -Env $noSidecarEnv -TrackList $bgHandles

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
        res.end(JSON.stringify({ error: 'unauthorized' }));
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
    if ((req.headers.authorization || '') !== `Bearer ${token}`) return send(res, 401, { error: 'unauthorized' });
    const reason = String(JSON.parse(Buffer.concat(chunks).toString('utf8')).reason || '');
    if (reason === 'E409J') return send(res, 409, { outcome: 'SESSION_NOT_INTERACTIVE', exitCode: 1202, message: 'no interactive desktop' });
    if (reason === 'E409P') return send(res, 409, 'busy-plain', 'text/plain');
    if (reason === 'E400J') return send(res, 400, { outcome: 'INVALID_ARGS', exitCode: 1206, message: 'bad-request-msg' });
    if (reason === 'E413M') return send(res, 413, { message: 'too-large-msg' });
    if (reason === 'E404') return send(res, 404, 'nope', 'text/plain');
    if (reason === 'E500') return send(res, 500, 'kaput', 'text/plain');
    if (reason === 'E401') return send(res, 401, { error: 'x' });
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

    # --- TIER 1 ---
    Invoke-TestCase -Id 'A3-T1-01' -Name 'Real Get-PeSubsystemInfo on Windows System32, Windows, and SysWOW64 binaries' -Body {
        $expected = @(
            @{ Path = "$sys32\whoami.exe"; Sub = 3; Magic = 0x020B },
            @{ Path = "$sys32\cmd.exe"; Sub = 3; Magic = 0x020B },
            @{ Path = "$sys32\sc.exe"; Sub = 3; Magic = 0x020B },
            @{ Path = "$sys32\notepad.exe"; Sub = 2; Magic = 0x020B },
            @{ Path = "$sys32\msiexec.exe"; Sub = 2; Magic = 0x020B },
            @{ Path = "$winRoot\regedit.exe"; Sub = 2; Magic = 0x020B },
            @{ Path = "$winRoot\SysWOW64\cmd.exe"; Sub = 3; Magic = 0x010B },
            @{ Path = "$winRoot\SysWOW64\notepad.exe"; Sub = 2; Magic = 0x010B }
        )
        foreach ($item in $expected) {
            $info = Get-PeSubsystemInfo -Path $item.Path
            if ($info.Subsystem -ne $item.Sub) {
                throw "PE mismatch for $($item.Path): got Sub=$($info.Subsystem)"
            }
        }
        "Verified PE32/PE32+ subsystems across all $($expected.Count) real Windows binaries"
    }

    Invoke-TestCase -Id 'A3-T1-02' -Name 'Real Resolve-AllowedElevatedTarget accepts .exe, .com, .msc, .cpl, and .msi targets' -Body {
        $dummyCom = Join-Path $tempRoot 'tool.com'
        New-SyntheticPeFile -Path $dummyCom -Magic 0x020B -Subsystem 3
        $dummyMsi = Join-Path $tempRoot 'installer.msi'
        [System.IO.File]::WriteAllBytes($dummyMsi, [byte[]](0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1))

        $targets = @(
            @{ In = "$sys32\whoami.exe"; Sub = 'CUI' },
            @{ In = $dummyCom; Sub = 'CUI' },
            @{ In = "$sys32\certmgr.msc"; Sub = 'MSC' },
            @{ In = "$sys32\appwiz.cpl"; Sub = 'CPL' },
            @{ In = $dummyMsi; Sub = 'MSI' }
        )
        foreach ($t in $targets) {
            $meta = Resolve-AllowedElevatedTarget -TargetPath $t.In
            if ($meta.subsystem -ne $t.Sub) { throw "Expected $($t.Sub) for $($t.In), got $($meta.subsystem)" }
        }
        'Accepted all 5 allowlisted extensions (.exe, .com, .msc, .cpl, .msi)'
    }

    Invoke-TestCase -Id 'A3-T1-03' -Name 'Real unqualified System32/HKLM PATH resolution and Valid-only Authenticode publisher' -Body {
        $t1 = Resolve-AllowedElevatedTarget -TargetPath 'whoami.exe'
        if ($t1.canonicalPath -ine "$sys32\whoami.exe") { throw "Unexpected path: $($t1.canonicalPath)" }
        if ($t1.publisher -notmatch 'Microsoft') { throw "Expected Microsoft publisher, got: $($t1.publisher)" }

        $t2 = Resolve-AllowedElevatedTarget -TargetPath 'regedit.exe'
        if ($t2.canonicalPath -ine "$winRoot\regedit.exe" -or $t2.subsystem -ne 'GUI') {
            throw "Unexpected regedit resolution: $($t2 | ConvertTo-Json -Compress)"
        }

        # Synthetic or unverified non-Valid binary must never report a signer
        $unsignedExe = Join-Path $tempRoot 'unsigned.exe'
        New-SyntheticPeFile -Path $unsignedExe -Magic 0x020B -Subsystem 3
        $t3 = Resolve-AllowedElevatedTarget -TargetPath $unsignedExe
        if ($t3.publisher -notmatch '^(Unsigned|Untrusted signature)') { throw "Expected Unsigned/Untrusted for synthetic binary, got: $($t3.publisher)" }

        $copiedWhoami = Join-Path $tempRoot 'copied_whoami.exe'
        Copy-Item -LiteralPath "$sys32\whoami.exe" -Destination $copiedWhoami -Force
        [System.IO.File]::AppendAllText($copiedWhoami, '0', $Utf8NoBom) # tamper 1 byte to invalidate catalog hash
        $t4 = Resolve-AllowedElevatedTarget -TargetPath $copiedWhoami
        if ($t4.publisher -notmatch '^(Unsigned|Untrusted signature)' -or $t4.publisher -match 'Microsoft') {
            throw "Tampered copy must never report Microsoft signer: $($t4.publisher)"
        }

        "Resolved whoami.exe ($($t1.publisher)) and regedit.exe; non-valid copy='$($t4.publisher)'"
    }

    Invoke-TestCase -Id 'A3-T1-04' -Name 'Real New-ElevatedWrapperScript generation for CUI, GUI, .msc, .cpl, and .msi targets' -Body {
        $dummyMsi = Join-Path $tempRoot 'setup.msi'
        [System.IO.File]::WriteAllBytes($dummyMsi, [byte[]](0xD0, 0xCF, 0x11, 0xE0))

        $wCui = New-ElevatedWrapperScript -TargetMeta (Resolve-AllowedElevatedTarget -TargetPath 'sc.exe') -ArgList @('query', 'Appinfo')
        if ($wCui -notmatch "^& '.*sc\.exe' 'query' 'Appinfo'\r?\nexit \`$LASTEXITCODE$") {
            throw "Unexpected CUI wrapper: $wCui"
        }

        $wGui = New-ElevatedWrapperScript -TargetMeta (Resolve-AllowedElevatedTarget -TargetPath 'notepad.exe') -ArgList @('C:\temp\a.txt')
        if ($wGui -notmatch "Start-Process -FilePath '.*notepad\.exe' -ArgumentList 'C:\\temp\\a\.txt' -Wait -PassThru\r?\nexit \`$p\.ExitCode$") {
            throw "Unexpected GUI wrapper: $wGui"
        }

        $wMsc = New-ElevatedWrapperScript -TargetMeta (Resolve-AllowedElevatedTarget -TargetPath 'certmgr.msc')
        if ($wMsc -notmatch "Start-Process -FilePath '.*certmgr\.msc' -Wait -PassThru\r?\nexit \`$p\.ExitCode$") {
            throw "Unexpected MSC wrapper: $wMsc"
        }

        $wCpl = New-ElevatedWrapperScript -TargetMeta (Resolve-AllowedElevatedTarget -TargetPath 'appwiz.cpl')
        if ($wCpl -notmatch "Start-Process -FilePath '.*appwiz\.cpl' -Wait -PassThru\r?\nexit \`$p\.ExitCode$") {
            throw "Unexpected CPL wrapper: $wCpl"
        }

        $wMsi = New-ElevatedWrapperScript -TargetMeta (Resolve-AllowedElevatedTarget -TargetPath $dummyMsi) -ArgList @('/qn')
        if ($wMsi -notmatch "msiexec\.exe' -ArgumentList '/i .*setup\.msi /qn' -Wait -PassThru") {
            throw "Unexpected MSI wrapper: $wMsi"
        }
        'Verified real wrapper generation for CUI, GUI, MSC, CPL, and MSI'
    }

    Invoke-TestCase -Id 'A3-T1-05' -Name 'Synthetic PE32 (0x10B) and PE32+ (0x20B) fixtures parse accurately' -Body {
        $pe32Gui = Join-Path $tempRoot 'syn32_gui.exe'
        $pe64Cui = Join-Path $tempRoot 'syn64_cui.exe'
        New-SyntheticPeFile -Path $pe32Gui -Magic 0x010B -Subsystem 2
        New-SyntheticPeFile -Path $pe64Cui -Magic 0x020B -Subsystem 3
        $i1 = Get-PeSubsystemInfo -Path $pe32Gui
        $i2 = Get-PeSubsystemInfo -Path $pe64Cui
        if ($i1.Subsystem -ne 2) { throw 'PE32 mismatch' }
        if ($i2.Subsystem -ne 3) { throw 'PE32+ mismatch' }
        'Parsed synthetic PE32 (0x010B GUI=2) and PE32+ (0x020B CUI=3)'
    }

    # --- TIER 2 ---
    Invoke-TestCase -Id 'A3-T2-01' -Name 'Reject disallowed extensions (.bat, .cmd, .lnk, .vbs, .js) with INVALID_ARGS' -Body {
        $badExts = @('run.bat', 'run.cmd', 'shortcut.lnk', 'script.vbs', 'helper.js')
        foreach ($name in $badExts) {
            $fp = Join-Path $tempRoot $name
            [System.IO.File]::WriteAllText($fp, 'echo hi', $Utf8NoBom)
            $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $fp } -Pattern 'INVALID_ARGS \(1206\)' -Because $name
        }
        "Rejected all $($badExts.Count) disallowed extensions"
    }

    Invoke-TestCase -Id 'A3-T2-02' -Name 'Reject directories, URIs (https/file), empty string, and missing files' -Body {
        $subDir = Join-Path $tempRoot 'folder_target'
        New-Item -ItemType Directory -Path $subDir -Force | Out-Null
        $inputs = @($subDir, 'https://example.com/setup.exe', 'file:///C:/Windows/System32/whoami.exe', '   ', (Join-Path $tempRoot 'nonexistent.exe'))
        foreach ($inp in $inputs) {
            $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $inp } -Pattern 'INVALID_ARGS \(1206\)' -Because "input [$inp]"
        }
        "Rejected all $($inputs.Count) non-file/URI/missing inputs"
    }

    Invoke-TestCase -Id 'A3-T2-03' -Name 'Reject .ps1 in -FilePath with explicit -ScriptFile redirect guidance' -Body {
        $psFile = Join-Path $tempRoot 'my_script.ps1'
        [System.IO.File]::WriteAllText($psFile, 'Write-Host hi', $Utf8NoBom)
        $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $psFile } -Pattern '-ScriptFile' -Because '.ps1 in -FilePath'
        'Rejected .ps1 with explicit -ScriptFile redirect message'
    }

    Invoke-TestCase -Id 'A3-T2-04' -Name 'Rogue CWD binary isolation (ignores planted CWD\whoami.exe)' -Body {
        $rogueDir = Join-Path $tempRoot 'rogue_workdir'
        New-Item -ItemType Directory -Path $rogueDir -Force | Out-Null
        $rogueWhoami = Join-Path $rogueDir 'whoami.exe'
        New-SyntheticPeFile -Path $rogueWhoami -Magic 0x020B -Subsystem 2

        Push-Location -LiteralPath $rogueDir
        try {
            $meta = Resolve-AllowedElevatedTarget -TargetPath 'whoami.exe'
            if ($meta.canonicalPath -ine "$sys32\whoami.exe" -or $meta.subsystem -ne 'CUI') {
                throw "Rogue CWD binary hijacked resolution! Got $($meta.canonicalPath) ($($meta.subsystem))"
            }
            "Ignored rogue $rogueWhoami; resolved $($meta.canonicalPath)"
        }
        finally {
            Pop-Location
        }
    }

    Invoke-TestCase -Id 'A3-T2-05' -Name 'Reject malformed, truncated, non-MZ, bad-e_lfanew, and NATIVE PE binaries' -Body {
        $nonMz = Join-Path $tempRoot 'non_mz.exe'
        [System.IO.File]::WriteAllBytes($nonMz, ([byte[]](0x00) * 160))

        $trunc = Join-Path $tempRoot 'trunc.exe'
        [System.IO.File]::WriteAllBytes($trunc, [byte[]](0x4D, 0x5A, 0x90, 0x00))

        $badOffset = Join-Path $tempRoot 'bad_lfanew.exe'
        $b = New-Object byte[] 128
        $b[0] = 0x4D; $b[1] = 0x5A
        [System.Buffer]::BlockCopy([BitConverter]::GetBytes([int32]99999), 0, $b, 0x3C, 4)
        [System.IO.File]::WriteAllBytes($badOffset, $b)

        $badMagic = Join-Path $tempRoot 'bad_magic.exe'
        New-SyntheticPeFile -Path $badMagic -Magic 0x9999 -Subsystem 3

        $nativeSub = Join-Path $tempRoot 'native_sub.exe'
        New-SyntheticPeFile -Path $nativeSub -Magic 0x020B -Subsystem 1

        foreach ($f in @($nonMz, $trunc, $badOffset, $badMagic)) {
            $null = Assert-Throws { Get-PeSubsystemInfo -Path $f } -Because $f
        }
        $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $nativeSub } -Pattern 'INVALID_ARGS \(1206\)' -Because 'Subsystem=1'
        'Rejected all 5 malformed/unsupported PE binaries'
    }

    Invoke-TestCase -Id 'A3-T2-06' -Name 'Unicode-quote wrapper safety (PS AST single command + literal args) and ConvertTo-Win32CommandLine quoting' -Body {
        # 1. Unicode single-quote variants U+2018..U+201B and ASCII ' in paths and args must NEVER break out of '...'
        $uQuotes = @([char]0x2018, [char]0x2019, [char]0x201A, [char]0x201B)
        $evilDir = Join-Path $tempRoot ("O'Reilly $($uQuotes[0])Dir$($uQuotes[1])")
        New-Item -ItemType Directory -Path $evilDir -Force | Out-Null

        $cuiExe = Join-Path $evilDir "cui'1$($uQuotes[1]).exe"
        $guiExe = Join-Path $evilDir "gui'1$($uQuotes[2]).exe"
        $msiPkg = Join-Path $evilDir "My Setup $($uQuotes[3]).msi"
        New-SyntheticPeFile -Path $cuiExe -Magic 0x020B -Subsystem 3
        New-SyntheticPeFile -Path $guiExe -Magic 0x020B -Subsystem 2
        [System.IO.File]::WriteAllBytes($msiPkg, [byte[]](0xD0, 0xCF, 0x11, 0xE0))

        $evilArgs = @(
            "it's",
            "x$($uQuotes[1]); Write-Output INJECTED; $($uQuotes[0])",
            "a$($uQuotes[2])b$($uQuotes[3])c",
            'C:\dir with spaces\and "quotes"\',
            ''
        )

        # CUI AST assertion: exact 2 statements (PipelineAst with 1 CommandAst + ExitStatementAst) and literal SingleQuoted elements
        $cuiMeta = Resolve-AllowedElevatedTarget -TargetPath $cuiExe
        $cuiWrap = New-ElevatedWrapperScript -TargetMeta $cuiMeta -ArgList $evilArgs
        $toks = $null; $errs = $null
        $cuiAst = [System.Management.Automation.Language.Parser]::ParseInput($cuiWrap, [ref]$toks, [ref]$errs)
        if ($errs -and $errs.Count -gt 0) { throw "CUI wrapper parse error: $($errs[0].Message)" }
        $stmts = @($cuiAst.EndBlock.Statements)
        if ($stmts.Count -ne 2 -or
            -not ($stmts[0] -is [System.Management.Automation.Language.PipelineAst]) -or
            $stmts[0].PipelineElements.Count -ne 1 -or
            -not ($stmts[0].PipelineElements[0] -is [System.Management.Automation.Language.CommandAst]) -or
            -not ($stmts[1] -is [System.Management.Automation.Language.ExitStatementAst])) {
            throw "CUI wrapper AST violated single-command structure: $cuiWrap"
        }
        $cmdAst = $stmts[0].PipelineElements[0]
        if ($cmdAst.CommandElements.Count -ne (1 + $evilArgs.Count)) {
            throw "CUI CommandElements count mismatch: expected $(1 + $evilArgs.Count), got $($cmdAst.CommandElements.Count)"
        }
        $expectedVals = @($cuiMeta.canonicalPath) + $evilArgs
        for ($i = 0; $i -lt $expectedVals.Count; $i++) {
            $el = $cmdAst.CommandElements[$i]
            if (-not ($el -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or
                $el.StringConstantType -ne [System.Management.Automation.Language.StringConstantType]::SingleQuoted -or
                $el.Value -cne $expectedVals[$i]) {
                throw "CUI AST element $i altered or injected: got $($el.Extent.Text)"
            }
        }

        # GUI and MSI AST assertions: single Start-Process assignment + literal single-quoted -ArgumentList string
        foreach ($pair in @(
            @{ Label = 'GUI'; Meta = (Resolve-AllowedElevatedTarget -TargetPath $guiExe); ExpectedExe = $guiExe; ExpectedArgv = $evilArgs },
            @{ Label = 'MSI'; Meta = (Resolve-AllowedElevatedTarget -TargetPath $msiPkg); ExpectedExe = (Join-Path $sys32 'msiexec.exe'); ExpectedArgv = (@('/i', $msiPkg) + $evilArgs) }
        )) {
            $wrap = New-ElevatedWrapperScript -TargetMeta $pair.Meta -ArgList $evilArgs
            $t = $null; $e = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($wrap, [ref]$t, [ref]$e)
            if ($e -and $e.Count -gt 0) { throw "$($pair.Label) wrapper parse error: $($e[0].Message)" }
            $s = @($ast.EndBlock.Statements)
            if ($s.Count -ne 2 -or
                -not ($s[0] -is [System.Management.Automation.Language.AssignmentStatementAst]) -or
                -not ($s[1] -is [System.Management.Automation.Language.ExitStatementAst])) {
                throw "$($pair.Label) wrapper AST violated single-assignment structure: $wrap"
            }
            $rhs = $s[0].Right
            if (-not ($rhs -is [System.Management.Automation.Language.PipelineAst]) -or $rhs.PipelineElements.Count -ne 1 -or
                -not ($rhs.PipelineElements[0] -is [System.Management.Automation.Language.CommandAst])) {
                throw "$($pair.Label) RHS is not a single CommandAst: $wrap"
            }
            $elems = @($rhs.PipelineElements[0].CommandElements)
            if ($elems[0].Value -ne 'Start-Process') { throw "$($pair.Label) command is not Start-Process" }
            $argListNode = $elems[4]
            if (-not ($argListNode -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or
                $argListNode.StringConstantType -ne [System.Management.Automation.Language.StringConstantType]::SingleQuoted) {
                throw "$($pair.Label) -ArgumentList must be a literal SingleQuoted string: $($argListNode.Extent.Text)"
            }
            $expectedCmdLine = ConvertTo-Win32CommandLine -ArgList $pair.ExpectedArgv
            if ($argListNode.Value -cne $expectedCmdLine) {
                throw "$($pair.Label) -ArgumentList value mismatch: expected [$expectedCmdLine] got [$($argListNode.Value)]"
            }
        }

        # 2. ConvertTo-Win32CommandLine exact unit checks + child Win32 round-trip (empty, quotes, trailing backslashes)
        $exactMap = @(
            @{ In = @(''); Expect = '""' },
            @{ In = @('plain', 'a b'); Expect = 'plain "a b"' },
            @{ In = @('say "hi"'); Expect = '"say \"hi\""' },
            @{ In = @('C:\space dir\'); Expect = '"C:\space dir\\"' },
            @{ In = @('a\"b\'); Expect = '"a\\\"b\\"' }
        )
        foreach ($m in $exactMap) {
            $got = ConvertTo-Win32CommandLine -ArgList $m.In
            if ($got -cne $m.Expect) { throw "ConvertTo-Win32CommandLine mismatch: expected [$($m.Expect)] got [$got]" }
        }

        $childRes = Wait-BgChild -Handle $bgEcho -TimeoutMs 30000
        if ($childRes.ExitCode -ne 0) { throw "Win32 argv echo child failed ($($childRes.ExitCode)): $($childRes.Stderr)" }
        $gotLines = @($childRes.Stdout -split "`r?`n" | Where-Object { $_ -like 'ARG=*' })
        if ($gotLines.Count -ne $rtArgs.Count) { throw "Expected $($rtArgs.Count) echoed args, got $($gotLines.Count): $($childRes.Stdout)" }
        for ($i = 0; $i -lt $rtArgs.Count; $i++) {
            $actual = $gotLines[$i].Substring(4)
            if ($actual -cne $rtArgs[$i]) { throw "Win32 argv round-trip mismatch at [$i]: expected [$($rtArgs[$i])] got [$actual]" }
        }

        'Verified Unicode-quote AST safety (CUI/GUI/MSI) and ConvertTo-Win32CommandLine Win32 round-trip'
    }

    Invoke-TestCase -Id 'A3-T2-07' -Name 'Reject UNC (\\ and //), Win32 device (\\?\ and \\.\), and provider paths with INVALID_ARGS' -Body {
        $uncAndDeviceInputs = @(
            '\\127.0.0.1\c$\Windows\System32\whoami.exe',
            '//127.0.0.1/c$/Windows/System32/whoami.exe',
            '\/127.0.0.1\c$\Windows\System32\whoami.exe',
            '\\?\C:\Windows\System32\whoami.exe',
            '\\.\pipe\foo',
            'Microsoft.PowerShell.Core\FileSystem::\\127.0.0.1\c$\Windows\System32\whoami.exe'
        )
        foreach ($inp in $uncAndDeviceInputs) {
            $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $inp } -Pattern 'INVALID_ARGS \(1206\)' -Because "UNC/device [$inp]"
        }
        "Rejected all $($uncAndDeviceInputs.Count) UNC/device/provider inputs with INVALID_ARGS (1206)"
    }

    Invoke-TestCase -Id 'A3-T2-08' -Name 'Unqualified-name probing only considers allowlisted extensions and never shadows by .bat/.vbs; invalid names rejected' -Body {
        $t = Resolve-AllowedElevatedTarget -TargetPath 'whoami'
        if ($t.canonicalPath -ine "$sys32\whoami.exe") { throw "Extensionless whoami must resolve to System32 .exe, got $($t.canonicalPath)" }
        $t = Resolve-AllowedElevatedTarget -TargetPath 'regedit'
        if ($t.canonicalPath -ine "$winRoot\regedit.exe") { throw "Extensionless regedit must resolve via HKLM PATH, got $($t.canonicalPath)" }
        foreach ($bad in @('whoami.bat', 'cmd.vbs', 'setup.js', 'who*ami', 'a|b', 'x:y', '   ')) {
            $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath $bad } -Pattern 'INVALID_ARGS \(1206\)' -Because "unqualified [$bad]"
        }
        $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath 'whoami.bat' } -Pattern 'Disallowed extension' -Because 'bat is never probed or resolved'
        $null = Assert-Throws { Resolve-AllowedElevatedTarget -TargetPath 'definitely_not_a_real_tool_7f3a9' } -Pattern 'not found in System32 or HKLM PATH' -Because 'missing name'
        'Extensionless names resolve only to allowlisted types; disallowed extensions and invalid names fail with INVALID_ARGS'
    }

    Invoke-TestCase -Id 'A3-T2-09' -Name 'Read-ScriptFileStrict reports active system OEM code page on invalid UTF-8 and decodes -Encoding oem cleanly' -Body {
        $regVal = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage' -Name 'OEMCP').OEMCP
        $activeOemCp = 0
        if (-not [int]::TryParse([string]$regVal, [ref]$activeOemCp) -or $activeOemCp -le 0) {
            throw "Failed to read valid positive OEMCP from registry, got: '$regVal'"
        }

        $badUtf8File = Join-Path $tempRoot 'invalid_utf8_oem.ps1'
        # 0xD6 0xD0 (CP936 '中': 0xD6 is 2-byte UTF-8 lead, 0xD0 is not 10xxxxxx) + CRLF is strictly invalid UTF-8.
        $rawBytes = [byte[]](0xD6, 0xD0, 0x0D, 0x0A)
        [System.IO.File]::WriteAllBytes($badUtf8File, $rawBytes)

        $msg = Assert-Throws { Read-ScriptFileStrict -Path $badUtf8File -EncodingHint 'auto' } -Pattern ("INVALID_ARGS \(1206\): .*invalid UTF-8 bytes.*for CP$activeOemCp\b") -Because 'invalid UTF-8 in auto mode'
        $oemDecoded = Read-ScriptFileStrict -Path $badUtf8File -EncodingHint 'oem'
        $expectedText = [System.Text.Encoding]::GetEncoding($activeOemCp).GetString($rawBytes)
        if ($oemDecoded -cne $expectedText) {
            throw "OEM decode mismatch for CP${activeOemCp}: expected '$expectedText', got '$oemDecoded'"
        }
        "Verified Read-ScriptFileStrict invalid UTF-8 error cites CP$activeOemCp and -Encoding oem decodes with CP$activeOemCp ($msg)"
    }

    # --- REPO INTEGRATION (live tools\Invoke-Elevated.ps1 child invocations) ---
    Invoke-TestCase -Id 'A3-REPO-01' -Name 'Repo tools\Invoke-Elevated.ps1 negative rejections (.bat/.cmd/.lnk/dir/URI/.ps1/missing sidecar)' -Body {
        $envMap = $noSidecarEnv

        $batFile = Join-Path $tempRoot 'repo_test.bat'
        $cmdFile = Join-Path $tempRoot 'repo_test.cmd'
        $lnkFile = Join-Path $tempRoot 'repo_test.lnk'
        $psFile = Join-Path $tempRoot 'repo_test.ps1'
        $dirTarget = Join-Path $tempRoot 'repo_dir_target'
        [System.IO.File]::WriteAllText($batFile, "@echo off`r`n", $Utf8NoBom)
        [System.IO.File]::WriteAllText($cmdFile, "@echo off`r`n", $Utf8NoBom)
        [System.IO.File]::WriteAllText($lnkFile, "dummy-lnk`r`n", $Utf8NoBom)
        [System.IO.File]::WriteAllText($psFile, "Write-Output 'ok'`r`n", $Utf8NoBom)
        New-Item -ItemType Directory -Path $dirTarget -Force | Out-Null

        $probes = @(
            @{ Label = '.bat'; Params = @{ FilePath = $batFile; Reason = 'test .bat' } },
            @{ Label = '.cmd'; Params = @{ FilePath = $cmdFile; Reason = 'test .cmd' } },
            @{ Label = '.lnk'; Params = @{ FilePath = $lnkFile; Reason = 'test .lnk' } },
            @{ Label = 'directory'; Params = @{ FilePath = $dirTarget; Reason = 'test directory' } },
            @{ Label = 'URI'; Params = @{ FilePath = 'https://example.com/setup.exe'; Reason = 'test URI' } },
            @{ Label = '.ps1'; Params = @{ FilePath = $psFile; Reason = 'test ps1' } }
        )

        foreach ($p in $probes) {
            $r = Invoke-CliInProcess -Params $p.Params -Env $envMap
            $combined = $r.Stdout + "`n" + $r.Stderr
            if ($r.ExitCode -ne 1206 -or $combined -notmatch 'INVALID_ARGS') {
                throw "Expected 1206 INVALID_ARGS for $($p.Label), got exit=$($r.ExitCode) out=$($r.Stdout) err=$($r.Stderr)"
            }
            if ($p.Label -eq '.ps1' -and $combined -notmatch 'ScriptFile') {
                throw "Expected ScriptFile hint for .ps1, got out=$($r.Stdout) err=$($r.Stderr)"
            }
        }

        # Keep 1 negative rejection as a real child powershell.exe spawn to verify OS exit code propagation.
        $noSidecar = Wait-BgChild -Handle $bgNoSidecar -TimeoutMs 30000
        if ($noSidecar.ExitCode -ne 1203 -or $noSidecar.Stdout -notmatch 'OUTCOME=SIDECAR_UNAVAILABLE EXIT=1203') {
            throw "Expected 1203 SIDECAR_UNAVAILABLE, got exit=$($noSidecar.ExitCode) out=$($noSidecar.Stdout) err=$($noSidecar.Stderr)"
        }
        'Verified ExitCode=1206 INVALID_ARGS on .bat/.cmd/.lnk/dir/URI/.ps1 (-ScriptFile hint), and SIDECAR_UNAVAILABLE (1203)'
    }

    Invoke-TestCase -Id 'A3-REPO-02' -Name 'Repo tools\Invoke-Elevated.ps1 opaque-box IPC payloads (CUI, GUI+args, MSC, CPL, spaced MSI, rogue workDir, BOM-less zh-CN)' -Body {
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
                @{ FilePath = 'whoami.exe'; ArgumentList = @('/groups'); WorkDir = $rogueDir; Reason = 'CUI test' },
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
            if ($reqs[0].targetMeta.canonicalPath -ine "$sys32\whoami.exe" -or $reqs[0].targetMeta.subsystem -ne 'CUI') {
                throw "Req 0 rogue isolation/CUI failed: $($reqs[0].targetMeta | ConvertTo-Json -Compress)"
            }
            if ($reqs[1].targetMeta.subsystem -ne 'GUI' -or $reqs[1].script -notmatch '-ArgumentList ''\"C:\\my docs\\note 1\.txt\"''') {
                throw "Req 1 GUI spaced-arg wrapper mismatch: $($reqs[1].script)"
            }
            if ($reqs[2].targetMeta.subsystem -ne 'MSC' -or $reqs[3].targetMeta.subsystem -ne 'CPL' -or $reqs[4].targetMeta.subsystem -ne 'MSI') {
                throw 'Subsystem metadata mismatch on MSC/CPL/MSI'
            }
            if ($reqs[4].script -notmatch 'msiexec\.exe'' -ArgumentList ''/i \".*space folder\\my pkg\.msi\" /qn''') {
                throw "Req 4 spaced MSI wrapper mismatch: $($reqs[4].script)"
            }
            if ($reqs[5].script -notmatch '状态/系统/目录/未知/小') {
                throw "Req 5 zh-CN BOM-less ScriptFile corrupted: $($reqs[5].script)"
            }
            # SSE parsing contract: comments/unknown events/bad JSON ignored, \uXXXX + raw UTF-8, split writes, EOF-flushed outcome.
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
            'Verified all 6 live opaque-box Invoke-Elevated.ps1 -> loopback SSE contracts (incl. spaced GUI/MSI wrappers) and rich SSE parsing'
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

    Invoke-TestCase -Id 'A3-REPO-03' -Name 'Repo tools\Invoke-Elevated.ps1 rejects UNC/device paths across -FilePath, -ScriptFile, -WorkDir, and non-FileSystem CWD' -Body {
        $emptyAppData = Join-Path $tempRoot 'empty_appdata_unc'
        New-Item -ItemType Directory -Path $emptyAppData -Force | Out-Null
        $envMap = @{ ANTIGRAVITY_APP_DATA_DIR = $emptyAppData; ANTIGRAVITY_EXECUTABLE_DATA_DIR = $null }

        $probes = @(
            @{ Label = 'FilePath UNC'; Params = @{ FilePath = '\\127.0.0.1\c$\Windows\System32\whoami.exe'; Reason = 'unc test' } },
            @{ Label = 'FilePath fwd UNC'; Params = @{ FilePath = '//127.0.0.1/c$/Windows/System32/whoami.exe'; Reason = 'fwd unc test' } },
            @{ Label = 'FilePath mixed UNC'; Params = @{ FilePath = '\/127.0.0.1\c$\Windows\System32\whoami.exe'; Reason = 'mixed unc test' } },
            @{ Label = 'FilePath Win32 device'; Params = @{ FilePath = '\\?\C:\Windows\System32\whoami.exe'; Reason = 'device test' } },
            @{ Label = 'FilePath pipe device'; Params = @{ FilePath = '\\.\pipe\foo'; Reason = 'pipe test' } },
            @{ Label = 'FilePath provider UNC'; Params = @{ FilePath = 'Microsoft.PowerShell.Core\FileSystem::\\127.0.0.1\c$\Windows\System32\whoami.exe'; Reason = 'provider test' } },
            @{ Label = 'ScriptFile UNC'; Params = @{ ScriptFile = '\\127.0.0.1\c$\nonexistent.ps1'; Reason = 'script unc test' } },
            @{ Label = 'ScriptFile fwd UNC'; Params = @{ ScriptFile = '//127.0.0.1/c$/nonexistent.ps1'; Reason = 'script fwd unc test' } },
            @{ Label = 'ScriptFile Win32 device'; Params = @{ ScriptFile = '\\?\C:\nonexistent.ps1'; Reason = 'script device test' } },
            @{ Label = 'WorkDir UNC'; Params = @{ ScriptBlock = { Write-Output 'hi' }; WorkDir = '\\127.0.0.1\c$\Windows'; Reason = 'workdir unc test' } },
            @{ Label = 'WorkDir fwd UNC'; Params = @{ ScriptBlock = { Write-Output 'hi' }; WorkDir = '//127.0.0.1/c$/Windows'; Reason = 'workdir fwd unc test' } },
            @{ Label = 'WorkDir Win32 device'; Params = @{ ScriptBlock = { Write-Output 'hi' }; WorkDir = '\\?\C:\Windows'; Reason = 'workdir device test' } },
            @{ Label = 'Relative FilePath from HKLM CWD'; Location = 'HKLM:\'; Params = @{ FilePath = '.\whoami.exe'; WorkDir = 'C:\Windows'; Reason = 'cwd hklm filepath' } },
            @{ Label = 'Relative ScriptFile from HKLM CWD'; Location = 'HKLM:\'; Params = @{ ScriptFile = '.\test.ps1'; WorkDir = 'C:\Windows'; Reason = 'cwd hklm scriptfile' } },
            @{ Label = 'Relative WorkDir from HKLM CWD'; Location = 'HKLM:\'; Params = @{ ScriptBlock = { Write-Output 'hi' }; WorkDir = '.'; Reason = 'cwd hklm workdir' } },
            @{ Label = 'Default WorkDir from HKLM CWD'; Location = 'HKLM:\'; Params = @{ ScriptBlock = { Write-Output 'hi' }; Reason = 'cwd hklm default workdir' } }
        )

        foreach ($pr in $probes) {
            $loc = if ($pr.ContainsKey('Location')) { $pr.Location } else { '' }
            $res = Invoke-CliInProcess -Params $pr.Params -Env $envMap -Location $loc
            if ($res.ExitCode -ne 1206 -or $res.Stdout -notmatch '\[elevated-exec\] OUTCOME=INVALID_ARGS EXIT=1206') {
                throw "Probe '$($pr.Label)' expected ExitCode=1206 and OUTCOME=INVALID_ARGS EXIT=1206, got exit=$($res.ExitCode) out=$($res.Stdout) err=$($res.Stderr)"
            }
        }
        "Verified all $($probes.Count) UNC/device/CWD negative CLI probes returned INVALID_ARGS (1206) synchronously"
    }

    Invoke-RegisteredTestCases -Salt 'Test-CliAndSubsystem'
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

exit (Complete-TestModule -Module 'Test-CliAndSubsystem.ps1' -JsonReport $JsonReport)
