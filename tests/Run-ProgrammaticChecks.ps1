<#
.SYNOPSIS
Master Orchestrator for the Antigravity-ElevatedExecution Programmatic Non-Elevated Verification Suite.
Runs focused sub-suites against the repository code via PowerShell 5.1 and Node ESM modules.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = '',
    [string]$JsonReport,
    [string[]]$Only,
    [Alias('Serial')][switch]$Sequential,
    [switch]$QuietPass,
    [switch]$CiOnly,
    [switch]$NoIsolateSla
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

$overallSw = [System.Diagnostics.Stopwatch]::StartNew()

if (-not (Test-Path -LiteralPath $RepoRoot -PathType Container)) {
    Write-Error "RepoRoot directory does not exist: $RepoRoot"
    exit 1
}
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

. (Join-Path $RepoRoot 'shared\ps\TestEnvResolvers.ps1')

if ([string]::IsNullOrWhiteSpace($AgyNodePath) -or -not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
    $AgyNodePath = Resolve-AgyNodeCommand -AllowSystemNodeFallback
}

$tempSdkDir = $null
$loaderUrl = Resolve-SidecarSdkLoaderUri -Optional
if ([string]::IsNullOrWhiteSpace($loaderUrl)) {
    $tempSdkDir = Join-Path $env:TEMP ('ae-mock-sdk-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempSdkDir -Force | Out-Null

    $mockSdkIndex = @'
import { createServer } from 'node:http';
const BIND_HOST = '127.0.0.1';
export class Response {
  constructor(body, { contentType = 'text/plain', status = 200, headers } = {}) {
    this.body = body;
    this.contentType = contentType;
    this.status = status;
    this.headers = headers;
  }
}
export class SidecarApp {
  #token; #port; #server;
  #pages = new Map();
  #apis = new Map();
  constructor() {
    const lsAddr = process.env.ANTIGRAVITY_LS_ADDRESS;
    const csrf = process.env.ANTIGRAVITY_CSRF_TOKEN;
    const portStr = process.env.ANTIGRAVITY_SIDECAR_WEB_PORT;
    if (!lsAddr || !csrf || !portStr) {
      throw new Error('Missing required environment variables (ANTIGRAVITY_LS_ADDRESS, ANTIGRAVITY_CSRF_TOKEN, or ANTIGRAVITY_SIDECAR_WEB_PORT).');
    }
    this.#token = process.env.ANTIGRAVITY_SIDECAR_UI_TOKEN;
    this.#port = parseInt(portStr, 10);
  }
  get config() {
    return { projectId: process.env.ANTIGRAVITY_PROJECT_ID, conversationId: process.env.ANTIGRAVITY_CONVERSATION_ID };
  }
  page(path, handler) { this.#pages.set(path, handler); }
  api(path, handler, method = 'POST') {
    if (!this.#apis.has(path)) this.#apis.set(path, new Map());
    this.#apis.get(path).set(method.toUpperCase(), handler);
  }
  run() {
    this.#pages.set('/preload.js', () => 'window.__mockPreload = true;');
    const server = createServer(async (req, res) => {
      const url = new URL(req.url, `http://localhost:${this.#port}`);
      if (req.method !== 'GET' && !this.#validateToken(req, url)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      if (req.method === 'GET' && this.#pages.has(url.pathname)) {
        const content = await this.#pages.get(url.pathname)();
        if (content instanceof Response) {
          res.writeHead(content.status || 200, { 'Content-Type': content.contentType, ...content.headers });
          res.end(content.body);
          return;
        }
        const isJS = url.pathname.endsWith('.js');
        res.writeHead(200, { 'Content-Type': isJS ? 'application/javascript' : 'text/html' });
        res.end(content);
        return;
      }
      if (this.#apis.has(url.pathname)) {
        const methodMap = this.#apis.get(url.pathname);
        if (methodMap.has(req.method)) {
          const handler = methodMap.get(req.method);
          let body = '';
          req.on('data', (chunk) => { body += chunk; });
          req.on('end', async () => {
            try {
              const data = {};
              if (req.method === 'GET' || url.searchParams.size > 0) {
                for (const [k, v] of url.searchParams.entries()) {
                  if (k.toLowerCase() !== 'token') data[k] = v;
                }
              }
              if (body) Object.assign(data, JSON.parse(body));
              const result = await handler(data);
              if (result instanceof Response || (result && typeof result === 'object' && result.contentType && result.body !== undefined)) {
                const status = result.status || 200;
                const respBody = typeof result.body === 'string' ? result.body : Buffer.from(result.body);
                res.writeHead(status, { 'Content-Type': result.contentType, ...result.headers });
                res.end(respBody);
                return;
              }
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify(result));
            } catch (err) {
              res.writeHead(500, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: err.message }));
            }
          });
          return;
        }
        res.writeHead(405, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Method Not Allowed' }));
        return;
      }
      res.writeHead(404);
      res.end('Not found');
    });
    return new Promise((resolve) => {
      this.#server = server.listen(this.#port, BIND_HOST, () => {
        console.log(`[sidecar] listening on ${BIND_HOST}:${server.address().port}`);
        resolve(server);
      });
    });
  }
  close() {
    return new Promise((resolve) => (this.#server ? this.#server.close(() => resolve()) : resolve()));
  }
  #validateToken(req, url) {
    if (url.pathname === '/preload.js') return true;
    if (!this.#token) return true;
    const provided = req.headers['x-sidecar-token'] || url.searchParams.get('token');
    return provided === this.#token;
  }
}
'@
    $mockIndexPath = Join-Path $tempSdkDir 'index.mjs'
    $mockIndexUrl = ([System.Uri]::new($mockIndexPath)).AbsoluteUri
    $mockResolverJs = @"
export async function resolve(specifier, context, nextResolve) {
  if (specifier === 'sidecar_sdk') {
    return { shortCircuit: true, url: '$mockIndexUrl' };
  }
  return nextResolve(specifier, context);
}
"@
    $mockRegJs = @"
import { register } from 'node:module';
register('./esm_resolver.js', import.meta.url);
"@
    $utf8NoBomTemp = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($mockIndexPath, $mockSdkIndex, $utf8NoBomTemp)
    [System.IO.File]::WriteAllText((Join-Path $tempSdkDir 'esm_resolver.js'), $mockResolverJs, $utf8NoBomTemp)
    $regLoaderPath = Join-Path $tempSdkDir 'register_loader.js'
    [System.IO.File]::WriteAllText($regLoaderPath, $mockRegJs, $utf8NoBomTemp)
    $loaderUrl = ([System.Uri]::new($regLoaderPath)).AbsoluteUri
}

function Join-ProcessArgLine {
    param([string[]]$ArgList = @())
    $parts = foreach ($a in $ArgList) {
        $s = [string]$a
        if ($s.Length -gt 0 -and $s -notmatch '[\s"]') { $s }
        else { '"' + (($s -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"' }
    }
    return (@($parts) -join ' ')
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
                return [pscustomobject]@{ FilePath = $candidate; UseCmd = $false; CmdPath = $NodePath; Env = $envVars }
            }
        }
        return [pscustomobject]@{ FilePath = 'cmd.exe'; UseCmd = $true; CmdPath = $NodePath; Env = @{} }
    }
    return [pscustomobject]@{ FilePath = $NodePath; UseCmd = $false; CmdPath = $NodePath; Env = @{} }
}

$nodeLaunch = Resolve-NodeLaunchSpec -NodePath $AgyNodePath

$canonicalModules = @(
    'Test-InstallerAndPackaging.ps1',
    'Test-BrokerIpcCore.mjs',
    'Test-EncodingAndSyntax.ps1',
    'Test-PreflightAndSecurity.ps1',
    'Test-BrokerAuditAndCache.mjs',
    'Test-RunnerManifest.ps1',
    'Test-Packaging.ps1',
    'Test-BrokerModals.ps1',
    'Test-Decoder.ps1',
    'Test-BrokerUi.mjs',
    'Test-CliAndSubsystem.ps1'
)

$selectedModules = $canonicalModules
if ($Only -and $Only.Count -gt 0) {
    $tokens = @($Only | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $selectedModules = @($canonicalModules | Where-Object {
        $modName = $_
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($modName)
        foreach ($tok in $tokens) {
            if ($modName -ieq $tok -or $baseName -ieq $tok -or $modName -like "*$tok*") {
                return $true
            }
        }
        return $false
    })
    if ($selectedModules.Count -eq 0) {
        Write-Error "No suite modules matched -Only: $($Only -join ', ')"
        exit 1
    }
}

$runSlaPhase = ($selectedModules -contains 'Test-PreflightAndSecurity.ps1') -and (-not $NoIsolateSla) -and (-not $Sequential)
$modeLabel = if ($Sequential) { 'Sequential' } elseif ($NoIsolateSla) { 'Parallel (NoIsolateSla)' } else { 'Parallel + Isolated Post-SLA' }
$ciLabel = if ($CiOnly) { 'Yes' } else { 'No' }

if (-not $QuietPass) {
    Write-Host '========================================================================'
    Write-Host 'Antigravity-ElevatedExecution Programmatic Verification Suite'
    Write-Host "RepoRoot  : $RepoRoot"
    Write-Host "PSVersion : $($PSVersionTable.PSVersion)"
    Write-Host "NodeCmd   : $AgyNodePath"
    Write-Host "NodeExec  : $($nodeLaunch.FilePath)$(if ($nodeLaunch.UseCmd) { ' (cmd fallback)' } else { '' })"
    Write-Host "SdkMock   : $(if ($tempSdkDir) { 'Temp CI Mock' } else { 'Antigravity Host SDK' })"
    Write-Host "Mode      : $modeLabel | CiOnly: $ciLabel"
    Write-Host "SuiteRoot : $PSScriptRoot"
    Write-Host '========================================================================'
}

$tempReportDir = Join-Path $env:TEMP ('ae-suite-rep-' + [Guid]::NewGuid().ToString('N'))
$testCacheDir = Join-Path $env:TEMP ('ae-suite-cache-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempReportDir, $testCacheDir -Force | Out-Null

$prevTestCacheEnv = [Environment]::GetEnvironmentVariable('AE_TEST_CACHE_DIR', 'Process')
[Environment]::SetEnvironmentVariable('AE_TEST_CACHE_DIR', $testCacheDir, 'Process')

$allResults = New-Object 'System.Collections.Generic.List[object]'
$moduleStatuses = New-Object 'System.Collections.Generic.List[object]'
$script:timingEntries = New-Object 'System.Collections.Generic.List[object]'

function Invoke-WarmTestCache {
    param(
        [Parameter(Mandatory = $true)][string]$CacheDir,
        [Parameter(Mandatory = $true)][string]$Root
    )
    $warmSw = [System.Diagnostics.Stopwatch]::StartNew()
    $helperPs = Join-Path $Root 'sidecars\broker\broker_helper.ps1'
    $runnerCs = Join-Path $Root 'runner\RunnerNative.cs'
    . $helperPs

    $buildRes = Build-BrokerHelperCache -CacheDir $CacheDir
    $helperSha16 = $buildRes.sha16

    $helperExe = Join-Path $CacheDir "AgentElevation.Helper.$helperSha16.exe"
    if (-not [System.IO.File]::Exists($helperExe)) {
        $srcBundle = Read-BrokerHelperCSharpSource
        $cpExe = New-Object System.CodeDom.Compiler.CompilerParameters
        $cpExe.GenerateInMemory = $false
        $cpExe.GenerateExecutable = $true
        $cpExe.MainClass = 'AgentElevation.Program'
        $cpExe.OutputAssembly = $helperExe
        $cpExe.TreatWarningsAsErrors = $false
        foreach ($refAsm in $script:HelperReferencedAssemblies) {
            [void]$cpExe.ReferencedAssemblies.Add($refAsm)
        }
        $provExe = New-Object Microsoft.CSharp.CSharpCodeProvider
        try {
            $crExe = $provExe.CompileAssemblyFromSource($cpExe, $srcBundle.Sources)
            $errsExe = @($crExe.Errors | Where-Object { -not $_.IsWarning })
            if ($crExe.Errors.HasErrors -or $errsExe.Count -gt 0) {
                $msg = ($errsExe | ForEach-Object { "$($_.FileName)($($_.Line),$($_.Column)): error $($_.ErrorNumber): $($_.ErrorText)" }) -join [Environment]::NewLine
                throw "Warm helper EXE compilation failed:`n$msg"
            }
        } finally {
            $provExe.Dispose()
        }
    }

    $runnerBytes = [System.IO.File]::ReadAllBytes($runnerCs)
    $runnerSha16 = (Get-HelperBytesSha256Hex $runnerBytes).Substring(0, 16)
    $runnerDll = Join-Path $CacheDir "AgentElevation.Runner.$runnerSha16.dll"
    if (-not [System.IO.File]::Exists($runnerDll)) {
        $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
        $offset = if ($runnerBytes.Length -ge 3 -and $runnerBytes[0] -eq 0xEF -and $runnerBytes[1] -eq 0xBB -and $runnerBytes[2] -eq 0xBF) { 3 } else { 0 }
        $runnerText = $strictUtf8.GetString($runnerBytes, $offset, $runnerBytes.Length - $offset)
        $cpRun = New-Object System.CodeDom.Compiler.CompilerParameters
        $cpRun.GenerateInMemory = $false
        $cpRun.OutputAssembly = $runnerDll
        $cpRun.TreatWarningsAsErrors = $false
        [void]$cpRun.ReferencedAssemblies.Add('System.dll')
        [void]$cpRun.ReferencedAssemblies.Add('System.Core.dll')
        $provRun = New-Object Microsoft.CSharp.CSharpCodeProvider
        try {
            $crRun = $provRun.CompileAssemblyFromSource($cpRun, [string[]]@($runnerText))
            $errsRun = @($crRun.Errors | Where-Object { -not $_.IsWarning })
            if ($crRun.Errors.HasErrors -or $errsRun.Count -gt 0) {
                $msg = ($errsRun | ForEach-Object { "$($_.FileName)($($_.Line),$($_.Column)): error $($_.ErrorNumber): $($_.ErrorText)" }) -join [Environment]::NewLine
                throw "Warm runner DLL compilation failed:`n$msg"
            }
        } finally {
            $provRun.Dispose()
        }
    }

    $warmSw.Stop()
    if (-not $QuietPass) {
        Write-Host ("Warm Cache: helper=$helperSha16 (dll+exe), runner=$runnerSha16 in {0} ms" -f $warmSw.ElapsedMilliseconds)
    }
}

function New-ModuleJobSpec {
    param(
        [Parameter(Mandatory = $true)][string]$ModuleName,
        [Parameter(Mandatory = $true)][string]$ReportFile,
        [switch]$SkipSla,
        [switch]$OnlySla,
        [switch]$ParallelSla
    )
    $envMap = @{
        AE_TEST_CACHE_DIR = $testCacheDir
    }
    if ($ParallelSla) {
        $envMap['AE_EXE_PREFLIGHT_SLA_MS'] = '2000'
        $envMap['AE_PARALLEL_SLA'] = '1'
    } else {
        $envMap['AE_EXE_PREFLIGHT_SLA_MS'] = $null
        $envMap['AE_PARALLEL_SLA'] = $null
    }

    if ($ModuleName -like '*.mjs') {
        $mjsPath = Join-Path $PSScriptRoot $ModuleName
        if (-not (Test-Path -LiteralPath $mjsPath -PathType Leaf)) { throw "Missing test module: $mjsPath" }
        $nodeArgs = @("--import=$loaderUrl")
        if ($ModuleName -eq 'Test-BrokerUi.mjs') {
            $nodeArgs += @('--experimental-vm-modules', '--no-warnings')
        }
        $nodeArgs += @($mjsPath, '--repo-root', $RepoRoot, '--json-report', $ReportFile)
        foreach ($k in $nodeLaunch.Env.Keys) {
            $envMap[$k] = $nodeLaunch.Env[$k]
        }
        $fileName = $nodeLaunch.FilePath
        $argLine = if ($nodeLaunch.UseCmd) {
            '/d /c "' + (Join-ProcessArgLine (@($nodeLaunch.CmdPath) + $nodeArgs)) + '"'
        } else {
            Join-ProcessArgLine $nodeArgs
        }
    } else {
        $modPath = Join-Path $PSScriptRoot $ModuleName
        if (-not (Test-Path -LiteralPath $modPath -PathType Leaf)) { throw "Missing test module: $modPath" }
        $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $modPath, '-RepoRoot', $RepoRoot, '-JsonReport', $ReportFile)
        if ($ModuleName -ne 'Test-Decoder.ps1') {
            $psArgs += @('-AgyNodePath', $AgyNodePath)
        }
        if ($ModuleName -in @('Test-RunnerManifest.ps1', 'Test-InstallerAndPackaging.ps1', 'Test-PreflightAndSecurity.ps1', 'Test-BrokerModals.ps1', 'Test-Decoder.ps1')) {
            $psArgs += @('-CacheDir', $testCacheDir)
        }
        if ($ModuleName -in @('Test-PreflightAndSecurity.ps1', 'Test-BrokerModals.ps1') -and $CiOnly) {
            $psArgs += '-CiOnly'
        }
        if ($ModuleName -eq 'Test-PreflightAndSecurity.ps1') {
            if ($SkipSla) { $psArgs += '-SkipSla' }
            if ($OnlySla) { $psArgs += '-OnlySla' }
        }
        $fileName = 'powershell.exe'
        $argLine = Join-ProcessArgLine $psArgs
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $fileName
    $psi.Arguments = $argLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    foreach ($k in $envMap.Keys) {
        if ($null -eq $envMap[$k]) {
            $psi.EnvironmentVariables.Remove($k)
        } else {
            $psi.EnvironmentVariables[$k] = [string]$envMap[$k]
        }
    }

    return [pscustomobject]@{
        Name       = $ModuleName
        ReportFile = $ReportFile
        Psi        = $psi
        TimeoutMs  = 240000
    }
}

function Invoke-ProcessJobs {
    param(
        [Parameter(Mandatory = $true)][object[]]$Jobs,
        [switch]$RunSequential
    )
    $completed = New-Object object[] $Jobs.Count
    $running = New-Object 'System.Collections.Generic.List[object]'
    $maxConc = if ($RunSequential) { 1 } else { [Math]::Min(3, $Jobs.Count) }
    $nextIdx = 0

    try {
        while ($nextIdx -lt $Jobs.Count -or $running.Count -gt 0) {
            while ($nextIdx -lt $Jobs.Count -and $running.Count -lt $maxConc) {
                $idx = $nextIdx++
                $job = $Jobs[$idx]
                $p = [System.Diagnostics.Process]::Start($job.Psi)
                $running.Add([pscustomobject]@{
                    Idx       = $idx
                    Job       = $job
                    Process   = $p
                    OutTask   = $p.StandardOutput.ReadToEndAsync()
                    ErrTask   = $p.StandardError.ReadToEndAsync()
                    Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                }) | Out-Null
            }

            $doneAny = $false
            for ($i = $running.Count - 1; $i -ge 0; $i--) {
                $item = $running[$i]
                if ($item.Process.HasExited) {
                    $item.Process.WaitForExit()
                    $item.Stopwatch.Stop()
                    $completed[$item.Idx] = [pscustomobject]@{
                        Name       = $item.Job.Name
                        ReportFile = $item.Job.ReportFile
                        ExitCode   = $item.Process.ExitCode
                        Stdout     = $item.OutTask.Result
                        Stderr     = $item.ErrTask.Result
                        ElapsedMs  = $item.Stopwatch.ElapsedMilliseconds
                    }
                    $item.Process.Dispose()
                    $running.RemoveAt($i)
                    $doneAny = $true
                } elseif ($item.Stopwatch.ElapsedMilliseconds -gt $item.Job.TimeoutMs) {
                    $null = & taskkill.exe /F /T /PID $item.Process.Id 2>&1
                    try { $item.Process.Kill() } catch {}
                    $null = $item.Process.WaitForExit(5000)
                    $item.Stopwatch.Stop()
                    $partialOut = if ($item.OutTask.Wait(2000)) { $item.OutTask.Result } else { '' }
                    $partialErr = if ($item.ErrTask.Wait(2000)) { $item.ErrTask.Result } else { '' }
                    $completed[$item.Idx] = [pscustomobject]@{
                        Name       = $item.Job.Name
                        ReportFile = $item.Job.ReportFile
                        ExitCode   = 124
                        Stdout     = $partialOut
                        Stderr     = $partialErr + "`nTimed out after $($item.Job.TimeoutMs) ms"
                        ElapsedMs  = $item.Stopwatch.ElapsedMilliseconds
                    }
                    $item.Process.Dispose()
                    $running.RemoveAt($i)
                    $doneAny = $true
                }
            }
            if (-not $doneAny -and $running.Count -gt 0) {
                Start-Sleep -Milliseconds 30
            }
        }
    } finally {
        foreach ($item in $running) {
            try { if (-not $item.Process.HasExited) { $null = & taskkill.exe /F /T /PID $item.Process.Id 2>&1 } } catch {}
            try { $item.Process.Dispose() } catch {}
        }
    }

    return , $completed
}

function Add-ModuleReport {
    param(
        [Parameter(Mandatory = $true)]$RunOutput,
        [string]$DisplayLabel = ''
    )
    $label = if ($DisplayLabel) { $DisplayLabel } else { $RunOutput.Name }
    $modData = $null
    if (Test-Path -LiteralPath $RunOutput.ReportFile -PathType Leaf) {
        $modData = (Get-Content -LiteralPath $RunOutput.ReportFile -Raw -Encoding UTF8) | ConvertFrom-Json
        foreach ($r in $modData.results) {
            $allResults.Add($r) | Out-Null
        }
    }
    $skippedVal = if ($modData -and $modData.summary.PSObject.Properties['skipped']) { [int]$modData.summary.skipped } else { 0 }
    $failedVal = if ($modData) { [int]$modData.summary.failed } else { 1 }
    $passedVal = if ($modData) { [int]$modData.summary.passed } else { 0 }
    $totalVal = if ($modData) { [int]$modData.summary.total } else { 0 }
    $modOk = ($RunOutput.ExitCode -eq 0) -and ($failedVal -eq 0)

    if (-not $QuietPass -or -not $modOk) {
        Write-Host ''
        Write-Host ">>> $label (exit=$($RunOutput.ExitCode), elapsed=$($RunOutput.ElapsedMs) ms) ..."
        if (-not [string]::IsNullOrEmpty($RunOutput.Stdout)) {
            [Console]::Out.Write($RunOutput.Stdout)
            if (-not $RunOutput.Stdout.EndsWith("`n")) { [Console]::Out.WriteLine() }
        }
        if (-not [string]::IsNullOrEmpty($RunOutput.Stderr)) {
            [Console]::Error.Write($RunOutput.Stderr)
            if (-not $RunOutput.Stderr.EndsWith("`n")) { [Console]::Error.WriteLine() }
        }
    }

    $timingName = if ($DisplayLabel) { $DisplayLabel } else { $RunOutput.Name }
    $timingEntry = [pscustomobject]@{
        timingName = $timingName
        exitCode   = [int]$RunOutput.ExitCode
        elapsedMs  = [int]$RunOutput.ElapsedMs
        total      = $totalVal
        passed     = $passedVal
        failed     = $failedVal
        skipped    = $skippedVal
    }
    $script:timingEntries.Add($timingEntry) | Out-Null

    $entry = [pscustomobject]@{
        module    = $RunOutput.Name
        exitCode  = [int]$RunOutput.ExitCode
        elapsedMs = [int]$RunOutput.ElapsedMs
        total     = $totalVal
        passed    = $passedVal
        failed    = $failedVal
        skipped   = $skippedVal
    }

    $existing = @($moduleStatuses | Where-Object { $_.module -eq $RunOutput.Name }) | Select-Object -First 1
    if ($existing) {
        if ($entry.exitCode -ne 0) { $existing.exitCode = $entry.exitCode }
        $existing.elapsedMs += $entry.elapsedMs
        $existing.total += $entry.total
        $existing.passed += $entry.passed
        $existing.failed += $entry.failed
        $existing.skipped += $entry.skipped
    } else {
        $moduleStatuses.Add($entry) | Out-Null
    }
}

try {
    Invoke-WarmTestCache -CacheDir $testCacheDir -Root $RepoRoot

    $jobSpecs = @(foreach ($mod in $selectedModules) {
        $repFile = Join-Path $tempReportDir ($mod + '.json')
        $isPreflight = ($mod -eq 'Test-PreflightAndSecurity.ps1')
        $useSkipSla = $isPreflight -and (-not $NoIsolateSla) -and (-not $Sequential)
        $useParallelSla = $isPreflight -and $NoIsolateSla -and (-not $Sequential)
        New-ModuleJobSpec -ModuleName $mod -ReportFile $repFile -SkipSla:$useSkipSla -ParallelSla:$useParallelSla
    })

    $completedJobs = Invoke-ProcessJobs -Jobs $jobSpecs -RunSequential:$Sequential
    foreach ($cj in $completedJobs) {
        Add-ModuleReport -RunOutput $cj
    }

    if ($runSlaPhase) {
        $slaRepFile = Join-Path $tempReportDir 'Test-PreflightAndSecurity.OnlySla.ps1.json'
        $slaJob = New-ModuleJobSpec -ModuleName 'Test-PreflightAndSecurity.ps1' -ReportFile $slaRepFile -OnlySla
        $slaDone = Invoke-ProcessJobs -Jobs @($slaJob) -RunSequential
        Add-ModuleReport -RunOutput $slaDone[0] -DisplayLabel 'Test-PreflightAndSecurity.ps1 (-OnlySla)'
    }
}
finally {
    [Environment]::SetEnvironmentVariable('AE_TEST_CACHE_DIR', $prevTestCacheEnv, 'Process')
    foreach ($d in @($tempReportDir, $testCacheDir, $tempSdkDir)) {
        if ($d -and (Test-Path -LiteralPath $d)) {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

$overallSw.Stop()

function Get-GroupSummary($PropertyName) {
    return @($allResults | Group-Object $PropertyName | Sort-Object Name | ForEach-Object {
        $g = $_.Group
        $p = @($g | Where-Object { $_.status -eq 'PASS' }).Count
        $f = @($g | Where-Object { $_.status -eq 'FAIL' }).Count
        $s = @($g | Where-Object { $_.status -eq 'SKIP' }).Count
        [pscustomobject]@{ key = $_.Name; total = $_.Count; passed = $p; failed = $f; skipped = $s }
    })
}

$areaSummary = Get-GroupSummary 'area'
$tierSummary = Get-GroupSummary 'tier'

$totalTests = $allResults.Count
$totalPassed = @($allResults | Where-Object { $_.status -eq 'PASS' }).Count
$totalFailed = @($allResults | Where-Object { $_.status -eq 'FAIL' }).Count
$totalSkipped = @($allResults | Where-Object { $_.status -eq 'SKIP' }).Count
$badModules = @($moduleStatuses | Where-Object { $_.exitCode -ne 0 -or $_.failed -gt 0 })

$timingRows = @(foreach ($te in $script:timingEntries) {
    $st = if ($te.exitCode -ne 0 -or $te.failed -gt 0) { 'FAIL' } elseif ($te.passed -eq 0 -and $te.skipped -gt 0) { 'SKIP' } else { 'PASS' }
    [pscustomobject]@{
        Name           = $te.timingName
        Status         = $st
        ElapsedSeconds = [double]$te.elapsedMs / 1000.0
        Details        = "$($te.passed)/$($te.total) passed, $($te.skipped) skipped"
        Passed         = [int]$te.passed
        Failed         = [int]$te.failed
        Skipped        = [int]$te.skipped
    }
})

$perfSummary = Write-PerfBudgetSummary -Results $timingRows -TotalBudgetSeconds 180.0 -SuiteBudgetSeconds 30.0 -TotalElapsedSeconds ([double]$overallSw.ElapsedMilliseconds / 1000.0) -QuietPass:$QuietPass

if (-not $QuietPass -or $totalFailed -gt 0 -or $badModules.Count -gt 0) {
    Write-Host ''
    Write-Host '========================================================================'
    Write-Host 'PER-AREA SUMMARY'
    foreach ($a in $areaSummary) {
        Write-Host ("  Area {0,-13}: {1}/{2} passed ({3} failed, {4} skipped)" -f $a.key, $a.passed, $a.total, $a.failed, $a.skipped)
    }
    Write-Host 'PER-TIER SUMMARY'
    foreach ($ts in $tierSummary) {
        Write-Host ("  Tier {0,-13}: {1}/{2} passed ({3} failed, {4} skipped)" -f $ts.key, $ts.passed, $ts.total, $ts.failed, $ts.skipped)
    }
    Write-Host '------------------------------------------------------------------------'
    Write-Host ("TOTAL: {0}/{1} passed ({2} failed, {3} skipped) | Elapsed={4} ms | BudgetBreached={5}" -f $totalPassed, $totalTests, $totalFailed, $totalSkipped, $overallSw.ElapsedMilliseconds, $perfSummary.BudgetBreached)
    Write-Host '========================================================================'
} else {
    Write-Host ("[PASS] {0}/{1} passed ({2} skipped) in {3:F2}s" -f $totalPassed, $totalTests, $totalSkipped, $perfSummary.TotalElapsedSeconds)
}

if ($JsonReport) {
    $reportDir = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($JsonReport))
    if ($reportDir -and -not (Test-Path -LiteralPath $reportDir)) {
        New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
    }
    $fullReport = [pscustomobject]@{
        repoRoot       = $RepoRoot
        psVersion      = $PSVersionTable.PSVersion.ToString()
        elapsedMs      = $overallSw.ElapsedMilliseconds
        budgetBreached = $perfSummary.BudgetBreached
        totals         = [pscustomobject]@{ total = $totalTests; passed = $totalPassed; failed = $totalFailed; skipped = $totalSkipped }
        byArea         = $areaSummary
        byTier         = $tierSummary
        modules        = $moduleStatuses
        results        = $allResults
    }
    $utf8NoBomOut = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($JsonReport, ($fullReport | ConvertTo-Json -Depth 7), $utf8NoBomOut)
    if (-not $QuietPass) { Write-Host "Wrote JSON report: $JsonReport" }
}

if ($totalFailed -gt 0 -or $badModules.Count -gt 0 -or $totalTests -eq 0) {
    exit 1
}
exit 0
