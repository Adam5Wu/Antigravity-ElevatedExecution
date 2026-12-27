<#
.SYNOPSIS
Shared test kit for the Antigravity-ElevatedExecution PowerShell test modules.

Every Test-*.ps1 module imports this kit, registers cases with Invoke-TestCase and finishes
with `exit (Complete-TestModule ...)`. The kit also provides a deadlock-free child process
runner (Invoke-Child), a loader for functions of scripts that cannot be dot-sourced
(Import-ScriptFunctions) and small encoding/hash helpers.
#>
Set-StrictMode -Version Latest

$script:Results = New-Object 'System.Collections.Generic.List[object]'
$script:RegisteredCases = New-Object 'System.Collections.Generic.List[object]'
$script:SkipMarker = '__TESTKIT_SKIP__:'

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$Utf8Bom = New-Object System.Text.UTF8Encoding($true)
$Utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)
$null = $Utf8Strict.WebName

function Get-TestIdParts {
    param([Parameter(Mandatory = $true)][string]$Id)
    if ($Id -match '^A(\d+)-T(\d+)-') { return @($Matches[1], [string]$Matches[2]) }
    if ($Id -match '^A(\d+)-([A-Z]+)-') { return @($Matches[1], $Matches[2]) }
    throw "Unrecognized test id format: $Id"
}

function Skip-TestCase {
    <# Ends the current test case with a SKIP outcome. #>
    param([Parameter(Mandatory = $true)][string]$Reason)
    throw ($script:SkipMarker + $Reason)
}

function Add-TestResult {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][ValidateSet('PASS', 'FAIL', 'SKIP')][string]$Status,
        [string]$Detail = '',
        [long]$DurationMs = 0
    )
    $area, $tier = Get-TestIdParts -Id $Id
    $script:Results.Add([pscustomobject]@{
        id         = $Id
        area       = $area
        tier       = $tier
        name       = $Name
        status     = $Status
        passed     = ($Status -ne 'FAIL')
        detail     = $Detail
        durationMs = $DurationMs
    }) | Out-Null
    $tierLabel = if ($tier -match '^\d+$') { "Tier $tier" } else { $tier }
    Write-Host ("[{0}] {1} (Area {2} / {3}) {4} - {5} ({6} ms)" -f $Status, $Id, $area, $tierLabel, $Name, $Detail, $DurationMs)
}

function Invoke-TestCase {
    <#
    Registers one test case for ordered execution via Invoke-RegisteredTestCases. Area and tier
    are derived from the id (A3-T1-02 => area 3 / tier 1, A5-REPO-04 => area 5 / REPO).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    $script:RegisteredCases.Add([pscustomobject]@{
        Id       = $Id
        Name     = $Name
        Body     = $Body
        Executed = $false
    }) | Out-Null
}

function Invoke-RegisteredTestCases {
    <#
    Executes all pending test cases registered via Invoke-TestCase in the configured order
    (AGY_TEST_ORDER / AGY_TEST_SEED, defaulting to shuffle). Must be called before finally
    in each test module.
    #>
    [CmdletBinding()]
    param(
        [string]$Salt = ''
    )
    $pending = @($script:RegisteredCases | Where-Object { -not $_.Executed })
    if ($pending.Count -eq 0) {
        return
    }
    if (-not (Get-Command 'Get-OrderedTestItems' -ErrorAction SilentlyContinue) -or
        -not (Get-Command 'Resolve-TestOrderConfig' -ErrorAction SilentlyContinue)) {
        $resolversPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'shared\ps\TestEnvResolvers.ps1'
        if (-not [System.IO.File]::Exists($resolversPath)) {
            throw "Required shared TestEnvResolvers helper not found: $resolversPath"
        }
        . $resolversPath
    }

    $isStandalone = [string]::IsNullOrWhiteSpace($env:AGY_TEST_SEED)
    $orderCfg = Resolve-TestOrderConfig -Quiet:(-not $isStandalone)
    $ordered = Get-OrderedTestItems -Items $pending -Mode $orderCfg.Mode -Seed $orderCfg.Seed -Salt $Salt
    foreach ($case in $ordered) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $status = 'PASS'
        $detail = 'OK'
        try {
            $out = @(& $case.Body)
            $detail = if ($out.Count -gt 0) { ($out | ForEach-Object { [string]$_ }) -join ' ' } else { 'OK' }
        }
        catch {
            $msg = [string]$_.Exception.Message
            if ($msg.StartsWith($script:SkipMarker)) {
                $status = 'SKIP'
                $detail = $msg.Substring($script:SkipMarker.Length)
            }
            else {
                $status = 'FAIL'
                $detail = $msg
            }
        }
        finally {
            $case.Executed = $true
        }
        $sw.Stop()
        Add-TestResult -Id $case.Id -Name $case.Name -Status $status -Detail $detail -DurationMs $sw.ElapsedMilliseconds
    }
}

function Complete-TestModule {
    <# Prints the module summary, writes the optional JSON report and returns the exit code. #>
    param(
        [Parameter(Mandatory = $true)][string]$Module,
        [string]$JsonReport
    )
    $unexecuted = @($script:RegisteredCases | Where-Object { -not $_.Executed })
    $total = $script:Results.Count
    $failed = @($script:Results | Where-Object { $_.status -eq 'FAIL' }).Count
    $skipped = @($script:Results | Where-Object { $_.status -eq 'SKIP' }).Count
    $passed = $total - $failed - $skipped
    if ($JsonReport) {
        $report = [pscustomobject]@{
            module  = $Module
            summary = [pscustomobject]@{ total = $total; passed = $passed; failed = $failed; skipped = $skipped }
            results = $script:Results
        }
        $dir = Split-Path -Parent $JsonReport
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        [System.IO.File]::WriteAllText($JsonReport, ($report | ConvertTo-Json -Depth 6), $Utf8NoBom)
    }
    Write-Host ("{0} Summary: {1}/{2} passed ({3} failed, {4} skipped)" -f $Module, $passed, $total, $failed, $skipped)
    if ($unexecuted.Count -gt 0) {
        $missingIds = ($unexecuted | ForEach-Object { $_.Id }) -join ', '
        Write-Host ("{0} Error: {1} registered test case(s) were not executed via Invoke-RegisteredTestCases: {2}" -f $Module, $unexecuted.Count, $missingIds) -ForegroundColor Red
        return 1
    }
    if ($failed -gt 0 -or $total -eq 0) { return 1 }
    return 0
}

function Join-ArgLine {
    <# Quotes arguments into one CommandLineToArgvW-compatible command line. #>
    param([string[]]$ArgList = @())
    $parts = foreach ($a in $ArgList) {
        $s = [string]$a
        if ($s.Length -gt 0 -and $s -notmatch '[\s"]') { $s }
        else { '"' + (($s -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"' }
    }
    return (@($parts) -join ' ')
}

function New-ChildStartInfo {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$RawArguments,
        [bool]$HasRawArguments = $false,
        [string]$PsFile,
        [string]$PsText,
        [string[]]$PsArgs = @(),
        [switch]$Sta,
        [hashtable]$Env,
        [string]$WorkingDirectory,
        [bool]$HasStdIn = $false,
        [System.Text.Encoding]$OutputEncoding = [System.Text.Encoding]::UTF8
    )
    $tempScript = $null
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    if ($FilePath) {
        $psi.FileName = $FilePath
        $psi.Arguments = if ($HasRawArguments) { $RawArguments } else { Join-ArgLine $ArgumentList }
    }
    else {
        if ($PsText) {
            $tempScript = Join-Path ([System.IO.Path]::GetTempPath()) ('ae-child-' + [Guid]::NewGuid().ToString('N') + '.ps1')
            [System.IO.File]::WriteAllText($tempScript, $PsText, $Utf8Bom)
            $PsFile = $tempScript
        }
        $psi.FileName = 'powershell.exe'
        $pre = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass')
        if ($Sta) { $pre += '-Sta' }
        $psi.Arguments = Join-ArgLine (@($pre) + @('-File', $PsFile) + @($PsArgs))
    }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $HasStdIn
    $psi.StandardOutputEncoding = $OutputEncoding
    $psi.StandardErrorEncoding = $OutputEncoding
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    if ($Env) {
        foreach ($k in $Env.Keys) {
            if ($null -eq $Env[$k]) { $psi.EnvironmentVariables.Remove($k) }
            else { $psi.EnvironmentVariables[$k] = [string]$Env[$k] }
        }
    }
    return [pscustomobject]@{ Psi = $psi; TempScript = $tempScript }
}

function Stop-TimedOutProcess {
    param($Process, $OutTask, [int]$TimeoutMs, $Psi)
    $null = & taskkill.exe /F /T /PID $Process.Id 2>&1
    try { $Process.Kill() } catch { }
    $null = $Process.WaitForExit(5000)
    $partial = if ($OutTask.Wait(2000)) { $OutTask.Result } else { '' }
    throw ("Child process timed out after {0} ms: {1} {2}`nstdout: {3}" -f $TimeoutMs, $Psi.FileName, $Psi.Arguments, $partial)
}

function Invoke-Child {
    <#
    Starts a child process with redirected stdout/stderr, drains both asynchronously, and
    enforces a real timeout (the process tree is killed and an error is thrown).
    Use -PsFile/-PsText to run PowerShell 5.1 (optionally -Sta); -PsText is written to a temp
    UTF-8 BOM .ps1 file. -Env entries with a $null value are removed from the environment.
    Returns [pscustomobject]@{ ExitCode; Stdout; Stderr; ElapsedMs }.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Exe')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Exe')][string]$FilePath,
        [Parameter(ParameterSetName = 'Exe')][string[]]$ArgumentList = @(),
        [Parameter(ParameterSetName = 'Exe')][string]$RawArguments,
        [Parameter(Mandatory = $true, ParameterSetName = 'PsFile')][string]$PsFile,
        [Parameter(Mandatory = $true, ParameterSetName = 'PsText')][string]$PsText,
        [Parameter(ParameterSetName = 'PsFile')][Parameter(ParameterSetName = 'PsText')][string[]]$PsArgs = @(),
        [Parameter(ParameterSetName = 'PsFile')][Parameter(ParameterSetName = 'PsText')][switch]$Sta,
        [int]$TimeoutMs = 30000,
        [hashtable]$Env,
        [string]$WorkingDirectory,
        [string]$StdIn,
        [System.Text.Encoding]$OutputEncoding = [System.Text.Encoding]::UTF8
    )
    $info = New-ChildStartInfo -FilePath $FilePath -ArgumentList $ArgumentList -RawArguments $RawArguments `
        -HasRawArguments ($PSBoundParameters.ContainsKey('RawArguments')) -PsFile $PsFile -PsText $PsText `
        -PsArgs $PsArgs -Sta:$Sta -Env $Env -WorkingDirectory $WorkingDirectory `
        -HasStdIn ($PSBoundParameters.ContainsKey('StdIn')) -OutputEncoding $OutputEncoding
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $p = [System.Diagnostics.Process]::Start($info.Psi)
        try {
            $outTask = $p.StandardOutput.ReadToEndAsync()
            $errTask = $p.StandardError.ReadToEndAsync()
            if ($info.Psi.RedirectStandardInput) {
                $stdInBytes = $Utf8NoBom.GetBytes($StdIn)
                $p.StandardInput.BaseStream.Write($stdInBytes, 0, $stdInBytes.Length)
                $p.StandardInput.BaseStream.Flush()
                $p.StandardInput.Close()
            }
            if (-not $p.WaitForExit($TimeoutMs)) {
                Stop-TimedOutProcess -Process $p -OutTask $outTask -TimeoutMs $TimeoutMs -Psi $info.Psi
            }
            $p.WaitForExit()
            return [pscustomobject]@{
                ExitCode  = $p.ExitCode
                Stdout    = $outTask.Result
                Stderr    = $errTask.Result
                ElapsedMs = $sw.ElapsedMilliseconds
            }
        }
        finally { $p.Dispose() }
    }
    finally {
        if ($info.TempScript) { Remove-Item -LiteralPath $info.TempScript -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-ChildBatch {
    <# Runs an array of Invoke-Child spec hashtables with bounded concurrency and per-child timeouts. #>
    param(
        [Parameter(Mandatory = $true)][hashtable[]]$Specs,
        [int]$MaxConcurrency = 4
    )
    $results = New-Object object[] $Specs.Count
    $running = New-Object 'System.Collections.Generic.List[object]'
    $nextIdx = 0
    try {
        while ($nextIdx -lt $Specs.Count -or $running.Count -gt 0) {
            while ($nextIdx -lt $Specs.Count -and $running.Count -lt $MaxConcurrency) {
                $idx = $nextIdx++
                $sp = $Specs[$idx]
                $info = New-ChildStartInfo `
                    -FilePath $(if ($sp.ContainsKey('FilePath')) { $sp.FilePath } else { '' }) `
                    -ArgumentList $(if ($sp.ContainsKey('ArgumentList')) { $sp.ArgumentList } else { @() }) `
                    -PsFile $(if ($sp.ContainsKey('PsFile')) { $sp.PsFile } else { '' }) `
                    -PsText $(if ($sp.ContainsKey('PsText')) { $sp.PsText } else { '' }) `
                    -PsArgs $(if ($sp.ContainsKey('PsArgs')) { $sp.PsArgs } else { @() }) `
                    -Sta:$(if ($sp.ContainsKey('Sta')) { [bool]$sp.Sta } else { $false }) `
                    -Env $(if ($sp.ContainsKey('Env')) { $sp.Env } else { $null }) `
                    -WorkingDirectory $(if ($sp.ContainsKey('WorkingDirectory')) { $sp.WorkingDirectory } else { '' })
                $p = [System.Diagnostics.Process]::Start($info.Psi)
                $running.Add([pscustomobject]@{
                    Idx        = $idx
                    Label      = $(if ($sp.ContainsKey('Label')) { $sp.Label } else { "job-$idx" })
                    TimeoutMs  = $(if ($sp.ContainsKey('TimeoutMs')) { [int]$sp.TimeoutMs } else { 30000 })
                    Info       = $info
                    Process    = $p
                    OutTask    = $p.StandardOutput.ReadToEndAsync()
                    ErrTask    = $p.StandardError.ReadToEndAsync()
                    Stopwatch  = [System.Diagnostics.Stopwatch]::StartNew()
                }) | Out-Null
            }

            $completedAny = $false
            for ($i = $running.Count - 1; $i -ge 0; $i--) {
                $item = $running[$i]
                if ($item.Process.HasExited) {
                    $item.Process.WaitForExit()
                    $results[$item.Idx] = [pscustomobject]@{
                        Label     = $item.Label
                        ExitCode  = $item.Process.ExitCode
                        Stdout    = $item.OutTask.Result
                        Stderr    = $item.ErrTask.Result
                        ElapsedMs = $item.Stopwatch.ElapsedMilliseconds
                    }
                    $item.Process.Dispose()
                    if ($item.Info.TempScript) { Remove-Item -LiteralPath $item.Info.TempScript -Force -ErrorAction SilentlyContinue }
                    $running.RemoveAt($i)
                    $completedAny = $true
                }
                elseif ($item.Stopwatch.ElapsedMilliseconds -gt $item.TimeoutMs) {
                    Stop-TimedOutProcess -Process $item.Process -OutTask $item.OutTask -TimeoutMs $item.TimeoutMs -Psi $item.Info.Psi
                }
            }
            if (-not $completedAny -and $running.Count -gt 0) {
                Start-Sleep -Milliseconds 25
            }
        }
        return , $results
    }
    finally {
        foreach ($item in $running) {
            try { if (-not $item.Process.HasExited) { $null = & taskkill.exe /F /T /PID $item.Process.Id 2>&1 } } catch { }
            try { $item.Process.Dispose() } catch { }
            if ($item.Info.TempScript) { Remove-Item -LiteralPath $item.Info.TempScript -Force -ErrorAction SilentlyContinue }
        }
    }
}

function Import-ScriptFunctions {
    <#
    Loads the named top-level functions of a script into the global scope WITHOUT running the
    script (needed for tools\Invoke-Elevated.ps1, which has mandatory parameters and no
    dot-source guard). Throws if a requested function does not exist.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string[]]$Name
    )
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors -and $errors.Count -gt 0) { throw "Parse errors in ${Path}: $($errors[0].Message)" }
    $defs = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] })
    foreach ($n in $Name) {
        $def = $defs | Where-Object { $_.Name -eq $n } | Select-Object -First 1
        if (-not $def) { throw "Function '$n' not found in $Path" }
        $text = $def.Extent.Text -replace ('^function\s+' + [regex]::Escape($n)), ('function global:' + $n)
        . ([scriptblock]::Create($text))
    }
}

function Test-HasBom {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) { throw 'Bytes must not be null.' }
    return ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF)
}

function Get-Sha256Hex {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) { throw 'Bytes must not be null.' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [System.BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Assert-Throws {
    <# Runs $Script, requires it to throw, and (optionally) requires the message to match $Pattern. Returns the message. #>
    param(
        [Parameter(Mandatory = $true)][scriptblock]$Script,
        [string]$Pattern,
        [string]$Because = 'expected an error'
    )
    try { $null = & $Script }
    catch {
        $msg = [string]$_.Exception.Message
        if ($Pattern -and $msg -notmatch $Pattern) { throw "${Because}: error '$msg' does not match /$Pattern/" }
        return $msg
    }
    throw "${Because}: no error was thrown"
}

function Get-CommentStrippedText {
    <# Returns PowerShell source with PS (and optional embedded C#) comment tokens removed. #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$StripCComments
    )
    $tokens = $null; $errors = $null
    $text = [System.IO.File]::ReadAllText($Path)
    $null = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)
    $sb = New-Object System.Text.StringBuilder($text)
    foreach ($t in ($tokens | Where-Object { $_.Kind -eq 'Comment' } | Sort-Object { $_.Extent.StartOffset } -Descending)) {
        $null = $sb.Remove($t.Extent.StartOffset, $t.Extent.EndOffset - $t.Extent.StartOffset)
    }
    $out = $sb.ToString()
    if ($StripCComments) {
        $out = [regex]::Replace($out, '/\*[\s\S]*?\*/', '')
        $out = [regex]::Replace($out, '(?m)(?<!:)//[^\r\n]*', '')
    }
    return $out
}

Export-ModuleMember -Function Invoke-TestCase, Invoke-RegisteredTestCases, Skip-TestCase, Complete-TestModule, Join-ArgLine, Invoke-Child, Invoke-ChildBatch,
    Import-ScriptFunctions, Test-HasBom, Get-Sha256Hex, Assert-Throws, Get-CommentStrippedText `
    -Variable Utf8NoBom, Utf8Bom, Utf8Strict
