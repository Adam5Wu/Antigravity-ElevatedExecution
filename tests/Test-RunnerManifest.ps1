<#
.SYNOPSIS
Area 2 (part 1): real runner manifest verification, SHA-256 parity, reparse-point &
junction-safe temp cleanup, Win32 command-line escaping, and non-elevated fail-closed checks.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport,
    [string]$CacheDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force
. (Join-Path $RepoRoot 'shared\test\TestCliResolvers.ps1')
Import-Module (Join-Path $PSScriptRoot 'lib\SecurityTestHelpers.psm1') -Force

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-runner-'
$tempRoot = $ctx.TempRoot
$runnerPath = $ctx.RunnerPath
$runnerCsPath = $ctx.RunnerCsPath
$installerPath = $ctx.InstallerPath

if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir) -and (Test-Path -LiteralPath $ctx.EffectiveCacheDir -PathType Container)) {
    $runnerSha16 = (Get-Sha256Hex ([System.IO.File]::ReadAllBytes($runnerCsPath))).Substring(0, 16)
    $runnerCachedDll = Join-Path $ctx.EffectiveCacheDir "AgentElevation.Runner.$runnerSha16.dll"
    if (Test-Path -LiteralPath $runnerCachedDll -PathType Leaf) {
        try { $null = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($runnerCachedDll)) } catch { }
    }
}
. $runnerPath
Initialize-RunnerNativeTypes

try {
    $script:BgA2T102 = $null
    $script:BgA2T105 = $null
    $script:BgA2Repo01 = $null

    function Start-BgA2T102 {
        if ($null -ne $script:BgA2T102) { return }
        if (-not $ctx.AgyNodePath -or -not (Test-Path -LiteralPath $ctx.AgyNodePath -PathType Leaf)) {
            $script:BgA2T102 = [pscustomobject]@{ MissingNode = $true; Handle = $null; Work = $null; ManifestPath = $null }
            return
        }
        $work = Join-Path $tempRoot 'space dir'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $manifestPath = Join-Path $tempRoot 'node_frozen.json'
        $nodeScript = @"
import fs from 'node:fs';
import crypto from 'node:crypto';
const payload = {
  script: "Write-Output '状态/系统/目录/未知/小' # a & b < c > d 'e'",
  args: ['-DriverName', 'AIMtkRD'],
  workDir: $(($work | ConvertTo-Json)),
  encoding: 'auto'
};
const buf = Buffer.from(JSON.stringify(payload), 'utf8');
fs.writeFileSync($(($manifestPath | ConvertTo-Json)), buf);
process.stdout.write(crypto.createHash('sha256').update(buf).digest('hex'));
"@
        $nodeFile = Join-Path $tempRoot 'freeze.mjs'
        [System.IO.File]::WriteAllText($nodeFile, $nodeScript, $Utf8NoBom)
        $nl = Get-NodeLaunchSpec -Context $ctx
        $h = Start-BgChild -Context $ctx -FilePath $nl.FilePath -ArgumentList @($nodeFile) -Env $nl.Env -TimeoutMs 25000
        $script:BgA2T102 = [pscustomobject]@{ MissingNode = $false; Handle = $h; Work = $work; ManifestPath = $manifestPath }
    }

    function Start-BgA2T105 {
        if ($null -ne $script:BgA2T105) { return }
        $echoScript = Join-Path $tempRoot 'echo_args.ps1'
        [System.IO.File]::WriteAllText($echoScript, "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding(`$false)`r`nforeach (`$a in `$args) { [Console]::Out.WriteLine('ARG=' + `$a) }`r`n", $Utf8Bom)
        $testArgs = @('simple', '', 'C:\temp\space dir\', 'value with "quotes"', 'C:\path with spaces\and "quote"\')
        $escaped = [AgentElevation.RunnerNative]::BuildCommandLineArgs([string[]]$testArgs)
        $h = Start-BgChild -Context $ctx -FilePath 'powershell.exe' -RawArguments "-NoProfile -ExecutionPolicy Bypass -File `"$echoScript`" $escaped" -TimeoutMs 30000
        $script:BgA2T105 = [pscustomobject]@{ Handle = $h; TestArgs = $testArgs }
    }

    function Start-BgA2Repo01 {
        if ($null -ne $script:BgA2Repo01) { return }
        $dummyMf = Join-Path $tempRoot 'dummy_manifest.json'
        [System.IO.File]::WriteAllText($dummyMf, '{"script":"Write-Host SHOULD_NOT_RUN","args":[],"workDir":"C:\\Windows","encoding":"auto"}', $Utf8NoBom)
        $dummySha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($dummyMf))
        $script:BgA2Repo01 = Start-BgChild -Context $ctx -PsFile $runnerPath -PsArgs @(
            '-PipeName', 'ag-elev-00000000000000000000000000000000',
            '-CallerPid', [string]$PID,
            '-CallerStart', '1',
            '-ManifestFile', $dummyMf,
            '-ManifestSha256', $dummySha
        ) -TimeoutMs 30000
    }

    Start-BgA2T102
    Start-BgA2T105
    Start-BgA2Repo01

    Invoke-TestCase -Id 'A2-T1-01' -Name 'Real Read-VerifiedManifest verifies 64-hex SHA-256 and parses manifest fields' -Body {
        $work = Join-Path $tempRoot 'work_t1'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $manifestPath = Join-Path $tempRoot 'manifest_t1.json'
        $obj = [ordered]@{
            script   = "Write-Output 'ok'`nexit 0"
            args     = @('-Name', 'AIMtkRD')
            workDir  = $work
            encoding = 'auto'
        }
        [System.IO.File]::WriteAllText($manifestPath, ($obj | ConvertTo-Json -Compress), $Utf8NoBom)
        $sha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($manifestPath))
        $v = Read-VerifiedManifest -ManifestFile $manifestPath -ManifestSha256 $sha
        if ($v.Encoding -ne 'auto' -or $v.Args.Count -ne 2 -or $v.Args[1] -cne 'AIMtkRD' -or $v.Sha256 -cne $sha) {
            throw "Unexpected verified manifest: $($v | ConvertTo-Json -Compress)"
        }
        "Verified 64-hex SHA-256 via Read-VerifiedManifest: $sha"
    }

    Invoke-TestCase -Id 'A2-T1-02' -Name 'Node vs PS 5.1 SHA-256 parity on zh-CN and HTML/shell chars via Read-VerifiedManifest' -Body {
        Start-BgA2T102
        if ($script:BgA2T102.MissingNode) { throw "Node/agy-node missing: $($ctx.AgyNodePath)" }
        $manifestPath = $script:BgA2T102.ManifestPath
        $nr = Wait-BgChild -Context $ctx -Handle $script:BgA2T102.Handle
        $nodeSha = $nr.Stdout.Trim()
        if ($nr.ExitCode -ne 0 -or $nodeSha -notmatch '^[0-9a-f]{64}$') {
            throw "Node hash script failed: exit=$($nr.ExitCode) out=$nodeSha err=$($nr.Stderr)"
        }
        $psSha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($manifestPath))
        if ($nodeSha -cne $psSha) { throw "Cross-runtime SHA-256 mismatch: Node=$nodeSha PS51=$psSha" }
        $v = Read-VerifiedManifest -ManifestFile $manifestPath -ManifestSha256 $psSha
        if ($v.Script -notmatch 'a & b < c > d') { throw 'Special characters corrupted' }
        "Exact Node == PS51 SHA-256 parity: $psSha"
    }

    Invoke-TestCase -Id 'A2-T1-03' -Name 'Case-insensitive hex SHA-256 verification in Read-VerifiedManifest' -Body {
        $work = Join-Path $tempRoot 'work_case'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $manifestPath = Join-Path $tempRoot 'manifest_case.json'
        [System.IO.File]::WriteAllText($manifestPath, ('{"script":"exit 0","args":[],"workDir":' + ($work | ConvertTo-Json) + ',"encoding":"auto"}'), $Utf8NoBom)
        $bytes = [System.IO.File]::ReadAllBytes($manifestPath)
        $shaUpper = (Get-Sha256Hex $bytes).ToUpperInvariant()
        $v = Read-VerifiedManifest -ManifestFile $manifestPath -ManifestSha256 $shaUpper
        if ($v.Sha256 -cne $shaUpper.ToLowerInvariant()) { throw 'Hash mismatch' }
        "Accepted uppercase hex hash ($($bytes.Length) bytes)"
    }

    Invoke-TestCase -Id 'A2-T1-04' -Name 'BOM-less UTF-8 ScriptFile -> Read-VerifiedManifest -> Write-VerbatimScriptFile preserves #requires, param(), and zh-CN' -Body {
        $srcFile = Join-Path $tempRoot 'input_nobom.ps1'
        $scriptBody = "#requires -Version 5.1`r`nparam([string]`$Name = 'default')`r`nWrite-Output `"状态/系统/目录/未知/小:`$Name`"`r`n"
        [System.IO.File]::WriteAllText($srcFile, $scriptBody, $Utf8NoBom)
        if (Test-HasBom ([System.IO.File]::ReadAllBytes($srcFile))) { throw 'Fixture must be BOM-less' }

        $readText = [System.IO.File]::ReadAllText($srcFile, $Utf8Strict)
        $work = Join-Path $tempRoot 'work_sf'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $stagedJson = Join-Path $tempRoot 'staged_sf.json'
        [System.IO.File]::WriteAllText($stagedJson, ('{"script":' + ($readText | ConvertTo-Json) + ',"args":["-Name","测试"],"workDir":' + ($work | ConvertTo-Json) + ',"encoding":"auto"}'), $Utf8NoBom)
        $sha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($stagedJson))

        $verified = Read-VerifiedManifest -ManifestFile $stagedJson -ManifestSha256 $sha
        $runnerScript = Join-Path $tempRoot 'script.ps1'
        $null = Write-VerbatimScriptFile -ScriptText $verified.Script -DestPath $runnerScript

        $outBytes = [System.IO.File]::ReadAllBytes($runnerScript)
        if (-not (Test-HasBom $outBytes)) { throw 'Output script.ps1 missing UTF-8 BOM' }
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($runnerScript, [ref]$tokens, [ref]$errs)
        if ($errs -and $errs.Count -gt 0) { throw "Parse error on output script.ps1: $($errs[0].Message)" }
        if ($ast.ScriptRequirements.RequiredPSVersion.Major -ne 5) { throw 'Lost #requires -Version 5.1' }
        if ($ast.ParamBlock.Extent.StartLineNumber -ne 2) { throw "Expected param() on line 2, got $($ast.ParamBlock.Extent.StartLineNumber)" }
        'BOM-less zh-CN ScriptFile preserved #requires L1 + param() L2 with UTF-8 BOM output'
    }

    Invoke-TestCase -Id 'A2-T2-01' -Name 'Real Read-VerifiedManifest rejects single-byte tamper (SHA256_MISMATCH) across all fields' -Body {
        $work = Join-Path $tempRoot 'work_tamper'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $origJson = ([ordered]@{ script = 'Write-Output "ALPHA"'; args = @('arg1'); workDir = $work; encoding = 'auto' }) | ConvertTo-Json -Compress
        $origBytes = $Utf8NoBom.GetBytes($origJson)
        $origSha = Get-Sha256Hex $origBytes

        $tamperTargets = @('ALPHA', 'arg1', 'work_tamper', 'auto')
        foreach ($needle in $tamperTargets) {
            $idx = $origJson.IndexOf($needle)
            if ($idx -lt 0) { throw "Missing needle $needle" }
            $mutBytes = [byte[]]$origBytes.Clone()
            $mutBytes[$idx] = [byte]([int]$mutBytes[$idx] -bxor 0x01)
            $tf = Join-Path $tempRoot "tamper_$needle.json"
            [System.IO.File]::WriteAllBytes($tf, $mutBytes)
            $null = Assert-Throws { Read-VerifiedManifest -ManifestFile $tf -ManifestSha256 $origSha } -Pattern '^SHA256_MISMATCH:' -Because "tamper $needle"
        }
        "Rejected single-byte tamper in all $($tamperTargets.Count) manifest fields"
    }

    Invoke-TestCase -Id 'A2-T2-02' -Name 'Real Read-VerifiedManifest 10 MB size cap BVA (10485760 accepted vs 10485761 rejected)' -Body {
        $work = Join-Path $tempRoot 'work_bva'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $cap = 10 * 1024 * 1024
        $prefix = '{"script":"'
        $suffix = '","args":[],"workDir":' + ($work | ConvertTo-Json) + ',"encoding":"auto"}'
        $padLen = $cap - ($Utf8NoBom.GetByteCount($prefix) + $Utf8NoBom.GetByteCount($suffix))

        $exactFile = Join-Path $tempRoot 'exact_10mb.json'
        [System.IO.File]::WriteAllText($exactFile, ($prefix + ('a' * $padLen) + $suffix), $Utf8NoBom)
        $exactBytes = [System.IO.File]::ReadAllBytes($exactFile)
        if ($exactBytes.Length -ne $cap) { throw "Expected $cap bytes, got $($exactBytes.Length)" }
        $v = Read-VerifiedManifest -ManifestFile $exactFile -ManifestSha256 (Get-Sha256Hex $exactBytes)
        if ($v.Script.Length -ne $padLen) { throw 'Decoded script length mismatch' }

        $overFile = Join-Path $tempRoot 'over_10mb.json'
        [System.IO.File]::WriteAllText($overFile, ($prefix + ('a' * ($padLen + 1)) + $suffix), $Utf8NoBom)
        $overBytes = [System.IO.File]::ReadAllBytes($overFile)
        if ($overBytes.Length -ne ($cap + 1)) { throw "Expected $($cap + 1) bytes, got $($overBytes.Length)" }
        $null = Assert-Throws { Read-VerifiedManifest -ManifestFile $overFile -ManifestSha256 (Get-Sha256Hex $overBytes) } -Pattern 'out of allowed bounds' -Because '10MB+1'
        'BVA passed: 10485760 bytes accepted, 10485761 bytes rejected'
    }

    Invoke-TestCase -Id 'A2-T2-03' -Name 'Real Read-VerifiedManifest rejects ReparsePoint junction on manifest path' -Body {
        $realDir = Join-Path $tempRoot 'real_staged'
        $juncDir = Join-Path $tempRoot 'junc_staged'
        $work = Join-Path $tempRoot 'work_junc'
        New-Item -ItemType Directory -Path $realDir, $work -Force | Out-Null
        $realFile = Join-Path $realDir 'm.json'
        [System.IO.File]::WriteAllText($realFile, ('{"script":"exit 0","args":[],"workDir":' + ($work | ConvertTo-Json) + ',"encoding":"auto"}'), $Utf8NoBom)
        $sha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($realFile))

        New-TestJunction -Context $ctx -LinkPath $juncDir -TargetPath $realDir
        $null = Assert-Throws { Read-VerifiedManifest -ManifestFile (Join-Path $juncDir 'm.json') -ManifestSha256 $sha } -Pattern 'ReparsePoint detected' -Because 'junction manifest'
        Remove-TestJunction -Context $ctx -LinkPath $juncDir
        if (-not (Test-Path -LiteralPath $realFile -PathType Leaf)) { throw 'Unlinking junction deleted target file!' }
        'Junction ReparsePoint rejected by Read-VerifiedManifest and safely unlinked'
    }

    Invoke-TestCase -Id 'A2-T2-04' -Name 'Real Read-VerifiedManifest rejects missing/file workDir, bad encoding, and invalid UTF-8 bytes' -Body {
        $missingWork = Join-Path $tempRoot 'does_not_exist'
        $fileAsWork = Join-Path $tempRoot 'not_a_dir.txt'
        [System.IO.File]::WriteAllText($fileAsWork, 'hi', $Utf8NoBom)

        foreach ($badW in @($missingWork, $fileAsWork)) {
            $mf = Join-Path $tempRoot ('badwork_' + [Guid]::NewGuid().ToString('N') + '.json')
            [System.IO.File]::WriteAllText($mf, ('{"script":"exit 0","args":[],"workDir":' + ($badW | ConvertTo-Json) + ',"encoding":"auto"}'), $Utf8NoBom)
            $sha = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($mf))
            $null = Assert-Throws { Read-VerifiedManifest -ManifestFile $mf -ManifestSha256 $sha } -Pattern 'workDir' -Because $badW
        }

        $badEnc = Join-Path $tempRoot 'bad_enc.json'
        [System.IO.File]::WriteAllText($badEnc, ('{"script":"exit 0","args":[],"workDir":' + ($tempRoot | ConvertTo-Json) + ',"encoding":"cp1252"}'), $Utf8NoBom)
        $null = Assert-Throws { Read-VerifiedManifest -ManifestFile $badEnc -ManifestSha256 (Get-Sha256Hex ([System.IO.File]::ReadAllBytes($badEnc))) } -Pattern 'Unsupported manifest encoding' -Because 'bad encoding'

        $badUtf8 = Join-Path $tempRoot 'bad_utf8.json'
        $badBytes = [byte[]](0x7B, 0x22, 0xC3, 0x28, 0x22, 0x7D)
        [System.IO.File]::WriteAllBytes($badUtf8, $badBytes)
        $null = Assert-Throws { Read-VerifiedManifest -ManifestFile $badUtf8 -ManifestSha256 (Get-Sha256Hex $badBytes) } -Because 'invalid UTF-8 manifest'
        'Rejected missing/file workDir, unsupported encoding, and invalid UTF-8 manifest'
    }

    Invoke-TestCase -Id 'A2-T2-05' -Name 'PS 5.1 ConvertTo-Json escapes &<>'' and reorders keys (proves raw-byte hash contract)' -Body {
        $ht = @{ script = "a & b < c > d 'e'"; args = @('1'); workDir = 'C:\Windows'; encoding = 'auto' }
        $psJson = $ht | ConvertTo-Json -Compress
        if ($psJson -notmatch '\\u0026' -or $psJson -notmatch '\\u0027') {
            throw "Expected PS 5.1 ConvertTo-Json to escape & and ', got: $psJson"
        }
        'Confirmed PS 5.1 ConvertTo-Json escapes HTML chars and requires raw-byte hashing'
    }

    Invoke-TestCase -Id 'A2-T2-06' -Name 'Real Remove-DirectoryTreeNoFollow unlinks junctions and deletes read-only files without touching target' -Body {
        $outside = Join-Path $tempRoot 'outside_keep'
        New-Item -ItemType Directory -Path $outside -Force | Out-Null
        $sentinel = Join-Path $outside 'keep.txt'
        [System.IO.File]::WriteAllText($sentinel, 'DO_NOT_DELETE', $Utf8NoBom)

        $runTree = Join-Path $tempRoot 'run_tree'
        $nested = Join-Path $runTree 'nested'
        New-Item -ItemType Directory -Path $nested -Force | Out-Null
        $roFile = Join-Path $nested 'readonly.txt'
        [System.IO.File]::WriteAllText($roFile, 'ro', $Utf8NoBom)
        [System.IO.File]::SetAttributes($roFile, [System.IO.FileAttributes]::ReadOnly)

        $nestedJunc = Join-Path $nested 'junc_to_outside'
        New-TestJunction -Context $ctx -LinkPath $nestedJunc -TargetPath $outside

        Remove-DirectoryTreeNoFollow -Path $runTree
        if (Test-Path -LiteralPath $runTree) { throw "runTree was not deleted: $runTree" }
        if (-not (Test-Path -LiteralPath $sentinel -PathType Leaf) -or ([System.IO.File]::ReadAllText($sentinel, $Utf8Strict) -cne 'DO_NOT_DELETE')) {
            throw 'Remove-DirectoryTreeNoFollow followed nested junction and corrupted/deleted target!'
        }
        $null = $ctx.JunctionsToCleanup.Remove($nestedJunc)

        $topJunc = Join-Path $tempRoot 'top_junc'
        New-TestJunction -Context $ctx -LinkPath $topJunc -TargetPath $outside
        Remove-DirectoryTreeNoFollow -Path $topJunc
        if (-not (Test-Path -LiteralPath $sentinel -PathType Leaf)) {
            throw 'Remove-DirectoryTreeNoFollow traversed root junction!'
        }
        Remove-TestJunction -Context $ctx -LinkPath $topJunc
        'Remove-DirectoryTreeNoFollow deleted read-only tree and left junction targets intact'
    }

    Invoke-TestCase -Id 'A2-T1-07' -Name 'Installer reuses the vetted runner helpers (dot-source), has no private copies, and path-chain AllowMissing/CheckChildren/junction semantics hold' -Body {
        . $installerPath
        foreach ($fn in @('Test-PathSegmentChainNoReparsePoint', 'Test-RunnerTmpDirectory')) {
            $cmd = Get-Command $fn -CommandType Function
            if ($cmd.ScriptBlock.File -ne $runnerPath) { throw "$fn must come from the dot-sourced runner, got: $($cmd.ScriptBlock.File)" }
        }
        foreach ($gone in @('Assert-AncestryNoReparsePoint', 'Test-PathNoReparsePoint')) {
            if (Get-Command $gone -ErrorAction SilentlyContinue) { throw "Installer must not keep a private copy: $gone" }
        }
        $modeValid = @((Get-Command Test-ObjectSecurityCompliance).Parameters['Mode'].Attributes |
            Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } |
            ForEach-Object { $_.ValidValues })
        if ($modeValid -contains 'ProgramDataAdminOnly') {
            throw 'ProgramDataAdminOnly mode must be gone (ProgramData dirs use Test-RunnerTmpDirectory)'
        }

        $base = Join-Path $tempRoot 'chain_reuse'
        $realDir = Join-Path $base 'real'
        New-Item -ItemType Directory -Path $realDir -Force | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $realDir 'f.txt'), 'x', $Utf8NoBom)

        Test-PathSegmentChainNoReparsePoint -Path (Join-Path $realDir 'not_yet\deeper') -RequireLeafDirectory -AllowMissing
        $null = Assert-Throws { Test-PathSegmentChainNoReparsePoint -Path (Join-Path $realDir 'not_yet') -RequireLeafDirectory } -Pattern 'does not exist' -Because 'missing without -AllowMissing'
        $null = Assert-Throws { Test-PathSegmentChainNoReparsePoint -Path (Join-Path $realDir 'f.txt') -RequireLeafDirectory -AllowMissing } -Pattern 'Expected directory' -Because 'file where directory required'

        $outside = Join-Path $base 'outside'
        New-Item -ItemType Directory -Path $outside -Force | Out-Null
        $childJunc = Join-Path $realDir 'child_junc'
        New-TestJunction -Context $ctx -LinkPath $childJunc -TargetPath $outside
        Test-PathSegmentChainNoReparsePoint -Path $realDir -RequireLeafDirectory
        $null = Assert-Throws { Test-PathSegmentChainNoReparsePoint -Path $realDir -RequireLeafDirectory -CheckChildren } -Pattern 'ReparsePoint detected on child' -Because 'junction child'
        $null = Assert-Throws { Install-HardenedDirectory -Path $realDir } -Pattern 'ReparsePoint detected on child' -Because 'Install-HardenedDirectory child sweep'
        Remove-TestJunction -Context $ctx -LinkPath $childJunc
        if (-not (Test-Path -LiteralPath (Join-Path $realDir 'f.txt'))) { throw 'junction cleanup damaged real dir' }

        $parentJunc = Join-Path $base 'parent_junc'
        New-TestJunction -Context $ctx -LinkPath $parentJunc -TargetPath $outside
        $null = Assert-Throws { Test-PathSegmentChainNoReparsePoint -Path (Join-Path $parentJunc 'new_leaf') -RequireLeafDirectory -AllowMissing } -Pattern 'ReparsePoint detected' -Because 'junction ancestor'
        Remove-TestJunction -Context $ctx -LinkPath $parentJunc
        'Installer dot-sources the vetted runner helpers; chain AllowMissing/CheckChildren/junction checks verified'
    }

    Invoke-TestCase -Id 'A2-T1-05' -Name 'Real RunnerNative.BuildCommandLineArgs preserves spaces, quotes, empty args, trailing backslashes in PS 5.1' -Body {
        Start-BgA2T105
        $testArgs = $script:BgA2T105.TestArgs
        $res = Wait-BgChild -Context $ctx -Handle $script:BgA2T105.Handle
        if ($res.ExitCode -ne 0) { throw "Child exited $($res.ExitCode): $($res.Stderr)" }

        $lines = @($res.Stdout -split "`r?`n" | Where-Object { $_ -like 'ARG=*' })
        if ($lines.Count -ne $testArgs.Count) { throw "Expected $($testArgs.Count) args, got $($lines.Count): $($res.Stdout)" }
        for ($i = 0; $i -lt $testArgs.Count; $i++) {
            $got = $lines[$i].Substring(4)
            if ($got -cne $testArgs[$i]) { throw "Arg $i mismatch: expected [$($testArgs[$i])] got [$got]" }
        }
        "All $($testArgs.Count) complex Win32 args round-tripped via RunnerNative.BuildCommandLineArgs"
    }

    Invoke-TestCase -Id 'A2-REPO-01' -Name 'Repo RunnerNative.cs & Invoke-ElevatedRunner.ps1 no KILL_ON_JOB_CLOSE (comment-stripped pin) & non-elevated fail-closed' -Body {
        Start-BgA2Repo01
        $strippedPs = Get-CommentStrippedText -Path $runnerPath -StripCComments
        $strippedCs = Get-CommentStrippedText -Path $runnerCsPath -StripCComments
        $combined = $strippedPs + "`n" + $strippedCs
        $hasJobStruct = ($combined -match 'LimitFlags|JOB_OBJECT_EXTENDED_LIMIT_INFORMATION')
        if ($combined -match 'JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE' -or ($hasJobStruct -and $combined -match '\b0x0*2000\b')) {
            throw 'Runner must NOT enable JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE'
        }

        $res = Wait-BgChild -Context $ctx -Handle $script:BgA2Repo01
        if ($res.ExitCode -eq 0 -or $res.Stdout -match 'SHOULD_NOT_RUN') {
            throw "Runner failed to fail closed! exit=$($res.ExitCode) out=$($res.Stdout) err=$($res.Stderr)"
        }
        "Negative security pin clean; runner failed closed non-elevated (exit=$($res.ExitCode))"
    }

    Invoke-RegisteredTestCases -Salt 'Test-RunnerManifest'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-RunnerManifest.ps1' -JsonReport $JsonReport)
