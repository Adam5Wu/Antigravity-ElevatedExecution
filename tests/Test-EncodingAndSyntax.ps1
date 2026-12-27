<#
.SYNOPSIS
Area 1: repo-wide encoding and syntax compliance (every tracked/untracked-not-ignored text file),
plus negative fixtures proving the validator catches each class of defect.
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

$binaryExtensions = @('.png', '.jpg', '.jpeg', '.gif', '.ico', '.zip', '.dll', '.exe')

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

function Invoke-NodeCommand {
    param(
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [string]$StdIn = $null,
        [int]$TimeoutMs = 30000
    )
    $spec = Resolve-NodeLaunchSpec -NodePath $AgyNodePath
    $invokeParams = @{
        TimeoutMs = $TimeoutMs
    }
    if ($spec.Env.Count -gt 0) {
        $invokeParams.Env = $spec.Env
    }
    if ($null -ne $StdIn) {
        $invokeParams.StdIn = $StdIn
    }
    if ($spec.UseCmd) {
        $invokeParams.FilePath = 'cmd.exe'
        $invokeParams.RawArguments = '/d /c "' + (Join-ArgLine (@($spec.CmdPath) + $Arguments)) + '"'
    } else {
        $invokeParams.FilePath = $spec.FilePath
        $invokeParams.ArgumentList = $Arguments
    }
    return Invoke-Child @invokeParams
}

function Test-FileEncodingAndSyntax {
    <# .ps1/.psm1/.cs => UTF-8 BOM (PS files parse); other text => no BOM + strict UTF-8; .json parses; .mjs/.js node --check. #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$SkipNodeCheck
    )
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $hasBom = Test-HasBom $bytes
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    $isPs = $ext -in @('.ps1', '.psm1', '.psd1')
    $requiresBom = $isPs -or ($ext -eq '.cs')
    if ($requiresBom -and -not $hasBom) { throw "Missing required UTF-8 BOM (EF BB BF): $Path" }
    if (-not $requiresBom -and $hasBom) { throw "Unexpected UTF-8 BOM (EF BB BF) found: $Path" }
    $offset = if ($hasBom) { 3 } else { 0 }
    try { $text = $Utf8Strict.GetString($bytes, $offset, $bytes.Length - $offset) }
    catch { throw "Invalid UTF-8 in ${Path}: $($_.Exception.Message)" }

    if ($isPs) {
        $tokens = $null; $errs = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errs)
        if ($errs -and $errs.Count -gt 0) {
            throw "PS 5.1 syntax error(s) in ${Path}: $(($errs | ForEach-Object { "L$($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ')"
        }
    }
    elseif ($ext -eq '.json') {
        try { $null = $text | ConvertFrom-Json -ErrorAction Stop }
        catch { throw "Invalid JSON in ${Path}: $($_.Exception.Message)" }
    }
    elseif (-not $SkipNodeCheck -and ($ext -in @('.mjs', '.js'))) {
        $r = Invoke-NodeCommand -Arguments @('--check', $Path) -TimeoutMs 30000
        if ($r.ExitCode -ne 0) { throw "Node --check failed for ${Path} (exit $($r.ExitCode)): $($r.Stderr) $($r.Stdout)" }
    }
}

function Get-RepoTextFiles {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $rel = @(& git -C $RepoRoot ls-files --cached --others --exclude-standard 2>$null) }
    finally { $ErrorActionPreference = $prevEap }
    if ($LASTEXITCODE -ne 0 -or $rel.Count -eq 0) { throw "git ls-files failed in $RepoRoot" }
    $rel | Sort-Object -Unique |
        Where-Object {
            ($_ -ne 'shared') -and
            (-not ($_ -like 'shared/*')) -and
            (-not ($_ -like 'shared\*')) -and
            (-not ($_ -like 'dist/*')) -and
            (-not ($_ -like 'dist\*'))
        } |
        ForEach-Object { Join-Path $RepoRoot ($_ -replace '/', '\') } |
        Where-Object { (Test-Path -LiteralPath $_ -PathType Leaf) -and ([System.IO.Path]::GetExtension($_).ToLowerInvariant() -notin $binaryExtensions) }
}

$tempRoot = Join-Path $env:TEMP ('ae-area1-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
try {
Invoke-TestCase -Id 'A1-REPO-01' -Name 'Repo-wide scan (git ls-files): .ps1/.cs BOM + PS 5.1 parse, others no BOM + strict UTF-8, JSON parse, node --check' -Body {
    $files = @(Get-RepoTextFiles)
    $required = @('Register-Plugin.ps1', 'Install-ElevationRunner.ps1', 'runner\Invoke-ElevatedRunner.ps1', 'runner\RunnerNative.cs',
        'sidecars\broker\broker_helper.ps1', 'sidecars\broker\helper\Program.cs', 'tools\Invoke-Elevated.ps1', 'plugin.json',
        'eslint.config.mjs', 'docs\IPC.md', 'docs\ipc-requests.v1.schema.json',
        'sidecars\broker\sidecar.json', 'sidecars\broker\main.mjs', 'sidecars\broker\app.js', 'sidecars\broker\ui\twoClick.js', 'sidecars\broker\index.html', 'tests\TestKit.psm1')
    foreach ($r in $required) {
        if ($files -notcontains (Join-Path $RepoRoot $r)) { throw "Scan did not include required file: $r" }
    }
    $helperCsFiles = @($files | Where-Object { $_ -like (Join-Path $RepoRoot 'sidecars\broker\helper\*.cs') })
    if ($helperCsFiles.Count -lt 9) { throw "Expected all 9 helper/*.cs files in Get-RepoTextFiles, found $($helperCsFiles.Count)" }
    $failures = New-Object 'System.Collections.Generic.List[string]'
    $jsFiles = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $files) {
        try {
            Test-FileEncodingAndSyntax -Path $f -SkipNodeCheck
            $ext = [System.IO.Path]::GetExtension($f).ToLowerInvariant()
            if ($ext -in @('.mjs', '.js')) {
                $jsFiles.Add($f) | Out-Null
            }
        } catch {
            $failures.Add($_.Exception.Message) | Out-Null
        }
    }
    if ($jsFiles.Count -gt 0) {
        $vmCheckJs = "const fs=require('node:fs'),vm=require('node:vm');const files=JSON.parse(fs.readFileSync(0,'utf8').replace(/^\uFEFF/,''));const errs=[];for(const p of files){try{const s=fs.readFileSync(p,'utf8');const low=p.toLowerCase();const isEsm=low.endsWith('.mjs')||/[\\/]sidecars[\\/]broker[\\/]/.test(low);if(isEsm)new vm.SourceTextModule(s,{identifier:p});else new vm.Script(s,{filename:p});}catch(e){errs.push(p+': '+(e&&e.message?e.message:String(e)));}}if(errs.length){process.stderr.write(errs.join('\n')+'\n');process.exit(1);}"
        $filesJson = ConvertTo-Json -InputObject @($jsFiles.ToArray()) -Compress
        $nr = Invoke-NodeCommand -Arguments @('--experimental-vm-modules', '--no-warnings', '-e', $vmCheckJs) -StdIn $filesJson -TimeoutMs 30000
        if ($nr.ExitCode -ne 0) {
            $failures.Add("Batched Node syntax check failed (exit $($nr.ExitCode)): $($nr.Stderr) $($nr.Stdout)") | Out-Null
        }
    }
    if ($failures.Count -gt 0) { throw ($failures -join ' | ') }
    $byExt = ($files | Group-Object { [System.IO.Path]::GetExtension($_).ToLowerInvariant() } | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
    "All $($files.Count) text files compliant ($byExt)"
}

Invoke-TestCase -Id 'A1-REPO-02' -Name 'Repo plugin.json, sidecar.json, and package.json schema contracts' -Body {
    $read = { param($rel) [System.IO.File]::ReadAllText((Join-Path $RepoRoot $rel), $Utf8Strict) | ConvertFrom-Json }
    $plugin = & $read 'plugin.json'
    if ($plugin.name -ne 'elevated-exec') { throw "Unexpected plugin.json name: $($plugin.name)" }
    $sidecar = & $read 'sidecars\broker\sidecar.json'
    if ($sidecar.command -ne 'node') { throw "Unexpected sidecar command: $($sidecar.command)" }
    if ($sidecar.restart_policy -ne 'always') { throw "Unexpected restart_policy: $($sidecar.restart_policy)" }
    if (-not ($sidecar.args -contains 'main.mjs')) { throw 'sidecar.json args must include main.mjs' }
    if (-not $sidecar.has_web_ui) { throw 'sidecar.json has_web_ui must be true' }
    if (@($sidecar.ui_config.views | ForEach-Object { $_.entrypoint }) -notcontains 'SIDECAR_UI_ENTRYPOINT_AUX_PANE') {
        throw 'sidecar.json missing SIDECAR_UI_ENTRYPOINT_AUX_PANE view'
    }
    $pkg = & $read 'sidecars\broker\package.json'
    if ($pkg.type -ne 'module') { throw "package.json type must be 'module', got: $($pkg.type)" }
    if (-not $plugin.PSObject.Properties['version'] -or [string]::IsNullOrWhiteSpace($plugin.version)) {
        throw 'plugin.json missing non-empty version'
    }
    if (-not $pkg.PSObject.Properties['version'] -or [string]::IsNullOrWhiteSpace($pkg.version)) {
        throw 'package.json missing non-empty version'
    }
    if ($pkg.version -cne $plugin.version) {
        throw "package.json version ($($pkg.version)) does not match plugin.json version ($($plugin.version))"
    }
    if (-not $plugin.PSObject.Properties['repository'] -or [string]$plugin.repository -notmatch '^https://github\.com/Adam5Wu/Antigravity-ElevatedExecution') {
        throw "plugin.json missing valid repository URL: $($plugin.repository)"
    }
    'Verified plugin.json, sidecar.json, and package.json schemas'
}

    Invoke-TestCase -Id 'A1-T2-01' -Name 'Validator rejects missing/unwanted BOM, PS/JSON/ESM syntax errors, and invalid UTF-8' -Body {
        $fixtures = @(
            @{ Name = 'nobom.ps1'; Bom = $false; Text = "Write-Output 'ok'`r`n"; Expect = 'Missing required UTF-8 BOM' },
            @{ Name = 'nobom.cs'; Bom = $false; Text = "public class C {}`r`n"; Expect = 'Missing required UTF-8 BOM' },
            @{ Name = 'broken.ps1'; Bom = $true; Text = "function broken { if (`$true) { 'x'`r`n"; Expect = 'syntax error' },
            @{ Name = 'bom.json'; Bom = $true; Text = '{"ok":true}'; Expect = 'Unexpected UTF-8 BOM' },
            @{ Name = 'bom.mjs'; Bom = $true; Text = 'export const ok = true;'; Expect = 'Unexpected UTF-8 BOM' },
            @{ Name = 'comma.json'; Bom = $false; Text = '{"a":1,}'; Expect = 'Invalid JSON' },
            @{ Name = 'broken.mjs'; Bom = $false; Text = "export const x = ;`n"; Expect = 'Node --check failed' },
            @{ Name = 'cp936.md'; Bytes = [byte[]](0xD6, 0xD0, 0xCE, 0xC4); Expect = 'Invalid UTF-8' },
            @{ Name = 'utf16.css'; Bytes = [byte[]](0xFF, 0xFE, 0x41, 0x00); Expect = 'Invalid UTF-8' }
        )
        foreach ($fx in $fixtures) {
            $fp = Join-Path $tempRoot $fx.Name
            if ($fx.ContainsKey('Bytes')) { [System.IO.File]::WriteAllBytes($fp, $fx.Bytes) }
            else { [System.IO.File]::WriteAllText($fp, $fx.Text, (New-Object System.Text.UTF8Encoding($fx.Bom))) }
            $null = Assert-Throws { Test-FileEncodingAndSyntax -Path $fp } -Pattern $fx.Expect -Because $fx.Name
        }
        "Rejected all $($fixtures.Count) defective fixtures with the expected reason"
    }

    Invoke-TestCase -Id 'A1-T2-02' -Name 'BOM-less UTF-8 .ps1 with zh-CN literals mis-parses under PS 5.1 (ACP 936), BOM copy parses' -Body {
        if ([System.Text.Encoding]::Default.CodePage -ne 936) { Skip-TestCase 'ACP is not 936' }
        $src = "# — → 状态`r`nWrite-Output '状态/系统/目录/未知/小'`r`n"
        $results = foreach ($bom in $false, $true) {
            $fp = Join-Path $tempRoot ("zh_bom_$bom.ps1")
            [System.IO.File]::WriteAllText($fp, $src, (New-Object System.Text.UTF8Encoding($bom)))
            $tokens = $null; $errs = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile($fp, [ref]$tokens, [ref]$errs)
            @($errs).Count
        }
        if ($results[0] -eq 0) { throw 'Expected PS 5.1 to fail parsing BOM-less UTF-8 zh-CN under ACP 936' }
        if ($results[1] -ne 0) { throw 'BOM copy should parse cleanly' }
        "BOM-less copy: $($results[0]) parse error(s); BOM copy: clean"
    }

    Invoke-RegisteredTestCases -Salt 'Test-EncodingAndSyntax'
}
finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

exit (Complete-TestModule -Module 'Test-EncodingAndSyntax.ps1' -JsonReport $JsonReport)
