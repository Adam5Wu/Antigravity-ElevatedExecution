<#
.SYNOPSIS
Area 1: repo-wide encoding and syntax compliance (every tracked/untracked-not-ignored text file),
plus negative fixtures proving the validator catches each class of defect.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = '',
    [string]$JsonReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force
. (Join-Path $RepoRoot 'shared\test\TestCliResolvers.ps1')
if ([string]::IsNullOrWhiteSpace($AgyNodePath) -or -not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
    $resolvedNode = Resolve-AgyNodeCommand -AllowSystemNodeFallback -Optional
    if (-not [string]::IsNullOrWhiteSpace($resolvedNode)) { $AgyNodePath = $resolvedNode }
}

$binaryExtensions = @('.png', '.jpg', '.jpeg', '.gif', '.ico', '.zip', '.dll', '.exe')
$docsGate = Join-Path $RepoRoot 'shared\test\Invoke-RepoEncodingAndDocsCheck.ps1'
$docsGateEnv = if (-not [string]::IsNullOrWhiteSpace($AgyNodePath)) { @{ AGY_NODE_PATH = $AgyNodePath } } else { @{} }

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
Invoke-TestCase -Id 'A1-REPO-01' -Name 'Repo-wide encoding, syntax, manifest parity, and DOCS_STYLE compliance via shared Invoke-RepoEncodingAndDocsCheck' -Body {
    $files = @(Get-RepoTextFiles)
    $required = @('Register-Plugin.ps1', 'Install-ElevationRunner.ps1', 'runner\Invoke-ElevatedRunner.ps1', 'runner\RunnerNative.cs',
        'sidecars\broker\broker_helper.ps1', 'sidecars\broker\helper\Program.cs', 'tools\Invoke-Elevated.ps1', 'plugin.json',
        'eslint.config.mjs', 'docs\IPC.md', 'docs\ipc-requests.v2.schema.json',
        'sidecars\broker\sidecar.json', 'sidecars\broker\main.mjs', 'sidecars\broker\app.js', 'sidecars\broker\ui\activeJob.js', 'sidecars\broker\index.html', 'tests\TestKit.psm1')
    foreach ($r in $required) {
        if ($files -notcontains (Join-Path $RepoRoot $r)) { throw "Scan did not include required file: $r" }
    }
    $helperCsFiles = @($files | Where-Object { $_ -like (Join-Path $RepoRoot 'sidecars\broker\helper\*.cs') })
    if ($helperCsFiles.Count -lt 9) { throw "Expected all 9 helper/*.cs files in Get-RepoTextFiles, found $($helperCsFiles.Count)" }

    if (-not [System.IO.File]::Exists($docsGate)) {
        throw "Required shared Invoke-RepoEncodingAndDocsCheck.ps1 not found: $docsGate"
    }
    $gateRes = Invoke-Child -PsFile $docsGate -PsArgs @(
        '-RepoRoot', $RepoRoot,
        '-ExpectedPluginId', 'elevated-exec',
        '-ExtraBomExtensions', '.cs',
        '-RequirePluginManifest',
        '-RequireReadmeSkeleton'
    ) -Env $docsGateEnv -TimeoutMs 30000
    if ($gateRes.ExitCode -ne 0) {
        throw "Invoke-RepoEncodingAndDocsCheck failed (exit=$($gateRes.ExitCode)): $($gateRes.Stdout) $($gateRes.Stderr)"
    }
    $byExt = ($files | Group-Object { [System.IO.Path]::GetExtension($_).ToLowerInvariant() } | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
    "All $($files.Count) text files + docs compliant via Invoke-RepoEncodingAndDocsCheck ($byExt)"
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

    Invoke-TestCase -Id 'A1-T2-01' -Name 'Shared Invoke-RepoEncodingAndDocsCheck rejects missing/unwanted BOM, PS/JSON/ESM syntax errors, invalid UTF-8, and forbidden doc tokens' -Body {
        if (-not [System.IO.File]::Exists($docsGate)) {
            throw "Required shared Invoke-RepoEncodingAndDocsCheck.ps1 not found: $docsGate"
        }
        $badDir = Join-Path $tempRoot 'neg_fixtures'
        New-Item -ItemType Directory -Path $badDir -Force | Out-Null
        $forbiddenToken = 'FORBIDDEN_DOC_TOKEN_XYZ'
        $fixtures = @(
            @{ Name = 'nobom.ps1'; Bom = $false; Text = "Write-Output 'ok'`r`n"; Expect = 'nobom\.ps1: expected UTF-8 BOM' },
            @{ Name = 'nobom.cs'; Bom = $false; Text = "public class C {}`r`n"; Expect = 'nobom\.cs: expected UTF-8 BOM' },
            @{ Name = 'broken.ps1'; Bom = $true; Text = "function broken { if (`$true) { 'x'`r`n"; Expect = 'broken\.ps1:1:' },
            @{ Name = 'bom.json'; Bom = $true; Text = '{"ok":true}'; Expect = 'bom\.json: unexpected UTF-8 BOM' },
            @{ Name = 'bom.mjs'; Bom = $true; Text = 'export const ok = true;'; Expect = 'bom\.mjs: unexpected UTF-8 BOM' },
            @{ Name = 'comma.json'; Bom = $false; Text = '{"a":1,}'; Expect = 'comma\.json:' },
            @{ Name = 'broken.mjs'; Bom = $false; Text = "export const x = ;`n"; Expect = 'node --check failed for .*broken\.mjs' },
            @{ Name = 'cp936.md'; Bytes = [byte[]](0xD6, 0xD0, 0xCE, 0xC4); Expect = 'cp936\.md:' },
            @{ Name = 'utf16.css'; Bytes = [byte[]](0xFF, 0xFE, 0x41, 0x00); Expect = 'utf16\.css:' },
            @{ Name = 'forbidden.md'; Bom = $false; Text = "# Doc`n`nContains $forbiddenToken here.`n"; Expect = "forbidden\.md: contains forbidden token '$forbiddenToken'" }
        )
        foreach ($fx in $fixtures) {
            $fp = Join-Path $badDir $fx.Name
            if ($fx.ContainsKey('Bytes')) { [System.IO.File]::WriteAllBytes($fp, $fx.Bytes) }
            else { [System.IO.File]::WriteAllText($fp, $fx.Text, (New-Object System.Text.UTF8Encoding($fx.Bom))) }
        }
        $negRes = Invoke-Child -PsFile $docsGate -PsArgs @(
            '-RepoRoot', $badDir,
            '-ExtraBomExtensions', '.cs',
            '-ExtraForbiddenDocTokens', $forbiddenToken,
            '-SkipPythonCheck'
        ) -Env $docsGateEnv -TimeoutMs 30000
        if ($negRes.ExitCode -eq 0) {
            throw "Expected Invoke-RepoEncodingAndDocsCheck to fail on defective fixtures, but exit code was 0. Output: $($negRes.Stdout)"
        }
        $combined = "$($negRes.Stdout)`n$($negRes.Stderr)"
        foreach ($fx in $fixtures) {
            if ($combined -notmatch $fx.Expect) {
                throw "Expected failure pattern /$($fx.Expect)/ for $($fx.Name) not found in output:`n$combined"
            }
        }
        "Rejected all $($fixtures.Count) defective fixtures via Invoke-RepoEncodingAndDocsCheck"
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
