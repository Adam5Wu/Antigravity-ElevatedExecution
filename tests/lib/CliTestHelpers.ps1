<#
.SYNOPSIS
Shared in-process CLI invocation and synthetic PE fixture helpers for CLI test suites.
#>
Set-StrictMode -Version Latest

$script:CliHelpersDefaultCliPath = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'tools\Invoke-Elevated.ps1'

function New-SyntheticPeFile {
    [CmdletBinding()]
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
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Params,
        [string]$CliPath = $script:CliHelpersDefaultCliPath,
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
        $null = & $CliPath @Params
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
