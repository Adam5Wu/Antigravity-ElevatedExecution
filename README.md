# Antigravity-ElevatedExecution (`elevated-exec`)

Desktop- and RDP-accessible **two-click UAC elevation** for **Google Antigravity** on Windows, built as a native Antigravity Sidecar plugin paired with an immutable High-IL PowerShell 5.1 runner (`C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1`).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/modal-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/modal-light.png">
    <img alt="Click-1 Elevation Request Modal Dialog (Windows System Theme)" src="assets/modal-dark.png" width="640">
  </picture>
  <br>
  <em>Click-1 Confirmation Dialog (SYSTEM_AWARE DPI-aware, synced with Windows Light / Dark / High Contrast themes)</em>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/panel-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/panel-light.png">
    <img alt="Elevated Execution Auxiliary Side Pane in Google Antigravity" src="assets/panel-dark.png" width="540">
  </picture>
  <br>
  <em>Elevated Execution Auxiliary Side Pane (active request inspector, FIFO queue, and Live/Archived audit history)</em>
</p>

## Overview

In Google Antigravity on Windows, agent shell commands run on ephemeral hidden desktops (`WinSta0\exebox-*`), where launching UAC prompts directly renders `consent.exe` invisibly and hangs. Antigravity sidecars run on the user's interactive desktop (`WinSta0\Default`), allowing `elevated-exec` to bridge requests without weakening OS security boundaries:

1. **Validating CLI and Peer Plugins**: Clients validate local targets and post authenticated protocol-2 requests over loopback HTTP/SSE (`POST /ipc/requests`, see [docs/IPC.md](docs/IPC.md)).
2. **Medium-IL Sidecar Broker**: Runs on `WinSta0\Default`, enforces a 1-by-1 FIFO queue, runs desktop and ACL pre-flight checks via `AgentElevation.Helper.<sha16>.exe` (or `broker_helper.ps1` fallback), verifies target paths and Authenticode publishers on-disk, synthesizes FilePath wrappers inside the broker, shows themed Click-1 informed consent dialogs, launches `ShellExecuteExW("runas")`, and hosts the output-only Named Pipe.
3. **High-IL Runner**: Installed once by an Administrator into `C:\Program Files\AgentElevation\` with a precompiled RunnerNative assembly and protocol-2 manifest. Authenticates the broker over the Named Pipe, verifies frozen manifest SHA-256 bytes, locks system environment paths, and streams child output from a Win32 Job Object.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SECURITY.md](docs/SECURITY.md), and [docs/IPC.md](docs/IPC.md) for detailed design and contract specifications.

## Quick Start / Install

**Prerequisites**: Windows 10/11 with Windows PowerShell 5.1, Google Antigravity, and one-time Administrator UAC.

### Option A: Release Zip (Recommended)

Download and extract the `elevated-exec-vX.Y.Z.zip` archive from GitHub Releases (self-contained with runtime shared helpers; no Git or submodules required), then register the plugin non-elevated and deploy the runner once as Administrator:

```powershell
# 1. Register plugin (non-elevated PowerShell)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Register-Plugin.ps1

# 2. Deploy High-IL runner and helper executable (Administrator PowerShell)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-ElevationRunner.ps1
```

### Option B: Git Clone (With Shared Submodule)

Clone recursively so the `shared` submodule (`Antigravity-PluginCommon`) is populated, then run registration (pass `-LinkSource` during worktree development to point `sidecar.json` at your checkout) and runner installation:

```powershell
git clone --recurse-submodules https://github.com/Adam5Wu/Antigravity-ElevatedExecution.git
cd Antigravity-ElevatedExecution
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Register-Plugin.ps1
# Run once in an Administrator PowerShell:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-ElevationRunner.ps1
```

> **Upgrading from v1.x to v2.0.0**: Runner protocol 2 stays unchanged, so existing `v1.1.0`/`v1.2.0` runner installs continue working immediately after `Register-Plugin.ps1`. Re-run `Install-ElevationRunner.ps1` as Administrator if upgrading from `v1.0.0` or updating `C:\Program Files\AgentElevation\`.

## Usage

Open the **Auxiliary Side Pane** from the sidecar panel menu or `[Elevated Execution](sidecar://elevated-exec/broker/)` in chat to inspect the reason banner, caller plugin attribution, Authenticode status, manifest SHA-256, script preview, live stdout/stderr output, and gzip audit archives.

Invoke the validating CLI directly (or call `POST /ipc/requests` per [docs/IPC.md](docs/IPC.md)):

```powershell
# Inline PowerShell (-ScriptBlock default; propagate child exit codes explicitly)
& "<plugin-root>\tools\Invoke-Elevated.ps1" `
    -ScriptBlock { sc.exe query Appinfo; exit $LASTEXITCODE } -Reason "Inspect Appinfo service"

# Self-contained .ps1 file (UTF-8/UTF-16; -Encoding oem is rejected on -ScriptFile)
& "<plugin-root>\tools\Invoke-Elevated.ps1" `
    -ScriptFile "C:\Path\To\Configure-Driver.ps1" -ArgumentList @("-DriverName", "Example") -Reason "Configure driver"

# Allowlisted executable (.exe, .com, .msc, .cpl, .msi; broker synthesizes wrapper)
& "<plugin-root>\tools\Invoke-Elevated.ps1" `
    -FilePath "whoami.exe" -ArgumentList @("/groups") -Reason "Verify High-IL token groups"
```

Here `<plugin-root>` defaults to `$HOME\.gemini\config\plugins\elevated-exec`. Accepted CLI runs emit `ELEVATION_PENDING: <requestId>` and finish with `[elevated-exec] OUTCOME=<OUTCOME> EXIT=<int32>`:

| Exit Code | Outcome | Meaning |
| :--- | :--- | :--- |
| 0 or child Int32 | COMPLETED | Script or executable finished with its exact Int32 exit code. |
| 1201 | CANCELLED | Request cancelled prior to execution (QUEUED, AWAITING_CLICK1, AWAITING_UAC). |
| 1202 | SESSION_NOT_INTERACTIVE | Session locked, disconnected, non-interactive desktop, or Secure Desktop active. |
| 1203 | SIDECAR_UNAVAILABLE | Broker stopped, runtime metadata missing/stale, pre-flight timeout, or SSE drop. |
| 1204 | RUNNER_INVALID / RUNNER_PRECONNECT_EXIT | Runner missing/outdated, ACL or reparse failure, or pre-connect exit. |
| 1205 | SHA256_MISMATCH | Frozen manifest SHA-256 verification failed inside the High-IL runner. |
| 1206 | INVALID_ARGS | Invalid arguments, disallowed target, reparse path, or invalid UTF-8 script. |
| 1207 | KILLED | Running job terminated via Side Panel **Kill Process Tree**. |
| 1223 | DENIED_CLICK1 / DENIED_UAC | User denied Click-1 confirmation or Windows UAC. |
| 1460 | TIMEOUT_CLICK1 | Click-1 approval countdown expired. |

## Configuration / Env Vars

Settings (`click1TimeoutSeconds` default 300 s, `reminderIntervalSeconds` default 300 s; 0 disables either timer) are editable in the Side Pane and stored in `config.json` inside the broker data directory.

Runtime environment variables:

- `ANTIGRAVITY_EXECUTABLE_DATA_DIR`: Checked first by the broker and `Invoke-Elevated.ps1` when set; points directly to the broker's data directory (`<ANTIGRAVITY_EXECUTABLE_DATA_DIR>\runtime.json`). Peer plugins must not use their own executable data directory override when locating the elevated-exec broker.
- `ANTIGRAVITY_APP_DATA_DIR`: Fallback Antigravity root data directory (`$HOME\.gemini\antigravity` when unset). Broker state (`runtime.json`, `audit.jsonl`, `archives/`, `staged/`, `bin/`) lives under `<appDataDir>\sidecar_data\elevated-exec\broker\data\`, and peer plugins resolve the broker from this path.
- `ELEVATED_EXEC_SYNCED_AT`: Timestamp stamped by `Register-Plugin.ps1` in `sidecar.json`.

## Testing

Run the non-elevated programmatic verification suite (focused sub-suites executed in parallel across a persistent PowerShell worker pool via the shared test runner with conditional C# DLL/EXE cache warmup, RAM scratch isolation, and an isolated SLA check):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-ProgrammaticChecks.ps1
```

Supported runner options:

- `-Only <pattern[,pattern]>`: Filter to matching sub-suite names (for example `-Only Test-BrokerUi,Test-EncodingAndSyntax` or `-Only BrowserUi`).
- `-MaxWorkers <int>`: Override worker-pool concurrency (`0` auto-detects CPU and SMT topology; overridable via `AGY_TEST_MAX_WORKERS`).
- `-Order <shuffle|reverse|canonical>`: Control sub-suite and test-case execution order (`shuffle` by default; routine runs execute in parallel across the persistent worker pool).
- `-OrderSeed <int>`: Replay an exact positive Int32 shuffle permutation reported by `[ORDER]`.
- `-Sequential` (alias `-Serial`): Reserved strictly for failure triage and reproduction, forcing selected sub-suites to run one at a time.
- `-NoRamTemp`: Disable CRB RAMDisk scratch redirection and keep temporary test files under standard `%TEMP%`.
- `-JsonReport <path>`: Write aggregated machine-readable results, order replay metadata, and timing summaries.
- `-QuietPass`: Suppress stdout/stderr details for passing sub-suites and print compact pass status.
- `-CiOnly`: Reserved for GitHub Actions CI (`windows-latest`) headless mode; local runs should omit it to execute the full suite including interactive desktop probes.
- `-AgyNodePath <path>`: Override Node.js executable path (auto-resolves Antigravity Node or system node by default).
- `-NoIsolateSla`: Run SLA checks inline with parallel suites rather than in a clean post-parallel pass.
- `-RepoRoot <path>`: Target repository directory (defaults to parent of `tests/`).

The `BrowserUi` end-to-end suite (`tests/Test-BrowserUi.mjs`) launches headless Chromium/Edge (overridable via `ANTIGRAVITY_TEST_BROWSER`) against a live broker and fails if any console error, page error, or unexpected HTTP status occurs.

## Troubleshooting

- **Always end scripts with `exit $LASTEXITCODE`**: Under `powershell.exe -File`, failing native executables do not propagate exit codes automatically.
- **Interactive console prompts**: `Read-Host` and `-Confirm` write to `CONOUT$`; restore the minimized taskbar PowerShell window to reply.
- **Native UTF-8 output capture**: Assigning UTF-8 EXE output directly to a PowerShell 5.1 variable decodes using the active Windows OEM code page (such as CP936); stream directly to stdout when preserving UTF-8.
- **Exit 1202 (session not interactive)**: Unlock the console or RDP session on `WinSta0\Default` and dismiss any Secure Desktop dialog.
- **Exit 1203 (sidecar unavailable / timeout)**: Confirm `elevated-exec` is enabled in Antigravity (or re-run `Register-Plugin.ps1`) and ensure no stale helper processes are wedged.
- **Exit 1204 (runner invalid)**: Re-run `Install-ElevationRunner.ps1` as Administrator or inspect admin-only `C:\ProgramData\AgentElevation\tmp\last-error.log`.

## Uninstall

1. Remove the registered plugin directory (`$HOME\.gemini\config\plugins\elevated-exec`) and optionally its data directory under `%ANTIGRAVITY_APP_DATA_DIR%\sidecar_data\elevated-exec` (or `$HOME\.gemini\antigravity\sidecar_data\elevated-exec`).
2. From an Administrator PowerShell prompt, remove `C:\Program Files\AgentElevation` and `C:\ProgramData\AgentElevation`.

## License

Licensed under the terms in [LICENSE](LICENSE).
