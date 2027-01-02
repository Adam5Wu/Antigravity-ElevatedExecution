# Antigravity Elevated Execution (`elevated-exec`)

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
2. **Medium-IL Sidecar Broker**: Runs on `WinSta0\Default`, enforces a strict one-by-one FIFO queue, runs desktop and permission pre-flight checks, verifies target paths and Authenticode publishers on disk, builds FilePath wrappers inside the broker, shows themed Click-1 informed consent dialogs, launches Windows UAC, and hosts the output-only Named Pipe.
3. **High-IL Runner**: Installed once by an Administrator into `C:\Program Files\AgentElevation\` with protocol-2 enforcement. Authenticates the broker over the Named Pipe, verifies frozen manifest SHA-256 bytes, locks system environment paths, and streams child output cleanly.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SECURITY.md](docs/SECURITY.md), and [docs/IPC.md](docs/IPC.md) for detailed design and contract specifications.

## Quick Start / Install

**Prerequisites**: Windows 10/11 with Windows PowerShell 5.1, Google Antigravity, and one-time Administrator UAC.

Download and extract the `elevated-exec-vX.Y.Z.zip` archive from GitHub Releases (self-contained with runtime shared helpers and screenshots; no Git or submodules required), optionally verify its SHA-256 digest against `SHA256SUMS.txt` (`Get-FileHash`), then register the plugin non-elevated and deploy the runner as Administrator:

```powershell
# Optional: verify release zip digest against SHA256SUMS.txt
Get-FileHash .\elevated-exec-vX.Y.Z.zip -Algorithm SHA256

# 1. Register plugin (non-elevated PowerShell)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Register-Plugin.ps1

# 2. Deploy High-IL runner and helper executable (Administrator PowerShell)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-ElevationRunner.ps1
```

For source checkouts, `-LinkSource` development registration, and automated verification, see `DEVELOPMENT.md` in the [source repository](https://github.com/Adam5Wu/Antigravity-ElevatedExecution/blob/main/DEVELOPMENT.md).

> **Upgrading from an earlier `git clone` install**: Because `Register-Plugin.ps1` preserves `.git` directories, delete any legacy git checkout at `$HOME\.gemini\config\plugins\elevated-exec` first, then extract the release zip and run `Register-Plugin.ps1` and `Install-ElevationRunner.ps1`.

> **Upgrading from v1.x to v2.0.0**: Broker IPC now requires `protocolVersion: 2` (`1` fails pre-flight with exit 1203; update peer plugins and CLI callers alongside `Register-Plugin.ps1`). Re-run `Install-ElevationRunner.ps1` **from the unpacked release zip** as Administrator on every upgrade so `C:\Program Files\AgentElevation\` receives the hash-matched `AgentElevation.Helper.<sha16>.exe` fast-path binary (avoiding slow PowerShell fallback near the 8 s pre-flight limit) and the latest High-IL runner fixes.

## Usage

Open the **Auxiliary Side Pane** from the sidecar panel menu or `sidecar://elevated-exec/broker/` in chat to inspect the reason banner, caller plugin attribution, Authenticode status, manifest SHA-256, script preview, live stdout/stderr output, and gzip audit archives.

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
| 1203 | SIDECAR_UNAVAILABLE | Broker stopped, runtime metadata missing/stale, `protocolVersion` mismatch, pre-flight timeout, or SSE drop. |
| 1204 | RUNNER_INVALID / RUNNER_PRECONNECT_EXIT | Runner missing/outdated, ACL or reparse failure, or pre-connect exit. |
| 1205 | SHA256_MISMATCH | Frozen manifest SHA-256 verification failed inside the High-IL runner. |
| 1206 | INVALID_ARGS | Invalid arguments, disallowed target, reparse path, or invalid UTF-8 script. |
| 1207 | KILLED | Running job terminated via Side Panel **Kill Process Tree**. |
| 1223 | DENIED_CLICK1 / DENIED_UAC | User denied Click-1 confirmation or Windows UAC. |
| 1460 | TIMEOUT_CLICK1 | Click-1 approval countdown expired. |

## Configuration / Env Vars

Settings (`click1TimeoutSeconds` default 300 s, `reminderIntervalSeconds` default 300 s; 0 disables either timer) are editable in the Side Pane and stored in `config.json` inside the broker data directory.

Runtime environment variables:

- `ANTIGRAVITY_EXECUTABLE_DATA_DIR`: Checked first by the broker and `Invoke-Elevated.ps1` when set, unless it points to another plugin's `sidecar_data` folder; when honored, points directly to the broker's data directory (`<ANTIGRAVITY_EXECUTABLE_DATA_DIR>\runtime.json`). Peer plugins must not use their own executable data directory override when locating the elevated-exec broker.
- `ANTIGRAVITY_APP_DATA_DIR`: Fallback Antigravity root data directory (`$HOME\.gemini\antigravity` when unset). Broker state (`runtime.json`, `audit.jsonl`, `archives/`, `staged/`, `bin/`) lives under `<appDataDir>\sidecar_data\elevated-exec\broker\data\`, and peer plugins resolve the broker from this path.

## Troubleshooting

- **Always end scripts with `exit $LASTEXITCODE`**: Under `powershell.exe -File`, failing native executables do not propagate exit codes automatically.
- **Interactive console prompts**: `Read-Host` and `-Confirm` write to `CONOUT$`; restore the minimized taskbar PowerShell window to reply.
- **Native UTF-8 output capture**: Assigning UTF-8 EXE output directly to a PowerShell 5.1 variable decodes using the active Windows OEM code page (such as CP936); stream directly to stdout when preserving UTF-8.
- **Exit 1202 (session not interactive)**: Unlock the console or RDP session on `WinSta0\Default` and dismiss any Secure Desktop dialog.
- **Exit 1203 (sidecar unavailable / timeout)**: Confirm `elevated-exec` is enabled in Antigravity (or re-run `Register-Plugin.ps1`) and ensure no stale helper processes are wedged.
- **Exit 1204 (runner invalid)**: Re-run `Install-ElevationRunner.ps1` from the unpacked release zip as Administrator or inspect admin-only `C:\ProgramData\AgentElevation\tmp\last-error.log`.

## Uninstall

1. Remove the registered plugin directory (`$HOME\.gemini\config\plugins\elevated-exec`) and optionally its data directory under `%ANTIGRAVITY_APP_DATA_DIR%\sidecar_data\elevated-exec` (or `$HOME\.gemini\antigravity\sidecar_data\elevated-exec`).
2. From an Administrator PowerShell prompt, remove `C:\Program Files\AgentElevation` and `C:\ProgramData\AgentElevation`.

## License

Licensed under the terms in [LICENSE](LICENSE).
