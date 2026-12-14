# Antigravity-ElevatedExecution (`elevated-exec`)

Desktop- and RDP-accessible **two-click UAC elevation** for **Google Antigravity** on Windows, built as a native Antigravity Sidecar plugin (`elevated-exec`) paired with an immutable High-IL PowerShell 5.1 runner (`C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1`).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/modal-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/modal-light.png">
    <img alt="Click-1 Elevation Request Modal Dialog (Windows System Theme)" src="assets/modal-dark.png" width="640">
  </picture>
  <br>
  <em>Click-1 Confirmation Dialog (PerMonitorV2 DPI-aware, synced with Windows Light / Dark / High Contrast themes)</em>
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

## Why This Exists

In Google Antigravity on Windows, `run_command` executes on ephemeral hidden Win32 desktops (`WinSta0\exebox-*`), where direct `Start-Process -Verb RunAs` renders `consent.exe` invisibly and hangs. Antigravity sidecars run directly on **`WinSta0\Default`**. **`elevated-exec`** bridges the two without weakening Windows OS boundaries (`PromptOnSecureDesktop` and `fDenyTSConnections` stay untouched):

1. **Validating CLI Client ([`tools/Invoke-Elevated.ps1`](tools/Invoke-Elevated.ps1))**: Invoked via `$HOME\.gemini\config\plugins\elevated-exec\tools\Invoke-Elevated.ps1`. Validates local-only paths, PE subsystems, and safe `-FilePath` wrappers, then posts requests over loopback HTTP/SSE (`POST /ipc/requests`).
2. **Medium-IL Sidecar Broker ([`sidecars/broker/`](sidecars/broker/))**: Node.js ESM `SidecarApp` (12 ESM modules) + `broker_helper.ps1` / `BrokerHelper.cs` (boot-warmed cached DLL) on `WinSta0\Default`. Enforces a 1-by-1 FIFO queue, runs the C# desktop/ACL pre-flight gate, displays themed Click-1 and Queue Reminder modals, launches `ShellExecuteExW("runas")`, and hosts the hardened output-only Named Pipe.
3. **High-IL Runner ([`runner/Invoke-ElevatedRunner.ps1`](runner/Invoke-ElevatedRunner.ps1) + [`runner/RunnerNative.cs`](runner/RunnerNative.cs))**: Deployed once by an Administrator into `C:\Program Files\AgentElevation\` with a precompiled `AgentElevation.Runner.<sha16>.dll` and `runner.json` (`protocol: 2`). Authenticates the broker over the Named Pipe, verifies `ManifestSha256` in a single read, locks `PATH`/`PATHEXT`/`PSModulePath`/`TEMP`, and streams output from a Win32 Job Object.

## Architecture

```mermaid
flowchart LR
    subgraph Exebox["run_command (WinSta0\exebox-*)"]
        CLI["Invoke-Elevated.ps1\n(Validating CLI Client)"]
    end
    subgraph DefaultMed["Antigravity Sidecar (WinSta0\Default — Medium IL)"]
        SC["elevated-exec/broker\n(12 ESM Modules + FIFO Queue + .jsonl.gz Audit)"]
        UI["Auxiliary Side Pane\n(Queue, Script, Live Output, Kill, Audit)"]
        Helper["broker_helper.ps1 + BrokerHelper.cs\n(Cached DLL, Pre-Flight, Modals, STA UAC, Pipe)"]
    end
    subgraph HighIL["UAC Boundary (WinSta0\Default — High IL)"]
        UAC["Appinfo / consent.exe\n(Click 2 — Windows UAC)"]
        Runner["C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1\n(Precompiled RunnerNative DLL, protocol v2, Job Object)"]
    end
    CLI -- "Loopback HTTP + SSE\nPOST /ipc/requests (15 s keepalive)" --> SC
    UI <-- "Incremental Long-Poll\nPOST /api/stream (outputCursor / auditSeq)" --> SC
    SC -- "Spawns per FIFO turn" --> Helper
    Helper -- "Proceed -> STA ShellExecuteExW" --> UAC
    UAC -- "ManifestFile + ManifestSha256" --> Runner
    Runner -- "Output-Only Named Pipe\n(PID/StartTime Verified, UTF-8 + 500 ms Heartbeat)" --> Helper
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for module/transport/caching internals and [`docs/SECURITY.md`](docs/SECURITY.md) for the full security model.

## Installation & Upgrade

**Prerequisites**: Windows 10/11 with Windows PowerShell 5.1, Google Antigravity, and one-time Administrator UAC.

1. **Register the plugin (non-elevated)** — copies the bundle (`tools\Invoke-Elevated.ps1`, `skills\elevated-execution\SKILL.md`, `docs\*.md`, and broker files) to `$HOME\.gemini\config\plugins\elevated-exec\`, prunes stale files, and stamps `sidecar.json` (pass `-LinkSource` during worktree dev):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Register-Plugin.ps1
   ```
2. **Install or upgrade the High-IL runner (Administrator PowerShell)** — hardens `C:\Program Files\AgentElevation\` and `C:\ProgramData\AgentElevation\tmp\`, deploys `Invoke-ElevatedRunner.ps1` + `RunnerNative.cs`, precompiles the hash-matched DLL, writes `runner.json` (`protocol: 2`), and verifies raw-SID ACLs (optional `-StaleConsentPid <pid>`):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-ElevationRunner.ps1
   ```

> **Upgrading from v1.0.0**: Mixed runner/broker versions are not supported (`runner.json` protocol v2 is required). Re-run `Install-ElevationRunner.ps1` as Administrator when upgrading; if upgrading through an active v1.0.0 sidecar, install the new runner **before** registering v1.1.0.

## Quick Usage

Open the **Auxiliary Side Pane** from the `+` menu (**Elevated Execution**) or click `[Elevated Execution](sidecar://elevated-exec/broker/)` in chat:
- **Active Job & FIFO Queue**: Inspect `-Reason`, attribution, Authenticode publisher, `ManifestSha256`, script preview, and `Approve → UAC` / `Deny` / `Cancel` / 2-click `1.5 s` **`Kill Process Tree`**.
- **Live Output**: Streaming UTF-8 stdout/stderr (`512 KiB` ring buffer) with bounded DOM and `Follow` toggle.
- **Audit History (`Live` | `Archived`)**: Recent runs with 2-click `1.5 s` **`Archive`**, automatic rotation (`200` lines or `5 MiB`) into `DATA_DIR\archives\audit-*.jsonl.gz`, and **`Open Folder`**.
- **Settings**: `click1TimeoutSeconds` (default `300 s`, `0` = off) and `reminderIntervalSeconds` (default `300 s`, `0` = off).

**Client CLI** (see [`skills/elevated-execution/SKILL.md`](skills/elevated-execution/SKILL.md) for all parameters, path/encoding rules, and `run_command` usage):

```powershell
# Inline PowerShell (-ScriptBlock default; always propagate native exit code)
& "$HOME\.gemini\config\plugins\elevated-exec\tools\Invoke-Elevated.ps1" `
    -ScriptBlock { sc.exe query Appinfo; exit $LASTEXITCODE } -Reason "Inspect Appinfo service"

# Self-contained .ps1 script or allowlisted native executable (.exe/.com/.msc/.cpl/.msi)
& "$HOME\.gemini\config\plugins\elevated-exec\tools\Invoke-Elevated.ps1" `
    -ScriptFile "C:\Path\To\Configure-Driver.ps1" -ArgumentList @("-DriverName", "Example") -Reason "Configure driver"
& "$HOME\.gemini\config\plugins\elevated-exec\tools\Invoke-Elevated.ps1" `
    -FilePath "whoami.exe" -ArgumentList @("/groups") -Reason "Verify High-IL token groups"
```

## Exit Codes & Outcome Contract

Accepted runs emit `ELEVATION_PENDING: <requestId>` and finish with `[elevated-exec] OUTCOME=<OUTCOME> EXIT=<int32>`:

| Exit Code | Outcome | Meaning |
| :--- | :--- | :--- |
| `0` *(or child `Int32`)* | `COMPLETED` | Script or wrapped executable finished; `EXIT` is the child's exact `Int32` exit code. |
| `1201` | `CANCELLED` | Request cancelled prior to execution (`QUEUED`, `AWAITING_CLICK1`, `AWAITING_UAC`). |
| `1202` | `SESSION_NOT_INTERACTIVE` | Session locked (`Win+L`), disconnected, non-`WinSta0\Default`, or Secure Desktop active. |
| `1203` | `SIDECAR_UNAVAILABLE` | Broker stopped, `runtime.json` missing/stale, pre-flight timeout (`8 s`), or SSE drop. |
| `1204` | `RUNNER_INVALID` / `RUNNER_PRECONNECT_EXIT` | Runner outdated/incomplete, ACL/reparse/protocol check failed, or pre-connect exit. |
| `1205` | `SHA256_MISMATCH` | Frozen manifest SHA-256 verification failed inside the High-IL runner. |
| `1206` | `INVALID_ARGS` | Invalid parameter, disallowed `-FilePath` type/UNC/device/URI/dir, or invalid UTF-8 file. |
| `1207` | `KILLED` | Running task terminated via Side Panel **`Kill Process Tree`** (`TerminateJobObject`). |
| `1223` | `DENIED_CLICK1` / `DENIED_UAC` | User denied Click-1 modal/panel or clicked **No** on Windows UAC. |
| `1460` | `TIMEOUT_CLICK1` | Click-1 confirmation countdown expired before approval. |

## Programmatic Verification Suite (Non-Elevated)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-ProgrammaticChecks.ps1
```

*(`-RepoRoot` is optional and defaults to the repository root; `tests\Test-BrokerIpc.mjs` runs automatically via `agy-node.cmd`.)*

## PowerShell 5.1 Nuances & Troubleshooting

- **Always end scripts with `exit $LASTEXITCODE`**: Under `powershell.exe -File`, failing native EXEs do not set the script exit code unless propagated explicitly.
- **`CONOUT$` interactive prompts**: `Read-Host` and `-Confirm` bypass stdout/stderr; restore the minimized taskbar PowerShell window to reply.
- **Native UTF-8 output capture**: Capturing UTF-8 native EXE output into a PS 5.1 variable (`$out = netsh.exe ...`) decodes as CP936; let UTF-8 tools stream directly to stdout.
- **`1202` (locked/disconnected)**: Unlock the console/RDP session on `WinSta0\Default` and dismiss any Secure Desktop prompt.
- **`1203` (sidecar unavailable / pre-flight timeout)**: Confirm `elevated-exec` is enabled (or re-run `Register-Plugin.ps1`); check for stalled helper processes if pre-flight hits `8 s`.
- **`1204` (runner outdated / pre-connect failure)**: Re-run `Install-ElevationRunner.ps1` as Administrator, or inspect admin-only `C:\ProgramData\AgentElevation\tmp\last-error.log`.

## Repository Layout

```text
Antigravity-ElevatedExecution/
├── plugin.json, LICENSE, README.md, TODO.md
├── Register-Plugin.ps1            # Bundles plugin & stamps sidecar.json (non-elevated)
├── Install-ElevationRunner.ps1    # Hardens Program Files / ProgramData & precompiles runner (Admin)
├── assets/                        # Plugin logo and Dark/Light screenshots
├── docs/                          # ARCHITECTURE.md and SECURITY.md
├── runner/                        # High-IL Invoke-ElevatedRunner.ps1 + RunnerNative.cs
├── sidecars/broker/               # 12 ESM modules, broker_helper.ps1 + BrokerHelper.cs, Side Pane UI
├── skills/elevated-execution/     # Canonical agent skill (SKILL.md)
├── tests/                         # Non-elevated programmatic verification suite
└── tools/                         # Validating CLI client (Invoke-Elevated.ps1)
```

## Future Enhancements

See [`TODO.md`](TODO.md) for optional future work, including an Admin-hardened **High-IL Immutable Execution Audit Log** (`C:\ProgramData\AgentElevation\audit\exec-audit.jsonl`).
