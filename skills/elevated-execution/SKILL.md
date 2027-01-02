---
name: elevated-execution
description: >-
  Run rare OS-level Windows administrative commands with interactive two-click
  UAC elevation via Invoke-Elevated.ps1 and the elevated-exec Antigravity sidecar
  on WinSta0\Default. Activate only when a task genuinely requires Administrator
  privileges (e.g., drivers, system services, HKLM, firewall, Program Files) or
  when opening the Elevated Execution side panel; never use for routine
  user-space development.
---

# Elevated Execution (`elevated-exec`)

Canonical agent instructions for running rare Administrator-only commands on Windows via the `elevated-exec` Antigravity sidecar plugin (`WinSta0\Default`) and two-click UAC flow. For architecture and full IPC schema details, see [README.md](../../README.md), [ARCHITECTURE.md](../../docs/ARCHITECTURE.md), [SECURITY.md](../../docs/SECURITY.md), and [IPC.md](../../docs/IPC.md).

---

## Scope and Hard Rules

- **Non-elevated by default**: Keep routine development (Scoop, Git/GitHub, language toolchains, builds) strictly non-elevated.
- **Rare OS-level exceptions only**: Drivers, Windows services, HKLM registry hives, Windows Firewall, Program Files, and ProgramData.
- **Never invoke `Start-Process -Verb RunAs` in `run_command`**: Agent commands execute on hidden `WinSta0\exebox-*` desktops where UAC renders invisibly and hangs.
- **Never auto-retry on denial (exit 1223)**: Stop immediately on `DENIED_CLICK1` or `DENIED_UAC`, report what was denied, and ask the user how to proceed.

---

## Opening the Side Panel and Data Directory Rule

Surface a clickable chat link to open the **Elevated Execution** Auxiliary Side Pane *(only emit when the plugin is enabled and running)*:

```markdown
[Elevated Execution](sidecar://elevated-exec/broker/)
```

**Broker `runtime.json` resolution**: Check `ANTIGRAVITY_EXECUTABLE_DATA_DIR` first as the direct sidecar data directory (`$execDataDir\runtime.json`), ignoring any path inside another plugin's `sidecar_data` folder. Otherwise use `ANTIGRAVITY_APP_DATA_DIR` (defaulting to `$HOME\.gemini\antigravity`) and append `sidecar_data\elevated-exec\broker\data\runtime.json`.

`Invoke-Elevated.ps1` applies this precedence automatically; peer plugins calling `POST /ipc/requests` must resolve `<ANTIGRAVITY_APP_DATA_DIR>\sidecar_data\elevated-exec\broker\data\runtime.json` directly per [IPC.md](../../docs/IPC.md) rather than passing their own `ANTIGRAVITY_EXECUTABLE_DATA_DIR` or hardcoding home paths.

---

## Invoking `Invoke-Elevated.ps1`

Run the validating CLI directly inside `<plugin-root>` (default `$HOME\.gemini\config\plugins\elevated-exec`):

```powershell
& "<plugin-root>\tools\Invoke-Elevated.ps1" `
    -ScriptBlock { sc.exe query Appinfo; exit $LASTEXITCODE } `
    -Reason "Inspect Appinfo service status"
```

All parameter sets require `-Reason` and accept optional `-WorkDir`, `-Encoding <auto|utf8|oem|utf16>` (default `auto`), and `-NormalWindow` (there is no `-NoWait`); `-ArgumentList` is accepted only by `-ScriptFile` and `-FilePath`. Supported modes:

- **ScriptBlock (default)**: Sends literal source text — no outer variable capture or `$using:`.
- **ScriptText**: Explicit inline PowerShell script string.
- **ScriptFile**: Self-contained `.ps1` file only (no relative dot-sourcing; requires UTF-8 or UTF-16 and rejects `-Encoding oem`; broker verifies content and Authenticode on-disk).
- **FilePath**: Convenience mode strictly for `.exe`, `.com`, `.msc`, `.cpl`, and `.msi` (unqualified names resolve only from System32 and HKLM PATH; UNC/device/URI and script files like `.bat`/`.ps1` are rejected with 1206; the broker synthesizes the invocation wrapper).

See [README.md](../../README.md) for additional CLI invocation examples and parameter details.

---

## `run_command` and PowerShell 5.1 Rules

- **Reactive wakeup (`WaitMsBeforeAsync = 5000`)**: Briefly explain the request to the user, then launch `Invoke-Elevated.ps1` with `WaitMsBeforeAsync = 5000` (never `IsDaemon = true`).
  - Pre-flight fails synchronously on exits 1202, 1203, 1204, or 1206.
  - Valid requests print `ELEVATION_PENDING: <requestId>` and background at 5 s. Tell the user confirmation awaits on their desktop or in the Side Pane and **end your turn without polling** — Antigravity wakes you reactively on completion, denial, or timeout.
- **Propagate native exit codes**: Always terminate elevated scripts calling native tools with `exit $LASTEXITCODE`.
- **Interactive `CONOUT$` prompts**: `Read-Host` and `-Confirm` bypass stdout/stderr; remind the user to restore the minimized PowerShell taskbar window if prompted.
- **UTF-8 native output**: Never capture UTF-8 native EXE stdout into a PowerShell 5.1 variable (which decodes via the OEM code page); let output stream directly.
- **Disconnect behavior**: Disconnecting while queued or awaiting confirmation aborts execution (1201). Disconnecting while running detaches cleanly; use **Kill Process Tree** in the Side Pane to abort a running job tree (1207).

---

## Exit Codes Quick Reference

Every run concludes with `[elevated-exec] OUTCOME=<OUTCOME> EXIT=<int32>`:

- **0 / child Int32 (`COMPLETED`)**: Command finished with exact child exit code.
- **1201 (`CANCELLED`)**: Cancelled before High-IL execution.
- **1202 (`SESSION_NOT_INTERACTIVE`)**: Session locked, disconnected, or Secure Desktop active — ask the user to unlock `WinSta0\Default`.
- **1203 (`SIDECAR_UNAVAILABLE`)**: Broker offline, stale `runtime.json`, `protocolVersion` mismatch, SSE EOF, or pre-flight timeout — verify the plugin is enabled or run `Register-Plugin.ps1`.
- **1204 (`RUNNER_INVALID`)**: Runner incomplete, ACL/reparse error, or pre-connect failure — re-run `Install-ElevationRunner.ps1` from the unpacked release zip as Administrator or inspect admin-only `C:\ProgramData\AgentElevation\tmp\last-error.log`.
- **1205 (`SHA256_MISMATCH`)**: Manifest checksum mismatch inside runner.
- **1206 (`INVALID_ARGS`)**: Bad parameter, disallowed target path/extension, or invalid UTF-8 input.
- **1207 (`KILLED`)**: Terminated via Side Pane **Kill Process Tree**.
- **1223 (`DENIED_CLICK1` / `DENIED_UAC`)**: Denied by user — **never auto-retry**.
- **1460 (`TIMEOUT_CLICK1`)**: Click-1 countdown expired before approval.
