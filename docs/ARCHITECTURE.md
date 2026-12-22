# Architecture (`elevated-exec` v1.2.0)

`elevated-exec` bridges Antigravity `run_command` executions (which run on ephemeral hidden `WinSta0\exebox-*` desktops) to the interactive user desktop (`WinSta0\Default`) through a Medium-IL Antigravity Sidecar Broker and an immutable High-IL PowerShell 5.1 runner. See [`README.md`](../README.md) for the high-level component diagram and quick usage overview.

---

## 1. Broker Module Layout (`sidecars/broker/`)

The Node.js ESM broker is split into 12 focused `.mjs` modules (dynamically bundled by `Register-Plugin.ps1` via a `sidecars\broker\*.mjs` glob):

| Module | Responsibility |
| :--- | :--- |
| `main.mjs` | Thin entry point; exports `startBroker(options)`, caches the `whoami.exe` user SID lookup, runs `hardenDataDirAcls(dataDir)`, initializes `createHelperTransport()`, optionally triggers PowerShell cache warmup in fallback mode, writes `runtime.json`, and wires all modules together. |
| `config.mjs` | `resolveDataDir()`, `loadConfig()`, `normalizeConfig()`, `parseStrictTimeoutSeconds()`, and `resolveRotateThreshold()` (defaults: `click1TimeoutSeconds = 300`, `reminderIntervalSeconds = 300`, `AUDIT_ROTATE_MAX_LINES = 200`, `AUDIT_ROTATE_MAX_BYTES = 5 MiB`). |
| `util.mjs` | `HttpError`, `pathEq()`, `writeAtomic()` (temp file + rename), and UTF-8 head/tail truncation (`truncateUtf8Head`, `truncateUtf8Tail`). |
| `ring.mjs` | `OutputRingBuffer` (`RING_BUFFER_MAX_BYTES = 512 KiB`) storing live UTF-8 stdout/stderr chunks with monotonic chunk sequence cursors (`{ requestId, chunkSeq }`) for incremental UI reads. |
| `stateBus.mjs` | `createStateBus()` managing monotonic `stateSeq` and coalesced long-poll wakeups (`OUTPUT_COALESCE_MS = 75 ms` for rapid output bursts, immediate wakeups for state transitions). |
| `attribution.mjs` | `sanitizeSourceMeta()`, `sanitizeTargetMeta()`, and `resolveAttribution()` (optional local agent metadata lookup with `1500 ms` timeout). |
| `audit.mjs` | `createAudit()` managing `DATA_DIR\audit.jsonl`, in-memory line/byte counters, `auditSeq`, `archiveLive()`, automatic rotation, and `.jsonl.gz` archive listing/reading. |
| `helperProc.mjs` | `computeHelperSourceSha16()`, `createHelperTransport()`, `spawnHelper()`, `sendCmd()`, `retireHelper()`, `runPreflightOnly()` (`PREFLIGHT_TIMEOUT_MS = 8000 ms`), and `preflightTimeoutResult()` — dispatches `AgentElevation.Helper.<sha16>.exe` from `%ProgramFiles%` when verified, with automatic fallback to `broker_helper.ps1`. |
| `jobs.mjs` | `createJobs()`, `createJob()`, `sendSse()`, `preflightFailureBody()` — strict 1-by-1 FIFO queue, job state machine (`QUEUED` -> `AWAITING_CLICK1` -> `AWAITING_UAC` -> `RUNNING` -> terminal), `15 s` SSE keepalive, and disconnect/detach/kill semantics. |
| `reminder.mjs` | `createReminder()` — non-stacking one-shot `setTimeout` reminder while a job is `RUNNING` and `queue.length > 0`; re-arms only after the previous reminder is dismissed. |
| `ipc.mjs` | `createIpcServer()` and `validatePayload()` — loopback `127.0.0.1` HTTP/SSE server (`10 MiB` manifest cap, `11 MiB` IPC body cap, upfront constant-time bearer auth). |
| `uiApi.mjs` | `registerUiApi()` — Antigravity `SidecarApp` web routes, static assets (`index.html`, `styles.css`, `app.js`, `logo.svg`), action endpoints, and incremental `POST /api/stream` long-polling. |

---

## 2. Dual Transport Model

### CLI <-> Broker: Loopback HTTP + SSE (`POST /ipc/requests`)
- `main.mjs` binds `127.0.0.1:0`, generates a 256-bit hex bearer token, and writes `runtime.json` (`{ port, token, pid, startedAt }`) atomically to `DATA_DIR`.
- `Invoke-Elevated.ps1` posts the validated JSON payload to `POST /ipc/requests` with `Authorization: Bearer <token>`, `Timeout = 120000 ms`, and `ReadWriteTimeout = 60000 ms`.
- The broker streams SSE events (`pending`, `state`, `stdout`, `stderr`, `outcome`) and emits a `: keepalive` comment every `15 s` (`SSE_KEEPALIVE_MS = 15000`), keeping the client's `60 s` read timeout reset during long UAC or execution waits while detecting wedged connections.
- On the CLI side, a single reusable `System.Web.Script.Serialization.JavaScriptSerializer` parses SSE events and HTTP error payloads without per-event `ConvertFrom-Json` pipeline overhead.

### Side Pane <-> Broker: Incremental Long-Polling (`POST /api/stream`)
- The Auxiliary Side Pane (`app.js`) receives live updates via `POST /api/stream` (default wait `12 s`, max `15 s`), rather than SSE, with a cursor object `{ outputCursor, haveScriptFor, auditSeq }`:
  - **`outputCursor`**: `{ requestId, chunkSeq }` cursor returning only new stdout/stderr chunks since `chunkSeq` (or a `reset` signal on ring eviction or a new active job).
  - **`haveScriptFor`**: Omits the full script body when the pane already has the active `requestId`'s script.
  - **`auditSeq`**: Omits the `audit` array unless `audit.seq` changed.
- Rapid stdout/stderr bursts are coalesced in `stateBus.mjs` (`OUTPUT_COALESCE_MS = 75 ms`), while state transitions, approvals, and audit changes wake waiting long-polls immediately.
- In `app.js`, Live Output merges adjacent text nodes and trims the DOM to a bounded UTF-8 byte cap with `requestAnimationFrame`-batched scrolling. The Click-1 countdown interval runs only while `AWAITING_CLICK1`, `click1Shown`, and the pane is visible. **`Kill Process Tree`** uses the same 2-click `1.5 s` receding confirmation (`250 ms` anti-double-click guard) as **`Archive`**, bound to the active `requestId`.

---

## 3. Audit Logging & `.jsonl.gz` Archival

- Completed request records (`auditEntryFromJob()`, `4 KiB` script preview / output tail caps) are appended to `DATA_DIR\audit.jsonl`, with the `Live` tab caching the most recent `50` entries (`CACHE_MAX_ENTRIES = 50`).
- `audit.mjs` seeds in-memory `lineCount` and `byteSize` at startup and maintains them incrementally across appends, rotations, and clears without re-reading `audit.jsonl`.
- **Unified `archiveLive()`**: Both the Side Panel's 2-click `1.5 s` **`Archive`** action (`250 ms` anti-double-click guard) and automatic rotation (`200` lines or `5 MiB`, configurable via options/env) call `archiveLive()`:
  1. Reads `DATA_DIR\audit.jsonl` and compresses it in-process with `zlib.gzipSync` to `DATA_DIR\archives\audit-<timestamp>-<hex>.jsonl.gz` via `writeAtomic()`.
  2. Atomically truncates `DATA_DIR\audit.jsonl`, resets live counters/cache, and bumps `auditSeq` so the Side Panel updates the `Archived` picker without touching active or queued jobs.
- Reading an archive uses `zlib.gunzipSync(gz, { maxOutputLength: 16 * 1024 * 1024 })` in-process (no PowerShell/.NET ZIP spawn and no legacy `.zip` support). The `Archived` tab includes an **`Open Folder`** button (`explorer.exe` on `DATA_DIR\archives\`) and renders entries with the same `<details>` renderer, isolated from live refreshes.

---

## 4. Modular C# Compilation, `.exe` Fast Path & Precompiled DLL Fallback

Both native C# components (`sidecars/broker/helper/*.cs`, 9 files, and `runner/RunnerNative.cs`) are precompiled into hash-matched binaries via `CSharpCodeProvider.CompileAssemblyFromSource` (zero TOCTOU between hashing and compiling) to eliminate per-request compilation overhead:

- **Helper Fast Path (`C:\Program Files\AgentElevation\AgentElevation.Helper.<sha16>.exe`)**:
  - `sidecars/broker/helper/*.cs` (`Program.cs`, `NativeMethods.cs`, `PreflightNative.cs`, `HelperIo.cs`, `DialogTheme.cs`, `Click1Dialog.cs`, `ReminderDialog.cs`, `UacPipeSession.cs`, `BrokerEngine.cs`) are hashed deterministically in ordinal-lowercase filename order (`"<lowerName>\n<rawByteLength>\n" + rawBytes`) to produce `<sha16>`.
  - `Install-ElevationRunner.ps1` (`Install-HelperExecutable`) compiles those 9 `.cs` files into `C:\Program Files\AgentElevation\AgentElevation.Helper.<sha16>.exe` (`MainClass = AgentElevation.Program`), applies hardened Program Files ACLs, tolerates running-EXE file locks, and prunes stale `AgentElevation.Helper.*.exe` binaries.
  - On each dispatch, `helperProc.mjs` (`createHelperTransport`) checks that `AgentElevation.Helper.<sha16>.exe` resides under `%ProgramFiles%` / `%ProgramW6432%` and passes `lstatSync` + `realpathSync` non-reparse verification. When present, `main.mjs` skips PowerShell `-BuildCache` warmup and spawns the `.exe` directly (`--preflight-only` or `--interactive`), achieving ~0.8–0.9 s warm pre-flight on non-NGEN hosts.
- **Helper PowerShell Fallback (`sidecars/broker/broker_helper.ps1` + `DATA_DIR\bin\AgentElevation.Helper.<sha16>.dll`)**:
  - When `AgentElevation.Helper.<sha16>.exe` is absent (`ENOENT`/`ENOTDIR`, e.g., before re-running `Install-ElevationRunner.ps1` after an upgrade), `main.mjs` spawns `broker_helper.ps1 -BuildCache -CacheDir <DATA_DIR>\bin`, compiling `sidecars/broker/helper/*.cs` once into `AgentElevation.Helper.<sha16>.dll` via temp file + `Move-Item -Force` (verifying `AgentElevation.PreflightNative` and `AgentElevation.BrokerEngine` load cleanly from raw bytes before accepting a cache hit and avoiding UTF-8 text decode on hits).
  - Per-request fallback helpers load the matching DLL from raw bytes via `[Reflection.Assembly]::Load([IO.File]::ReadAllBytes($dll))` (falling back to in-memory `CSharpCodeProvider` compilation only on missing/unreadable cache).
- **Runner (`runner/RunnerNative.cs` + `runner/Invoke-ElevatedRunner.ps1`)**:
  - `Install-ElevationRunner.ps1` deploys `Invoke-ElevatedRunner.ps1` and `RunnerNative.cs` into `C:\Program Files\AgentElevation\`, precompiles `AgentElevation.Runner.<sha16>.dll`, verifies it loads from raw bytes, prunes stale DLLs, and atomically writes `runner.json`:
    ```json
    {"protocol":2,"runnerSha256":"<64-hex>","nativeSha256":"<64-hex>"}
    ```
  - At runtime (after `TEMP`/`TMP` lockdown), `Initialize-RunnerNativeTypes` hashes `RunnerNative.cs`, verifies the matching DLL's path chain, and loads it from raw bytes (falling back to `Add-Type` only if missing or unreadable).
- **Idle Single-Pre-Flight Fast Path**:
  - When a request arrives and the broker is idle, the broker spawns the request's helper directly (`--interactive` on `.exe`, or `broker_helper.ps1` fallback) so its startup pre-flight satisfies both the HTTP gate and Click-1 readiness in a single process (hard limit `PREFLIGHT_TIMEOUT_MS = 8000 ms`, returning `1203` on timeout).
  - When a job is already active, incoming requests run `runPreflightOnly()` synchronously (`--preflight-only` on `.exe` or `-PreflightOnly` on PS) before enqueueing.

---

## 5. WinForms Modals, System Theme & High-IL Streaming

- **WinForms Modals (`sidecars/broker/helper/*.cs` — `BrokerEngine`, `Click1Dialog`, `ReminderDialog`)**:
  - **Click-1 (`"Elevation Request — Google Antigravity"`)**: `SYSTEM_AWARE` DPI-aware modal with attribution, prominent left-accented `-Reason` banner, Authenticode publisher status, `ManifestSha256`, `64 KiB`-capped script preview, UTC-synced countdown, and `300 ms` Proceed anti-misclick guard.
  - **Queue Reminder (`"Pending Elevation Queue — Google Antigravity"`)**: Non-stacking, DPI auto-sized modal with a `Panel` scroll host and single **`Dismiss`** button; auto-closes when the active job finishes or the queue empties.
  - Both modals enforce `WS_EX_TOPMOST` via `SetWindowPos(HWND_TOPMOST)` when shown under Node's `windowsHide: true` spawn.
- **System Theme (`sidecars/broker/helper/DialogTheme.cs`)**:
  - Checks `SystemInformation.HighContrast` first (preserving native `SystemColors`); otherwise reads `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\AppsUseLightTheme` (`0` = Dark, `1`/absent = Light) and `HKCU\Software\Microsoft\Windows\DWM\AccentColor` (ABGR-to-RGB accent stripe, fallback `#007ACC` Light / `#4CC2FF` Dark).
  - Dark mode applies `dwmapi.dll` `DwmSetWindowAttribute(20/19)` dark title bars, `uxtheme.dll` `SetWindowTheme("DarkMode_Explorer")` scrollbars, `FlatStyle.Flat` buttons, and a `1 px` preview wrapper.
- **High-IL Runner Streaming (`runner/RunnerNative.cs` — `LineDecoder` & `JobProcessRunner`)**:
  - `JobProcessRunner.Run` launches child `powershell.exe` suspended, assigns it to a Win32 Job Object (without `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), resumes it, and pumps stdout/stderr on background threads (`StartPump`) over the authenticated Named Pipe (`tryWrite`).
  - Main wait uses `WaitHandle.WaitAny(procWait, stopEvent)` (zero polling); the timer thread sleeps until the earliest of the next `500 ms` heartbeat or `200 ms` idle-flush deadline (`IdleDeadlineMs` + `wakeTimer`).
  - `LineDecoder` uses a `byte[]` + length buffer with `Array.IndexOf(0x0A)` segment scanning in byte modes, `64 KiB` (`MaxLineBytes = 65536`) holdback-safe splitting, BOM/BOM-less UTF-16LE sticky detection (including blank lines), active system OEM code-page resolution (`GetOEMCP()` with single-byte short-circuit, exact CP936 scan, and `IsDBCSLeadByteEx` DBCS tail holdback), and strict UTF-8 -> 2-byte CJK CP936 heuristic -> active OEM fallback in `auto` mode.
