# Architecture (`elevated-exec` v1.1.0)

`elevated-exec` bridges Antigravity `run_command` executions (which run on ephemeral hidden `WinSta0\exebox-*` desktops) to the interactive user desktop (`WinSta0\Default`) through a Medium-IL Antigravity Sidecar Broker and an immutable High-IL PowerShell 5.1 runner.

---

## 1. Component Overview

1. **Validating CLI Client (`tools/Invoke-Elevated.ps1`)** — Invoked from `run_command` via `$HOME\.gemini\config\plugins\elevated-exec\tools\Invoke-Elevated.ps1`. Validates parameters, local-only paths, PE subsystems, and `-FilePath` wrappers, then posts requests over loopback HTTP/SSE (`POST /ipc/requests`).
2. **Medium-IL Sidecar Broker (`sidecars/broker/`)** — Node.js ESM `SidecarApp` (`elevated-exec/broker`) running on `WinSta0\Default`, paired with `broker_helper.ps1` + `BrokerHelper.cs` for Win32 pre-flight, WinForms modals, STA UAC launch, and Named Pipe hosting.
3. **High-IL Runner (`runner/Invoke-ElevatedRunner.ps1` + `runner/RunnerNative.cs`)** — Installed once by an Administrator via `Install-ElevationRunner.ps1` into `C:\Program Files\AgentElevation\` along with a precompiled `AgentElevation.Runner.<sha16>.dll` and `runner.json` (`protocol: 2`).

---

## 2. Broker Module Layout (`sidecars/broker/`)

The Node.js ESM broker is split into 12 focused `.mjs` modules (dynamically bundled by `Register-Plugin.ps1` via a `sidecars\broker\*.mjs` glob):

| Module | Responsibility |
| :--- | :--- |
| `main.mjs` | Thin entry point; exports `startBroker(options)`, runs `hardenDataDirAcls(dataDir)`, warms the helper DLL cache, writes `runtime.json`, and wires all modules together. |
| `config.mjs` | `resolveDataDir()`, `loadConfig()`, `normalizeConfig()`, `parseStrictTimeoutSeconds()`, and `resolveRotateThreshold()` (defaults: `click1TimeoutSeconds = 300`, `reminderIntervalSeconds = 300`, `AUDIT_ROTATE_MAX_LINES = 200`, `AUDIT_ROTATE_MAX_BYTES = 5 MiB`). |
| `util.mjs` | `HttpError`, `pathEq()`, `writeAtomic()` (temp file + rename), and UTF-8 head/tail truncation (`truncateUtf8Head`, `truncateUtf8Tail`). |
| `ring.mjs` | `OutputRingBuffer` (`RING_BUFFER_MAX_BYTES = 512 KiB`) storing live UTF-8 stdout/stderr chunks with monotonic byte cursors for incremental UI reads. |
| `stateBus.mjs` | `createStateBus()` managing monotonic `stateSeq` and coalesced long-poll wakeups (`OUTPUT_COALESCE_MS = 75 ms` for rapid output bursts, immediate wakeups for state transitions). |
| `attribution.mjs` | `sanitizeSourceMeta()`, `sanitizeTargetMeta()`, and `resolveAttribution()` (optional local agent metadata lookup with `1500 ms` timeout). |
| `audit.mjs` | `createAudit()` managing `DATA_DIR\audit.jsonl`, in-memory line/byte counters, `auditSeq`, `archiveLive()`, automatic rotation, and `.jsonl.gz` archive listing/reading. |
| `helperProc.mjs` | `spawnHelper()`, `sendCmd()`, `retireHelper()`, `runPreflightOnly()` (`PREFLIGHT_TIMEOUT_MS = 8000 ms`), and `preflightTimeoutResult()`. |
| `jobs.mjs` | `createJobs()`, `createJob()`, `sendSse()`, `preflightFailureBody()` — strict 1-by-1 FIFO queue, job state machine (`QUEUED` -> `AWAITING_CLICK1` -> `AWAITING_UAC` -> `RUNNING` -> terminal), `15 s` SSE keepalive, and disconnect/detach/kill semantics. |
| `reminder.mjs` | `createReminder()` — non-stacking one-shot `setTimeout` reminder while a job is `RUNNING` and `queue.length > 0`; re-arms only after the previous reminder is dismissed. |
| `ipc.mjs` | `createIpcServer()` and `validatePayload()` — loopback `127.0.0.1` HTTP/SSE server (`10 MiB` manifest cap, `11 MiB` IPC body cap, upfront constant-time bearer auth). |
| `uiApi.mjs` | `registerUiApi()` — Antigravity `SidecarApp` web routes, static assets (`index.html`, `styles.css`, `app.js`, `logo.svg`), action endpoints, and incremental `POST /api/stream` long-polling. |

---

## 3. Dual Transport Model

### CLI <-> Broker: Loopback HTTP + SSE (`POST /ipc/requests`)
- `main.mjs` binds `127.0.0.1:0`, generates a 256-bit hex bearer token, and writes `runtime.json` (`{ port, token, pid, startedAt }`) atomically to `DATA_DIR`.
- `Invoke-Elevated.ps1` posts the validated JSON payload to `POST /ipc/requests` with `Authorization: Bearer <token>`, `Timeout = 120000 ms`, and `ReadWriteTimeout = 60000 ms`.
- The broker streams SSE events (`pending`, `stdout`, `stderr`, `outcome`) and emits a `: keepalive` comment every `15 s` (`SSE_KEEPALIVE_MS = 15000`), keeping the client's `60 s` read timeout reset during long UAC or execution waits while detecting wedged connections.
- On the CLI side, a single reusable `System.Web.Script.Serialization.JavaScriptSerializer` parses SSE events and HTTP error payloads without per-event `ConvertFrom-Json` pipeline overhead.

### Side Pane <-> Broker: Incremental Long-Polling (`POST /api/stream`)
- The Auxiliary Side Pane (`app.js`) receives live updates via `POST /api/stream` (default wait `12 s`, max `15 s`), rather than SSE, with a cursor object `{ outputCursor, haveScriptFor, auditSeq }`:
  - **`outputCursor`**: Returns only new stdout/stderr chunks since the client's last byte offset (or a reset signal on ring eviction or new active job).
  - **`haveScriptFor`**: Omits the full script body when the pane already has the active `requestId`'s script.
  - **`auditSeq`**: Omits the `audit` array unless `audit.seq` changed.
- Rapid stdout/stderr bursts are coalesced in `stateBus.mjs` (`OUTPUT_COALESCE_MS = 75 ms`), while state transitions, approvals, and audit changes wake waiting long-polls immediately.
- In `app.js`, Live Output merges adjacent text nodes and trims the DOM to a bounded UTF-8 byte cap with `requestAnimationFrame`-batched scrolling. The Click-1 countdown interval runs only while `AWAITING_CLICK1`, `click1Shown`, and the pane is visible. **`Kill Process Tree`** uses the same 2-click `1.5 s` receding confirmation (`250 ms` anti-double-click guard) as **`Archive`**, bound to the active `requestId`.

---

## 4. Audit Logging & `.jsonl.gz` Archival

- Completed request records (`auditEntryFromJob()`, `4 KiB` script preview / output tail caps) are appended to `DATA_DIR\audit.jsonl`, with the `Live` tab caching the most recent `50` entries (`CACHE_MAX_ENTRIES = 50`).
- `audit.mjs` seeds in-memory `lineCount` and `byteSize` at startup and maintains them incrementally across appends, rotations, and clears without re-reading `audit.jsonl`.
- **Unified `archiveLive()`**: Both the Side Panel's 2-click `1.5 s` **`Archive`** action (`250 ms` anti-double-click guard) and automatic rotation (`200` lines or `5 MiB`, configurable via options/env) call `archiveLive()`:
  1. Reads `DATA_DIR\audit.jsonl` and compresses it in-process with `zlib.gzipSync` to `DATA_DIR\archives\audit-<timestamp>-<hex>.jsonl.gz` via `writeAtomic()`.
  2. Atomically truncates `DATA_DIR\audit.jsonl`, resets live counters/cache, and bumps `auditSeq` so the Side Panel updates the `Archived` picker without touching active or queued jobs.
- Reading an archive uses `zlib.gunzipSync(gz, { maxOutputLength: 16 * 1024 * 1024 })` in-process (no PowerShell/.NET ZIP spawn and no legacy `.zip` support). The `Archived` tab includes an **`Open Folder`** button (`explorer.exe` on `DATA_DIR\archives\`) and renders entries with the same `<details>` renderer, isolated from live refreshes.

---

## 5. Precompiled C# DLL Caching & Pre-Flight Fast Path

Compiling ~1,000 lines of inline C# with `Add-Type` (`csc.exe`) takes ~1 s per process. Both C# units are precompiled and hash-matched to eliminate per-request compilation:

- **Helper (`sidecars/broker/BrokerHelper.cs` + `broker_helper.ps1`)**:
  - At broker startup, `main.mjs` spawns `broker_helper.ps1 -BuildCache -CacheDir <DATA_DIR>\bin`, compiling `BrokerHelper.cs` once to `AgentElevation.Helper.<sha16>.dll` (where `<sha16>` is the first 16 hex chars of the SHA-256 of `BrokerHelper.cs`), written atomically via temp file + rename and pruning stale DLLs.
  - Per-request helpers load the matching DLL from raw bytes via `[Reflection.Assembly]::Load([IO.File]::ReadAllBytes($dll))` (falling back to `Add-Type` on mismatch or missing cache).
- **Runner (`runner/RunnerNative.cs` + `runner/Invoke-ElevatedRunner.ps1`)**:
  - `Install-ElevationRunner.ps1` deploys `Invoke-ElevatedRunner.ps1` and `RunnerNative.cs` into `C:\Program Files\AgentElevation\`, precompiles `AgentElevation.Runner.<sha16>.dll`, verifies it loads from raw bytes, prunes stale DLLs, and atomically writes `runner.json`:
    ```json
    {"protocol":2,"runnerSha256":"<64-hex>","nativeSha256":"<64-hex>"}
    ```
  - At runtime (after `TEMP`/`TMP` lockdown), `Initialize-RunnerNativeTypes` hashes `RunnerNative.cs`, verifies the matching DLL's path chain, and loads it from raw bytes (falling back to `Add-Type` only if missing or unreadable).
- **Idle Single-Pre-Flight Fast Path**:
  - When a request arrives and the broker is idle, the broker spawns the request's `broker_helper.ps1` directly so its startup pre-flight satisfies both the HTTP gate and Click-1 readiness in a single process (typically `< 2 s` warm; hard limit `PREFLIGHT_TIMEOUT_MS = 8000 ms`, returning `1203` on timeout).
  - When a job is already active, incoming requests run `runPreflightOnly()` synchronously before enqueueing.

---

## 6. WinForms Modals, System Theme & High-IL Streaming

- **WinForms Modals (`BrokerHelper.cs` — `BrokerEngine`)**:
  - **Click-1 (`"Elevation Request — Google Antigravity"`)**: `PerMonitorV2` DPI-aware modal with attribution, prominent left-accented `-Reason` banner, Authenticode publisher status, `ManifestSha256`, `64 KiB`-capped script preview, UTC-synced countdown, and `300 ms` Proceed anti-misclick guard.
  - **Queue Reminder (`"Pending Elevation Queue — Google Antigravity"`)**: Non-stacking, DPI auto-sized modal with a `Panel` scroll host and single **`Dismiss`** button; auto-closes when the active job finishes or the queue empties.
  - Both modals enforce `WS_EX_TOPMOST` via `SetWindowPos(HWND_TOPMOST)` when shown under Node's `windowsHide: true` spawn.
- **System Theme (`DialogTheme`)**:
  - Checks `SystemInformation.HighContrast` first (preserving native `SystemColors`); otherwise reads `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\AppsUseLightTheme` (`0` = Dark, `1`/absent = Light) and `HKCU\Software\Microsoft\Windows\DWM\AccentColor` (ABGR-to-RGB accent stripe, fallback `#007ACC` Light / `#4CC2FF` Dark).
  - Dark mode applies `dwmapi.dll` `DwmSetWindowAttribute(20/19)` dark title bars, `uxtheme.dll` `SetWindowTheme("DarkMode_Explorer")` scrollbars, `FlatStyle.Flat` buttons, and a `1 px` preview wrapper.
- **High-IL Runner Streaming (`RunnerNative.cs` — `LineDecoder` & `JobProcessRunner`)**:
  - `JobProcessRunner.Run` launches child `powershell.exe` suspended, assigns it to a Win32 Job Object (without `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), resumes it, and pumps stdout/stderr on background threads (`StartPump`) over the authenticated Named Pipe (`tryWrite`).
  - Main wait uses `WaitHandle.WaitAny(procWait, stopEvent)` (zero polling); the timer thread sleeps until the earliest of the next `500 ms` heartbeat or `200 ms` idle-flush deadline (`IdleDeadlineMs` + `wakeTimer`).
  - `LineDecoder` uses a `byte[]` + length buffer with `Array.IndexOf(0x0A)` segment scanning in byte modes, `64 KiB` (`MaxLineBytes = 65536`) holdback-safe splitting, BOM/BOM-less UTF-16LE sticky detection (including blank lines), and strict UTF-8 -> 2-byte CJK CP936 heuristic -> CP936 fallback in `auto` mode.
