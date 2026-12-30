# Elevated Execution Architecture

Elevated Execution bridges Google Antigravity command executions (which run on ephemeral hidden `WinSta0\exebox-*` desktops) to the interactive user desktop (`WinSta0\Default`) through a Medium-IL Antigravity Sidecar Broker and an immutable High-IL PowerShell 5.1 runner. See [README.md](../README.md) for the deployment overview and [IPC.md](IPC.md) for the public request contract.

---

## Broker Module Layout

The Node.js ESM broker in `sidecars/broker/` is split into focused modules paired with shared helpers in `shared/`:

| Module | Responsibility |
| :--- | :--- |
| `main.mjs` | Entry point exporting `startBroker(options)`; imports and re-exports `hardenDataDirAcls` from shared dataDir helpers before binding HTTP/IPC or writing `runtime.json`, resolves broker semver via `readSidecarVersion` with an empty prefix, initializes helper transport and pre-warm cache, and wires shutdown handlers via shared sidecar bootstrap. |
| `config.mjs` | Resolves `DATA_DIR` via `resolveOwnSidecarDataDir` in `shared/js/dataDir.mjs` (`ANTIGRAVITY_EXECUTABLE_DATA_DIR` first, then `ANTIGRAVITY_APP_DATA_DIR` or default Antigravity data path), loads and validates settings, and resolves rotation thresholds. |
| `util.mjs` | Defines HTTP errors, case-insensitive Windows path comparison, atomic temp-file writes delegated to shared `fsAtomic.mjs`, and UTF-8 head/tail truncation. |
| `ring.mjs` | Stores bounded live UTF-8 stdout and stderr chunks per active job with monotonic chunk sequence cursors for incremental Side Pane reads. |
| `stateBus.mjs` | Manages monotonic state sequence counters and coalesced long-poll wakeups for streaming output bursts, with immediate wakeups on state transitions. |
| `attribution.mjs` | Verifies local drive and non-reparse target/ancestor chains, inspects PE subsystems and FilePath extensions, verifies on-disk Authenticode signatures independently for both `ScriptFile` and `FilePath` requests, builds FilePath wrappers, reads and verifies `ScriptFile` content on disk, and resolves calling agent metadata when available. |
| `audit.mjs` | Appends completed job records to `audit.jsonl`, tracks line and byte counters incrementally, rotates records automatically or on demand, and reads gzip archives. |
| `helperProc.mjs` | Computes deterministic multi-file source hashes across the helper C# sources, verifies the Program Files helper executable via non-reparse path checks, and falls back cleanly to PowerShell (sharing `helper_hash.ps1` with `Install-ElevationRunner.ps1`) when absent. |
| `jobs.mjs` | Enforces the strict one-by-one FIFO execution queue and job lifecycle (QUEUED, AWAITING_CLICK1, AWAITING_UAC with `uacApproved` tracking via the `uac_approved` event, RUNNING, terminal states), SSE keepalives, idle attribution decoupling, and client disconnect or kill semantics. |
| `reminder.mjs` | Schedules non-stacking Queue Reminder dialogs while a job is running and requests remain queued, re-arming only after dismissal. |
| `ipc.mjs` | Serves authenticated loopback `POST /ipc/requests` v2 streams using constant-time bearer comparison, strict validation against [ipc-requests.v2.schema.json](ipc-requests.v2.schema.json), pre-stage target verification, atomic manifest writes, and broker-side attribution enforcement. |
| `uiApi.mjs` | Registers static Web UI routes via `registerClassicUiRoutes` (dynamic `/app.js` bundling with mtime watching, `shared/ui/themeTokens.css` prepending into `/styles.css` with combined mtime cache-busting, and `#panel-version` badge injection), action endpoints, and incremental `POST /api/stream` long-polling with zero JSON data GET endpoints. |

---

## Side Pane Web UI Modules

The Auxiliary Side Pane frontend under `sidecars/broker/` separates concerns across browser ES modules using depth-accurate relative imports to `shared/ui/`:

| File | Responsibility |
| :--- | :--- |
| `app.js` | Application state store, `POST /api/stream` incremental long-poll loop, tab management, settings persistence, and action wiring. |
| `ui/dom.js` | Cached DOM element references and safe `textContent`-based formatting helpers. |
| `ui/api.js` | Provides toast notification helpers for the Side Pane UI. |
| `ui/twoClick.js` | Wraps `TwoClickArmController` from `shared/ui/twoClickArm.js` for guarded **Kill Process Tree** and **Archive** confirmations. |
| `ui/activeJob.js` | Renders active and queued request details, attribution badges, SHA-256 checksums, script preview, and live UTC countdowns. |
| `ui/output.js` | Appends stdout and stderr stream chunks, merges adjacent text nodes, trims to a bounded DOM budget, and manages auto-scroll follow state. |
| `ui/audit.js` | Renders live and `.jsonl.gz` archived audit entries and archive folder navigation. |

---

## Dual Transport Model

### Client CLI to Broker (`POST /ipc/requests`)

- The broker binds loopback IPv4 on an ephemeral port, generates a 256-bit hex bearer token, hardens data directory ACLs, and atomically writes `runtime.json`.
- Calling plugins and `tools/Invoke-Elevated.ps1` post versioned JSON payloads (`protocolVersion: 2`) with bearer authentication and stream SSE events (pending, state, stdout, stderr, outcome) interspersed with periodic keepalive comments.
- See [IPC.md](IPC.md) for the stability contract, request fields, and canonical exit-code mapping.

### Side Pane to Broker (`POST /api/stream`)

- The Web UI receives live state updates through incremental `POST /api/stream` long-polling rather than SSE, passing `{ outputCursor, haveScriptFor, auditSeq }` so unchanged scripts, logs, and audit lists are omitted from subsequent replies.
- All Web UI asset fetches use static GET handlers, while every state read and mutating action uses token-authenticated POST handlers.

---

## Audit Logging and Gzip Archival

Completed job records are appended to `DATA_DIR\audit.jsonl` with bounded script previews and output tails. Both the Side Pane's guarded Archive button and automatic threshold rotation invoke `archiveLive()` in `audit.mjs`, compressing the live log in-process with `node:zlib` into `DATA_DIR\archives\audit-<timestamp>.jsonl.gz`, atomically resetting the live file, and incrementing `auditSeq`. Archive inspection uses bounded `gunzipSync` decompression directly in Node.js without spawning external archive utilities.

---

## Native C# Compilation and Helper Dispatch

Native Windows components (`sidecars/broker/helper/*.cs` and `runner/RunnerNative.cs`) are hashed deterministically over sorted file names and raw byte lengths and compiled via `CSharpCodeProvider` from in-memory source text:

- **Program Files Fast Path**: `Install-ElevationRunner.ps1` compiles the helper C# sources into `C:\Program Files\AgentElevation\AgentElevation.Helper.<sha16>.exe`, applies hardened ACLs, and prunes stale executables. At dispatch time, `helperProc.mjs` verifies that the executable lives under Program Files with zero reparse points along its path chain and runs it directly for pre-flight probes or interactive modals.
- **PowerShell Fallback**: When the compiled Program Files helper executable is absent, `main.mjs` warms a cached DLL (`AgentElevation.Helper.<sha16>.dll`) under `DATA_DIR\bin\` via `broker_helper.ps1`, validating loadable types before accepting cache hits.
- **High-IL Runner**: `Install-ElevationRunner.ps1` deploys `Invoke-ElevatedRunner.ps1`, `RunnerNative.cs`, `AgentElevation.Runner.<sha16>.dll`, and `runner.json` (protocol 2) into `C:\Program Files\AgentElevation\`. On launch, the runner locks environment variables before loading types from verified raw DLL bytes.

---

## WinForms Modals, System Theme, and Output Streaming

- **Click-1 and Queue Reminder Modals**: Both modals run DPI-aware under Windows Forms with `WS_EX_TOPMOST` enforcement so they surface reliably when spawned from hidden Node.js child processes. Click-1 displays a prominent reason banner, request mode/attribution badge, SHA-256 hash, bounded UTF-8 script preview, UTC countdown timer, and anti-misclick proceed delay, then triggers fast Click-1 dismissal immediately upon `ShellExecuteExW` return and emits `uac_approved` once Windows UAC succeeds.
- **System Theme Integration**: `DialogTheme.cs` checks Windows High Contrast first, then `AppsUseLightTheme` and DWM accent color registry keys, applying native DWM dark title bars and explorer scrollbars in dark mode.
- **High-IL Process Streaming**: `JobProcessRunner` executes the target child inside a Win32 Job Object (without kill-on-close), pumps stdout and stderr threads over the authenticated Named Pipe, and decodes console output through `LineDecoder` using strict UTF-8 detection, multi-byte CJK heuristics, and dynamic OEM code-page resolution (`GetOEMCP()`).
