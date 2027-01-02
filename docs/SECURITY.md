# Elevated Execution Security Model

Elevated Execution preserves Windows OS privilege boundaries (PromptOnSecureDesktop and fDenyTSConnections remain untouched) and enforces defense-in-depth across every hop between `run_command` and High-IL execution.

---

## Trust Boundary

```text
run_command or Peer Plugin (WinSta0\exebox-*, Medium IL)
  --[Loopback HTTP + 256-bit Bearer Token]-->
Sidecar Broker + Helper (WinSta0\Default, Medium IL)
  --[Click-1 Informed Consent + Windows UAC Click-2]-->
C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1 (WinSta0\Default, High IL)
```

- **Click-1 is informed consent**: The Click-1 dialog and Side Pane present the caller plugin identity, execution mode, reason banner, verified target publisher or unsigned text notice, manifest SHA-256, and script preview so the user understands what is being requested.
- **Windows UAC Click-2 is the OS security boundary**: Medium-IL processes cannot execute High-IL code without user confirmation in `consent.exe`. Every elevated launch passes through ShellExecuteExW (runas) targeting the immutable Administrator-owned runner in `C:\Program Files\AgentElevation\`.
- **Protocol enforcement**: `PreflightNative.cs` requires runner protocol version 2 and validates `runner.json` SHA-256 digests against the installed runner and native helper source files before any UAC prompt is presented.

---

## Fail-Closed Directory and File Hardening

- **Medium-IL DATA_DIR**: During startup in `sidecars/broker/main.mjs`, `hardenDataDirAcls()` disables ACL inheritance and restricts the data directory (runtime metadata, staged manifests, audit logs, archives, and bin cache) to the current user, SYSTEM, and Administrators with FullControl. This step fails closed — throwing an error and aborting startup if user SID resolution or `icacls.exe` exits non-zero — before `runtime.json` is written or any HTTP listener binds.
- **High-IL Program Files Folder**: Configured once by `Install-ElevationRunner.ps1`, owned by Administrators with inheritance disabled. Only SYSTEM and Administrators hold write rights; Users hold ReadAndExecute. Reparse points along the entire parent chain and direct children are rejected, along with Zone.Identifier streams.
- **Admin-Only ProgramData Temp**: Owned by Administrators with inheritance disabled and writable exclusively by SYSTEM and Administrators. Each elevated invocation isolates its TEMP and TMP directories to a fresh per-run subdirectory and prunes stale runs using junction-safe deletion (`Remove-DirectoryTreeNoFollow`).

---

## Broker-Side Target Attribution and Content Binding

Because `POST /ipc/requests` accepts requests from any local plugin holding the runtime bearer token, Click-1 never trusts client-asserted target metadata or publishers:

- **Pre-stage validation ordering**: All target path, reparse, subsystem, disk-read matching, and wrapper synthesis checks execute in `sidecars/broker/ipc.mjs` and `attribution.mjs` before staging a manifest or claiming the idle fast-path slot, and the idle attribution promise runs outside the `PREFLIGHT_TIMEOUT_MS` pre-flight timer in `sidecars/broker/helperProc.mjs`.
- **FilePath mode**: Callers must omit `script` and provide non-null `targetMeta.canonicalPath`. The broker verifies that the canonical path is on a local drive, that the target and every ancestor directory are non-reparse, and that the file matches an allowlisted executable extension and PE subsystem, ignoring client-supplied extension, subsystem, and publisher. The broker verifies Authenticode on-disk, synthesizes the wrapper internally, and stages empty manifest args.
- **ScriptFile mode**: Restricted strictly to `.ps1` targets on a verified non-reparse path and ancestor chain, rejecting `oem` encoding. The broker reads the file directly from disk (stripping UTF-8/UTF-16 BOMs), verifies that the disk content matches the caller's `script` text, stages the broker-read bytes, and computes Authenticode attribution on-disk.
- **ScriptText and ScriptBlock modes**: Client-supplied target metadata is cleared to `null`. Click-1 renders `"Unsigned script text, requested by <callerPlugin>"` using neutral foreground colors rather than signed-publisher green styling.

---

## Hardened Named Pipe and Caller Authentication

Each elevated launch hosts a single-instance (maxInstances = 1, FILE_FLAG_FIRST_PIPE_INSTANCE), output-only Named Pipe (`ag-elev-<32-hex>`). `PipeSecurityFactory.CreateHardenedPipeSecurity` enforces a protected DACL denying Network logons while permitting OWNER RIGHTS synchronization, SYSTEM full control, and Administrators read/write access. The High-IL runner connects with anonymous impersonation and verifies the Named Pipe server PID and process start time against the UAC command-line caller arguments before reading the manifest.

In `UacPipeSession.cs`, if the pipe disconnects without an explicit exit or error frame while the elevated process handle is missing, `GetExitCodeProcess` fails, or the process reports `STILL_ACTIVE` (259), the broker fails closed with exit code 1204 or 1205 (never defaulting to 0). Inside `RunnerNative.cs`, exit frame 3 and the `PipeBroken` / `JobTerminated` state flags are updated atomically under `pipeLock` before closing `hJob` so lingering grandchild handles cannot emit trailing output frames or touch a closed job handle.

---

## Pre-Flight Gate and Helper Executable Boundary

`PreflightNative` (`sidecars/broker/helper/PreflightNative.cs`, zero System.Web.Extensions or regex dependencies) validates desktop interactivity and runner integrity synchronously on request arrival, prior to Click-1, and prior to UAC launch within the `PREFLIGHT_TIMEOUT_MS` limit defined in `sidecars/broker/helperProc.mjs`:

- **Session checks (exit 1202)**: Rejects Session 0, non-WinSta0 window stations, non-Default or hidden `exebox-*` thread desktops, disconnected or locked WTS sessions (Win+L), and Secure Desktop input locks.
- **Runner integrity checks (exit 1204)**: Walks every path segment for reparse points, checks raw-SID ACL compliance on parent and files, rejects Zone.Identifier streams, and parses `runner.json` using a strict char-by-char scanner rejecting duplicate keys, invalid UTF-8, trailing data, and non-integer tokens.
- **Helper executable trust boundary**: `helperProc.mjs` never launches unsigned executables from user-writable data directories. It computes a deterministic SHA-256 prefix over the 9 helper C# source files under `sidecars/broker/helper/` (sorted lowercase filenames, byte lengths, and raw file content bytes) and checks with `lstatSync` and `realpathSync` that the Program Files binary `AgentElevation.Helper.<sha16>.exe` resolves without reparse points (without hashing the compiled EXE bytes). Missing binaries fall back to `broker_helper.ps1`; permission errors or symlink tampering fail closed with exit 1204.

---

## Manifest, CLI, IPC, and Archive Hardening

- **Single-read frozen manifest (exit 1205)**: The broker writes `{ script, args, workDir, encoding }` atomically (temp file + rename) to `staged/<requestId>.json`. The High-IL runner reads the raw bytes once, validates the SHA-256 digest, verifies workDir and encoding, and writes `script.ps1` verbatim with UTF-8 BOM.
- **Locked High-IL environment**: Prior to type loading or script execution, the runner locks TEMP, TMP, PATH, PATHEXT, and PSModulePath to admin-controlled locations.
- **CLI path validation (exit 1206)**: `tools/Invoke-Elevated.ps1` rejects empty inputs, URI schemes, UNC or device paths, and non-local working directories before touching the filesystem. FilePath mode restricts targets to `.exe`, `.com`, `.msc`, `.cpl`, and `.msi`, resolving unqualified executable names strictly from System32 and HKLM PATH while omitting `script` and sending raw `args` under protocol version 2. ScriptFile mode restricts inputs to `.ps1` and rejects `-Encoding oem`.
- **Constant-time bearer auth and no JSON GET routes**: `ipc.mjs` enforces strict protocol version 2 validation (`additionalProperties: false`, non-empty `callerPlugin`, strict boolean `normalWindow`), validates Bearer tokens with `crypto.timingSafeEqual` before buffering payloads, returns `{ ok: false, error: 'unauthorized' }` on 401, drains unauthenticated bodies without buffering, and returns 405 (`method_not_allowed`) on non-POST `/ipc/requests` calls. `uiApi.mjs` exposes zero JSON data GET routes (GET serves static assets only; all UI state and actions require token-protected POST requests).
- **Archive anti-bomb protection**: `audit.mjs` restricts archive names to `audit-[A-Za-z0-9._-]+\.jsonl\.gz`, verifies non-reparse containment on every access, caps decompressed archive output via the byte limit enforced in `sidecars/broker/audit.mjs`, and renders all Side Pane text strictly through `textContent` (zero `innerHTML`).

---

## Disconnect, Detach, and Kill Semantics

- **Pre-execution cancel (exit 1201)**: Disconnecting while QUEUED, AWAITING_CLICK1, or AWAITING_UAC cancels the request and closes the Named Pipe so late UAC approval aborts before script execution.
- **Running detach**: Disconnecting while RUNNING detaches safely so partial administrative changes complete uninterrupted (Detached status in the Side Pane).
- **Explicit Kill Process Tree (exit 1207)**: Triggering **Kill Process Tree** closes the Named Pipe; the runner detects pipe closure and invokes `TerminateJobObject` on the active child process tree.
