# Elevated Execution Security Model

Elevated Execution preserves Windows OS privilege boundaries (`PromptOnSecureDesktop` and `fDenyTSConnections` remain untouched) and enforces defense-in-depth across every hop between `run_command` and High-IL execution.

---

## 1. Trust Boundary

```text
run_command or Peer Plugin (WinSta0\exebox-*, Medium IL)
  --[Loopback HTTP + 256-bit Bearer Token]--&gt;
Sidecar Broker + Helper (WinSta0\Default, Medium IL)
  --[Click-1 Informed Consent + Windows UAC Click-2]--&gt;
C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1 (WinSta0\Default, High IL)
```

- **Click-1 is informed consent**: The Click-1 dialog and Side Pane present the caller plugin identity, execution mode, reason banner, verified target publisher or unsigned text notice, manifest SHA-256, and script preview so the user understands what is being requested.
- **Windows UAC Click-2 is the OS security boundary**: Medium-IL processes cannot execute High-IL code without user confirmation in `consent.exe`. Every elevated launch passes through `ShellExecuteExW` (`runas`) targeting the immutable Administrator-owned runner in `C:\Program Files\AgentElevation\`.
- **Protocol enforcement**: `PreflightNative.cs` requires runner protocol version 2 and validates `runner.json` SHA-256 digests against the installed runner and native helper source files before any UAC prompt is presented.

---

## 2. Fail-Closed Directory and File Hardening

- **Medium-IL `DATA_DIR`**: During startup in `sidecars/broker/main.mjs`, `hardenDataDirAcls()` disables ACL inheritance and restricts `DATA_DIR` (`runtime.json`, `staged/`, `audit.jsonl`, `archives/`, `bin/`) to the current user, `SYSTEM`, and `Administrators` (`FullControl`). This step fails closed — throwing an error and aborting startup if user SID resolution or `icacls.exe` exits non-zero — before `runtime.json` is written or any HTTP listener binds.
- **High-IL `C:\Program Files\AgentElevation\`**: Configured once by `Install-ElevationRunner.ps1`, owned by `Administrators` with inheritance disabled. Only `SYSTEM` and `Administrators` hold write rights; `Users` hold `ReadAndExecute`. Reparse points along the entire parent chain and direct children are rejected, along with `:Zone.Identifier` streams.
- **Admin-Only `C:\ProgramData\AgentElevation\tmp\`**: Owned by `Administrators` with inheritance disabled and writable exclusively by `SYSTEM` and `Administrators`. Each elevated invocation isolates its `TEMP` and `TMP` directories to a fresh per-run subdirectory and prunes stale runs using junction-safe deletion (`Remove-DirectoryTreeNoFollow`).

---

## 3. Broker-Side Target Attribution

Because `POST /ipc/requests` accepts requests from any local plugin holding the `runtime.json` bearer token, Click-1 never trusts client-asserted publisher claims:

- **`ScriptFile` and `FilePath` modes**: When validating a request, `sidecars/broker/ipc.mjs` strips any client-supplied `targetMeta.publisher` via `sanitizeTargetMeta()` and invokes `resolveTargetAttribution()` in `attribution.mjs` to inspect the on-disk target's Authenticode signature directly (`Get-AuthenticodeSignature` on a verified non-reparse path). Only `Valid` signatures display green signed styling; `Unsigned` and `Untrusted signature (...)` badges use unsigned warning styling in Click-1.
- **`ScriptText` and `ScriptBlock` modes**: Client-supplied `targetMeta` is cleared to null. Click-1 renders `"Unsigned script text, requested by <callerPlugin>"` using neutral foreground colors rather than signed-publisher green styling.

---

## 4. Hardened Named Pipe and Caller Authentication

Each elevated launch hosts a single-instance (`maxInstances = 1`, `FILE_FLAG_FIRST_PIPE_INSTANCE`), output-only Named Pipe (`ag-elev-<32-hex>`). `PipeSecurityFactory.CreateHardenedPipeSecurity` enforces a protected DACL denying Network logons while permitting `OWNER RIGHTS` synchronization, `SYSTEM` full control, and `Administrators` read/write access. The High-IL runner connects with anonymous impersonation and verifies the Named Pipe server PID and process start time against the UAC command-line caller arguments before reading the manifest.

---

## 5. Pre-Flight Gate and Helper Executable Boundary

`PreflightNative` (`sidecars/broker/helper/PreflightNative.cs`, zero `System.Web.Extensions` or regex dependencies) validates desktop interactivity and runner integrity synchronously on request arrival, prior to Click-1, and prior to UAC launch within an `8 s` limit:

- **Session checks (exit 1202)**: Rejects Session 0, non-`WinSta0` window stations, non-`Default` or hidden `exebox-*` thread desktops, disconnected or locked WTS sessions (`Win+L`), and Secure Desktop input locks.
- **Runner integrity checks (exit 1204)**: Walks every path segment for reparse points, checks raw-SID ACL compliance on parent and files, rejects `:Zone.Identifier` streams, and parses `runner.json` using a strict char-by-char scanner rejecting duplicate keys, invalid UTF-8, trailing data, and non-integer tokens.
- **Helper executable trust boundary**: `helperProc.mjs` never launches unsigned executables from user-writable `DATA_DIR`. `AgentElevation.Helper.<sha16>.exe` is compiled from the 9 helper C# sources, deployed under Program Files, and checked per dispatch with `lstatSync` and `realpathSync` to verify zero reparse points and hash parity. Missing binaries fall back to `broker_helper.ps1`; permission errors, symlink tampering, or source mismatches fail closed with exit 1204.

---

## 6. Manifest, CLI, IPC, and Archive Hardening

- **Single-read frozen manifest (exit 1205)**: The broker writes `{ script, args, workDir, encoding }` atomically to `DATA_DIR\staged\<requestId>.json`. The High-IL runner reads the raw bytes once, validates the SHA-256 digest, verifies `workDir` and `encoding`, and writes `script.ps1` verbatim with UTF-8 BOM.
- **Locked High-IL environment**: Prior to type loading or script execution, the runner locks `TEMP`, `TMP`, `PATH`, `PATHEXT`, and `PSModulePath` to admin-controlled locations.
- **CLI path validation (exit 1206)**: `tools/Invoke-Elevated.ps1` rejects empty inputs, URI schemes, UNC or device paths, and non-local working directories before touching the filesystem. `-FilePath` restricts targets to `.exe`, `.com`, `.msc`, `.cpl`, and `.msi`, resolving unqualified executable names strictly from `System32` and `HKLM` `PATH` while preserving injection-safe escaping and Win32 argument quoting.
- **Constant-time bearer auth and no JSON `GET` routes**: `ipc.mjs` validates `Authorization: Bearer <token>` with `crypto.timingSafeEqual` on headers before buffering payloads, draining unauthenticated bodies without buffering and rejecting non-`POST` requests with HTTP 405. `uiApi.mjs` exposes zero JSON data `GET` routes (`GET` serves static assets only; all UI state and actions require `x-sidecar-token`-protected `POST` requests).
- **Archive anti-bomb protection**: `audit.mjs` restricts archive names to `audit-[A-Za-z0-9._-]+\.jsonl\.gz`, verifies non-reparse containment on every access, caps decompressed archive output at 16 MiB, and renders all Side Pane text strictly through `textContent` (zero `innerHTML`).

---

## 7. Disconnect, Detach, and Kill Semantics

- **Pre-execution cancel (exit 1201)**: Disconnecting while `QUEUED`, `AWAITING_CLICK1`, or `AWAITING_UAC` cancels the request and closes the Named Pipe so late UAC approval aborts before script execution.
- **Running detach**: Disconnecting while `RUNNING` detaches safely so partial administrative changes complete uninterrupted (`Detached` status in the Side Pane).
- **Explicit Kill Process Tree (exit 1207)**: Triggering **Kill Process Tree** closes the Named Pipe; the runner detects pipe closure and invokes `TerminateJobObject` on the active child process tree.
