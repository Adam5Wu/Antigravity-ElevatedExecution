# Security Model (`elevated-exec` v1.2.0)

`elevated-exec` preserves Windows OS privilege boundaries (`PromptOnSecureDesktop` and `fDenyTSConnections` remain untouched) and enforces defense-in-depth across every hop between `run_command` and High-IL execution.

---

## 1. Trust Boundary

```text
run_command (WinSta0\exebox-*, Medium IL)
  ──[Loopback HTTP + 256-bit Bearer Token]──>
Sidecar Broker + AgentElevation.Helper.<sha16>.exe / broker_helper.ps1 (WinSta0\Default, Medium IL)
  ──[Click 1 Modal/Panel + UAC Click 2 (consent.exe)]──>
C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1 (WinSta0\Default, High IL)
```

- **Medium-IL cannot execute High-IL code without UAC Click 2**: Every elevated launch passes through Windows `ShellExecuteExW("runas")` -> `Appinfo` / `consent.exe` pointing strictly at the immutable, admin-only runner in `C:\Program Files\AgentElevation\`.
- **No mixed-version runner support**: `sidecars/broker/helper/PreflightNative.cs` enforces `ExpectedRunnerProtocol = 2` and verifies `runner.json` SHA-256 digests against the installed runner files before any UAC prompt is shown. Upgrading from `v1.0.0` requires re-running `Install-ElevationRunner.ps1` as Administrator (`v1.1.0 -> v1.2.0` retains `protocol: 2` and works via PowerShell fallback until Admin reinstall deploys `AgentElevation.Helper.<sha16>.exe`).

---

## 2. Directory & File Hardening

Configured once by `Install-ElevationRunner.ps1` (which dot-sources the vetted source runner's own `Test-PathSegmentChainNoReparsePoint` and `Test-RunnerTmpDirectory` so install-time verification matches run-time enforcement):

- **`C:\Program Files\AgentElevation\`** (`Invoke-ElevatedRunner.ps1`, `RunnerNative.cs`, `AgentElevation.Runner.<sha16>.dll`, `AgentElevation.Helper.<sha16>.exe`, `runner.json`):
  - Owner: `Administrators` (`S-1-5-32-544`), inheritance disabled (`AreAccessRulesProtected = True`).
  - Explicit Allow-only ACEs (`ContainerInherit, ObjectInherit`): `SYSTEM` (`S-1-5-18`) `FullControl`, `Administrators` (`S-1-5-32-544`) `FullControl`, `Users` (`S-1-5-32-545`) `ReadAndExecute`.
  - Zero reparse points along the entire ancestry chain and direct children; zero `:Zone.Identifier` alternate data streams.
- **`C:\ProgramData\AgentElevation\` and `C:\ProgramData\AgentElevation\tmp\`**:
  - Owner: `Administrators` (`S-1-5-32-544`), inheritance disabled.
  - Explicit Allow-only ACEs: `SYSTEM` `FullControl` and `Administrators` `FullControl` **only** (non-admin users have zero access).
  - Each run creates an isolated `tmp\<runId>\` directory (`TEMP`/`TMP` locked to it before any C# compilation or child execution) and sweeps stale `> 24 h` subdirs while preserving `last-error.log`.
  - **Junction-safe cleanup (`Remove-DirectoryTreeNoFollow`)**: Unlinks reparse points without traversing into them (avoiding Windows PowerShell 5.1 `Remove-Item -Recurse` junction-following data loss).
- **Medium-IL `DATA_DIR`**:
  - `hardenDataDirAcls()` in `sidecars/broker/main.mjs` locks `DATA_DIR` (`runtime.json`, `staged/`, `audit.jsonl`, `archives/`, `bin/`) to current user + `SYSTEM` + `Administrators` (`FullControl`).

---

## 3. Hardened Named Pipe & Caller Authentication

- Each run creates a single-instance (`maxInstances = 1`, `FILE_FLAG_FIRST_PIPE_INSTANCE`), **output-only** Named Pipe (`ag-elev-<32-hex-GUID>`, `65536`-byte input buffer).
- `PipeSecurityFactory.CreateHardenedPipeSecurity` constructs and asserts the exact SDDL:
  ```text
  D:P(D;;0x1f019f;;;NU)(A;;0x100000;;;OW)(A;;0x1f019f;;;SY)(A;;0x12019b;;;BA)
  ```
  (protected DACL; Deny Network logon; Allow Owner `SYNCHRONIZE`, `SYSTEM` full, `Administrators` read/write).
- The High-IL runner connects with `TokenImpersonationLevel.Anonymous` and immediately calls `RunnerNative.VerifyPipeServerIdentity` (`GetNamedPipeServerProcessId` + `OpenProcess` + `GetProcessTimes`) to verify the server matches the UAC-passed `CallerPid` and `CallerStart` file time before reading the manifest or running any code.

---

## 4. C# Pre-Flight Gate (`PreflightNative`) & Helper Executable Verification

Implemented in `sidecars/broker/helper/PreflightNative.cs` (`PreflightNative`, zero `System.Web.Extensions` and zero `Regex` dependencies) and enforced synchronously on request arrival, before Click 1, and before `ShellExecuteExW("runas")` (`PREFLIGHT_TIMEOUT_MS = 8000 ms`, failing with `1203` on timeout):

- **Interactive Session & Desktop (`1202` `SESSION_NOT_INTERACTIVE`)**:
  - Verifies `SessionId != 0`, Window Station == `WinSta0`, `GetThreadDesktop() == "Default"`, `WTSActive`, `WTSSessionInfoEx.SessionFlags == 1` (`0` = `Win+L` lock `WTS_SESSIONSTATE_LOCK` fails fast), and `OpenInputDesktop() == "Default"` (catches Secure Desktop).
- **Runner Integrity & Protocol (`1204` `RUNNER_INVALID`)**:
  - Walks the entire path segment chain for reparse points, verifies parent and file ACLs (protected inheritance, trusted owner SID, no non-admin write ACEs, no Deny ACEs, no `:Zone.Identifier` ADS), and parses `runner.json` with a strict char-by-char scanner (rejecting duplicate keys, invalid UTF-8, trailing data, and non-integer `protocol` tokens), verifying `protocol == 2` and exact SHA-256 matches for `Invoke-ElevatedRunner.ps1` and `RunnerNative.cs`.
- **Helper Executable Trust Boundary (`helperProc.mjs`)**:
  - Never executes unsigned `.exe` binaries from user-writable `DATA_DIR` (`DATA_DIR\bin\` stores only cached `.dll` files for the PowerShell fallback).
  - Before dispatching `AgentElevation.Helper.<sha16>.exe`, `createHelperTransport()` computes `<sha16>` deterministically across `sidecars/broker/helper/*.cs`, requires the executable path to reside strictly under `%ProgramFiles%` or `%ProgramW6432%`, and verifies per dispatch via `fs.lstatSync` and `fs.realpathSync` that it is a non-empty regular file with no symlink/reparse points along the path. Missing/`ENOENT` falls back cleanly to `broker_helper.ps1`; `EACCES`/`EPERM`, symlink/reparse mismatch, or helper source tampering fail closed with `1204`.

---

## 5. Manifest & CLI Hardening

- **Single-Read Manifest Verification (`1205` `SHA256_MISMATCH`)**:
  - The broker freezes `{ script, args, workDir, encoding }` (`1 B..10 MiB`) to `DATA_DIR\staged\<requestId>.json` and passes its path and `ManifestSha256` through the UAC command line.
  - The High-IL runner opens the manifest once (`FileShare.Read`), reads raw bytes, verifies SHA-256 against `ManifestSha256`, validates `workDir` and `encoding`, and writes `tmp\<runId>\script.ps1` verbatim with UTF-8 BOM (no injected prelude).
- **Locked High-IL Environment**:
  - Before `Initialize-RunnerNativeTypes` or child launch, `Set-LockedRunnerEnvironment` locks `TEMP`/`TMP` to `tmp\<runId>\`, `PATH`/`PATHEXT` from `HKLM`, and `PSModulePath` to system defaults.
- **CLI Path & Wrapper Hardening (`tools/Invoke-Elevated.ps1`, `1206` `INVALID_ARGS`)**:
  - **Pre-check before filesystem I/O**: `Resolve-LocalFsPath` rejects empty strings, URI schemes (`scheme://`, `scheme:`, `::`), UNC/device paths (`\\...`, `//...`, `\\?\`, `\\.\`, `\??\`), `Network`/`Unknown` drive letters, and non-local CWD **before** any filesystem call (preventing UNC/WebDAV I/O and NTLM credential leakage).
  - **Extension allowlist & unqualified lookup**: `-FilePath` allows only `.exe`, `.com`, `.msc`, `.cpl`, `.msi` (`.ps1` redirects to `-ScriptFile`). Unqualified names probe only `[Environment]::SystemDirectory` and `HKLM` `PATH` (never CWD or `-WorkDir`) using allowlisted extensions only, so `.bat`/`.vbs` earlier in `PATH` cannot shadow a later `.exe`.
  - **Injection-safe wrapper quoting**: `Escape-PsSingleQuoted` uses `[System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent` (escaping ASCII `'` and Unicode single-quote variants `U+2018..U+201B`). GUI/MSC/CPL/MSI wrappers pass a single `CommandLineToArgvW`-quoted argument string (`ConvertTo-Win32CommandLine`) to `Start-Process`.
  - **Authenticode publisher integrity**: Only `SignatureStatus.Valid` reports the signer certificate subject; tampered/untrusted binaries report `Untrusted signature (<Status>)` or `Unsigned`.

---

## 6. Archive, IPC & Side Panel UI Security

- **Upfront Constant-Time Bearer Auth (`ipc.mjs`)**: Checks `Authorization: Bearer <token>` using `crypto.timingSafeEqual` on request headers before buffering any body; unauthenticated `POST /ipc/requests` requests drain the incoming body via an ignoring `req.on('data')` listener (never buffering chunks) and return `401` on `end`, while non-`/ipc/requests` or non-`POST` requests drain via `req.resume()` and return `404`/`405`.
- **Archive Containment & Anti-Bomb Guard (`audit.mjs`)**:
  - Archive filenames must match `^audit-[A-Za-z0-9._-]+\.jsonl\.gz$`.
  - Every directory/file access validates non-reparse containment with `lstat`, `realpath`, and `fstat` (rejecting junctions/symlinks).
  - Decompression enforces `maxOutputLength: 16 * 1024 * 1024` (`16 MiB`) and gzip CRC verification, rejecting zip/gzip bombs (`413`) and corrupt streams (`422`) without crashing.
- **XSS-Free Side Panel (`app.js`)**: All dynamic fields (reasons, scripts, output, audit records) are rendered via `textContent` and DOM APIs only — zero `innerHTML`.

---

## 7. Disconnect, Detach & Kill Process Tree

- **Pre-execution cancel (`1201`)**: Client disconnect (`res.on('close')`) while `QUEUED`, `AWAITING_CLICK1`, or `AWAITING_UAC` cancels the request and immediately closes the Named Pipe so any late UAC approval aborts before script execution.
- **Running detach**: Client disconnect while `RUNNING` detaches safely (`Detached` badge in the Side Panel) so OS/driver changes are not left half-applied.
- **Explicit kill (`1207`)**: Clicking **`Kill Process Tree`** closes the Named Pipe; the runner detects the broken pipe (`onPipeBroken`) and calls `TerminateJobObject` on the entire child/grandchild process tree. The Job Object is intentionally created **without** `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
