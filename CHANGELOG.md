# Changelog (`Antigravity-ElevatedExecution`)

## v1.2.0

### Highlights
- **Modular Helper & Program Files `.exe` Fast Path**: Split the monolithic C# broker helper into 9 cohesive files under `sidecars/broker/helper/*.cs`, compiled into a single assembly via `CSharpCodeProvider.CompileAssemblyFromSource` using deterministic ordinal-lowercase multi-file `<sha16>` hashing. Added `Install-HelperExecutable` in `Install-ElevationRunner.ps1` to deploy `C:\Program Files\AgentElevation\AgentElevation.Helper.<sha16>.exe` (with running-EXE lock safety, raw-SID ACL checks, `-WhatIf`, and stale `.exe` pruning).
- **Zero-Trust Helper Transport (`helperProc.mjs`)**: Added `createHelperTransport()` with per-dispatch `%ProgramFiles%` / `%ProgramW6432%` boundary and `lstatSync` / `realpathSync` non-reparse verification for `AgentElevation.Helper.<sha16>.exe` (~0.8–0.9 s warm pre-flight on non-NGEN hosts), automatic fallback to `broker_helper.ps1` on `ENOENT`/`ENOTDIR`, fail-closed `1204` on reparse/`EACCES`, and `-BuildCache` skip when the `.exe` is active.
- **Zero-Dependency `PreflightNative` (`--preflight-only`)**: Removed `System.Web.Extensions` and `Regex` dependencies from `PreflightNative.cs`, added a pure char-by-char `runner.json` scanner (rejecting duplicate keys, invalid UTF-8, trailing data, and non-integer `protocol` tokens), and ensured `--preflight-only` exits `0` on valid JSON verdicts.
- **Helper Cache Safety & PS 5.1 Performance**: Fixed silent cache poisoning in `Build-BrokerHelperCache` (`Assembly.Load` type check + `Move-Item -Force` race handling), avoided UTF-8 source decode on cache hits, removed the top-level `param(...)` block in `broker_helper.ps1` so dot-sourcing preserves caller variables, and removed PowerShell 5.1 `[Parameter(Mandatory=$true)][byte[]]` unrolling penalties.
- **Dynamic System OEM Code Page (`-Encoding oem`)**: Harmonized `-Encoding oem` across `tools/Invoke-Elevated.ps1` (`HKLM\...\CodePage\OEMCP`) and `runner/RunnerNative.cs` (`GetOEMCP()` with single-byte short-circuit, exact CP936 scan, and `IsDBCSLeadByteEx` DBCS tail holdback), plus a `LineDecoder(..., oemCodePage)` overload.
- **Broker & UI Polish**: Cached the `whoami.exe` SID lookup in `main.mjs`, completed `helperTransport` dependency injection across `main.mjs`/`jobs.mjs`/`reminder.mjs`/`ipc.mjs`, removed legacy Click-1 approval and audit-clearing UI action aliases (`400 Unknown action`), and unified audit-archival DOM/JS/CSS identifiers under `archive-audit` (`btn-archive-audit`).
- **~10x Faster Programmatic Verification Suite**: Parallelized `tests/Run-ProgrammaticChecks.ps1` with upfront `AE_TEST_CACHE_DIR` warmup and a post-parallel SLA phase, added bounded concurrency pooling and in-process `helperTransport` mocking to `tests/Test-BrokerIpc.mjs`, batched `tests/Test-CliAndSubsystem.ps1` in-process, fixed `A6-REPO-02` by splitting `Click1Form`/`ReminderForm` into parallel `windowsHide: true` spawns, batched `.mjs`/`.js` syntax checks into a single `--experimental-vm-modules` Node invocation, and fixed the `Test-Decoder.ps1` 20 s dead-sleep/leaked-thread bug.

### Documentation & Packaging
- Resolved doc-vs-code drifts across `README.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `skills/elevated-execution/SKILL.md`, and script headers; added `CHANGELOG.md`; bumped `plugin.json` and `sidecars/broker/package.json` to `1.2.0` (`runner.json` remains `protocol: 2`).

---

## v1.1.0

- **Modularized Broker & Runner**: Split the monolithic broker into 12 focused `.mjs` modules (`sidecars/broker/*.mjs`), extracted C# helper logic and `runner/RunnerNative.cs`, added precompiled `AgentElevation.Runner.<sha16>.dll` caching and `runner.json` (`protocol: 2`), and added `docs/ARCHITECTURE.md` and `docs/SECURITY.md`.
- **Gzip Audit Archives & Long-Poll Streaming**: Replaced PKZIP `.zip` archives with in-process `node:zlib` `.jsonl.gz` archives (`DATA_DIR\archives\audit-*.jsonl.gz`), replaced UI SSE with incremental `POST /api/stream` long-polling (`outputCursor`, `haveScriptFor`, `auditSeq`), and required 2-click `1.5 s` confirmation for **`Kill Process Tree`**.
- **Direct CLI Invocation**: Removed the redundant `$HOME\Documents\AgentTooling\Invoke-Elevated.ps1` forwarding shim; callers invoke `$HOME\.gemini\config\plugins\elevated-exec\tools\Invoke-Elevated.ps1` directly.

---

## v1.0.0

- Initial release of `Antigravity-ElevatedExecution`: High-IL PowerShell 5.1 runner (`C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1`), Medium-IL Antigravity Sidecar Broker on `WinSta0\Default`, themed Click-1 and Queue Reminder WinForms modals, Auxiliary Side Pane UI, validating `Invoke-Elevated.ps1` CLI client, `elevated-execution` skill, and non-elevated programmatic verification suite.
