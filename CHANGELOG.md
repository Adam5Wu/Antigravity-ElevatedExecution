# Changelog

All notable changes to `Antigravity-ElevatedExecution` are documented in this file.

## [Unreleased]

### Added
- **Public `/ipc/requests` v2 Contract**: Published [docs/IPC.md](docs/IPC.md) and [docs/ipc-requests.v2.schema.json](docs/ipc-requests.v2.schema.json) requiring strict protocol version 2, `additionalProperties: false`, non-empty caller plugin identifiers, strict boolean `normalWindow`, and aligned exit codes (0, 1201 through 1207, 1223, 1460).
- **Shared Tooling and CI Workflows**: Mounted Antigravity-PluginCommon as a git submodule at `shared/`, added `eslint.config.mjs`, and configured GitHub Actions CI and release packaging workflows.
- **Focused Test Sub-Suites and Security Proofs**: Split monolithic CLI and modal suites into under-30-second sub-suites (`Test-BrokerModalsClick1.ps1`, `Test-BrokerModalsQueueAndUac.ps1`, `Test-CliParsingAndSubsystem.ps1`, `Test-CliIpcInvocation.ps1`) orchestrated by shared TestRunnerCore, plus adversarial IPC v2, `UacPipeSession` fail-closed EOF, `RunnerNative.cs` post-frame-3/hJob, fail-closed ACL, zero JSON GET route, and standalone release-zip unpacking tests.

### Changed
- **Broker-Side Target Attribution and Content Binding**: The broker IPC and attribution modules independently verify local drive paths, non-reparse target and ancestor chains, allowlisted extensions, PE subsystems, and on-disk Authenticode signatures before staging or idle pre-flight, decoupling idle attribution from the 8 s pre-flight timer. `FilePath` forbids caller `script` payloads and synthesizes wrappers inside the broker with empty manifest args; `ScriptFile` restricts to `.ps1` without `oem` encoding and verifies disk content parity; manifests are written atomically; 401/405 responses return structured `{ ok: false, error }` envelopes.
- **Runner and Helper Pipe Concurrency Hardening**: Updated `UacPipeSession.cs` to fail closed on `STILL_ACTIVE` (259) or missing/unreadable process exit codes when the pipe closes without an exit frame, and synchronized `RunnerNative.cs` exit frame 3 emission and `PipeBroken`/`JobTerminated` flags under `pipeLock` prior to closing `hJob`.
- **Fail-Closed Startup ACL Hardening and Shared Sidecar Adoption**: Data directory ACL hardening in `sidecars/broker/main.mjs` throws on `whoami.exe` or `icacls.exe` errors before binding the IPC server or writing `runtime.json`. Adopted shared sidecar bootstrap, data-directory resolution, and `sidecarClient.js` / `themeSync.js` UI modules using depth-accurate relative imports.
- **Modular Side Pane Web UI**: Split `sidecars/broker/app.js` into modular browser ES files under `sidecars/broker/ui/`, adopting `TwoClickArmController` and shared client/theme helpers.
- **Packaging and Installer Alignment**: Updated `Register-Plugin.ps1` to enforce `PositionalBinding = $false`, use `Write-RegisteredSidecarManifest` and shared file-mirroring helpers, bundle shared UI helpers, forbid `shared\test`, and exclude PNG screenshots so standalone release zips (excluding `TODO.md`) register cleanly without git or submodules. Updated `tools/Invoke-Elevated.ps1` for protocol version 2.
- **Tightened Pre-Flight Tests and Documentation**: Tightened missing-runner pre-flight assertions so negative checks require exit code 1202 or 1204, added a real-path Program Files SLA check, normalized all documentation to unnumbered headings and DOCS_STYLE rules, and aligned manifests to 2.0.0.

---

## [1.2.0] - 2026-12-22

- **Modular Helper and Program Files EXE Fast Path**: Split the C# broker helper into 9 files under `sidecars/broker/helper/`, added `Install-HelperExecutable` for Program Files deployment, and added non-reparse verification in `helperProc.mjs` with clean PowerShell fallback.
- **Zero-Dependency Preflight Scanner**: Replaced System.Web.Extensions and regex parsing in `PreflightNative.cs` with a strict char-by-char `runner.json` scanner.
- **Dynamic OEM Code Page Detection**: Harmonized active OEMCP detection across `tools/Invoke-Elevated.ps1` and `runner/RunnerNative.cs` with CP936 and DBCS lead-byte holdback.
- **Broker, UI and Suite Optimization**: Parallelized `tests/Run-ProgrammaticChecks.ps1` with upfront cache warmup, consolidated STA WinForms probes, gzip audit archive unification, and cached user SID lookups.

---

## [1.1.0] - 2026-12-14

- **Modularized Broker and Runner**: Split broker modules, extracted `RunnerNative.cs` with hash-matched DLL caching and runner protocol 2, and added architecture and security docs.
- **Gzip Audit Archives and Long-Poll Streaming**: Replaced archive creation with in-process gzip files, switched Side Pane updates to incremental `POST /api/stream` long-polling, and removed the redundant forwarding shim.

---

## [1.0.0] - 2026-11-25

- Initial release of Antigravity-ElevatedExecution: High-IL PowerShell 5.1 runner, Medium-IL Antigravity Sidecar Broker on the interactive desktop, themed Click-1 and Queue Reminder WinForms modals, Auxiliary Side Pane UI, validating CLI client, agent skill, and non-elevated programmatic verification suite.
