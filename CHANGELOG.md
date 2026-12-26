# Changelog

## [Unreleased]

---

## [2.0.0]

### Added
- **Public `/ipc/requests` v1 Contract**: Published [docs/IPC.md](docs/IPC.md) and [docs/ipc-requests.v1.schema.json](docs/ipc-requests.v1.schema.json) defining protocol version 1, caller plugin validation, request modes, bearer authentication via `runtime.json`, stability guarantees, and the canonical exit-code contract (0, 1201 through 1207, 1223, 1460).
- **Shared Tooling and CI Workflows**: Mounted Antigravity-PluginCommon as a git submodule at `shared/`, added `eslint.config.mjs`, and added GitHub Actions CI (static checks, PSScriptAnalyzer, ESLint, and headless programmatic verification) and release packaging workflows.
- **Focused Test Sub-Suites and Contract Tests**: Split the monolithic IPC and security test suites into targeted sub-suites under `tests/Run-ProgrammaticChecks.ps1`, plus IPC v1 schema validation tests, fail-closed ACL tests, zero JSON GET route regression tests, neutral Click-1 script text tests, and standalone release-zip unpacking verification.

### Changed
- **Broker-Side Attribution**: The broker IPC layer (`sidecars/broker/ipc.mjs`, `attribution.mjs`, `BrokerEngine.cs`, `Click1Dialog.cs`) now verifies Authenticode publisher signatures independently on-disk for ScriptFile and FilePath modes while ignoring client-supplied publishers, and renders ScriptText and ScriptBlock requests with neutral styling (`"Unsigned script text, requested by <callerPlugin>"`).
- **Fail-Closed Startup ACL Hardening**: Data directory ACL hardening in `sidecars/broker/main.mjs` now throws on `whoami.exe` or `icacls.exe` errors before binding the IPC server or writing `runtime.json`. Adopted shared sidecar bootstrap and data-directory resolution helpers with structured broker diagnostics.
- **Modular Side Pane Web UI**: Split `sidecars/broker/app.js` into modular browser ES files under `sidecars/broker/ui/` (dom, theme, api, twoClick, output, audit, activeJob), adopting TwoClickArmController from `shared/ui/twoClickArm.js`.
- **Packaging and Installer Alignment**: Updated `Register-Plugin.ps1` to use the shared file-mirroring helpers (`-PluginRoot` / `-PluginDir`, `-Force`), copying LICENSE, docs, broker UI modules, and required shared runtime files while excluding PNG screenshots so standalone release zips register cleanly without git or submodules. Updated `tools/Invoke-Elevated.ps1` to emit protocol version 1 and caller plugin metadata.
- **Tightened Pre-Flight Tests and Real-Path SLA**: Tightened missing-runner pre-flight assertions so negative checks require exit code 1202 or 1204 (rejecting 0), added a real-path Program Files SLA check (explicitly skipped when absent or in headless CI), and normalized short path segments in `PreflightNative.cs`.
- **Documentation and Manifests**: Aligned all repository documentation with DOCS_STYLE.md; bumped `plugin.json` (adding repository metadata) and broker package metadata to 2.0.0.

---

## [1.2.0]

- **Modular Helper and Program Files EXE Fast Path**: Split the C# broker helper into 9 files under `sidecars/broker/helper/`, added `Install-HelperExecutable` for Program Files deployment, and added non-reparse verification in `helperProc.mjs` with clean PowerShell fallback.
- **Zero-Dependency Preflight Scanner**: Replaced System.Web.Extensions and regex parsing in `PreflightNative.cs` with a strict char-by-char `runner.json` scanner.
- **Dynamic OEM Code Page Detection**: Harmonized active OEMCP detection across `tools/Invoke-Elevated.ps1` and `runner/RunnerNative.cs` with CP936 and DBCS lead-byte holdback.
- **Broker, UI and Suite Optimization**: Parallelized `tests/Run-ProgrammaticChecks.ps1` with upfront cache warmup, consolidated STA WinForms probes, gzip audit archive unification, and cached user SID lookups.

---

## [1.1.0]

- **Modularized Broker and Runner**: Split broker modules, extracted `RunnerNative.cs` with hash-matched DLL caching and runner protocol 2, and added architecture and security docs.
- **Gzip Audit Archives and Long-Poll Streaming**: Replaced archive creation with in-process gzip files, switched Side Pane updates to incremental `POST /api/stream` long-polling, and removed the redundant forwarding shim.

---

## [1.0.0]

- Initial release of Antigravity-ElevatedExecution: High-IL PowerShell 5.1 runner, Medium-IL Antigravity Sidecar Broker on the interactive desktop, themed Click-1 and Queue Reminder WinForms modals, Auxiliary Side Pane UI, validating CLI client, agent skill, and non-elevated programmatic verification suite.
