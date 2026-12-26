# Changelog (`Antigravity-ElevatedExecution`)

## [Unreleased]

---

## [2.0.0]

### Added
- **Public `/ipc/requests` v1 Contract**: Published [docs/IPC.md](docs/IPC.md) and [docs/ipc-requests.v1.schema.json](docs/ipc-requests.v1.schema.json) defining `protocolVersion: 1`, `callerPlugin` (`^[a-z0-9-]+$`), request modes, bearer authentication via `runtime.json`, stability guarantees, and the canonical exit-code contract (`0`, `1201`-`1207`, `1223`, `1460`).
- **Shared Tooling & CI Workflows (`shared/`)**: Mounted `Antigravity-PluginCommon` as a git submodule at `shared/`, added `eslint.config.mjs`, and added GitHub Actions CI (`windows-latest` static checks, `PSScriptAnalyzer`, ESLint, and `-CiOnly` programmatic verification) and release packaging workflows.
- **Focused Test Sub-Suites & Contract Tests**: Split `Test-BrokerIpc.mjs` and `Test-ManifestAndSecurity.ps1` into targeted sub-suites (`Test-BrokerIpcCore.mjs`, `Test-BrokerAuditAndCache.mjs`, `Test-BrokerUi.mjs`, `Test-RunnerAndPackaging.ps1`, `Test-PreflightAndSecurity.ps1`, `Test-BrokerModals.ps1`) under `tests/Run-ProgrammaticChecks.ps1`, plus IPC v1 schema validation tests, fail-closed ACL tests, zero JSON `GET` route regression tests, neutral Click-1 `ScriptText` tests, and standalone release-zip unpacking verification (`A2-REPO-02`).

### Changed
- **Broker-Side Attribution (`Q6` / `Q7`)**: `sidecars/broker/ipc.mjs`, `attribution.mjs`, `BrokerEngine.cs`, and `Click1Dialog.cs` now verify Authenticode publisher signatures independently on-disk in the broker for `ScriptFile` and `FilePath` modes (ignoring client-supplied `targetMeta.publisher`), and render `ScriptText` and `ScriptBlock` requests as `"Unsigned script text, requested by <callerPlugin>"` using neutral foreground styling instead of signed-publisher colors.
- **Fail-Closed Startup ACL Hardening**: `hardenDataDirAcls()` in `sidecars/broker/main.mjs` now throws on `whoami.exe` or `icacls.exe` errors before binding the IPC server or writing `runtime.json`. Adopted `shared/js/sidecarBootstrap.mjs` and `shared/js/dataDir.mjs` with structured `[broker]` diagnostics.
- **Modular Side Pane Web UI**: Split `sidecars/broker/app.js` into modular ES files under `sidecars/broker/ui/` (`dom.js`, `theme.js`, `api.js`, `twoClick.js`, `output.js`, `audit.js`, `activeJob.js`), adopting `shared/ui/twoClickArm.js` (`TwoClickArmController`).
- **Packaging & Installer Alignment**: Updated `Register-Plugin.ps1` (`-PluginRoot` / `-PluginDir`, `-Force`, `shared/ps/Mirror-PluginFiles.ps1`) to copy `LICENSE`, `docs/`, `sidecars/broker/ui/*.js`, and required `shared/` runtime helpers while excluding PNG screenshots, allowing standalone release zips to register cleanly without git or submodules. Updated `tools/Invoke-Elevated.ps1` to emit `protocolVersion: 1` and `callerPlugin: 'elevated-exec'`.
- **Tightened Pre-Flight Tests & Real-Path SLA**: Tightened `A6-T2-09` and `A6-REPO-09` so `--preflight-only` on a missing runner requires `exitCode` in `@(1202, 1204)` (rejecting `0`), and added `A6-REPO-10` for real-path Program Files SLA checking (skipped when absent or under `-CiOnly`).
- **Documentation & Manifests**: Aligned `README.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, and `skills/elevated-execution/SKILL.md` with `Antigravity-PluginCommon/DOCS_STYLE.md`; bumped `plugin.json` (adding `repository`) and `sidecars/broker/package.json` to `2.0.0`.

---

## [1.2.0]

- **Modular Helper & Program Files `.exe` Fast Path**: Split the C# broker helper into 9 files under `sidecars/broker/helper/*.cs`, added `Install-HelperExecutable` (`C:\Program Files\AgentElevation\AgentElevation.Helper.<sha16>.exe`), and added non-reparse verification in `helperProc.mjs` with clean PowerShell fallback.
- **Zero-Dependency `PreflightNative` (`--preflight-only`)**: Replaced `System.Web.Extensions` and regex parsing in `PreflightNative.cs` with a strict char-by-char `runner.json` scanner.
- **Dynamic OEM Code Page (`-Encoding oem`)**: Harmonized system `OEMCP` detection across `tools/Invoke-Elevated.ps1` and `runner/RunnerNative.cs` (`LineDecoder`) with CP936 and DBCS lead-byte holdback.
- **Broker, UI & Suite Optimization**: Parallelized `tests/Run-ProgrammaticChecks.ps1` with upfront cache warmup, consolidated STA WinForms probes, gzip audit archive unification (`archive-audit`), and cached `whoami.exe` SID lookups.

---

## [1.1.0]

- **Modularized Broker & Runner**: Split broker modules, extracted `runner/RunnerNative.cs` with `AgentElevation.Runner.<sha16>.dll` caching and `runner.json` protocol 2, and added `docs/ARCHITECTURE.md` and `docs/SECURITY.md`.
- **Gzip Audit Archives & Long-Poll Streaming**: Replaced archive creation with `node:zlib` `.jsonl.gz` files, switched Side Pane updates to `POST /api/stream` long-polling, and removed the redundant forwarding shim in `AgentTooling`.

---

## [1.0.0]

- Initial release of `Antigravity-ElevatedExecution`: High-IL PowerShell 5.1 runner (`C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1`), Medium-IL Antigravity Sidecar Broker on `WinSta0\Default`, themed Click-1 and Queue Reminder WinForms modals, Auxiliary Side Pane UI, validating `Invoke-Elevated.ps1` CLI client, `elevated-execution` skill, and non-elevated programmatic verification suite.
