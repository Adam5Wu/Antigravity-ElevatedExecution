# Changelog

All notable changes to `Antigravity-ElevatedExecution` are documented in this file.

## [Unreleased]

### Breaking Changes
- **Mandatory IPC Protocol Version 2**: Removed the deprecated IPC v1 schema. Broker `POST /ipc/requests` now strictly requires `protocolVersion: 2`, `additionalProperties: false`, non-empty caller plugin identifiers matching `^[a-z0-9-]+$`, and strict boolean `normalWindow`. Callers sending version `1` receive HTTP 400 (`INVALID_ARGS`), and `tools/Invoke-Elevated.ps1` fails fast with exit 1203 and directional remediation when connected to an incompatible broker.
- **Target Mode Restrictions**: `FilePath` forbids caller `script` payloads (wrappers are synthesized inside the broker with empty manifest args); `ScriptFile` restricts inputs to `.ps1` files and rejects `oem` encoding.
- **Retired CLI Flags and Commands**: Removed `--cache-dir`, `list-audit-archives`, `-PluginDir` (use `-PluginRoot`), and `-Serial` (use `-Sequential`).
- **Recommended Administrator Runner Re-Run**: Re-run `Install-ElevationRunner.ps1` from the unpacked release zip as Administrator when upgrading from v1.x so `C:\Program Files\AgentElevation\` receives the hash-matched `AgentElevation.Helper.<sha16>.exe` fast-path binary and `RunnerNative.cs` lifecycle fixes.

### Added
- **Public IPC v2 Contract**: Published [docs/IPC.md](docs/IPC.md) and [docs/ipc-requests.v2.schema.json](docs/ipc-requests.v2.schema.json) with aligned canonical exit codes (0, 1201 through 1207, 1223, 1460) and `protocolVersion` plus bare semver `version` fields in `runtime.json`.
- **Shared Tooling, Helper Hashing, and SLoC Tracking**: Mounted `Antigravity-PluginCommon` as a git submodule at `shared/`, extracted deterministic helper source hashing and C# compilation into `sidecars/broker/helper_hash.ps1`, added `eslint.config.mjs`, `sloc.config.json`, `SLoC.md`, and GitHub Actions CI and release workflows, and bundled `assets/*.png` screenshots in release zips and installed plugin directories.
- **Focused Test Suites and Security Proofs**: Split monolithic CLI, modal, and pre-flight checks into focused parallel sub-suites orchestrated by shared `TestRunnerCore`, adding adversarial IPC v2, `UacPipeSession` fail-closed EOF, `RunnerNative.cs` exit-frame synchronization, fail-closed ACL, zero JSON GET route, standalone release-zip smoke tests, and zero-mutation `ScreenshotCheck` and `ScreenshotModalCheck` dry-run checks.

### Changed
- **Broker-Side Target Attribution and Hardening**: Verified local drive paths, non-reparse target and ancestor chains, allowlisted extensions, PE subsystems, and on-disk Authenticode signatures before staging manifests or claiming the idle fast-path slot, decoupling idle attribution from the 8 s pre-flight timer. Ignored foreign `sidecar_data` overrides in `tools/Invoke-Elevated.ps1` (`ANTIGRAVITY_EXECUTABLE_DATA_DIR`), wrote manifests atomically, returned structured `{ ok: false, error }` envelopes on 401/405 responses, and removed redundant client-side Authenticode checks and wrapper helpers.
- **Runner and Helper Lifecycle Reliability**: Updated `UacPipeSession.cs` to fail closed on `STILL_ACTIVE` (259) or unreadable exit codes when the pipe closes without an exit frame, separated `ERROR_CANCELLED` from `EmitRunnerError` terminal claiming, accelerated Click-1 dismissal on UAC completion, added `IDisposable` thread-safe disposal guards across the C# helper, and synchronized `RunnerNative.cs` exit frame 3 emission under `pipeLock` prior to closing `hJob`.
- **Modular Side Pane UI and Shared Infrastructure**: Split `sidecars/broker/app.js` into modular browser ES files under `sidecars/broker/ui/`, migrated to shared `TwoClickArmController` (two-tone 3 px hairline with `//` resting cue), `toast.js`, `themeTokens.css`, `registerClassicUiRoutes` dynamic bundling, `hardenDataDirAcls`, `readSidecarVersion`, and `Invoke-AgyPluginRegistration`, and removed obsolete shims (`ui/theme.js`, `ui/twoClick.js`, `ui/api.js`, `writeAtomic`, `sanitizeTargetMeta`, and `Get-HelperBytesSha256Hex`).
- **Documentation Split and Hygiene**: Separated contributor setup, `-LinkSource` workflows, and testing standards into repo-only `DEVELOPMENT.md`, kept `README.md` and `SKILL.md` strictly end-user focused, normalized headings to unnumbered H2/H3 sections, and aligned manifests to `2.0.0`.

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
