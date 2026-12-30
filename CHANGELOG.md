# Changelog

All notable changes to `Antigravity-ElevatedExecution` are documented in this file.

## [Unreleased]

### Added
- **Public `/ipc/requests` v2 Contract**: Published [docs/IPC.md](docs/IPC.md) and [docs/ipc-requests.v2.schema.json](docs/ipc-requests.v2.schema.json) requiring strict protocol version 2, `additionalProperties: false`, non-empty caller plugin identifiers, strict boolean `normalWindow`, and aligned exit codes (0, 1201 through 1207, 1223, 1460). The broker now advertises `protocolVersion` and bare semver `version` in `runtime.json`, and `tools/Invoke-Elevated.ps1` validates protocol version 2 with directional exit 1203 remediation diagnostics.
- **Shared Tooling, Helper Hashing, and CI Workflows**: Mounted Antigravity-PluginCommon as a git submodule at `shared/`, added `eslint.config.mjs`, extracted shared helper source hashing into `sidecars/broker/helper_hash.ps1` with strict UTF-8 BOM enforcement for high-IL installation, and configured GitHub Actions CI and release packaging workflows.
- **Focused Test Sub-Suites and Security Proofs**: Split monolithic CLI, modal, and pre-flight SLA checks into focused sub-suites orchestrated by shared TestRunnerCore, plus adversarial IPC v2, `UacPipeSession` fail-closed EOF, `RunnerNative.cs` post-frame-3/hJob, fail-closed ACL, zero JSON GET route, and standalone release-zip unpacking tests.
- **Automated Screenshot Verification and Packaging Link Checks**: Added reproducible light and dark panel and Click-1 modal screenshot capture workflows with zero-mutation dry-run checks integrated into the programmatic test runner, alongside copy-mode bundle and release archive relative-link validation.

### Changed
- **Broker-Side Target Attribution and Content Binding**: The broker IPC and attribution modules independently verify local drive paths, non-reparse target and ancestor chains, allowlisted extensions, PE subsystems, and on-disk Authenticode signatures before staging or idle pre-flight, decoupling idle attribution from the 8 s pre-flight timer. `FilePath` forbids caller `script` payloads and synthesizes wrappers inside the broker with empty manifest args; `ScriptFile` restricts to `.ps1` without `oem` encoding and verifies disk content parity; manifests are written atomically via shared `fsAtomic.mjs`; 401/405 responses return structured `{ ok: false, error }` envelopes; redundant client-side Authenticode checks and retired wrapper helpers were removed from `tools/Invoke-Elevated.ps1`.
- **Runner and Helper Lifecycle and Concurrency Hardening**: Updated `UacPipeSession.cs` to fail closed on `STILL_ACTIVE` (259) or missing/unreadable process exit codes when the pipe closes without an exit frame, split `ERROR_CANCELLED` from `EmitRunnerError` terminal claiming to eliminate duplicate `uac_denied` or trailing `exit` events, accelerated Click-1 dismissal on UAC completion with a Side Pane approval hint, added `IDisposable` with background-thread disposal guards across `BrokerEngine`, `Program.cs`, and `broker_helper.ps1`, standardized invariant-culture formatting, and synchronized `RunnerNative.cs` exit frame 3 emission and flags under `pipeLock` prior to closing `hJob`.
- **Shared Sidecar Adoption and Dynamic UI Asset Serving**: Delegated data directory ACL hardening in `sidecars/broker/main.mjs` to shared `hardenDataDirAcls`, read broker semver via `readSidecarVersion` with an empty prefix, forwarded `registerSignalHandlers` explicitly, and standardized static Web UI serving onto shared `registerClassicUiRoutes` with dynamic `/app.js` bundling, shared `themeTokens.css` design token prepending into `/styles.css`, mtime watching, `styles.css` cache-busting, and panel version badge injection.
- **Modular Side Pane Web UI and Dead Code Removal**: Split `sidecars/broker/app.js` into modular browser ES files under `sidecars/broker/ui/`, adopting `TwoClickArmController` and shared client/theme helpers, and removed obsolete `ui/theme.js`, unused `ui/api.js` re-exports, `sanitizeTargetMeta`, `Get-HelperBytesSha256Hex`, and the deprecated IPC v1 schema file.
- **Packaging and Installer Alignment**: Updated `Register-Plugin.ps1` to enforce `PositionalBinding = $false`, use shared file-mirroring helpers, junction the tools directory in `-LinkSource` mode (clearing stale junctions on standalone re-registration), bundle `helper_hash.ps1` and `fsAtomic.mjs`, forbid `shared\.git` and `shared\tests` alongside `shared\test`, and exclude PNG screenshots so standalone release zips register cleanly without git or submodules.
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
