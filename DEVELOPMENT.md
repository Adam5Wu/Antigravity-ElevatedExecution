# Development Guide (`Antigravity-ElevatedExecution`)

Developer setup, registration, verification, and documentation workflows for source checkouts of **Antigravity-ElevatedExecution** (`elevated-exec`). This file stays in the Git repository and is omitted from release archives and installed plugin bundles.

## Setup & Dev Registration

Clone recursively so the `shared/` submodule (`Antigravity-PluginCommon`) is populated before running tests or registering from source:

```powershell
git clone --recurse-submodules -b dev https://github.com/Adam5Wu/Antigravity-ElevatedExecution.git
cd Antigravity-ElevatedExecution
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Register-Plugin.ps1 -LinkSource
# Run once in an Administrator PowerShell when deploying or updating the High-IL runner:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-ElevationRunner.ps1
```

If an existing checkout is missing files under `shared/`, run `git submodule update --init --recursive`.

- Pass `-LinkSource` during active worktree development to junction `tools/` and point `sidecar.json` directly at your checkout's `sidecars/broker/main.mjs` (pruning copied broker files in the target plugin folder).
- Omit `-LinkSource` to perform a copy-mode installation into `$HOME\.gemini\config\plugins\elevated-exec` (or a custom directory via `-PluginRoot <path>`, adding `-Force` to override non-empty directory guards).

## Testing

Follow [shared/TESTING_STANDARDS.md](shared/TESTING_STANDARDS.md) for the shared runner contract, randomized test ordering, RAMDisk scratch retention, performance budgets, and verification policy.

- **Targeted local runs**: For routine edits touching at most half of repository modules without changes to the shared submodule, test runner, installer, or release packaging, run targeted groups or suites via `-Only` covering the affected areas plus `static` (`Test-EncodingAndSyntax.ps1`), relying on GitHub Actions CI for full `-CiOnly` and lint coverage.
- **Mandatory full runs**: Run the full parallel shuffled matrix whenever more than half of modules change, when updating the shared submodule, `Register-Plugin.ps1`, or test runner infrastructure, or before cutting a release.

```powershell
# Targeted example (broker UI/browser + static encoding/docs checks)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-ProgrammaticChecks.ps1 -Only ui,BrowserUi,static

# Full non-elevated parallel shuffled verification matrix
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-ProgrammaticChecks.ps1
```

Available groups and aliases in [tests/Run-ProgrammaticChecks.ps1](tests/Run-ProgrammaticChecks.ps1):

| Group / Alias | Coverage |
| :--- | :--- |
| `static` | Repository-wide BOM, syntax, manifest parity, and documentation gate (`Test-EncodingAndSyntax.ps1`) |
| `packaging` | Installer checks, copy-mode and `-LinkSource` registration, and standalone release zip verification |
| `cli`, `ipc` | Validating CLI parsing, protocol-2 IPC auth, FIFO queue, attribution, and negative suites |
| `broker`, `security`, `runner`, `decoder` | Broker helper cache, EXE fast-path, audit logs, ACL/pipe pre-flight, runner manifest, and decoder suites |
| `modals`, `sla` | WinForms Click-1, DPI, reminder, visibility, UAC pipe modals, and isolated pre-flight SLA suite |
| `ui`, `browser` (`BrowserUi`) | Fake-DOM UI suite and live broker headless Chromium verification (`ANTIGRAVITY_TEST_BROWSER` override) |
| `screenshots` (`Screenshots`) | Zero-mutation dry-run checks for panel (`ScreenshotCheck`) and WinForms modal (`ScreenshotModalCheck`) screenshots |

Common runner flags: `-Only <pattern[,pattern]>`, `-MaxWorkers <int>`, `-Order <shuffle|reverse|canonical>`, `-OrderSeed <int>`, `-NoRamTemp`, `-AlwaysClean`, `-QuietPass`, `-JsonReport <path>`, `-Sequential` (triage only), `-CiOnly` (GitHub Actions headless mode), `-AgyNodePath <path>`, `-NoIsolateSla`, and `-RepoRoot <path>`. Run linters locally when needed via `shared/test/Invoke-PluginLint.ps1`.

## Screenshots & Docs Hygiene

- Follow [shared/DOCS_STYLE.md](shared/DOCS_STYLE.md) when updating repository documentation: keep end-user installation and usage in [README.md](README.md), keep contributor workflows in this file, and avoid relative links from shipped docs to files omitted from release archives.
- Regenerate or dry-run deterministic panel and Click-1 modal screenshots following [scripts/screenshots/README.md](scripts/screenshots/README.md).
- Refresh the root SLoC summary (`SLoC.md`, configured by `sloc.config.json`) via `shared/test/Update-RepoSlocDoc.ps1` before cutting a release.
