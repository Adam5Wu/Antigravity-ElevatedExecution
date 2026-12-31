# Codebase SLoC Summary (Antigravity-ElevatedExecution)

Measured directly from repository source, test, and documentation files via shared/test/Update-RepoSlocDoc.ps1 (or test/Update-RepoSlocDoc.ps1 in PluginCommon).

## Measurement Scope

- Included code languages: PowerShell (ps1, psm1, psd1), JavaScript/ESM (js, mjs), Python (py), C# (cs), HTML (html), CSS (css), and YAML (yml, yaml).
- Excluded paths and non-code assets: .git, dist, node_modules, Python caches, shared submodule in consumer repositories, SLoC.md itself, and non-code config/data/binary assets (json, toml, svg, png, LICENSE, .gitignore, .gitmodules).
- Comment stripping: PowerShell uses the PowerShell AST Parser tokenizer, Python uses stdlib tokenize.generate_tokens with a state-machine fallback, and JavaScript/ESM, C#, CSS, HTML, and YAML use deterministic character-level state machines (preserving string literals, template interpolations, regex literals, and YAML block scalars).
- Documentation metrics: physical lines and full-text word tokens across included Markdown files (excluding SLoC.md).

## Overview

| Category | Files | SLoC (with comments) | SLoC (without comments) | Lines | Words |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Implementation | 40 | 11340 | 10993 | — | — |
| Tests | 34 | 10517 | 10286 | — | — |
| Documentation | 8 | — | — | 544 | 7125 |

## Per-Feature Breakdown

| Feature / Module | Implementation Files | Implementation SLoC (with comments) | Tests Files | Tests SLoC (with comments) |
| :--- | ---: | ---: | ---: | ---: |
| Client CLI, Elevation Runner & Packaging | 4 | 2753 | 8 | 1953 |
| Sidecar Broker Backend, Pre-Flight & IPC | 14 | 3286 | 12 | 3730 |
| WinForms Helper & UAC Modals (C#) | 9 | 3049 | 6 | 1592 |
| Sidecar Web UI & Screenshots | 9 | 2052 | 4 | 1917 |
| Registration, Lint, CI & Shared Test Infrastructure | 4 | 200 | 4 | 1325 |
