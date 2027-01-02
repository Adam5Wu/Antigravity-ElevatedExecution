# Codebase SLoC Summary (Antigravity-ElevatedExecution)

Measured directly from repository source, test, and documentation files via Update-RepoSlocDoc.ps1.

## Measurement Scope

- Included code languages: PowerShell (ps1, psm1, psd1), JavaScript/ESM (js, mjs), Python (py), C# (cs), HTML (html), CSS (css), and YAML (yml, yaml).
- Excluded paths and non-code assets: .git, dist, node_modules, Python caches, shared submodule when includeShared is false, configured excludePaths, SLoC.md itself, and non-code config/data/binary assets (json, toml, svg, png, LICENSE, .gitignore, .gitmodules).
- Comment stripping: PowerShell uses the PowerShell AST Parser tokenizer, Python uses stdlib tokenize.generate_tokens with a state-machine fallback, and JavaScript/ESM, C#, CSS, HTML, and YAML use deterministic character-level state machines (preserving string literals, template interpolations, regex literals, and YAML block scalars).
- Documentation metrics: physical lines and full-text word tokens across included Markdown files (excluding SLoC.md).

## Overview

| Category | Files | SLoC (with comments) | SLoC (without comments) | Lines | Words |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Implementation | 38 | 11033 | 10668 | — | — |
| Tests | 34 | 10335 | 10105 | — | — |
| Documentation | 9 | — | — | 578 | 7436 |

## Per-Feature Breakdown

| Feature / Module | Implementation Files | Implementation SLoC (with comments) | Tests Files | Tests SLoC (with comments) |
| :--- | ---: | ---: | ---: | ---: |
| Client CLI, Elevation Runner & Packaging | 4 | 2743 | 8 | 1940 |
| Sidecar Broker Backend, Pre-Flight & IPC | 14 | 3305 | 12 | 3658 |
| WinForms Helper & UAC Modals (C#) | 9 | 3029 | 6 | 1586 |
| Sidecar Web UI & Screenshots | 7 | 1824 | 4 | 1904 |
| Registration, Lint, CI & Shared Test Infrastructure | 4 | 132 | 4 | 1247 |
