# Future Enhancements / TODO (`elevated-exec`)

## 1. High-IL Immutable Execution Audit Log (Optional Future Security Enhancement)

### Goal
Separate **Medium-IL Side Panel activity history** (`DATA_DIR\audit.jsonl` + `DATA_DIR\archives\*.jsonl.gz`, user-writable, tracking all outcomes including `DENIED_*`, `TIMEOUT_CLICK1`, `CANCELLED`, `COMPLETED`, `KILLED`) from an **OS-enforced immutable proof of executed High-IL commands** that non-elevated processes can read (`Users:RX`) but never alter or delete.

### Proposed Design
1. **Admin-Hardened Audit Directory (`Install-ElevationRunner.ps1`)**:
   - Provision `C:\ProgramData\AgentElevation\audit\` via `Install-HardenedDirectory -IncludeUsersReadExecute $true` (`Owner = S-1-5-32-544`, inheritance disabled, `SYSTEM:F`, `Administrators:F`, `Users:RX`).
   - Verify non-reparse ancestry with `Test-PathSegmentChainNoReparsePoint` and raw-SID ACLs with `Test-RawSidAclCompliance`.
   - Keep `C:\ProgramData\AgentElevation\` and `C:\ProgramData\AgentElevation\tmp\` strictly admin-only (`SYSTEM:F`, `Administrators:F`), relying on Windows' default `SeChangeNotifyPrivilege` (bypass traverse checking) for direct `Users:RX` reads inside `audit\`.
2. **High-IL Runner Logging (`runner/Invoke-ElevatedRunner.ps1` + `runner/RunnerNative.cs`)**:
   - Validate `C:\ProgramData\AgentElevation\audit\` alongside `Test-RunnerTmpDirectory` before writing.
   - Include `requestId` in the frozen manifest JSON (written by `sidecars/broker/jobs.mjs`) so `ManifestSha256` cryptographically authenticates `requestId`.
   - Append one UTF-8 (no-BOM) JSONL record per executed High-IL run to `C:\ProgramData\AgentElevation\audit\exec-audit.jsonl` (rotated by the High-IL runner): `timestamp`, `requestId`, `manifestSha256`, `workDir`, `scriptPreview` (`4096` B UTF-8 head), and `exitCode` (`Int32` from `[AgentElevation.JobProcessRunner]::Run(...)`).
3. **Optional Read-Only Inspection**:
   - Expose a read-only viewer or cross-check against `C:\ProgramData\AgentElevation\audit\` without requiring UAC.

### Rationale (Why Not Append-Only ACLs on Medium-IL `DATA_DIR`)
- `hardenDataDirAcls()` in `sidecars/broker/main.mjs` grants the current user `FullControl` on `DATA_DIR` so the Side Panel stays zero-UAC.
- Both manual 2-click **`Archive`** (`archiveLive()` in `sidecars/broker/audit.mjs`) and automatic `200`-line / `5 MiB` rotation compress `audit.jsonl` into `.jsonl.gz` archives and atomically truncate `audit.jsonl` via `writeAtomic()`.
- Restrictive or append-only ACLs on `DATA_DIR` would break zero-UAC rotation while providing weak tamper resistance inside a user-owned profile directory; isolating immutable execution records under `C:\ProgramData\AgentElevation\audit\` cleanly separates Side Panel UX from the OS privilege boundary.
