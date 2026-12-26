# Future Enhancements and Roadmap

## High-IL Immutable Execution Audit Log

### Goal

Separate Medium-IL Side Panel activity history (stored under the broker's user-writable data directory in `audit.jsonl` and gzip archives, tracking all outcomes including denied, timed-out, cancelled, completed, and killed runs) from an OS-enforced immutable proof of executed High-IL commands that non-elevated processes can read (`Users:RX`) without being able to alter or delete entries.

### Proposed Design

1. **Admin-Hardened Audit Directory (`Install-ElevationRunner.ps1`)**:
   - Provision `C:\ProgramData\AgentElevation\audit\` via Install-HardenedDirectory with Users read-and-execute enabled, Administrators owner, inheritance disabled, and explicit FullControl grants for SYSTEM and Administrators.
   - Verify non-reparse ancestry with Test-PathSegmentChainNoReparsePoint and raw-SID ACL compliance with Test-RawSidAclCompliance.
   - Keep `C:\ProgramData\AgentElevation\` and its temp subdirectory strictly admin-only, relying on Windows' default traverse-checking privilege so non-elevated readers can open the audit directory directly.
2. **High-IL Runner Logging**:
   - Validate the hardened audit directory alongside the per-run temp directory check in `Invoke-ElevatedRunner.ps1` before writing.
   - Include the request identifier inside the frozen manifest JSON written by `sidecars/broker/jobs.mjs` so the manifest SHA-256 digest authenticates it cryptographically.
   - Append one UTF-8 (no-BOM) JSONL record per executed High-IL run to `exec-audit.jsonl` with runner-managed rotation, recording timestamp, request ID, manifest SHA-256, working directory, bounded script preview, and child Int32 exit code.
3. **Optional Read-Only Inspection**:
   - Expose a read-only viewer or cross-check against the High-IL audit log without requiring UAC.

### Rationale

Harden data directory ACLs grants the current user FullControl on the broker's Medium-IL data directory so the Side Panel can perform manual 2-click archival and automatic 200-line or 5 MiB rotation into `.jsonl.gz` files atomically without UAC prompts. Placing append-only or restrictive ACLs on that user-owned folder would break zero-UAC rotation while offering weak tamper resistance; isolating High-IL execution records under `C:\ProgramData\AgentElevation\audit\` cleanly separates Side Panel UX from the OS privilege boundary.
