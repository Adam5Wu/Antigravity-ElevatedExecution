# Broker IPC Contract (v2)

This document defines the public loopback HTTP and Server-Sent Events contract exposed by the Elevated Execution sidecar broker at `/ipc/requests` for sibling Antigravity plugins and local CLI tools.

## Discovery and Authentication

The broker writes connection metadata atomically to `runtime.json` after hardening data directory ACLs and binding a loopback-only HTTP listener on `127.0.0.1`:

- **Broker write path and own CLI lookup**: The broker process (via `resolveOwnSidecarDataDir` in `shared/js/dataDir.mjs`) and `tools/Invoke-Elevated.ps1` check `ANTIGRAVITY_EXECUTABLE_DATA_DIR` first (`<ANTIGRAVITY_EXECUTABLE_DATA_DIR>/runtime.json`). When unset, they fall back to `<ANTIGRAVITY_APP_DATA_DIR>/sidecar_data/elevated-exec/broker/data/runtime.json` (defaulting to `$HOME/.gemini/antigravity/...` when `ANTIGRAVITY_APP_DATA_DIR` is unset).
- **Peer-consumer lookup path**: Sibling Antigravity plugins (such as `cached-ram-build` using `shared/js/elevatedClient.mjs`) must **not** read `ANTIGRAVITY_EXECUTABLE_DATA_DIR`, because that environment variable points to the calling sidecar's own data directory rather than the elevated-exec broker's directory. Peer consumers always resolve `<ANTIGRAVITY_APP_DATA_DIR>/sidecar_data/elevated-exec/broker/data/runtime.json`.

Runtime file fields:

| Field | Type | Description |
| :--- | :--- | :--- |
| port | integer | Loopback TCP port (1 to 65535). |
| token | string | 64-character hex Bearer token (`Authorization: Bearer <token>`). |
| pid | integer | Broker Node.js process ID. |
| protocolVersion | integer | Broker IPC protocol version (`2`). |
| version | string or null | Broker sidecar semver string without `v` prefix, or `null`. |
| startedAt | string | ISO-8601 UTC timestamp. |

Consumers send `POST http://127.0.0.1:<port>/ipc/requests` with `Authorization: Bearer <token>` and UTF-8 JSON content type. Unauthenticated requests drain the body without buffering and return HTTP 401 (`{ ok: false, error: 'unauthorized' }`). Wrong methods on `/ipc/requests` return HTTP 405 (`{ ok: false, error: 'method_not_allowed' }`); unknown paths return HTTP 404 (`{ ok: false, error: 'not_found' }`).

## Request Envelope (Protocol Version 2)

The machine-readable JSON Schema is published in [ipc-requests.v2.schema.json](ipc-requests.v2.schema.json). Unknown top-level properties are rejected (`additionalProperties: false`).

| Field | Required | Type | Notes |
| :--- | :--- | :--- | :--- |
| protocolVersion | Yes | integer | Must be strictly `2`. Missing, `null`, `1`, or `"2"` is rejected with 400 INVALID_ARGS. |
| mode | Yes | string | One of ScriptBlock, ScriptText, ScriptFile, or FilePath. |
| reason | Yes | string | Non-empty reason displayed in Click 1, the Side Pane, and audit logs. |
| script | Mode-dependent | string | Required for ScriptBlock, ScriptText, and ScriptFile; **forbidden** on FilePath. |
| args | No | string[] | Argument list (default empty array). On FilePath, the broker embeds validated args into its synthesized wrapper and stages `manifest.args = []`. |
| workDir | Yes | string | Non-empty local working directory path. |
| encoding | No | string | One of auto, utf8, oem, or utf16 (default auto). `oem` is rejected on ScriptFile, and remains valid for child stream decoding on other modes. |
| normalWindow | No | boolean | Strict boolean (default false); non-boolean values are rejected with 400. |
| callerPlugin | No | string / null | Declared plugin identifier; if string, must be non-empty matching `^[a-z0-9-]+$`. |
| targetMeta | Mode-dependent | object / null | Required non-null object with non-empty `canonicalPath` for ScriptFile and FilePath; cleared to `null` for ScriptBlock and ScriptText. |
| sourceMeta | No | object / null | Optional Antigravity metadata (conversationId, stepIndex, toolCallId). |

## Broker-Side Attribution and Pre-Stage Policy

All target path, reparse, subsystem, wrapper synthesis, and disk-content checks run before staging a manifest or claiming the idle fast-path slot:

- **FilePath**: The `script` property must be omitted (`400 INVALID_ARGS` if present). The broker independently verifies that the canonical path is on a local drive, that the target file and every ancestor directory are free of reparse points, and that the file has an allowlisted extension (`.exe`, `.com`, `.msc`, `.cpl`, or `.msi`) and valid PE subsystem (ignoring client-supplied extension, subsystem, and publisher). The broker computes Authenticode attribution on-disk, synthesizes the invocation wrapper strictly inside the broker from the verified target, verified subsystem, and validated `args`, and stages `manifest.args = []`.
- **ScriptFile**: Strictly restricted to `.ps1` files on a verified non-reparse path and ancestor chain, and strictly rejects `encoding: "oem"`. The broker opens and reads the verified file from disk (stripping UTF-8 or UTF-16 BOMs), rejects with 400 INVALID_ARGS if the request's `script` text differs from the disk text, stages the broker-read text, and resolves Authenticode attribution on-disk.
- **ScriptText and ScriptBlock**: Client-supplied target metadata is discarded (`null`). Click 1 displays `"Unsigned script text, requested by <callerPlugin>"` using neutral foreground styling.

## Response Streaming and Exit Codes

Pre-flight or validation failures return JSON error responses (400, 409, or 413) containing `{ ok: false, outcome, exitCode, message }`. Accepted requests return HTTP 200 `text/event-stream` with pending, state, stdout, stderr, and terminal outcome events plus periodic keepalive comments. If an SSE stream reaches EOF without receiving a terminal `outcome` event, clients fail closed with `SIDECAR_UNAVAILABLE` (1203).

Canonical exit codes (aligned across `shared/js/elevatedClient.mjs`, `tools/Invoke-Elevated.ps1`, and broker `jobs.mjs`):

| Exit Code | Outcome | Shared Client Constant | Meaning |
| :--- | :--- | :--- | :--- |
| 0 or child Int32 | COMPLETED | OK | Execution finished with the child process exit code. |
| 1201 | CANCELLED | CANCELLED | Cancelled prior to execution (QUEUED, AWAITING_CLICK1, AWAITING_UAC). |
| 1202 | SESSION_NOT_INTERACTIVE | SESSION_NOT_INTERACTIVE | Interactive WinSta0\Default desktop unavailable or locked. |
| 1203 | SIDECAR_UNAVAILABLE | SIDECAR_UNAVAILABLE | Broker unavailable, stale runtime metadata, `protocolVersion` mismatch, pre-flight timeout, or SSE EOF. |
| 1204 | RUNNER_INVALID / RUNNER_PRECONNECT_EXIT | RUNNER_UNAVAILABLE | Runner missing, ACL or reparse failure, or pre-connect exit. |
| 1205 | SHA256_MISMATCH | SHA256_MISMATCH | Manifest SHA-256 verification failed inside the High-IL runner. |
| 1206 | INVALID_ARGS | INVALID_ARGS | Request validation or local path/target check failed. |
| 1207 | KILLED | KILLED | Running process tree terminated from the Side Pane. |
| 1223 | DENIED_CLICK1 / DENIED_UAC | UAC_CANCELLED | User denied Click 1 or clicked No on Windows UAC. |
| 1460 | TIMEOUT_CLICK1 | TIMEOUT_CLICK1 | Click-1 confirmation countdown expired. |

## Stability Policy

Additive optional fields remain backward-compatible within protocol version 2. Removing required fields, altering existing field semantics, or changing the SSE event envelope requires incrementing to protocol version 3.
