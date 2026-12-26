# Broker IPC Contract (`/ipc/requests` v1)

This document defines the public loopback HTTP and Server-Sent Events contract exposed by the Elevated Execution sidecar broker for sibling Antigravity plugins and local CLI tools.

## Discovery and Authentication

The broker writes connection metadata atomically to `runtime.json` after hardening data directory ACLs and binding a loopback-only HTTP listener on 127.0.0.1:

- Direct sidecar override (checked first): when `ANTIGRAVITY_EXECUTABLE_DATA_DIR` is set, runtime metadata lives directly at `<ANTIGRAVITY_EXECUTABLE_DATA_DIR>/runtime.json`.
- App data root fallback: otherwise, metadata lives under `<ANTIGRAVITY_APP_DATA_DIR>/sidecar_data/elevated-exec/broker/data/runtime.json` (defaulting to `$HOME/.gemini/antigravity/...` when `ANTIGRAVITY_APP_DATA_DIR` is unset).

Runtime file fields:

| Field | Type | Description |
| :--- | :--- | :--- |
| port | integer | Loopback TCP port (1 to 65535). |
| token | string | 64-character hex Bearer token (`Authorization: Bearer <token>`). |
| pid | integer | Broker Node.js process ID. |
| startedAt | string | ISO-8601 UTC timestamp. |

Consumers send `POST http://127.0.0.1:<port>/ipc/requests` with `Authorization: Bearer <token>` and UTF-8 JSON content type. Unauthenticated requests drain the body without buffering and return HTTP 401. Wrong methods return 405; unknown paths return 404.

## Request Envelope (Protocol Version 1)

The machine-readable JSON Schema is published in [ipc-requests.v1.schema.json](ipc-requests.v1.schema.json).

| Field | Required | Type | Notes |
| :--- | :--- | :--- | :--- |
| protocolVersion | Recommended | integer | Must be 1 when provided. Breaking changes increment to 2. |
| mode | Yes | string | One of ScriptBlock, ScriptText, ScriptFile, or FilePath. |
| reason | Yes | string | Non-empty reason displayed in Click 1, the Side Pane, and audit logs. |
| script | Yes | string | PowerShell script body (or generated wrapper for FilePath). |
| args | No | string[] | Argument list passed to the script (default empty array). |
| workDir | Yes | string | Non-empty local working directory path. |
| encoding | No | string | One of auto, utf8, oem, or utf16 (default auto). |
| normalWindow | No | boolean | Show child console window when true (default false). |
| callerPlugin | No | string | Declared plugin identifier matching `^[a-z0-9-]+$`. |
| targetMeta | No | object / null | Path metadata (originalPath, canonicalPath, extension, subsystem) for ScriptFile / FilePath. |
| sourceMeta | No | object / null | Optional Antigravity metadata (conversationId, stepIndex, toolCallId). |

## Broker-Side Attribution Policy

- **ScriptFile and FilePath**: Any client-supplied target publisher field is ignored. The broker independently verifies the on-disk file's Authenticode signature and sets `publisher` to the signer subject, Unsigned, Untrusted signature status, or Unsigned / Unknown.
- **ScriptText and ScriptBlock**: Client-supplied target metadata is discarded. Click 1 displays `"Unsigned script text, requested by <callerPlugin>"` using neutral foreground styling.

## Response Streaming and Exit Codes

Pre-flight or validation failures return JSON error responses (400, 409, or 413) containing `{ ok: false, outcome, exitCode, message }`. Accepted requests return HTTP 200 text/event-stream with pending, state, stdout, stderr, and terminal outcome events plus periodic keepalive comments.

Canonical exit codes (aligned with `shared/js/elevatedClient.mjs` and `tools/Invoke-Elevated.ps1`):

| Exit Code | Outcome | Shared Client Constant | Meaning |
| :--- | :--- | :--- | :--- |
| 0 or child Int32 | COMPLETED | OK | Execution finished with the child process exit code. |
| 1201 | CANCELLED | CANCELLED | Cancelled prior to execution (QUEUED, AWAITING_CLICK1, AWAITING_UAC). |
| 1202 | SESSION_NOT_INTERACTIVE | PREFLIGHT_FAILED | Interactive WinSta0\Default desktop unavailable or locked. |
| 1203 | SIDECAR_UNAVAILABLE | INVALID_REQUEST | Broker unavailable, stale runtime.json, auth rejected, or pre-flight timeout. |
| 1204 | RUNNER_INVALID / RUNNER_PRECONNECT_EXIT | RUNNER_UNAVAILABLE | Runner missing, ACL or hash verification failed, or pre-connect exit. |
| 1205 | SHA256_MISMATCH | EXECUTION_FAILED | Manifest SHA-256 verification failed inside the High-IL runner. |
| 1206 | INVALID_ARGS | TIMEOUT | Request validation or local path check failed. |
| 1207 | KILLED | BROKER_BUSY | Running process tree terminated from the Side Pane. |
| 1223 | DENIED_CLICK1 / DENIED_UAC | *(mapped by caller)* | User denied Click 1 or clicked No on Windows UAC. |
| 1460 | TIMEOUT_CLICK1 | UAC_TIMEOUT | Click-1 confirmation countdown expired. |

## Stability Policy

Additive optional fields remain backward-compatible within protocol version 1. Removing required fields, altering existing field semantics, or changing the SSE event envelope requires incrementing to protocol version 2.
