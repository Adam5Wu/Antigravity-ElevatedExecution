import path from 'node:path';
import { execFile } from 'node:child_process';

const AGENTAPI_TIMEOUT_MS = 1500;
const AGENTAPI_MAX_BUFFER = 16 * 1024 * 1024;

const pickStr = (v) => (typeof v === 'string' ? v.trim() : '');

// The broker trusts the already-sanitized `sourceMeta` the CLI sends; it never reads its own
// environment (which belongs to the sidecar, not to the calling agent).
export function sanitizeSourceMeta(raw) {
  const m = raw && typeof raw === 'object' ? raw : {};
  return {
    conversationId: pickStr(m.conversationId),
    stepIndex: Number.isFinite(Number(m.stepIndex)) ? Number(m.stepIndex) : 0,
    toolCallId: pickStr(m.toolCallId),
  };
}

export function sanitizeTargetMeta(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const meta = {
    originalPath: pickStr(raw.originalPath),
    canonicalPath: pickStr(raw.canonicalPath),
    extension: pickStr(raw.extension),
    subsystem: pickStr(raw.subsystem),
    publisher: pickStr(raw.publisher),
  };
  return Object.values(meta).some(Boolean) ? meta : null;
}

function decodeWorkspaceUri(uriOrPath) {
  const raw = String(uriOrPath || '').trim();
  if (!raw) return '';
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    // Keep the raw value
  }
  if (decoded.toLowerCase().startsWith('file:///')) {
    decoded = decoded.slice('file:///'.length);
    if (/^[a-zA-Z]:/.test(decoded)) decoded = decoded.replace(/\//g, '\\');
  }
  return decoded;
}

function describe(agentLabel, workspace, conversationId) {
  return conversationId
    ? `${agentLabel} from workspace '${workspace}' (conv ${conversationId.slice(0, 8)})`
    : `${agentLabel} from workspace '${workspace}'`;
}

// Resolves to attribution info; asks the Antigravity agent API for details when available and
// falls back to the work directory on any failure.
export function resolveAttribution(sourceMeta, workDir) {
  const workspacePath = String(workDir || '');
  const workspace = path.basename(workspacePath) || workspacePath || 'unknown';
  const base = {
    conversationId: sourceMeta.conversationId,
    stepIndex: sourceMeta.stepIndex,
    toolCallId: sourceMeta.toolCallId,
    workspace,
    workspacePath,
    isSubagent: false,
    role: '',
    agentLabel: 'Agent',
    summary: describe('Agent', workspace, sourceMeta.conversationId),
  };

  const agentApiExe = process.env.ANTIGRAVITY_AGENTAPI_EXE;
  if (!sourceMeta.conversationId || !agentApiExe) return Promise.resolve(base);

  return new Promise((resolve) => {
    execFile(
      agentApiExe,
      ['agentapi', 'get-conversation-metadata', sourceMeta.conversationId],
      { maxBuffer: AGENTAPI_MAX_BUFFER, timeout: AGENTAPI_TIMEOUT_MS, windowsHide: true },
      (err, stdout) => {
        if (err || !stdout) return resolve(base);
        try {
          const parsed = JSON.parse(stdout);
          const meta =
            parsed?.response?.conversationMetadata?.metadata ||
            parsed?.response?.conversation_metadata?.metadata ||
            parsed?.metadata ||
            null;
          if (!meta || typeof meta !== 'object') return resolve(base);

          const uriCandidate =
            meta.workspaces?.[0]?.workspaceFolderAbsoluteUri ||
            (Array.isArray(meta.workspaceUris) ? meta.workspaceUris[0] : '') ||
            meta.workspaces?.[0]?.repository?.computedName ||
            '';
          const decodedPath = decodeWorkspaceUri(uriCandidate);
          if (decodedPath) {
            base.workspacePath = decodedPath;
            base.workspace = path.basename(decodedPath) || decodedPath;
          }

          const spec = meta.subagentSpec;
          if (spec && typeof spec === 'object') {
            const role = pickStr(spec.role) || pickStr(spec.typeName);
            base.isSubagent = true;
            base.role = role;
            base.agentLabel = role ? `Subagent (${role})` : 'Subagent';
          } else {
            base.agentLabel = 'Main Agent';
          }
          base.summary = describe(base.agentLabel, base.workspace, base.conversationId);
          resolve(base);
        } catch {
          resolve(base);
        }
      }
    );
  });
}
