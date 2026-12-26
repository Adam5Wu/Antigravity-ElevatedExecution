import path from 'node:path';
import { execFile } from 'node:child_process';

const AGENTAPI_TIMEOUT_MS = 1500;
const AGENTAPI_MAX_BUFFER = 16 * 1024 * 1024;
const AUTHENTICODE_TIMEOUT_MS = 10000;

const pickStr = (v) => (typeof v === 'string' ? v.trim() : '');

function isValidLocalFilePath(rawPath) {
  const p = pickStr(rawPath);
  if (!p) return false;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(p)) return false;
  if (/^\s*[\\/]{2}/.test(p) || /^\s*\\\?\?\\/.test(p)) return false;
  return /^[A-Za-z]:[\\/]/.test(p);
}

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

// Sanitizes target path metadata while stripping any client-supplied `publisher` so the
// broker always computes Authenticode attribution independently from the on-disk file.
export function sanitizeTargetMeta(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const meta = {
    originalPath: pickStr(raw.originalPath),
    canonicalPath: pickStr(raw.canonicalPath),
    extension: pickStr(raw.extension),
    subsystem: pickStr(raw.subsystem),
    publisher: '',
  };
  const hasMeaningfulField = Boolean(meta.originalPath || meta.canonicalPath || meta.extension || meta.subsystem);
  return hasMeaningfulField ? meta : null;
}

export function verifyAuthenticodeSignature(targetPath, { timeoutMs = AUTHENTICODE_TIMEOUT_MS } = {}) {
  const p = pickStr(targetPath);
  if (!isValidLocalFilePath(p)) {
    return Promise.resolve('Unsigned / Unknown');
  }

  const psScript = [
    '$p = $env:AE_AUTH_TARGET_PATH',
    'if ([string]::IsNullOrWhiteSpace($p) -or -not [System.IO.File]::Exists($p)) { [Console]::Out.Write("Unsigned / Unknown"); exit 0 }',
    '$root = [System.IO.Path]::GetPathRoot($p)',
    '$dt = (New-Object System.IO.DriveInfo($root)).DriveType',
    'if ($dt -eq [System.IO.DriveType]::Network -or $dt -eq [System.IO.DriveType]::Unknown) { [Console]::Out.Write("Unsigned / Unknown"); exit 0 }',
    'try {',
    '  $sig = Get-AuthenticodeSignature -LiteralPath $p',
    '  if ($sig.Status -eq [System.Management.Automation.SignatureStatus]::Valid -and $sig.SignerCertificate) {',
    '    [Console]::Out.Write([string]$sig.SignerCertificate.Subject)',
    '  } elseif ($sig.Status -ne [System.Management.Automation.SignatureStatus]::NotSigned) {',
    '    [Console]::Out.Write("Untrusted signature ($($sig.Status))")',
    '  } else {',
    '    [Console]::Out.Write("Unsigned")',
    '  }',
    '} catch {',
    '  [Console]::Out.Write("Unsigned / Unknown")',
    '}',
  ].join('\n');

  const encoded = Buffer.from(psScript, 'utf16le').toString('base64');
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
      {
        timeout: timeoutMs,
        windowsHide: true,
        env: { ...process.env, AE_AUTH_TARGET_PATH: p },
      },
      (err, stdout) => {
        if (err) {
          resolve('Unsigned / Unknown');
          return;
        }
        const out = pickStr(String(stdout || ''));
        resolve(out || 'Unsigned / Unknown');
      }
    );
  });
}

export async function resolveTargetAttribution({
  mode,
  targetMeta,
  verifyAuthenticode = verifyAuthenticodeSignature,
} = {}) {
  if (mode !== 'ScriptFile' && mode !== 'FilePath') {
    return null;
  }
  if (!targetMeta) {
    return null;
  }
  const targetPath = pickStr(targetMeta.canonicalPath) || pickStr(targetMeta.originalPath);
  const publisher = targetPath ? pickStr(await verifyAuthenticode(targetPath)) || 'Unsigned / Unknown' : 'Unsigned / Unknown';
  return {
    originalPath: targetMeta.originalPath,
    canonicalPath: targetMeta.canonicalPath,
    extension: targetMeta.extension,
    subsystem: targetMeta.subsystem,
    publisher,
  };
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
export function resolveAttribution(sourceMeta, workDir, { callerPlugin = '' } = {}) {
  const workspacePath = String(workDir || '');
  const workspace = path.basename(workspacePath) || workspacePath || 'unknown';
  const base = {
    conversationId: sourceMeta.conversationId,
    stepIndex: sourceMeta.stepIndex,
    toolCallId: sourceMeta.toolCallId,
    callerPlugin: pickStr(callerPlugin),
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
