import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { pathEq } from './util.mjs';

const AGENTAPI_TIMEOUT_MS = 1500;
const AGENTAPI_MAX_BUFFER = 16 * 1024 * 1024;
const AUTHENTICODE_TIMEOUT_MS = 25000;
const DEFAULT_MAX_SCRIPT_BYTES = 10 * 1024 * 1024;

const ALLOWED_FILEPATH_EXTENSIONS = new Set(['.exe', '.com', '.msc', '.cpl', '.msi']);

const pickStr = (v) => (typeof v === 'string' ? v.trim() : '');

export function isValidLocalFilePath(rawPath) {
  const p = pickStr(rawPath);
  if (!p) return false;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(p)) return false;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]+:/.test(p) && !/^[a-zA-Z]:/.test(p)) return false;
  if (p.includes('::')) return false;
  if (/^\s*[\\/]{2}/.test(p) || /^\s*\\\?\?\\/.test(p)) return false;
  if (/^\\\\[?.]\\/.test(p)) return false;
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(p)) return false;
  if (/[\\/]$/.test(p)) return false;
  if (!/^[A-Za-z]:[\\/]/.test(p)) return false;
  if (p.slice(2).includes(':')) return false;
  return true;
}

// Verifies that `rawPath` is a canonicalizable local-drive regular file with zero
// symlink/junction/reparse points on the target or any ancestor directory.
export function verifyLocalNonReparseFile(rawPath) {
  const p = pickStr(rawPath);
  if (!isValidLocalFilePath(p)) {
    return { error: { status: 400, message: `Invalid or non-local target path: ${p || '(empty)'}` } };
  }

  const resolved = path.win32.resolve(p);
  if (!isValidLocalFilePath(resolved)) {
    return { error: { status: 400, message: `Target path is not a valid local file path: ${p}` } };
  }

  const parsed = path.win32.parse(resolved);
  if (!parsed.root || !/^[A-Za-z]:\\$/.test(parsed.root)) {
    return { error: { status: 400, message: `Target path must reside on a local drive: ${resolved}` } };
  }

  const rel = resolved.slice(parsed.root.length);
  const segments = rel.split(/[\\/]+/).filter(Boolean);
  if (segments.length === 0) {
    return { error: { status: 400, message: `Target path must reference a file, not a drive root: ${resolved}` } };
  }

  try {
    const rootSt = fs.lstatSync(parsed.root);
    if (rootSt.isSymbolicLink() || !rootSt.isDirectory()) {
      return { error: { status: 400, message: `Target drive root is invalid or a reparse point: ${parsed.root}` } };
    }

    let targetStat = null;
    for (let i = 0; i < segments.length; i++) {
      const segPath = path.win32.join(parsed.root, ...segments.slice(0, i + 1));
      const st = fs.lstatSync(segPath);
      if (st.isSymbolicLink()) {
        return { error: { status: 400, message: `Reparse point not allowed in target path: ${segPath}` } };
      }
      if (i < segments.length - 1) {
        if (!st.isDirectory()) {
          return { error: { status: 400, message: `Target ancestor is not a directory: ${segPath}` } };
        }
      } else {
        if (!st.isFile()) {
          return { error: { status: 400, message: `Target path is not a regular file: ${segPath}` } };
        }
        targetStat = st;
      }
    }

    const real = fs.realpathSync(resolved);
    if (!isValidLocalFilePath(real) || !pathEq(real, resolved)) {
      return { error: { status: 400, message: `Target path resolves through a reparse point or non-local volume: ${resolved}` } };
    }

    return { canonicalPath: real, st: targetStat };
  } catch (err) {
    return { error: { status: 400, message: `Target path cannot be verified on disk: ${err?.message || resolved}` } };
  }
}

function readExactAt(fd, length, position) {
  const buf = Buffer.allocUnsafe(length);
  let total = 0;
  while (total < length) {
    const n = fs.readSync(fd, buf, total, length - total, position + total);
    if (n <= 0) {
      throw new Error('Unexpected EOF while reading file');
    }
    total += n;
  }
  return buf;
}

function inspectPeSubsystem(fd, fileSize, canonicalPath) {
  if (fileSize < 64) {
    throw new Error(`Target binary too small for DOS header (${fileSize} bytes): ${canonicalPath}`);
  }
  const dosHdr = readExactAt(fd, 64, 0);
  const mz = dosHdr.readUInt16LE(0);
  if (mz !== 0x5a4d) {
    throw new Error(`Invalid DOS signature (0x${mz.toString(16).toUpperCase()}) in ${canonicalPath}`);
  }
  const eLfanew = dosHdr.readInt32LE(0x3c);
  if (eLfanew < 0 || eLfanew + 94 > fileSize) {
    throw new Error(`Invalid PE header offset ${eLfanew} for ${canonicalPath}`);
  }
  const peHdr = readExactAt(fd, 94, eLfanew);
  const peSig = peHdr.readUInt32LE(0);
  if (peSig !== 0x00004550) {
    throw new Error(`Invalid PE signature (0x${peSig.toString(16).toUpperCase()}) in ${canonicalPath}`);
  }
  const magic = peHdr.readUInt16LE(24);
  if (magic !== 0x010b && magic !== 0x020b) {
    throw new Error(`Unsupported PE OptionalHeader magic (0x${magic.toString(16).toUpperCase()}) in ${canonicalPath}`);
  }
  const subsystem = peHdr.readUInt16LE(92);
  if (subsystem === 3) return 'CUI';
  if (subsystem === 2) return 'GUI';
  throw new Error(`Unsupported PE subsystem (${subsystem}) on ${canonicalPath}`);
}

function decodeScriptBytesStrict(buf, encoding, canonicalPath) {
  if (encoding === 'oem') {
    throw new Error('encoding "oem" is not allowed for ScriptFile mode');
  }

  let text;
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buf.subarray(3));
  } else if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    const body = buf.subarray(2);
    if (body.length % 2 !== 0) throw new Error(`Invalid UTF-16LE byte length in ${canonicalPath}`);
    text = body.toString('utf16le');
  } else if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const body = buf.subarray(2);
    if (body.length % 2 !== 0) throw new Error(`Invalid UTF-16BE byte length in ${canonicalPath}`);
    const swapped = Buffer.from(body);
    swapped.swap16();
    text = swapped.toString('utf16le');
  } else if (encoding === 'utf16') {
    if (buf.length % 2 !== 0) throw new Error(`Invalid UTF-16LE byte length in ${canonicalPath}`);
    text = buf.toString('utf16le');
  } else {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
  }

  if (!text || !text.trim()) {
    throw new Error(`ScriptFile is empty: ${canonicalPath}`);
  }
  return text;
}

export function escapePsSingleQuoted(value) {
  return String(value ?? '').replace(/['\u2018\u2019\u201a\u201b]/g, (ch) => ch + ch);
}

export function convertToWin32CommandLine(argList = []) {
  return argList
    .map((a) => {
      const s = String(a ?? '');
      if (s.length > 0 && !/[\s"]/.test(s)) return s;
      return `"${s.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`;
    })
    .join(' ');
}

export function synthesizeFilePathWrapper(canonicalPath, subsystem, argList = []) {
  const qPath = escapePsSingleQuoted(canonicalPath);
  if (subsystem === 'CUI') {
    if (argList.length > 0) {
      const argTokens = argList.map((a) => `'${escapePsSingleQuoted(a)}'`).join(' ');
      return `& '${qPath}' ${argTokens}\r\nexit $LASTEXITCODE`;
    }
    return `& '${qPath}'\r\nexit $LASTEXITCODE`;
  }
  if (subsystem === 'GUI' || subsystem === 'MSC' || subsystem === 'CPL' || subsystem === 'MSI') {
    let exe = canonicalPath;
    let argv = [...argList];
    if (subsystem === 'MSI') {
      const sys32 = path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32');
      exe = path.win32.join(sys32, 'msiexec.exe');
      argv = ['/i', canonicalPath, ...argv];
    }
    const qExe = escapePsSingleQuoted(exe);
    const cmdLine = convertToWin32CommandLine(argv);
    if (cmdLine.length > 0) {
      return `$p = Start-Process -FilePath '${qExe}' -ArgumentList '${escapePsSingleQuoted(cmdLine)}' -Wait -PassThru\r\nexit $p.ExitCode`;
    }
    return `$p = Start-Process -FilePath '${qExe}' -Wait -PassThru\r\nexit $p.ExitCode`;
  }
  throw new Error(`Unsupported FilePath subsystem: ${subsystem}`);
}

// Performs all synchronous on-disk target verification, ScriptFile content verification, and
// FilePath PE inspection + broker-side wrapper synthesis before staging or idle preflight.
export function prepareTargetRequest({
  mode,
  script = '',
  args = [],
  encoding = 'auto',
  targetMeta = null,
  maxScriptBytes = DEFAULT_MAX_SCRIPT_BYTES,
} = {}) {
  const bad = (message, status = 400) => ({ error: { status, message } });

  if (mode === 'ScriptBlock' || mode === 'ScriptText') {
    return {
      value: {
        script,
        args,
        manifestArgs: args,
        targetMeta: null,
      },
    };
  }

  if (mode !== 'ScriptFile' && mode !== 'FilePath') {
    return bad(`Unsupported mode: ${mode}`);
  }

  const rawCanonical = pickStr(targetMeta?.canonicalPath);
  if (!rawCanonical) {
    return bad('targetMeta.canonicalPath is required for ScriptFile and FilePath modes');
  }

  const verified = verifyLocalNonReparseFile(rawCanonical);
  if (verified.error) return { error: verified.error };

  const { canonicalPath, st } = verified;
  const ext = path.win32.extname(canonicalPath).toLowerCase();
  const originalPath = pickStr(targetMeta?.originalPath) || canonicalPath;

  if (mode === 'ScriptFile') {
    if (encoding === 'oem') {
      return bad('encoding "oem" is not allowed for ScriptFile mode');
    }
    if (ext !== '.ps1') {
      return bad(`ScriptFile mode requires a .ps1 file (got '${ext || '(none)'}'): ${canonicalPath}`);
    }

    let diskText;
    let fd;
    try {
      fd = fs.openSync(canonicalPath, 'r');
      const fst = fs.fstatSync(fd);
      if (!fst.isFile() || fst.ino !== st.ino || fst.dev !== st.dev) {
        return bad(`Target ScriptFile identity changed during read: ${canonicalPath}`);
      }
      if (fst.size > maxScriptBytes) {
        return bad('Target ScriptFile exceeds maximum allowed size', 413);
      }
      const rawBuf = fst.size > 0 ? readExactAt(fd, fst.size, 0) : Buffer.alloc(0);
      diskText = decodeScriptBytesStrict(rawBuf, encoding, canonicalPath);
    } catch (err) {
      return bad(`Failed to read verified ScriptFile '${canonicalPath}': ${err?.message || err}`);
    } finally {
      if (fd !== undefined) {
        try {
          fs.closeSync(fd);
        } catch {}
      }
    }

    if (script !== diskText) {
      return bad('ScriptFile request script does not match on-disk file content');
    }

    return {
      value: {
        script: diskText,
        args,
        manifestArgs: args,
        targetMeta: {
          originalPath,
          canonicalPath,
          extension: '.ps1',
          subsystem: 'PS1',
          publisher: '',
        },
      },
    };
  }

  // mode === 'FilePath'
  if (!ALLOWED_FILEPATH_EXTENSIONS.has(ext)) {
    return bad(`Disallowed FilePath extension '${ext || '(none)'}' (allowed: .exe, .com, .msc, .cpl, .msi): ${canonicalPath}`);
  }

  let subsystem;
  let fd;
  try {
    fd = fs.openSync(canonicalPath, 'r');
    const fst = fs.fstatSync(fd);
    if (!fst.isFile() || fst.ino !== st.ino || fst.dev !== st.dev) {
      return bad(`Target FilePath identity changed during inspection: ${canonicalPath}`);
    }
    if (ext === '.msc') subsystem = 'MSC';
    else if (ext === '.cpl') subsystem = 'CPL';
    else if (ext === '.msi') subsystem = 'MSI';
    else subsystem = inspectPeSubsystem(fd, fst.size, canonicalPath);
  } catch (err) {
    return bad(`Target FilePath verification failed: ${err?.message || err}`);
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
  }

  const wrapperScript = synthesizeFilePathWrapper(canonicalPath, subsystem, args);
  return {
    value: {
      script: wrapperScript,
      args,
      manifestArgs: [],
      targetMeta: {
        originalPath,
        canonicalPath,
        extension: ext,
        subsystem,
        publisher: '',
      },
    },
  };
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
    '$cur = $p',
    'while (-not [string]::IsNullOrEmpty($cur)) {',
    '  if (([System.IO.File]::GetAttributes($cur) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { [Console]::Out.Write("Unsigned / Unknown"); exit 0 }',
    '  if ($cur -ieq $root) { break }',
    '  $cur = [System.IO.Path]::GetDirectoryName($cur)',
    '}',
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
  if (!targetMeta || !pickStr(targetMeta.canonicalPath)) {
    return null;
  }
  const targetPath = pickStr(targetMeta.canonicalPath);
  const publisher = isValidLocalFilePath(targetPath)
    ? pickStr(await verifyAuthenticode(targetPath)) || 'Unsigned / Unknown'
    : 'Unsigned / Unknown';
  return {
    originalPath: pickStr(targetMeta.originalPath) || targetPath,
    canonicalPath: targetPath,
    extension: pickStr(targetMeta.extension),
    subsystem: pickStr(targetMeta.subsystem),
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
