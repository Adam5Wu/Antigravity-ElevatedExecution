import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { execFile, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { pathEq, truncateUtf8Tail } from './util.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PS_ARGS = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File'];
const STDERR_TAIL_BYTES = 1024;
const SHUTDOWN_KILL_DELAY_MS = 1500;
export const PREFLIGHT_TIMEOUT_MS = 8000;

function attachChildStreams(cp, { onEvent, onError, onClose, ignoreCheck = null } = {}) {
  let stderrTail = '';
  if (cp.stderr) {
    cp.stderr.setEncoding('utf8');
    cp.stderr.on('data', (text) => {
      stderrTail = truncateUtf8Tail(stderrTail + text, STDERR_TAIL_BYTES);
    });
  }
  cp.stdin?.on('error', () => {});
  if (cp.stdout) {
    readline.createInterface({ input: cp.stdout, crlfDelay: Infinity }).on('line', (line) => {
      if (ignoreCheck?.()) return;
      const text = line.trim();
      if (!text) return;
      try {
        onEvent?.(JSON.parse(text));
      } catch {
        // Ignore non-JSON diagnostic noise
      }
    });
  }
  cp.on('error', (err) => {
    if (ignoreCheck?.()) return;
    onError?.(err, stderrTail);
  });
  cp.on('close', (code) => {
    if (ignoreCheck?.()) return;
    onClose?.(code, stderrTail);
  });
  return () => stderrTail;
}

// Spawns the PowerShell helper and feeds each JSON line on its stdout to `onEvent`.
// `onClose(code, stderrTail)` fires after all stdout lines were delivered.
export function spawnHelper(helperPath, extraArgs = [], { onEvent, onError, onClose, stderr = 'pipe' } = {}) {
  let cp;
  try {
    cp = spawn('powershell.exe', [...PS_ARGS, helperPath, ...extraArgs], {
      windowsHide: true,
      stdio: ['pipe', 'pipe', stderr],
    });
  } catch (err) {
    return createFailClosedHandle(String(err?.message || 'Failed to spawn helper'), { onError }, err);
  }
  attachChildStreams(cp, { onEvent, onError, onClose });
  return cp;
}

function writeCmdDirect(cp, cmdObj) {
  if (!cp?.stdin || cp.stdin.destroyed || !cp.stdin.writable) return false;
  try {
    cp.stdin.write(`${JSON.stringify(cmdObj)}\n`, 'utf8');
    return true;
  } catch {
    return false;
  }
}

export function sendCmd(cp, cmdObj) {
  if (!cp) return false;
  if (typeof cp.sendCmd === 'function') return cp.sendCmd(cmdObj);
  return writeCmdDirect(cp, cmdObj);
}

// Asks the helper to shut down, closes its stdin, and kills it if it lingers.
export function retireHelper(cp) {
  if (!cp) return;
  if (sendCmd(cp, { cmd: 'shutdown' })) {
    try {
      cp.stdin?.end();
    } catch {
      // Ignore stdin close error
    }
  }
  setTimeout(() => {
    try {
      if (cp.exitCode === null) cp.kill();
    } catch {
      // Ignore kill error
    }
  }, SHUTDOWN_KILL_DELAY_MS).unref();
}

function parsePreflightOutput(stdout) {
  const lines = String(stdout || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return null;
  try {
    const last = JSON.parse(lines[lines.length - 1]);
    if (typeof last.ok === 'boolean') {
      return {
        ok: last.ok,
        code: String(last.code || (last.ok ? 'OK' : 'E_SESSION_NOT_INTERACTIVE')),
        exitCode: Number.isInteger(last.exitCode) ? last.exitCode : (last.ok ? 0 : 1202),
        detail: String(last.detail || ''),
      };
    }
  } catch {
    // Fall through to null
  }
  return null;
}

// Standalone `-PreflightOnly` helper run (used for requests that will be queued).
export function runPreflightOnly(helperPath, runnerPath, cacheDir = '', timeoutMs = PREFLIGHT_TIMEOUT_MS) {
  if (!helperPath || !fs.existsSync(helperPath)) {
    return Promise.resolve({
      ok: false,
      code: 'E_RUNNER_INVALID',
      exitCode: 1204,
      detail: `Helper script missing: ${helperPath}`,
    });
  }
  const args = [...PS_ARGS, helperPath, '-PreflightOnly', '-RunnerPath', runnerPath];
  if (cacheDir) args.push('-CacheDir', cacheDir);
  return new Promise((resolve) => {
    const handleExecResult = (err, stdout, stderr) => {
      if (err && (err.killed || err.signal)) {
        // Timeout is a broker-side availability problem, not an invalid runner.
        resolve(preflightTimeoutResult(timeoutMs));
        return;
      }
      const parsed = parsePreflightOutput(stdout);
      if (parsed) {
        resolve(parsed);
        return;
      }
      resolve({
        ok: false,
        code: 'E_RUNNER_INVALID',
        exitCode: 1204,
        detail: String(stderr || err?.message || 'Pre-flight check failed').trim(),
      });
    };
    try {
      execFile(
        'powershell.exe',
        args,
        { windowsHide: true, timeout: timeoutMs, maxBuffer: 1024 * 1024 },
        handleExecResult
      );
    } catch (err) {
      handleExecResult(err, '', '');
    }
  });
}

export function preflightTimeoutResult(timeoutMs) {
  return {
    ok: false,
    code: 'E_PREFLIGHT_TIMEOUT',
    exitCode: 1203,
    detail: `Pre-flight timed out after ${Math.round((timeoutMs / 1000) * 10) / 10} s (system busy?); retry the request.`,
  };
}

// SYNC-INVARIANT [SYNC-EE-HELPER-HASH]: Canonical deterministic multi-file hash over sidecars/broker/helper/*.cs.
// Matches sidecars/broker/helper_hash.ps1 (Get-BrokerHelperSourceHash) and Install-ElevationRunner.ps1 byte-for-byte.
export function computeHelperSourceSha16(helperDir) {
  if (!helperDir) throw new Error('helperDir is required');
  const dirStat = fs.lstatSync(helperDir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`Invalid helper source directory (symlink or non-directory): ${helperDir}`);
  }

  const csEntries = fs
    .readdirSync(helperDir)
    .filter((name) => name.toLowerCase().endsWith('.cs'))
    .map((name) => ({ name, lower: name.toLowerCase(), filePath: path.join(helperDir, name) }))
    .sort((a, b) => (a.lower < b.lower ? -1 : a.lower > b.lower ? 1 : 0));

  if (csEntries.length === 0) {
    throw new Error(`No *.cs source files found in helper directory: ${helperDir}`);
  }

  const hash = crypto.createHash('sha256');
  for (const entry of csEntries) {
    const fileStat = fs.lstatSync(entry.filePath);
    if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
      throw new Error(`Invalid helper source file (symlink or non-file): ${entry.filePath}`);
    }
    const raw = fs.readFileSync(entry.filePath);
    hash.update(Buffer.from(`${entry.lower}\n${raw.length}\n`, 'utf8'));
    hash.update(raw);
  }
  return hash.digest('hex').slice(0, 16);
}
// END SYNC-INVARIANT [SYNC-EE-HELPER-HASH]

function isUnderProgramFiles(targetPath) {
  if (!targetPath) return false;
  const resolvedLower = path.resolve(targetPath).toLowerCase();
  const roots = [process.env.ProgramFiles, process.env.ProgramW6432]
    .filter((r) => typeof r === 'string' && r.trim() !== '')
    .map((r) => {
      const base = path.resolve(r);
      return (base.endsWith(path.sep) ? base : base + path.sep).toLowerCase();
    });
  return roots.some((prefix) => resolvedLower.startsWith(prefix));
}

function createFailClosedHandle(detail, { onError } = {}, rawErr = null) {
  let killed = false;
  const err = rawErr instanceof Error ? rawErr : new Error(detail);
  const handle = {
    exitCode: 1204,
    killed: false,
    pid: undefined,
    stdin: {
      destroyed: true,
      writable: false,
      write: () => false,
      end: () => {},
      on: () => {},
    },
    sendCmd: () => false,
    kill: () => {
      killed = true;
      handle.killed = true;
      return false;
    },
  };
  queueMicrotask(() => {
    if (!killed) onError?.(err, detail);
  });
  return handle;
}

export function createHelperTransport({
  helperPath,
  helperDir = path.join(__dirname, 'helper'),
  helperPathOverridden = false,
  runnerPath = '',
  cacheDir = '',
  allowNonProgramFilesHelperExe = false,
} = {}) {
  const effectiveHelperPath = helperPath === undefined ? path.join(__dirname, 'broker_helper.ps1') : helperPath;

  let sha16 = '';
  let sourceHashError = null;
  if (!helperPathOverridden) {
    try {
      sha16 = computeHelperSourceSha16(helperDir);
    } catch (err) {
      sourceHashError = err?.message || String(err);
    }
  }

  const exePath =
    !helperPathOverridden && sha16 && runnerPath
      ? path.join(path.dirname(runnerPath), `AgentElevation.Helper.${sha16}.exe`)
      : '';

  function evaluateMode() {
    if (helperPathOverridden) {
      return { mode: 'ps', detail: '' };
    }
    if (sourceHashError) {
      return { mode: 'invalid', detail: `Helper source verification failed: ${sourceHashError}` };
    }
    if (!exePath) {
      return { mode: 'ps', detail: '' };
    }
    if (!allowNonProgramFilesHelperExe && !isUnderProgramFiles(exePath)) {
      return { mode: 'ps', detail: '' };
    }

    let st;
    try {
      st = fs.lstatSync(exePath);
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
        return { mode: 'ps', detail: '' };
      }
      return {
        mode: 'invalid',
        detail: `Helper executable stat failed (${err?.code || 'ERR'}): ${err?.message || exePath}`,
      };
    }

    if (st.isSymbolicLink() || !st.isFile() || st.size <= 0) {
      return {
        mode: 'invalid',
        detail: `Helper executable is invalid (symlink, non-file, or empty): ${exePath}`,
      };
    }

    let realExe;
    try {
      realExe = fs.realpathSync(exePath);
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
        return { mode: 'ps', detail: '' };
      }
      return {
        mode: 'invalid',
        detail: `Helper executable realpath failed (${err?.code || 'ERR'}): ${err?.message || exePath}`,
      };
    }

    if (!pathEq(realExe, path.resolve(exePath))) {
      return {
        mode: 'invalid',
        detail: `Helper executable path contains a reparse point: ${exePath}`,
      };
    }

    return { mode: 'exe', detail: '' };
  }

  function resolvePsArgs(extraArgs) {
    if (Array.isArray(extraArgs)) return extraArgs;
    return cacheDir ? ['-CacheDir', cacheDir] : [];
  }

  function spawnExeWithFallback(psArgs, cbs = {}) {
    const { onEvent, onError, onClose, stderr = 'pipe' } = cbs;
    const queuedWrites = [];
    let spawned = false;
    let ended = false;
    let killed = false;
    let terminalFailure = false;
    let exeAbandoned = false;
    let activeCp = null;

    const flushQueued = (cp) => {
      for (const item of queuedWrites.splice(0)) {
        try {
          cp.stdin?.write(item.data, item.encoding);
        } catch {
          // Ignore write errors
        }
      }
      if (ended) {
        try {
          cp.stdin?.end();
        } catch {
          // Ignore stdin end error
        }
      }
    };

    const startPsFallback = (tailForMissing = '', asyncMode = false) => {
      if (!effectiveHelperPath || !fs.existsSync(effectiveHelperPath)) {
        const missingErr = new Error(`Helper missing: ${effectiveHelperPath}`);
        terminalFailure = true;
        if (asyncMode) {
          onError?.(missingErr, tailForMissing);
        } else {
          queueMicrotask(() => {
            if (!killed) onError?.(missingErr, missingErr.message);
          });
        }
        return false;
      }
      let psCp;
      try {
        psCp = spawn('powershell.exe', [...PS_ARGS, effectiveHelperPath, ...psArgs], {
          windowsHide: true,
          stdio: ['pipe', 'pipe', stderr],
        });
      } catch (psErr) {
        terminalFailure = true;
        if (asyncMode) {
          onError?.(psErr, psErr?.message || tailForMissing);
        } else {
          queueMicrotask(() => {
            if (!killed) onError?.(psErr, psErr?.message || '');
          });
        }
        return false;
      }
      activeCp = psCp;
      attachChildStreams(psCp, {
        onEvent,
        onClose,
        onError: (psErr, psTail) => {
          terminalFailure = true;
          onError?.(psErr, psTail);
        },
      });
      psCp.once('spawn', () => {
        if (killed) {
          try {
            psCp.kill();
          } catch {
            // Ignore kill error
          }
          return;
        }
        spawned = true;
        flushQueued(psCp);
      });
      return true;
    };

    let exeCp = null;
    try {
      exeCp = spawn(exePath, ['--interactive'], {
        windowsHide: true,
        stdio: ['pipe', 'pipe', stderr],
      });
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
        startPsFallback('', false);
      } else {
        return createFailClosedHandle(
          String(err?.message || `Helper spawn failed (${err?.code || 'ERR'}): ${exePath}`),
          cbs,
          err
        );
      }
    }

    if (exeCp) {
      activeCp = exeCp;

      const getExeTail = attachChildStreams(exeCp, {
        onEvent,
        onClose,
        ignoreCheck: () => exeAbandoned,
        onError: (err, tail) => {
          if (!spawned && (err?.code === 'ENOENT' || err?.code === 'ENOTDIR')) {
            exeAbandoned = true;
            startPsFallback(tail, true);
            return;
          }
          terminalFailure = true;
          onError?.(err, tail || getExeTail());
        },
      });

      exeCp.once('spawn', () => {
        if (exeAbandoned) return;
        if (killed) {
          try {
            exeCp.kill();
          } catch {
            // Ignore kill error
          }
          return;
        }
        spawned = true;
        flushQueued(exeCp);
      });
    }

    const stdinProxy = {
      get destroyed() {
        if (killed) return true;
        if (spawned) return Boolean(activeCp?.stdin?.destroyed);
        return ended;
      },
      get writable() {
        if (killed || ended || terminalFailure) return false;
        if (spawned) return Boolean(activeCp?.stdin?.writable);
        return true;
      },
      write(data, encoding) {
        if (killed || ended || terminalFailure) return false;
        if (spawned) return activeCp?.stdin?.write(data, encoding) ?? false;
        queuedWrites.push({ data, encoding });
        return true;
      },
      end() {
        ended = true;
        if (spawned) {
          try {
            activeCp?.stdin?.end();
          } catch {
            // Ignore stdin close error
          }
        }
      },
      on(event, listener) {
        activeCp?.stdin?.on(event, listener);
      },
    };

    return {
      get exitCode() {
        if (terminalFailure) return 1204;
        return activeCp ? activeCp.exitCode : null;
      },
      get killed() {
        return killed || Boolean(activeCp?.killed);
      },
      get pid() {
        return activeCp?.pid;
      },
      stdin: stdinProxy,
      sendCmd(cmdObj) {
        if (killed || ended || terminalFailure) return false;
        if (spawned) return writeCmdDirect(activeCp, cmdObj);
        queuedWrites.push({ data: `${JSON.stringify(cmdObj)}\n`, encoding: 'utf8' });
        return true;
      },
      kill(signal) {
        killed = true;
        try {
          return activeCp?.kill(signal) ?? false;
        } catch {
          return false;
        }
      },
    };
  }

  return {
    get mode() {
      return evaluateMode().mode;
    },
    exePath,
    sha16,

    isAvailable() {
      const state = evaluateMode();
      if (state.mode === 'exe' || state.mode === 'invalid') return true;
      return Boolean(effectiveHelperPath) && fs.existsSync(effectiveHelperPath);
    },

    spawnBuildCache() {
      const state = evaluateMode();
      if (state.mode !== 'ps') return null;
      if (!effectiveHelperPath || !fs.existsSync(effectiveHelperPath)) return null;
      try {
        const args = [...PS_ARGS, effectiveHelperPath, '-BuildCache'];
        if (cacheDir) args.push('-CacheDir', cacheDir);
        const child = spawn('powershell.exe', args, { windowsHide: true, stdio: 'ignore' });
        child.on('error', () => {});
        child.unref?.();
        return child;
      } catch {
        return null;
      }
    },

    runPreflightOnly(timeoutMs = PREFLIGHT_TIMEOUT_MS) {
      const state = evaluateMode();
      if (state.mode === 'invalid') {
        return Promise.resolve({
          ok: false,
          code: 'E_RUNNER_INVALID',
          exitCode: 1204,
          detail: state.detail,
        });
      }
      if (state.mode === 'ps') {
        return runPreflightOnly(effectiveHelperPath, runnerPath, cacheDir, timeoutMs);
      }

      const args = ['--preflight-only', '--runner', runnerPath];
      return new Promise((resolve) => {
        const handleExecResult = (err, stdout, stderr) => {
          if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
            runPreflightOnly(effectiveHelperPath, runnerPath, cacheDir, timeoutMs).then(resolve);
            return;
          }
          if (err && (err.killed || err.signal)) {
            resolve(preflightTimeoutResult(timeoutMs));
            return;
          }
          if (err && (err.code === 'EACCES' || err.code === 'EPERM')) {
            resolve({
              ok: false,
              code: 'E_RUNNER_INVALID',
              exitCode: 1204,
              detail: String(err.message || `Helper executable access denied: ${exePath}`).trim(),
            });
            return;
          }
          const parsed = parsePreflightOutput(stdout);
          if (parsed) {
            resolve(parsed);
            return;
          }
          resolve({
            ok: false,
            code: 'E_RUNNER_INVALID',
            exitCode: 1204,
            detail: String(stderr || err?.message || 'Pre-flight check failed').trim(),
          });
        };
        try {
          execFile(
            exePath,
            args,
            { windowsHide: true, timeout: timeoutMs, maxBuffer: 1024 * 1024 },
            handleExecResult
          );
        } catch (err) {
          handleExecResult(err, '', '');
        }
      });
    },

    spawnHelper(extraArgs, cbs = {}) {
      const state = evaluateMode();
      const psArgs = resolvePsArgs(extraArgs);
      if (state.mode === 'invalid') {
        return createFailClosedHandle(state.detail, cbs);
      }
      if (state.mode === 'ps') {
        if (!effectiveHelperPath || !fs.existsSync(effectiveHelperPath)) {
          return createFailClosedHandle(`Helper missing: ${effectiveHelperPath}`, cbs);
        }
        return spawnHelper(effectiveHelperPath, psArgs, cbs);
      }
      return spawnExeWithFallback(psArgs, cbs);
    },

    sendCmd,
    retireHelper,
  };
}
