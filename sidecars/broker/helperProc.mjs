import fs from 'node:fs';
import readline from 'node:readline';
import { execFile, spawn } from 'node:child_process';
import { truncateUtf8Tail } from './util.mjs';

const PS_ARGS = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File'];
const STDERR_TAIL_BYTES = 1024;
const SHUTDOWN_KILL_DELAY_MS = 1500;
export const PREFLIGHT_TIMEOUT_MS = 8000;

// Spawns the PowerShell helper and feeds each JSON line on its stdout to `onEvent`.
// `onClose(code, stderrTail)` fires after all stdout lines were delivered.
export function spawnHelper(helperPath, extraArgs, { onEvent, onError, onClose, stderr = 'pipe' } = {}) {
  const cp = spawn('powershell.exe', [...PS_ARGS, helperPath, ...extraArgs], {
    windowsHide: true,
    stdio: ['pipe', 'pipe', stderr],
  });
  let stderrTail = '';
  if (cp.stderr) {
    cp.stderr.setEncoding('utf8');
    cp.stderr.on('data', (text) => {
      stderrTail = truncateUtf8Tail(stderrTail + text, STDERR_TAIL_BYTES);
    });
  }
  cp.stdin.on('error', () => {});
  readline.createInterface({ input: cp.stdout, crlfDelay: Infinity }).on('line', (line) => {
    const text = line.trim();
    if (!text) return;
    try {
      onEvent?.(JSON.parse(text));
    } catch {
      // Ignore non-JSON diagnostic noise
    }
  });
  cp.on('error', (err) => onError?.(err, stderrTail));
  cp.on('close', (code) => onClose?.(code, stderrTail));
  return cp;
}

export function sendCmd(cp, cmdObj) {
  if (!cp?.stdin || cp.stdin.destroyed || !cp.stdin.writable) return false;
  try {
    cp.stdin.write(`${JSON.stringify(cmdObj)}\n`, 'utf8');
    return true;
  } catch {
    return false;
  }
}

// Asks the helper to shut down, closes its stdin, and kills it if it lingers.
export function retireHelper(cp) {
  if (!cp) return;
  if (sendCmd(cp, { cmd: 'shutdown' })) {
    try {
      cp.stdin.end();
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

// Standalone `-PreflightOnly` helper run (used for requests that will be queued).
export function runPreflightOnly(helperPath, runnerPath, cacheDir = '', timeoutMs = PREFLIGHT_TIMEOUT_MS) {
  if (!fs.existsSync(helperPath)) {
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
    execFile(
      'powershell.exe',
      args,
      { windowsHide: true, timeout: timeoutMs, maxBuffer: 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err && (err.killed || err.signal)) {
          // Timeout is a broker-side availability problem, not an invalid runner.
          resolve(preflightTimeoutResult(timeoutMs));
          return;
        }
        const lines = String(stdout || '')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        if (lines.length > 0) {
          try {
            const last = JSON.parse(lines[lines.length - 1]);
            if (typeof last.ok === 'boolean') {
              resolve({
                ok: last.ok,
                code: String(last.code || (last.ok ? 'OK' : 'E_SESSION_NOT_INTERACTIVE')),
                exitCode: Number.isInteger(last.exitCode) ? last.exitCode : (last.ok ? 0 : 1202),
                detail: String(last.detail || ''),
              });
              return;
            }
          } catch {
            // Fall through to fail-closed error
          }
        }
        resolve({
          ok: false,
          code: 'E_RUNNER_INVALID',
          exitCode: 1204,
          detail: String(stderr || err?.message || 'Pre-flight check failed').trim(),
        });
      }
    );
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
