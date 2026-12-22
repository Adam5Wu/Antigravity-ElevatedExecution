import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { SidecarApp } from 'sidecar_sdk';
import { loadConfig, resolveDataDir, resolveRotateThreshold } from './config.mjs';
import { createAudit } from './audit.mjs';
import { createHelperTransport, PREFLIGHT_TIMEOUT_MS } from './helperProc.mjs';
import { createStateBus } from './stateBus.mjs';
import { createReminder } from './reminder.mjs';
import { createJobs } from './jobs.mjs';
import { createIpcServer } from './ipc.mjs';
import { registerUiApi } from './uiApi.mjs';
import { pathEq, writeAtomic } from './util.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFAULT_RUNNER_PATH = 'C:\\Program Files\\AgentElevation\\Invoke-ElevatedRunner.ps1';
const AUDIT_ROTATE_MAX_LINES = 200;
const AUDIT_ROTATE_MAX_BYTES = 5 * 1024 * 1024;

function ensureDataDirsAndSweep(dataDir, stagedDir, runtimePath) {
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(stagedDir, { recursive: true });
  // Best-effort sweep of stale staged manifests and runtime.json
  for (const entry of fs.readdirSync(stagedDir)) {
    try {
      fs.rmSync(path.join(stagedDir, entry), { recursive: true, force: true });
    } catch {
      // Best-effort
    }
  }
  try {
    fs.rmSync(runtimePath, { force: true });
  } catch {
    // Best-effort
  }
}

let cachedUserSidPromise = null;

function getCurrentUserSid() {
  if (!cachedUserSidPromise) {
    cachedUserSidPromise = new Promise((resolve) => {
      execFile('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { timeout: 1000, windowsHide: true }, (err, stdout) => {
        const match = !err && String(stdout || '').match(/"(S-1-[0-9-]+)"/);
        resolve(match ? match[1] : null);
      });
    });
  }
  return cachedUserSidPromise;
}

// Best-effort ACL hardening; resolves (never rejects) once icacls has finished so the bearer
// token in runtime.json is only written after the data directory is locked down.
function hardenDataDirAcls(dataDir) {
  return getCurrentUserSid().then((sid) => {
    if (!sid) return;
    return new Promise((resolve) => {
      execFile(
        'icacls.exe',
        [dataDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', `*${sid}:(OI)(CI)F`],
        { timeout: 1500, windowsHide: true },
        () => resolve()
      );
    });
  });
}

// SidecarApp reads its port/token from the environment; apply the overrides only while constructing it.
function createSidecarApp(options) {
  const hasWebPort = options.webPort !== undefined && options.webPort !== null;
  const hasUiToken = options.uiToken !== undefined && options.uiToken !== null;
  if (!hasWebPort && !hasUiToken) return new SidecarApp();

  const keys = [
    'ANTIGRAVITY_LS_ADDRESS',
    'ANTIGRAVITY_CSRF_TOKEN',
    'ANTIGRAVITY_SIDECAR_WEB_PORT',
    'ANTIGRAVITY_SIDECAR_UI_TOKEN',
  ];
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  try {
    process.env.ANTIGRAVITY_LS_ADDRESS ||= '127.0.0.1:1';
    process.env.ANTIGRAVITY_CSRF_TOKEN ||= 'sidecar-local';
    if (hasWebPort) process.env.ANTIGRAVITY_SIDECAR_WEB_PORT = String(options.webPort);
    if (hasUiToken) process.env.ANTIGRAVITY_SIDECAR_UI_TOKEN = String(options.uiToken);
    return new SidecarApp();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

export async function startBroker(options = {}) {
  const dataDir = options.dataDir ? path.resolve(options.dataDir) : resolveDataDir();
  const stagedDir = path.join(dataDir, 'staged');
  const archiveDir = path.join(dataDir, 'archives');
  const runtimePath = path.join(dataDir, 'runtime.json');
  const configPath = path.join(dataDir, 'config.json');
  const runnerPath = options.runnerPath || process.env.ELEVATED_EXEC_RUNNER_PATH || DEFAULT_RUNNER_PATH;
  const helperPathOverridden = Boolean(options.helperPath);
  const helperPath = options.helperPath || path.join(__dirname, 'broker_helper.ps1');
  const helperDir = options.helperDir || path.join(__dirname, 'helper');
  const cacheDir = options.cacheDir ? path.resolve(options.cacheDir) : path.join(dataDir, 'bin');
  const helperTransport = options.helperTransport || createHelperTransport({
    helperPath,
    helperDir,
    helperPathOverridden,
    runnerPath,
    cacheDir,
    allowNonProgramFilesHelperExe: Boolean(options.allowNonProgramFilesHelperExe),
  });
  const preflightTimeoutMs =
    Number.isFinite(Number(options.preflightTimeoutMs)) && Number(options.preflightTimeoutMs) > 0
      ? Math.trunc(Number(options.preflightTimeoutMs))
      : PREFLIGHT_TIMEOUT_MS;
  const spawnExplorer = typeof options.spawnExplorer === 'function' ? options.spawnExplorer : spawn;
  const openArchiveDir = typeof options.openArchiveDir === 'function'
    ? options.openArchiveDir
    : (dir) => {
        const child = spawnExplorer('explorer.exe', [dir], { detached: true, stdio: 'ignore', windowsHide: false });
        child?.unref?.();
        return child;
      };
  const registerSignalHandlers = options.registerSignalHandlers ?? true;

  ensureDataDirsAndSweep(dataDir, stagedDir, runtimePath);
  const aclHardening = hardenDataDirAcls(dataDir);

  const config = loadConfig(configPath);
  const audit = createAudit({
    dataDir,
    archiveDir,
    maxLines: resolveRotateThreshold(options.auditRotateMaxLines, process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES, AUDIT_ROTATE_MAX_LINES),
    maxBytes: resolveRotateThreshold(options.auditRotateMaxBytes, process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES, AUDIT_ROTATE_MAX_BYTES),
  });
  const bus = createStateBus();

  // jobs and reminder reference each other; both are only called after wiring completes.
  const reminder = createReminder({
    config,
    helperPath,
    helperTransport,
    runnerPath,
    cacheDir,
    reminderIntervalMs: options.reminderIntervalMs,
    context: () => ({ active: jobs.active, queueLength: jobs.queue.length, stopped: jobs.stopped }),
    onChange: bus.bump,
  });
  const jobs = createJobs({
    config,
    helperPath,
    helperTransport,
    runnerPath,
    cacheDir,
    audit,
    reminder,
    onChange: bus.bump,
    onOutput: bus.bumpSoon,
    preflightTimeoutMs,
    click1BackupSlackStartMs: options.click1BackupSlackStartMs,
    click1BackupSlackShownMs: options.click1BackupSlackShownMs,
  });

  let ipcBearerToken = '';
  const ipcServer = createIpcServer({
    jobs,
    getToken: () => ipcBearerToken,
    stagedDir,
    helperPath,
    helperTransport,
    runnerPath,
    cacheDir,
    getClick1TimeoutSeconds: () => Number(config.click1TimeoutSeconds) || 0,
    preflightTimeoutMs,
  });
  await new Promise((resolve, reject) => {
    ipcServer.once('error', reject);
    ipcServer.listen(0, '127.0.0.1', () => {
      ipcServer.removeListener('error', reject);
      resolve();
    });
  });
  const ipcPort = ipcServer.address().port;
  ipcBearerToken = crypto.randomBytes(32).toString('hex');

  await aclHardening;
  let cacheWarmup = null;
  if (options.buildCache !== false) {
    cacheWarmup = helperTransport.spawnBuildCache();
  }
  writeAtomic(
    runtimePath,
    JSON.stringify({ port: ipcPort, token: ipcBearerToken, pid: process.pid, startedAt: new Date().toISOString() })
  );

  const app = createSidecarApp(options);
  registerUiApi(app, {
    jobs,
    audit,
    reminder,
    config,
    configPath,
    bus,
    openArchiveDir,
    webRoot: __dirname,
    logoPath: path.resolve(__dirname, '..', '..', 'assets', 'logo.svg'),
    assetVersion: Date.now().toString(36),
  });

  const removeRuntimeIfOwned = () => {
    try {
      const current = JSON.parse(fs.readFileSync(runtimePath, 'utf8'));
      if (current?.pid === process.pid && current?.port === ipcPort) fs.rmSync(runtimePath, { force: true });
    } catch {
      // Missing or unreadable runtime.json: nothing to remove
    }
  };

  let shuttingDown = false;
  let onSigInt = null;
  let onSigTerm = null;
  let onExit = null;

  async function shutdown({ exitProcess = true } = {}) {
    if (shuttingDown) return;
    shuttingDown = true;

    if (registerSignalHandlers) {
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
      process.off('exit', onExit);
    }

    try {
      if (cacheWarmup?.exitCode === null) cacheWarmup.kill();
    } catch {
      // Already gone
    }
    jobs.shutdown();
    bus.close();
    removeRuntimeIfOwned();

    try {
      ipcServer.close();
    } catch {
      // Already closed
    }
    try {
      await app.close();
    } catch {
      // Already closed
    }
    if (exitProcess) process.exit(0);
  }

  if (registerSignalHandlers) {
    onSigInt = () => shutdown({ exitProcess: true });
    onSigTerm = () => shutdown({ exitProcess: true });
    onExit = removeRuntimeIfOwned;
    process.on('SIGINT', onSigInt);
    process.on('SIGTERM', onSigTerm);
    process.on('exit', onExit);
  }

  const webServer = await app.run();

  return {
    app,
    ipcServer,
    ipcPort,
    ipcBearerToken,
    webServer,
    webPort: webServer.address()?.port ?? 0,
    dataDir,
    archiveDir,
    cacheDir,
    close: () => shutdown({ exitProcess: false }),
  };
}

function isEntrypoint() {
  if (!process.argv[1]) return false;
  let argPath;
  let selfPath;
  try {
    argPath = fs.realpathSync(process.argv[1]);
    selfPath = fs.realpathSync(__filename);
  } catch {
    argPath = path.resolve(process.argv[1]);
    selfPath = path.resolve(__filename);
  }
  return pathEq(argPath, selfPath);
}

if (isEntrypoint()) {
  await startBroker();
}
