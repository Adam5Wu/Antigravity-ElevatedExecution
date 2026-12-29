import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { constructSidecarApp, createSidecarApp, isEntrypoint, readSidecarVersion } from '../../shared/js/sidecarBootstrap.mjs';
import { loadConfig, resolveDataDir, resolveRotateThreshold } from './config.mjs';
import { createAudit } from './audit.mjs';
import { createHelperTransport, PREFLIGHT_TIMEOUT_MS } from './helperProc.mjs';
import { createStateBus } from './stateBus.mjs';
import { createReminder } from './reminder.mjs';
import { createJobs } from './jobs.mjs';
import { createIpcServer } from './ipc.mjs';
import { registerUiApi } from './uiApi.mjs';
import { writeAtomic } from './util.mjs';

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

let cachedUserSid = null;

function resolveUserSidOnce(execFileImpl) {
  return new Promise((resolve, reject) => {
    execFileImpl('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { timeout: 10000, windowsHide: true }, (err, stdout, stderr) => {
      if (err) {
        reject(new Error(`whoami.exe failed: ${String(stderr || err.message || err).trim()}`));
        return;
      }
      const match = String(stdout || '').match(/"(S-1-[0-9-]+)"/);
      if (!match) {
        reject(new Error('whoami.exe did not return a valid Windows user SID.'));
        return;
      }
      resolve(match[1]);
    });
  });
}

async function getCurrentUserSid(execFileImpl = execFile) {
  if (execFileImpl === execFile && cachedUserSid) {
    return cachedUserSid;
  }
  const sid = await resolveUserSidOnce(execFileImpl);
  if (execFileImpl === execFile) {
    cachedUserSid = sid;
  }
  return sid;
}

// Fail-closed ACL hardening: throws if whoami.exe or icacls.exe fails or exits non-zero.
// Must complete BEFORE binding the IPC server or writing runtime.json.
export async function hardenDataDirAcls(dataDir, { execFileImpl = execFile } = {}) {
  const sid = await getCurrentUserSid(execFileImpl);
  await new Promise((resolve, reject) => {
    execFileImpl(
      'icacls.exe',
      [dataDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', `*${sid}:(OI)(CI)F`],
      { timeout: 15000, windowsHide: true },
      (err, _stdout, stderr) => {
        if (err) {
          reject(new Error(`icacls.exe ACL hardening failed for '${dataDir}': ${String(stderr || err.message || err).trim()}`));
          return;
        }
        resolve();
      }
    );
  });
}

export async function startBroker(options = {}) {
  const logger = options.logger || console;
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
  await hardenDataDirAcls(dataDir, { execFileImpl: options.execFile || execFile });
  logger?.info?.(`[broker] Data directory ACLs hardened: ${dataDir}`);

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

  const ipcBearerToken = crypto.randomBytes(32).toString('hex');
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
    verifyAuthenticode: options.verifyAuthenticode,
    logger,
  });
  await new Promise((resolve, reject) => {
    ipcServer.once('error', reject);
    ipcServer.listen(0, '127.0.0.1', () => {
      ipcServer.removeListener('error', reject);
      resolve();
    });
  });
  const ipcPort = ipcServer.address().port;

  const brokerVersion = (() => {
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8'));
      if (typeof pkg?.version === 'string') {
        const normalized = pkg.version.trim().replace(/^v/i, '');
        if (normalized) return normalized;
      }
    } catch {
      // Fallback to shared manifest helper
    }
    return readSidecarVersion(__dirname).replace(/^v/i, '') || null;
  })();

  let cacheWarmup = null;
  if (options.buildCache !== false) {
    cacheWarmup = helperTransport.spawnBuildCache();
  }
  writeAtomic(
    runtimePath,
    JSON.stringify({
      port: ipcPort,
      token: ipcBearerToken,
      pid: process.pid,
      protocolVersion: 2,
      version: brokerVersion,
      startedAt: new Date().toISOString(),
    })
  );
  logger?.info?.(`[broker] IPC listening on 127.0.0.1:${ipcPort} (helper mode=${helperTransport.mode})`);

  const removeRuntimeIfOwned = () => {
    try {
      const current = JSON.parse(fs.readFileSync(runtimePath, 'utf8'));
      if (current?.pid === process.pid && current?.port === ipcPort) fs.rmSync(runtimePath, { force: true });
    } catch {
      // Missing or unreadable runtime.json: nothing to remove
    }
  };

  let shuttingDown = false;
  let onExit = null;
  let webServer = null;
  let webPort = 0;

  async function cleanupBroker(reason = 'shutdown') {
    if (shuttingDown) return;
    shuttingDown = true;
    logger?.info?.(`[broker] Shutting down (${reason})`);

    if (onExit) {
      process.off('exit', onExit);
      onExit = null;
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
  }

  if (registerSignalHandlers) {
    onExit = removeRuntimeIfOwned;
    process.on('exit', onExit);
  }

  const sidecarLifecycle = createSidecarApp({
    createApp: (opts) => constructSidecarApp({ webPort: opts.webPort, uiToken: opts.uiToken }),
    registerRoutes: (app) => {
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
    },
    onServer: (server) => {
      webServer = server;
      webPort = server?.address()?.port ?? 0;
      logger?.info?.(`[broker] Sidecar UI listening on 127.0.0.1:${webPort}`);
    },
    onShutdown: async (_app, reason) => {
      await cleanupBroker(reason);
    },
    logger,
  });

  let started;
  try {
    started = await sidecarLifecycle.start(options);
  } catch (err) {
    await cleanupBroker('startup_error');
    throw err;
  }

  return {
    app: started.app,
    ipcServer,
    ipcPort,
    ipcBearerToken,
    webServer,
    webPort,
    dataDir,
    archiveDir,
    cacheDir,
    close: async () => {
      await started.stop('close');
    },
  };
}

if (isEntrypoint(import.meta.url, process.argv[1])) {
  startBroker().catch((err) => {
    console.error('[broker] Fatal startup failure:', err?.message || err);
    process.exit(1);
  });
}
