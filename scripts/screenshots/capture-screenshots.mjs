import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  createEnvGuard,
  launchBrowser,
  resolveChromiumExecutable,
  shouldFailOnMissingBrowser,
  waitUntil,
} from '../../shared/test/headlessBrowser.mjs';
import {
  capturePanelThemes,
  parseScreenshotArgs,
} from '../../shared/test/screenshotHarness.mjs';
import { readSidecarVersion } from '../../shared/js/sidecarBootstrap.mjs';
import { startBroker } from '../../sidecars/broker/main.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..', '..');

function noOpExecFile(file, _args, optsOrCb, maybeCb) {
  const cb = typeof optsOrCb === 'function' ? optsOrCb : maybeCb;
  if (typeof cb === 'function') {
    if (String(file).toLowerCase().includes('whoami')) {
      cb(null, '"WIN11DEV\\mock","S-1-5-21-0-0-0-1000"\r\n', '');
    } else {
      cb(null, '', '');
    }
  }
}

function createScreenshotHelperTransport(click1RemainingSeconds) {
  return {
    mode: 'fake',
    exePath: '',
    sha16: 'screenshot-stub',
    isAvailable: () => true,
    spawnBuildCache: () => ({ exitCode: 0, kill() {}, unref() {} }),
    runPreflightOnly: async () => ({ ok: true, code: 'OK', exitCode: 0, detail: 'ok' }),
    spawnHelper: (_extraArgs = [], { onEvent, onClose } = {}) => {
      let closed = false;
      let ended = false;
      let exitCode = null;
      const timers = new Set();

      const closeHandle = (code = 0) => {
        if (closed) return;
        closed = true;
        exitCode = code;
        for (const id of timers) clearTimeout(id);
        timers.clear();
        onClose?.(code, '');
      };

      return {
        get exitCode() {
          return exitCode;
        },
        stdin: {
          get destroyed() {
            return closed || ended;
          },
          get writable() {
            return !closed && !ended;
          },
          write: () => !closed && !ended,
          end: () => {
            ended = true;
          },
          on: () => {},
        },
        kill: () => {
          closeHandle(0);
          return true;
        },
        sendCmd: (msg) => {
          if (closed || ended || !msg || typeof msg !== 'object') return false;
          const cmd = String(msg.cmd || '');
          const reqId = String(msg.requestId || '');
          if (cmd === 'shutdown') {
            const id = setTimeout(() => {
              timers.delete(id);
              closeHandle(0);
            }, 0);
            timers.add(id);
            return true;
          }
          if (cmd === 'start_request') {
            const id = setTimeout(() => {
              timers.delete(id);
              if (closed) return;
              onEvent?.({
                event: 'preflight_result',
                requestId: reqId,
                ok: true,
                code: 'OK',
                exitCode: 0,
                detail: 'ok',
              });
              onEvent?.({
                event: 'click1_shown',
                requestId: reqId,
                click1DeadlineAt: Date.now() + click1RemainingSeconds * 1000,
              });
            }, 0);
            timers.add(id);
            return true;
          }
          if (cmd === 'cancel') {
            const id = setTimeout(() => {
              timers.delete(id);
              if (!closed) onEvent?.({ event: 'cancelled', requestId: reqId });
            }, 0);
            timers.add(id);
            return true;
          }
          return true;
        },
      };
    },
    sendCmd: (cp, cmdObj) => (typeof cp?.sendCmd === 'function' ? cp.sendCmd(cmdObj) : false),
    retireHelper: (cp) => {
      if (!cp) return;
      cp.sendCmd?.({ cmd: 'shutdown' });
      cp.stdin?.end?.();
    },
  };
}

async function openSseRequest(broker, payload, controllers) {
  const ac = new AbortController();
  controllers.push(ac);
  const resp = await fetch(`http://127.0.0.1:${broker.ipcPort}/ipc/requests`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${broker.ipcBearerToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
    signal: ac.signal,
  });
  assert.equal(resp.status, 200, `Expected 200 SSE response, got ${resp.status}`);
  resp.text().catch(() => {});
  return resp;
}

async function postState(broker, uiToken) {
  const resp = await fetch(`http://127.0.0.1:${broker.webPort}/api/state`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Sidecar-Token': uiToken,
    },
    body: '{}',
  });
  assert.equal(resp.status, 200);
  return resp.json();
}

async function main() {
  const { checkOnly, outDir, theme, scale } = parseScreenshotArgs(process.argv.slice(2));
  const browserExe = resolveChromiumExecutable();
  if (!browserExe) {
    if (shouldFailOnMissingBrowser()) {
      throw new Error('No Chromium/Chrome/Edge executable found.');
    }
    console.log('[SKIP] No Chromium/Chrome/Edge executable found');
    process.exit(0);
  }

  const mockData = JSON.parse(fs.readFileSync(path.join(__dirname, 'mock-data.json'), 'utf8'));
  const expectedVersion = readSidecarVersion(path.join(repoRoot, 'sidecars', 'broker'));
  assert.match(expectedVersion, /^v\d+\.\d+\.\d+/);
  const resolvedOutDir = outDir ? path.resolve(outDir) : path.join(repoRoot, 'assets');
  const outDark = theme === 'dark' || theme === 'both' ? path.join(resolvedOutDir, 'panel-dark.png') : null;
  const outLight = theme === 'light' || theme === 'both' ? path.join(resolvedOutDir, 'panel-light.png') : null;
  const themes = theme === 'both' ? ['dark', 'light'] : [theme];

  const envGuard = createEnvGuard([
    'ANTIGRAVITY_AGENTAPI_EXE',
    'ANTIGRAVITY_APP_DATA_DIR',
    'ANTIGRAVITY_EXECUTABLE_DATA_DIR',
  ]);
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ee-panel-shots-'));
  const dataDir = path.join(tempRoot, 'data');
  fs.mkdirSync(dataDir, { recursive: true });

  let broker = null;
  let browser = null;
  const sseControllers = [];

  try {
    delete process.env.ANTIGRAVITY_AGENTAPI_EXE;
    process.env.ANTIGRAVITY_APP_DATA_DIR = path.join(tempRoot, 'app-data');
    delete process.env.ANTIGRAVITY_EXECUTABLE_DATA_DIR;

    fs.writeFileSync(
      path.join(dataDir, 'config.json'),
      JSON.stringify(mockData.config || { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 }, null, 2),
      'utf8',
    );
    const auditLines = (mockData.audit || []).map((entry) => JSON.stringify(entry)).join('\n');
    fs.writeFileSync(path.join(dataDir, 'audit.jsonl'), auditLines ? `${auditLines}\n` : '', 'utf8');

    const uiToken = crypto.randomBytes(16).toString('hex');
    const click1Remaining = Number(mockData.activeRequest?.click1RemainingSeconds ?? 283);
    const fakeTransport = createScreenshotHelperTransport(click1Remaining);

    broker = await startBroker({
      dataDir,
      webPort: 0,
      uiToken,
      buildCache: false,
      registerSignalHandlers: false,
      execFile: noOpExecFile,
      verifyAuthenticode: async () => 'Microsoft Windows',
      helperTransport: fakeTransport,
      logger: { info() {}, warn() {}, error() {} },
    });

    const activePayload = { ...mockData.activeRequest };
    delete activePayload.click1RemainingSeconds;
    await openSseRequest(broker, activePayload, sseControllers);

    await waitUntil(async () => {
      const st = await postState(broker, uiToken);
      return st.activeJob?.state === 'AWAITING_CLICK1' && st.activeJob?.click1Shown === true;
    }, { message: 'active job awaiting Click-1' });

    await openSseRequest(broker, mockData.queuedRequest, sseControllers);
    await waitUntil(async () => {
      const st = await postState(broker, uiToken);
      return Array.isArray(st.queue) && st.queue.length === 1 && Array.isArray(st.audit) && st.audit.length === 2;
    }, { message: 'queued job and audit entries present' });

    browser = await launchBrowser({ executablePath: browserExe, viewport: { width: 460, height: 720 } });
    const baseUrl = `http://127.0.0.1:${broker.webPort}/`;

    const shots = await capturePanelThemes({
      browser,
      url: baseUrl,
      token: uiToken,
      outDark,
      outLight,
      width: 460,
      minHeight: 720,
      deviceScaleFactor: scale,
      fullPage: true,
      scrollContainerSelector: '#main-scroll',
      checkOnly,
      artifactName: 'ee-panel-screenshot',
      themes,
      setupPage: async (page) => {
        await page.waitForSelector('#active-card', { visible: true });
        await page.waitForSelector('#queue-section', { visible: true });
        await page.waitFor(
          () =>
            document.querySelectorAll('#audit-list .audit-item').length === 2 &&
            /Auto-cancels in \d{2}:\d{2}/.test(document.getElementById('countdown-text')?.textContent || ''),
          { message: 'panel active job, queue, audit, and countdown rendered' },
        );
      },
      beforeThemeCapture: async (page) => {
        await page.evaluate(() => {
          if (typeof window.__eeRestoreTimers === 'function') {
            window.__eeRestoreTimers();
          }
        });
        await page.waitFor(
          () => /Auto-cancels in \d{2}:\d{2}/.test(document.getElementById('countdown-text')?.textContent || ''),
          { message: 'countdown text visible before freeze' },
        );
        await page.evaluate(() => {
          const origDateNow = Date.now;
          const origSetInterval = window.setInterval;
          if (typeof window.__eeFrozenNowMs !== 'number') {
            window.__eeFrozenNowMs = origDateNow.call(Date);
          }
          const frozenNow = window.__eeFrozenNowMs;
          Date.now = () => frozenNow;
          window.setInterval = () => 0;
          window.__eeRestoreTimers = () => {
            Date.now = origDateNow;
            window.setInterval = origSetInterval;
          };
        });
      },
      assertDom: async (page) => {
        const snap = await page.evaluate(() => ({
          version: document.getElementById('panel-version')?.textContent?.trim() || '',
          stateBadge: document.getElementById('active-state-badge')?.textContent?.trim() || '',
          target: document.getElementById('active-target')?.textContent?.trim() || '',
          queueCount: document.getElementById('queue-count-badge')?.textContent?.trim() || '',
          auditCount: document.getElementById('audit-count-badge')?.textContent?.trim() || '',
          activeHidden: document.getElementById('active-card')?.classList.contains('hidden') ?? true,
          emptyHidden: document.getElementById('empty-state')?.classList.contains('hidden') ?? false,
        }));
        assert.equal(snap.version, expectedVersion, `Expected #panel-version ${expectedVersion}, got ${snap.version}`);
        assert.equal(snap.stateBadge, 'AWAITING_CLICK1');
        assert.ok(snap.target.includes('netsh.exe'), `Expected netsh.exe in #active-target, got: ${snap.target}`);
        assert.ok(snap.target.includes('Microsoft Windows'), `Expected Microsoft Windows in #active-target, got: ${snap.target}`);
        assert.equal(snap.queueCount, '1');
        assert.equal(snap.auditCount, '2');
        assert.equal(snap.activeHidden, false);
        assert.equal(snap.emptyHidden, true);
        await page.assertNoHorizontalOverflow();
      },
    });

    const summary = [];
    if (shots.darkBuffer) summary.push(`dark=${shots.darkBuffer.length}B`);
    if (shots.lightBuffer) summary.push(`light=${shots.lightBuffer.length}B`);
    console.log(`[${checkOnly ? 'CHECK' : 'CAPTURED'}] EE panel (${summary.join(', ')})`);
  } finally {
    for (const ac of sseControllers) {
      try {
        ac.abort();
      } catch {}
    }
    if (browser) {
      await browser.close();
    }
    if (broker) {
      broker.webServer?.closeAllConnections?.();
      broker.ipcServer?.closeAllConnections?.();
      await broker.close();
    }
    envGuard.restore();
    fs.rmSync(tempRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
}

main().catch((err) => {
  console.error('[capture-screenshots] Failed:', err?.stack || err?.message || err);
  process.exit(1);
});
