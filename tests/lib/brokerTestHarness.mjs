import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { spawn } from 'node:child_process';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { orderItems, resolveTestOrder } from '../../shared/test/orderGuard.mjs';

export function parseSuiteArgs(argv) {
  const opts = { repoRoot: '', jsonReport: '' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--repo-root' && i + 1 < argv.length) opts.repoRoot = argv[++i];
    else if (a === '--json-report' && i + 1 < argv.length) opts.jsonReport = argv[++i];
  }
  if (!opts.repoRoot) {
    opts.repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
  }
  return opts;
}

export function createSuiteRunner(moduleName) {
  const results = [];
  const SKIP_MARKER = '__TESTKIT_SKIP__:';
  const registeredCases = [];
  const suiteT0 = Date.now();

  function parseIdParts(id) {
    let m = id.match(/^A(\d+)-T(\d+)-/);
    if (m) return { area: m[1], tier: m[2] };
    m = id.match(/^A(\d+)-([A-Z]+)-/);
    if (m) return { area: m[1], tier: m[2] };
    throw new Error(`Unrecognized test id format: ${id}`);
  }

  function runCase(id, name, fn, caseOpts = {}) {
    registeredCases.push({
      index: registeredCases.length,
      id,
      name,
      fn,
      serial: Boolean(caseOpts.serial),
    });
  }

  async function executeRegisteredCase({ id, name, fn }) {
    const t0 = Date.now();
    const { area, tier } = parseIdParts(id);
    let status = 'PASS';
    let detail = '';
    try {
      detail = (await fn()) || 'OK';
    } catch (err) {
      const msg = err && err.message ? String(err.message) : String(err);
      if (msg.startsWith(SKIP_MARKER)) {
        status = 'SKIP';
        detail = msg.slice(SKIP_MARKER.length);
      } else {
        status = 'FAIL';
        detail = msg;
      }
    }
    const durationMs = Date.now() - t0;
    const record = { id, area, tier, name, status, passed: status !== 'FAIL', detail, durationMs };
    const tierLabel = /^\d+$/.test(tier) ? `Tier ${tier}` : tier;
    const logLine = `[${status}] ${id} (Area ${area} / ${tierLabel}) ${name} - ${detail} (${durationMs} ms)`;
    return { record, logLine };
  }

  async function runAndFinish({ jsonReport = '', concurrency = 4, priorityIds = [], onFinally = null } = {}) {
    let exitCode = 1;
    try {
      const orderCfg = resolveTestOrder(process.env);
      const slots = new Array(registeredCases.length);
      let nextPrint = 0;
      const flushLogs = () => {
        while (nextPrint < slots.length && slots[nextPrint]) {
          results.push(slots[nextPrint].record);
          console.log(slots[nextPrint].logLine);
          nextPrint++;
        }
      };

      let parallel = registeredCases.filter((c) => !c.serial);
      let serial = registeredCases.filter((c) => c.serial);
      if (orderCfg.mode === 'canonical') {
        const heavyPriority = new Map(priorityIds.map((id, idx) => [id, idx]));
        parallel.sort((a, b) => {
          const pa = heavyPriority.has(a.id) ? heavyPriority.get(a.id) : 1000 + a.index;
          const pb = heavyPriority.has(b.id) ? heavyPriority.get(b.id) : 1000 + b.index;
          return pa - pb;
        });
      } else {
        parallel = orderItems(parallel, { mode: orderCfg.mode, seed: orderCfg.seed, salt: `${moduleName}:parallel` });
        serial = orderItems(serial, { mode: orderCfg.mode, seed: orderCfg.seed, salt: `${moduleName}:serial` });
      }

      const execIndexByCase = new Map([...parallel, ...serial].map((c, idx) => [c, idx]));

      let cursor = 0;
      const workers = Array.from({ length: Math.min(concurrency, parallel.length) }, async () => {
        while (cursor < parallel.length) {
          const c = parallel[cursor++];
          slots[execIndexByCase.get(c)] = await executeRegisteredCase(c);
          flushLogs();
        }
      });
      await Promise.all(workers);

      for (const c of serial) {
        slots[execIndexByCase.get(c)] = await executeRegisteredCase(c);
        flushLogs();
      }

      const total = results.length;
      const failedCount = results.filter((r) => r.status === 'FAIL').length;
      const skippedCount = results.filter((r) => r.status === 'SKIP').length;
      const passedCount = total - failedCount - skippedCount;

      if (jsonReport) {
        fs.mkdirSync(path.dirname(path.resolve(jsonReport)), { recursive: true });
        fs.writeFileSync(
          jsonReport,
          JSON.stringify(
            {
              module: moduleName,
              summary: { total, passed: passedCount, failed: failedCount, skipped: skippedCount },
              results,
            },
            null,
            2
          ),
          'utf8'
        );
      }

      console.log(
        `${moduleName} Summary: ${passedCount}/${total} passed (${failedCount} failed, ${skippedCount} skipped) in ${Date.now() - suiteT0} ms`
      );
      exitCode = failedCount > 0 || total === 0 ? 1 : 0;
    } finally {
      if (typeof onFinally === 'function') {
        await onFinally();
      }
    }
    process.exit(exitCode);
  }

  return { runCase, runAndFinish };
}

export function runPs(psScript) {
  return new Promise((resolve, reject) => {
    const b64 = Buffer.from(psScript, 'utf16le').toString('base64');
    const child = spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', b64], {
      windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => {
      stdout += d.toString('utf8');
    });
    child.stderr.on('data', (d) => {
      stderr += d.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

export function createFakeHelperTransport(stubOpts = {}) {
  const cacheDir = stubOpts.cacheDir || '';
  const spawnLog = Array.isArray(stubOpts.spawnLog) ? stubOpts.spawnLog : null;
  const reminderTimes = Array.isArray(stubOpts.reminderTimes) ? stubOpts.reminderTimes : null;
  const capturedCommands = Array.isArray(stubOpts.capturedCommands) ? stubOpts.capturedCommands : null;
  const recordSpawn = (tag, dir = cacheDir) => {
    const line = `${tag}|${dir}`;
    if (spawnLog) spawnLog.push(line);
  };
  const evalPreflight = (pfOpt, timeoutMs = 8000) => {
    if (pfOpt === 'fail-1202') {
      return Promise.resolve({ ok: false, code: 'E_SESSION_NOT_INTERACTIVE', exitCode: 1202, detail: 'stub locked' });
    }
    if (pfOpt === 'fail-1204') {
      return Promise.resolve({ ok: false, code: 'E_RUNNER_INVALID', exitCode: 1204, detail: 'stub invalid runner' });
    }
    if (pfOpt && typeof pfOpt === 'object' && pfOpt.sleepMs) {
      const sleepMs = Math.trunc(pfOpt.sleepMs);
      if (timeoutMs > 0 && sleepMs > timeoutMs) {
        return new Promise((resolve) => {
          setTimeout(
            () =>
              resolve({
                ok: false,
                code: 'E_PREFLIGHT_TIMEOUT',
                exitCode: 1203,
                detail: `Pre-flight timed out after ${Math.round((timeoutMs / 1000) * 10) / 10} s`,
              }),
            timeoutMs
          ).unref();
        });
      }
      return new Promise((resolve) => {
        setTimeout(() => resolve({ ok: true, code: 'OK', exitCode: 0, detail: 'late' }), sleepMs).unref();
      });
    }
    return Promise.resolve({ ok: true, code: 'OK', exitCode: 0, detail: 'stub' });
  };

  return {
    mode: 'fake',
    exePath: '',
    sha16: 'stub',
    isAvailable: () => stubOpts.available !== false,
    spawnBuildCache: () => {
      recordSpawn('BUILD_CACHE', cacheDir);
      return { exitCode: 0, kill() {}, unref() {} };
    },
    runPreflightOnly: (timeoutMs = 8000) => {
      recordSpawn('PREFLIGHT_ONLY', cacheDir);
      const pfOpt = stubOpts.preflightOnly !== undefined ? stubOpts.preflightOnly : stubOpts.preflight;
      return evalPreflight(pfOpt, timeoutMs);
    },
    spawnHelper: (extraArgs = [], { onEvent, onClose } = {}) => {
      const argIdx = Array.isArray(extraArgs) ? extraArgs.indexOf('-CacheDir') : -1;
      const argCacheDir = argIdx >= 0 && argIdx + 1 < extraArgs.length ? extraArgs[argIdx + 1] : cacheDir;
      const reasons = new Map();
      const timers = new Set();
      let ended = false;
      let closed = false;
      let exitCode = null;

      const schedule = (ms, fn) => {
        const id = setTimeout(() => {
          timers.delete(id);
          if (!closed) fn();
        }, ms);
        timers.add(id);
        return id;
      };
      const emit = (ev) => {
        if (!closed) onEvent?.(ev);
      };
      const closeHandle = (code = 0) => {
        if (closed) return;
        closed = true;
        exitCode = code;
        for (const id of timers) clearTimeout(id);
        timers.clear();
        onClose?.(code, '');
      };

      const handle = {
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
          closeHandle(1);
          return true;
        },
        sendCmd: (msg) => {
          if (closed || ended || !msg || typeof msg !== 'object') return false;
          if (capturedCommands) capturedCommands.push(msg);
          const cmd = String(msg.cmd || '');
          const reqId = String(msg.requestId || '');
          if (cmd === 'shutdown') {
            schedule(0, () => closeHandle(0));
            return true;
          }
          if (cmd === 'start_request') {
            recordSpawn('INTERACTIVE', argCacheDir);
            const reason = String(msg.reason || '');
            const timeoutSec = Number(msg.click1TimeoutSeconds || 0);
            const pfOpt = stubOpts.preflight;
            const afterPreflight = () => {
              if (pfOpt === 'fail-1202') {
                emit({
                  event: 'preflight_result',
                  requestId: reqId,
                  ok: false,
                  code: 'E_SESSION_NOT_INTERACTIVE',
                  exitCode: 1202,
                  detail: 'stub locked',
                });
                return;
              }
              if (pfOpt === 'fail-1204') {
                emit({
                  event: 'preflight_result',
                  requestId: reqId,
                  ok: false,
                  code: 'E_RUNNER_INVALID',
                  exitCode: 1204,
                  detail: 'stub invalid runner',
                });
                return;
              }
              emit({
                event: 'preflight_result',
                requestId: reqId,
                ok: true,
                code: 'OK',
                exitCode: 0,
                detail: pfOpt?.sleepMs ? 'late' : 'stub',
              });

              if (stubOpts.autoApprove) {
                emit({ event: 'click1_shown', requestId: reqId });
                emit({ event: 'uac_started', requestId: reqId });
                emit({ event: 'runner_connected', requestId: reqId });
                if (reason.includes('BIG_OUT')) {
                  emit({ event: 'stdout', requestId: reqId, text: 'OLD_HEAD_' + '状态'.repeat(1500) + '_FINAL_TAIL\n' });
                } else {
                  emit({ event: 'stdout', requestId: reqId, text: `out-${reqId}\n` });
                }
                if (reason.includes('EXIT_NO_CODE')) emit({ event: 'exit', requestId: reqId });
                else if (reason.includes('EXIT_STR_CODE')) emit({ event: 'exit', requestId: reqId, exitCode: '0' });
                else if (reason.includes('EXIT_FLOAT_CODE')) emit({ event: 'exit', requestId: reqId, exitCode: 1.5 });
                else emit({ event: 'exit', requestId: reqId, exitCode: 0 });
                return;
              }

              let delayMs = 0;
              if (reason.includes('SLOW_START')) delayMs = stubOpts.slowStartDelayMs ?? 1500;
              else if (reason.includes('OMIT_DEADLINE')) delayMs = stubOpts.omitDeadlineDelayMs ?? 50;
              else if (stubOpts.sendClick1Deadline) delayMs = stubOpts.click1DelayMs ?? 600;

              const emitClick1 = () => {
                if (reason.includes('OMIT_DEADLINE') || !stubOpts.sendClick1Deadline) {
                  emit({ event: 'click1_shown', requestId: reqId });
                } else {
                  emit({ event: 'click1_shown', requestId: reqId, click1DeadlineAt: Date.now() + timeoutSec * 1000 });
                }
                reasons.set(reqId, reason);
              };
              if (delayMs > 0) schedule(delayMs, emitClick1);
              else emitClick1();
            };

            if (pfOpt && typeof pfOpt === 'object' && pfOpt.sleepMs) {
              schedule(Math.trunc(pfOpt.sleepMs), afterPreflight);
            } else {
              schedule(0, afterPreflight);
            }
            return true;
          }

          if (cmd === 'approve') {
            const r = reasons.get(reqId) || '';
            schedule(0, () => {
              emit({ event: 'uac_started', requestId: reqId });
              if (r.includes('UAC_DENY')) {
                emit({ event: 'uac_denied', requestId: reqId });
              } else if (r.includes('PRECONNECT_EXIT')) {
                emit({ event: 'runner_preconnect_exit', requestId: reqId, exitCode: 7 });
              } else if (r.includes('SHA_MISMATCH')) {
                emit({ event: 'runner_error', requestId: reqId, code: 'SHA256_MISMATCH', detail: 'tampered manifest' });
              } else if (r.includes('AWAIT_UAC_HANG')) {
                // Hold in AWAITING_UAC until cancel/shutdown
              } else if (r.includes('CHATTY')) {
                emit({ event: 'runner_connected', requestId: reqId });
                for (let i = 1; i <= 300; i++) emit({ event: 'stdout', requestId: reqId, text: `line-${i}\n` });
                emit({ event: 'stderr', requestId: reqId, text: 'err-line\n' });
                const pad = 'P'.repeat(16384);
                for (let i = 1; i <= 40; i++) emit({ event: 'stdout', requestId: reqId, text: pad });
              } else {
                emit({ event: 'runner_connected', requestId: reqId });
                if (r.includes('DELAY_EXIT')) {
                  schedule(stubOpts.delayExitMs ?? 1500, () => {
                    emit({ event: 'stdout', requestId: reqId, text: `done-${reqId}\n` });
                    emit({ event: 'exit', requestId: reqId, exitCode: 0 });
                  });
                } else if (r.includes('RUN_QUICK')) {
                  emit({ event: 'stdout', requestId: reqId, text: `quick-${reqId}\n` });
                  emit({ event: 'exit', requestId: reqId, exitCode: 0 });
                }
              }
            });
            return true;
          }

          if (cmd === 'show_reminder') {
            schedule(0, () => {
              if (reminderTimes) reminderTimes.push(Date.now());
              const count = reminderTimes ? reminderTimes.length : 0;
              emit({ event: 'reminder_shown' });
              const dismissMs = Number(stubOpts.dismissFirstReminderMs || 0);
              if (dismissMs > 0 && count === 1) {
                schedule(dismissMs, () => emit({ event: 'reminder_dismissed' }));
              }
            });
            return true;
          }

          if (cmd === 'deny') {
            schedule(0, () => emit({ event: 'click1_decision', requestId: reqId, decision: 'deny' }));
            return true;
          }
          if (cmd === 'cancel') {
            schedule(0, () => emit({ event: 'cancelled', requestId: reqId }));
            return true;
          }
          if (cmd === 'kill') {
            schedule(0, () => emit({ event: 'killed', requestId: reqId }));
            return true;
          }
          return true;
        },
      };
      return handle;
    },
    sendCmd: (cp, cmdObj) => (typeof cp?.sendCmd === 'function' ? cp.sendCmd(cmdObj) : false),
    retireHelper: (cp) => {
      if (!cp) return;
      cp.sendCmd?.({ cmd: 'shutdown' });
      cp.stdin?.end?.();
    },
  };
}

export async function postUiJson(port, uiToken, apiPath, body) {
  const headers = { 'Content-Type': 'application/json' };
  if (uiToken) headers['X-Sidecar-Token'] = uiToken;
  const r = await fetch(`http://127.0.0.1:${port}${apiPath}`, {
    method: 'POST',
    headers,
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  let json = null;
  try {
    json = await r.json();
  } catch {}
  return { status: r.status, json };
}

export async function watchStreamUntil(port, uiToken, startSeq, predicate, timeoutMs = 45000) {
  let cursorSeq = startSeq;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const remaining = Math.max(200, deadline - Date.now());
    const resp = await postUiJson(port, uiToken, '/api/stream', {
      sinceSeq: cursorSeq,
      waitMs: Math.min(remaining, 5000),
    });
    assert.equal(resp.status, 200);
    if (resp.json.seq > cursorSeq) cursorSeq = resp.json.seq;
    if (resp.json.changed && predicate(resp.json)) return resp.json;
  }
  throw new Error(`Timed out waiting for /api/stream predicate after seq=${startSeq}`);
}

export async function createWithBroker(repoRoot) {
  const mainMjsPath = path.join(repoRoot, 'sidecars', 'broker', 'main.mjs');
  const { startBroker, hardenDataDirAcls } = await import(pathToFileURL(mainMjsPath).href);

  async function withBroker(opts, fn) {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-broker-'));
    const dataDir = opts.dataDir || path.join(tempRoot, 'data');
    fs.mkdirSync(dataDir, { recursive: true });
    const stubPath = path.join(tempRoot, 'stub_helper.ps1');
    const uiToken = opts.uiToken || crypto.randomBytes(16).toString('hex');

    try {
      if (opts.beforeStart) {
        await opts.beforeStart({ tempRoot, dataDir, stubPath });
      }
      const stubOpts = opts.stub ? (typeof opts.stub === 'function' ? opts.stub({ tempRoot, dataDir }) : opts.stub) : null;
      const helperTransport =
        opts.brokerOpts?.helperTransport ||
        (stubOpts ? createFakeHelperTransport({ cacheDir: path.join(dataDir, 'bin'), ...stubOpts }) : undefined);
      const broker = await startBroker({
        dataDir,
        helperPath: opts.helperPath,
        ...(helperTransport ? { helperTransport } : {}),
        webPort: 0,
        uiToken,
        registerSignalHandlers: false,
        buildCache: false,
        preflightTimeoutMs: 25000,
        spawnExplorer: opts.spawnExplorer || (() => ({ unref() {} })),
        logger: opts.logger || { info() {}, warn() {}, error() {} },
        ...(opts.brokerOpts || {}),
      });

      const ctx = {
        tempRoot,
        dataDir,
        stubPath,
        uiToken,
        broker,
        postUi: (p, b, tok = uiToken) => postUiJson(broker.webPort, tok, p, b),
        watchStream: (sinceSeq, pred, ms) => watchStreamUntil(broker.webPort, uiToken, sinceSeq, pred, ms),
        postIpc: async (body, tok = broker.ipcBearerToken) => {
          const headers = { 'Content-Type': 'application/json' };
          if (tok) headers.Authorization = `Bearer ${tok}`;
          return await fetch(`http://127.0.0.1:${broker.ipcPort}/ipc/requests`, {
            method: 'POST',
            headers,
            body: typeof body === 'string' ? body : JSON.stringify(body),
          });
        },
        submitIpc: async (payloadOrReason, script = 'Write-Output 1') => {
          const body =
            typeof payloadOrReason === 'string'
              ? { mode: 'ScriptText', reason: payloadOrReason, script, args: [], workDir: 'C:\\Windows', encoding: 'auto' }
              : payloadOrReason;
          const resp = await ctx.postIpc(body);
          const text = await resp.text();
          return { status: resp.status, text };
        },
        openSse: async (payloadOrReason) => {
          const body =
            typeof payloadOrReason === 'string'
              ? { mode: 'ScriptText', reason: payloadOrReason, script: 'Write-Output 1', args: [], workDir: 'C:\\Windows', encoding: 'auto' }
              : payloadOrReason;
          const ac = new AbortController();
          const resp = await fetch(`http://127.0.0.1:${broker.ipcPort}/ipc/requests`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${broker.ipcBearerToken}`, 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: ac.signal,
          });
          assert.equal(resp.status, 200, `Expected 200 SSE, got ${resp.status}`);
          const textPromise = resp.text().catch((err) => ({ _sseErr: err }));
          return { resp, abort: () => ac.abort(), textPromise };
        },
      };

      try {
        return await fn(ctx);
      } finally {
        await broker.close();
      }
    } finally {
      fs.rmSync(tempRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    }
  }

  return { startBroker, hardenDataDirAcls, withBroker, mainMjsPath };
}

export function createAppSandbox(repoRoot, { initialSnap, onAction, fake1500Timer = false }) {
  const appJsPath = path.join(repoRoot, 'sidecars', 'broker', 'app.js');
  const elements = new Map();
  const docListeners = new Map();
  const winListeners = new Map();
  const makeClassList = () => {
    const set = new Set();
    return {
      add: (...cls) => cls.forEach((c) => set.add(c)),
      remove: (...cls) => cls.forEach((c) => set.delete(c)),
      toggle: (c, force) => {
        if (force === undefined) {
          if (set.has(c)) {
            set.delete(c);
            return false;
          }
          set.add(c);
          return true;
        }
        if (force) set.add(c);
        else set.delete(c);
        return Boolean(force);
      },
      contains: (c) => set.has(c),
    };
  };
  const makeEl = (id = '', tagName = '') => {
    const listeners = new Map();
    let _text = '';
    return {
      id,
      tagName: String(tagName || '').toUpperCase(),
      style: {
        setProperty(k, v) {
          this[k] = String(v);
        },
      },
      dataset: {},
      attrs: {},
      disabled: false,
      open: false,
      selected: false,
      title: '',
      className: '',
      classList: makeClassList(),
      parentNode: null,
      children: [],
      firstChild: null,
      get textContent() {
        return _text;
      },
      set textContent(v) {
        _text = String(v ?? '');
        for (const ch of this.children) ch.parentNode = null;
        this.children = [];
        this.firstChild = null;
      },
      value: '',
      scrollTop: 0,
      scrollHeight: 0,
      clientHeight: 100,
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      dispatch(type, evt = {}) {
        const eventObj = { target: this, currentTarget: this, ...evt };
        for (const fn of listeners.get(type) || []) fn(eventObj);
      },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
      },
      remove: () => {},
      appendChild(ch) {
        const prevIdx = this.children.indexOf(ch);
        if (prevIdx >= 0) this.children.splice(prevIdx, 1);
        this.children.push(ch);
        ch.parentNode = this;
        this.firstChild = this.children[0] || null;
        return ch;
      },
      removeChild(ch) {
        const i = this.children.indexOf(ch);
        if (i < 0) throw new Error('removeChild: not a child');
        this.children.splice(i, 1);
        ch.parentNode = null;
        this.firstChild = this.children[0] || null;
        return ch;
      },
      append(...chs) {
        for (const ch of chs) this.appendChild(ch);
      },
    };
  };
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };
  for (const [id, action] of [
    ['btn-approve', 'approve'],
    ['btn-deny', 'deny'],
    ['btn-cancel', 'cancel'],
    ['btn-kill', 'kill'],
  ]) {
    const b = getEl(id);
    b.tagName = 'BUTTON';
    b.dataset.action = action;
    b.classList.add('hidden');
    getEl('action-buttons').appendChild(b);
  }
  getEl('btn-kill-label').textContent = 'Kill Process Tree';

  let fakeNowMs = 1_700_000_000_000;
  class FakeDate extends Date {
    static now() {
      return fakeNowMs;
    }
  }
  const intervals = [];
  const rafQueue = [];
  const streamBodies = [];
  const pendingTimeouts = new Map();
  let nextTimerId = 1;
  const customSetTimeout = (fn, ms) => {
    const id = nextTimerId++;
    const realId =
      fake1500Timer && ms === 1500
        ? null
        : setTimeout(() => {
            pendingTimeouts.delete(id);
            fn();
          }, ms);
    pendingTimeouts.set(id, { fn, ms, realId });
    return id;
  };
  const customClearTimeout = (id) => {
    const rec = pendingTimeouts.get(id);
    if (rec) {
      if (rec.realId) clearTimeout(rec.realId);
      pendingTimeouts.delete(id);
    }
  };

  let nextStreamResolver = null;
  let resizeObserverCb = null;
  const actionCalls = [];
  const docEl = { dataset: {}, clientWidth: 400, clientHeight: 600, appendChild: () => {} };

  const sandbox = {
    console,
    Date: FakeDate,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    JSON,
    Promise,
    Set,
    Map,
    RegExp,
    Error,
    TextEncoder,
    AbortController,
    Headers: globalThis.Headers,
    navigator: { clipboard: { writeText: async () => {} } },
    getComputedStyle: () => ({ color: 'rgb(247, 247, 248)', getPropertyValue: () => '' }),
    MutationObserver: class {
      observe() {}
    },
    ResizeObserver: class {
      constructor(cb) {
        resizeObserverCb = cb;
      }
      observe() {}
    },
    document: {
      visibilityState: 'visible',
      documentElement: docEl,
      getElementById: getEl,
      createElement: (tag) => makeEl('', tag),
      createTextNode: (text) => ({
        nodeType: 3,
        data: String(text),
        appendData(s) {
          this.data += String(s);
        },
      }),
      querySelectorAll: () => [],
      addEventListener(t, fn) {
        if (!docListeners.has(t)) docListeners.set(t, []);
        docListeners.get(t).push(fn);
      },
      dispatch(t, evt = {}) {
        for (const fn of docListeners.get(t) || []) fn(evt);
      },
    },
    window: {
      addEventListener(t, fn) {
        if (!winListeners.has(t)) winListeners.set(t, []);
        winListeners.get(t).push(fn);
      },
      dispatch(t, evt = {}) {
        for (const fn of winListeners.get(t) || []) fn(evt);
      },
      sidecar: {
        fetch: async (url, init) => {
          if (url === '/api/state') return { ok: true, status: 200, json: async () => initialSnap };
          if (url === '/api/stream') {
            streamBodies.push(JSON.parse(init.body));
            return await new Promise((resolve) => {
              nextStreamResolver = (snap) =>
                resolve({ ok: true, status: 200, json: async () => ({ seq: snap.seq, changed: true, state: snap }) });
            });
          }
          if (url === '/api/action' && onAction) {
            const payload = JSON.parse(init.body);
            actionCalls.push(payload);
            return await onAction(payload);
          }
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        },
      },
    },
    setInterval: (fn, ms) => {
      intervals.push({ fn, ms, cleared: false });
      return intervals.length;
    },
    clearInterval: (id) => {
      if (intervals[id - 1]) intervals[id - 1].cleared = true;
    },
    requestAnimationFrame: (fn) => {
      rafQueue.push(fn);
      return rafQueue.length;
    },
    setTimeout: customSetTimeout,
    clearTimeout: customClearTimeout,
  };
  sandbox.globalThis = sandbox;

  const waitStreamReady = async () => {
    for (let i = 0; i < 60 && !nextStreamResolver; i++) await new Promise((r) => setTimeout(r, 10));
    assert.ok(nextStreamResolver, 'app.js poll loop not waiting on /api/stream');
  };

  const vmCtx = vm.createContext(sandbox);
  const moduleCache = new Map();
  const resolveModPath = (specifier, referrerPath) => {
    if (specifier === '/shared/ui/twoClickArm.js') {
      return path.join(repoRoot, 'shared', 'ui', 'twoClickArm.js');
    }
    if (specifier.startsWith('/')) {
      return path.join(repoRoot, 'sidecars', 'broker', specifier.slice(1));
    }
    return path.resolve(path.dirname(referrerPath), specifier);
  };
  const loadModule = async (filePath) => {
    const norm = path.resolve(filePath);
    if (moduleCache.has(norm)) return moduleCache.get(norm);
    const src = fs.readFileSync(norm, 'utf8');
    const mod = new vm.SourceTextModule(src, { context: vmCtx, identifier: norm });
    moduleCache.set(norm, mod);
    await mod.link(async (specifier) => loadModule(resolveModPath(specifier, norm)));
    await mod.evaluate();
    return mod;
  };

  const start = async () => {
    await loadModule(appJsPath);
    await waitStreamReady();
  };
  const pushSnap = async (snap) => {
    await waitStreamReady();
    const r = nextStreamResolver;
    nextStreamResolver = null;
    r(snap);
    await new Promise((r2) => setTimeout(r2, 10));
  };

  return {
    sandbox,
    makeEl,
    getEl,
    docEl,
    intervals,
    pendingTimeouts,
    actionCalls,
    rafQueue,
    streamBodies,
    activeIntervals: () => intervals.filter((iv) => !iv.cleared),
    flushRaf: () => {
      const q = rafQueue.splice(0);
      for (const fn of q) fn();
    },
    start,
    pushSnap,
    waitStreamReady,
    getFakeNow: () => fakeNowMs,
    setFakeNow: (v) => {
      fakeNowMs = v;
    },
    triggerResize: () => {
      if (resizeObserverCb) resizeObserverCb();
    },
    closeLoop: () => {
      docEl.clientWidth = 0;
      docEl.clientHeight = 0;
      if (resizeObserverCb) resizeObserverCb();
      for (const [, rec] of pendingTimeouts) {
        if (rec.realId) clearTimeout(rec.realId);
      }
      pendingTimeouts.clear();
    },
  };
}
