/**
 * Area 5: Real main.mjs broker & SidecarApp IPC/UI/Archive/Audit/Security suite
 * plus vm-sandboxed app.js UI verification.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { spawn, execFile, execFileSync } from 'node:child_process';
import { pathToFileURL, fileURLToPath } from 'node:url';

function parseArgs(argv) {
  const opts = { repoRoot: '', jsonReport: '' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--repo-root' && i + 1 < argv.length) opts.repoRoot = argv[++i];
    else if (a === '--json-report' && i + 1 < argv.length) opts.jsonReport = argv[++i];
  }
  if (!opts.repoRoot) {
    opts.repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  }
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
const mainMjsPath = path.join(opts.repoRoot, 'sidecars', 'broker', 'main.mjs');
const appJsPath = path.join(opts.repoRoot, 'sidecars', 'broker', 'app.js');
const { startBroker } = await import(pathToFileURL(mainMjsPath).href);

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

async function executeAllCases(concurrency = 5) {
  const slots = new Array(registeredCases.length);
  let nextPrint = 0;
  const flushLogs = () => {
    while (nextPrint < slots.length && slots[nextPrint]) {
      results.push(slots[nextPrint].record);
      console.log(slots[nextPrint].logLine);
      nextPrint++;
    }
  };

  const heavyPriority = new Map([
    ['A5-REPO-15', 0],
    ['A5-REPO-01', 1],
    ['A5-T1-02', 2],
    ['A5-T1-03', 3],
    ['A5-T2-08', 4],
    ['A5-T2-01', 5],
  ]);
  const parallel = registeredCases
    .filter((c) => !c.serial)
    .sort((a, b) => {
      const pa = heavyPriority.has(a.id) ? heavyPriority.get(a.id) : 1000 + a.index;
      const pb = heavyPriority.has(b.id) ? heavyPriority.get(b.id) : 1000 + b.index;
      return pa - pb;
    });
  const serial = registeredCases.filter((c) => c.serial);

  let cursor = 0;
  const workers = Array.from({ length: Math.min(concurrency, parallel.length) }, async () => {
    while (cursor < parallel.length) {
      const c = parallel[cursor++];
      slots[c.index] = await executeRegisteredCase(c);
      flushLogs();
    }
  });
  await Promise.all(workers);

  for (const c of serial) {
    slots[c.index] = await executeRegisteredCase(c);
    flushLogs();
  }
}

function runPs(psScript) {
  return new Promise((resolve, reject) => {
    const b64 = Buffer.from(psScript, 'utf16le').toString('base64');
    const child = spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', b64], {
      windowsHide: true
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', d => { stdout += d.toString('utf8'); });
    child.stderr.on('data', d => { stderr += d.toString('utf8'); });
    child.on('error', reject);
    child.on('close', code => resolve({ code, stdout, stderr }));
  });
}

function createFakeHelperTransport(stubOpts = {}) {
  const cacheDir = stubOpts.cacheDir || '';
  const spawnLog = Array.isArray(stubOpts.spawnLog) ? stubOpts.spawnLog : null;
  const reminderTimes = Array.isArray(stubOpts.reminderTimes) ? stubOpts.reminderTimes : null;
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
          setTimeout(() => resolve({
            ok: false,
            code: 'E_PREFLIGHT_TIMEOUT',
            exitCode: 1203,
            detail: `Pre-flight timed out after ${Math.round((timeoutMs / 1000) * 10) / 10} s`,
          }), timeoutMs).unref();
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
                emit({ event: 'preflight_result', requestId: reqId, ok: false, code: 'E_SESSION_NOT_INTERACTIVE', exitCode: 1202, detail: 'stub locked' });
                return;
              }
              if (pfOpt === 'fail-1204') {
                emit({ event: 'preflight_result', requestId: reqId, ok: false, code: 'E_RUNNER_INVALID', exitCode: 1204, detail: 'stub invalid runner' });
                return;
              }
              emit({ event: 'preflight_result', requestId: reqId, ok: true, code: 'OK', exitCode: 0, detail: pfOpt?.sleepMs ? 'late' : 'stub' });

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

async function postUiJson(port, uiToken, apiPath, body) {
  const headers = { 'Content-Type': 'application/json' };
  if (uiToken) headers['X-Sidecar-Token'] = uiToken;
  const r = await fetch(`http://127.0.0.1:${port}${apiPath}`, {
    method: 'POST',
    headers,
    body: typeof body === 'string' ? body : JSON.stringify(body)
  });
  let json = null;
  try { json = await r.json(); } catch {}
  return { status: r.status, json };
}

async function watchStreamUntil(port, uiToken, startSeq, predicate, timeoutMs = 45000) {
  let cursorSeq = startSeq;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const remaining = Math.max(200, deadline - Date.now());
    const resp = await postUiJson(port, uiToken, '/api/stream', {
      sinceSeq: cursorSeq,
      waitMs: Math.min(remaining, 5000)
    });
    assert.equal(resp.status, 200);
    if (resp.json.seq > cursorSeq) cursorSeq = resp.json.seq;
    if (resp.json.changed && predicate(resp.json)) return resp.json;
  }
  throw new Error(`Timed out waiting for /api/stream predicate after seq=${startSeq}`);
}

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
    const helperTransport = opts.brokerOpts?.helperTransport
      || (stubOpts ? createFakeHelperTransport({ cacheDir: path.join(dataDir, 'bin'), ...stubOpts }) : undefined);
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
      ...(opts.brokerOpts || {})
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
          body: typeof body === 'string' ? body : JSON.stringify(body)
        });
      },
      submitIpc: async (payloadOrReason, script = 'Write-Output 1') => {
        const body = typeof payloadOrReason === 'string'
          ? { mode: 'ScriptText', reason: payloadOrReason, script, args: [], workDir: 'C:\\Windows', encoding: 'auto' }
          : payloadOrReason;
        const resp = await ctx.postIpc(body);
        const text = await resp.text();
        return { status: resp.status, text };
      },
      openSse: async (payloadOrReason) => {
        const body = typeof payloadOrReason === 'string'
          ? { mode: 'ScriptText', reason: payloadOrReason, script: 'Write-Output 1', args: [], workDir: 'C:\\Windows', encoding: 'auto' }
          : payloadOrReason;
        const ac = new AbortController();
        const resp = await fetch(`http://127.0.0.1:${broker.ipcPort}/ipc/requests`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${broker.ipcBearerToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
          signal: ac.signal
        });
        assert.equal(resp.status, 200, `Expected 200 SSE, got ${resp.status}`);
        const textPromise = resp.text().catch(err => ({ _sseErr: err }));
        return { resp, abort: () => ac.abort(), textPromise };
      }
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

function createAppSandbox({ initialSnap, onAction, fake1500Timer = false }) {
  const appSrc = fs.readFileSync(appJsPath, 'utf8');
  const elements = new Map();
  const docListeners = new Map();
  const winListeners = new Map();
  const makeClassList = () => {
    const set = new Set();
    return {
      add: (...cls) => cls.forEach(c => set.add(c)),
      remove: (...cls) => cls.forEach(c => set.delete(c)),
      toggle: (c, force) => {
        if (force === undefined) {
          if (set.has(c)) { set.delete(c); return false; }
          set.add(c); return true;
        }
        if (force) set.add(c); else set.delete(c);
        return Boolean(force);
      },
      contains: (c) => set.has(c)
    };
  };
  const makeEl = (id = '', tagName = '') => {
    const listeners = new Map();
    let _text = '';
    return {
      id,
      tagName: String(tagName || '').toUpperCase(),
      style: { setProperty(k, v) { this[k] = String(v); } },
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
      get textContent() { return _text; },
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
      setAttribute(k, v) { this.attrs[k] = String(v); },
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
      append(...chs) { for (const ch of chs) this.appendChild(ch); }
    };
  };
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };
  for (const [id, action] of [['btn-approve', 'approve'], ['btn-deny', 'deny'], ['btn-cancel', 'cancel'], ['btn-kill', 'kill']]) {
    const b = getEl(id);
    b.tagName = 'BUTTON';
    b.dataset.action = action;
    b.classList.add('hidden');
    getEl('action-buttons').appendChild(b);
  }
  getEl('btn-kill-label').textContent = 'Kill Process Tree';

  let fakeNowMs = 1_700_000_000_000;
  class FakeDate extends Date { static now() { return fakeNowMs; } }
  const intervals = [];
  const rafQueue = [];
  const streamBodies = [];
  const pendingTimeouts = new Map();
  let nextTimerId = 1;
  const customSetTimeout = (fn, ms) => {
    const id = nextTimerId++;
    const realId = (fake1500Timer && ms === 1500) ? null : setTimeout(() => { pendingTimeouts.delete(id); fn(); }, ms);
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
    console, Date: FakeDate,
    Math, Number, String, Boolean, Array, Object, JSON, Promise, Set, Map, RegExp, Error, TextEncoder, AbortController,
    Headers: globalThis.Headers,
    navigator: { clipboard: { writeText: async () => {} } },
    getComputedStyle: () => ({ color: 'rgb(247, 247, 248)', getPropertyValue: () => '' }),
    MutationObserver: class { observe() {} },
    ResizeObserver: class { constructor(cb) { resizeObserverCb = cb; } observe() {} },
    document: {
      visibilityState: 'visible',
      documentElement: docEl,
      getElementById: getEl,
      createElement: (tag) => makeEl('', tag),
      createTextNode: (text) => ({ nodeType: 3, data: String(text), appendData(s) { this.data += String(s); } }),
      querySelectorAll: () => [],
      addEventListener(t, fn) { if (!docListeners.has(t)) docListeners.set(t, []); docListeners.get(t).push(fn); },
      dispatch(t, evt = {}) { for (const fn of docListeners.get(t) || []) fn(evt); }
    },
    window: {
      addEventListener(t, fn) { if (!winListeners.has(t)) winListeners.set(t, []); winListeners.get(t).push(fn); },
      dispatch(t, evt = {}) { for (const fn of winListeners.get(t) || []) fn(evt); },
      sidecar: {
        fetch: async (url, init) => {
          if (url === '/api/state') return { ok: true, status: 200, json: async () => initialSnap };
          if (url === '/api/stream') {
            streamBodies.push(JSON.parse(init.body));
            return await new Promise((resolve) => {
              nextStreamResolver = (snap) => resolve({ ok: true, status: 200, json: async () => ({ seq: snap.seq, changed: true, state: snap }) });
            });
          }
          if (url === '/api/action' && onAction) {
            const payload = JSON.parse(init.body);
            actionCalls.push(payload);
            return await onAction(payload);
          }
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
      }
    },
    setInterval: (fn, ms) => { intervals.push({ fn, ms, cleared: false }); return intervals.length; },
    clearInterval: (id) => { if (intervals[id - 1]) intervals[id - 1].cleared = true; },
    requestAnimationFrame: (fn) => { rafQueue.push(fn); return rafQueue.length; },
    setTimeout: customSetTimeout,
    clearTimeout: customClearTimeout
  };
  sandbox.globalThis = sandbox;

  const waitStreamReady = async () => {
    for (let i = 0; i < 60 && !nextStreamResolver; i++) await new Promise(r => setTimeout(r, 10));
    assert.ok(nextStreamResolver, 'app.js poll loop not waiting on /api/stream');
  };
  const start = async () => {
    vm.runInNewContext(appSrc, sandbox, { filename: appJsPath });
    await waitStreamReady();
  };
  const pushSnap = async (snap) => {
    await waitStreamReady();
    const r = nextStreamResolver;
    nextStreamResolver = null;
    r(snap);
    await new Promise(r => setTimeout(r, 10));
  };

  return {
    sandbox, makeEl, getEl, docEl, intervals, pendingTimeouts, actionCalls, rafQueue, streamBodies,
    activeIntervals: () => intervals.filter((iv) => !iv.cleared),
    flushRaf: () => { const q = rafQueue.splice(0); for (const fn of q) fn(); },
    start, pushSnap, waitStreamReady,
    getFakeNow: () => fakeNowMs,
    setFakeNow: (v) => { fakeNowMs = v; },
    triggerResize: () => { if (resizeObserverCb) resizeObserverCb(); },
    closeLoop: () => {
      docEl.clientWidth = 0;
      docEl.clientHeight = 0;
      if (resizeObserverCb) resizeObserverCb();
      for (const [, rec] of pendingTimeouts) { if (rec.realId) clearTimeout(rec.realId); }
      pendingTimeouts.clear();
    }
  };
}

// ==================== TIER 1 & TIER 2 AGAINST REAL startBroker ====================

await runCase('A5-T1-01', 'Real startBroker atomic runtime.json (64-hex token), stale sweep, and awaited data-dir ACL hardening', async () => {
  return await withBroker({
    beforeStart: ({ dataDir }) => {
      fs.mkdirSync(path.join(dataDir, 'staged'), { recursive: true });
      fs.writeFileSync(path.join(dataDir, 'staged', 'stale.json'), '{}');
      fs.writeFileSync(path.join(dataDir, 'runtime.json'), '{"port":1,"token":"old"}');
    }
  }, async ({ broker, dataDir }) => {
    const rtPath = path.join(dataDir, 'runtime.json');
    assert.equal(fs.existsSync(path.join(dataDir, 'staged', 'stale.json')), false, 'stale staged file must be swept');
    const rt = JSON.parse(fs.readFileSync(rtPath, 'utf8'));
    assert.equal(rt.port, broker.ipcPort);
    assert.match(rt.token, /^[0-9a-f]{64}$/);
    assert.equal(rt.token, broker.ipcBearerToken);
    assert.equal(rt.pid, process.pid);
    assert.ok(Date.parse(rt.startedAt) > 0);
    const icaclsOut = await new Promise((resolve, reject) => {
      execFile('icacls.exe', [dataDir], { encoding: 'utf8', windowsHide: true }, (err, stdout, stderr) => {
        if (err) reject(new Error(stderr || err.message));
        else resolve(String(stdout || ''));
      });
    });
    const aceLines = icaclsOut
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => /\(OI\)\(CI\)\(F\)/i.test(l));
    assert.equal(/\(I\)/i.test(icaclsOut), false, `dataDir ACL must not contain inherited (I) markers:\n${icaclsOut}`);
    assert.ok(aceLines.length >= 3, `Expected >= 3 (OI)(CI)(F) ACE lines, got ${aceLines.length}:\n${icaclsOut}`);
    return `Swept stale files, hardened ACLs, and wrote atomic runtime.json on port ${rt.port}`;
  });
});

await runCase('A5-T1-02', 'Real startBroker + .NET 4.8 HttpWebRequest 256 KB POST drains before 200 SSE + keepalive + outcome', async () => {
  return await withBroker({ stub: { autoApprove: true } }, async ({ broker }) => {
    const ps = `
      $url = "http://127.0.0.1:${broker.ipcPort}/ipc/requests"
      $bodyObj = @{ mode="ScriptText"; reason="dotnet48 test"; script=("A" * 262144); args=@(); workDir="C:\\Windows"; encoding="auto" }
      $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(($bodyObj | ConvertTo-Json -Compress))
      $req = [System.Net.HttpWebRequest]::Create($url)
      $req.Method = "POST"; $req.ContentType = "application/json; charset=utf-8"
      $req.Headers.Add("Authorization", "Bearer ${broker.ipcBearerToken}")
      $req.Proxy = $null; $req.ServicePoint.Expect100Continue = $false; $req.ContentLength = $bytes.Length
      $rs = $req.GetRequestStream(); $rs.Write($bytes, 0, $bytes.Length); $rs.Close()
      $resp = $req.GetResponse()
      $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
      $lines = New-Object 'System.Collections.Generic.List[string]'
      while ($null -ne ($line = $sr.ReadLine())) { $lines.Add($line) | Out-Null }
      $resp.Close()
      Write-Output ("HAS_KEEPALIVE=" + ($lines -contains ': keepalive'))
      Write-Output ("HAS_PENDING=" + (($lines -join ',') -match 'event: pending'))
      Write-Output ("HAS_COMPLETED=" + (($lines -join ',') -match '"outcome":"COMPLETED","exitCode":0'))
    `;
    const res = await runPs(ps);
    assert.equal(res.code, 0, res.stderr + res.stdout);
    assert.match(res.stdout, /HAS_KEEPALIVE=True/);
    assert.match(res.stdout, /HAS_PENDING=True/);
    assert.match(res.stdout, /HAS_COMPLETED=True/);
    return '256 KB .NET 4.8 HttpWebRequest POST -> real startBroker SSE completed cleanly';
  });
});

await runCase('A5-T1-03', "Real startBroker res.on('close') cancels QUEUED/AWAITING_CLICK1/AWAITING_UAC vs detaches RUNNING", async () => {
  return await withBroker({ stub: {} }, async ({ broker, dataDir, postUi, watchStream, openSse }) => {
    // 1. QUEUED & AWAITING_CLICK1 disconnects -> CANCELLED
    const s1 = await openSse('close-click1');
    const st1 = await watchStream(0, sr => sr.state.activeJob?.click1Shown === true);
    const id1 = st1.state.activeJob.requestId;

    const s2 = await openSse('close-queued');
    await watchStream(st1.seq, sr => sr.state.queue.length === 1);
    s2.abort();
    const stAfterQ = await watchStream(st1.seq, sr => sr.state.queue.length === 0 && sr.state.audit.some(a => a.reason === 'close-queued'));
    assert.equal(stAfterQ.state.audit.find(a => a.reason === 'close-queued').outcome, 'CANCELLED');

    s1.abort();
    const stAfterC1 = await watchStream(stAfterQ.seq, sr => sr.state.activeJob === null && sr.state.audit.some(a => a.requestId === id1));
    assert.equal(stAfterC1.state.audit.find(a => a.requestId === id1).outcome, 'CANCELLED');
    await Promise.all([s1.textPromise, s2.textPromise]);

    // 2. AWAITING_UAC disconnect -> CANCELLED
    const s3 = await openSse('AWAIT_UAC_HANG');
    const st3 = await watchStream(stAfterC1.seq, sr => sr.state.activeJob?.click1Shown === true);
    const id3 = st3.state.activeJob.requestId;
    await postUi('/api/action', { action: 'approve', requestId: id3 });
    const stUac = await watchStream(st3.seq, sr => sr.state.activeJob?.state === 'AWAITING_UAC');
    s3.abort();
    const stAfterUac = await watchStream(stUac.seq, sr => sr.state.activeJob === null && sr.state.audit.some(a => a.requestId === id3));
    assert.equal(stAfterUac.state.audit.find(a => a.requestId === id3).outcome, 'CANCELLED');
    await s3.textPromise;

    // 3. RUNNING disconnect via .NET HttpWebRequest abort -> DETACHES and finishes COMPLETED in background!
    const psAbortRun = `
      $req = [System.Net.HttpWebRequest]::Create("http://127.0.0.1:${broker.ipcPort}/ipc/requests")
      $req.Method = "POST"; $req.ContentType = "application/json; charset=utf-8"
      $req.Headers.Add("Authorization", "Bearer ${broker.ipcBearerToken}")
      $req.Proxy = $null; $req.ServicePoint.Expect100Continue = $false
      $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes('{"mode":"ScriptText","reason":"DELAY_EXIT detach","script":"ok","args":[],"workDir":"C:\\\\Windows","encoding":"auto"}')
      $req.ContentLength = $bytes.Length
      $rs = $req.GetRequestStream(); $rs.Write($bytes, 0, $bytes.Length); $rs.Close()
      $resp = $req.GetResponse()
      $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
      while ($null -ne ($line = $sr.ReadLine())) { if ($line -match '"state":"RUNNING"') { break } }
      $req.Abort(); $resp.Close()
    `;
    const psRunP = runPs(psAbortRun);
    const st4 = await watchStream(stAfterUac.seq, sr => sr.state.activeJob?.click1Shown === true);
    const id4 = st4.state.activeJob.requestId;
    await postUi('/api/action', { action: 'approve', requestId: id4 });

    const stDetached = await watchStream(st4.seq, sr => sr.state.activeJob?.requestId === id4 && sr.state.activeJob?.detached === true);
    assert.equal(stDetached.state.activeJob.state, 'RUNNING');
    const psRes = await psRunP;
    assert.equal(psRes.code, 0, psRes.stderr + psRes.stdout);

    const stDone = await watchStream(stDetached.seq, sr => sr.state.activeJob === null && sr.state.audit.some(a => a.requestId === id4));
    assert.equal(stDone.state.audit.find(a => a.requestId === id4).outcome, 'COMPLETED');
    const auditLines = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
    assert.equal(auditLines.find(a => a.requestId === id4).outcome, 'COMPLETED');
    return 'Verified real broker cancel on QUEUED/AWAITING_CLICK1/AWAITING_UAC and detach-to-COMPLETED on RUNNING';
  });
});

await runCase('A5-T1-04', 'Real startBroker strict 1-by-1 FIFO queue serialization (Job 1 -> Job 2)', async () => {
  return await withBroker({ stub: {} }, async ({ postUi, watchStream, openSse }) => {
    const s1 = await openSse('RUN_QUICK fifo-1');
    const st1 = await watchStream(0, sr => sr.state.activeJob?.click1Shown === true);
    const id1 = st1.state.activeJob.requestId;

    const s2 = await openSse('RUN_QUICK fifo-2');
    const st2 = await watchStream(st1.seq, sr => sr.state.queue.length === 1);
    const id2 = st2.state.queue[0].requestId;
    assert.equal(st2.state.activeJob.requestId, id1);
    assert.equal(st2.state.queue[0].state, 'QUEUED');

    await postUi('/api/action', { action: 'approve', requestId: id1 });
    assert.match(await s1.textPromise, /"outcome":"COMPLETED","exitCode":0/);

    const stNext = await watchStream(st2.seq, sr => sr.state.activeJob?.requestId === id2 && sr.state.activeJob?.click1Shown === true);
    assert.equal(stNext.state.activeJob.state, 'AWAITING_CLICK1');
    await postUi('/api/action', { action: 'approve', requestId: id2 });
    assert.match(await s2.textPromise, /"outcome":"COMPLETED","exitCode":0/);
    return 'Real broker FIFO serialized Job 1 -> Job 2 cleanly';
  });
});

await runCase('A5-T1-05', 'Real startBroker SidecarApp GET static routes + POST /api/state, /api/stream, /api/action', async () => {
  return await withBroker({}, async ({ broker, postUi }) => {
    for (const p of ['/', '/styles.css', '/app.js', '/assets/logo.svg', '/preload.js']) {
      const r = await fetch(`http://127.0.0.1:${broker.webPort}${p}`);
      assert.equal(r.status, 200, `GET ${p} returned ${r.status}`);
    }
    const st = await postUi('/api/state', {});
    assert.equal(st.status, 200);
    const seq0 = st.json.seq;
    const act = await postUi('/api/action', { action: 'save-config', config: { click1TimeoutSeconds: 120 } });
    assert.equal(act.status, 200);
    assert.equal(act.json.ok, true);
    const sr = await postUi('/api/stream', { sinceSeq: seq0, waitMs: 500 });
    assert.equal(sr.status, 200);
    assert.equal(sr.json.changed, true);
    assert.equal(sr.json.state.config.click1TimeoutSeconds, 120);
    return `Verified real SidecarApp GET static + POST /api/* on port ${broker.webPort}`;
  });
});

await runCase('A5-T1-06', 'Real startBroker canonical staged manifest SHA-256 parity', async () => {
  return await withBroker({ stub: { autoApprove: true } }, async ({ dataDir, submitIpc }) => {
    const res = await submitIpc({
      mode: 'ScriptText',
      reason: 'sha parity',
      script: "Write-Output '状态/系统/目录/未知/小'",
      args: ['-DriverName', 'AIMtkRD'],
      workDir: 'C:\\temp\\space dir',
      encoding: 'auto'
    });
    assert.equal(res.status, 200);
    const last = JSON.parse(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim());
    assert.equal(last.manifestSha256, '198aef785eb77d47707cc15e1ec0ec3298df9285dd3874e7b4438e2c7b7b4160');
    return 'Verified exact real-broker canonical manifest SHA-256 parity';
  });
});

await runCase('A5-T2-01', 'Real startBroker rejects bad Bearer with 401 AFTER draining 256 KB .NET 4.8 POST & skips buffering unauth body', async () => {
  return await withBroker({}, async ({ broker }) => {
    const ps = `
      $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(('{"script":"' + ('X' * 262144) + '"}'))
      $req = [System.Net.HttpWebRequest]::Create("http://127.0.0.1:${broker.ipcPort}/ipc/requests")
      $req.Method = "POST"; $req.ContentType = "application/json"; $req.Headers.Add("Authorization", "Bearer wrong-token")
      $req.Proxy = $null; $req.ServicePoint.Expect100Continue = $false; $req.ContentLength = $bytes.Length
      $rs = $req.GetRequestStream(); $rs.Write($bytes, 0, $bytes.Length); $rs.Close()
      try { $null = $req.GetResponse(); throw "Expected 401" }
      catch [System.Net.WebException] {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { throw ("Dropped without 401: " + $_.Exception.Message) }
        $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
        Write-Output ("HTTP=" + [int]$resp.StatusCode + " BODY=" + $sr.ReadToEnd())
      }
    `;
    const res = await runPs(ps);
    assert.equal(res.code, 0, res.stderr + res.stdout);
    assert.match(res.stdout, /HTTP=401 BODY=\{"error":"unauthorized"\}/);

    // Unauthenticated 12 MB payload (> MAX_IPC_BODY_BYTES) must still get 401 (never buffered as 413)
    const bigUnauth = await fetch(`http://127.0.0.1:${broker.ipcPort}/ipc/requests`, {
      method: 'POST',
      headers: { Authorization: 'Bearer wrong', 'Content-Type': 'application/json' },
      body: 'X'.repeat(12 * 1024 * 1024)
    });
    assert.equal(bigUnauth.status, 401);
    return '.NET 4.8 got clean 401 after 256 KB drain; 12 MB unauth got 401 (not 413)';
  });
});

await runCase('A5-T2-02', 'Real startBroker SidecarApp enforces 401, 405, 400 (bad config/unknown action), and 500 (bad JSON)', async () => {
  return await withBroker({}, async ({ broker, postUi }) => {
    assert.equal((await postUi('/api/state', {}, '')).status, 401);
    assert.equal((await postUi('/api/state', {}, 'wrong')).status, 401);
    assert.equal((await fetch(`http://127.0.0.1:${broker.webPort}/api/state`)).status, 405);
    assert.equal((await postUi('/api/action', '{broken-json')).status, 500);
    assert.equal((await postUi('/api/action', { action: 'save-config', config: { click1TimeoutSeconds: -1 } })).status, 400);
    assert.equal((await postUi('/api/action', { action: 'no-such-action' })).status, 400);
    return 'SidecarApp enforced 401, 405, 400, and 500 error contracts';
  });
});

await runCase('A5-T2-03', 'Real startBroker strips argumentsJson from source metadata & falls back to workDir when agentapi missing', async () => {
  const prevMeta = process.env.ANTIGRAVITY_SOURCE_METADATA;
  const prevExe = process.env.ANTIGRAVITY_AGENTAPI_EXE;
  try {
    process.env.ANTIGRAVITY_SOURCE_METADATA = JSON.stringify({
      tool: {
        conversationId: 'conv-abc-123',
        stepIndex: 7,
        toolCall: { id: 'call-99', name: 'run_command', argumentsJson: '{"CommandLine":"SUPER_SECRET_MUST_NOT_LEAK"}' }
      }
    });
    return await withBroker({ stub: { autoApprove: true } }, async ({ tempRoot, dataDir, postUi, submitIpc }) => {
      process.env.ANTIGRAVITY_AGENTAPI_EXE = path.join(tempRoot, 'missing_agentapi.exe');
      await submitIpc({
        mode: 'ScriptText',
        reason: 'meta hygiene',
        script: 'Write-Output 1',
        args: [],
        workDir: 'C:\\Windows\\System32',
        encoding: 'auto',
        sourceMeta: {
          conversationId: 'conv-abc-123',
          stepIndex: 7,
          toolCallId: 'call-99',
          argumentsJson: '{"CommandLine":"SUPER_SECRET_MUST_NOT_LEAK"}'
        }
      });
      const st = await postUi('/api/state', {});
      const stStr = JSON.stringify(st.json);
      assert.equal(stStr.includes('argumentsJson'), false);
      assert.equal(stStr.includes('SUPER_SECRET_MUST_NOT_LEAK'), false);
      const auditText = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8');
      assert.equal(auditText.includes('argumentsJson'), false);
      assert.equal(auditText.includes('SUPER_SECRET_MUST_NOT_LEAK'), false);
      const entry = JSON.parse(auditText.trim());
      assert.equal(entry.attribution.conversationId, 'conv-abc-123');
      assert.equal(entry.attribution.stepIndex, 7);
      assert.equal(entry.attribution.toolCallId, 'call-99');
      assert.equal(entry.attribution.workspace, 'System32');
      return 'Real broker stripped argumentsJson and fell back to workDir cleanly';
    });
  } finally {
    if (prevMeta === undefined) delete process.env.ANTIGRAVITY_SOURCE_METADATA; else process.env.ANTIGRAVITY_SOURCE_METADATA = prevMeta;
    if (prevExe === undefined) delete process.env.ANTIGRAVITY_AGENTAPI_EXE; else process.env.ANTIGRAVITY_AGENTAPI_EXE = prevExe;
  }
}, { serial: true });

await runCase('A5-T2-04', 'Real startBroker adversarial outcomes: 409 (1202/1204), DENIED_CLICK1, DENIED_UAC, PRECONNECT_EXIT, SHA256_MISMATCH, KILLED', async () => {
  await Promise.all([
    withBroker({ stub: { preflight: 'fail-1202' } }, async ({ postIpc }) => {
      const r = await postIpc({ mode: 'ScriptText', reason: 'pf', script: '1', workDir: 'C:\\Windows' });
      assert.equal(r.status, 409);
      const j = await r.json();
      assert.equal(j.exitCode, 1202);
      assert.equal(j.outcome, 'SESSION_NOT_INTERACTIVE');
    }),
    withBroker({ stub: { preflight: 'fail-1204' } }, async ({ postIpc }) => {
      const r = await postIpc({ mode: 'ScriptText', reason: 'pf', script: '1', workDir: 'C:\\Windows' });
      assert.equal(r.status, 409);
      const j = await r.json();
      assert.equal(j.exitCode, 1204);
      assert.equal(j.outcome, 'RUNNER_INVALID');
    })
  ]);

  const runAdvOne = (reason, expectRe, act) => withBroker({ stub: {} }, async ({ postUi, watchStream, openSse }) => {
    const s = await openSse(reason);
    const st = await watchStream(0, sr => sr.state.activeJob?.click1Shown === true);
    const id = st.state.activeJob.requestId;
    await act(id, st.seq, postUi, watchStream);
    const txt = await s.textPromise;
    assert.match(txt, expectRe);
  });

  await Promise.all([
    runAdvOne('deny-1', /"outcome":"DENIED_CLICK1","exitCode":1223/, (id, _, postUi) => postUi('/api/action', { action: 'deny', requestId: id })),
    runAdvOne('UAC_DENY', /"outcome":"DENIED_UAC","exitCode":1223/, (id, _, postUi) => postUi('/api/action', { action: 'approve', requestId: id })),
    runAdvOne('PRECONNECT_EXIT', /"outcome":"RUNNER_PRECONNECT_EXIT","exitCode":1204/, (id, _, postUi) => postUi('/api/action', { action: 'approve', requestId: id })),
    runAdvOne('SHA_MISMATCH', /"outcome":"SHA256_MISMATCH","exitCode":1205/, (id, _, postUi) => postUi('/api/action', { action: 'approve', requestId: id })),
    runAdvOne('stay-run', /"outcome":"KILLED","exitCode":1207/, async (id, s, postUi, watchStream) => {
      await postUi('/api/action', { action: 'approve', requestId: id });
      await watchStream(s, sr => sr.state.activeJob?.state === 'RUNNING');
      await postUi('/api/action', { action: 'kill', requestId: id });
    })
  ]);
  return 'Verified 409 (1202/1204), DENIED_CLICK1 (1223), DENIED_UAC (1223), PRECONNECT_EXIT (1204), SHA256_MISMATCH (1205), KILLED (1207)';
});

await runCase('A5-T2-05', 'Real startBroker 4 KB UTF-8 head (scriptPreview) and TAIL (outputTail) truncation without U+FFFD', async () => {
  return await withBroker({ stub: { autoApprove: true } }, async ({ dataDir, submitIpc }) => {
    const bigScript = 'HEAD_MARK_' + '状态'.repeat(1500) + '_TAIL_DROP';
    const res = await submitIpc('BIG_OUT test', bigScript);
    assert.equal(res.status, 200);
    const rec = JSON.parse(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim());
    const spBytes = Buffer.byteLength(rec.scriptPreview, 'utf8');
    const otBytes = Buffer.byteLength(rec.outputTail, 'utf8');
    assert.ok(spBytes <= 4096 && spBytes >= 4092, `scriptPreview bytes=${spBytes}`);
    assert.ok(otBytes <= 4096 && otBytes >= 4092, `outputTail bytes=${otBytes}`);
    assert.ok(rec.scriptPreview.startsWith('HEAD_MARK_'), 'scriptPreview must keep head');
    assert.equal(rec.scriptPreview.includes('_TAIL_DROP'), false);
    assert.ok(rec.outputTail.endsWith('_FINAL_TAIL\n'), 'outputTail must keep TAIL');
    assert.equal(rec.outputTail.includes('OLD_HEAD_'), false, 'outputTail must drop old head');
    assert.equal(rec.scriptPreview.includes('\uFFFD'), false);
    assert.equal(rec.outputTail.includes('\uFFFD'), false);
    return `Verified real broker head (${spBytes} B) & tail (${otBytes} B) multi-byte UTF-8 truncation`;
  });
});

await runCase('A5-T2-06', 'Step 1 regression: reject non-string args (400) & fail closed on exit without integer exitCode (1204)', async () => {
  await withBroker({ stub: { autoApprove: true } }, async ({ dataDir, postIpc, submitIpc }) => {
    for (const badArgs of [[123], [null], [{ a: 1 }], 'not-array']) {
      const r = await postIpc({ mode: 'ScriptText', reason: 'bad args', script: '1', args: badArgs, workDir: 'C:\\Windows' });
      assert.equal(r.status, 400, `Expected 400 for args=${JSON.stringify(badArgs)}, got ${r.status}`);
      const j = await r.json();
      assert.equal(j.outcome, 'INVALID_ARGS');
      assert.equal(j.exitCode, 1206);
    }
    const res = await submitIpc('EXIT_NO_CODE', 'Write-Output 1');
    assert.equal(res.status, 200);
    assert.match(res.text, /"outcome":"RUNNER_INVALID","exitCode":1204/);
    const audits = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].outcome, 'RUNNER_INVALID');
    assert.equal(audits[0].exitCode, 1204);
  });

  await Promise.all(['EXIT_STR_CODE', 'EXIT_FLOAT_CODE'].map(tag =>
    withBroker({ stub: { autoApprove: true } }, async ({ dataDir, submitIpc }) => {
      const res = await submitIpc(tag, 'Write-Output 1');
      assert.equal(res.status, 200);
      assert.match(res.text, /"outcome":"RUNNER_INVALID","exitCode":1204/, `Expected RUNNER_INVALID/1204 for ${tag}: ${res.text}`);
      const a = JSON.parse(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim());
      assert.equal(a.outcome, 'RUNNER_INVALID');
      assert.equal(a.exitCode, 1204);
    })
  ));
  return 'Rejected 4 non-string args shapes (400) and failed closed on 3 non-integer exit events (1204)';
});

await runCase('A5-T2-07', 'Step 1 regression: close() audits active/queued jobs as CANCELLED (1201) & preflight timeout => 409 (1203)', async () => {
  // 1. Shutdown while active + queued -> CANCELLED 1201 audited to disk
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-shutdown-audit-'));
  const dataDir = path.join(tempRoot, 'data');
  try {
    const fakeTransport = createFakeHelperTransport({ cacheDir: path.join(dataDir, 'bin') });
    const b1 = await startBroker({ dataDir, helperTransport: fakeTransport, webPort: 0, uiToken: 'tok1', registerSignalHandlers: false, buildCache: false });
    const postReq = reason => fetch(`http://127.0.0.1:${b1.ipcPort}/ipc/requests`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${b1.ipcBearerToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'ScriptText', reason, script: '1', workDir: 'C:\\Windows' })
    }).then(r => r.text()).catch(() => '');

    const p1 = postReq('shutdown-active');
    const st1 = await watchStreamUntil(b1.webPort, 'tok1', 0, sr => sr.state.activeJob !== null);
    const p2 = postReq('shutdown-queued');
    await watchStreamUntil(b1.webPort, 'tok1', st1.seq, sr => sr.state.queue.length === 1);

    await b1.close();
    await Promise.all([p1, p2]);

    const audits = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
    assert.equal(audits.length, 2, `Expected 2 CANCELLED audits on shutdown, got ${audits.length}`);
    assert.deepEqual(audits.map(a => a.reason), ['shutdown-active', 'shutdown-queued']);
    assert.ok(audits.every(a => a.outcome === 'CANCELLED' && a.exitCode === 1201));

    const b2 = await startBroker({ dataDir, helperTransport: fakeTransport, webPort: 0, uiToken: 'tok1', registerSignalHandlers: false, buildCache: false });
    try {
      const stReload = await postUiJson(b2.webPort, 'tok1', '/api/state', {});
      assert.equal(stReload.json.audit.length, 2);
    } finally {
      await b2.close();
    }
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }

  // 2. Pre-flight timeout => 409 SIDECAR_UNAVAILABLE (1203)
  await withBroker({ stub: { preflight: { sleepMs: 15000 } }, brokerOpts: { preflightTimeoutMs: 1000 } }, async ({ dataDir, postIpc }) => {
    const r = await postIpc({ mode: 'ScriptText', reason: 'pf-timeout', script: '1', workDir: 'C:\\Windows' });
    assert.equal(r.status, 409);
    const j = await r.json();
    assert.equal(j.outcome, 'SIDECAR_UNAVAILABLE');
    assert.equal(j.exitCode, 1203);
    assert.equal(fs.existsSync(path.join(dataDir, 'audit.jsonl')), false, '409 timeout must not write audit');
  });

  return 'Verified close() CANCELLED/1201 audit persistence and pre-flight timeout 409/1203';
});

await runCase('A5-T2-08', 'Step 3: boot -BuildCache <dataDir>\\bin (and .exe skip), idle single-preflight (200 SSE vs 409 no audit/staged), and queued -PreflightOnly', async () => {
  // 1. Real broker_helper.ps1 non-blocking -BuildCache warm-up on startBroker boot (pass missing runnerPath so .exe does not skip PS -BuildCache)
  //    plus companion assertion that an active hash-matched .exe skips PS -BuildCache.
  const { computeHelperSourceSha16 } = await import(pathToFileURL(path.join(opts.repoRoot, 'sidecars', 'broker', 'helperProc.mjs')).href);
  const helperDir = path.join(opts.repoRoot, 'sidecars', 'broker', 'helper');
  const sha16 = computeHelperSourceSha16(helperDir);
  const realTemp = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-boot-cache-'));
  const realData = path.join(realTemp, 'data');
  try {
    const tBoot0 = Date.now();
    const bReal = await startBroker({
      dataDir: realData,
      runnerPath: path.join(realTemp, 'missing_runner', 'Invoke-ElevatedRunner.ps1'),
      webPort: 0,
      uiToken: 'tc',
      registerSignalHandlers: false,
      buildCache: true,
      spawnExplorer: () => ({ unref() {} })
    });
    const bootMs = Date.now() - tBoot0;
    try {
      assert.ok(bootMs < 4000, `startBroker blocked too long on -BuildCache: ${bootMs} ms`);
      assert.equal(bReal.cacheDir, path.join(realData, 'bin'));
      let builtDll = null;
      const deadline = Date.now() + 25000;
      while (Date.now() < deadline) {
        if (fs.existsSync(bReal.cacheDir)) {
          const hits = fs.readdirSync(bReal.cacheDir).filter(n => /^AgentElevation\.Helper\.[0-9a-fA-F]{16}\.dll$/.test(n));
          if (hits.length > 0) { builtDll = hits[0]; break; }
        }
        await new Promise(r => setTimeout(r, 150));
      }
      assert.ok(builtDll, 'Boot -BuildCache did not produce AgentElevation.Helper.<sha16>.dll in DATA_DIR\\bin');
    } finally {
      await bReal.close();
    }

    const exePfDir = path.join(realTemp, 'exe_pf');
    const exeData = path.join(realTemp, 'exe_data');
    fs.mkdirSync(exePfDir, { recursive: true });
    fs.writeFileSync(path.join(exePfDir, `AgentElevation.Helper.${sha16}.exe`), Buffer.from('MZstub-exe'));
    const bExeSkip = await startBroker({
      dataDir: exeData,
      runnerPath: path.join(exePfDir, 'Invoke-ElevatedRunner.ps1'),
      allowNonProgramFilesHelperExe: true,
      webPort: 0,
      uiToken: 'tc-exe',
      registerSignalHandlers: false,
      buildCache: true,
      spawnExplorer: () => ({ unref() {} })
    });
    try {
      await new Promise(r => setTimeout(r, 100));
      const dlls = fs.existsSync(bExeSkip.cacheDir) ? fs.readdirSync(bExeSkip.cacheDir) : [];
      assert.equal(dlls.length, 0, `Active hash-matched .exe must skip -BuildCache, found: ${dlls.join(', ')}`);
    } finally {
      await bExeSkip.close();
    }
  } finally {
    fs.rmSync(realTemp, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }

  // 2. Idle direct single-preflight success (boot -BuildCache logged once, 0 -PreflightOnly spawns, 1 interactive spawn)
  {
    const spawnLog = [];
    await withBroker({
      stub: { spawnLog, autoApprove: true },
      brokerOpts: { buildCache: true }
    }, async ({ broker, submitIpc }) => {
      const res = await submitIpc('idle-single-ok');
      assert.equal(res.status, 200);
      assert.match(res.text, /"outcome":"COMPLETED","exitCode":0/);
      assert.equal(spawnLog.filter(l => l.startsWith('PREFLIGHT_ONLY|')).length, 0, `Idle request must not spawn -PreflightOnly: ${spawnLog.join(', ')}`);
      assert.deepEqual(spawnLog.filter(l => l.startsWith('INTERACTIVE|')), [`INTERACTIVE|${broker.cacheDir}`]);
      assert.deepEqual(spawnLog.filter(l => l.startsWith('BUILD_CACHE|')), [`BUILD_CACHE|${broker.cacheDir}`]);
    });
  }

  // 3. Idle single-preflight failure -> 409 JSON, 0 -PreflightOnly spawns, 0 audit entries, 0 staged files
  for (const [pfOpt, expOutcome, expCode, brokerExtra] of [
    ['fail-1202', 'SESSION_NOT_INTERACTIVE', 1202, {}],
    ['fail-1204', 'RUNNER_INVALID', 1204, {}],
    [{ sleepMs: 15000 }, 'SIDECAR_UNAVAILABLE', 1203, { preflightTimeoutMs: 600 }]
  ]) {
    const spawnLog = [];
    await withBroker({
      stub: { spawnLog, preflight: pfOpt },
      brokerOpts: brokerExtra
    }, async ({ dataDir, broker, postIpc, postUi }) => {
      const r = await postIpc({ mode: 'ScriptText', reason: `idle-${expCode}`, script: 'Write-Output 1', workDir: 'C:\\Windows' });
      assert.equal(r.status, 409);
      const j = await r.json();
      assert.equal(j.ok, false);
      assert.equal(j.outcome, expOutcome);
      assert.equal(j.exitCode, expCode);
      assert.equal(fs.existsSync(path.join(dataDir, 'audit.jsonl')), false, `Idle 409 (${expCode}) must not create audit.jsonl`);
      assert.deepEqual(fs.readdirSync(path.join(dataDir, 'staged')), [], `Idle 409 (${expCode}) leaked staged manifest`);
      const st = (await postUi('/api/state', {})).json;
      assert.equal(st.activeJob, null);
      assert.deepEqual(st.audit, []);
      assert.equal(spawnLog.filter(l => l.startsWith('PREFLIGHT_ONLY|')).length, 0);
      assert.deepEqual(spawnLog, [`INTERACTIVE|${broker.cacheDir}`]);
    });
  }

  // 4. Queued path preserves standalone -PreflightOnly (both success-then-dequeue and failure-409 without disturbing active job)
  {
    const spawnLog = [];
    await withBroker({
      stub: { spawnLog, preflight: 'ok', preflightOnly: 'ok' }
    }, async ({ broker, postUi, watchStream, openSse }) => {
      const s1 = await openSse('RUN_QUICK q-idle-1');
      const st1 = await watchStream(0, sr => sr.state.activeJob?.click1Shown === true);
      const id1 = st1.state.activeJob.requestId;

      const s2 = await openSse('RUN_QUICK q-queued-2');
      const st2 = await watchStream(st1.seq, sr => sr.state.queue.length === 1);
      const id2 = st2.state.queue[0].requestId;

      await postUi('/api/action', { action: 'approve', requestId: id1 });
      assert.match(await s1.textPromise, /"outcome":"COMPLETED","exitCode":0/);

      const stNext = await watchStream(st2.seq, sr => sr.state.activeJob?.requestId === id2 && sr.state.activeJob?.click1Shown === true);
      await postUi('/api/action', { action: 'approve', requestId: id2 });
      assert.match(await s2.textPromise, /"outcome":"COMPLETED","exitCode":0/);

      assert.deepEqual(spawnLog, [`INTERACTIVE|${broker.cacheDir}`, `PREFLIGHT_ONLY|${broker.cacheDir}`, `INTERACTIVE|${broker.cacheDir}`]);
    });
  }

  {
    const spawnLog = [];
    await withBroker({
      stub: { spawnLog, preflight: 'ok', preflightOnly: 'fail-1204' }
    }, async ({ dataDir, broker, postIpc, postUi, watchStream, openSse }) => {
      const s1 = await openSse('RUN_QUICK keep-active');
      const st1 = await watchStream(0, sr => sr.state.activeJob?.click1Shown === true);
      const id1 = st1.state.activeJob.requestId;

      const r2 = await postIpc({ mode: 'ScriptText', reason: 'queued-bad-runner', script: '1', workDir: 'C:\\Windows' });
      assert.equal(r2.status, 409);
      const j2 = await r2.json();
      assert.equal(j2.outcome, 'RUNNER_INVALID');
      assert.equal(j2.exitCode, 1204);
      assert.equal((await postUi('/api/state', {})).json.queue.length, 0);

      await postUi('/api/action', { action: 'approve', requestId: id1 });
      assert.match(await s1.textPromise, /"outcome":"COMPLETED","exitCode":0/);

      const audits = fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
      assert.equal(audits.length, 1);
      assert.equal(audits[0].requestId, id1);
      assert.deepEqual(spawnLog, [`INTERACTIVE|${broker.cacheDir}`, `PREFLIGHT_ONLY|${broker.cacheDir}`]);
    });
  }

  return 'Verified non-blocking boot -BuildCache (.exe skip + missing-runner fallback), idle single-preflight, and queued -PreflightOnly';
});

// ==================== REPO INTEGRATION (A5-REPO-01..13) ====================

await runCase('A5-REPO-01', 'Repo sidecars\\broker\\main.mjs real child spawn (process.execArgv), runtime.json, .NET 4.8 401/409, and SidecarApp checks', async () => {
  const mainSrc = fs.readFileSync(mainMjsPath, 'utf8');
  const mainNoComments = mainSrc.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.equal(
    /\bSidecarApp\.prototype\.getConversationMetadata\b|\b(?:app|sidecar|this)\.getConversationMetadata\s*\(/.test(mainNoComments),
    false,
    'main.mjs must not call blocking SidecarApp.getConversationMetadata()'
  );

  const tempData = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-repo-broker-'));
  const stagedDir = path.join(tempData, 'staged');
  fs.mkdirSync(stagedDir, { recursive: true });
  fs.writeFileSync(path.join(stagedDir, 'stale.json'), '{"stale":true}', 'utf8');
  fs.writeFileSync(path.join(tempData, 'runtime.json'), '{"port":1,"token":"old"}', 'utf8');

  const uiToken = crypto.randomBytes(16).toString('hex');
  const child = spawn(process.execPath, [...process.execArgv, mainMjsPath], {
    cwd: path.dirname(mainMjsPath),
    env: {
      ...process.env,
      ELECTRON_RUN_AS_NODE: '1',
      ANTIGRAVITY_EXECUTABLE_DATA_DIR: tempData,
      ANTIGRAVITY_LS_ADDRESS: '127.0.0.1:1',
      ANTIGRAVITY_CSRF_TOKEN: 'test-csrf',
      ANTIGRAVITY_SIDECAR_WEB_PORT: '0',
      ANTIGRAVITY_SIDECAR_UI_TOKEN: uiToken,
      ANTIGRAVITY_SOURCE_METADATA: JSON.stringify({
        tool: { conversationId: 'conv-repo-probe-1', stepIndex: 42, toolCall: { id: 'call-repo-99', name: 'run_command', argumentsJson: '{"CommandLine":"SECRET_MUST_NOT_LEAK"}' } }
      })
    },
    windowsHide: true
  });

  let stdout = '';
  let stderr = '';
  child.stdout.on('data', d => { stdout += d.toString('utf8'); });
  child.stderr.on('data', d => { stderr += d.toString('utf8'); });

  try {
    let webPort = 0;
    let rt = null;
    const runtimePath = path.join(tempData, 'runtime.json');
    for (let i = 0; i < 80; i++) {
      const m = stdout.match(/\[sidecar\]\s+listening on 127\.0\.0\.1:(\d+)/i);
      if (m) webPort = Number(m[1]);
      if (fs.existsSync(runtimePath)) {
        try {
          const c = JSON.parse(fs.readFileSync(runtimePath, 'utf8'));
          if (c.pid === child.pid && c.port > 0) rt = c;
        } catch {}
      }
      if (webPort > 0 && rt) break;
      if (child.exitCode !== null) throw new Error(`main.mjs exited prematurely (${child.exitCode}): stdout=${stdout} stderr=${stderr}`);
      await new Promise(r => setTimeout(r, 100));
    }
    assert.ok(webPort > 0 && rt, `main.mjs did not initialize: stdout=${stdout} stderr=${stderr}`);
    assert.match(rt.token, /^[0-9a-f]{64}$/);
    assert.equal(fs.existsSync(path.join(stagedDir, 'stale.json')), false, 'Startup sweep must delete stale staged/');

    const r401 = await fetch(`http://127.0.0.1:${rt.port}/ipc/requests`, {
      method: 'POST', headers: { Authorization: 'Bearer bad', 'Content-Type': 'application/json' }, body: '{}'
    });
    assert.equal(r401.status, 401);

    const ipcAc = new AbortController();
    const tmr = setTimeout(() => ipcAc.abort(), 15000);
    let ipcSummary = '';
    try {
      const rIpc = await fetch(`http://127.0.0.1:${rt.port}/ipc/requests`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${rt.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: 'ScriptText', reason: 'probe', script: 'Write-Output 1', args: [], workDir: 'C:\\Windows', encoding: 'auto',
          sourceMeta: { conversationId: 'conv-repo-probe-1', stepIndex: 42, toolCallId: 'call-repo-99', argumentsJson: '{"CommandLine":"SECRET_MUST_NOT_LEAK"}' }
        }),
        signal: ipcAc.signal
      });
      if (rIpc.status === 409) {
        const jIpc = await rIpc.json();
        assert.ok([1202, 1203, 1204].includes(jIpc.exitCode), `Unexpected 409 exitCode: ${JSON.stringify(jIpc)}`);
        ipcSummary = `preflight409=${jIpc.outcome}`;
      } else if (rIpc.status === 200) {
        ipcAc.abort();
        ipcSummary = 'sse200-aborted';
      } else {
        assert.fail(`Unexpected /ipc/requests status ${rIpc.status}`);
      }
    } finally {
      clearTimeout(tmr);
    }

    const st = await postUiJson(webPort, uiToken, '/api/state', {});
    assert.equal(st.status, 200);
    assert.equal(JSON.stringify(st.json).includes('SECRET_MUST_NOT_LEAK'), false);
    const stream = await postUiJson(webPort, uiToken, '/api/stream', { sinceSeq: 0, waitMs: 50 });
    assert.equal(stream.status, 200);
    assert.equal(JSON.stringify(stream.json).includes('SECRET_MUST_NOT_LEAK'), false);
    return `Live main.mjs spawn verified: ipcPort=${rt.port}, webPort=${webPort}, ${ipcSummary}`;
  } finally {
    try { execFileSync('taskkill.exe', ['/F', '/T', '/PID', String(child.pid)], { stdio: 'ignore', windowsHide: true }); } catch {}
    try { child.kill(); } catch {}
    await new Promise(r => setTimeout(r, 150));
    fs.rmSync(tempData, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

await runCase('A5-REPO-02', 'Real startBroker click1DeadlineAt propagation, fallback deadline, click1TimeoutSeconds immutability, and non-premature watchdog', async () => {
  return await withBroker({
    stub: { sendClick1Deadline: true, click1DelayMs: 600, omitDeadlineDelayMs: 50, slowStartDelayMs: 1500 },
    brokerOpts: { click1BackupSlackStartMs: 2500, click1BackupSlackShownMs: 800 }
  }, async ({ postUi, watchStream, openSse }) => {
    await postUi('/api/action', { action: 'save-config', config: { click1TimeoutSeconds: 8 } });
    const tReq1 = Date.now();
    const sse1 = await openSse('sync-case-1');
    const st1Init = await watchStream(0, sr => sr.state.activeJob !== null);
    assert.equal(st1Init.state.activeJob.click1Shown, false);
    assert.equal(st1Init.state.activeJob.click1DeadlineAt, null);
    assert.equal(st1Init.state.activeJob.click1TimeoutSeconds, 8);

    const st1Shown = await watchStream(st1Init.seq, sr => sr.state.activeJob?.click1Shown === true);
    const tShown1 = Date.now();
    const dl1 = st1Shown.state.activeJob.click1DeadlineAt;
    assert.ok(Number.isInteger(dl1));
    assert.ok(dl1 >= tReq1 + 8500 && dl1 <= tShown1 + 8500, `click1DeadlineAt=${dl1} not anchored near click1_shown`);

    await postUi('/api/action', { action: 'save-config', config: { click1TimeoutSeconds: 120 } });
    assert.equal((await postUi('/api/state', {})).json.activeJob.click1TimeoutSeconds, 8);
    await postUi('/api/action', { action: 'deny', requestId: st1Shown.state.activeJob.requestId });
    const sse1Text = await sse1.textPromise;
    assert.ok(sse1Text.includes(`"click1DeadlineAt":${dl1}`));
    assert.match(sse1Text, /"outcome":"DENIED_CLICK1"/);

    // Fallback when helper omits click1DeadlineAt
    const tBefore2 = Date.now();
    const seq2 = (await postUi('/api/state', {})).json.seq;
    const sse2 = await openSse('OMIT_DEADLINE');
    const st2Shown = await watchStream(seq2, sr => sr.state.activeJob?.click1Shown === true);
    const tAfter2 = Date.now();
    const dl2 = st2Shown.state.activeJob.click1DeadlineAt;
    assert.ok(dl2 >= tBefore2 + 119000 && dl2 <= tAfter2 + 120500, `Fallback deadline ${dl2} out of range`);
    await postUi('/api/action', { action: 'deny', requestId: st2Shown.state.activeJob.requestId });
    await sse2.textPromise;

    // SLOW_START (1.5s delay with 1s timeout) must NOT fire initial watchdog prematurely (2.5s start slack -> 800ms shown slack)
    await postUi('/api/action', { action: 'save-config', config: { click1TimeoutSeconds: 1 } });
    const seq3 = (await postUi('/api/state', {})).json.seq;
    const sse3 = await openSse('SLOW_START');
    const st3Shown = await watchStream(seq3, sr => sr.state.activeJob?.click1Shown === true);
    const sse3Text = await sse3.textPromise;
    const tTimeout3 = Date.now();
    assert.match(sse3Text, /"outcome":"TIMEOUT_CLICK1","exitCode":1460/);
    assert.ok(tTimeout3 >= st3Shown.state.activeJob.click1DeadlineAt + 700, 'Backup timer fired prematurely');
    return `Verified click1DeadlineAt propagation (${dl1}), fallback, and non-premature watchdog`;
  });
});

await runCase('A5-REPO-03', 'Live app.js UTC deadline countdown math, paused pre-click1_shown state, and <= 250 ms cadence', async () => {
  const sb = createAppSandbox({
    initialSnap: { seq: 1, activeJob: null, queue: [], config: { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 }, audit: [] }
  });
  try {
    await sb.start();
    assert.equal(sb.activeIntervals().length, 0, 'countdown interval must not run while idle');
    const cdText = sb.getEl('countdown-text');
    const cdBar = sb.getEl('countdown-bar');

    await sb.pushSnap({
      seq: 2,
      activeJob: { requestId: 'r-ui-1', state: 'AWAITING_CLICK1', click1Shown: false, click1TimeoutSeconds: 120, click1DeadlineAt: null, reason: 'test', mode: 'ScriptText', encoding: 'auto', workDir: 'C:\\Windows', manifestSha256: 'ab'.repeat(32), script: '1' },
      queue: [], config: { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 }, audit: []
    });
    assert.equal(cdText.textContent, 'Auto-cancels in 02:00');
    assert.equal(cdBar.style.width, '100%');

    const t0 = sb.getFakeNow();
    await sb.pushSnap({
      seq: 3,
      activeJob: { requestId: 'r-ui-1', state: 'AWAITING_CLICK1', click1Shown: true, click1TimeoutSeconds: 120, click1DeadlineAt: t0 + 120000, reason: 'test', mode: 'ScriptText', encoding: 'auto', workDir: 'C:\\Windows', manifestSha256: 'ab'.repeat(32), script: '1' },
      queue: [], config: { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 }, audit: []
    });
    assert.equal(sb.activeIntervals().length, 1, 'countdown interval must run once Click-1 is shown');
    const iv = sb.activeIntervals()[0];
    assert.ok(iv.ms <= 250, `Expected countdown interval <= 250 ms, got ${iv.ms}`);
    sb.setFakeNow(t0 + 1500); iv.fn();
    assert.equal(cdText.textContent, 'Auto-cancels in 01:59');
    assert.equal(cdBar.style.width, '98.8%');
    sb.setFakeNow(t0 + 119001); iv.fn();
    assert.equal(cdText.textContent, 'Auto-cancels in 00:01');
    sb.setFakeNow(t0 + 120000); iv.fn();
    assert.equal(cdText.textContent, 'Auto-cancels in 00:00');
    assert.equal(cdBar.style.width, '0.0%');

    await sb.pushSnap({
      seq: 4,
      activeJob: { requestId: 'r-ui-2', state: 'AWAITING_CLICK1', click1Shown: true, click1TimeoutSeconds: 0, click1DeadlineAt: null, reason: 'no-timeout', mode: 'ScriptText', encoding: 'auto', workDir: 'C:\\Windows', manifestSha256: 'cd'.repeat(32), script: '2' },
      queue: [], config: { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 }, audit: []
    });
    assert.equal(cdText.textContent, 'No timeout (manual decision required)');
    assert.equal(cdBar.style.width, '100%');
    return `Verified unmodified app.js UTC countdown math and ${iv.ms} ms cadence`;
  } finally {
    sb.closeLoop();
  }
});

await runCase('A5-REPO-04', 'Real startBroker archive-audit gzip archival (UTF-8 round-trip), truncation, active/queued preservation, and empty clear', async () => {
  return await withBroker({
    stub: {},
    beforeStart: ({ dataDir }) => {
      const s1 = { requestId: 'req-seed-1', reason: '状态/测试 utf8 entry 1', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:01:00.000Z', workDir: 'C:\\Windows', manifestSha256: '11'.repeat(32) };
      const s2 = { requestId: 'req-seed-2', reason: 'seed entry 2', outcome: 'DENIED_CLICK1', exitCode: 1223, finishedAt: '2026-11-24T01:02:00.000Z', workDir: 'C:\\Windows', manifestSha256: '22'.repeat(32) };
      fs.writeFileSync(path.join(dataDir, 'audit.jsonl'), JSON.stringify(s1) + '\n' + JSON.stringify(s2) + '\n', 'utf8');
    }
  }, async ({ dataDir, broker, postUi, watchStream, openSse }) => {
    const st0 = (await postUi('/api/state', {})).json;
    assert.equal(st0.audit.length, 2);

    const sse1 = await openSse('keep-running');
    const stC1 = await watchStream(st0.seq, sr => sr.state.activeJob?.click1Shown === true);
    const req1Id = stC1.state.activeJob.requestId;
    await postUi('/api/action', { action: 'approve', requestId: req1Id });
    const stRun = await watchStream(stC1.seq, sr => sr.state.activeJob?.state === 'RUNNING');

    const sse2 = await openSse('keep-queued');
    const stQ = await watchStream(stRun.seq, sr => sr.state.queue.length === 1);
    const req2Id = stQ.state.queue[0].requestId;

    const clearRes = (await postUi('/api/action', { action: 'archive-audit' })).json;
    assert.equal(clearRes.ok, true);
    assert.equal(clearRes.clearedCount, 2);
    assert.match(clearRes.archiveName, /^audit-[A-Za-z0-9._-]+\.jsonl\.gz$/);
    assert.ok(clearRes.archivePath && fs.existsSync(clearRes.archivePath));
    assert.equal(clearRes.state.audit.length, 0);
    assert.equal(clearRes.state.activeJob?.requestId, req1Id);
    assert.equal(clearRes.state.queue.length, 1);
    assert.equal(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8'), '');

    const gunzipped = zlib.gunzipSync(fs.readFileSync(clearRes.archivePath)).toString('utf8');
    assert.equal(gunzipped.includes('状态/测试 utf8 entry 1'), true);
    assert.equal(gunzipped.includes('req-seed-2'), true);
    const readBack = (await postUi('/api/action', { action: 'read-audit-archive', name: clearRes.archiveName })).json;
    assert.deepEqual(readBack.entries.map(e => e.requestId), ['req-seed-2', 'req-seed-1']);

    const archivesBefore = fs.readdirSync(broker.archiveDir);
    const emptyRes = (await postUi('/api/action', { action: 'archive-audit' })).json;
    assert.equal(emptyRes.clearedCount, 0);
    assert.equal(emptyRes.archivePath, null);
    assert.deepEqual(fs.readdirSync(broker.archiveDir), archivesBefore);

    await postUi('/api/action', { action: 'cancel', requestId: req2Id });
    await postUi('/api/action', { action: 'kill', requestId: req1Id });
    await Promise.all([sse1.textPromise, sse2.textPromise]);
    assert.equal(fs.readFileSync(path.join(dataDir, 'audit.jsonl'), 'utf8').trim().split(/\r?\n/).filter(Boolean).length, 2);
    return 'Verified in-process gzip archive, UTF-8 round-trip, ongoing preservation, and empty clear';
  });
});

await runCase('A5-REPO-05', 'Real startBroker DI open-audit-archives creates ARCHIVE_DIR, enforces X-Sidecar-Token, and mocks Explorer', async () => {
  const mainNoComments = fs.readFileSync(mainMjsPath, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.equal(/(NO_EXPLORER|SKIP_EXPLORER|DISABLE_EXPLORER|MOCK_EXPLORER)/i.test(mainNoComments), false);

  const spawnCalls = [];
  let unrefCalled = 0;
  return await withBroker({
    brokerOpts: {
      spawnExplorer: (cmd, args, opts) => {
        spawnCalls.push({ cmd, args, opts });
        return { unref: () => { unrefCalled++; } };
      }
    }
  }, async ({ broker, postUi }) => {
    assert.equal(fs.existsSync(broker.archiveDir), false);
    assert.equal((await postUi('/api/action', { action: 'open-audit-archives' }, '')).status, 401);
    assert.equal(spawnCalls.length, 0);

    const auth = await postUi('/api/action', { action: 'open-audit-archives' });
    assert.equal(auth.status, 200);
    assert.equal(auth.json.ok, true);
    assert.equal(auth.json.archiveDir, broker.archiveDir);
    assert.equal(fs.existsSync(broker.archiveDir), true);
    assert.equal(spawnCalls.length, 1);
    assert.equal(spawnCalls[0].cmd, 'explorer.exe');
    assert.deepEqual(spawnCalls[0].args, [broker.archiveDir]);
    assert.deepEqual(spawnCalls[0].opts, { detached: true, stdio: 'ignore', windowsHide: false });
    assert.equal(unrefCalled, 1);
    assert.equal('sidecarInfo' in (await postUi('/api/state', {})).json, false, 'snapshot must not leak sidecar paths');
    return 'Verified startBroker DI, 401 auth gate, ARCHIVE_DIR creation, and mocked explorer.exe launch';
  });
});

await runCase('A5-REPO-06', 'Real startBroker one-shot setTimeout reminder re-arm from last dismissal and cancel on config/finish', async () => {
  const reminderTimes = [];
  return await withBroker({
    stub: { reminderTimes, dismissFirstReminderMs: 200 },
    brokerOpts: { reminderIntervalMs: 900 }
  }, async ({ postUi, watchStream, openSse }) => {
    await postUi('/api/action', { action: 'save-config', config: { reminderIntervalSeconds: 2 } });

    const sse1 = await openSse('rem-run-1');
    const stC1 = await watchStream(0, sr => sr.state.activeJob?.click1Shown === true);
    const req1Id = stC1.state.activeJob.requestId;
    await postUi('/api/action', { action: 'approve', requestId: req1Id });
    const stRun = await watchStream(stC1.seq, sr => sr.state.activeJob?.state === 'RUNNING');

    const sse2 = await openSse('rem-queue-2');
    const stShown1 = await watchStream(stRun.seq, sr => sr.state.reminder?.active === true);
    const stDismiss1 = await watchStream(stShown1.seq, sr => sr.state.reminder?.active === false);
    const tDismiss1 = Date.now();

    await new Promise(r => setTimeout(r, 500));
    assert.equal(reminderTimes.length, 1, '2nd reminder spawned prematurely');

    const stShown2 = await watchStream(stDismiss1.seq, sr => sr.state.reminder?.active === true);
    const sse3 = await openSse('rem-queue-3');
    const stQ3 = await watchStream(stShown2.seq, sr => sr.state.queue.length === 2);

    const tDismiss2 = Date.now();
    const dRes = await postUi('/api/action', { action: 'dismiss-reminder' });
    assert.equal(dRes.json.state.reminder.active, false);

    await new Promise(r => setTimeout(r, 500));
    assert.equal(reminderTimes.length, 2, '3rd reminder spawned prematurely');

    await watchStream(Math.max(stQ3.seq, dRes.json.seq), sr => sr.state.reminder?.active === true);
    assert.equal(reminderTimes.length, 3);
    assert.ok(reminderTimes[1] - tDismiss1 >= 800, `2nd reminder early: ${reminderTimes[1] - tDismiss1}ms`);
    assert.ok(reminderTimes[2] - tDismiss2 >= 800, `3rd reminder early: ${reminderTimes[2] - tDismiss2}ms`);

    await postUi('/api/action', { action: 'dismiss-reminder' });
    await postUi('/api/action', { action: 'save-config', config: { reminderIntervalSeconds: 0 } });
    await new Promise(r => setTimeout(r, 1100));
    assert.equal(reminderTimes.length, 3, 'reminderIntervalSeconds=0 must disable reminders even with reminderIntervalMs override');

    await postUi('/api/action', { action: 'save-config', config: { reminderIntervalSeconds: 2 } });
    for (const q of (await postUi('/api/state', {})).json.queue) {
      await postUi('/api/action', { action: 'cancel', requestId: q.requestId });
    }
    await postUi('/api/action', { action: 'kill', requestId: req1Id });
    await Promise.all([sse1.textPromise, sse2.textPromise, sse3.textPromise]);
    await new Promise(r => setTimeout(r, 1100));
    assert.equal(reminderTimes.length, 3);
    return `Verified one-shot reminder timings (+${reminderTimes[1] - tDismiss1}ms native, +${reminderTimes[2] - tDismiss2}ms UI) & cancel`;
  });
});

await runCase('A5-REPO-07', 'Live app.js Live|Archived tabs, shared renderer, 2-click 1.5s Archive + 250ms guard, SSE isolation, P2a/P2b/P2c races & revert triggers', async () => {
  const sampleAudit = [{ requestId: 'req-a1', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:02:03.000Z', reason: 'sample audit', workDir: 'C:\\Windows', manifestSha256: 'ab'.repeat(32) }];
  const sampleAudit2 = [{ requestId: 'req-a2', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:05:00.000Z', reason: 'second audit', workDir: 'C:\\Windows', manifestSha256: 'cd'.repeat(32) }, ...sampleAudit];
  let mockArchives = [
    { name: 'audit-2026-11-24T02-00-00-000Z-aaaa.jsonl.gz', sizeBytes: 2048, createdAt: '2026-11-24T02:00:00.000Z' },
    { name: 'audit-2026-11-23T12-30-00-000Z-bbbb.jsonl.gz', sizeBytes: 1024, createdAt: '2026-11-23T12:30:00.000Z' }
  ];
  const mockArchiveEntries = {
    'audit-2026-11-24T02-00-00-000Z-aaaa.jsonl.gz': [{ requestId: 'req-arch-new', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:50:00.000Z', reason: 'newer', workDir: 'C:\\Windows', manifestSha256: 'ef'.repeat(32) }],
    'audit-2026-11-23T12-30-00-000Z-bbbb.jsonl.gz': [{ requestId: 'req-arch-old', outcome: 'DENIED_CLICK1', exitCode: 1223, finishedAt: '2026-11-23T12:15:00.000Z', reason: 'older', workDir: 'C:\\Temp', manifestSha256: '12'.repeat(32) }]
  };
  let failReadName = '', holdReadName = '', holdListRequests = false;
  const pendingReadResolvers = new Map();
  const pendingListResolvers = [];
  const cfg = { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };

  const sb = createAppSandbox({
    fake1500Timer: true,
    initialSnap: { seq: 1, activeJob: null, queue: [], config: cfg, audit: sampleAudit, auditArchiveCount: mockArchives.length, auditArchives: mockArchives },
    onAction: async (payload) => {
      if (payload.action === 'archive-audit') {
        const newArch = 'audit-2026-11-24T03-00-00-000Z-cccc.jsonl.gz';
        mockArchives = [{ name: newArch, sizeBytes: 1536, createdAt: '2026-11-24T03:00:00.000Z' }, ...mockArchives];
        mockArchiveEntries[newArch] = [...sampleAudit];
        return { ok: true, status: 200, json: async () => ({ ok: true, clearedCount: 1, archiveName: newArch, state: { seq: 10, activeJob: null, queue: [], config: cfg, audit: [], auditArchiveCount: mockArchives.length, auditArchives: mockArchives } }) };
      }
      if (payload.action === 'list-audit-archives') {
        if (holdListRequests) await new Promise(r => pendingListResolvers.push(r));
        return { ok: true, status: 200, json: async () => ({ ok: true, archives: mockArchives, auditArchiveCount: mockArchives.length }) };
      }
      if (payload.action === 'read-audit-archive') {
        if (holdReadName && payload.name === holdReadName) {
          await new Promise(r => { if (!pendingReadResolvers.has(payload.name)) pendingReadResolvers.set(payload.name, []); pendingReadResolvers.get(payload.name).push(r); });
        }
        if (failReadName && payload.name === failReadName) return { ok: false, status: 422, json: async () => ({ ok: false, error: 'Corrupt DEFLATE stream' }) };
        return { ok: true, status: 200, json: async () => ({ ok: true, name: payload.name, sizeBytes: 1024, entries: mockArchiveEntries[payload.name] || [] }) };
      }
      if (payload.action === 'open-audit-archives') return { ok: true, status: 200, json: async () => ({ ok: true, archiveDir: 'C:\\tmp\\archives' }) };
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
  });

  sb.getEl('btn-archive-audit-label').textContent = 'Archive';
  sb.getEl('audit-panel-archived').classList.add('hidden');
  sb.getEl('tab-audit-live').classList.add('active');

  try {
    await sb.start();
    const btnClear = sb.getEl('btn-archive-audit'), lblClear = sb.getEl('btn-archive-audit-label'), btnArchives = sb.getEl('btn-open-archives');
    const tabLive = sb.getEl('tab-audit-live'), tabArchived = sb.getEl('tab-audit-archived');
    const panelLive = sb.getEl('audit-panel-live'), panelArchived = sb.getEl('audit-panel-archived');
    const archiveSelect = sb.getEl('archive-select'), archiveList = sb.getEl('archive-list'), archiveEmpty = sb.getEl('archive-empty');
    const archiveStatus = sb.getEl('archive-status'), archiveBadge = sb.getEl('archive-count-badge'), auditList = sb.getEl('audit-list');

    assert.equal(archiveBadge.textContent, '2');
    assert.equal(auditList.children.length, 1);
    const liveDetails = auditList.children[0];
    assert.match(liveDetails.children[0].children[0].children[1].textContent, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
    liveDetails.open = true;
    await sb.pushSnap({ seq: 2, activeJob: null, queue: [], config: cfg, audit: sampleAudit2, auditArchives: mockArchives });
    assert.equal(auditList.children[1], liveDetails, 'keyed reconciliation must reuse existing <details> node');
    assert.equal(auditList.children[1].open, true, 'keyed reconciliation must preserve expanded <details> natively');

    // 2-click 1500ms + 250ms guard + SSE isolation
    btnClear.dispatch('click');
    assert.equal(btnClear.classList.contains('armed'), true);
    assert.equal(btnClear.disabled, false);
    assert.equal(lblClear.textContent, 'Confirm');
    sb.setFakeNow(sb.getFakeNow() + 150);
    btnClear.dispatch('click');
    assert.equal(sb.actionCalls.length, 0);
    await sb.pushSnap({ seq: 3, activeJob: null, queue: [], config: cfg, audit: sampleAudit2, auditArchiveCount: mockArchives.length, auditArchives: mockArchives });
    assert.equal(btnClear.classList.contains('armed'), true);
    sb.setFakeNow(sb.getFakeNow() + 350);
    btnClear.dispatch('click');
    await new Promise(r => setTimeout(r, 20));
    assert.equal(sb.actionCalls[0].action, 'archive-audit');
    assert.equal(btnClear.disabled, true);
    assert.equal(archiveBadge.textContent, '3');

    tabArchived.dispatch('click');
    await new Promise(r => setTimeout(r, 25));
    assert.equal(sb.actionCalls.filter(c => c.action === 'list-audit-archives').length, 0, 'tab switch must use snapshot archive list');
    assert.equal(panelLive.classList.contains('hidden'), true);
    assert.equal(panelArchived.classList.contains('hidden'), false);
    assert.equal(archiveList.children[0].dataset.requestId, 'req-a1');

    archiveSelect.value = 'audit-2026-11-23T12-30-00-000Z-bbbb.jsonl.gz';
    archiveSelect.dispatch('change');
    await new Promise(r => setTimeout(r, 25));
    archiveList.children[0].open = true; archiveList.children[0].dispatch('toggle');
    const extraArch = [{ name: 'audit-2026-11-24T04-00-00-000Z-dddd.jsonl.gz', sizeBytes: 512, createdAt: '2026-11-24T04:00:00.000Z' }, ...mockArchives];
    await sb.pushSnap({ seq: 11, activeJob: null, queue: [], config: cfg, audit: sampleAudit, auditArchiveCount: extraArch.length, auditArchives: extraArch });
    assert.equal(tabArchived.classList.contains('active'), true);
    assert.equal(archiveSelect.value, 'audit-2026-11-23T12-30-00-000Z-bbbb.jsonl.gz');
    assert.equal(archiveList.children[0].open, true);

    const callsBeforeOpen = sb.actionCalls.length;
    btnArchives.dispatch('click');
    await new Promise(r => setTimeout(r, 15));
    assert.equal(sb.actionCalls[callsBeforeOpen].action, 'open-audit-archives');

    mockArchives = [];
    await sb.pushSnap({ seq: 12, activeJob: null, queue: [], config: cfg, audit: sampleAudit, auditArchiveCount: 0, auditArchives: [] });
    assert.equal(archiveSelect.disabled, true);
    assert.equal(archiveEmpty.classList.contains('hidden'), false);

    // Revert triggers: tab switch, 1500ms timer, Escape, visibilitychange, blur, pagehide, ResizeObserver collapse
    tabLive.dispatch('click');
    btnClear.dispatch('click');
    tabArchived.dispatch('click');
    await new Promise(r => setTimeout(r, 15));
    assert.equal(btnClear.classList.contains('armed'), false);
    tabLive.dispatch('click');

    const callsBeforeRevert = sb.actionCalls.length;
    btnClear.dispatch('click');
    const expEntry = Array.from(sb.pendingTimeouts.entries()).find(([, v]) => v.ms === 1500);
    sb.pendingTimeouts.delete(expEntry[0]); expEntry[1].fn();
    assert.equal(btnClear.classList.contains('armed'), false);

    btnClear.dispatch('click'); sb.sandbox.document.dispatch('keydown', { key: 'Escape' }); assert.equal(btnClear.classList.contains('armed'), false);
    btnClear.dispatch('click'); sb.sandbox.document.visibilityState = 'hidden'; sb.sandbox.document.dispatch('visibilitychange'); assert.equal(btnClear.classList.contains('armed'), false);
    sb.sandbox.document.visibilityState = 'visible'; sb.sandbox.document.dispatch('visibilitychange'); await sb.waitStreamReady();
    btnClear.dispatch('click'); sb.sandbox.window.dispatch('blur'); assert.equal(btnClear.classList.contains('armed'), false);
    btnClear.dispatch('click'); sb.sandbox.window.dispatch('pagehide'); assert.equal(btnClear.classList.contains('armed'), false);
    btnClear.dispatch('click'); sb.docEl.clientWidth = 0; sb.docEl.clientHeight = 0; sb.triggerResize(); assert.equal(btnClear.classList.contains('armed'), false);
    assert.equal(sb.actionCalls.length, callsBeforeRevert);

    // P2a/P2b/P2c races
    sb.docEl.clientWidth = 400; sb.docEl.clientHeight = 600; sb.triggerResize(); await sb.waitStreamReady();
    const archA = 'audit-2026-11-24T02-00-00-000Z-aaaa.jsonl.gz', archB = 'audit-2026-11-23T12-30-00-000Z-bbbb.jsonl.gz';
    mockArchives = [{ name: archA, sizeBytes: 2048, createdAt: '2026-11-24T02:00:00.000Z' }, { name: archB, sizeBytes: 1024, createdAt: '2026-11-23T12:30:00.000Z' }];
    await sb.pushSnap({ seq: 20, activeJob: null, queue: [], config: cfg, audit: sampleAudit, auditArchiveCount: 2, auditArchives: mockArchives });

    holdReadName = archA; tabArchived.dispatch('click');
    for (let i = 0; i < 40 && !(pendingReadResolvers.get(archA)?.length); i++) await new Promise(r => setTimeout(r, 10));
    assert.equal(archiveStatus.textContent, 'Loading archive...');
    archiveSelect.value = archB; archiveSelect.dispatch('change');
    await new Promise(r => setTimeout(r, 25));
    assert.equal(archiveStatus.classList.contains('hidden'), true, 'P2a: fast B must clear loading status immediately');
    holdReadName = '';
    while (pendingReadResolvers.get(archA)?.length) pendingReadResolvers.get(archA).shift()();
    await new Promise(r => setTimeout(r, 25));
    assert.equal(archiveSelect.value, archB);

    failReadName = archA; archiveSelect.value = archA; archiveSelect.dispatch('change');
    await new Promise(r => setTimeout(r, 25));
    assert.equal(archiveStatus.classList.contains('error'), true);
    const readsAtFail = sb.actionCalls.filter(c => c.action === 'read-audit-archive').length;
    await sb.pushSnap({ seq: 21, activeJob: null, queue: [], config: cfg, audit: sampleAudit, auditArchiveCount: 2, auditArchives: mockArchives });
    assert.equal(sb.actionCalls.filter(c => c.action === 'read-audit-archive').length, readsAtFail, 'P2b: SSE must not re-fetch');
    assert.equal(archiveStatus.classList.contains('error'), true);
    failReadName = '';

    // XSS safety: untrusted reason/script/scriptPreview stay literal textContent (no innerHTML / injected nodes)
    const xss = '<img src=x onerror=alert(1)>';
    const xssAudit = [{ requestId: 'req-xss', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:06:00.000Z', reason: xss, workDir: 'C:\\Windows', manifestSha256: 'aa'.repeat(32), scriptPreview: xss, outputTail: xss }];
    tabLive.dispatch('click');
    await sb.pushSnap({
      seq: 27,
      activeJob: { requestId: 'req-xss-act', state: 'AWAITING_CLICK1', click1Shown: true, reason: xss, mode: 'ScriptText', encoding: 'auto', workDir: 'C:\\Windows', manifestSha256: 'aa'.repeat(32), script: xss, args: [xss] },
      queue: [{ requestId: 'req-q1', reason: xss, workDir: 'C:\\Windows', manifestSha256: 'bb'.repeat(32) }],
      config: cfg,
      audit: xssAudit,
      auditArchives: mockArchives
    });
    assert.equal(sb.getEl('active-reason').textContent, xss);
    assert.equal(sb.getEl('active-script').textContent, xss);
    assert.equal(sb.getEl('active-args').children[0].textContent, xss);
    assert.equal(auditList.children[0].children[0].children[1].textContent, xss);
    assert.equal(sb.getEl('btn-approve').classList.contains('hidden'), false);
    assert.equal(sb.getEl('btn-kill').classList.contains('hidden'), true);
    // Delegated preset click
    const fakePreset = sb.makeEl('', 'button');
    fakePreset.dataset.target = 'input-click1-timeout';
    fakePreset.dataset.val = '600';
    sb.getEl('settings-drawer').dispatch('click', { target: fakePreset });
    assert.equal(sb.getEl('input-click1-timeout').value, '600');
    return 'Verified app.js Live|Archived tabs, keyed reconciliation, 2-click/250ms/1500ms Archive, P2a/P2b races, XSS safety, and delegated events';
  } finally {
    sb.closeLoop();
  }
});

await runCase('A5-REPO-08', 'Real startBroker list-audit-archives, auditArchiveCount, archive-audit -> read-audit-archive round-trip parity, and removed-action 400 rejections', async () => {
  const eBase = { requestId: 'req-rt-0', createdAt: '2026-11-24T00:59:50.000Z', startedAt: '2026-11-24T00:59:51.000Z', finishedAt: '2026-11-24T01:00:00.000Z', mode: 'ScriptText', reason: 'rotated utf8 状态', workDir: 'C:\\Windows', args: ['--flag'], encoding: 'utf8', normalWindow: false, targetMeta: null, attribution: { agentLabel: 'Antigravity', workspace: 'ws', conversationId: 'conv-1', stepIndex: 1 }, manifestSha256: '00'.repeat(32), outcome: 'COMPLETED', exitCode: 0, message: 'done', scriptPreview: 'Write-Output "状态"', outputTail: '状态' };
  const eLive1 = { ...eBase, requestId: 'req-rt-1', finishedAt: '2026-11-24T01:01:00.000Z', reason: 'live entry 1' };
  const eLive2 = { ...eBase, requestId: 'req-rt-2', finishedAt: '2026-11-24T01:02:00.000Z', reason: 'live entry 2', outcome: 'DENIED_CLICK1', exitCode: 1223 };
  return await withBroker({
    beforeStart: ({ dataDir }) => {
      fs.writeFileSync(path.join(dataDir, 'audit.jsonl'), JSON.stringify(eLive1) + '\n' + JSON.stringify(eLive2) + '\n', 'utf8');
    }
  }, async ({ broker, dataDir, postUi }) => {
    assert.equal((await postUi('/api/action', { action: 'list-audit-archives' }, '')).status, 401);
    const emptyList = await postUi('/api/action', { action: 'list-audit-archives' });
    assert.deepEqual(emptyList.json, { ok: true, archives: [], auditArchiveCount: 0 });
    assert.equal(fs.existsSync(broker.archiveDir), false);

    const arch1 = await postUi('/api/action', { action: 'archive-audit' });
    assert.equal(arch1.json.clearedCount, 2);
    assert.deepEqual((await postUi('/api/action', { action: 'read-audit-archive', name: arch1.json.archiveName })).json.entries, [eLive2, eLive1]);

    const eLive3 = { ...eBase, requestId: 'req-rt-3', finishedAt: '2026-11-24T02:00:00.000Z', reason: 'second batch' };
    fs.writeFileSync(path.join(dataDir, 'audit.jsonl'), JSON.stringify(eLive3) + '\n', 'utf8');
    const arch2 = await postUi('/api/action', { action: 'archive-audit' });
    fs.writeFileSync(path.join(broker.archiveDir, 'notes.txt'), 'ignore', 'utf8');
    fs.writeFileSync(path.join(broker.archiveDir, 'bad.zip'), 'ignore', 'utf8');
    fs.utimesSync(path.join(broker.archiveDir, arch1.json.archiveName), new Date('2026-11-24T01:00:00.000Z'), new Date('2026-11-24T01:00:00.000Z'));
    fs.utimesSync(path.join(broker.archiveDir, arch2.json.archiveName), new Date('2026-11-24T02:00:00.000Z'), new Date('2026-11-24T02:00:00.000Z'));

    const listRes = await postUi('/api/action', { action: 'list-audit-archives' });
    assert.deepEqual(listRes.json.archives.map(a => a.name), [arch2.json.archiveName, arch1.json.archiveName]);
    assert.deepEqual((await postUi('/api/action', { action: 'read-audit-archive', name: arch2.json.archiveName })).json.entries, [eLive3]);

    for (const removedAction of ['clear-audit', 'approve-click1']) {
      const badAct = await postUi('/api/action', { action: removedAction, requestId: 'req-rt-1' });
      assert.equal(badAct.status, 400, `Removed action ${removedAction} must return 400`);
      assert.match(String(badAct.json?.error || ''), /Unknown action/i);
    }
    return 'Verified list-audit-archives, archive-audit round-trip, filtering, newest-first sort, and removed-action 400 rejections';
  });
});

await runCase('A5-REPO-09', 'gzip archive reader round-trip: UTF-8, newest-first order, malformed/non-object lines skipped', async () => {
  const rec1 = { requestId: 'g-1', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:00:00.000Z', reason: 'first' };
  const rec2 = { requestId: 'g-2', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T02:00:00.000Z', reason: 'second utf8 测试' };
  const gzName = 'audit-2026-11-24T03-00-00-000Z-cafe.jsonl.gz';
  return await withBroker({
    beforeStart: ({ dataDir }) => {
      const archiveDir = path.join(dataDir, 'archives');
      fs.mkdirSync(archiveDir, { recursive: true });
      const text = JSON.stringify(rec1) + '\n' + 'not json\n' + '[1,2]\n' + '\n' + JSON.stringify(rec2) + '\r\n';
      fs.writeFileSync(path.join(archiveDir, gzName), zlib.gzipSync(Buffer.from(text, 'utf8')));
    }
  }, async ({ postUi }) => {
    const r = await postUi('/api/action', { action: 'read-audit-archive', name: gzName });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.entries, [rec2, rec1]);
    assert.equal(r.json.name, gzName);
    return 'Verified gzip round-trip, newest-first ordering, and malformed-line skipping';
  });
});

await runCase('A5-REPO-10', 'read-audit-archive & list-audit-archives security: 401 token, traversal/regex 400, missing 404, NTFS junction rejection', async () => {
  return await withBroker({
    beforeStart: ({ tempRoot, dataDir }) => {
      const outsideDir = path.join(tempRoot, 'outside');
      const archiveDir = path.join(dataDir, 'archives');
      fs.mkdirSync(archiveDir, { recursive: true });
      fs.mkdirSync(outsideDir, { recursive: true });
      fs.writeFileSync(path.join(outsideDir, 'audit-2026-11-24T00-00-00-000Z-out1.jsonl.gz'), zlib.gzipSync(Buffer.from('{"requestId":"escape"}\n')));
      fs.symlinkSync(outsideDir, path.join(archiveDir, 'audit-junction-dir.jsonl.gz'), 'junction');
    }
  }, async ({ tempRoot, broker, postUi }) => {
    assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-valid.jsonl.gz' }, '')).status, 401);
    for (const bad of [undefined, null, 123, '', '../audit-x.jsonl.gz', '..\\audit-x.jsonl.gz', 'sub/audit-x.jsonl.gz', 'audit-x.jsonl.gz\0.jsonl.gz', 'not-audit.jsonl.gz', 'audit-a b.jsonl.gz', 'audit-x.txt', 'audit-x.zip', 'audit-x.jsonl', 'audit-..jsonl.gz']) {
      assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: bad })).status, 400, `Expected 400 for ${JSON.stringify(bad)}`);
    }
    assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-2099-01-01T00-00-00-000Z-dead.jsonl.gz' })).status, 404);
    assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-junction-dir.jsonl.gz' })).status, 400);
    assert.deepEqual((await postUi('/api/action', { action: 'list-audit-archives' })).json.archives, []);

    fs.rmSync(broker.archiveDir, { recursive: true, force: true });
    fs.symlinkSync(path.join(tempRoot, 'outside'), broker.archiveDir, 'junction');
    assert.equal((await postUi('/api/action', { action: 'list-audit-archives' })).status, 400);
    assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-2026-11-24T00-00-00-000Z-out1.jsonl.gz' })).status, 400);
    return 'Verified 401 auth, 400 traversal/regex, 404 missing, and NTFS junction rejection';
  });
});

await runCase('A5-REPO-11', 'Anti-gzip-bomb (maxOutputLength 16 MiB, 413) and corrupt/truncated/empty gzip rejection (422) without crash', async () => {
  return await withBroker({
    beforeStart: ({ dataDir }) => {
      const archiveDir = path.join(dataDir, 'archives');
      fs.mkdirSync(archiveDir, { recursive: true });
      fs.writeFileSync(path.join(archiveDir, 'audit-bomb.jsonl.gz'), zlib.gzipSync(Buffer.alloc(17 * 1024 * 1024, 0x41)));
      fs.writeFileSync(path.join(archiveDir, 'audit-edge-ok.jsonl.gz'), zlib.gzipSync(Buffer.from('{"x":1}\n')));
      fs.writeFileSync(path.join(archiveDir, 'audit-corrupt.jsonl.gz'), Buffer.from('this is not gzip data'));
      const good = zlib.gzipSync(Buffer.from('{"x":1}\n'.repeat(1000)));
      fs.writeFileSync(path.join(archiveDir, 'audit-truncated.jsonl.gz'), good.subarray(0, good.length - 12));
      const flipped = Buffer.from(good);
      flipped[flipped.length - 6] ^= 0xff;
      fs.writeFileSync(path.join(archiveDir, 'audit-bad-crc.jsonl.gz'), flipped);
      fs.writeFileSync(path.join(archiveDir, 'audit-empty.jsonl.gz'), Buffer.alloc(0));
    }
  }, async ({ postUi }) => {
    assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-bomb.jsonl.gz' })).status, 413);
    assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: 'audit-edge-ok.jsonl.gz' })).status, 200);
    for (const n of ['audit-corrupt.jsonl.gz', 'audit-truncated.jsonl.gz', 'audit-bad-crc.jsonl.gz', 'audit-empty.jsonl.gz']) {
      assert.equal((await postUi('/api/action', { action: 'read-audit-archive', name: n })).status, 422, n);
    }
    assert.equal((await postUi('/api/state', {})).status, 200);
    return 'Verified gzip bomb cap (413) and corrupt/truncated/CRC/empty rejections (422) without crash';
  });
});

await runCase('A5-REPO-12', 'Unified line-threshold auto-archive rotation (env & options), Live reset, SSE stream, gzip content, and restart persistence', async () => {
  const prevEnvLines = process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES;
  const prevEnvBytes = process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES;
  try {
    process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES = '3';
    delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES;

    const persistRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-rot-persist-'));
    try {
      const data1 = path.join(persistRoot, 'data1');
      const fakeTransport = createFakeHelperTransport({ cacheDir: path.join(data1, 'bin'), autoApprove: true });
      const b1 = await startBroker({ dataDir: data1, helperTransport: fakeTransport, webPort: 0, uiToken: 't1', registerSignalHandlers: false, buildCache: false, spawnExplorer: () => ({ unref() {} }) });
      const submit = (b, reason) => fetch(`http://127.0.0.1:${b.ipcPort}/ipc/requests`, {
        method: 'POST', headers: { Authorization: `Bearer ${b.ipcBearerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'ScriptText', reason, script: 'Write-Output 1', args: [], workDir: 'C:\\Windows', encoding: 'auto' })
      }).then(r => r.text());

      await submit(b1, 'line-rot-1 状态');
      await submit(b1, 'line-rot-2 测试');
      assert.equal(fs.existsSync(b1.archiveDir), false);
      const st2 = (await postUiJson(b1.webPort, 't1', '/api/state', {})).json;
      assert.equal(st2.audit.length, 2);

      const [sr] = await Promise.all([
        watchStreamUntil(b1.webPort, 't1', st2.seq, sr => sr.state.activeJob === null && sr.state.auditArchives?.length === 1),
        submit(b1, 'line-rot-3 触发')
      ]);
      assert.deepEqual(sr.state.audit, []);
      const gzName = sr.state.auditArchives[0].name;
      assert.match(gzName, /\.jsonl\.gz$/);
      assert.equal(fs.statSync(path.join(data1, 'audit.jsonl')).size, 0);
      assert.equal(fs.readdirSync(data1).filter(n => /^audit\..*\.jsonl$/i.test(n)).length, 0);

      const read1 = await postUiJson(b1.webPort, 't1', '/api/action', { action: 'read-audit-archive', name: gzName });
      assert.deepEqual(read1.json.entries.map(e => e.reason), ['line-rot-3 触发', 'line-rot-2 测试', 'line-rot-1 状态']);

      const gunzipped = zlib.gunzipSync(fs.readFileSync(path.join(b1.archiveDir, gzName))).toString('utf8');
      assert.equal(gunzipped.includes('line-rot-1 状态'), true);

      await submit(b1, 'post-rot-4');
      await b1.close();

      const bRestart = await startBroker({ dataDir: data1, helperTransport: fakeTransport, webPort: 0, uiToken: 't1', registerSignalHandlers: false, buildCache: false });
      try {
        const stR = (await postUiJson(bRestart.webPort, 't1', '/api/state', {})).json;
        assert.equal(stR.audit.length, 1);
        assert.equal(stR.audit[0].reason, 'post-rot-4');
        assert.equal(stR.auditArchives.length, 1);
      } finally { await bRestart.close(); }
    } finally {
      fs.rmSync(persistRoot, { recursive: true, force: true });
    }

    process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES = '99';
    await withBroker({ stub: { autoApprove: true }, brokerOpts: { auditRotateMaxLines: 2 } }, async ({ postUi, submitIpc }) => {
      await submitIpc('opt-line-1');
      assert.equal((await postUi('/api/state', {})).json.audit.length, 1);
      await submitIpc('opt-line-2');
      const stOpt = (await postUi('/api/state', {})).json;
      assert.deepEqual(stOpt.audit, []);
      assert.equal(stOpt.auditArchives.length, 1);
      const readOpt = await postUi('/api/action', { action: 'read-audit-archive', name: stOpt.auditArchives[0].name });
      assert.deepEqual(readOpt.json.entries.map(e => e.reason), ['opt-line-2', 'opt-line-1']);
    });
    return 'Verified line-threshold auto-archive rotation (env + options), SSE stream, gzip content, and restart persistence';
  } finally {
    if (prevEnvLines === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES; else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES = prevEnvLines;
    if (prevEnvBytes === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES; else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES = prevEnvBytes;
  }
}, { serial: true });

await runCase('A5-REPO-13', 'Byte-threshold auto-archive rotation below line limit, and invalid threshold fallback (200 / 5 MiB)', async () => {
  const prevEnvLines = process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES;
  const prevEnvBytes = process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES;
  try {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-rot-bytes-'));
    const openBrokers = [];
    try {
      const mk = async (name, envLines, envBytes, opt = {}) => {
        const dataDir = path.join(tempRoot, name);
        fs.mkdirSync(dataDir, { recursive: true });
        if (envLines === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES; else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES = envLines;
        if (envBytes === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES; else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES = envBytes;
        const fakeTransport = createFakeHelperTransport({ cacheDir: path.join(dataDir, 'bin'), autoApprove: true });
        const b = await startBroker({ dataDir, helperTransport: fakeTransport, webPort: 0, uiToken: 'tb', registerSignalHandlers: false, buildCache: false, preflightTimeoutMs: 25000, ...opt.brokerOpts });
        openBrokers.push(b);
        return { b, dataDir };
      };
      const submit = async (b, reason, script) => {
        const r = await fetch(`http://127.0.0.1:${b.ipcPort}/ipc/requests`, {
          method: 'POST', headers: { Authorization: `Bearer ${b.ipcBearerToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode: 'ScriptText', reason, script, args: [], workDir: 'C:\\Windows', encoding: 'auto' })
        });
        assert.equal(r.status, 200, `Expected 200 SSE for ${reason}, got ${r.status}`);
        return await r.text();
      };

      const envCtx = await mk('env', '200', '1800');
      const optCtx = await mk('opt', undefined, undefined, { brokerOpts: { auditRotateMaxLines: 200, auditRotateMaxBytes: 1500 } });
      const inv1 = await mk('inv-env', '0', '-5');
      const inv2 = await mk('inv-nan', 'abc', '', { brokerOpts: { auditRotateMaxLines: NaN, auditRotateMaxBytes: Infinity } });
      const inv3 = await mk('inv-flt', undefined, undefined, { brokerOpts: { auditRotateMaxLines: 1.5, auditRotateMaxBytes: 'abc' } });

      await Promise.all([
        (async () => {
          await submit(envCtx.b, 'bytes-env-1', 'Write-Output 1');
          await submit(envCtx.b, 'bytes-env-2', '# ' + 'X'.repeat(1600));
          const st = (await postUiJson(envCtx.b.webPort, 'tb', '/api/state', {})).json;
          assert.deepEqual(st.audit, []);
          assert.equal(st.auditArchives.length, 1);
          const readEnv = await postUiJson(envCtx.b.webPort, 'tb', '/api/action', { action: 'read-audit-archive', name: st.auditArchives[0].name });
          assert.deepEqual(readEnv.json.entries.map(e => e.reason), ['bytes-env-2', 'bytes-env-1']);
        })(),
        (async () => {
          await submit(optCtx.b, 'bytes-opt-1', 'Write-Output 1');
          await submit(optCtx.b, 'bytes-opt-2', '# ' + 'Y'.repeat(1600));
          const st = (await postUiJson(optCtx.b.webPort, 'tb', '/api/state', {})).json;
          assert.deepEqual(st.audit, []);
          assert.equal(st.auditArchives.length, 1);
          const readOpt = await postUiJson(optCtx.b.webPort, 'tb', '/api/action', { action: 'read-audit-archive', name: st.auditArchives[0].name });
          assert.deepEqual(readOpt.json.entries.map(e => e.reason), ['bytes-opt-2', 'bytes-opt-1']);
        })(),
        ...[
          { ctx: inv1, label: 'env-0-neg' },
          { ctx: inv2, label: 'opt-NaN-Inf' },
          { ctx: inv3, label: 'opt-float-str' }
        ].map(async ({ ctx, label }) => {
          await submit(ctx.b, `${label}-1`, 'Write-Output 1');
          await submit(ctx.b, `${label}-2`, '# ' + 'Z'.repeat(1600));
          const st = (await postUiJson(ctx.b.webPort, 'tb', '/api/state', {})).json;
          assert.equal(st.audit.length, 2, `Invalid thresholds (${label}) must not rotate`);
          assert.equal(st.auditArchives.length, 0);
        })
      ]);
      return 'Verified byte-threshold auto-rotation (env & options), and invalid fallback';
    } finally {
      for (const b of openBrokers) { try { await b.close(); } catch {} }
      fs.rmSync(tempRoot, { recursive: true, force: true });
    }
  } finally {
    if (prevEnvLines === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES; else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_LINES = prevEnvLines;
    if (prevEnvBytes === undefined) delete process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES; else process.env.ELEVATED_EXEC_AUDIT_ROTATE_MAX_BYTES = prevEnvBytes;
  }
}, { serial: true });

await runCase('A5-UNIT-01', 'validatePayload (pure): accepts/normalizes valid payloads, rejects each malformed field with a 400 message', async () => {
  const { validatePayload } = await import(pathToFileURL(path.join(opts.repoRoot, 'sidecars', 'broker', 'ipc.mjs')).href);
  const good = { mode: 'ScriptText', reason: '  why  ', script: 'echo', workDir: 'C:\\Windows' };
  const ok = validatePayload(good);
  assert.deepEqual(ok.value, { mode: 'ScriptText', reason: 'why', script: 'echo', workDir: 'C:\\Windows', args: [], encoding: 'auto', normalWindow: false });
  assert.deepEqual(validatePayload({ ...good, args: ['a', 'b'], encoding: 'utf16', normalWindow: 1 }).value.args, ['a', 'b']);
  assert.equal(validatePayload({ ...good, args: null, encoding: '' }).value.encoding, 'auto');
  assert.equal(validatePayload({ ...good, script: '' }).value.script, '');
  const cases = [
    [null, /JSON object/], [[], /JSON object/], ['x', /JSON object/],
    [{ ...good, mode: 'Nope' }, /mode must be/], [{ ...good, mode: undefined }, /mode must be/],
    [{ ...good, reason: '   ' }, /reason must be/], [{ ...good, reason: 5 }, /reason must be/],
    [{ ...good, script: 5 }, /script must be a string/], [{ ...good, script: undefined }, /script must be a string/],
    [{ ...good, workDir: '' }, /workDir must be/], [{ ...good, workDir: {} }, /workDir must be/],
    [{ ...good, args: 'a' }, /args must be an array of strings/], [{ ...good, args: ['a', 1] }, /args must be an array of strings/],
    [{ ...good, args: [{}] }, /args must be an array of strings/],
    [{ ...good, encoding: 'latin1' }, /encoding must be/]
  ];
  for (const [payload, re] of cases) {
    const r = validatePayload(payload);
    assert.equal(r.value, undefined, JSON.stringify(payload));
    assert.equal(r.error.status, 400);
    assert.match(r.error.message, re, JSON.stringify(payload));
  }
  return 'validatePayload normalized valid payloads and rejected all malformed fields';
});

await runCase('A5-UNIT-02', 'Jobs state machine (unit): missing helper fails closed with audit + SSE outcome; helper events map to outcomes; exit codes fail closed', async () => {
  const brokerDir = path.join(opts.repoRoot, 'sidecars', 'broker');
  const { createJobs, createJob, preflightFailureBody } = await import(pathToFileURL(path.join(brokerDir, 'jobs.mjs')).href);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-jobs-unit-'));
  try {
    const appended = [];
    let changes = 0;
    const reminderCalls = [];
    const jobs = createJobs({
      config: { click1TimeoutSeconds: 0, reminderIntervalSeconds: 0 },
      helperPath: path.join(tmp, 'missing_helper.ps1'),
      runnerPath: 'C:\\runner.ps1',
      cacheDir: tmp,
      audit: { append: (e) => appended.push(e) },
      reminder: { stop: () => reminderCalls.push('stop'), schedule: () => reminderCalls.push('schedule') },
      onChange: () => { changes++; },
      onOutput: () => {},
      preflightTimeoutMs: 1000
    });
    const fields = (id) => ({ requestId: id, mode: 'ScriptText', reason: id, script: 'echo', args: [], workDir: 'C:\\Windows', encoding: 'auto', normalWindow: false, targetMeta: null, manifestFile: '', manifestSha256: 'ab'.repeat(32) });
    const fakeRes = () => {
      const r = { writes: [], writableEnded: false, writeHead() {}, flushHeaders() {}, write(s) { r.writes.push(String(s)); }, end() { r.writableEnded = true; } };
      return r;
    };

    // Missing helper file: admitted idle job is finalized RUNNER_INVALID/1204 and audited.
    const res = fakeRes();
    const j1 = createJob(fields('req-unit-1'));
    jobs.admit(j1, res);
    assert.equal(j1.finished, true);
    assert.equal(j1.outcome, 'RUNNER_INVALID');
    assert.equal(j1.exitCode, 1204);
    assert.equal(appended.length, 1);
    assert.equal(appended[0].requestId, 'req-unit-1');
    assert.equal(res.writableEnded, true);
    assert.ok(res.writes.some((w) => w.includes('event: outcome') && w.includes('RUNNER_INVALID')));
    assert.equal(jobs.active, null);
    assert.ok(changes > 0);

    // Helper events on a detached job map to the documented outcomes.
    const run = (event) => {
      const j = createJob({ ...fields('req-unit-ev'), state: 'AWAITING_CLICK1', click1TimeoutSeconds: 0 });
      jobs.handleHelperEvent(j, event);
      return j;
    };
    assert.deepEqual([run({ event: 'exit', exitCode: 3 })].map(j => [j.outcome, j.exitCode])[0], ['COMPLETED', 3]);
    assert.deepEqual([run({ event: 'exit' })].map(j => [j.outcome, j.exitCode])[0], ['RUNNER_INVALID', 1204]);
    assert.deepEqual([run({ event: 'exit', exitCode: '0' })].map(j => [j.outcome, j.exitCode])[0], ['RUNNER_INVALID', 1204]);
    assert.deepEqual([run({ event: 'click1_decision', decision: 'deny' })].map(j => [j.outcome, j.exitCode])[0], ['DENIED_CLICK1', 1223]);
    assert.deepEqual([run({ event: 'click1_decision', decision: 'timeout' })].map(j => [j.outcome, j.exitCode])[0], ['TIMEOUT_CLICK1', 1460]);
    assert.deepEqual([run({ event: 'uac_denied' })].map(j => [j.outcome, j.exitCode])[0], ['DENIED_UAC', 1223]);
    assert.deepEqual([run({ event: 'runner_error', code: 'SHA256_MISMATCH' })].map(j => [j.outcome, j.exitCode])[0], ['SHA256_MISMATCH', 1205]);
    assert.deepEqual([run({ event: 'runner_error', code: 'OTHER' })].map(j => [j.outcome, j.exitCode])[0], ['RUNNER_INVALID', 1204]);
    assert.deepEqual([run({ event: 'killed' })].map(j => [j.outcome, j.exitCode])[0], ['KILLED', 1207]);
    assert.deepEqual([run({ event: 'cancelled' })].map(j => [j.outcome, j.exitCode])[0], ['CANCELLED', 1201]);
    assert.deepEqual([run({ event: 'preflight_result', ok: false, code: 'E_SESSION_NOT_INTERACTIVE' })].map(j => [j.outcome, j.exitCode])[0], ['SESSION_NOT_INTERACTIVE', 1202]);
    assert.equal(run({ event: 'preflight_result', ok: true }).finished, false);
    assert.equal(run({ event: 'uac_started' }).state, 'AWAITING_UAC');
    const running = run({ event: 'runner_connected' });
    assert.equal(running.state, 'RUNNING');
    assert.ok(reminderCalls.includes('schedule'));
    const withOutput = createJob({ ...fields('req-unit-out'), state: 'RUNNING' });
    jobs.handleHelperEvent(withOutput, { event: 'stdout', text: 'hello' });
    jobs.handleHelperEvent(withOutput, { event: 'stderr', text: 'oops' });
    jobs.handleHelperEvent(withOutput, { event: 'stdout', requestId: 'someone-else', text: 'ignored' });
    assert.equal(withOutput.ring.getTailText(), 'hellooops');
    const done = run({ event: 'exit', exitCode: 0 });
    jobs.handleHelperEvent(done, { event: 'killed' });
    assert.equal(done.outcome, 'COMPLETED', 'finalize is idempotent');

    // 409 body mapping.
    assert.equal(preflightFailureBody({ exitCode: 1203, detail: 'busy' }).outcome, 'SIDECAR_UNAVAILABLE');
    assert.equal(preflightFailureBody({ code: 'E_RUNNER_INVALID' }).exitCode, 1204);
    assert.deepEqual(preflightFailureBody({ code: 'X', exitCode: 1202 }), { ok: false, outcome: 'SESSION_NOT_INTERACTIVE', exitCode: 1202, message: 'Arrival pre-flight check failed' });
    return 'Jobs unit: fail-closed missing helper, event-to-outcome mapping, idempotent finalize, 409 mapping';
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));

await runCase('A5-INC-01', 'Incremental /api/stream: cursor deltas, reset on eviction/new request, script+audit omission, coalesced wakeups, payload size', async () => {
  const bigScript = '# ' + 'S'.repeat(1024 * 1024 - 64) + '\nWrite-Output 1';
  const burst = { mode: 'ScriptText', reason: 'CHATTY burst', script: bigScript, args: [], workDir: 'C:\\Windows', encoding: 'auto' };
  return await withBroker({ stub: {} }, async ({ postUi, openSse }) => {
    const waitFor = async (pred, ms = 30000) => {
      const dl = Date.now() + ms;
      for (;;) {
        const st = (await postUi('/api/state', {})).json;
        if (pred(st)) return st;
        if (Date.now() > dl) throw new Error('waitFor timed out');
        await sleepMs(100);
      }
    };
    const sse1 = await openSse(burst);
    const st0 = await waitFor((s) => s.activeJob?.state === 'AWAITING_CLICK1' && s.activeJob.click1Shown);
    const rid = st0.activeJob.requestId;
    assert.equal(st0.activeJob.script, bigScript, 'full snapshot carries the script');
    assert.equal(st0.activeJob.scriptBytes, Buffer.byteLength(bigScript, 'utf8'));
    for (const gone of ['sidecarInfo', 'auditArchiveCount']) assert.equal(gone in st0, false, `${gone} must be dropped`);
    assert.ok(Array.isArray(st0.audit) && Array.isArray(st0.auditArchives), 'full snapshot carries audit + archives');
    assert.equal(st0.activeJob.output.reset, true, 'full snapshot output is a reset');

    // Queue a second job: queue items never carry the script text.
    const sse2 = await openSse({ ...burst, reason: 'queued job', script: 'Write-Output 2' });
    const stQ = await waitFor((s) => s.queue.length === 1);
    assert.equal('script' in stQ.queue[0], false);
    assert.equal(stQ.queue[0].scriptBytes, Buffer.byteLength('Write-Output 2', 'utf8'));

    // Chatty output: 300 tiny lines + 1 stderr + 40 x 16 KiB (evicts the ring head).
    assert.equal((await postUi('/api/action', { action: 'approve', requestId: rid })).status, 200);
    const st1 = await waitFor((s) => s.activeJob?.output?.chunks?.at(-1)?.seq === 341);
    const seqDelta = st1.seq - st0.seq;
    assert.ok(seqDelta < 60, `341 output events must coalesce into few wakeups, seq advanced by ${seqDelta}`);
    const out1 = st1.activeJob.output;
    assert.equal(out1.maxBytes, 512 * 1024);
    assert.equal(out1.truncated, true);
    assert.ok(out1.totalBytes <= out1.maxBytes);
    assert.ok(out1.chunks[0].seq > 2, 'ring head must have been evicted');
    assert.equal('ts' in out1.chunks[0], false, 'per-chunk ts is dropped');

    const stream = (body) => postUi('/api/stream', { sinceSeq: 0, waitMs: 0, ...body }).then((r) => { assert.equal(r.status, 200); return r.json.state; });
    const cur = (chunkSeq, requestId = rid) => ({ outputCursor: { requestId, chunkSeq }, haveScriptFor: rid, auditSeq: st1.auditSeq });

    const dA = await stream(cur(339));
    assert.deepEqual(dA.activeJob.output.chunks.map((c) => c.seq), [340, 341]);
    assert.equal(dA.activeJob.output.reset, false);
    assert.equal('script' in dA.activeJob, false, 'script omitted when haveScriptFor matches');
    assert.equal(dA.activeJob.scriptBytes, st0.activeJob.scriptBytes);
    assert.equal('audit' in dA, false, 'audit omitted when auditSeq unchanged');
    assert.equal('auditArchives' in dA, false);
    assert.equal('script' in (dA.queue[0] || {}), false);

    const dB = await stream(cur(341));
    assert.deepEqual(dB.activeJob.output.chunks, []);
    assert.equal(dB.activeJob.output.reset, false);

    const dC = await stream(cur(1));
    assert.equal(dC.activeJob.output.reset, true, 'cursor that fell out of the ring resets');
    assert.equal(dC.activeJob.output.chunks.length, out1.chunks.length);

    const dD = await stream(cur(341, 'some-other-request'));
    assert.equal(dD.activeJob.output.reset, true, 'different requestId resets');
    assert.equal(dD.activeJob.output.chunks.length, out1.chunks.length);

    const dE = await stream({ outputCursor: { requestId: rid, chunkSeq: 341 }, auditSeq: st1.auditSeq });
    assert.equal(dE.activeJob.script, bigScript, 'script re-sent when the client does not have it');

    const dAhead = await stream(cur(99999));
    assert.equal(dAhead.activeJob.output.reset, true, 'cursor ahead of the ring resets');

    const fullBytes = JSON.stringify(st1).length;
    const deltaBytes = JSON.stringify({ seq: dA.seq, changed: true, state: dA }).length;
    assert.ok(deltaBytes < 2 * 16500 + 4096, `delta payload ${deltaBytes} B must hold just the two new 16 KiB chunks`);
    assert.ok(fullBytes > 1024 * 1024, 'full snapshot includes the 1 MiB script');

    // Audit omitted unless auditSeq changed: finishing the job appends an audit entry.
    assert.equal((await postUi('/api/action', { action: 'kill', requestId: rid })).status, 200);
    const stEnd = await waitFor((s) => s.audit.length === 1);
    assert.ok(stEnd.auditSeq > st1.auditSeq, 'auditSeq advances on append');
    const dF = await stream({ outputCursor: { requestId: 'x', chunkSeq: 0 }, haveScriptFor: null, auditSeq: st1.auditSeq });
    assert.equal(dF.audit.length, 1, 'stale auditSeq receives the audit list');
    assert.ok(Array.isArray(dF.auditArchives));
    const dG = await stream({ outputCursor: { requestId: 'x', chunkSeq: 0 }, haveScriptFor: null, auditSeq: stEnd.auditSeq });
    assert.equal('audit' in dG, false);
    const dH = await stream({ outputCursor: { requestId: 'x', chunkSeq: 0 }, haveScriptFor: null, auditSeq: 987654 });
    assert.equal(dH.audit.length, 1, 'auditSeq mismatch (e.g. broker restart) re-sends the audit list');

    sse1.abort(); sse2.abort();
    return `Verified deltas/resets/omissions; seq advanced ${seqDelta} for 341 events; full snapshot ${fullBytes} B vs delta ${deltaBytes} B`;
  });
});

await runCase('A5-INC-02', 'In-memory audit counters: seeded at load, correct across rotate/clear/restart without re-reading the file', async () => {
  const mkEntry = (n) => JSON.stringify({ requestId: `seed-${n}`, createdAt: '2026-11-24T00:00:00.000Z', finishedAt: '2026-11-24T00:00:0' + n + '.000Z', mode: 'ScriptText', reason: `seed ${n}`, workDir: 'C:\\Windows', args: [], encoding: 'auto', manifestSha256: '00'.repeat(32), outcome: 'COMPLETED', exitCode: 0, message: 'done', scriptPreview: '', outputTail: '' });
  return await withBroker({
    stub: { autoApprove: true },
    brokerOpts: { auditRotateMaxLines: 3 },
    beforeStart: ({ dataDir }) => fs.writeFileSync(path.join(dataDir, 'audit.jsonl'), mkEntry(1) + '\n' + mkEntry(2) + '\n', 'utf8')
  }, async ({ postUi, submitIpc, dataDir }) => {
    const s0 = (await postUi('/api/state', {})).json;
    assert.equal(s0.audit.length, 2, 'seeded audit entries loaded');
    // Seeded counter (2 lines) + 1 new line reaches the threshold of 3 -> rotate.
    assert.equal((await submitIpc('inc02-a')).status, 200);
    const s1 = (await postUi('/api/state', {})).json;
    assert.deepEqual(s1.audit, []);
    assert.equal(s1.auditArchives.length, 1);
    assert.ok(s1.auditSeq > s0.auditSeq);
    assert.equal(fs.statSync(path.join(dataDir, 'audit.jsonl')).size, 0);
    const rd = await postUi('/api/action', { action: 'read-audit-archive', name: s1.auditArchives[0].name });
    assert.equal(rd.json.entries.length, 3);
    // Counter reset by rotation: two more lines do not rotate, the third does.
    assert.equal((await submitIpc('inc02-b')).status, 200);
    assert.equal((await submitIpc('inc02-c')).status, 200);
    const s2 = (await postUi('/api/state', {})).json;
    assert.equal(s2.audit.length, 2);
    assert.equal(s2.auditArchives.length, 1);
    assert.equal((await submitIpc('inc02-d')).status, 200);
    const s3 = (await postUi('/api/state', {})).json;
    assert.equal(s3.audit.length, 0);
    assert.equal(s3.auditArchives.length, 2);
    // Counter reset by archive-audit (clear): after clearing, two lines must not rotate.
    assert.equal((await submitIpc('inc02-e')).status, 200);
    const clr = await postUi('/api/action', { action: 'archive-audit' });
    assert.equal(clr.json.clearedCount, 1);
    assert.ok(clr.json.state.auditSeq > s3.auditSeq);
    assert.equal((await submitIpc('inc02-f')).status, 200);
    assert.equal((await submitIpc('inc02-g')).status, 200);
    const s4 = (await postUi('/api/state', {})).json;
    assert.equal(s4.audit.length, 2, 'clear must reset the line counter');
    assert.equal(s4.auditArchives.length, 3);
    // Idle /api/state polling must not change auditSeq.
    const s5 = (await postUi('/api/state', {})).json;
    assert.equal(s5.auditSeq, s4.auditSeq);
    return 'Verified seeded, rotate-reset, clear-reset line counters and auditSeq monotonicity';
  });
});

await runCase('A5-INC-03', 'Bounded Live Output DOM: node merging, Unicode byte-cap trimming, reset, rAF-batched scroll, cursor payloads, delta caching', async () => {
  const cfg = { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };
  const sb = createAppSandbox({ initialSnap: { seq: 1, activeJob: null, queue: [], config: cfg, audit: [] } });
  const job = (extra = {}, outOverride = {}) => ({
    requestId: 'r-out', state: 'RUNNING', click1Shown: true, reason: 'out test', mode: 'ScriptText', encoding: 'auto',
    workDir: 'C:\\Windows', manifestSha256: 'ab'.repeat(32), scriptBytes: 5,
    output: { totalBytes: 0, maxBytes: 100, truncated: false, reset: false, chunks: [], ...outOverride }, ...extra
  });
  try {
    await sb.start();
    const vp = sb.getEl('output-viewport');
    // First (full) snapshot: consecutive same-stream chunks merge into one node.
    await sb.pushSnap({ seq: 2, activeJob: job({ script: 'a=1;\n' }, { reset: true, totalBytes: 3, chunks: [{ seq: 1, stream: 'stdout', text: 'a' }, { seq: 2, stream: 'stdout', text: 'b' }, { seq: 3, stream: 'stderr', text: 'e' }] }), queue: [], config: cfg, audit: [], auditSeq: 4 });
    assert.equal(vp.children.length, 2);
    assert.equal(vp.children[0].firstChild.data, 'ab');
    assert.equal(vp.children[0].className, 'out-chunk stdout');
    assert.equal(vp.children[1].className, 'out-chunk stderr');
    assert.equal(sb.getEl('active-script').textContent, 'a=1;\n');
    assert.equal(sb.getEl('script-size-badge').textContent, '(5 B)');

    // The next long-poll carries the cursors (script/audit/output).
    await sb.waitStreamReady();
    assert.deepEqual(sb.streamBodies.at(-1).outputCursor, { requestId: 'r-out', chunkSeq: 3 });
    assert.equal(sb.streamBodies.at(-1).haveScriptFor, 'r-out');
    assert.equal(sb.streamBodies.at(-1).auditSeq, 4);
    assert.equal(sb.streamBodies.at(-1).sinceSeq, 2);

    // Delta snapshot (no script, no audit): cached script/audit survive, controls are not rebuilt, text appends in place.
    const killBtn = sb.getEl('btn-kill');
    assert.equal(killBtn.classList.contains('hidden'), false, 'Kill button visible');
    await sb.pushSnap({ seq: 3, activeJob: job({}, { totalBytes: 4, chunks: [{ seq: 4, stream: 'stderr', text: '!' }] }), queue: [], config: cfg, auditSeq: 4 });
    assert.equal(sb.getEl('btn-kill'), killBtn, 'controls must not be rebuilt for output-only deltas');
    assert.equal(killBtn.classList.contains('hidden'), false, 'Kill button stays visible across delta');
    assert.equal(sb.getEl('active-script').textContent, 'a=1;\n', 'script cached across delta');
    assert.equal(vp.children.length, 2);
    assert.equal(vp.children[1].firstChild.data, 'e!');

    // rAF batching: several appends -> exactly one pending scroll callback.
    sb.flushRaf();
    vp.scrollHeight = 777; vp.scrollTop = 0;
    await sb.pushSnap({ seq: 4, activeJob: job({}, { totalBytes: 5, chunks: [{ seq: 5, stream: 'stdout', text: 'x' }] }), queue: [], config: cfg, auditSeq: 4 });
    await sb.pushSnap({ seq: 5, activeJob: job({}, { totalBytes: 6, chunks: [{ seq: 6, stream: 'stdout', text: 'y' }] }), queue: [], config: cfg, auditSeq: 4 });
    assert.equal(sb.rafQueue.length, 1, 'auto-scroll must be coalesced into one rAF');
    assert.equal(vp.scrollTop, 0);
    sb.flushRaf();
    assert.equal(vp.scrollTop, 777);

    // Cap trimming from the front by bytes (server maxBytes = 100): whole nodes, never the newest.
    await sb.pushSnap({ seq: 6, activeJob: job({}, { totalBytes: 100, chunks: [
      { seq: 7, stream: 'stderr', text: 'p'.repeat(40) }, { seq: 8, stream: 'stdout', text: '状'.repeat(10) }, { seq: 9, stream: 'stderr', text: 'q'.repeat(40) }] }), queue: [], config: cfg, auditSeq: 4 });
    const texts = vp.children.map((c) => c.firstChild.data);
    const bytes = texts.reduce((n, t) => n + Buffer.byteLength(t, 'utf8'), 0);
    assert.ok(bytes <= 100, `rendered ${bytes} B must be within the 100 B cap`);
    assert.equal(texts.at(-1), 'q'.repeat(40), 'newest node kept');
    assert.ok(!texts.includes('ab'), 'oldest nodes trimmed first');

    // Reset (ring eviction / resync) rebuilds cleanly.
    await sb.pushSnap({ seq: 7, activeJob: job({}, { reset: true, totalBytes: 2, chunks: [{ seq: 50, stream: 'stdout', text: 'Z' }] }), queue: [], config: cfg, auditSeq: 4 });
    assert.equal(vp.children.length, 1);
    assert.equal(vp.children[0].firstChild.data, 'Z');
    await sb.waitStreamReady();
    assert.deepEqual(sb.streamBodies.at(-1).outputCursor, { requestId: 'r-out', chunkSeq: 50 });

    // A single very large chunk is split into bounded nodes so later trimming stays fine-grained.
    await sb.pushSnap({ seq: 8, activeJob: job({}, { reset: true, maxBytes: 1000000, totalBytes: 50000, chunks: [{ seq: 60, stream: 'stdout', text: 'L'.repeat(50000) }] }), queue: [], config: cfg, auditSeq: 4 });
    assert.ok(vp.children.length >= 3, `large chunk split into ${vp.children.length} nodes`);
    return 'Verified merge, byte-cap trimming, reset, rAF batching, cursor payload, delta caching';
  } finally {
    sb.closeLoop();
  }
});

await runCase('A5-INC-04', 'Countdown interval lifecycle: runs only while AWAITING_CLICK1 + click1Shown + pane visible', async () => {
  const cfg = { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };
  const initial = { seq: 1, activeJob: null, queue: [], config: cfg, audit: [] };
  const sb = createAppSandbox({ initialSnap: initial });
  const job = (state, click1Shown) => ({ requestId: 'r-cd', state, click1Shown, click1TimeoutSeconds: 60, click1DeadlineAt: click1Shown ? 1_700_000_060_000 : null, reason: 'cd', mode: 'ScriptText', encoding: 'auto', workDir: 'C:\\Windows', manifestSha256: 'ab'.repeat(32), script: '1' });
  try {
    await sb.start();
    assert.equal(sb.activeIntervals().length, 0, 'idle: no interval');
    await sb.pushSnap({ seq: 2, activeJob: job('AWAITING_CLICK1', false), queue: [], config: cfg, audit: [] });
    assert.equal(sb.activeIntervals().length, 0, 'click1 not shown yet: no interval');
    await sb.pushSnap({ seq: 3, activeJob: job('AWAITING_CLICK1', true), queue: [], config: cfg, audit: [] });
    assert.equal(sb.activeIntervals().length, 1, 'click1 shown: interval runs');
    await sb.pushSnap({ seq: 4, activeJob: job('AWAITING_CLICK1', true), queue: [], config: cfg, audit: [] });
    assert.equal(sb.activeIntervals().length, 1, 'no duplicate intervals');
    assert.equal(sb.intervals.length, 1);
    sb.docEl.clientWidth = 0; sb.docEl.clientHeight = 0; sb.triggerResize();
    assert.equal(sb.activeIntervals().length, 0, 'hidden pane: interval stopped');
    initial.seq = 5; initial.activeJob = job('AWAITING_CLICK1', true);
    sb.docEl.clientWidth = 400; sb.docEl.clientHeight = 600; sb.triggerResize();
    await sleepMs(80);
    assert.equal(sb.activeIntervals().length, 1, 'visible again: interval restarted from the resync snapshot');
    await sb.pushSnap({ seq: 6, activeJob: job('AWAITING_UAC', true), queue: [], config: cfg, audit: [] });
    assert.equal(sb.activeIntervals().length, 0, 'left AWAITING_CLICK1: interval stopped');
    assert.equal(sb.getEl('countdown-wrap').classList.contains('hidden'), true);
    await sb.pushSnap({ seq: 7, activeJob: null, queue: [], config: cfg, audit: [] });
    assert.equal(sb.activeIntervals().length, 0);
    return 'Verified interval start/stop/no-duplicate across states and pane visibility';
  } finally {
    sb.closeLoop();
  }
});

await runCase('A5-REPO-14', 'Live app.js 2-click 1.5s Kill Process Tree: 250ms guard, delta survival, job-switch/state disarm, global reverts, mutual exclusion & delegator guard', async () => {
  const cfg = { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };
  const sampleAudit = [{ requestId: 'req-a1', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:02:03.000Z', reason: 'audit', workDir: 'C:\\Windows', manifestSha256: 'ab'.repeat(32) }];
  const mkJob = (requestId, state = 'RUNNING', extra = {}) => ({
    requestId, state, click1Shown: true, detached: false, reason: `job ${requestId}`, mode: 'ScriptText', encoding: 'auto',
    workDir: 'C:\\Windows', manifestSha256: 'ab'.repeat(32), script: 'Start-Sleep 60', scriptBytes: 14,
    output: { totalBytes: 0, maxBytes: 512 * 1024, truncated: false, reset: false, chunks: [] }, ...extra
  });
  const sb = createAppSandbox({
    fake1500Timer: true,
    initialSnap: { seq: 1, activeJob: mkJob('req-k1', 'RUNNING'), queue: [], config: cfg, audit: sampleAudit },
    onAction: async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) })
  });
  sb.getEl('btn-archive-audit-label').textContent = 'Archive';

  try {
    await sb.start();
    const btnKill = sb.getEl('btn-kill');
    const lblKill = sb.getEl('btn-kill-label');
    const btnClear = sb.getEl('btn-archive-audit');
    const lblClear = sb.getEl('btn-archive-audit-label');

    assert.equal(btnKill.classList.contains('hidden'), false);
    assert.equal(btnKill.style['--two-click-ms'], '1500ms');

    // Delegated click on #action-buttons targeting #btn-kill must NOT bypass 2-click and fire kill.
    sb.getEl('action-buttons').dispatch('click', { target: btnKill });
    assert.equal(sb.actionCalls.length, 0, 'delegated action-buttons must ignore kill');
    assert.equal(btnKill.classList.contains('armed'), false);

    // First click arms btn-kill (no immediate API call).
    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    assert.equal(lblKill.textContent, 'Confirm Kill');
    assert.equal(btnKill.attrs['aria-label'], 'Confirm killing process tree');
    assert.equal(sb.actionCalls.length, 0);

    // Rapid second click within 250 ms anti-double-click guard is ignored.
    sb.setFakeNow(sb.getFakeNow() + 150);
    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    assert.equal(sb.actionCalls.length, 0);

    // Output delta and detached flip on the same RUNNING job keep btn-kill armed.
    await sb.pushSnap({
      seq: 2,
      activeJob: mkJob('req-k1', 'RUNNING', { detached: true, output: { totalBytes: 5, maxBytes: 512 * 1024, truncated: false, reset: false, chunks: [{ seq: 1, stream: 'stdout', text: 'tick\n' }] } }),
      queue: [], config: cfg, audit: sampleAudit
    });
    assert.equal(btnKill.classList.contains('armed'), true);
    assert.equal(lblKill.textContent, 'Confirm Kill');

    // Second click after >= 250 ms confirms, disarms, and fires kill for req-k1.
    sb.setFakeNow(sb.getFakeNow() + 350);
    btnKill.dispatch('click');
    await sleepMs(20);
    assert.equal(btnKill.classList.contains('armed'), false);
    assert.equal(lblKill.textContent, 'Kill Process Tree');
    assert.equal(btnKill.attrs['aria-label'], 'Kill process tree');
    assert.deepEqual(sb.actionCalls, [{ action: 'kill', requestId: 'req-k1' }]);

    const callsAfterConfirm = sb.actionCalls.length;

    // 1500 ms timeout reverts without firing kill.
    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    const expEntry = Array.from(sb.pendingTimeouts.entries()).find(([, v]) => v.ms === 1500);
    assert.ok(expEntry, 'expected 1500ms arm timeout');
    sb.pendingTimeouts.delete(expEntry[0]);
    expEntry[1].fn();
    assert.equal(btnKill.classList.contains('armed'), false);
    assert.equal(lblKill.textContent, 'Kill Process Tree');

    // Global revert triggers: Escape, visibilitychange, blur, pagehide, ResizeObserver collapse.
    btnKill.dispatch('click'); sb.sandbox.document.dispatch('keydown', { key: 'Escape' }); assert.equal(btnKill.classList.contains('armed'), false);
    btnKill.dispatch('click'); sb.sandbox.document.visibilityState = 'hidden'; sb.sandbox.document.dispatch('visibilitychange'); assert.equal(btnKill.classList.contains('armed'), false);
    sb.sandbox.document.visibilityState = 'visible'; sb.sandbox.document.dispatch('visibilitychange'); await sleepMs(40); await sb.waitStreamReady();
    btnKill.dispatch('click'); sb.sandbox.window.dispatch('blur'); assert.equal(btnKill.classList.contains('armed'), false);
    btnKill.dispatch('click'); sb.sandbox.window.dispatch('pagehide'); assert.equal(btnKill.classList.contains('armed'), false);
    btnKill.dispatch('click'); sb.docEl.clientWidth = 0; sb.docEl.clientHeight = 0; sb.triggerResize(); assert.equal(btnKill.classList.contains('armed'), false);
    sb.docEl.clientWidth = 400; sb.docEl.clientHeight = 600; sb.triggerResize(); await sleepMs(40); await sb.waitStreamReady();

    // Job transitions disarm btn-kill so a late confirm cannot kill the wrong job.
    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    await sb.pushSnap({ seq: 3, activeJob: mkJob('req-k2', 'RUNNING'), queue: [], config: cfg, audit: sampleAudit });
    assert.equal(btnKill.classList.contains('armed'), false, 'switching requestId must disarm kill');
    // Subsequent click arms req-k2 instead of killing it immediately.
    sb.setFakeNow(sb.getFakeNow() + 500);
    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    assert.equal(sb.actionCalls.length, callsAfterConfirm);

    // Leaving RUNNING disarms btn-kill.
    await sb.pushSnap({ seq: 4, activeJob: mkJob('req-k2', 'AWAITING_CLICK1'), queue: [], config: cfg, audit: sampleAudit });
    assert.equal(btnKill.classList.contains('armed'), false, 'leaving RUNNING must disarm kill');

    // Job finishing (activeJob: null) disarms btn-kill.
    await sb.pushSnap({ seq: 5, activeJob: mkJob('req-k3', 'RUNNING'), queue: [], config: cfg, audit: sampleAudit });
    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    await sb.pushSnap({ seq: 6, activeJob: null, queue: [], config: cfg, audit: sampleAudit });
    assert.equal(btnKill.classList.contains('armed'), false, 'activeJob=null must disarm kill');

    // Mutual exclusion between btn-kill and btn-archive-audit.
    await sb.pushSnap({ seq: 7, activeJob: mkJob('req-k4', 'RUNNING'), queue: [], config: cfg, audit: sampleAudit });
    btnClear.dispatch('click');
    assert.equal(btnClear.classList.contains('armed'), true);
    assert.equal(lblClear.textContent, 'Confirm');
    btnKill.dispatch('click');
    assert.equal(btnClear.classList.contains('armed'), false, 'arming kill must disarm Archive');
    assert.equal(lblClear.textContent, 'Archive');
    assert.equal(btnKill.classList.contains('armed'), true);
    btnClear.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), false, 'arming Archive must disarm kill');
    assert.equal(lblKill.textContent, 'Kill Process Tree');
    assert.equal(btnClear.classList.contains('armed'), true);

    assert.equal(sb.actionCalls.length, callsAfterConfirm, 'no unexpected actions during revert/safety checks');
    return 'Verified 2-click 1.5s Kill Process Tree (250ms guard, delta survival, job-switch/null/state disarm, global reverts, mutual exclusion, delegator guard)';
  } finally {
    sb.closeLoop();
  }
});

await runCase('A5-REPO-15', 'helperProc.mjs .exe fast-path, -BuildCache skip, ProgramFiles trust boundary, missing/ENOENT fallback, and reparse/EACCES fail-closed (1204)', async () => {
  const { computeHelperSourceSha16, createHelperTransport } = await import(pathToFileURL(path.join(opts.repoRoot, 'sidecars', 'broker', 'helperProc.mjs')).href);
  const helperDir = path.join(opts.repoRoot, 'sidecars', 'broker', 'helper');
  const helperPath = path.join(opts.repoRoot, 'sidecars', 'broker', 'broker_helper.ps1');
  const sha16 = computeHelperSourceSha16(helperDir);
  assert.match(sha16, /^[0-9a-f]{16}$/);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ae-exe-fastpath-'));
  let deniedExe = null;
  try {
    const pfDir = path.join(tmpRoot, 'CustomPf', 'AgentElevation');
    const cacheDir = path.join(tmpRoot, 'cache_bin');
    fs.mkdirSync(pfDir, { recursive: true });
    fs.mkdirSync(cacheDir, { recursive: true });
    const runnerPath = path.join(pfDir, 'Invoke-ElevatedRunner.ps1');
    fs.writeFileSync(runnerPath, '# dummy runner\r\n', 'utf8');
    const exeName = `AgentElevation.Helper.${sha16}.exe`;
    const exePath = path.join(pfDir, exeName);

    // Compile a lightweight C# stub .exe matching the AgentElevation.Helper CLI contract (--preflight-only / --interactive)
    const stubCs = `
using System;
using System.IO;
using System.Text;
public static class StubHelperExe {
    public static int Main(string[] args) {
        Console.OutputEncoding = new UTF8Encoding(false);
        foreach (string a in args) {
            if (a == "--preflight-only") {
                Console.WriteLine("{\\"ok\\":true,\\"code\\":\\"OK\\",\\"exitCode\\":0,\\"detail\\":\\"exe-fast-path\\"}");
                return 0;
            }
        }
        string line;
        while ((line = Console.In.ReadLine()) != null) {
            if (line.Contains("\\"start_request\\"")) {
                int i = line.IndexOf("\\"requestId\\":\\"");
                string reqId = "req";
                if (i >= 0) {
                    int s = i + 13;
                    int e = line.IndexOf('"', s);
                    if (e > s) reqId = line.Substring(s, e - s);
                }
                Console.WriteLine("{\\"event\\":\\"preflight_result\\",\\"requestId\\":\\"" + reqId + "\\",\\"ok\\":true,\\"code\\":\\"OK\\",\\"exitCode\\":0,\\"detail\\":\\"exe-fast-path\\"}");
                Console.WriteLine("{\\"event\\":\\"click1_shown\\",\\"requestId\\":\\"" + reqId + "\\"}");
                Console.WriteLine("{\\"event\\":\\"uac_started\\",\\"requestId\\":\\"" + reqId + "\\"}");
                Console.WriteLine("{\\"event\\":\\"runner_connected\\",\\"requestId\\":\\"" + reqId + "\\"}");
                Console.WriteLine("{\\"event\\":\\"stdout\\",\\"requestId\\":\\"" + reqId + "\\",\\"text\\":\\"FROM_EXE_FAST_PATH\\\\n\\"}");
                Console.WriteLine("{\\"event\\":\\"exit\\",\\"requestId\\":\\"" + reqId + "\\",\\"exitCode\\":0}");
                Console.Out.Flush();
            } else if (line.Contains("\\"shutdown\\"")) {
                break;
            }
        }
        return 0;
    }
}`;
    const stubCsPath = path.join(tmpRoot, 'StubHelperExe.cs');
    fs.writeFileSync(stubCsPath, stubCs, 'utf8');
    const cscPath = path.join(process.env.SystemRoot || 'C:\\Windows', 'Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe');
    if (fs.existsSync(cscPath)) {
      await new Promise((resolve, reject) => {
        execFile(
          cscPath,
          ['/nologo', '/target:exe', `/out:${exePath}`, '/reference:System.dll', stubCsPath],
          { windowsHide: true, timeout: 20000 },
          (err, stdout, stderr) => {
            if (err) reject(new Error(String(stderr || stdout || err.message)));
            else resolve();
          }
        );
      });
    } else {
      const compRes = await runPs(`
        $src = [System.IO.File]::ReadAllText('${stubCsPath.replace(/'/g, "''")}', [System.Text.Encoding]::UTF8)
        $prov = New-Object Microsoft.CSharp.CSharpCodeProvider
        try {
          $cp = New-Object System.CodeDom.Compiler.CompilerParameters(@('System.dll'))
          $cp.GenerateExecutable = $true
          $cp.OutputAssembly = '${exePath.replace(/'/g, "''")}'
          $cr = $prov.CompileAssemblyFromSource($cp, $src)
          if ($cr.Errors.HasErrors) { throw ($cr.Errors[0].ToString()) }
        } finally { $prov.Dispose() }
      `);
      assert.equal(compRes.code, 0, compRes.stderr + compRes.stdout);
    }

    const dllName = `AgentElevation.Helper.${sha16}.dll`;
    const precompiledDll = process.env.AE_TEST_CACHE_DIR
      ? path.join(process.env.AE_TEST_CACHE_DIR, dllName)
      : '';
    const hasPrecompiledDll = Boolean(precompiledDll && fs.existsSync(precompiledDll));

    // 1. Default allowNonProgramFilesHelperExe=false rejects non-ProgramFiles .exe -> falls back to PS (-BuildCache NOT skipped)
    if (hasPrecompiledDll) fs.copyFileSync(precompiledDll, path.join(cacheDir, dllName));
    const untrustedTr = createHelperTransport({ helperPath, helperDir, runnerPath, cacheDir });
    const untrustedBuild = untrustedTr.spawnBuildCache();
    assert.ok(untrustedBuild !== null, 'Non-ProgramFiles .exe must not skip PS -BuildCache');
    await new Promise((resolve) => {
      untrustedBuild.on('close', resolve);
      setTimeout(() => { try { untrustedBuild.kill(); } catch {} resolve(); }, 25000);
    });

    // 2. allowNonProgramFilesHelperExe=true activates .exe fast-path, skips -BuildCache, and runs IPC via .exe
    const cacheDirExe = path.join(tmpRoot, 'cache_exe_skip');
    fs.mkdirSync(cacheDirExe, { recursive: true });
    const trustedTr = createHelperTransport({ helperPath, helperDir, runnerPath, cacheDir: cacheDirExe, allowNonProgramFilesHelperExe: true });
    assert.equal(trustedTr.sha16, sha16);
    assert.equal(trustedTr.exePath, exePath);
    assert.equal(trustedTr.spawnBuildCache(), null, 'Active .exe fast-path must skip PS -BuildCache');
    const pfFast = await trustedTr.runPreflightOnly(10000);
    assert.equal(pfFast.ok, true);
    assert.equal(pfFast.detail, 'exe-fast-path');

    const brokerDataExe = path.join(tmpRoot, 'broker_data_exe');
    const bExe = await startBroker({
      dataDir: brokerDataExe,
      runnerPath,
      allowNonProgramFilesHelperExe: true,
      webPort: 0,
      uiToken: 't-exe',
      registerSignalHandlers: false,
      buildCache: true,
      spawnExplorer: () => ({ unref() {} })
    });
    try {
      const sseResp = await fetch(`http://127.0.0.1:${bExe.ipcPort}/ipc/requests`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${bExe.ipcBearerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'ScriptText', reason: 'exe-fast-path-ipc', script: 'Write-Output 1', args: [], workDir: 'C:\\Windows', encoding: 'auto' })
      });
      assert.equal(sseResp.status, 200);
      const sseBody = await sseResp.text();
      assert.match(sseBody, /FROM_EXE_FAST_PATH/);
      assert.match(sseBody, /"outcome":"COMPLETED","exitCode":0/);
      const binFiles = fs.existsSync(bExe.cacheDir) ? fs.readdirSync(bExe.cacheDir) : [];
      assert.equal(binFiles.filter(n => /^AgentElevation\.Helper\./.test(n)).length, 0, 'Broker boot with active .exe must skip -BuildCache DLL creation');
    } finally {
      await bExe.close();
    }

    // 3. Missing / ENOENT dynamic fallback: delete exe -> runPreflightOnly falls back to PS (returns real preflight result, not exe-fast-path)
    if (hasPrecompiledDll) fs.copyFileSync(precompiledDll, path.join(cacheDirExe, dllName));
    const savedExeBytes = fs.readFileSync(exePath);
    fs.rmSync(exePath, { force: true, maxRetries: 30, retryDelay: 100 });
    const pfFallback = await trustedTr.runPreflightOnly(25000);
    assert.notEqual(pfFallback.detail, 'exe-fast-path', 'Deleted .exe must fall back to PS');
    assert.ok(typeof pfFallback.exitCode === 'number' && [0, 1202, 1204].includes(pfFallback.exitCode));

    // 4. Reparse point (directory junction at exePath) -> fail closed 1204 E_RUNNER_INVALID (isAvailable stays true, spawnBuildCache returns null)
    const juncTarget = path.join(tmpRoot, 'junc_target');
    fs.mkdirSync(juncTarget, { recursive: true });
    fs.symlinkSync(juncTarget, exePath, 'junction');
    assert.equal(trustedTr.isAvailable(), true);
    assert.equal(trustedTr.spawnBuildCache(), null, 'Fail-closed reparse .exe must not fall back to -BuildCache');
    const pfReparse = await trustedTr.runPreflightOnly(10000);
    assert.equal(pfReparse.ok, false);
    assert.equal(pfReparse.code, 'E_RUNNER_INVALID');
    assert.equal(pfReparse.exitCode, 1204);
    fs.rmSync(exePath, { recursive: true, force: true });

    // 5. EACCES on exePath -> fail closed 1204 E_RUNNER_INVALID
    fs.writeFileSync(exePath, savedExeBytes);
    const denyRes = execFileSync('icacls.exe', [exePath, '/deny', `${process.env.USERNAME}:(R,X)`], { encoding: 'utf8' });
    assert.ok(denyRes !== undefined);
    deniedExe = exePath;
    const pfEacces = await trustedTr.runPreflightOnly(10000);
    assert.equal(pfEacces.ok, false);
    assert.equal(pfEacces.code, 'E_RUNNER_INVALID');
    assert.equal(pfEacces.exitCode, 1204);
    assert.equal(trustedTr.spawnBuildCache(), null);

    return 'Verified helperProc .exe fast-path, -BuildCache skip, ProgramFiles boundary, ENOENT fallback, and reparse/EACCES 1204 fail-closed';
  } finally {
    if (deniedExe && fs.existsSync(deniedExe)) {
      try { execFileSync('icacls.exe', [deniedExe, '/remove:d', process.env.USERNAME], { stdio: 'ignore' }); } catch {}
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

await executeAllCases(4);

const total = results.length;
const failedCount = results.filter(r => r.status === 'FAIL').length;
const skippedCount = results.filter(r => r.status === 'SKIP').length;
const passedCount = total - failedCount - skippedCount;

if (opts.jsonReport) {
  fs.mkdirSync(path.dirname(path.resolve(opts.jsonReport)), { recursive: true });
  fs.writeFileSync(opts.jsonReport, JSON.stringify({
    module: 'Test-BrokerIpc.mjs',
    summary: { total, passed: passedCount, failed: failedCount, skipped: skippedCount },
    results
  }, null, 2), 'utf8');
}

console.log(`Test-BrokerIpc.mjs Summary: ${passedCount}/${total} passed (${failedCount} failed, ${skippedCount} skipped) in ${Date.now() - suiteT0} ms`);
process.exit(failedCount > 0 || total === 0 ? 1 : 0);
