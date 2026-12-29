import fs from 'node:fs';
import { OutputRingBuffer } from './ring.mjs';
import { auditEntryFromJob } from './audit.mjs';
import { createHelperTransport, preflightTimeoutResult, retireHelper, sendCmd } from './helperProc.mjs';
import { truncateUtf8Head } from './util.mjs';

const HELPER_PREVIEW_MAX_BYTES = 64 * 1024;
const SSE_KEEPALIVE_MS = 15000;
const CANCEL_FALLBACK_MS = 1000;
const CLICK1_BACKUP_SLACK_START_MS = 15000;
const CLICK1_BACKUP_SLACK_SHOWN_MS = 3000;

export function sendSse(job, eventName, dataObj) {
  if (!job?.res || job.detached || job.res.writableEnded) return;
  try {
    job.res.write(`event: ${eventName}\ndata: ${JSON.stringify(dataObj)}\n\n`);
  } catch {
    // Ignore write error on closing socket; res.on('close') handles cleanup
  }
}

export function createJob(fields) {
  return {
    createdAt: new Date().toISOString(),
    startedAt: null,
    finishedAt: null,
    state: 'QUEUED',
    click1Shown: false,
    uacApproved: false,
    detached: false,
    finished: false,
    cancelRequested: false,
    killRequested: false,
    attribution: null,
    ring: new OutputRingBuffer(),
    click1TimeoutSeconds: null,
    click1DeadlineAt: null,
    res: null,
    hold: null,
    keepaliveTimer: null,
    click1BackupTimer: null,
    cancelFallbackTimer: null,
    helper: null,
    outcome: null,
    exitCode: null,
    message: null,
    ...fields,
  };
}

// Pre-flight verdict -> HTTP 409 body for the IPC client.
export function preflightFailureBody(pf) {
  let outcome = 'SESSION_NOT_INTERACTIVE';
  let exitCode = 1202;
  if (pf.exitCode === 1203) {
    outcome = 'SIDECAR_UNAVAILABLE';
    exitCode = 1203;
  } else if (pf.code === 'E_RUNNER_INVALID' || pf.exitCode === 1204) {
    outcome = 'RUNNER_INVALID';
    exitCode = 1204;
  }
  return { ok: false, outcome, exitCode, message: pf.detail || 'Arrival pre-flight check failed' };
}

// FIFO job queue plus the per-job state machine.
//   QUEUED -> AWAITING_CLICK1 -> AWAITING_UAC -> RUNNING -> <final outcome>
// Exactly one job is active at a time; each active job owns one helper process.
export function createJobs({
  config,
  helperPath,
  helperTransport,
  runnerPath,
  cacheDir,
  audit,
  reminder,
  onChange,
  onOutput,
  preflightTimeoutMs,
  click1BackupSlackStartMs,
  click1BackupSlackShownMs,
}) {
  const resolveSlackMs = (val, fallback) => {
    if (val === undefined || val === null) return fallback;
    const n = Number(val);
    return Number.isFinite(n) && n >= 0 ? Math.trunc(n) : fallback;
  };
  const backupSlackStartMs = resolveSlackMs(click1BackupSlackStartMs, CLICK1_BACKUP_SLACK_START_MS);
  const backupSlackShownMs = resolveSlackMs(click1BackupSlackShownMs, CLICK1_BACKUP_SLACK_SHOWN_MS);
  const transport = helperTransport || createHelperTransport({
    helperPath,
    helperPathOverridden: true,
    runnerPath,
    cacheDir,
  });
  let active = null;
  const queue = [];
  let idleInFlight = false;
  let idleHelper = null;
  let stopped = false;

  const toHelper = (job, cmd) => (
    typeof transport.sendCmd === 'function' ? transport.sendCmd(job.helper, cmd) : sendCmd(job.helper, cmd)
  );
  const retireJobHelper = (helper) => (
    typeof transport.retireHelper === 'function' ? transport.retireHelper(helper) : retireHelper(helper)
  );

  // ---- timers ------------------------------------------------------------

  function clearJobTimer(job, name) {
    clearTimeout(job[name]);
    job[name] = null;
  }

  function clearJobTimers(job) {
    for (const name of ['keepaliveTimer', 'click1BackupTimer', 'cancelFallbackTimer']) clearJobTimer(job, name);
  }

  function armClick1Backup(job, ms) {
    clearJobTimer(job, 'click1BackupTimer');
    job.click1BackupTimer = setTimeout(() => {
      if (!job.finished && job.state === 'AWAITING_CLICK1') {
        toHelper(job, { cmd: 'cancel', requestId: job.requestId });
        finalize(job, 'TIMEOUT_CLICK1', 1460, 'Click-1 confirmation timed out');
      }
    }, ms);
    job.click1BackupTimer.unref();
  }

  // Asks the helper to cancel; finalizes anyway after a short grace period.
  function requestCancel(job, message) {
    job.cancelRequested = true;
    toHelper(job, { cmd: 'cancel', requestId: job.requestId });
    if (job.cancelFallbackTimer) return;
    job.cancelFallbackTimer = setTimeout(() => {
      if (!job.finished) finalize(job, 'CANCELLED', 1201, message);
    }, CANCEL_FALLBACK_MS);
    job.cancelFallbackTimer.unref();
  }

  // ---- SSE client --------------------------------------------------------

  // Starts the SSE response for the submitting client.
  function attachClient(job, res) {
    job.res = res;
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    res.flushHeaders();
    res.write(': keepalive\n\n');
    sendSse(job, 'pending', { requestId: job.requestId, state: job.state });
    job.keepaliveTimer = setInterval(() => {
      if (!job.detached && !job.finished && !res.writableEnded) {
        try {
          res.write(': keepalive\n\n');
        } catch {
          // Ignore write errors
        }
      }
    }, SSE_KEEPALIVE_MS);
    job.keepaliveTimer.unref();
  }

  function setState(job, state) {
    job.state = state;
    job.click1DeadlineAt = null;
    sendSse(job, 'state', { requestId: job.requestId, state });
    onChange();
  }

  // ---- finalize ----------------------------------------------------------

  function finalize(job, outcome, exitCode, message) {
    if (!job || job.finished) return;
    job.finished = true;
    clearJobTimers(job);

    job.state = outcome;
    job.outcome = outcome;
    job.exitCode = Number.isInteger(exitCode) ? exitCode : 1204;
    job.message = String(message || '');
    job.finishedAt = new Date().toISOString();
    job.click1DeadlineAt = null;

    audit.append(auditEntryFromJob(job));

    if (job.res && !job.detached && !job.res.writableEnded) {
      sendSse(job, 'outcome', { outcome: job.outcome, exitCode: job.exitCode, message: job.message });
      try {
        job.res.end();
      } catch {
        // Ignore stream close errors
      }
    }

    if (job.manifestFile) {
      try {
        fs.rmSync(job.manifestFile, { force: true });
      } catch {
        // Ignore cleanup error
      }
    }

    retireJobHelper(job.helper);
    job.helper = null;

    if (active === job) {
      reminder.stop();
      active = null;
    } else {
      const idx = queue.indexOf(job);
      if (idx >= 0) queue.splice(idx, 1);
      if (queue.length === 0) reminder.stop();
    }

    onChange();
    startNext();
  }

  function startNext() {
    if (!stopped && !active && queue.length > 0) startActive(queue.shift());
  }

  // ---- helper events -----------------------------------------------------

  function handleHelperEvent(job, ev) {
    if (!ev || typeof ev !== 'object' || job.finished) return;
    if (ev.requestId && ev.requestId !== job.requestId) return;

    switch (ev.event) {
      case 'preflight_result':
        if (!ev.ok) {
          const runnerErr = ev.code === 'E_RUNNER_INVALID' || ev.exitCode === 1204;
          finalize(
            job,
            runnerErr ? 'RUNNER_INVALID' : 'SESSION_NOT_INTERACTIVE',
            runnerErr ? 1204 : 1202,
            ev.detail || 'Pre-flight check failed'
          );
        }
        break;
      case 'click1_shown': {
        job.click1Shown = true;
        if (job.click1TimeoutSeconds > 0) {
          const deadline = Number(ev.click1DeadlineAt);
          job.click1DeadlineAt = Number.isFinite(deadline) && deadline > 0
            ? Math.trunc(deadline)
            : Date.now() + job.click1TimeoutSeconds * 1000;
          armClick1Backup(job, Math.max(0, job.click1DeadlineAt - Date.now()) + backupSlackShownMs);
        }
        sendSse(job, 'state', {
          requestId: job.requestId,
          state: 'AWAITING_CLICK1',
          click1Shown: true,
          click1TimeoutSeconds: job.click1TimeoutSeconds,
          click1DeadlineAt: job.click1DeadlineAt,
        });
        onChange();
        break;
      }
      case 'click1_decision':
        clearJobTimer(job, 'click1BackupTimer');
        if (ev.decision === 'proceed') {
          setState(job, 'AWAITING_UAC');
        } else if (ev.decision === 'deny') {
          finalize(job, 'DENIED_CLICK1', 1223, 'Denied by user in Click-1 confirmation');
        } else if (ev.decision === 'timeout') {
          finalize(job, 'TIMEOUT_CLICK1', 1460, 'Click-1 confirmation timed out');
        }
        break;
      case 'uac_started':
        setState(job, 'AWAITING_UAC');
        break;
      case 'uac_approved':
        if (job.state === 'AWAITING_UAC') {
          job.uacApproved = true;
          onChange();
        }
        break;
      case 'uac_denied':
        finalize(job, 'DENIED_UAC', 1223, 'Denied at Windows UAC prompt');
        break;
      case 'runner_connected':
        clearJobTimer(job, 'cancelFallbackTimer');
        setState(job, 'RUNNING');
        reminder.schedule();
        break;
      case 'runner_preconnect_exit': {
        const code = Number.isInteger(ev.exitCode) ? ev.exitCode : 1204;
        finalize(job, 'RUNNER_PRECONNECT_EXIT', 1204, `Elevated runner exited before pipe connect (exit=${code})`);
        break;
      }
      case 'stdout':
      case 'stderr': {
        const text = String(ev.text ?? '');
        job.ring.append(ev.event, text);
        sendSse(job, ev.event, { text });
        onOutput();
        break;
      }
      case 'runner_error':
        if (ev.code === 'SHA256_MISMATCH') {
          finalize(job, 'SHA256_MISMATCH', 1205, ev.detail || 'Manifest SHA-256 verification failed');
        } else {
          finalize(job, 'RUNNER_INVALID', 1204, ev.detail || 'Runner reported an error');
        }
        break;
      case 'exit': {
        // Fail closed: a missing or non-integer exit code is never reported as success.
        const raw = ev.exitCode;
        if (Number.isInteger(raw)) {
          finalize(job, 'COMPLETED', raw, `Completed with exit code ${raw}`);
        } else {
          finalize(job, 'RUNNER_INVALID', 1204, `Runner reported an invalid exit code (${JSON.stringify(raw ?? null)})`);
        }
        break;
      }
      case 'killed':
        finalize(job, 'KILLED', 1207, 'Killed by user from Side Panel');
        break;
      case 'cancelled':
        finalize(job, 'CANCELLED', 1201, 'Request cancelled');
        break;
      default:
        break;
    }
  }

  function finishOnClose(job, code, stderrTail) {
    if (job.finished) return;
    if (job.cancelRequested) {
      finalize(job, 'CANCELLED', 1201, 'Cancelled');
    } else if (job.killRequested) {
      finalize(job, 'KILLED', 1207, 'Killed by user');
    } else {
      const tail = stderrTail.trim();
      finalize(
        job,
        'RUNNER_PRECONNECT_EXIT',
        1204,
        tail ? `Helper exited unexpectedly (${code}): ${tail}` : `Helper exited unexpectedly (${code})`
      );
    }
  }

  // Spawns the job's helper. While `job.hold` is set (idle pre-flight), events are routed to it.
  function launchHelper(job) {
    job.helper = transport.spawnHelper(['-CacheDir', cacheDir], {
      onEvent: (ev) => (job.hold ? job.hold.onEvent(ev) : handleHelperEvent(job, ev)),
      onError: (err, tail) => {
        if (job.hold) job.hold.onGone(-1, `Failed to spawn helper: ${err.message}`, tail || err.message);
        else finalize(job, 'RUNNER_INVALID', 1204, `Failed to spawn helper: ${err.message}`);
      },
      onClose: (code, tail) => {
        if (job.hold) job.hold.onGone(code, null, tail);
        else finishOnClose(job, code, tail);
      },
    });
  }

  function buildStartRequestCmd(job) {
    return {
      cmd: 'start_request',
      requestId: job.requestId,
      mode: job.mode || '',
      callerPlugin: job.callerPlugin || '',
      runnerPath,
      manifestFile: job.manifestFile,
      manifestSha256: job.manifestSha256,
      normalWindow: job.normalWindow,
      click1TimeoutSeconds: job.click1TimeoutSeconds,
      reason: job.reason,
      workDir: job.workDir,
      args: job.args,
      scriptPreview: truncateUtf8Head(job.script, HELPER_PREVIEW_MAX_BYTES),
      scriptTruncated: Buffer.byteLength(job.script, 'utf8') > HELPER_PREVIEW_MAX_BYTES,
      targetMeta: job.targetMeta,
      attribution: job.attribution,
    };
  }

  // ---- activation --------------------------------------------------------

  function startActive(job) {
    if (!job || job.finished || stopped) return;
    active = job;
    job.state = 'AWAITING_CLICK1';
    job.click1Shown = false;
    job.startedAt = new Date().toISOString();
    job.click1TimeoutSeconds = Number(config.click1TimeoutSeconds) || 0;
    job.click1DeadlineAt = null;
    sendSse(job, 'state', {
      requestId: job.requestId,
      state: 'AWAITING_CLICK1',
      click1TimeoutSeconds: job.click1TimeoutSeconds,
      click1DeadlineAt: null,
    });
    onChange();

    if (!transport.isAvailable()) {
      finalize(job, 'RUNNER_INVALID', 1204, `Helper missing: ${helperPath}`);
      return;
    }
    launchHelper(job);
    toHelper(job, buildStartRequestCmd(job));
    if (job.click1TimeoutSeconds > 0) {
      armClick1Backup(job, job.click1TimeoutSeconds * 1000 + backupSlackStartMs);
    }
  }

  const canRunIdleDirect = () => !active && queue.length === 0 && !idleInFlight;

  // Admits a pre-flighted request: starts it at once if idle, otherwise queues it.
  function admit(job, res) {
    job.state = canRunIdleDirect() ? 'AWAITING_CLICK1' : 'QUEUED';
    attachClient(job, res);
    if (job.state === 'QUEUED') {
      queue.push(job);
      if (active?.state === 'RUNNING') reminder.schedule();
      onChange();
    } else {
      startActive(job);
    }
  }

  // ---- idle fast path: the job helper's own pre-flight doubles as the arrival check ----

  // Spawns the job helper immediately and waits for its pre-flight verdict.
  // Resolves { result, cancel }: `result` is the verdict; `cancel()` aborts the wait (client gone).
  function preflightIdle(job, attributionPromise) {
    idleInFlight = true;
    const hold = { done: false, accepted: false, events: [], close: null };
    job.hold = hold;
    let settle;
    const result = new Promise((resolve) => {
      settle = resolve;
    });
    let timer = null;
    const finish = (verdict, accepted = false) => {
      if (hold.done) return false;
      hold.done = true;
      hold.accepted = accepted;
      clearTimeout(timer);
      settle(verdict);
      return true;
    };
    const failure = (code, exitCode, detail) => ({ ok: false, code, exitCode, detail });
    const killHelper = () => {
      try {
        job.helper?.kill();
      } catch {
        // Already gone
      }
    };

    hold.onEvent = (ev) => {
      if (hold.done) {
        if (hold.accepted) hold.events.push(ev);
      } else if (ev?.event === 'preflight_result' && (!ev.requestId || ev.requestId === job.requestId)) {
        const ok = Boolean(ev.ok);
        finish({
          ok,
          code: String(ev.code || (ok ? 'OK' : 'E_SESSION_NOT_INTERACTIVE')),
          exitCode: Number.isInteger(ev.exitCode) ? ev.exitCode : (ok ? 0 : 1202),
          detail: String(ev.detail || ''),
        }, ok);
      } else {
        hold.events.push(ev);
      }
    };
    hold.onGone = (code, spawnFailure, stderrTail) => {
      if (!hold.done) {
        const tail = stderrTail.trim();
        const detail = spawnFailure
          || (tail ? `Helper exited unexpectedly (${code}): ${tail}` : `Helper exited unexpectedly (${code})`);
        finish(failure('E_RUNNER_INVALID', 1204, detail || 'Pre-flight check failed'));
      } else if (hold.accepted && !hold.close) {
        hold.close = { code, stderrTail };
      }
    };

    launchHelper(job);
    idleHelper = job.helper;

    Promise.resolve(attributionPromise).then((resolved) => {
      if (resolved && typeof resolved === 'object' && ('attribution' in resolved || 'targetMeta' in resolved)) {
        job.attribution = resolved.attribution ?? null;
        if (resolved.targetMeta !== undefined) job.targetMeta = resolved.targetMeta;
      } else {
        job.attribution = resolved;
      }
      if (!hold.done && !stopped) {
        timer = setTimeout(() => {
          if (finish(preflightTimeoutResult(preflightTimeoutMs))) killHelper();
        }, preflightTimeoutMs);
        toHelper(job, buildStartRequestCmd(job));
      }
    }).catch((err) => {
      if (!hold.done && !stopped) {
        if (finish(failure('E_RUNNER_INVALID', 1204, err?.message || 'Attribution failed'))) killHelper();
      }
    });

    return {
      result,
      cancel: () => {
        if (finish(failure('E_CLIENT_CLOSED', 1201, 'Client disconnected during pre-flight'))) killHelper();
      },
    };
  }

  // Idle pre-flight failed or the client left: discard the candidate.
  function abandonIdle(job) {
    idleHelper = null;
    retireJobHelper(job.helper);
    job.helper = null;
    try {
      fs.rmSync(job.manifestFile, { force: true });
    } catch {
      // Ignore cleanup error
    }
    idleInFlight = false;
    startNext();
  }

  // Idle pre-flight passed: make the candidate the active job and replay buffered helper events.
  function promoteIdle(job, res) {
    idleInFlight = false;
    idleHelper = null;
    active = job;
    attachClient(job, res);
    sendSse(job, 'state', {
      requestId: job.requestId,
      state: 'AWAITING_CLICK1',
      click1TimeoutSeconds: job.click1TimeoutSeconds,
      click1DeadlineAt: job.click1DeadlineAt,
    });
    if (job.click1TimeoutSeconds > 0) {
      armClick1Backup(job, job.click1TimeoutSeconds * 1000 + backupSlackStartMs);
    }
    onChange();

    const { events, close } = job.hold;
    job.hold = null;
    for (const ev of events) {
      if (job.finished) break;
      handleHelperEvent(job, ev);
    }
    if (close && !job.finished) finishOnClose(job, close.code, close.stderrTail);
  }

  // ---- client lifecycle ----------------------------------------------------

  function handleClientDisconnect(job) {
    if (!job || job.finished) return;
    if (job.state === 'RUNNING') {
      job.detached = true;
      clearJobTimer(job, 'keepaliveTimer');
      onChange();
    } else if (job.state === 'QUEUED') {
      finalize(job, 'CANCELLED', 1201, 'Cancelled by client disconnect while queued');
    } else if (job.state === 'AWAITING_CLICK1' || job.state === 'AWAITING_UAC') {
      requestCancel(job, 'Cancelled by client disconnect');
    }
  }

  // Finalizes (and audits) every unfinished job; nothing is dequeued afterwards.
  function shutdown() {
    stopped = true;
    reminder.stop();
    try {
      if (idleHelper?.exitCode === null) idleHelper.kill();
    } catch {
      // Already gone
    }
    idleHelper = null;
    if (active) finalize(active, 'CANCELLED', 1201, 'Broker shutting down');
    for (const job of [...queue]) finalize(job, 'CANCELLED', 1201, 'Broker shutting down');
  }

  return {
    get active() {
      return active;
    },
    queue,
    get stopped() {
      return stopped;
    },
    canRunIdleDirect,
    admit,
    preflightIdle,
    abandonIdle,
    promoteIdle,
    finalize,
    requestCancel,
    handleClientDisconnect,
    handleHelperEvent,
    toHelper,
    shutdown,
  };
}
