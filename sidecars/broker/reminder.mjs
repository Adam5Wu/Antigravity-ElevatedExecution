import { createHelperTransport, retireHelper, sendCmd } from './helperProc.mjs';

// "Jobs are waiting" reminder: while a job runs and others are queued, a helper process shows a
// topmost reminder dialog every `config.reminderIntervalSeconds`.
// `context()` supplies { active, queueLength, stopped } from the job manager.
export function createReminder({ config, helperPath, helperTransport, runnerPath, cacheDir, reminderIntervalMs, context, onChange }) {
  const transport = helperTransport || createHelperTransport({
    helperPath,
    helperPathOverridden: true,
    runnerPath,
    cacheDir,
  });
  const sendToHelper = (cp, cmd) => (
    typeof transport.sendCmd === 'function' ? transport.sendCmd(cp, cmd) : sendCmd(cp, cmd)
  );
  const retireReminderHelper = (cp) => (
    typeof transport.retireHelper === 'function' ? transport.retireHelper(cp) : retireHelper(cp)
  );
  const r = { state: 'idle', helper: null, lastShownAt: null }; // state: idle | pending | shown
  let timer = null;

  const isEligible = () => {
    const { active, queueLength, stopped } = context();
    return !stopped && active?.state === 'RUNNING' && queueLength > 0 && config.reminderIntervalSeconds > 0;
  };

  function clearTimer() {
    clearTimeout(timer);
    timer = null;
  }

  function resetReminder() {
    r.helper = null;
    r.state = 'idle';
  }

  // Closes the helper; returns true if a reminder was pending or shown.
  function closeHelper() {
    const helper = r.helper;
    const wasOpen = r.state !== 'idle';
    resetReminder();
    retireReminderHelper(helper);
    return wasOpen;
  }

  function stop() {
    clearTimer();
    closeHelper();
  }

  function schedule({ reset = false } = {}) {
    if (!isEligible()) {
      clearTimer();
      closeHelper();
      return;
    }
    if (r.helper) return;
    if (timer) {
      if (!reset) return;
      clearTimer();
    }
    const overrideMs = reminderIntervalMs !== undefined && reminderIntervalMs !== null ? Number(reminderIntervalMs) : NaN;
    const delayMs = Number.isFinite(overrideMs) && overrideMs > 0
      ? Math.trunc(overrideMs)
      : config.reminderIntervalSeconds * 1000;
    timer = setTimeout(() => {
      timer = null;
      if (isEligible()) trigger();
      else stop();
    }, delayMs);
    timer.unref();
  }

  // Helper exited (or failed to start) on its own.
  function helperGone(cp) {
    if (r.helper !== cp) return;
    const wasOpen = r.state !== 'idle';
    resetReminder();
    if (wasOpen) {
      schedule();
      onChange();
    }
  }

  function trigger() {
    if (!isEligible() || r.helper || !transport.isAvailable()) return;
    r.state = 'pending';
    const cp = transport.spawnHelper(['-CacheDir', cacheDir], {
      stderr: 'ignore',
      onEvent: (ev) => {
        if (!ev || typeof ev !== 'object' || r.helper !== cp) return;
        if (ev.event === 'reminder_shown') {
          r.state = 'shown';
          r.lastShownAt = new Date().toISOString();
          onChange();
        } else if (ev.event === 'reminder_dismissed' || ev.event === 'reminder_skipped') {
          resetReminder();
          retireReminderHelper(cp);
          schedule();
          onChange();
        }
      },
      onError: () => helperGone(cp),
      onClose: () => helperGone(cp),
    });
    r.helper = cp;

    const { active, queueLength } = context();
    const sent = sendToHelper(cp, {
      cmd: 'show_reminder',
      activeSummary: `${active.reason} (${active.requestId})`,
      queueCount: queueLength,
    });
    if (!sent) closeHelper();
  }

  return {
    schedule,
    stop,
    dismiss: closeHelper,
    get shown() {
      return r.state === 'shown';
    },
    get lastShownAt() {
      return r.lastShownAt;
    },
  };
}
