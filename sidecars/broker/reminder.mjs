import fs from 'node:fs';
import { retireHelper, sendCmd, spawnHelper } from './helperProc.mjs';

// "Jobs are waiting" reminder: while a job runs and others are queued, a helper process shows a
// topmost reminder dialog every `config.reminderIntervalSeconds`.
// `context()` supplies { active, queueLength, stopped } from the job manager.
export function createReminder({ config, helperPath, runnerPath, cacheDir, context, onChange }) {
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
    retireHelper(helper);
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
    timer = setTimeout(() => {
      timer = null;
      if (isEligible()) trigger();
      else stop();
    }, config.reminderIntervalSeconds * 1000);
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
    if (!isEligible() || r.helper || !fs.existsSync(helperPath)) return;
    r.state = 'pending';
    const cp = spawnHelper(helperPath, ['-RunnerPath', runnerPath, '-CacheDir', cacheDir], {
      stderr: 'ignore',
      onEvent: (ev) => {
        if (!ev || typeof ev !== 'object' || r.helper !== cp) return;
        if (ev.event === 'reminder_shown') {
          r.state = 'shown';
          r.lastShownAt = new Date().toISOString();
          onChange();
        } else if (ev.event === 'reminder_dismissed' || ev.event === 'reminder_skipped') {
          resetReminder();
          retireHelper(cp);
          schedule();
          onChange();
        }
      },
      onError: () => helperGone(cp),
      onClose: () => helperGone(cp),
    });
    r.helper = cp;

    const { active, queueLength } = context();
    const sent = sendCmd(cp, {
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
