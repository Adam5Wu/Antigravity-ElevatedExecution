import { h, formatShaGroups, mmss, formatBytes } from './dom.js';
import { renderLiveOutput, resetOutputDom } from './output.js';

const UAC_HINT_TEXT = 'Waiting for Windows UAC prompt on WinSta0\\Default...';

const STATE_BADGE_CLASS = {
  AWAITING_CLICK1: 'awaiting-click1',
  AWAITING_UAC: 'awaiting-uac',
  RUNNING: 'running',
  COMPLETED: 'completed',
};

const HEADER_BADGE = {
  AWAITING_CLICK1: ['Click-1', 'Awaiting Click-1', 'warn'],
  AWAITING_UAC: ['UAC', 'Awaiting UAC', 'info'],
  RUNNING: ['Running', 'Running', 'live'],
};

export function updateCountdown(state, els) {
  const job = state.snapshot?.activeJob;
  if (!job || job.state !== 'AWAITING_CLICK1') {
    els.countdownWrap.classList.add('hidden');
    return;
  }
  els.countdownWrap.classList.remove('hidden');
  const totalSec = Number(job.click1TimeoutSeconds ?? state.snapshot?.config?.click1TimeoutSeconds ?? 0);
  let nextText;
  let nextWidth;
  if (totalSec <= 0) {
    nextText = 'No timeout (manual decision required)';
    nextWidth = '100%';
  } else if (!job.click1Shown || !job.click1DeadlineAt) {
    nextText = `Auto-cancels in ${mmss(totalSec)}`;
    nextWidth = '100%';
  } else {
    const remMs = Math.max(0, job.click1DeadlineAt - Date.now());
    nextText = `Auto-cancels in ${mmss(Math.ceil(remMs / 1000))}`;
    nextWidth = `${Math.max(0, Math.min(100, (remMs / (totalSec * 1000)) * 100)).toFixed(1)}%`;
  }
  if (els.countdownText.textContent !== nextText) els.countdownText.textContent = nextText;
  if (els.countdownBar.style.width !== nextWidth) els.countdownBar.style.width = nextWidth;
}

export function syncCountdownTimer(state, els) {
  const job = state.snapshot?.activeJob;
  const need = Boolean(job && job.state === 'AWAITING_CLICK1' && job.click1Shown && state.paneVisible);
  if (need && state.countdownTimer === null) {
    state.countdownTimer = setInterval(() => updateCountdown(state, els), 200);
  } else if (!need && state.countdownTimer !== null) {
    clearInterval(state.countdownTimer);
    state.countdownTimer = null;
  }
}

export function renderHeaderAndReminder(snap, els) {
  const active = snap.activeJob;
  const qLen = snap.queue?.length || 0;
  const spec = active ? HEADER_BADGE[active.state] : null;

  els.summaryBadge.className = spec ? `pill summary-badge ${spec[2]}` : 'pill summary-badge';
  if (spec) {
    els.summaryBadge.textContent = qLen > 0 ? `${spec[0]} (+${qLen})` : spec[1];
  } else {
    els.summaryBadge.textContent = qLen > 0 ? `Queued: ${qLen}` : 'Idle';
  }

  const showRem = Boolean(snap.reminder?.active && qLen > 0);
  if (showRem) els.reminderSummary.textContent = `${qLen} elevation request(s) waiting while active job runs.`;
  els.reminderBanner.classList.toggle('hidden', !showRem);
}

export function renderConfig(snap, state, els) {
  const cfg = snap.config || { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };
  const cfgKey = `${cfg.click1TimeoutSeconds}:${cfg.reminderIntervalSeconds}`;
  if (cfgKey === state.lastConfigKey) return;
  state.lastConfigKey = cfgKey;
  els.inputClick1.value = String(cfg.click1TimeoutSeconds ?? 300);
  els.inputReminder.value = String(cfg.reminderIntervalSeconds ?? 300);
}

export function syncQueueBusy(state, els) {
  for (const row of els.queueList.children) {
    const btn = row._cancelBtn;
    if (btn) btn.disabled = state.actionBusy;
  }
}

export function renderQueue(snap, state, els, onCancel) {
  const queue = Array.isArray(snap.queue) ? snap.queue : [];
  els.queueCountBadge.textContent = String(queue.length);

  if (queue.length === 0) {
    els.queueSection.classList.add('hidden');
    els.queueList.textContent = '';
    state.lastQueueKey = '';
    return;
  }
  els.queueSection.classList.remove('hidden');

  const key = queue.map((q) => q.requestId).join(',');
  if (key === state.lastQueueKey) {
    syncQueueBusy(state, els);
    return;
  }
  state.lastQueueKey = key;

  els.queueList.textContent = '';
  queue.forEach((item, idx) => {
    const shaPrefix = String(item.manifestSha256 || '').slice(0, 12);
    const attrSummary = item.attribution?.workspace || item.workDir;
    const btnCancel = h('button', 'ghost-btn', 'Cancel');
    btnCancel.type = 'button';
    btnCancel.disabled = state.actionBusy;
    btnCancel.addEventListener('click', () => onCancel(item.requestId));

    const row = h(
      'div',
      'queue-item',
      null,
      h(
        'div',
        'queue-info',
        null,
        h('div', 'queue-reason', `#${idx + 1} · ${item.reason}`),
        h('div', 'queue-meta', `${item.requestId} · ${attrSummary} · SHA ${shaPrefix}…`)
      ),
      btnCancel
    );
    row._cancelBtn = btnCancel;
    els.queueList.appendChild(row);
  });
}

export function renderActiveJob(snap, state, els, utf8Encoder, killCtrl, { skipOutput = false } = {}) {
  const job = snap.activeJob;
  const qLen = snap.queue?.length || 0;

  if (!job || job.state !== 'RUNNING' || state.actionBusy || (killCtrl.armed && killCtrl.armedKey !== job.requestId)) {
    killCtrl.disarm();
  }

  if (!job) {
    els.activeCard.classList.add('hidden');
    els.emptyState.classList.toggle('hidden', qLen > 0);
    state.lastActiveKey = '';
    state.lastControlsKey = '';
    state.scriptFor = '';
    state.scriptText = '';
    resetOutputDom(state, els);
    return;
  }

  els.emptyState.classList.add('hidden');
  els.activeCard.classList.remove('hidden');

  if (job.requestId !== state.lastActiveKey) {
    state.lastActiveKey = job.requestId;
    state.lastControlsKey = '';

    els.activeId.textContent = job.requestId;
    els.activeReason.textContent = job.reason || '(no reason)';

    const attr = job.attribution || {};
    const callerPlugin = job.callerPlugin || attr.callerPlugin || '';
    const attrParts = [];
    if (attr.agentLabel) attrParts.push(attr.agentLabel);
    if (callerPlugin) attrParts.push(`plugin "${callerPlugin}"`);
    if (attr.workspace) attrParts.push(`workspace "${attr.workspace}"`);
    if (attr.conversationId) attrParts.push(`conv ${attr.conversationId.slice(0, 8)} (step ${attr.stepIndex ?? 0})`);
    els.activeAttribution.textContent = attrParts.join(' · ') || 'Local CLI';

    els.activeMode.textContent = `${job.mode} / ${job.encoding}${job.normalWindow ? ' (NormalWindow)' : ''}`;
    els.activeWorkdir.textContent = job.workDir || '';

    els.activeArgs.textContent = '';
    const hasArgs = Array.isArray(job.args) && job.args.length > 0;
    els.activeArgsRow.classList.toggle('hidden', !hasArgs);
    if (hasArgs) {
      els.activeArgs.append(...job.args.map((arg) => h('span', 'arg-chip', arg)));
    }

    if (job.targetMeta) {
      const tm = job.targetMeta;
      els.activeTarget.textContent = [
        tm.canonicalPath || tm.originalPath,
        tm.subsystem ? `[${tm.subsystem}]` : '',
        tm.publisher ? `Publisher: ${tm.publisher}` : 'Unsigned / Unknown publisher',
      ]
        .filter(Boolean)
        .join(' · ');
      els.activeTargetRow.classList.remove('hidden');
    } else if (job.mode === 'ScriptText' || job.mode === 'ScriptBlock') {
      els.activeTarget.textContent = `Unsigned script text, requested by ${callerPlugin || 'unknown'}`;
      els.activeTargetRow.classList.remove('hidden');
    } else {
      els.activeTargetRow.classList.add('hidden');
    }

    els.activeSha.textContent = formatShaGroups(job.manifestSha256);

    const scriptText = String(job.script ?? '');
    els.activeScript.textContent = scriptText;
    const scriptBytes = Number.isFinite(job.scriptBytes) ? job.scriptBytes : utf8Encoder.encode(scriptText).length;
    els.scriptSizeBadge.textContent = `(${formatBytes(scriptBytes)})`;
  }

  const controlsKey = `${job.state}|${job.click1Shown ? 1 : 0}|${job.uacApproved ? 1 : 0}|${job.detached ? 1 : 0}|${state.actionBusy ? 1 : 0}`;
  if (controlsKey !== state.lastControlsKey) {
    state.lastControlsKey = controlsKey;

    els.activeStateBadge.textContent = job.state;
    els.activeStateBadge.className = `pill state-badge ${STATE_BADGE_CLASS[job.state] || 'failed'}`;
    els.activeDetachedBadge.classList.toggle('hidden', !job.detached);

    const isClick1 = job.state === 'AWAITING_CLICK1';
    const isUac = job.state === 'AWAITING_UAC';
    const isRun = job.state === 'RUNNING';
    const click1Ready = Boolean(job.click1Shown);

    els.btnApprove.classList.toggle('hidden', !isClick1);
    els.btnDeny.classList.toggle('hidden', !isClick1);
    els.btnCancel.classList.toggle('hidden', !(isClick1 || isUac));
    els.btnKill.classList.toggle('hidden', !isRun);

    els.btnApprove.disabled = state.actionBusy || !click1Ready;
    els.btnDeny.disabled = state.actionBusy || !click1Ready;
    els.btnCancel.disabled = state.actionBusy;
    els.btnKill.disabled = state.actionBusy;

    const hintText = isClick1 && !click1Ready
      ? 'Initializing Click-1 dialog...'
      : isUac
        ? (job.uacApproved ? 'UAC approved — starting elevated runner…' : UAC_HINT_TEXT)
        : '';
    els.uacHint.textContent = hintText;
    els.uacHint.classList.toggle('hidden', !hintText);
  }

  updateCountdown(state, els);
  if (!skipOutput) renderLiveOutput(state, els, utf8Encoder, job);
}
