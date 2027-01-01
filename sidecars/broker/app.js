/*
 * Elevated Execution Auxiliary Side Pane Frontend.
 * Uses window.sidecar.fetch + preload.js theme tokens + cursor long-polling on POST /api/stream.
 */
/* global TextEncoder, ResizeObserver */
import { $, collectElements } from './ui/dom.js';
import { observeThemeScheme } from '../../shared/ui/themeSync.js';
import { apiPostJson } from '../../shared/ui/sidecarClient.js';
import { createToastController } from '../../shared/ui/toast.js';
import { createTwoClickButtonManager } from '../../shared/ui/twoClickArm.js';
import { createAuditController } from './ui/audit.js';
import {
  syncCountdownTimer,
  renderHeaderAndReminder,
  renderConfig,
  syncQueueBusy,
  renderQueue,
  renderActiveJob,
} from './ui/activeJob.js';

const POLL_BACKOFF_BASE_MS = 1000;
const POLL_BACKOFF_MAX_MS = 15000;
const POLL_FAILURE_TOAST_AT = 3;

const els = collectElements();
const toast = createToastController(els.toastBanner);
const utf8Encoder = new TextEncoder();

const state = {
  seq: 0,
  snapshot: null,
  pollAbort: null,
  pollRunning: false,
  pollGen: 0,
  paneVisible: true,
  actionBusy: false,
  scriptCollapsed: false,
  followOutput: true,
  lastActiveKey: '',
  lastControlsKey: '',
  scriptFor: '',
  scriptText: '',
  auditSeq: null,
  renderedBytes: 0,
  lastOutNode: null,
  outPlaceholder: null,
  scrollQueued: false,
  countdownTimer: null,
  lastRenderedChunkSeq: 0,
  lastOutputRequestId: '',
  lastQueueKey: '',
  lastAuditKey: '',
  lastConfigKey: '',
};

observeThemeScheme();

const twoClick = createTwoClickButtonManager();
let auditCtrl = null;

const archiveAuditCtrl = twoClick.register({
  id: 'archive',
  btn: els.btnArchiveAudit,
  labelEl: els.btnArchiveAuditLabel,
  idleLabel: 'Archive',
  armedLabel: 'Confirm',
  idleAria: 'Archive completed audit history',
  armedAria: 'Confirm archiving audit history',
  onDisarm: () => auditCtrl?.syncArchiveBtn(),
});

const killCtrl = twoClick.register({
  id: 'kill',
  btn: els.btnKill,
  labelEl: els.btnKillLabel,
  idleLabel: 'Kill Process Tree',
  armedLabel: 'Confirm Kill',
  idleAria: 'Kill process tree',
  armedAria: 'Confirm killing process tree',
});

function applySnapshot(snap) {
  if (!snap || typeof snap !== 'object') return;
  const prev = state.snapshot;
  const job = snap.activeJob;
  if (job) {
    if (typeof job.script === 'string') {
      state.scriptFor = job.requestId;
      state.scriptText = job.script;
    } else if (state.scriptFor === job.requestId) {
      job.script = state.scriptText;
    }
  }
  const archivesIncluded = Array.isArray(snap.auditArchives);
  if (!Array.isArray(snap.audit) && Array.isArray(prev?.audit)) snap.audit = prev.audit;
  if (!archivesIncluded && Array.isArray(prev?.auditArchives)) snap.auditArchives = prev.auditArchives;
  if (Object.prototype.hasOwnProperty.call(snap, 'auditSeq')) state.auditSeq = snap.auditSeq;
  state.snapshot = snap;
  if (typeof snap.seq === 'number') state.seq = snap.seq;

  renderHeaderAndReminder(snap, els);
  renderConfig(snap, state, els);
  renderActiveJob(snap, state, els, utf8Encoder, killCtrl);
  renderQueue(snap, state, els, (reqId) => runAction('cancel', reqId));
  auditCtrl.renderAudit(snap);
  if (archivesIncluded) auditCtrl.reconcileArchives(snap.auditArchives, { allowLoad: true });
  syncCountdownTimer(state, els);
}

async function refreshState(signal = undefined, gen = state.pollGen) {
  try {
    const snap = await apiPostJson('/api/state', {}, signal);
    if (signal?.aborted || gen !== state.pollGen) return;
    applySnapshot(snap);
  } catch (err) {
    if (signal?.aborted || err?.name === 'AbortError' || gen !== state.pollGen) return;
    toast.show(`Failed to load state: ${err.message}`, { isError: true });
  }
}

async function runAction(action, requestId = '', extra = {}) {
  if (state.actionBusy) return;
  state.actionBusy = true;
  if (state.snapshot) renderActiveJob(state.snapshot, state, els, utf8Encoder, killCtrl, { skipOutput: true });
  syncQueueBusy(state, els);
  try {
    const payload = { action, ...extra };
    if (requestId) payload.requestId = requestId;
    const res = await apiPostJson('/api/action', payload);
    if (res?.state) applySnapshot(res.state);
    if (action === 'save-config') {
      els.settingsStatus.textContent = 'Saved';
      setTimeout(() => {
        if (els.settingsStatus.textContent === 'Saved') els.settingsStatus.textContent = '';
      }, 2500);
    }
  } catch (err) {
    toast.show(`Action "${action}" failed: ${err.message}`, { isError: true });
  } finally {
    state.actionBusy = false;
    if (state.snapshot) renderActiveJob(state.snapshot, state, els, utf8Encoder, killCtrl, { skipOutput: true });
    syncQueueBusy(state, els);
  }
}

auditCtrl = createAuditController({
  state,
  els,
  apiPostJson,
  toast,
  applySnapshot,
  refreshState,
  archiveAuditCtrl,
});

function cancelPoll() {
  state.pollGen++;
  if (state.pollAbort) {
    state.pollAbort.abort();
    state.pollAbort = null;
  }
  state.pollRunning = false;
}

async function startPollLoop() {
  if (state.pollRunning || !state.paneVisible) return;
  const gen = ++state.pollGen;
  state.pollRunning = true;

  const initAc = new AbortController();
  state.pollAbort = initAc;
  try {
    await refreshState(initAc.signal, gen);
  } finally {
    if (state.pollAbort === initAc) state.pollAbort = null;
  }

  let pollFailures = 0;
  while (state.pollRunning && state.paneVisible && gen === state.pollGen) {
    const ac = new AbortController();
    state.pollAbort = ac;
    try {
      const res = await apiPostJson(
        '/api/stream',
        {
          sinceSeq: state.seq,
          waitMs: 12000,
          outputCursor: { requestId: state.lastOutputRequestId, chunkSeq: state.lastRenderedChunkSeq },
          haveScriptFor: state.scriptFor,
          auditSeq: state.auditSeq,
        },
        ac.signal
      );
      if (gen !== state.pollGen) break;
      pollFailures = 0;
      if (res?.state) applySnapshot(res.state);
    } catch {
      if (ac.signal.aborted || !state.paneVisible || gen !== state.pollGen) break;
      pollFailures += 1;
      if (pollFailures === POLL_FAILURE_TOAST_AT) {
        toast.show('Connection to broker interrupted; retrying...', { isError: true });
      }
      const delayMs = Math.min(POLL_BACKOFF_BASE_MS * 2 ** (pollFailures - 1), POLL_BACKOFF_MAX_MS);
      await new Promise((r) => setTimeout(r, delayMs));
    } finally {
      if (state.pollAbort === ac) state.pollAbort = null;
    }
  }

  if (gen === state.pollGen) state.pollRunning = false;
}

// ---------- Event Wiring ----------
els.btnRefresh.addEventListener('click', () => refreshState());

els.btnSettings.addEventListener('click', () => {
  const hidden = els.settingsDrawer.classList.toggle('hidden');
  els.btnSettings.setAttribute('aria-expanded', String(!hidden));
});

els.settingsDrawer.addEventListener('click', (e) => {
  const btn = e.target?.closest?.('.preset-btn') || (e.target?.dataset?.target ? e.target : null);
  if (!btn?.dataset?.target) return;
  const input = $(btn.dataset.target);
  if (input) input.value = btn.dataset.val;
});

els.btnSaveConfig.addEventListener('click', () => {
  const rawC1 = els.inputClick1.value.trim();
  const rawRem = els.inputReminder.value.trim();
  const valid = (v) => /^\d+$/.test(v) && Number(v) <= 86400;
  if (!valid(rawC1) || !valid(rawRem)) {
    els.settingsStatus.textContent = '';
    toast.show('Timeouts must be whole integers between 0 and 86400 (0 = disabled/no timeout)', { isError: true });
    return;
  }
  runAction('save-config', '', {
    config: { click1TimeoutSeconds: Number(rawC1), reminderIntervalSeconds: Number(rawRem) },
  });
});

els.actionButtons.addEventListener('click', (e) => {
  const btn = e.target?.closest?.('button[data-action]') || (e.target?.dataset?.action ? e.target : null);
  const reqId = state.snapshot?.activeJob?.requestId;
  if (btn && !btn.disabled && reqId && btn.dataset.action !== 'kill') {
    runAction(btn.dataset.action, reqId);
  }
});

els.btnKill.addEventListener('click', () => {
  const job = state.snapshot?.activeJob;
  if (state.actionBusy || !job || job.state !== 'RUNNING' || !job.requestId) {
    killCtrl.disarm();
    return;
  }
  const reqId = job.requestId;
  killCtrl.handleClick(reqId, () => {
    const cur = state.snapshot?.activeJob;
    if (state.actionBusy || !cur || cur.state !== 'RUNNING' || cur.requestId !== reqId) return;
    runAction('kill', reqId);
  });
});

els.btnDismissReminder.addEventListener('click', () => runAction('dismiss-reminder'));
els.btnOpenArchives.addEventListener('click', () => auditCtrl.handleOpenArchives());
els.tabAuditLive.addEventListener('click', () => auditCtrl.setAuditTab('live'));
els.tabAuditArchived.addEventListener('click', () => auditCtrl.setAuditTab('archived'));

els.archiveSelect.addEventListener('change', (e) => {
  const nextName = String(e?.target?.value ?? els.archiveSelect.value ?? '');
  auditCtrl.handleArchiveSelectChange(nextName);
});

els.btnArchiveAudit.addEventListener('click', () => auditCtrl.handleArchiveClick());

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') twoClick.disarmAll();
});

async function copyWithToast(value, label) {
  if (value === undefined || value === null) return;
  try {
    await navigator.clipboard.writeText(value);
    toast.show(`Copied ${label}`, { isError: false });
  } catch {
    toast.show('Clipboard write unavailable', { isError: true });
  }
}

els.btnCopySha.addEventListener('click', () => {
  const sha = state.snapshot?.activeJob?.manifestSha256;
  if (sha) copyWithToast(sha, 'ManifestSha256');
});
els.btnCopyScript.addEventListener('click', () => copyWithToast(state.snapshot?.activeJob?.script, 'script'));

els.btnToggleScript.addEventListener('click', () => {
  state.scriptCollapsed = !state.scriptCollapsed;
  els.activeScript.classList.toggle('hidden', state.scriptCollapsed);
  els.btnToggleScript.textContent = state.scriptCollapsed ? 'Expand' : 'Collapse';
});

els.btnFollowOutput.addEventListener('click', () => {
  state.followOutput = !state.followOutput;
  els.btnFollowOutput.classList.toggle('active', state.followOutput);
  if (state.followOutput) els.outputViewport.scrollTop = els.outputViewport.scrollHeight;
});

els.outputViewport.addEventListener('scroll', () => {
  const vp = els.outputViewport;
  const atBottom = vp.scrollHeight - vp.scrollTop - vp.clientHeight <= 24;
  if (atBottom !== state.followOutput) {
    state.followOutput = atBottom;
    els.btnFollowOutput.classList.toggle('active', atBottom);
  }
});

// ---------- Visibility & Lifecycle Management ----------
function computePaneVisible() {
  if (document.visibilityState === 'hidden') return false;
  const docEl = document.documentElement;
  return docEl.clientWidth > 16 && docEl.clientHeight > 16;
}

function updatePaneVisibility() {
  const visible = computePaneVisible();
  if (visible === state.paneVisible) return;
  state.paneVisible = visible;
  syncCountdownTimer(state, els);
  if (!visible) {
    twoClick.disarmAll();
    cancelPoll();
  } else {
    startPollLoop();
  }
}

state.paneVisible = computePaneVisible();
document.addEventListener('visibilitychange', updatePaneVisibility);
if (typeof ResizeObserver === 'function') {
  new ResizeObserver(updatePaneVisibility).observe(document.documentElement);
}
window.addEventListener('pagehide', () => {
  twoClick.destroy();
  cancelPoll();
});
window.addEventListener('blur', () => twoClick.disarmAll());

if (state.paneVisible) startPollLoop();
