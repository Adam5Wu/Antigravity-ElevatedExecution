/*
 * Elevated Execution Auxiliary Side Pane Frontend.
 * Uses window.sidecar.fetch + preload.js theme tokens + cursor long-polling on POST /api/stream.
 */
(() => {
  const $ = (id) => document.getElementById(id);
  const h = (tag, cls, text, ...kids) => {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text != null) el.textContent = String(text);
    if (kids.length) el.append(...kids);
    return el;
  };

  const els = {
    summaryBadge: $('summary-badge'),
    btnRefresh: $('btn-refresh'),
    btnSettings: $('btn-settings'),
    settingsDrawer: $('settings-drawer'),
    inputClick1: $('input-click1-timeout'),
    inputReminder: $('input-reminder-interval'),
    settingsStatus: $('settings-status'),
    btnSaveConfig: $('btn-save-config'),
    toastBanner: $('toast-banner'),
    reminderBanner: $('reminder-banner'),
    reminderSummary: $('reminder-summary'),
    btnDismissReminder: $('btn-dismiss-reminder'),
    emptyState: $('empty-state'),
    activeCard: $('active-card'),
    activeId: $('active-id'),
    activeStateBadge: $('active-state-badge'),
    activeDetachedBadge: $('active-detached-badge'),
    countdownWrap: $('countdown-wrap'),
    countdownText: $('countdown-text'),
    countdownBar: $('countdown-bar'),
    activeReason: $('active-reason'),
    activeAttribution: $('active-attribution'),
    activeMode: $('active-mode'),
    activeWorkdir: $('active-workdir'),
    activeArgsRow: $('active-args-row'),
    activeArgs: $('active-args'),
    activeTargetRow: $('active-target-row'),
    activeTarget: $('active-target'),
    activeSha: $('active-sha'),
    btnCopySha: $('btn-copy-sha'),
    actionButtons: $('action-buttons'),
    btnApprove: $('btn-approve'),
    btnDeny: $('btn-deny'),
    btnCancel: $('btn-cancel'),
    btnKill: $('btn-kill'),
    btnKillLabel: $('btn-kill-label'),
    uacHint: $('uac-hint'),
    scriptSizeBadge: $('script-size-badge'),
    btnCopyScript: $('btn-copy-script'),
    btnToggleScript: $('btn-toggle-script'),
    activeScript: $('active-script'),
    outputSizeBadge: $('output-size-badge'),
    btnFollowOutput: $('btn-follow-output'),
    outputViewport: $('output-viewport'),
    queueSection: $('queue-section'),
    queueCountBadge: $('queue-count-badge'),
    queueList: $('queue-list'),
    tabAuditLive: $('tab-audit-live'),
    tabAuditArchived: $('tab-audit-archived'),
    auditCountBadge: $('audit-count-badge'),
    archiveCountBadge: $('archive-count-badge'),
    panelAuditLive: $('audit-panel-live'),
    panelAuditArchived: $('audit-panel-archived'),
    btnArchiveAudit: $('btn-archive-audit'),
    btnArchiveAuditLabel: $('btn-archive-audit-label'),
    auditEmpty: $('audit-empty'),
    auditList: $('audit-list'),
    archiveSelect: $('archive-select'),
    btnOpenArchives: $('btn-open-archives'),
    archiveEmpty: $('archive-empty'),
    archiveStatus: $('archive-status'),
    archiveList: $('archive-list'),
  };

  const TWO_CLICK_GUARD_MS = 250;
  const TWO_CLICK_TIMEOUT_MS = 1500;
  const OUT_NODE_MAX_BYTES = 16 * 1024;
  const OUT_NODE_MAX_CHARS = 8192;
  const DEFAULT_OUTPUT_CAP_BYTES = 512 * 1024;
  const POLL_BACKOFF_BASE_MS = 1000;
  const POLL_BACKOFF_MAX_MS = 15000;
  const POLL_FAILURE_TOAST_AT = 3;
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

  let archiveAuditInFlight = false;
  const twoClickControls = [];

  function createTwoClickControl({ btn, labelEl, idleLabel, armedLabel, idleAria, armedAria, onDisarm = null }) {
    btn.style?.setProperty?.('--two-click-ms', `${TWO_CLICK_TIMEOUT_MS}ms`);
    const ctrl = {
      armed: false,
      armedAt: 0,
      armedKey: '',
      timerId: null,
      clearTimer() {
        if (this.timerId !== null) {
          clearTimeout(this.timerId);
          this.timerId = null;
        }
      },
      disarm() {
        this.clearTimer();
        if (!this.armed) return;
        this.armed = false;
        this.armedAt = 0;
        this.armedKey = '';
        btn.classList.remove('armed');
        btn.setAttribute('aria-label', idleAria);
        labelEl.textContent = idleLabel;
        if (onDisarm) onDisarm();
      },
      arm(key = '') {
        for (const other of twoClickControls) {
          if (other !== this) other.disarm();
        }
        this.clearTimer();
        this.armed = true;
        this.armedAt = Date.now();
        this.armedKey = String(key || '');
        btn.classList.remove('armed');
        void btn.offsetWidth;
        btn.classList.add('armed');
        btn.setAttribute('aria-label', armedAria);
        labelEl.textContent = armedLabel;
        this.timerId = setTimeout(() => {
          this.timerId = null;
          this.disarm();
        }, TWO_CLICK_TIMEOUT_MS);
      },
      handleClick(key, onConfirmed) {
        if (btn.disabled) return;
        const normKey = String(key || '');
        if (!this.armed || this.armedKey !== normKey) {
          this.arm(normKey);
          return;
        }
        if (Date.now() - this.armedAt < TWO_CLICK_GUARD_MS) return;
        this.disarm();
        onConfirmed();
      },
    };
    twoClickControls.push(ctrl);
    return ctrl;
  }

  function disarmAllTwoClick() {
    for (const ctrl of twoClickControls) ctrl.disarm();
  }

  function syncArchiveBtn() {
    if (!archiveAuditCtrl.armed && !archiveAuditInFlight) {
      els.btnArchiveAudit.disabled = auditCount() === 0;
    }
  }

  const archiveAuditCtrl = createTwoClickControl({
    btn: els.btnArchiveAudit,
    labelEl: els.btnArchiveAuditLabel,
    idleLabel: 'Archive',
    armedLabel: 'Confirm',
    idleAria: 'Archive completed audit history',
    armedAria: 'Confirm archiving audit history',
    onDisarm: syncArchiveBtn,
  });

  const killCtrl = createTwoClickControl({
    btn: els.btnKill,
    labelEl: els.btnKillLabel,
    idleLabel: 'Kill Process Tree',
    armedLabel: 'Confirm Kill',
    idleAria: 'Kill process tree',
    armedAria: 'Confirm killing process tree',
  });

  let openArchivesBusy = false;
  const liveAuditNodes = new Map();
  const auditUiState = {
    activeTab: 'live',
    archives: [],
    lastArchivesKey: '',
    selectedArchive: '',
    loadedArchiveName: '',
    loadedArchiveEntries: [],
    failure: null, // { name, key, msg } | null
    loadingEntries: false,
    loadGen: 0,
  };

  // ---------- Host Theme Synchronization ----------
  let themeProbe = null;
  function parseColorRgb(raw) {
    const s = String(raw || '').trim();
    const hex = s.match(/^#([0-9a-f]{3}|[0-9a-f]{6})$/i);
    if (hex) {
      const d = hex[1].length === 3 ? hex[1].replace(/./g, (c) => c + c) : hex[1];
      return [parseInt(d.slice(0, 2), 16) / 255, parseInt(d.slice(2, 4), 16) / 255, parseInt(d.slice(4, 6), 16) / 255];
    }
    const nums = (s.match(/[\d.]+/g) || []).map(Number);
    if (nums.length < 3) return null;
    const scale = s.startsWith('color(') ? 1 : 255;
    return nums.slice(0, 3).map((v) => v / scale);
  }

  function syncThemeScheme() {
    const rootStyle = getComputedStyle(document.documentElement);
    let rgb = parseColorRgb(rootStyle.getPropertyValue?.('--background'));
    if (!rgb) {
      if (!themeProbe) {
        themeProbe = document.createElement('span');
        themeProbe.style.cssText = 'position:absolute;visibility:hidden;pointer-events:none;color:var(--background, #f7f7f8)';
        document.documentElement.appendChild(themeProbe);
      }
      rgb = parseColorRgb(getComputedStyle(themeProbe).color);
    }
    if (!rgb) return;
    const [r, g, b] = rgb;
    const theme = 0.2126 * r + 0.7152 * g + 0.0722 * b < 0.5 ? 'dark' : 'light';
    if (document.documentElement.dataset.theme !== theme) {
      document.documentElement.dataset.theme = theme;
    }
  }
  syncThemeScheme();
  new MutationObserver(syncThemeScheme).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ['style'],
  });

  // ---------- Authenticated Sidecar API Helpers ----------
  function apiFetch(path, options = {}) {
    if (window.sidecar?.fetch) return window.sidecar.fetch(path, options);
    const headers = new Headers(options.headers || {});
    if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
    return fetch(path, { ...options, headers });
  }

  async function apiPostJson(path, payload = {}, signal = undefined) {
    const res = await apiFetch(path, { method: 'POST', body: JSON.stringify(payload), signal });
    let data = null;
    try {
      data = await res.json();
    } catch {
      throw new Error(`HTTP ${res.status}`);
    }
    if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`);
    return data;
  }

  function showToast(msg, isError = false) {
    els.toastBanner.textContent = msg;
    els.toastBanner.classList.toggle('error', isError);
    els.toastBanner.classList.remove('hidden');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => els.toastBanner.classList.add('hidden'), 3500);
  }

  const formatShaGroups = (sha) => String(sha || '').trim().match(/.{1,4}/g)?.join(' ') || '';
  const mmss = (sec) => `${String(Math.floor(sec / 60)).padStart(2, '0')}:${String(sec % 60).padStart(2, '0')}`;
  const auditCount = () => state.snapshot?.audit?.length ?? 0;

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatAuditTimestamp(iso) {
    if (!iso) return { label: '', iso: '' };
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return { label: String(iso), iso: '' };
    return { label: d.toLocaleString('sv-SE'), iso: d.toISOString() };
  }

  function formatArchiveOptionLabel(arch) {
    const ts = formatAuditTimestamp(arch?.createdAt);
    const shortTs = ts.label ? ts.label.slice(0, 16) : String(arch?.name || '');
    return `${shortTs} (${formatBytes(arch?.sizeBytes)})`;
  }

  // ---------- Click-1 Countdown ----------
  // The 200 ms ticker only runs while a Click-1 countdown is actually visible and ticking.
  function syncCountdownTimer() {
    const job = state.snapshot?.activeJob;
    const need = Boolean(job && job.state === 'AWAITING_CLICK1' && job.click1Shown && state.paneVisible);
    if (need && state.countdownTimer === null) {
      state.countdownTimer = setInterval(updateCountdown, 200);
    } else if (!need && state.countdownTimer !== null) {
      clearInterval(state.countdownTimer);
      state.countdownTimer = null;
    }
  }

  function updateCountdown() {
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

  // ---------- Header, Reminder & Config ----------
  function renderHeaderAndReminder(snap) {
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

  function renderConfig(snap) {
    const cfg = snap.config || { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };
    const cfgKey = `${cfg.click1TimeoutSeconds}:${cfg.reminderIntervalSeconds}`;
    if (cfgKey === state.lastConfigKey) return;
    state.lastConfigKey = cfgKey;
    els.inputClick1.value = String(cfg.click1TimeoutSeconds ?? 300);
    els.inputReminder.value = String(cfg.reminderIntervalSeconds ?? 300);
  }

  // ---------- Active Job ----------
  function renderActiveJob(snap, { skipOutput = false } = {}) {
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
      resetOutputDom();
      return;
    }

    els.emptyState.classList.add('hidden');
    els.activeCard.classList.remove('hidden');

    // Static part: rebuilt only when the active request changes.
    if (job.requestId !== state.lastActiveKey) {
      state.lastActiveKey = job.requestId;
      state.lastControlsKey = '';

      els.activeId.textContent = job.requestId;
      els.activeReason.textContent = job.reason || '(no reason)';

      const attr = job.attribution || {};
      const attrParts = [];
      if (attr.agentLabel) attrParts.push(attr.agentLabel);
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
        ].filter(Boolean).join(' · ');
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

    // Controls part: toggled only when state/click1/detached/busy change.
    const controlsKey = `${job.state}|${job.click1Shown ? 1 : 0}|${job.detached ? 1 : 0}|${state.actionBusy ? 1 : 0}`;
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
        : (isUac ? UAC_HINT_TEXT : '');
      els.uacHint.textContent = hintText;
      els.uacHint.classList.toggle('hidden', !hintText);
    }

    updateCountdown();
    if (!skipOutput) renderLiveOutput(job);
  }

  // ---------- Bounded Live Output ----------
  function resetOutputDom() {
    els.outputViewport.textContent = '';
    state.renderedBytes = 0;
    state.lastOutNode = null;
    state.outPlaceholder = null;
    state.lastOutputRequestId = '';
    state.lastRenderedChunkSeq = 0;
  }

  function appendOutPiece(vp, stream, text) {
    const bytes = utf8Encoder.encode(text).length;
    const last = state.lastOutNode;
    if (last && last._stream === stream && last._bytes + bytes <= OUT_NODE_MAX_BYTES) {
      last.firstChild.appendData(text);
      last._bytes += bytes;
    } else {
      const span = h('span', `out-chunk ${stream}`);
      span.appendChild(document.createTextNode(text));
      span._stream = stream;
      span._bytes = bytes;
      vp.appendChild(span);
      state.lastOutNode = span;
    }
    state.renderedBytes += bytes;
  }

  function appendOutText(vp, stream, text) {
    for (let i = 0; i < text.length; ) {
      let end = Math.min(text.length, i + OUT_NODE_MAX_CHARS);
      if (end < text.length) {
        const cc = text.charCodeAt(end - 1);
        if (cc >= 0xd800 && cc <= 0xdbff) end += 1;
      }
      appendOutPiece(vp, stream, text.slice(i, end));
      i = end;
    }
  }

  function trimOutputDom(vp, capBytes) {
    while (state.renderedBytes > capBytes && vp.firstChild && vp.firstChild !== state.lastOutNode) {
      const first = vp.firstChild;
      state.renderedBytes -= first._bytes || 0;
      vp.removeChild(first);
    }
  }

  function scheduleOutputScroll() {
    if (state.scrollQueued) return;
    state.scrollQueued = true;
    const raf = typeof requestAnimationFrame === 'function' ? requestAnimationFrame : (fn) => setTimeout(fn, 16);
    raf(() => {
      state.scrollQueued = false;
      if (state.followOutput) els.outputViewport.scrollTop = els.outputViewport.scrollHeight;
    });
  }

  function renderLiveOutput(job) {
    const vp = els.outputViewport;
    const out = job.output || { chunks: [], totalBytes: 0, truncated: false };
    const capBytes = Number(out.maxBytes) > 0 ? Number(out.maxBytes) : DEFAULT_OUTPUT_CAP_BYTES;
    const sizeText = `(${formatBytes(out.totalBytes)}${out.truncated ? `, ${formatBytes(capBytes)} cap` : ''})`;
    if (els.outputSizeBadge.textContent !== sizeText) els.outputSizeBadge.textContent = sizeText;

    if (state.lastOutputRequestId !== job.requestId || out.reset) {
      resetOutputDom();
      state.lastOutputRequestId = job.requestId;
    }

    const chunks = Array.isArray(out.chunks) ? out.chunks : [];
    if (chunks.length === 0) {
      if (!vp.firstChild) {
        state.outPlaceholder = h(
          'span',
          'out-empty',
          job.state === 'RUNNING' ? 'Waiting for output...' : 'Output will appear once elevated execution starts.'
        );
        vp.appendChild(state.outPlaceholder);
      }
      return;
    }

    if (state.outPlaceholder) {
      vp.textContent = '';
      state.outPlaceholder = null;
    }

    if (chunks[0].seq > state.lastRenderedChunkSeq + 1 && state.lastRenderedChunkSeq > 0) {
      resetOutputDom();
      state.lastOutputRequestId = job.requestId;
    }

    let appended = false;
    let pendingStream = '';
    let pendingText = '';
    for (const c of chunks) {
      if (c.seq <= state.lastRenderedChunkSeq) continue;
      const stream = c.stream === 'stderr' ? 'stderr' : 'stdout';
      if (pendingStream && pendingStream !== stream) {
        appendOutText(vp, pendingStream, pendingText);
        pendingText = '';
      }
      pendingStream = stream;
      pendingText += String(c.text ?? '');
      state.lastRenderedChunkSeq = c.seq;
      appended = true;
    }
    if (pendingText) appendOutText(vp, pendingStream, pendingText);
    trimOutputDom(vp, capBytes);

    if (appended && state.followOutput) scheduleOutputScroll();
  }

  // ---------- Pending Queue ----------
  function syncQueueBusy() {
    for (const row of els.queueList.children) {
      const btn = row._cancelBtn;
      if (btn) btn.disabled = state.actionBusy;
    }
  }

  function renderQueue(snap) {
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
      syncQueueBusy();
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
      btnCancel.addEventListener('click', () => runAction('cancel', item.requestId));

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

  // ---------- 2-Click Archive Execution ----------
  async function executeArchiveAudit() {
    archiveAuditCtrl.disarm();
    archiveAuditInFlight = true;
    els.btnArchiveAudit.disabled = true;
    try {
      const res = await apiPostJson('/api/action', { action: 'archive-audit' });
      const count = Number(res?.clearedCount || 0);
      if (count > 0 && res?.archiveName) {
        auditUiState.selectedArchive = res.archiveName;
        resetArchiveLoad();
      }
      if (res?.state) applySnapshot(res.state);
      else await refreshState();
      showToast(count > 0 ? `Archived ${count} audit entry(s)` : 'No completed audit entries to archive');
    } catch (err) {
      showToast(`Action "archive-audit" failed: ${err.message}`, true);
    } finally {
      archiveAuditInFlight = false;
      syncArchiveBtn();
    }
  }

  async function handleOpenArchives() {
    if (openArchivesBusy) return;
    openArchivesBusy = true;
    els.btnOpenArchives.disabled = true;
    try {
      await apiPostJson('/api/action', { action: 'open-audit-archives' });
    } catch (err) {
      showToast(`Failed to open archives folder: ${err.message}`, true);
    } finally {
      openArchivesBusy = false;
      els.btnOpenArchives.disabled = false;
    }
  }

  // ---------- Audit Entries & Keyed Reconciliation ----------
  function createAuditEntryElement(entry) {
    const reqId = String(entry?.requestId || '');
    const details = h('details', 'audit-item');
    if (reqId) details.dataset.requestId = reqId;

    const outcomeTone = entry.outcome === 'COMPLETED' && entry.exitCode === 0 ? 'completed' : 'failed';
    const tsInfo = formatAuditTimestamp(entry.finishedAt);
    const timeSpan = h('span', 'audit-time', tsInfo.label);
    if (tsInfo.iso) timeSpan.title = tsInfo.iso;

    const summary = h(
      'summary',
      'audit-summary',
      null,
      h(
        'div',
        'audit-top',
        null,
        h(
          'div',
          'audit-badges',
          null,
          h('span', `pill state-badge ${outcomeTone}`, `${entry.outcome} (${entry.exitCode})`),
          h('span', 'mono', reqId)
        ),
        timeSpan
      ),
      h('div', 'audit-reason', entry.reason || '(no reason)')
    );

    const body = h(
      'div',
      'audit-detail',
      null,
      h('div', 'queue-meta mono', `WorkDir: ${entry.workDir} | SHA-256: ${String(entry.manifestSha256 || '').slice(0, 16)}…`)
    );
    for (const [key, label] of [
      ['scriptPreview', 'Script Preview (<= 4 KB)'],
      ['outputTail', 'Output Tail (<= 4 KB)'],
    ]) {
      if (entry[key]) body.append(h('div', 'meta-label', label), h('pre', 'term audit-pre', entry[key]));
    }

    details.append(summary, body);
    return details;
  }

  function renderLiveAuditEntries(entries) {
    const keepIds = new Set();
    for (const entry of entries) {
      const id = String(entry?.requestId || '');
      if (id) keepIds.add(id);
    }
    for (const [id, node] of liveAuditNodes) {
      if (!keepIds.has(id)) {
        liveAuditNodes.delete(id);
        if (node.parentNode === els.auditList || els.auditList.children.includes?.(node)) {
          els.auditList.removeChild(node);
        }
      }
    }
    for (const entry of entries) {
      const id = String(entry?.requestId || '');
      let el = id ? liveAuditNodes.get(id) : null;
      if (!el) {
        el = createAuditEntryElement(entry);
        if (id) liveAuditNodes.set(id, el);
      }
      els.auditList.appendChild(el);
    }
  }

  // ---------- Archive State ----------
  function resetArchiveLoad() {
    auditUiState.loadedArchiveName = '';
    auditUiState.loadedArchiveEntries = [];
    auditUiState.failure = null;
  }

  function getArchiveMetaKey(archives, name) {
    if (!name || !Array.isArray(archives)) return '';
    const arch = archives.find((a) => a.name === name);
    return arch ? `${arch.name}:${arch.sizeBytes}:${arch.createdAt}` : '';
  }

  function updateArchiveStatusBanner() {
    if (auditUiState.failure) {
      els.archiveEmpty.classList.add('hidden');
      els.archiveStatus.classList.remove('hidden');
      els.archiveStatus.classList.add('error');
      els.archiveStatus.textContent = `Failed to load archive: ${auditUiState.failure.msg}`;
      return;
    }

    if (auditUiState.archives.length === 0) {
      els.archiveEmpty.classList.remove('hidden');
      els.archiveStatus.classList.add('hidden');
      els.archiveStatus.classList.remove('error');
      els.archiveStatus.textContent = '';
      els.archiveList.textContent = '';
      return;
    }

    els.archiveEmpty.classList.add('hidden');
    if (auditUiState.loadingEntries) {
      els.archiveStatus.classList.remove('hidden', 'error');
      els.archiveStatus.textContent = 'Loading archive...';
      return;
    }
    if (auditUiState.loadedArchiveName === auditUiState.selectedArchive && auditUiState.loadedArchiveEntries.length === 0) {
      els.archiveStatus.classList.remove('hidden', 'error');
      els.archiveStatus.textContent = 'Archive contains no entries.';
      return;
    }
    els.archiveStatus.classList.add('hidden');
    els.archiveStatus.classList.remove('error');
    els.archiveStatus.textContent = '';
  }

  function renderArchiveSelect() {
    const archives = auditUiState.archives;
    els.archiveCountBadge.textContent = String(archives.length);

    if (archives.length === 0) {
      auditUiState.selectedArchive = '';
      resetArchiveLoad();
      auditUiState.lastArchivesKey = '__empty__';
      els.archiveSelect.textContent = '';
      const opt = h('option', '', 'No archives');
      opt.value = '';
      opt.disabled = true;
      opt.selected = true;
      els.archiveSelect.appendChild(opt);
      els.archiveSelect.value = '';
      els.archiveSelect.disabled = true;
      updateArchiveStatusBanner();
      return;
    }

    if (!auditUiState.selectedArchive || !archives.some((a) => a.name === auditUiState.selectedArchive)) {
      auditUiState.selectedArchive = archives[0].name;
    }

    const key = archives.map((a) => `${a.name}:${a.sizeBytes}:${a.createdAt}`).join('|');
    if (key !== auditUiState.lastArchivesKey) {
      auditUiState.lastArchivesKey = key;
      els.archiveSelect.textContent = '';
      for (const arch of archives) {
        const opt = h('option', '', formatArchiveOptionLabel(arch));
        opt.value = arch.name;
        opt.selected = arch.name === auditUiState.selectedArchive;
        els.archiveSelect.appendChild(opt);
      }
      els.archiveSelect.disabled = false;
      els.archiveSelect.value = auditUiState.selectedArchive;
    } else {
      els.archiveSelect.disabled = false;
      if (els.archiveSelect.value !== auditUiState.selectedArchive) {
        els.archiveSelect.value = auditUiState.selectedArchive;
      }
    }

    updateArchiveStatusBanner();
  }

  async function loadArchiveEntries(name) {
    if (!name) {
      auditUiState.loadGen++;
      auditUiState.loadingEntries = false;
      resetArchiveLoad();
      els.archiveList.textContent = '';
      updateArchiveStatusBanner();
      return;
    }
    const gen = ++auditUiState.loadGen;
    auditUiState.loadingEntries = true;
    auditUiState.failure = null;
    els.archiveList.textContent = '';
    updateArchiveStatusBanner();

    try {
      const res = await apiPostJson('/api/action', { action: 'read-audit-archive', name });
      if (gen !== auditUiState.loadGen || auditUiState.selectedArchive !== name) return;
      const entries = Array.isArray(res?.entries) ? res.entries : [];
      auditUiState.loadedArchiveName = name;
      auditUiState.loadedArchiveEntries = entries;
      auditUiState.failure = null;
      els.archiveList.textContent = '';
      els.archiveList.append(...entries.map(createAuditEntryElement));
    } catch (err) {
      if (gen !== auditUiState.loadGen || auditUiState.selectedArchive !== name) return;
      resetArchiveLoad();
      auditUiState.failure = {
        name,
        key: getArchiveMetaKey(auditUiState.archives, name),
        msg: err?.message || 'Unknown error',
      };
      els.archiveList.textContent = '';
    } finally {
      if (gen === auditUiState.loadGen) {
        auditUiState.loadingEntries = false;
        updateArchiveStatusBanner();
      }
    }
  }

  function reconcileArchives(list, { allowLoad = false } = {}) {
    const nextArchives = Array.isArray(list) ? list : [];
    const prevSelected = auditUiState.selectedArchive;
    const nextSelected = (prevSelected && nextArchives.some((a) => a.name === prevSelected))
      ? prevSelected
      : (nextArchives[0]?.name || '');

    if (auditUiState.failure) {
      const selectionChanged = nextSelected !== prevSelected;
      const metaChanged = auditUiState.failure.name === nextSelected
        && getArchiveMetaKey(nextArchives, nextSelected) !== auditUiState.failure.key;
      if ((selectionChanged && !auditUiState.loadingEntries) || metaChanged) {
        auditUiState.failure = null;
      }
    }

    auditUiState.archives = nextArchives;
    renderArchiveSelect();

    const target = auditUiState.selectedArchive;
    const failedForTarget = Boolean(target && auditUiState.failure?.name === target);
    if (
      allowLoad &&
      auditUiState.activeTab === 'archived' &&
      target &&
      auditUiState.loadedArchiveName !== target &&
      !auditUiState.loadingEntries &&
      !failedForTarget
    ) {
      loadArchiveEntries(target);
    }
  }

  function setAuditTab(tab) {
    const prevTab = auditUiState.activeTab;
    const nextTab = tab === 'archived' ? 'archived' : 'live';
    if (nextTab !== 'live') archiveAuditCtrl.disarm();
    auditUiState.activeTab = nextTab;

    for (const [key, tabEl, panelEl] of [
      ['live', els.tabAuditLive, els.panelAuditLive],
      ['archived', els.tabAuditArchived, els.panelAuditArchived],
    ]) {
      const active = nextTab === key;
      tabEl.classList.toggle('active', active);
      tabEl.setAttribute('aria-selected', String(active));
      panelEl.classList.toggle('hidden', !active);
    }

    if (nextTab === 'archived') {
      if (prevTab !== 'archived' && !auditUiState.loadingEntries) {
        auditUiState.failure = null;
      }
      reconcileArchives(auditUiState.archives, { allowLoad: true });
    }
  }

  function renderAudit(snap) {
    const audit = Array.isArray(snap.audit) ? snap.audit : [];
    els.auditCountBadge.textContent = String(audit.length);
    syncArchiveBtn();

    if (audit.length === 0) {
      els.auditEmpty.classList.remove('hidden');
      els.auditList.textContent = '';
      liveAuditNodes.clear();
      state.lastAuditKey = '';
      return;
    }
    els.auditEmpty.classList.add('hidden');

    const key = audit.map((a) => `${a.requestId}:${a.finishedAt}`).join('|');
    if (key === state.lastAuditKey) return;
    state.lastAuditKey = key;

    renderLiveAuditEntries(audit);
  }

  // ---------- Snapshot & Poll Loop ----------
  function applySnapshot(snap) {
    if (!snap || typeof snap !== 'object') return;
    const prev = state.snapshot;
    // Delta snapshots omit unchanged heavy parts: re-attach them from the client cache.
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

    renderHeaderAndReminder(snap);
    renderConfig(snap);
    renderActiveJob(snap);
    renderQueue(snap);
    renderAudit(snap);
    if (archivesIncluded) reconcileArchives(snap.auditArchives, { allowLoad: true });
    syncCountdownTimer();
  }

  async function runAction(action, requestId = '', extra = {}) {
    if (state.actionBusy) return;
    state.actionBusy = true;
    if (state.snapshot) renderActiveJob(state.snapshot, { skipOutput: true });
    syncQueueBusy();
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
      showToast(`Action "${action}" failed: ${err.message}`, true);
    } finally {
      state.actionBusy = false;
      if (state.snapshot) renderActiveJob(state.snapshot, { skipOutput: true });
      syncQueueBusy();
    }
  }

  async function refreshState(signal = undefined, gen = state.pollGen) {
    try {
      const snap = await apiPostJson('/api/state', {}, signal);
      if (signal?.aborted || gen !== state.pollGen) return;
      applySnapshot(snap);
    } catch (err) {
      if (signal?.aborted || err?.name === 'AbortError' || gen !== state.pollGen) return;
      showToast(`Failed to load state: ${err.message}`, true);
    }
  }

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
        const res = await apiPostJson('/api/stream', {
          sinceSeq: state.seq,
          waitMs: 12000,
          outputCursor: { requestId: state.lastOutputRequestId, chunkSeq: state.lastRenderedChunkSeq },
          haveScriptFor: state.scriptFor,
          auditSeq: state.auditSeq,
        }, ac.signal);
        if (gen !== state.pollGen) break;
        pollFailures = 0;
        if (res?.state) applySnapshot(res.state);
      } catch {
        if (ac.signal.aborted || !state.paneVisible || gen !== state.pollGen) break;
        pollFailures += 1;
        if (pollFailures === POLL_FAILURE_TOAST_AT) {
          showToast('Connection to broker interrupted; retrying...', true);
        }
        const delayMs = Math.min(POLL_BACKOFF_BASE_MS * (2 ** (pollFailures - 1)), POLL_BACKOFF_MAX_MS);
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
      showToast('Timeouts must be whole integers between 0 and 86400 (0 = disabled/no timeout)', true);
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
  els.btnOpenArchives.addEventListener('click', handleOpenArchives);
  els.tabAuditLive.addEventListener('click', () => setAuditTab('live'));
  els.tabAuditArchived.addEventListener('click', () => setAuditTab('archived'));

  els.archiveSelect.addEventListener('change', (e) => {
    const nextName = String(e?.target?.value ?? els.archiveSelect.value ?? '');
    auditUiState.selectedArchive = nextName;
    resetArchiveLoad();
    loadArchiveEntries(nextName);
  });

  els.btnArchiveAudit.addEventListener('click', () => {
    if (archiveAuditInFlight) return;
    if (!archiveAuditCtrl.armed && auditCount() === 0) return;
    archiveAuditCtrl.handleClick('audit', executeArchiveAudit);
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') disarmAllTwoClick();
  });

  async function copyWithToast(value, label) {
    if (value === undefined || value === null) return;
    try {
      await navigator.clipboard.writeText(value);
      showToast(`Copied ${label}`);
    } catch {
      showToast('Clipboard write unavailable', true);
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
    syncCountdownTimer();
    if (!visible) {
      disarmAllTwoClick();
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
    disarmAllTwoClick();
    cancelPoll();
  });
  window.addEventListener('blur', disarmAllTwoClick);

  if (state.paneVisible) startPollLoop();
})();
