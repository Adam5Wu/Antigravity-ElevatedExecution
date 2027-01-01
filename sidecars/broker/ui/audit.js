import { h, formatAuditTimestamp, formatArchiveOptionLabel } from './dom.js';

export function createAuditController({ state, els, apiPostJson, toast, applySnapshot, refreshState, archiveAuditCtrl }) {
  let archiveAuditInFlight = false;
  let openArchivesBusy = false;
  const liveAuditNodes = new Map();
  const auditUiState = {
    activeTab: 'live',
    archives: [],
    lastArchivesKey: '',
    selectedArchive: '',
    loadedArchiveName: '',
    loadedArchiveEntries: [],
    failure: null,
    loadingEntries: false,
    loadGen: 0,
  };

  const auditCount = () => state.snapshot?.audit?.length ?? 0;

  function syncArchiveBtn() {
    if (!archiveAuditCtrl.armed && !archiveAuditInFlight) {
      els.btnArchiveAudit.disabled = auditCount() === 0;
    }
  }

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
    const nextSelected =
      prevSelected && nextArchives.some((a) => a.name === prevSelected)
        ? prevSelected
        : nextArchives[0]?.name || '';

    if (auditUiState.failure) {
      const selectionChanged = nextSelected !== prevSelected;
      const metaChanged =
        auditUiState.failure.name === nextSelected &&
        getArchiveMetaKey(nextArchives, nextSelected) !== auditUiState.failure.key;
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
      toast.show(count > 0 ? `Archived ${count} audit entry(s)` : 'No completed audit entries to archive', { isError: false });
    } catch (err) {
      toast.show(`Action "archive-audit" failed: ${err.message}`, { isError: true });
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
      toast.show(`Failed to open archives folder: ${err.message}`, { isError: true });
    } finally {
      openArchivesBusy = false;
      els.btnOpenArchives.disabled = false;
    }
  }

  function handleArchiveSelectChange(nextName) {
    auditUiState.selectedArchive = nextName;
    resetArchiveLoad();
    loadArchiveEntries(nextName);
  }

  function handleArchiveClick() {
    if (archiveAuditInFlight) return;
    if (!archiveAuditCtrl.armed && auditCount() === 0) return;
    archiveAuditCtrl.handleClick('audit', executeArchiveAudit);
  }

  return {
    syncArchiveBtn,
    renderAudit,
    reconcileArchives,
    setAuditTab,
    handleOpenArchives,
    handleArchiveSelectChange,
    handleArchiveClick,
  };
}
