export const $ = (id) => document.getElementById(id);

export const h = (tag, cls, text, ...kids) => {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text != null) el.textContent = String(text);
  if (kids.length) el.append(...kids);
  return el;
};

export function collectElements() {
  return {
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
}

export const formatShaGroups = (sha) => String(sha || '').trim().match(/.{1,4}/g)?.join(' ') || '';

export const mmss = (sec) => `${String(Math.floor(sec / 60)).padStart(2, '0')}:${String(sec % 60).padStart(2, '0')}`;

export function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatAuditTimestamp(iso) {
  if (!iso) return { label: '', iso: '' };
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return { label: String(iso), iso: '' };
  return { label: d.toLocaleString('sv-SE'), iso: d.toISOString() };
}

export function formatArchiveOptionLabel(arch) {
  const ts = formatAuditTimestamp(arch?.createdAt);
  const shortTs = ts.label ? ts.label.slice(0, 16) : String(arch?.name || '');
  return `${shortTs} (${formatBytes(arch?.sizeBytes)})`;
}
