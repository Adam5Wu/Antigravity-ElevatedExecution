/**
 * Area 5 (Modular Side Pane UI, TwoClickArmController, Incremental /api/stream, and Output DOM).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  parseSuiteArgs,
  createSuiteRunner,
  createWithBroker,
  createAppSandbox,
  createFakeHelperTransport,
} from './lib/brokerTestHarness.mjs';

const opts = parseSuiteArgs(process.argv.slice(2));
const { runCase, runAndFinish } = createSuiteRunner('Test-BrokerUi.mjs');
const { withBroker } = await createWithBroker(opts.repoRoot);
const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));

runCase('A5-REPO-03', 'Live app.js + ui/*.js UTC deadline countdown math, paused pre-click1_shown state, and <= 250 ms cadence', async () => {
  const sb = createAppSandbox(opts.repoRoot, {
    initialSnap: { seq: 1, activeJob: null, queue: [], config: { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 }, audit: [] },
  });
  try {
    await sb.start();
    assert.equal(sb.activeIntervals().length, 0, 'countdown interval must not run while idle');
    const cdText = sb.getEl('countdown-text');
    const cdBar = sb.getEl('countdown-bar');

    await sb.pushSnap({
      seq: 2,
      activeJob: {
        requestId: 'r-ui-1',
        state: 'AWAITING_CLICK1',
        click1Shown: false,
        click1TimeoutSeconds: 120,
        click1DeadlineAt: null,
        reason: 'test',
        mode: 'ScriptText',
        encoding: 'auto',
        workDir: 'C:\\Windows',
        manifestSha256: 'ab'.repeat(32),
        script: '1',
      },
      queue: [],
      config: { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 },
      audit: [],
    });
    assert.equal(cdText.textContent, 'Auto-cancels in 02:00');
    assert.equal(cdBar.style.width, '100%');

    const t0 = sb.getFakeNow();
    await sb.pushSnap({
      seq: 3,
      activeJob: {
        requestId: 'r-ui-1',
        state: 'AWAITING_CLICK1',
        click1Shown: true,
        click1TimeoutSeconds: 120,
        click1DeadlineAt: t0 + 120000,
        reason: 'test',
        mode: 'ScriptText',
        encoding: 'auto',
        workDir: 'C:\\Windows',
        manifestSha256: 'ab'.repeat(32),
        script: '1',
      },
      queue: [],
      config: { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 },
      audit: [],
    });
    assert.equal(sb.activeIntervals().length, 1, 'countdown interval must run once Click-1 is shown');
    const iv = sb.activeIntervals()[0];
    assert.ok(iv.ms <= 250, `Expected countdown interval <= 250 ms, got ${iv.ms}`);
    sb.setFakeNow(t0 + 1500);
    iv.fn();
    assert.equal(cdText.textContent, 'Auto-cancels in 01:59');
    assert.equal(cdBar.style.width, '98.8%');
    sb.setFakeNow(t0 + 119001);
    iv.fn();
    assert.equal(cdText.textContent, 'Auto-cancels in 00:01');
    sb.setFakeNow(t0 + 120000);
    iv.fn();
    assert.equal(cdText.textContent, 'Auto-cancels in 00:00');
    assert.equal(cdBar.style.width, '0.0%');

    await sb.pushSnap({
      seq: 4,
      activeJob: {
        requestId: 'r-ui-2',
        state: 'AWAITING_CLICK1',
        click1Shown: true,
        click1TimeoutSeconds: 0,
        click1DeadlineAt: null,
        reason: 'no-timeout',
        mode: 'ScriptText',
        encoding: 'auto',
        workDir: 'C:\\Windows',
        manifestSha256: 'cd'.repeat(32),
        script: '2',
      },
      queue: [],
      config: { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 },
      audit: [],
    });
    assert.equal(cdText.textContent, 'No timeout (manual decision required)');
    assert.equal(cdBar.style.width, '100%');
    return `Verified modular app.js + ui/*.js UTC countdown math and ${iv.ms} ms cadence`;
  } finally {
    sb.closeLoop();
  }
});

runCase('A5-REPO-07', 'Live app.js Live|Archived tabs, shared renderer, 2-click 1.5s Archive + 250ms guard, SSE isolation, P2a/P2b races & revert triggers', async () => {
  const sampleAudit = [
    { requestId: 'req-a1', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:02:03.000Z', reason: 'sample audit', workDir: 'C:\\Windows', manifestSha256: 'ab'.repeat(32) },
  ];
  const sampleAudit2 = [
    { requestId: 'req-a2', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:05:00.000Z', reason: 'second audit', workDir: 'C:\\Windows', manifestSha256: 'cd'.repeat(32) },
    ...sampleAudit,
  ];
  let mockArchives = [
    { name: 'audit-2026-11-24T02-00-00-000Z-aaaa.jsonl.gz', sizeBytes: 2048, createdAt: '2026-11-24T02:00:00.000Z' },
    { name: 'audit-2026-11-23T12-30-00-000Z-bbbb.jsonl.gz', sizeBytes: 1024, createdAt: '2026-11-23T12:30:00.000Z' },
  ];
  const mockArchiveEntries = {
    'audit-2026-11-24T02-00-00-000Z-aaaa.jsonl.gz': [
      { requestId: 'req-arch-new', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:50:00.000Z', reason: 'newer', workDir: 'C:\\Windows', manifestSha256: 'ef'.repeat(32) },
    ],
    'audit-2026-11-23T12-30-00-000Z-bbbb.jsonl.gz': [
      { requestId: 'req-arch-old', outcome: 'DENIED_CLICK1', exitCode: 1223, finishedAt: '2026-11-23T12:15:00.000Z', reason: 'older', workDir: 'C:\\Temp', manifestSha256: '12'.repeat(32) },
    ],
  };
  let failReadName = '';
  let holdReadName = '';
  const pendingReadResolvers = new Map();
  const cfg = { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };

  const sb = createAppSandbox(opts.repoRoot, {
    fake1500Timer: true,
    initialSnap: { seq: 1, activeJob: null, queue: [], config: cfg, audit: sampleAudit, auditArchiveCount: mockArchives.length, auditArchives: mockArchives },
    onAction: async (payload) => {
      if (payload.action === 'archive-audit') {
        const newArch = 'audit-2026-11-24T03-00-00-000Z-cccc.jsonl.gz';
        mockArchives = [{ name: newArch, sizeBytes: 1536, createdAt: '2026-11-24T03:00:00.000Z' }, ...mockArchives];
        mockArchiveEntries[newArch] = [...sampleAudit];
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            clearedCount: 1,
            archiveName: newArch,
            state: { seq: 10, activeJob: null, queue: [], config: cfg, audit: [], auditArchiveCount: mockArchives.length, auditArchives: mockArchives },
          }),
        };
      }
      if (payload.action === 'read-audit-archive') {
        if (holdReadName && payload.name === holdReadName) {
          await new Promise((r) => {
            if (!pendingReadResolvers.has(payload.name)) pendingReadResolvers.set(payload.name, []);
            pendingReadResolvers.get(payload.name).push(r);
          });
        }
        if (failReadName && payload.name === failReadName) return { ok: false, status: 422, json: async () => ({ ok: false, error: 'Corrupt DEFLATE stream' }) };
        return { ok: true, status: 200, json: async () => ({ ok: true, name: payload.name, sizeBytes: 1024, entries: mockArchiveEntries[payload.name] || [] }) };
      }
      if (payload.action === 'open-audit-archives') return { ok: true, status: 200, json: async () => ({ ok: true, archiveDir: 'C:\\tmp\\archives' }) };
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });

  sb.getEl('btn-archive-audit-label').textContent = 'Archive';
  sb.getEl('audit-panel-archived').classList.add('hidden');
  sb.getEl('tab-audit-live').classList.add('active');

  try {
    await sb.start();
    const btnClear = sb.getEl('btn-archive-audit');
    const lblClear = sb.getEl('btn-archive-audit-label');
    const btnArchives = sb.getEl('btn-open-archives');
    const tabLive = sb.getEl('tab-audit-live');
    const tabArchived = sb.getEl('tab-audit-archived');
    const panelLive = sb.getEl('audit-panel-live');
    const panelArchived = sb.getEl('audit-panel-archived');
    const archiveSelect = sb.getEl('archive-select');
    const archiveList = sb.getEl('archive-list');
    const archiveEmpty = sb.getEl('archive-empty');
    const archiveStatus = sb.getEl('archive-status');
    const archiveBadge = sb.getEl('archive-count-badge');
    const auditList = sb.getEl('audit-list');

    assert.equal(archiveBadge.textContent, '2');
    assert.equal(auditList.children.length, 1);
    const liveDetails = auditList.children[0];
    assert.match(liveDetails.children[0].children[0].children[1].textContent, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
    liveDetails.open = true;
    await sb.pushSnap({ seq: 2, activeJob: null, queue: [], config: cfg, audit: sampleAudit2, auditArchives: mockArchives });
    assert.equal(auditList.children[1], liveDetails, 'keyed reconciliation must reuse existing <details> node');
    assert.equal(auditList.children[1].open, true, 'keyed reconciliation must preserve expanded <details> natively');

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
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sb.actionCalls[0].action, 'archive-audit');
    assert.equal(btnClear.disabled, true);
    assert.equal(archiveBadge.textContent, '3');

    tabArchived.dispatch('click');
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(sb.actionCalls.filter((c) => c.action === 'list-audit-archives').length, 0, 'tab switch must use snapshot archive list');
    assert.equal(panelLive.classList.contains('hidden'), true);
    assert.equal(panelArchived.classList.contains('hidden'), false);
    assert.equal(archiveList.children[0].dataset.requestId, 'req-a1');

    archiveSelect.value = 'audit-2026-11-23T12-30-00-000Z-bbbb.jsonl.gz';
    archiveSelect.dispatch('change');
    await new Promise((r) => setTimeout(r, 25));
    archiveList.children[0].open = true;
    archiveList.children[0].dispatch('toggle');
    const extraArch = [{ name: 'audit-2026-11-24T04-00-00-000Z-dddd.jsonl.gz', sizeBytes: 512, createdAt: '2026-11-24T04:00:00.000Z' }, ...mockArchives];
    await sb.pushSnap({ seq: 11, activeJob: null, queue: [], config: cfg, audit: sampleAudit, auditArchiveCount: extraArch.length, auditArchives: extraArch });
    assert.equal(tabArchived.classList.contains('active'), true);
    assert.equal(archiveSelect.value, 'audit-2026-11-23T12-30-00-000Z-bbbb.jsonl.gz');
    assert.equal(archiveList.children[0].open, true);

    const callsBeforeOpen = sb.actionCalls.length;
    btnArchives.dispatch('click');
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(sb.actionCalls[callsBeforeOpen].action, 'open-audit-archives');

    mockArchives = [];
    await sb.pushSnap({ seq: 12, activeJob: null, queue: [], config: cfg, audit: sampleAudit, auditArchiveCount: 0, auditArchives: [] });
    assert.equal(archiveSelect.disabled, true);
    assert.equal(archiveEmpty.classList.contains('hidden'), false);

    tabLive.dispatch('click');
    btnClear.dispatch('click');
    tabArchived.dispatch('click');
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(btnClear.classList.contains('armed'), false);
    tabLive.dispatch('click');

    const callsBeforeRevert = sb.actionCalls.length;
    btnClear.dispatch('click');
    const expEntry = Array.from(sb.pendingTimeouts.entries()).find(([, v]) => v.ms === 1500);
    sb.pendingTimeouts.delete(expEntry[0]);
    expEntry[1].fn();
    assert.equal(btnClear.classList.contains('armed'), false);

    btnClear.dispatch('click');
    sb.sandbox.document.dispatch('keydown', { key: 'Escape' });
    assert.equal(btnClear.classList.contains('armed'), false);
    btnClear.dispatch('click');
    sb.sandbox.document.visibilityState = 'hidden';
    sb.sandbox.document.dispatch('visibilitychange');
    assert.equal(btnClear.classList.contains('armed'), false);
    sb.sandbox.document.visibilityState = 'visible';
    sb.sandbox.document.dispatch('visibilitychange');
    await sb.waitStreamReady();
    btnClear.dispatch('click');
    sb.sandbox.window.dispatch('blur');
    assert.equal(btnClear.classList.contains('armed'), false);
    btnClear.dispatch('click');
    sb.sandbox.window.dispatch('pagehide');
    assert.equal(btnClear.classList.contains('armed'), false);
    btnClear.dispatch('click');
    sb.docEl.clientWidth = 0;
    sb.docEl.clientHeight = 0;
    sb.triggerResize();
    assert.equal(btnClear.classList.contains('armed'), false);
    assert.equal(sb.actionCalls.length, callsBeforeRevert);

    sb.docEl.clientWidth = 400;
    sb.docEl.clientHeight = 600;
    sb.triggerResize();
    await sb.waitStreamReady();
    const archA = 'audit-2026-11-24T02-00-00-000Z-aaaa.jsonl.gz';
    const archB = 'audit-2026-11-23T12-30-00-000Z-bbbb.jsonl.gz';
    mockArchives = [
      { name: archA, sizeBytes: 2048, createdAt: '2026-11-24T02:00:00.000Z' },
      { name: archB, sizeBytes: 1024, createdAt: '2026-11-23T12:30:00.000Z' },
    ];
    await sb.pushSnap({ seq: 20, activeJob: null, queue: [], config: cfg, audit: sampleAudit, auditArchiveCount: 2, auditArchives: mockArchives });

    holdReadName = archA;
    tabArchived.dispatch('click');
    for (let i = 0; i < 40 && !pendingReadResolvers.get(archA)?.length; i++) await new Promise((r) => setTimeout(r, 10));
    assert.equal(archiveStatus.textContent, 'Loading archive...');
    archiveSelect.value = archB;
    archiveSelect.dispatch('change');
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(archiveStatus.classList.contains('hidden'), true, 'P2a: fast B must clear loading status immediately');
    holdReadName = '';
    while (pendingReadResolvers.get(archA)?.length) pendingReadResolvers.get(archA).shift()();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(archiveSelect.value, archB);

    failReadName = archA;
    archiveSelect.value = archA;
    archiveSelect.dispatch('change');
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(archiveStatus.classList.contains('error'), true);
    const readsAtFail = sb.actionCalls.filter((c) => c.action === 'read-audit-archive').length;
    await sb.pushSnap({ seq: 21, activeJob: null, queue: [], config: cfg, audit: sampleAudit, auditArchiveCount: 2, auditArchives: mockArchives });
    assert.equal(sb.actionCalls.filter((c) => c.action === 'read-audit-archive').length, readsAtFail, 'P2b: SSE must not re-fetch');
    assert.equal(archiveStatus.classList.contains('error'), true);
    failReadName = '';

    const xss = '<img src=x onerror=alert(1)>';
    const xssAudit = [
      { requestId: 'req-xss', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:06:00.000Z', reason: xss, workDir: 'C:\\Windows', manifestSha256: 'aa'.repeat(32), scriptPreview: xss, outputTail: xss },
    ];
    tabLive.dispatch('click');
    await sb.pushSnap({
      seq: 27,
      activeJob: { requestId: 'req-xss-act', state: 'AWAITING_CLICK1', click1Shown: true, reason: xss, mode: 'ScriptText', encoding: 'auto', workDir: 'C:\\Windows', manifestSha256: 'aa'.repeat(32), script: xss, args: [xss] },
      queue: [{ requestId: 'req-q1', reason: xss, workDir: 'C:\\Windows', manifestSha256: 'bb'.repeat(32) }],
      config: cfg,
      audit: xssAudit,
      auditArchives: mockArchives,
    });
    assert.equal(sb.getEl('active-reason').textContent, xss);
    assert.equal(sb.getEl('active-script').textContent, xss);
    assert.equal(sb.getEl('active-args').children[0].textContent, xss);
    assert.equal(auditList.children[0].children[0].children[1].textContent, xss);
    assert.equal(sb.getEl('btn-approve').classList.contains('hidden'), false);
    assert.equal(sb.getEl('btn-kill').classList.contains('hidden'), true);

    const fakePreset = sb.makeEl('', 'button');
    fakePreset.dataset.target = 'input-click1-timeout';
    fakePreset.dataset.val = '600';
    sb.getEl('settings-drawer').dispatch('click', { target: fakePreset });
    assert.equal(sb.getEl('input-click1-timeout').value, '600');
    return 'Verified modular app.js Live|Archived tabs, keyed reconciliation, TwoClickArmController Archive, P2a/P2b races, XSS safety, and delegated events';
  } finally {
    sb.closeLoop();
  }
});

runCase('A5-INC-01', 'Incremental /api/stream: cursor deltas, reset on eviction/new request, script+audit omission, coalesced wakeups, payload size', async () => {
  const bigScript = '# ' + 'S'.repeat(1024 * 1024 - 64) + '\nWrite-Output 1';
  const burst = { protocolVersion: 2, mode: 'ScriptText', reason: 'CHATTY burst', script: bigScript, args: [], workDir: 'C:\\Windows', encoding: 'auto' };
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

    const sse2 = await openSse({ ...burst, reason: 'queued job', script: 'Write-Output 2' });
    const stQ = await waitFor((s) => s.queue.length === 1);
    assert.equal('script' in stQ.queue[0], false);
    assert.equal(stQ.queue[0].scriptBytes, Buffer.byteLength('Write-Output 2', 'utf8'));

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

    const stream = (body) =>
      postUi('/api/stream', { sinceSeq: 0, waitMs: 0, ...body }).then((r) => {
        assert.equal(r.status, 200);
        return r.json.state;
      });
    const cur = (chunkSeq, requestId = rid) => ({ outputCursor: { requestId, chunkSeq }, haveScriptFor: rid, auditSeq: st1.auditSeq });

    const dA = await stream(cur(339));
    assert.deepEqual(
      dA.activeJob.output.chunks.map((c) => c.seq),
      [340, 341]
    );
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

    sse1.abort();
    sse2.abort();
    return `Verified deltas/resets/omissions; seq advanced ${seqDelta} for 341 events; full snapshot ${fullBytes} B vs delta ${deltaBytes} B`;
  });
});

runCase('A5-INC-03', 'Bounded Live Output DOM: node merging, Unicode byte-cap trimming, reset, rAF-batched scroll, cursor payloads, delta caching', async () => {
  const cfg = { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };
  const sb = createAppSandbox(opts.repoRoot, { initialSnap: { seq: 1, activeJob: null, queue: [], config: cfg, audit: [] } });
  const job = (extra = {}, outOverride = {}) => ({
    requestId: 'r-out',
    state: 'RUNNING',
    click1Shown: true,
    reason: 'out test',
    mode: 'ScriptText',
    encoding: 'auto',
    workDir: 'C:\\Windows',
    manifestSha256: 'ab'.repeat(32),
    scriptBytes: 5,
    output: { totalBytes: 0, maxBytes: 100, truncated: false, reset: false, chunks: [], ...outOverride },
    ...extra,
  });
  try {
    await sb.start();
    const vp = sb.getEl('output-viewport');
    await sb.pushSnap({
      seq: 2,
      activeJob: job({ script: 'a=1;\n' }, { reset: true, totalBytes: 3, chunks: [{ seq: 1, stream: 'stdout', text: 'a' }, { seq: 2, stream: 'stdout', text: 'b' }, { seq: 3, stream: 'stderr', text: 'e' }] }),
      queue: [],
      config: cfg,
      audit: [],
      auditSeq: 4,
    });
    assert.equal(vp.children.length, 2);
    assert.equal(vp.children[0].firstChild.data, 'ab');
    assert.equal(vp.children[0].className, 'out-chunk stdout');
    assert.equal(vp.children[1].className, 'out-chunk stderr');
    assert.equal(sb.getEl('active-script').textContent, 'a=1;\n');
    assert.equal(sb.getEl('script-size-badge').textContent, '(5 B)');

    await sb.waitStreamReady();
    assert.deepEqual(sb.streamBodies.at(-1).outputCursor, { requestId: 'r-out', chunkSeq: 3 });
    assert.equal(sb.streamBodies.at(-1).haveScriptFor, 'r-out');
    assert.equal(sb.streamBodies.at(-1).auditSeq, 4);
    assert.equal(sb.streamBodies.at(-1).sinceSeq, 2);

    const killBtn = sb.getEl('btn-kill');
    assert.equal(killBtn.classList.contains('hidden'), false, 'Kill button visible');
    await sb.pushSnap({ seq: 3, activeJob: job({}, { totalBytes: 4, chunks: [{ seq: 4, stream: 'stderr', text: '!' }] }), queue: [], config: cfg, auditSeq: 4 });
    assert.equal(sb.getEl('btn-kill'), killBtn, 'controls must not be rebuilt for output-only deltas');
    assert.equal(killBtn.classList.contains('hidden'), false, 'Kill button stays visible across delta');
    assert.equal(sb.getEl('active-script').textContent, 'a=1;\n', 'script cached across delta');
    assert.equal(vp.children.length, 2);
    assert.equal(vp.children[1].firstChild.data, 'e!');

    sb.flushRaf();
    vp.scrollHeight = 777;
    vp.scrollTop = 0;
    await sb.pushSnap({ seq: 4, activeJob: job({}, { totalBytes: 5, chunks: [{ seq: 5, stream: 'stdout', text: 'x' }] }), queue: [], config: cfg, auditSeq: 4 });
    await sb.pushSnap({ seq: 5, activeJob: job({}, { totalBytes: 6, chunks: [{ seq: 6, stream: 'stdout', text: 'y' }] }), queue: [], config: cfg, auditSeq: 4 });
    assert.equal(sb.rafQueue.length, 1, 'auto-scroll must be coalesced into one rAF');
    assert.equal(vp.scrollTop, 0);
    sb.flushRaf();
    assert.equal(vp.scrollTop, 777);

    await sb.pushSnap({
      seq: 6,
      activeJob: job(
        {},
        {
          totalBytes: 100,
          chunks: [
            { seq: 7, stream: 'stderr', text: 'p'.repeat(40) },
            { seq: 8, stream: 'stdout', text: '状'.repeat(10) },
            { seq: 9, stream: 'stderr', text: 'q'.repeat(40) },
          ],
        }
      ),
      queue: [],
      config: cfg,
      auditSeq: 4,
    });
    const texts = vp.children.map((c) => c.firstChild.data);
    const bytes = texts.reduce((n, t) => n + Buffer.byteLength(t, 'utf8'), 0);
    assert.ok(bytes <= 100, `rendered ${bytes} B must be within the 100 B cap`);
    assert.equal(texts.at(-1), 'q'.repeat(40), 'newest node kept');
    assert.ok(!texts.includes('ab'), 'oldest nodes trimmed first');

    await sb.pushSnap({ seq: 7, activeJob: job({}, { reset: true, totalBytes: 2, chunks: [{ seq: 50, stream: 'stdout', text: 'Z' }] }), queue: [], config: cfg, auditSeq: 4 });
    assert.equal(vp.children.length, 1);
    assert.equal(vp.children[0].firstChild.data, 'Z');
    await sb.waitStreamReady();
    assert.deepEqual(sb.streamBodies.at(-1).outputCursor, { requestId: 'r-out', chunkSeq: 50 });

    await sb.pushSnap({ seq: 8, activeJob: job({}, { reset: true, maxBytes: 1000000, totalBytes: 50000, chunks: [{ seq: 60, stream: 'stdout', text: 'L'.repeat(50000) }] }), queue: [], config: cfg, auditSeq: 4 });
    assert.ok(vp.children.length >= 3, `large chunk split into ${vp.children.length} nodes`);
    return 'Verified merge, byte-cap trimming, reset, rAF batching, cursor payload, delta caching';
  } finally {
    sb.closeLoop();
  }
});

runCase('A5-INC-04', 'Countdown interval lifecycle: runs only while AWAITING_CLICK1 + click1Shown + pane visible', async () => {
  const cfg = { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };
  const initial = { seq: 1, activeJob: null, queue: [], config: cfg, audit: [] };
  const sb = createAppSandbox(opts.repoRoot, { initialSnap: initial });
  const job = (state, click1Shown) => ({
    requestId: 'r-cd',
    state,
    click1Shown,
    click1TimeoutSeconds: 60,
    click1DeadlineAt: click1Shown ? 1_700_000_060_000 : null,
    reason: 'cd',
    mode: 'ScriptText',
    encoding: 'auto',
    workDir: 'C:\\Windows',
    manifestSha256: 'ab'.repeat(32),
    script: '1',
  });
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
    sb.docEl.clientWidth = 0;
    sb.docEl.clientHeight = 0;
    sb.triggerResize();
    assert.equal(sb.activeIntervals().length, 0, 'hidden pane: interval stopped');
    initial.seq = 5;
    initial.activeJob = job('AWAITING_CLICK1', true);
    sb.docEl.clientWidth = 400;
    sb.docEl.clientHeight = 600;
    sb.triggerResize();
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

runCase('A5-REPO-14', 'Live app.js 2-click 1.5s Kill Process Tree (via TwoClickArmController): 250ms guard, delta survival, job-switch/state disarm, global reverts, mutual exclusion & delegator guard', async () => {
  const cfg = { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };
  const sampleAudit = [{ requestId: 'req-a1', outcome: 'COMPLETED', exitCode: 0, finishedAt: '2026-11-24T01:02:03.000Z', reason: 'audit', workDir: 'C:\\Windows', manifestSha256: 'ab'.repeat(32) }];
  const mkJob = (requestId, state = 'RUNNING', extra = {}) => ({
    requestId,
    state,
    click1Shown: true,
    detached: false,
    reason: `job ${requestId}`,
    mode: 'ScriptText',
    encoding: 'auto',
    workDir: 'C:\\Windows',
    manifestSha256: 'ab'.repeat(32),
    script: 'Start-Sleep 60',
    scriptBytes: 14,
    output: { totalBytes: 0, maxBytes: 512 * 1024, truncated: false, reset: false, chunks: [] },
    ...extra,
  });
  const sb = createAppSandbox(opts.repoRoot, {
    fake1500Timer: true,
    initialSnap: { seq: 1, activeJob: mkJob('req-k1', 'RUNNING'), queue: [], config: cfg, audit: sampleAudit },
    onAction: async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) }),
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

    sb.getEl('action-buttons').dispatch('click', { target: btnKill });
    assert.equal(sb.actionCalls.length, 0, 'delegated action-buttons must ignore kill');
    assert.equal(btnKill.classList.contains('armed'), false);

    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    assert.equal(lblKill.textContent, 'Confirm Kill');
    assert.equal(btnKill.attrs['aria-label'], 'Confirm killing process tree');
    assert.equal(sb.actionCalls.length, 0);

    sb.setFakeNow(sb.getFakeNow() + 150);
    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    assert.equal(sb.actionCalls.length, 0);

    await sb.pushSnap({
      seq: 2,
      activeJob: mkJob('req-k1', 'RUNNING', {
        detached: true,
        output: { totalBytes: 5, maxBytes: 512 * 1024, truncated: false, reset: false, chunks: [{ seq: 1, stream: 'stdout', text: 'tick\n' }] },
      }),
      queue: [],
      config: cfg,
      audit: sampleAudit,
    });
    assert.equal(btnKill.classList.contains('armed'), true);
    assert.equal(lblKill.textContent, 'Confirm Kill');

    sb.setFakeNow(sb.getFakeNow() + 350);
    btnKill.dispatch('click');
    await sleepMs(20);
    assert.equal(btnKill.classList.contains('armed'), false);
    assert.equal(lblKill.textContent, 'Kill Process Tree');
    assert.equal(btnKill.attrs['aria-label'], 'Kill process tree');
    assert.deepEqual(sb.actionCalls, [{ action: 'kill', requestId: 'req-k1' }]);

    const callsAfterConfirm = sb.actionCalls.length;

    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    const expEntry = Array.from(sb.pendingTimeouts.entries()).find(([, v]) => v.ms === 1500);
    assert.ok(expEntry, 'expected 1500ms arm timeout');
    sb.pendingTimeouts.delete(expEntry[0]);
    expEntry[1].fn();
    assert.equal(btnKill.classList.contains('armed'), false);
    assert.equal(lblKill.textContent, 'Kill Process Tree');

    btnKill.dispatch('click');
    sb.sandbox.document.dispatch('keydown', { key: 'Escape' });
    assert.equal(btnKill.classList.contains('armed'), false);
    btnKill.dispatch('click');
    sb.sandbox.document.visibilityState = 'hidden';
    sb.sandbox.document.dispatch('visibilitychange');
    assert.equal(btnKill.classList.contains('armed'), false);
    sb.sandbox.document.visibilityState = 'visible';
    sb.sandbox.document.dispatch('visibilitychange');
    await sleepMs(40);
    await sb.waitStreamReady();
    btnKill.dispatch('click');
    sb.sandbox.window.dispatch('blur');
    assert.equal(btnKill.classList.contains('armed'), false);
    btnKill.dispatch('click');
    sb.sandbox.window.dispatch('pagehide');
    assert.equal(btnKill.classList.contains('armed'), false);
    btnKill.dispatch('click');
    sb.docEl.clientWidth = 0;
    sb.docEl.clientHeight = 0;
    sb.triggerResize();
    assert.equal(btnKill.classList.contains('armed'), false);
    sb.docEl.clientWidth = 400;
    sb.docEl.clientHeight = 600;
    sb.triggerResize();
    await sleepMs(40);
    await sb.waitStreamReady();

    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    await sb.pushSnap({ seq: 3, activeJob: mkJob('req-k2', 'RUNNING'), queue: [], config: cfg, audit: sampleAudit });
    assert.equal(btnKill.classList.contains('armed'), false, 'switching requestId must disarm kill');
    sb.setFakeNow(sb.getFakeNow() + 500);
    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    assert.equal(sb.actionCalls.length, callsAfterConfirm);

    await sb.pushSnap({ seq: 4, activeJob: mkJob('req-k2', 'AWAITING_CLICK1'), queue: [], config: cfg, audit: sampleAudit });
    assert.equal(btnKill.classList.contains('armed'), false, 'leaving RUNNING must disarm kill');

    await sb.pushSnap({ seq: 5, activeJob: mkJob('req-k3', 'RUNNING'), queue: [], config: cfg, audit: sampleAudit });
    btnKill.dispatch('click');
    assert.equal(btnKill.classList.contains('armed'), true);
    await sb.pushSnap({ seq: 6, activeJob: null, queue: [], config: cfg, audit: sampleAudit });
    assert.equal(btnKill.classList.contains('armed'), false, 'activeJob=null must disarm kill');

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
    return 'Verified TwoClickArmController Kill Process Tree (250ms guard, delta survival, job-switch/null/state disarm, global reverts, mutual exclusion, delegator guard)';
  } finally {
    sb.closeLoop();
  }
});

runCase('A5-UI-01', 'Side Pane UI renders neutral ScriptText callerPlugin attribution and verified ScriptFile publisher', async () => {
  const cfg = { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };
  const sb = createAppSandbox(opts.repoRoot, {
    initialSnap: { seq: 1, activeJob: null, queue: [], config: cfg, audit: [] },
  });
  try {
    await sb.start();
    await sb.pushSnap({
      seq: 2,
      activeJob: {
        requestId: 'req-ui-text',
        state: 'AWAITING_CLICK1',
        click1Shown: true,
        reason: 'script text ui check',
        mode: 'ScriptText',
        callerPlugin: 'cached-ram-build',
        encoding: 'auto',
        workDir: 'C:\\Windows',
        manifestSha256: 'ab'.repeat(32),
        script: 'Write-Output 1',
        targetMeta: null,
        attribution: { agentLabel: 'Agent', callerPlugin: 'cached-ram-build', workspace: 'Windows' },
      },
      queue: [],
      config: cfg,
      audit: [],
    });
    assert.equal(sb.getEl('active-target-row').classList.contains('hidden'), false);
    assert.equal(sb.getEl('active-target').textContent, 'Unsigned script text, requested by cached-ram-build');
    assert.match(sb.getEl('active-attribution').textContent, /plugin "cached-ram-build"/);

    await sb.pushSnap({
      seq: 3,
      activeJob: {
        requestId: 'req-ui-file',
        state: 'AWAITING_CLICK1',
        click1Shown: true,
        reason: 'script file ui check',
        mode: 'ScriptFile',
        callerPlugin: 'elevated-exec',
        encoding: 'auto',
        workDir: 'C:\\Windows',
        manifestSha256: 'cd'.repeat(32),
        script: 'Write-Output 2',
        targetMeta: { canonicalPath: 'C:\\Tools\\setup.ps1', subsystem: 'PS1', publisher: 'Unsigned' },
        attribution: { agentLabel: 'Agent', callerPlugin: 'elevated-exec', workspace: 'Windows' },
      },
      queue: [],
      config: cfg,
      audit: [],
    });
    assert.match(sb.getEl('active-target').textContent, /C:\\Tools\\setup\.ps1 · \[PS1\] · Publisher: Unsigned/);
    return 'Verified Side Pane target/caller attribution rendering for ScriptText and ScriptFile';
  } finally {
    sb.closeLoop();
  }
});

runCase('A5-UI-02', 'Header #panel-version renders manifest version and uac_approved updates #uac-hint while preserving AWAITING_UAC and #btn-cancel', async () => {
  const pkgVer = JSON.parse(fs.readFileSync(path.join(opts.repoRoot, 'sidecars', 'broker', 'package.json'), 'utf8')).version;
  const pluginVer = JSON.parse(fs.readFileSync(path.join(opts.repoRoot, 'plugin.json'), 'utf8')).version;
  assert.match(pkgVer, /^\d+\.\d+\.\d+/);
  assert.equal(pkgVer, pluginVer);
  const expectedVerTag = `v${pkgVer}`;

  // 1. Sandbox DOM: uacApproved false -> true transitions #uac-hint without altering AWAITING_UAC badge or #btn-cancel
  const cfg = { click1TimeoutSeconds: 300, reminderIntervalSeconds: 300 };
  const sb = createAppSandbox(opts.repoRoot, {
    initialSnap: { seq: 1, activeJob: null, queue: [], config: cfg, audit: [] },
  });
  try {
    await sb.start();
    const baseUacJob = {
      requestId: 'req-uac-hint',
      state: 'AWAITING_UAC',
      click1Shown: true,
      uacApproved: false,
      reason: 'uac hint transition test',
      mode: 'ScriptText',
      encoding: 'auto',
      workDir: 'C:\\Windows',
      manifestSha256: 'ab'.repeat(32),
      script: 'Write-Output 1',
    };
    await sb.pushSnap({ seq: 2, activeJob: baseUacJob, queue: [], config: cfg, audit: [] });
    assert.equal(sb.getEl('active-state-badge').textContent, 'AWAITING_UAC');
    assert.equal(sb.getEl('uac-hint').textContent, 'Waiting for Windows UAC prompt on WinSta0\\Default...');
    assert.equal(sb.getEl('uac-hint').classList.contains('hidden'), false);
    assert.equal(sb.getEl('btn-cancel').classList.contains('hidden'), false);
    assert.equal(sb.getEl('btn-cancel').disabled, false);

    await sb.pushSnap({ seq: 3, activeJob: { ...baseUacJob, uacApproved: true }, queue: [], config: cfg, audit: [] });
    assert.equal(sb.getEl('active-state-badge').textContent, 'AWAITING_UAC');
    assert.equal(sb.getEl('uac-hint').textContent, 'UAC approved — starting elevated runner…');
    assert.equal(sb.getEl('uac-hint').classList.contains('hidden'), false);
    assert.equal(sb.getEl('btn-cancel').classList.contains('hidden'), false);
    assert.equal(sb.getEl('btn-cancel').disabled, false);
  } finally {
    sb.closeLoop();
  }

  // 2. Real broker: GET / injects #panel-version matching manifest and uac_approved helper event updates snapshot.uacApproved
  const baseTransport = createFakeHelperTransport({});
  let emitUacApproved = null;
  const wrappedTransport = {
    ...baseTransport,
    spawnHelper: (extraArgs, cbs) =>
      baseTransport.spawnHelper(extraArgs, {
        ...cbs,
        onEvent: (ev) => {
          cbs?.onEvent?.(ev);
          if (ev?.event === 'uac_started' && ev.requestId) {
            emitUacApproved = () => cbs?.onEvent?.({ event: 'uac_approved', requestId: ev.requestId });
          }
        },
      }),
  };

  return await withBroker({ brokerOpts: { helperTransport: wrappedTransport } }, async ({ broker, postUi, watchStream, openSse }) => {
    const htmlRes = await fetch(`http://127.0.0.1:${broker.webPort}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.equal(html.includes('<!--SIDECAR_VERSION-->'), false, 'GET / must replace <!--SIDECAR_VERSION-->');
    const escapedVer = expectedVerTag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    assert.match(html, new RegExp(`<span\\b[^>]*\\bid="panel-version"[^>]*>${escapedVer}<\\/span>`));

    const sse = await openSse('AWAIT_UAC_HANG broker uac_approved check');
    const st1 = await watchStream(0, (sr) => sr.state.activeJob?.click1Shown === true);
    const rid = st1.state.activeJob.requestId;
    await postUi('/api/action', { action: 'approve', requestId: rid });
    const stUac = await watchStream(st1.seq, (sr) => sr.state.activeJob?.state === 'AWAITING_UAC');
    assert.equal(stUac.state.activeJob.uacApproved, false);
    assert.ok(emitUacApproved, 'expected uac_started hook to capture uac_approved trigger');
    emitUacApproved();
    const stApproved = await watchStream(stUac.seq, (sr) => sr.state.activeJob?.uacApproved === true);
    assert.equal(stApproved.state.activeJob.state, 'AWAITING_UAC');
    await postUi('/api/action', { action: 'cancel', requestId: rid });
    await sse.textPromise;
    return `Verified #panel-version ${expectedVerTag} and uac_approved -> #uac-hint update while keeping AWAITING_UAC and #btn-cancel`;
  });
});

await runAndFinish({
  jsonReport: opts.jsonReport,
  concurrency: 4,
  priorityIds: ['A5-INC-01', 'A5-REPO-07', 'A5-REPO-14'],
});
