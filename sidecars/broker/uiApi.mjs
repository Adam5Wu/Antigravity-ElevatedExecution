import fs from 'node:fs';
import path from 'node:path';
import { Response } from 'sidecar_sdk';
import { jsonError } from '../../shared/js/sidecarBootstrap.mjs';
import { HttpError, writeAtomic } from './util.mjs';
import { parseStrictTimeoutSeconds } from './config.mjs';

const MAX_STREAM_WAIT_MS = 15000;
const DEFAULT_STREAM_WAIT_MS = 12000;

const fail = (status, error, code = null) => jsonError(Response, error, status, { code });

function serializeJob(job, { output = false, afterChunkSeq = null, includeScript = false } = {}) {
  if (!job) return null;
  const obj = {
    requestId: job.requestId,
    state: job.state,
    click1Shown: Boolean(job.click1Shown),
    detached: Boolean(job.detached),
    createdAt: job.createdAt,
    startedAt: job.startedAt,
    click1TimeoutSeconds: job.click1TimeoutSeconds,
    click1DeadlineAt: job.click1DeadlineAt,
    mode: job.mode,
    callerPlugin: job.callerPlugin || '',
    reason: job.reason,
    workDir: job.workDir,
    args: job.args,
    encoding: job.encoding,
    normalWindow: job.normalWindow,
    targetMeta: job.targetMeta,
    attribution: job.attribution,
    manifestSha256: job.manifestSha256,
    scriptBytes: Buffer.byteLength(job.script ?? '', 'utf8'),
  };
  if (includeScript) obj.script = job.script;
  if (output) obj.output = job.ring.getSnapshot({ afterChunkSeq });
  return obj;
}

// Registers the SidecarApp routes: static UI, /api/state, /api/stream (long poll), /api/action.
export function registerUiApi(app, { jobs, audit, reminder, config, configPath, bus, openArchiveDir, webRoot, logoPath, assetVersion }) {
  // ---- static assets: read once at boot, served from memory ----
  const sharedUiDir = path.resolve(webRoot, '..', '..', 'shared', 'ui');
  const assets = [
    ['/styles.css', path.join(webRoot, 'styles.css'), 'text/css; charset=utf-8'],
    ['/app.js', path.join(webRoot, 'app.js'), 'application/javascript; charset=utf-8'],
    ['/shared/ui/twoClickArm.js', path.join(sharedUiDir, 'twoClickArm.js'), 'application/javascript; charset=utf-8'],
    ['/shared/ui/sidecarClient.js', path.join(sharedUiDir, 'sidecarClient.js'), 'application/javascript; charset=utf-8'],
    ['/shared/ui/themeSync.js', path.join(sharedUiDir, 'themeSync.js'), 'application/javascript; charset=utf-8'],
    ['/assets/logo.svg', logoPath, 'image/svg+xml; charset=utf-8'],
  ];
  const uiDir = path.join(webRoot, 'ui');
  if (fs.existsSync(uiDir)) {
    for (const fileName of fs.readdirSync(uiDir)) {
      if (fileName.endsWith('.js')) {
        assets.push([`/ui/${fileName}`, path.join(uiDir, fileName), 'application/javascript; charset=utf-8']);
      }
    }
  }
  const noStore = { 'Cache-Control': 'no-store' };
  for (const [route, file, contentType] of assets) {
    const body = fs.readFileSync(file, 'utf8');
    app.api(route, () => new Response(body, { contentType, headers: noStore }), 'GET');
  }
  const indexHtml = fs
    .readFileSync(path.join(webRoot, 'index.html'), 'utf8')
    .replace('href="/styles.css"', `href="/styles.css?v=${assetVersion}"`)
    .replace('src="/app.js"', `src="/app.js?v=${assetVersion}"`);
  app.page('/', () => new Response(indexHtml, { contentType: 'text/html; charset=utf-8', headers: noStore }));

  // ---- state snapshots ----
  // Full snapshot without a cursor. With a cursor ({ outputCursor, haveScriptFor, auditSeq })
  // only the changed parts are included.
  function snapshot(cursor = null) {
    const active = jobs.active;
    let afterChunkSeq = null;
    let includeScript = true;
    if (cursor && active) {
      const oc = cursor.outputCursor;
      if (oc && typeof oc === 'object' && oc.requestId === active.requestId && Number.isInteger(oc.chunkSeq)) {
        afterChunkSeq = oc.chunkSeq;
      }
      includeScript = cursor.haveScriptFor !== active.requestId;
    }
    const snap = {
      seq: bus.seq,
      activeJob: serializeJob(active, { output: true, afterChunkSeq, includeScript }),
      queue: jobs.queue.map((q) => serializeJob(q)),
      config,
      reminder: { active: reminder.shown, lastShownAt: reminder.lastShownAt },
      auditSeq: audit.seq,
    };
    if (!cursor || cursor.auditSeq !== audit.seq) {
      snap.audit = audit.items.slice().reverse();
      snap.auditArchives = audit.archives;
    }
    return snap;
  }

  app.api(
    '/api/state',
    () => {
      audit.refreshArchives();
      return snapshot();
    },
    'POST'
  );

  app.api(
    '/api/stream',
    async (data) => {
      const sinceSeq = Number(data?.sinceSeq ?? 0);
      const rawWait = Number(data?.waitMs ?? DEFAULT_STREAM_WAIT_MS);
      const waitMs = Number.isFinite(rawWait) ? Math.min(Math.max(0, rawWait), MAX_STREAM_WAIT_MS) : DEFAULT_STREAM_WAIT_MS;
      const cursor = {
        outputCursor: data?.outputCursor,
        haveScriptFor: typeof data?.haveScriptFor === 'string' ? data.haveScriptFor : null,
        auditSeq: data?.auditSeq,
      };
      // !== (not >) so a restarted broker whose counter restarted below the client's cursor still answers.
      let changed = bus.seq !== sinceSeq;
      if (!changed && waitMs > 0) changed = await bus.wait(waitMs);
      return { seq: bus.seq, changed: changed || bus.seq !== sinceSeq, state: snapshot(cursor) };
    },
    'POST'
  );

  // ---- actions ----
  // Returns the active job if it is in `state` (and matches `requestId` when given), else throws 409.
  function requireActive(state, requestId, noneMessage) {
    const job = jobs.active;
    if (!job || job.state !== state) throw new HttpError(409, noneMessage);
    if (requestId && job.requestId !== requestId) throw new HttpError(409, 'Request ID mismatch');
    return job;
  }

  const okState = () => ({ ok: true, state: snapshot() });

  const click1Decision = (cmd) => (data, requestId) => {
    const job = requireActive('AWAITING_CLICK1', requestId, 'No active request awaiting Click-1');
    if (!job.click1Shown) throw new HttpError(409, 'Click-1 dialog is still initializing; please retry in a moment');
    jobs.toHelper(job, { cmd, requestId: job.requestId });
    return okState();
  };

  const archive = () => {
    const before = audit.seq;
    const result = audit.archiveLive();
    if (audit.seq !== before) bus.bump();
    return {
      ok: true,
      clearedCount: result?.clearedCount ?? 0,
      archivePath: result?.archivePath ?? null,
      archiveName: result?.archiveName ?? null,
      archiveSizeBytes: result?.archiveSizeBytes ?? 0,
      archiveDir: audit.archiveDir,
      state: snapshot(),
    };
  };

  const actions = {
    approve: click1Decision('approve'),
    deny: click1Decision('deny'),

    cancel: (data, requestId) => {
      const queued = requestId ? jobs.queue.find((q) => q.requestId === requestId) : null;
      if (queued) {
        jobs.finalize(queued, 'CANCELLED', 1201, 'Cancelled from Side Panel');
        return okState();
      }
      const job = jobs.active;
      const cancellable = job && (job.state === 'AWAITING_CLICK1' || job.state === 'AWAITING_UAC');
      if (!cancellable || (requestId && job.requestId !== requestId)) {
        throw new HttpError(409, 'No cancellable request matched');
      }
      jobs.requestCancel(job, 'Cancelled from Side Panel');
      return okState();
    },

    kill: (data, requestId) => {
      const job = requireActive('RUNNING', requestId, 'No running request to kill');
      job.killRequested = true;
      jobs.toHelper(job, { cmd: 'kill', requestId: job.requestId });
      return okState();
    },

    'save-config': (data) => {
      const incoming = data?.config;
      if (!incoming || typeof incoming !== 'object' || Array.isArray(incoming)) {
        throw new HttpError(400, 'Missing config object');
      }
      const next = {};
      for (const key of ['click1TimeoutSeconds', 'reminderIntervalSeconds']) {
        if (!Object.hasOwn(incoming, key)) continue;
        const val = parseStrictTimeoutSeconds(incoming[key]);
        if (val === null) throw new HttpError(400, `${key} must be integer 0..86400`);
        next[key] = val;
      }
      const prevReminderSec = config.reminderIntervalSeconds;
      Object.assign(config, next);
      writeAtomic(configPath, JSON.stringify(config, null, 2));
      if (config.reminderIntervalSeconds <= 0) {
        reminder.stop();
      } else if (jobs.active?.state === 'RUNNING') {
        reminder.schedule({ reset: prevReminderSec !== config.reminderIntervalSeconds });
      }
      bus.bump();
      return { ok: true, config, state: snapshot() };
    },

    'dismiss-reminder': () => {
      if (reminder.dismiss()) {
        reminder.schedule();
        bus.bump();
      }
      return okState();
    },

    'archive-audit': archive,

    'list-audit-archives': () => {
      const archives = audit.refreshArchives({ strict: true });
      return { ok: true, archives, auditArchiveCount: archives.length };
    },

    'read-audit-archive': (data) => audit.readArchive(data?.name),

    'open-audit-archives': async () => {
      audit.ensureArchiveDir();
      audit.refreshArchives();
      await openArchiveDir(audit.archiveDir);
      return { ok: true, archiveDir: audit.archiveDir };
    },
  };

  app.api(
    '/api/action',
    async (data) => {
      const action = typeof data?.action === 'string' ? data.action.trim() : '';
      const requestId = typeof data?.requestId === 'string' ? data.requestId.trim() : '';
      try {
        if (!Object.hasOwn(actions, action)) throw new HttpError(400, `Unknown action: ${action}`);
        return await actions[action](data, requestId);
      } catch (err) {
        if (err instanceof HttpError) return fail(err.status, err.message, err.status === 409 ? 'CONFLICT' : 'INVALID_ACTION');
        throw err;
      }
    },
    'POST'
  );
}
