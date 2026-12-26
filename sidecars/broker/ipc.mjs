import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { sanitizeSourceMeta, sanitizeTargetMeta, resolveAttribution, resolveTargetAttribution } from './attribution.mjs';
import { createJob, preflightFailureBody } from './jobs.mjs';
import { createHelperTransport } from './helperProc.mjs';

const MAX_MANIFEST_BYTES = 10 * 1024 * 1024;
const MAX_IPC_BODY_BYTES = 11 * 1024 * 1024;

const VALID_MODES = new Set(['ScriptBlock', 'ScriptText', 'ScriptFile', 'FilePath']);
const VALID_ENCODINGS = new Set(['auto', 'utf8', 'oem', 'utf16']);
const CALLER_PLUGIN_RE = /^[a-z0-9-]+$/;

const isNonEmptyString = (v) => typeof v === 'string' && v.trim() !== '';

// Pure validation of the decoded IPC payload.
// Returns { error: { status, message } } or { value: { protocolVersion, mode, reason, script, workDir, args, encoding, normalWindow, callerPlugin } }.
export function validatePayload(p) {
  const bad = (message, status = 400) => ({ error: { status, message } });
  if (!p || typeof p !== 'object' || Array.isArray(p)) return bad('Payload must be a JSON object');
  if (p.protocolVersion !== undefined && p.protocolVersion !== null && p.protocolVersion !== 1) {
    return bad('protocolVersion must be 1');
  }
  if (!VALID_MODES.has(p.mode)) return bad('mode must be one of ScriptBlock, ScriptText, ScriptFile, FilePath');
  if (!isNonEmptyString(p.reason)) return bad('reason must be a non-empty string');
  if (typeof p.script !== 'string') return bad('script must be a string');
  if (!isNonEmptyString(p.workDir)) return bad('workDir must be a non-empty string');

  const hasArgs = p.args !== undefined && p.args !== null;
  if (hasArgs && !(Array.isArray(p.args) && p.args.every((a) => typeof a === 'string'))) {
    return bad('args must be an array of strings');
  }
  const encoding = p.encoding === undefined || p.encoding === null || p.encoding === '' ? 'auto' : String(p.encoding);
  if (!VALID_ENCODINGS.has(encoding)) return bad('encoding must be one of auto, utf8, oem, utf16');

  let callerPlugin = '';
  if (p.callerPlugin !== undefined && p.callerPlugin !== null && p.callerPlugin !== '') {
    if (typeof p.callerPlugin !== 'string' || !CALLER_PLUGIN_RE.test(p.callerPlugin)) {
      return bad('callerPlugin must match ^[a-z0-9-]+$');
    }
    callerPlugin = p.callerPlugin;
  }

  return {
    value: {
      protocolVersion: 1,
      mode: p.mode,
      reason: p.reason.trim(),
      script: p.script,
      workDir: p.workDir,
      args: hasArgs ? p.args : [],
      encoding,
      normalWindow: Boolean(p.normalWindow),
      callerPlugin,
    },
  };
}

function sendJson(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}

// Loopback server that accepts elevation requests from the CLI and streams progress back as SSE.
export function createIpcServer({
  jobs,
  getToken,
  stagedDir,
  helperPath,
  helperTransport,
  runnerPath,
  cacheDir,
  getClick1TimeoutSeconds,
  preflightTimeoutMs,
  verifyAuthenticode,
  logger = console,
}) {
  const transport = helperTransport || createHelperTransport({
    helperPath,
    helperPathOverridden: true,
    runnerPath,
    cacheDir,
  });
  async function handleArrival(req, res, ctx, body) {
    const sendBad = (status, message) =>
      sendJson(res, status, { ok: false, outcome: 'INVALID_ARGS', exitCode: 1206, message });
    const socketClosed = () => ctx.aborted || ctx.resClosed || res.destroyed || res.writableEnded;
    const gone = () => socketClosed() || jobs.stopped;

    if (!ctx.authValid) return sendJson(res, 401, { error: 'unauthorized' });
    if (body.tooLarge) return sendBad(413, 'Request payload exceeds maximum allowed size');

    let payload;
    try {
      payload = JSON.parse(Buffer.concat(body.chunks).toString('utf8'));
    } catch {
      return sendBad(400, 'Malformed JSON request body');
    }
    const checked = validatePayload(payload);
    if (checked.error) return sendBad(checked.error.status, checked.error.message);
    const fields = checked.value;

    const sanitizedTargetMeta =
      fields.mode === 'ScriptFile' || fields.mode === 'FilePath' ? sanitizeTargetMeta(payload.targetMeta) : null;
    fields.targetMeta = null;

    const manifestBuf = Buffer.from(
      JSON.stringify({ script: fields.script, args: fields.args, workDir: fields.workDir, encoding: fields.encoding }),
      'utf8'
    );
    if (manifestBuf.length > MAX_MANIFEST_BYTES) return sendBad(413, 'Serialized manifest exceeds 10 MiB limit');

    const resolvedMetaPromise = Promise.all([
      resolveAttribution(sanitizeSourceMeta(payload.sourceMeta), fields.workDir, {
        callerPlugin: fields.callerPlugin,
      }),
      resolveTargetAttribution({
        mode: fields.mode,
        targetMeta: sanitizedTargetMeta,
        verifyAuthenticode,
      }),
    ]).then(([attribution, targetMeta]) => ({ attribution, targetMeta }));

    const stageJob = (extra) => {
      const requestId = `req-${crypto.randomBytes(6).toString('hex')}`;
      const manifestFile = path.join(stagedDir, `${requestId}.json`);
      fs.writeFileSync(manifestFile, manifestBuf);
      return createJob({
        ...fields,
        ...extra,
        requestId,
        manifestFile,
        manifestSha256: crypto.createHash('sha256').update(manifestBuf).digest('hex'),
      });
    };

    if (jobs.canRunIdleDirect()) {
      // Idle: the job helper's own pre-flight is the arrival check (one helper start, not two).
      if (!transport.isAvailable()) {
        return sendJson(res, 409, preflightFailureBody({
          ok: false,
          code: 'E_RUNNER_INVALID',
          exitCode: 1204,
          detail: `Helper missing: ${helperPath}`,
        }));
      }
      const timeoutSec = getClick1TimeoutSeconds();
      const job = stageJob({
        state: 'AWAITING_CLICK1',
        startedAt: new Date().toISOString(),
        click1TimeoutSeconds: timeoutSec,
      });
      const pending = jobs.preflightIdle(job, resolvedMetaPromise);
      ctx.cancelWait = pending.cancel;
      const pf = await pending.result;
      ctx.cancelWait = null;

      let failure = pf.ok ? null : pf;
      if (!failure) {
        const resolved = await resolvedMetaPromise;
        job.attribution ??= resolved.attribution;
        if (!job.targetMeta) job.targetMeta = resolved.targetMeta;
        if (gone()) {
          failure = { ok: false, code: 'E_PREFLIGHT_TIMEOUT', exitCode: 1203, detail: 'Broker shutting down' };
        }
      }
      if (failure) {
        logger?.warn?.(`[broker] IPC preflight failed (${job.requestId}): ${failure.code} ${failure.detail}`);
        jobs.abandonIdle(job);
        if (!socketClosed()) sendJson(res, 409, preflightFailureBody(failure));
        return;
      }
      ctx.job = job;
      logger?.info?.(`[broker] IPC request accepted idle (${job.requestId}, mode=${job.mode})`);
      jobs.promoteIdle(job, res);
      return;
    }

    // Busy: standalone pre-flight first, then queue.
    const pf = await transport.runPreflightOnly(preflightTimeoutMs);
    if (gone()) return;
    if (!pf.ok) {
      logger?.warn?.(`[broker] IPC preflight failed (busy): ${pf.code} ${pf.detail}`);
      return sendJson(res, 409, preflightFailureBody(pf));
    }
    const { attribution, targetMeta } = await resolvedMetaPromise;
    if (gone()) return;

    const job = stageJob({ attribution, targetMeta });
    ctx.job = job;
    logger?.info?.(`[broker] IPC request queued (${job.requestId}, mode=${job.mode})`);
    jobs.admit(job, res);
  }

  return http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    if (req.method !== 'POST' || reqUrl.pathname !== '/ipc/requests') {
      req.resume();
      req.on('end', () => {
        sendJson(res, reqUrl.pathname === '/ipc/requests' ? 405 : 404, { ok: false, error: 'not_found' });
      });
      return;
    }

    const body = { chunks: [], totalBytes: 0, tooLarge: false };
    const ctx = { aborted: false, resClosed: false, job: null, cancelWait: null, authValid: false };

    req.on('aborted', () => {
      ctx.aborted = true;
      ctx.cancelWait?.();
    });
    res.on('close', () => {
      ctx.resClosed = true;
      ctx.cancelWait?.();
      if (ctx.job && !res.writableEnded && !ctx.job.finished) jobs.handleClientDisconnect(ctx.job);
    });

    // Authenticate from headers up front so unauthenticated bodies are drained, never buffered.
    const authBuf = Buffer.from(String(req.headers.authorization || ''), 'utf8');
    const expectedBuf = Buffer.from(`Bearer ${getToken()}`, 'utf8');
    ctx.authValid = authBuf.length === expectedBuf.length && crypto.timingSafeEqual(authBuf, expectedBuf);

    req.on('data', (chunk) => {
      if (!ctx.authValid) return;
      body.totalBytes += chunk.length;
      if (body.totalBytes <= MAX_IPC_BODY_BYTES) {
        body.chunks.push(chunk);
      } else {
        body.tooLarge = true;
        body.chunks.length = 0;
      }
    });

    req.on('end', () => {
      if (ctx.aborted || ctx.resClosed || res.destroyed || res.writableEnded || jobs.stopped) return;
      handleArrival(req, res, ctx, body).catch((err) => {
        logger?.error?.('[broker] IPC handler error:', err?.message || err);
        if (!res.headersSent) sendJson(res, 500, { ok: false, error: 'internal_error' });
      });
    });
  });
}
