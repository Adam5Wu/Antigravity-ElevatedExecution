import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { HttpError, pathEq, writeAtomic, truncateUtf8Head, truncateUtf8Tail } from './util.mjs';

export const ARCHIVE_NAME_REGEX = /^audit-[A-Za-z0-9._-]+\.jsonl\.gz$/;
export const MAX_ARCHIVE_UNCOMPRESSED_BYTES = 16 * 1024 * 1024;
const MAX_ARCHIVE_RAW_BYTES = 16 * 1024 * 1024;
const AUDIT_PREVIEW_MAX_BYTES = 4096;
const CACHE_MAX_ENTRIES = 50;

export function auditEntryFromJob(job) {
  return {
    requestId: job.requestId,
    createdAt: job.createdAt,
    startedAt: job.startedAt,
    finishedAt: job.finishedAt,
    mode: job.mode,
    reason: job.reason,
    workDir: job.workDir,
    args: job.args,
    encoding: job.encoding,
    normalWindow: job.normalWindow,
    targetMeta: job.targetMeta,
    attribution: job.attribution,
    manifestSha256: job.manifestSha256,
    outcome: job.outcome,
    exitCode: job.exitCode,
    message: job.message,
    scriptPreview: truncateUtf8Head(job.script, AUDIT_PREVIEW_MAX_BYTES),
    outputTail: truncateUtf8Tail(job.ring.getTailText(), AUDIT_PREVIEW_MAX_BYTES),
  };
}

const countLines = (text) => text.split(/\r?\n/).filter((l) => l.trim()).length;

// Live audit log (`audit.jsonl`) plus gzip archives under `archiveDir`.
// The live log rotates into `audit-<stamp>-<hex>.jsonl.gz` at `maxLines` lines or `maxBytes` bytes.
export function createAudit({ dataDir, archiveDir, maxLines, maxBytes }) {
  const auditPath = path.join(dataDir, 'audit.jsonl');
  const items = [];
  let lineCount = 0;
  let byteSize = 0;
  let seq = 1;
  let archives = [];

  try {
    const raw = fs.readFileSync(auditPath);
    byteSize = raw.length;
    const lines = raw.toString('utf8').split(/\r?\n/).filter((l) => l.trim());
    lineCount = lines.length;
    for (const line of lines.slice(-CACHE_MAX_ENTRIES)) {
      try {
        items.push(JSON.parse(line));
      } catch {
        // Ignore malformed historical line
      }
    }
  } catch {
    // No audit file yet (or unreadable): start empty
  }

  // Returns the real archive directory, or null when absent and not creating.
  function realArchiveDir({ create = false } = {}) {
    let st;
    try {
      st = fs.lstatSync(archiveDir);
    } catch (err) {
      if (err?.code !== 'ENOENT') throw new HttpError(400, `Cannot inspect archive directory: ${err.message}`);
      if (!create) return null;
      fs.mkdirSync(archiveDir, { recursive: true });
      st = fs.lstatSync(archiveDir);
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new HttpError(400, 'Archive directory must be a real non-symlink directory');
    }
    return fs.realpathSync(archiveDir);
  }

  function refreshArchives({ strict = false } = {}) {
    const before = JSON.stringify(archives);
    let list = [];
    try {
      const dir = realArchiveDir();
      if (dir) {
        const found = [];
        for (const name of fs.readdirSync(dir)) {
          if (!ARCHIVE_NAME_REGEX.test(name) || name.includes('..')) continue;
          try {
            const st = fs.lstatSync(path.join(dir, name));
            if (st.isSymbolicLink() || !st.isFile()) continue;
            found.push({ name, sizeBytes: st.size, createdAt: st.mtime.toISOString(), sortMs: st.mtimeMs });
          } catch {
            // Ignore transient/unreadable entry
          }
        }
        found.sort((a, b) => (b.sortMs - a.sortMs) || b.name.localeCompare(a.name));
        list = found.map(({ name, sizeBytes, createdAt }) => ({ name, sizeBytes, createdAt }));
      }
    } catch (err) {
      if (strict) {
        archives = [];
        throw err instanceof HttpError ? err : new HttpError(400, `Cannot list archive directory: ${err.message}`);
      }
    }
    archives = list;
    if (JSON.stringify(archives) !== before) seq++;
    return archives;
  }

  function resetLive() {
    items.length = 0;
    lineCount = 0;
    byteSize = 0;
  }

  // Compresses the live log into a new archive and truncates it.
  // Returns { archiveName, archivePath, archiveSizeBytes, clearedCount }, or null if nothing to archive.
  function archiveLive() {
    const dir = realArchiveDir({ create: true });
    let raw;
    try {
      raw = fs.readFileSync(auditPath);
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
      raw = Buffer.alloc(0);
    }
    const clearedCount = countLines(raw.toString('utf8'));
    if (clearedCount === 0) {
      if (raw.length > 0) writeAtomic(auditPath, '');
      const hadItems = items.length > 0;
      resetLive();
      refreshArchives();
      if (hadItems) seq++;
      return null;
    }

    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const archiveName = `audit-${stamp}-${crypto.randomBytes(4).toString('hex')}.jsonl.gz`;
    const gz = zlib.gzipSync(raw);
    writeAtomic(path.join(dir, archiveName), gz);
    writeAtomic(auditPath, '');
    resetLive();
    seq++;
    refreshArchives();
    return {
      archiveName,
      archivePath: path.join(archiveDir, archiveName),
      archiveSizeBytes: gz.length,
      clearedCount,
    };
  }

  function append(entry) {
    let rotated = false;
    try {
      const line = Buffer.from(`${JSON.stringify(entry)}\n`, 'utf8');
      fs.appendFileSync(auditPath, line);
      lineCount += 1;
      byteSize += line.length;
      if (byteSize >= maxBytes || lineCount >= maxLines) rotated = archiveLive() !== null;
    } catch {
      // Non-fatal audit write/rotation failure
    }
    if (!rotated) {
      items.push(entry);
      if (items.length > CACHE_MAX_ENTRIES) items.shift();
      seq++;
    }
  }

  // Reads an archive's entries (newest first). The name regex plus lstat/realpath/fstat
  // identity checks keep the read inside the archive directory.
  function readArchive(name) {
    if (typeof name !== 'string' || !ARCHIVE_NAME_REGEX.test(name) || name.includes('..')) {
      throw new HttpError(400, 'Invalid audit archive filename');
    }
    const dir = realArchiveDir();
    if (!dir) throw new HttpError(404, 'Audit archive not found');

    const candidate = path.join(path.resolve(archiveDir), name);
    let lst;
    try {
      lst = fs.lstatSync(candidate);
    } catch (err) {
      if (err?.code === 'ENOENT') throw new HttpError(404, 'Audit archive not found');
      throw new HttpError(400, `Cannot inspect audit archive: ${err.message}`);
    }
    if (lst.isSymbolicLink() || !lst.isFile()) {
      throw new HttpError(400, 'Audit archive must be a regular non-symlink file');
    }
    const realFile = fs.realpathSync(candidate);
    if (!pathEq(realFile, path.join(dir, name))) {
      throw new HttpError(400, 'Audit archive path escapes archive directory');
    }
    if (lst.size > MAX_ARCHIVE_RAW_BYTES) {
      throw new HttpError(413, 'Audit archive file exceeds maximum allowed size');
    }

    let gz;
    const fd = fs.openSync(realFile, 'r');
    try {
      const fst = fs.fstatSync(fd);
      if (!fst.isFile()) throw new HttpError(400, 'Audit archive target is not a regular file');
      if (fst.ino !== lst.ino || fst.dev !== lst.dev) {
        throw new HttpError(400, 'Audit archive identity changed during read');
      }
      if (fst.size > MAX_ARCHIVE_RAW_BYTES) {
        throw new HttpError(413, 'Audit archive file exceeds maximum allowed size');
      }
      gz = Buffer.allocUnsafe(fst.size);
      let offset = 0;
      while (offset < fst.size) {
        const n = fs.readSync(fd, gz, offset, fst.size - offset, offset);
        if (n <= 0) break;
        offset += n;
      }
      if (offset !== fst.size) throw new HttpError(422, 'Unexpected EOF while reading audit archive');
    } finally {
      fs.closeSync(fd);
    }

    let text;
    try {
      text = zlib.gunzipSync(gz, { maxOutputLength: MAX_ARCHIVE_UNCOMPRESSED_BYTES }).toString('utf8');
    } catch (err) {
      if (err?.code === 'ERR_BUFFER_TOO_LARGE') {
        throw new HttpError(413, 'Audit archive exceeds maximum allowed uncompressed size');
      }
      throw new HttpError(422, 'Audit archive is not a valid gzip file');
    }

    const entries = [];
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const obj = JSON.parse(line);
        if (obj && typeof obj === 'object' && !Array.isArray(obj)) entries.push(obj);
      } catch {
        // Skip malformed individual JSONL line
      }
    }
    return { ok: true, name, sizeBytes: lst.size, entries: entries.reverse() };
  }

  refreshArchives();
  seq = 1;

  return {
    items,
    get seq() {
      return seq;
    },
    get archives() {
      return archives;
    },
    archiveDir,
    append,
    archiveLive,
    refreshArchives,
    readArchive,
    ensureArchiveDir: () => realArchiveDir({ create: true }),
  };
}
