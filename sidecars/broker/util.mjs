import { writeFileAtomicSync } from '../../shared/js/fsAtomic.mjs';

// Error carrying an HTTP status; the UI action dispatcher turns it into a JSON failure response.
export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// Case-insensitive on Windows, exact elsewhere.
export function pathEq(a, b) {
  return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

// Write to a unique temp file next to the target, then rename over it.
export function writeAtomic(targetPath, data) {
  writeFileAtomicSync(targetPath, data);
}

export function truncateUtf8Head(str, maxBytes) {
  const text = String(str ?? '');
  const buf = Buffer.from(text, 'utf8');
  if (buf.length <= maxBytes) return text;
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xc0) === 0x80) end--;
  return buf.subarray(0, end).toString('utf8');
}

export function truncateUtf8Tail(str, maxBytes) {
  const text = String(str ?? '');
  const buf = Buffer.from(text, 'utf8');
  if (buf.length <= maxBytes) return text;
  let start = buf.length - maxBytes;
  while (start < buf.length && (buf[start] & 0xc0) === 0x80) start++;
  return buf.subarray(start).toString('utf8');
}
