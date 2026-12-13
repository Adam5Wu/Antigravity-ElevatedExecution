import { truncateUtf8Tail } from './util.mjs';

export const RING_BUFFER_MAX_BYTES = 512 * 1024;

// Bounded ring of output chunks with monotonically increasing sequence numbers.
export class OutputRingBuffer {
  constructor(maxBytes = RING_BUFFER_MAX_BYTES) {
    this.maxBytes = maxBytes;
    this.chunks = [];
    this.totalBytes = 0;
    this.nextChunkSeq = 1;
    this.truncated = false;
  }

  append(stream, text) {
    let safeText = String(text ?? '');
    if (!safeText) return;
    let byteLen = Buffer.byteLength(safeText, 'utf8');
    if (byteLen > this.maxBytes) {
      safeText = truncateUtf8Tail(safeText, this.maxBytes);
      byteLen = Buffer.byteLength(safeText, 'utf8');
      this.truncated = true;
    }
    this.chunks.push({
      seq: this.nextChunkSeq++,
      stream: stream === 'stderr' ? 'stderr' : 'stdout',
      text: safeText,
      byteLen,
    });
    this.totalBytes += byteLen;
    while (this.totalBytes > this.maxBytes && this.chunks.length > 0) {
      this.totalBytes -= this.chunks.shift().byteLen;
      this.truncated = true;
    }
  }

  getTailText() {
    return this.chunks.map((c) => c.text).join('');
  }

  // With a valid cursor only newer chunks are returned; `reset` tells the client to drop its copy.
  getSnapshot({ afterChunkSeq = null } = {}) {
    const hasCursor = Number.isFinite(afterChunkSeq) && afterChunkSeq >= 0;
    let reset = !hasCursor;
    let selected = this.chunks;
    if (hasCursor) {
      if (afterChunkSeq >= this.nextChunkSeq) {
        reset = true;
      } else if (this.chunks.length === 0) {
        reset = this.nextChunkSeq > 1;
        selected = [];
      } else if (this.chunks[0].seq > afterChunkSeq + 1) {
        reset = true;
      } else {
        selected = this.chunks.filter((c) => c.seq > afterChunkSeq);
      }
    }
    return {
      totalBytes: this.totalBytes,
      maxBytes: this.maxBytes,
      truncated: this.truncated,
      reset,
      chunks: selected.map(({ seq, stream, text }) => ({ seq, stream, text })),
    };
  }
}
