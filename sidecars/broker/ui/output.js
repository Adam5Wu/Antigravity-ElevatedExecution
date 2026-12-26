import { h, formatBytes } from './dom.js';

const OUT_NODE_MAX_BYTES = 16 * 1024;
const OUT_NODE_MAX_CHARS = 8192;
const DEFAULT_OUTPUT_CAP_BYTES = 512 * 1024;

export function resetOutputDom(state, els) {
  els.outputViewport.textContent = '';
  state.renderedBytes = 0;
  state.lastOutNode = null;
  state.outPlaceholder = null;
  state.lastOutputRequestId = '';
  state.lastRenderedChunkSeq = 0;
}

function appendOutPiece(state, vp, utf8Encoder, stream, text) {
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

function appendOutText(state, vp, utf8Encoder, stream, text) {
  for (let i = 0; i < text.length; ) {
    let end = Math.min(text.length, i + OUT_NODE_MAX_CHARS);
    if (end < text.length) {
      const cc = text.charCodeAt(end - 1);
      if (cc >= 0xd800 && cc <= 0xdbff) end += 1;
    }
    appendOutPiece(state, vp, utf8Encoder, stream, text.slice(i, end));
    i = end;
  }
}

function trimOutputDom(state, vp, capBytes) {
  while (state.renderedBytes > capBytes && vp.firstChild && vp.firstChild !== state.lastOutNode) {
    const first = vp.firstChild;
    state.renderedBytes -= first._bytes || 0;
    vp.removeChild(first);
  }
}

function scheduleOutputScroll(state, els) {
  if (state.scrollQueued) return;
  state.scrollQueued = true;
  const raf = typeof requestAnimationFrame === 'function' ? requestAnimationFrame : (fn) => setTimeout(fn, 16);
  raf(() => {
    state.scrollQueued = false;
    if (state.followOutput) els.outputViewport.scrollTop = els.outputViewport.scrollHeight;
  });
}

export function renderLiveOutput(state, els, utf8Encoder, job) {
  const vp = els.outputViewport;
  const out = job.output || { chunks: [], totalBytes: 0, truncated: false };
  const capBytes = Number(out.maxBytes) > 0 ? Number(out.maxBytes) : DEFAULT_OUTPUT_CAP_BYTES;
  const sizeText = `(${formatBytes(out.totalBytes)}${out.truncated ? `, ${formatBytes(capBytes)} cap` : ''})`;
  if (els.outputSizeBadge.textContent !== sizeText) els.outputSizeBadge.textContent = sizeText;

  if (state.lastOutputRequestId !== job.requestId || out.reset) {
    resetOutputDom(state, els);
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
    resetOutputDom(state, els);
    state.lastOutputRequestId = job.requestId;
  }

  let appended = false;
  let pendingStream = '';
  let pendingText = '';
  for (const c of chunks) {
    if (c.seq <= state.lastRenderedChunkSeq) continue;
    const stream = c.stream === 'stderr' ? 'stderr' : 'stdout';
    if (pendingStream && pendingStream !== stream) {
      appendOutText(state, vp, utf8Encoder, pendingStream, pendingText);
      pendingText = '';
    }
    pendingStream = stream;
    pendingText += String(c.text ?? '');
    state.lastRenderedChunkSeq = c.seq;
    appended = true;
  }
  if (pendingText) appendOutText(state, vp, utf8Encoder, pendingStream, pendingText);
  trimOutputDom(state, vp, capBytes);

  if (appended && state.followOutput) scheduleOutputScroll(state, els);
}
