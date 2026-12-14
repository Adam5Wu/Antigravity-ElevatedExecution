const OUTPUT_COALESCE_MS = 75;

// Monotonic state sequence number plus long-poll waiters woken on every change.
export function createStateBus() {
  let seq = 1;
  let timer = null;
  let closed = false;
  const waiters = new Set();

  function flush() {
    for (const waiter of [...waiters]) {
      waiters.delete(waiter);
      clearTimeout(waiter.timer);
      waiter.resolve(true);
    }
  }

  function bump() {
    clearTimeout(timer);
    timer = null;
    seq++;
    flush();
  }

  // Coalesces bursts of output into at most one bump per OUTPUT_COALESCE_MS.
  function bumpSoon() {
    if (timer || closed) return;
    timer = setTimeout(bump, OUTPUT_COALESCE_MS);
    timer.unref();
  }

  // Resolves true when state changed, false on timeout.
  function wait(ms) {
    return new Promise((resolve) => {
      const waiter = { resolve, timer: null };
      waiter.timer = setTimeout(() => {
        waiters.delete(waiter);
        resolve(false);
      }, ms);
      waiters.add(waiter);
    });
  }

  function close() {
    closed = true;
    clearTimeout(timer);
    timer = null;
    flush();
  }

  return {
    get seq() {
      return seq;
    },
    bump,
    bumpSoon,
    wait,
    close,
  };
}
