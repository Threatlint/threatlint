'use strict';

/**
 * Turns by key. createTurns() -> take(key, work): runs work after all earlier work with the same key has
 * ended, however it ended, and answers or throws as it does. A key without work leaves nothing behind.
 */
function createTurns() {
  /** By key: the end of the last work that waits or runs. */
  const last = new Map();
  return function take(key, work) {
    const running = (last.get(key) ?? Promise.resolve()).then(work);
    const settled = running.then(
      () => undefined,
      () => undefined,
    );
    last.set(key, settled);
    void settled.then(() => {
      if (last.get(key) === settled) last.delete(key);
    });
    return running;
  };
}

module.exports = { createTurns };
