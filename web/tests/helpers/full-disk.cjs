'use strict';

/**
 * The disk limits of a Workbench (lib/disk-limits.cjs) that never have room: what a caller must do when a clone or
 * checkout is refused. `asked` counts the questions, and { room: n } says yes to the first n.
 */
const { DiskLimitError } = require('../../lib/disk-limits.cjs');

const FULL = 'The synthetic disk is full.';

function fullDisk({ room = 0 } = {}) {
  const ask = async () => {
    if (limits.asked++ >= room) throw new DiskLimitError(FULL, 507, 'storage_full');
  };
  const limits = {
    asked: 0,
    cloning: work => work(),
    close() {},
    admit: ask,
    within: async (_directory, work, { signal = new AbortController().signal } = {}) => {
      await ask();
      return work(signal);
    },
  };
  return limits;
}

module.exports = { fullDisk, FULL };
