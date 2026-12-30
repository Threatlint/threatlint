'use strict';

/** The latest runtime scans, by id: what the lists show, and the finished ones that the metrics count. */

const HISTORY_LIMIT = 25;

function createRuntimeHistory(runtime) {
  const ids = [];
  const snapshot = id => {
    try {
      return runtime.get(id);
    } catch {
      return null;
    }
  };
  return {
    add(id) {
      ids.push(id);
      if (ids.length > HISTORY_LIMIT) ids.shift();
    },
    summaries: () =>
      ids
        .map(snapshot)
        .filter(Boolean)
        .reverse()
        .map(scan => ({
          id: scan.id,
          status: scan.status,
          target: scan.target,
          startedAt: scan.startedAt,
          findings: scan.findings.length,
        })),
    finished: () => ids.map(snapshot).filter(scan => scan && scan.status !== 'running'),
  };
}

module.exports = { createRuntimeHistory };
