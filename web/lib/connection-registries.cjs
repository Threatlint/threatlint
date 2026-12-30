'use strict';

/**
 * The registries of saved connections (integration-management.cjs), one for each folder: this computer's own, or
 * each organization's and person's on the web gateway. The routes that change one and the runs that read it ask
 * here, so that both have the same.
 *
 * at(directory) opens the folder's registry when it is first asked for, never before: opening makes the folder,
 * reads the file and may make its key. One that cannot be opened throws, is not kept, and is tried again the next
 * time. Without a directory it is the one in memory.
 */
const { createManagementStore } = require('./integration-management.cjs');

function createConnectionRegistries({ documents } = {}) {
  const stores = new Map();
  function at(directory) {
    const key = directory || 'memory';
    if (!stores.has(key)) stores.set(key, createManagementStore(directory, { documents }));
    return stores.get(key);
  }
  return { stores, at };
}

module.exports = { createConnectionRegistries };
