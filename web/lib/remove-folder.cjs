'use strict';

/**
 * Removes a folder that holds a repository someone else wrote, however deep its paths are.
 *
 *   removeFolder(folder, options)  -> Promise: removes it with all it holds, links not followed; rejects when it cannot
 *   discardFolder(folder)          -> Promise that never rejects, for a folder whose work has failed already: what
 *                                     cannot be removed is said in the log of the Workbench
 *
 * Git writes files by paths relative to the checkout, so a repository can hold one whose whole path is longer than the
 * system takes (4096 bytes on Linux, 1024 on macOS), and fs.rm, which uses whole paths, then removes nothing below it.
 * Its folders are brought up to the top then, which makes every path short. fs.rm has failed at the first such path,
 * but its other removals still run and take folders away meanwhile, so both steps are repeated, ROUNDS times at most.
 */
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { setTimeout: wait } = require('node:timers/promises');

const OPTIONS = Object.freeze({ recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
// With a name of 255 bytes below it, and one more below that, a path stays short enough on every system.
const DEEP_BYTES = 200;
// The pause grows by PAUSE_MS each round: about 10 seconds in all.
const ROUNDS = 14;
const PAUSE_MS = 100;
// What a removal says while another one runs in the same folder.
const DISTURBED = ['ENAMETOOLONG', 'ENOENT', 'ENOTEMPTY', 'EPERM'];

/**
 * Moves every folder that lies deep below root to the top of root. Its own folders are then no longer deep. One that
 * cannot be read or moved is passed over: it is gone, or the removal that follows says what is wrong with it.
 */
async function flatten(root, filesystem) {
  const folders = [root];
  while (folders.length) {
    const folder = folders.pop();
    const entries = await filesystem.readdir(folder, { withFileTypes: true }).catch(() => []);
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const inside = path.join(folder, entry.name);
      if (Buffer.byteLength(path.relative(root, inside)) <= DEEP_BYTES) {
        folders.push(inside);
        continue;
      }
      const top = path.join(root, randomUUID());
      const moved = await filesystem.rename(inside, top).then(
        () => true,
        () => false,
      );
      if (moved) folders.push(top);
    }
  }
}

async function removeFolder(folder, options = OPTIONS, filesystem = fs.promises, pause = wait) {
  for (let round = 0; ; round++) {
    try {
      return await filesystem.rm(folder, options);
    } catch (error) {
      const again = round ? DISTURBED.includes(error.code) : error.code === 'ENAMETOOLONG';
      if (!again || round === ROUNDS) throw error;
    }
    await pause(round * PAUSE_MS);
    await flatten(folder, filesystem);
  }
}

async function discardFolder(folder) {
  try {
    await removeFolder(folder);
  } catch (error) {
    console.error(`A temporary folder could not be removed (${error.code}): ${folder}`);
  }
}

module.exports = { removeFolder, discardFolder };
