'use strict';

/**
 * Whether a clone or a checkout may start, and go on, so that one person's work cannot use up the disk. Every one
 * of them asks here, in both apps: the clone of a typed address (workspaces.cjs), a source checkout (scm.cjs), a
 * working copy (working-copies.cjs), and the checkouts of ServiceNow reviews (avit-review.cjs), of DefectDojo and
 * SonarQube reviews (scanner-batch.cjs) and of *-Shell fleet reviews (two-shell-fleet.cjs). So does the copy of a
 * workspace that a runtime scan makes (runtime-sandbox.cjs), and a copy that is fetched again (fetch-commit.cjs).
 *
 *   createDiskLimits({ budget, home, makeRoom, floorBytes }) -> {
 *     cloning(work, { wait })             runs work as one of the clones and source checkouts, of which CLONES may
 *                                         run at once; one more is refused before it starts, or with a signal as
 *                                         `wait` waits for its turn until that is aborted. Work that a limit
 *                                         stopped starts once more, from nothing, when makeRoom could remove
 *                                         something
 *     within(directory, work, { signal }) runs work(signal), which writes into directory. Refused when there is no
 *                                         room; stopped through the signal it is given when the room ends while it
 *                                         runs. Either way it rejects with a DiskLimitError once work has settled,
 *                                         and the caller removes the directory, as after any failure
 *     admit(directory)                    only asks whether there is room now
 *     close()                             stops what runs: the Workbench is closing
 *   }
 *
 * Room is two things:
 * - free space, in both apps: the file system of the directory keeps floorBytes free (FLOOR_BYTES, unless the caller
 *   says otherwise), or FLOOR_SHARE of its size when that is less.
 * - the budget of a profile, on a server that people share: what is in home may take `budget` bytes. It is a limit
 *   of the shared computer, like the memory of the container, so a person's own computer has none (null).
 *   What home holds is measured without following links and remembered for REMEMBER_MS; clones that run are counted
 *   as they grow, also while home is measured, which can take long: what they take together is over the budget
 *   whatever home holds. Nothing is refused on a remembered size: it is measured again first. What cannot be
 *   measured has no room.
 *
 * makeRoom({ enough }) removes copies of repositories that nobody uses (repository-copies.cjs) until enough()
 * answers true, and answers whether any went. It is asked before anything is written, and after a clone was stopped,
 * never while one runs: that one is stopped at once, however long making room takes.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { HttpError } = require('./http.cjs');
const { createLimiter, environmentLimit } = require('./concurrency.cjs');

const GB = 1024 ** 3;
const FLOOR_BYTES = 2 * GB;
const FLOOR_SHARE = 0.05;
const CLONES = 2;
const CHECK_MS = 2000;
const REMEMBER_MS = 60_000;
// Every file and folder counts for at least this, so millions of empty ones are not free.
const ENTRY_BYTES = 4096;
const ENTRIES_AT_ONCE = 32;

/** A clone or checkout refused or stopped by a limit. The message is for the person who started it. */
class DiskLimitError extends HttpError {
  constructor(message, status, code) {
    super(message, status);
    this.code = code;
  }
}

/** Whether a limit refused or stopped the work for want of room, which removing something can help. */
const lacksRoom = error =>
  error instanceof DiskLimitError && ['disk_full', 'storage_full'].includes(error.code);

/** The bytes a profile of a shared server may use, set by its operator (profile-workers.cjs hands it on). */
const profileBudget = () => environmentLimit('THREATLINT_PROFILE_DISK_GB', 10, 1000) * GB;

/** What an entry takes on the disk; a file with several names counts once over all of them. */
function entryBytes(stat) {
  const bytes = (stat.blocks ?? Math.ceil(stat.size / 512)) * 512;
  return Math.max(ENTRY_BYTES, stat.isDirectory() ? bytes : bytes / Math.max(1, stat.nlink));
}

/** What an entry that is gone has to say: nothing. Any other error goes on. */
function ifRemoved(error) {
  if (['ENOENT', 'ENOTDIR'].includes(error.code)) return null;
  throw error;
}

/**
 * The bytes below a folder, links not followed, a few entries at a time. It ends early once there are more than
 * `limit`, so its work is bounded by the limit. skip(file) leaves an entry out. What disappears meanwhile counts
 * for nothing; anything else that cannot be read (a path too long for the system, too many open files) rejects.
 */
async function folderBytes(
  root,
  { skip = () => false, limit = Infinity, filesystem = fs.promises } = {},
) {
  const folders = [root];
  let bytes = 0;
  const count = async files => {
    const stats = await Promise.all(files.map(file => filesystem.lstat(file).catch(ifRemoved)));
    stats.forEach((stat, index) => {
      if (!stat) return;
      bytes += entryBytes(stat);
      if (stat.isDirectory()) folders.push(files[index]);
    });
  };
  while (folders.length && bytes <= limit) {
    const folder = folders.pop();
    let files = [];
    try {
      for await (const entry of await filesystem.opendir(folder)) {
        const file = path.join(folder, entry.name);
        if (!skip(file)) files.push(file);
        if (files.length < ENTRIES_AT_ONCE) continue;
        await count(files);
        files = [];
        if (bytes > limit) break;
      }
    } catch (error) {
      ifRemoved(error);
    }
    await count(files);
  }
  return bytes;
}

/** Runs check again and again until it refuses, which it tells once, or the answered function ends it. */
function repeat(check, everyMs, onRefused) {
  let timer = null,
    ended = false;
  const next = () => {
    timer = setTimeout(async () => {
      try {
        await check();
        if (!ended) next();
      } catch (error) {
        if (!ended) onRefused(error);
      }
    }, everyMs);
  };
  next();
  return () => {
    ended = true;
    clearTimeout(timer);
  };
}

function createDiskLimits({
  budget = null,
  home = os.homedir(),
  statfs = fs.promises.statfs,
  measure = folderBytes,
  checkMs = CHECK_MS,
  now = Date.now,
  makeRoom = async () => false,
  floorBytes = FLOOR_BYTES,
} = {}) {
  const shared = budget !== null;
  const running = new Set();
  const places = createLimiter(CLONES, Infinity);
  let remembered = null,
    measuring = null;

  /** What read answers; a refusal when it fails, because then nobody knows whether there is room. */
  async function known(what, read) {
    try {
      return await read();
    } catch {
      throw new DiskLimitError(
        `${what} could not be read, so nothing was cloned or checked out.`,
        503,
        'disk_unknown',
      );
    }
  }
  const measured = (directory, options) =>
    known('The size of your Threatlint storage', () =>
      measure(directory, { ...options, limit: budget }),
    );

  async function checkFree(directory) {
    const space = await known('The free disk space', () => statfs(directory));
    const floor = Math.min(floorBytes, space.blocks * space.bsize * FLOOR_SHARE);
    if (space.bavail * space.bsize >= floor) return;
    throw new DiskLimitError(
      shared
        ? 'The disk of this server is almost full, so nothing more can be cloned or checked out. Ask an administrator of this server to free some space.'
        : `The disk is almost full, so nothing more can be cloned or checked out: ${(floor / GB).toFixed(1)} GB must stay free. Free some space, then try again.`,
      507,
      'disk_full',
    );
  }

  /**
   * Measures home without the clones that run at any moment of it, and adds those that end meanwhile, so each is
   * counted once.
   */
  function measureHome() {
    if (measuring) return measuring.done;
    const current = { apart: new Set([...running].map(task => task.directory)), ended: 0 };
    measuring = current;
    current.done = measured(home, { skip: file => current.apart.has(file) })
      .then(bytes => {
        remembered = { bytes: bytes + current.ended, at: now() };
      })
      .finally(() => {
        measuring = null;
      });
    return current.done;
  }

  const overBudget = kept => [...running].reduce((sum, task) => sum + task.bytes, kept) > budget;
  const full = () =>
    new DiskLimitError(
      `Your Threatlint storage on this server is full: it may use ${budget / GB} GB. Copies of repositories that are not in use were removed already. Delete reports or copies with changes that you no longer need, or ask an administrator of this server for more storage.`,
      507,
      'storage_full',
    );

  /** Looks at one clone alone, which is quick, so that it cannot grow far while home is measured. */
  async function checkSize(task) {
    if (!shared) return;
    task.bytes = await measured(task.directory);
    if (overBudget(0)) throw full();
  }

  async function checkBudget() {
    if (!shared) return;
    const old = !remembered || now() - remembered.at >= REMEMBER_MS;
    if (old) await measureHome();
    if (!overBudget(remembered.bytes)) return;
    if (!old) await measureHome();
    if (overBudget(remembered.bytes)) throw full();
  }

  async function checkRoom(directory) {
    await checkFree(directory);
    await checkBudget();
  }

  async function admit(directory) {
    try {
      await checkRoom(directory);
    } catch (error) {
      if (!lacksRoom(error)) throw error;
      const again = async () => {
        // A look at home that began before something went does not count.
        await measuring?.done.catch(() => {});
        await checkRoom(directory);
      };
      const enough = () =>
        again().then(
          () => true,
          () => false,
        );
      if (!(await makeRoom({ enough }))) throw error;
      await again();
    }
  }

  async function within(directory, work, { signal } = {}) {
    const controller = new AbortController();
    let refusal = null,
      watches = [];
    const stop = () => controller.abort();
    const task = { directory: path.resolve(directory), bytes: 0, stop };
    const refuse = error => {
      refusal ??= error;
      stop();
    };
    running.add(task);
    measuring?.apart.add(task.directory);
    signal?.addEventListener('abort', stop, { once: true });
    if (signal?.aborted) stop();
    try {
      await admit(task.directory);
      watches = [() => checkFree(task.directory), () => checkSize(task), checkBudget].map(check =>
        repeat(check, checkMs, refuse),
      );
      const result = await work(controller.signal);
      // What it wrote since the last look counts too.
      if (!refusal) await checkSize(task);
      if (!refusal) await checkBudget();
      if (refusal) throw refusal;
      return result;
    } catch (error) {
      throw refusal || error;
    } finally {
      for (const end of watches) end();
      signal?.removeEventListener('abort', stop);
      running.delete(task);
      if (remembered) remembered.bytes += task.bytes;
      if (measuring) measuring.ended += task.bytes;
    }
  }

  async function cloning(work, { wait } = {}) {
    if (!wait && places.active >= CLONES)
      throw new DiskLimitError(
        `${CLONES} repositories are being cloned or checked out already. Wait until one of them has finished, then try again.`,
        429,
        'clone_limit',
      );
    const attempt = async () => {
      try {
        return await work();
      } catch (error) {
        if (!lacksRoom(error) || !(await makeRoom({ enough: async () => false }))) throw error;
        return work();
      }
    };
    return places(attempt, { signal: wait });
  }

  function close() {
    for (const task of running) task.stop();
  }

  return Object.freeze({ cloning, within, admit, close });
}

module.exports = { createDiskLimits, profileBudget, folderBytes, DiskLimitError };
