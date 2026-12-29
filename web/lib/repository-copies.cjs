'use strict';

/**
 * The copies of repositories that ThreatLint fetched for its workspaces: who uses one now, its removal after the last
 * scan, and getting the files again, at the same path and the same commit, when somebody needs them.
 *
 *   createRepositoryCopies({ store, directory, restoreSource, diskLimits, lookup, execFile, now, log }) -> {
 *     use(session, { scan, signal, work, onFetch })   Promise of release(): the files are here, and stay until then.
 *                                  work: what the caller's work is for, as it was when it started (work-scope.cjs).
 *                                  onFetch({ name }): they have to be fetched, which takes a while
 *     hold(session, { scan })      release(): only counts, for work that waits
 *     fetchAhead(sessions, { signal, work })   Promise: gets the files that are away, one after the other
 *     visit(session, { scan })     an AI tool used it: a hold that ends one quiet hour later
 *     available(session)           whether work on it can begin: the files are here, or it is a copy, whose files
 *                                  use() gets again, or says why it cannot
 *     state(session)               null for what is no copy, else { files: 'here' | 'away' | 'kept', reason }: the
 *                                  reason is one of KEPT; with 'away' it says that nothing can fetch them again
 *     discard(session)             Promise: a person confirmed that a copy goes, with all that is in it
 *     makeRoom({ enough })         Promise of whether any went: copies that nobody uses, the least recently used
 *                                  first, until enough() answers true (disk-limits.cjs)
 *     sweep()                      Promise: removes what nobody used for two days, and what a crash left. It answers
 *                                  whether every copy could be looked at
 *     start(), close()             sweep() now and every two days; close() stops all of it
 *   }
 *
 * store is the whole one, not that of a scope: the copies of every organization count. NO_COPIES is what a service
 * gets that is made without them: every folder is where it is.
 *
 * A folder that a person opened is never changed. Only what isRepositoryCopy() (workspaces.cjs) knows is ever renamed
 * or deleted, only when no other workspace lies in it, and only when it is exactly what was fetched
 * (untouched-copy.cjs) and the way back is saved. For every other workspace use() and hold() only count.
 *
 * A removal first gives the folder the name threatlint-aside-, looks at it once more, and then calls it
 * threatlint-gone- and deletes it. So a crash leaves names that say what to do: the first comes back, the second is
 * deleted. A fetch works in threatlint-fetch-, and the folder gets its own name only when it is complete.
 *
 * Several processes can share the saved workspaces (the desktop app, npm start, a stdio MCP server): each marks the
 * folders that it uses with a file beside the repository, which names it (shared-records.cjs owner).
 */
const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: wait } = require('node:timers/promises');
const { execFileTree } = require('./child-lifecycle.cjs');
const { whenReleased, writeFileAtomic } = require('./atomic-file.cjs');
const { checkAbort } = require('./concurrency.cjs');
const { FOR_COPIES } = require('./copy-settings.cjs');
const { fetchCommit } = require('./fetch-commit.cjs');
const { HttpError } = require('./http.cjs');
const { discardFolder } = require('./remove-folder.cjs');
const { folderKey, isMissing, liesIn, mountedStorageDirectory } = require('./repo-store.cjs');
const { gitEnvironment } = require('./scm.cjs');
const { createOwner, isGone } = require('./shared-records.cjs');
const { createStore } = require('./store.cjs');
const { createTurns } = require('./turns.cjs');
const { clonedFrom, untouchedCopy } = require('./untouched-copy.cjs');
const {
  cloneAddress,
  cloneEnvironment,
  isRepositoryCopy,
  localGitEnvironment,
  sameFolder,
} = require('./workspaces.cjs');

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const TWO_DAYS = 48 * HOUR;
const CLOSE_MS = 5000;
/** How often another process is looked at that fetches or checks the same copy. */
const LOOK_MS = 200;
const GIT_MS = 300_000;
const GIT_OUTPUT = 1024 * 1024;

const ASIDE = 'threatlint-aside-';
const GONE = 'threatlint-gone-';
const FETCH = 'threatlint-fetch-';
const MARK = /^\.threatlint-use-[0-9a-f-]{36}\.json$/;
const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/** Why a copy is kept, as state() says it. */
const KEPT = Object.freeze({
  changed: 'changed', // not exactly the commit: it may hold work that is saved nowhere else
  unknownOrigin: 'unknown_origin', // nothing says where it came from
  opened: 'opened', // a person also opened it as a workspace of its own
  openedInside: 'opened_inside', // the same for a folder in it, or the one around the repository
});

/** The files that a *-Shell fleet review collected: no repository, so nothing can fetch them again. */
const isCollected = copy => copy.provenance?.kind === 'xshell-collection';
const isConnected = copy => Boolean(copy.provenance) && !isCollected(copy);
/** A folder beside the copy, for one step of its removal or of a fetch. */
const beside = (copy, prefix) =>
  path.join(path.dirname(copy.tempDir), prefix + copy.tempDir.slice(-6));

/** 'folder', 'missing', or 'other': a link, a file, or what cannot be read. Links are not followed. */
function kindOf(place) {
  try {
    return fs.lstatSync(place).isDirectory() ? 'folder' : 'other';
  } catch (error) {
    return isMissing(error) ? 'missing' : 'other';
  }
}
const isFolder = place => kindOf(place) === 'folder';
const noStorage = () =>
  new HttpError(
    'Repository storage is unavailable. Check local disk space and folder permissions.',
    503,
  );

/** Whether folder is outer or in it. What cannot be told counts as yes, so nothing is removed for it. */
function isIn(folder, outer) {
  try {
    return liesIn(folder, outer);
  } catch (error) {
    return !isMissing(error);
  }
}

const reasonOf = error => (error instanceof HttpError ? error.message : error.code || error.name);

/** Renames a folder that nobody uses. On Windows a virus scanner can hold one for a moment. */
async function move(from, to) {
  for (let left = 20; ; left--) {
    try {
      return fs.renameSync(from, to);
    } catch (error) {
      if (!left || !['EACCES', 'EBUSY', 'EPERM'].includes(error.code)) throw error;
    }
    await wait(100);
  }
}

function createRepositoryCopies({
  store,
  directory = store.directory,
  restoreSource,
  diskLimits,
  lookup,
  execFile = execFileTree,
  now = Date.now,
  log = message => console.error(message),
}) {
  const owner = createOwner();
  const ownMark = `.threatlint-use-${owner.name.id}.json`;
  const inTurn = createTurns();
  const closing = new AbortController();
  /** What uses a folder now: { folder, copy: the id of the copy it lies in, scan, visit }. */
  const holds = new Set();
  /** The copies that a scan used and that were not looked at since. */
  const scanned = new Set();
  /** The copies that this process checks or moves now: their mark says so. */
  const removing = new Set();
  /** By copy: the quiet hour of the AI tools that used it. */
  const visits = new Map();
  /** By copy: the one fetch that all who need its files wait for. */
  const fetches = new Map();
  const running = new Set();
  let timer = null,
    sweeping = null;

  /** One piece of work on a copy after the other; close() waits for it. */
  function onCopy(copy, work) {
    const done = inTurn(copy.tempDir, work);
    const settled = done.then(
      () => running.delete(settled),
      () => running.delete(settled),
    );
    running.add(settled);
    return done;
  }

  // What is known of a copy, as two files: 'origin', { url, branch, tag, commit } of a typed address, which is the only
  // way back to its files, and 'use', { usedAt, kept }. In a list for all copies, which each process writes whole, one
  // of them could lose the origin that another has just saved.
  const notes = directory ? path.join(directory, 'repository-copies') : null;
  /** The same by the names of the files, for a Workbench that keeps nothing on disk. */
  const unsaved = new Map();
  const fileOf = (copy, what) => `${copy.id}.${what}.json`;
  function known(copy, what) {
    const name = fileOf(copy, what);
    if (!notes) return unsaved.get(name) ?? {};
    try {
      return JSON.parse(whenReleased(() => fs.readFileSync(path.join(notes, name), 'utf8')));
    } catch {
      return {};
    }
  }
  /** Saves fields; false when that is not possible, and then nothing may be removed, unless a person confirmed it. */
  function note(copy, what, fields) {
    const name = fileOf(copy, what);
    const next = { ...known(copy, what), ...fields };
    if (!notes) return Boolean(unsaved.set(name, next));
    try {
      fs.mkdirSync(notes, { recursive: true, mode: 0o700 });
      const text = JSON.stringify(next);
      writeFileAtomic(path.join(notes, name), text, { ifModeRefused: 'continue' });
      return true;
    } catch (error) {
      log(
        `What is known of a copy of a repository could not be saved (${error.code || error.name}).`,
      );
      return false;
    }
  }
  const usedAt = copy => known(copy, 'use').usedAt ?? 0;
  const lastUse = copy => Math.max(usedAt(copy), copy.updatedAt ?? 0);
  function touch(copy) {
    if (now() - usedAt(copy) >= HOUR) note(copy, 'use', { usedAt: now() });
  }

  const copies = () => [...store.sessions.values()].filter(isRepositoryCopy);
  /** 'here', 'away', 'empty': the folder without the repository, or 'other': no copy after all. */
  function filesOf(copy) {
    const outer = kindOf(copy.tempDir);
    const inner = outer === 'folder' ? kindOf(copy.repoPath) : outer;
    if (inner === 'folder') return 'here';
    if (inner === 'other') return 'other';
    return outer === 'folder' ? 'empty' : 'away';
  }
  /** Whether a review can read it. Without .git it is only what a program saved at that place after the copy went. */
  const isWhole = copy =>
    filesOf(copy) === 'here' && (isCollected(copy) || isFolder(path.join(copy.repoPath, '.git')));
  /** The copy that a workspace lies in: itself, or one that a person opened as a second workspace. */
  function copyOf(session) {
    if (isRepositoryCopy(session)) return filesOf(session) === 'other' ? null : session;
    if (session.isTempRepo) return null; // the folder of one run
    const place = folderKey(session.repoPath) + path.sep;
    return copies().find(copy => place.startsWith(folderKey(copy.tempDir) + path.sep)) ?? null;
  }
  function nameOf(copy) {
    if (copy.provenance?.repository) return copy.provenance.repository;
    const { url } = known(copy, 'origin');
    return url ? new URL(url).pathname.replace(/^\/|(?:\.git)?\/?$/g, '') : 'this repository';
  }

  /** The marks in a folder: who uses it, and whether that process still lives. */
  function marksIn(folder) {
    return fs
      .readdirSync(folder)
      .filter(name => MARK.test(name) && name !== ownMark)
      .map(name => {
        const place = path.join(folder, name);
        try {
          const mark = JSON.parse(fs.readFileSync(place, 'utf8'));
          return { ...mark, place, alive: !isGone(mark.owner) };
        } catch {
          return { place, alive: isYoung(place) }; // it may be written right now
        }
      });
  }
  function isYoung(place) {
    try {
      return Date.now() - fs.lstatSync(place).mtimeMs < MINUTE;
    } catch {
      return false;
    }
  }
  const isMarked = folder => marksIn(folder).some(mark => mark.alive);
  const writeMark = (folder, fields) =>
    fs.writeFileSync(path.join(folder, ownMark), JSON.stringify({ owner: owner.name, ...fields }), {
      mode: 0o600,
    });
  /** Brings this process's mark up to date. That of a scan stays when the Workbench closes: the next pass sees it. */
  function mark(copy) {
    if (removing.has(copy.id) || filesOf(copy) !== 'here') return;
    const scan = scanned.has(copy.id);
    try {
      if ([...holds].some(held => held.copy === copy.id)) writeMark(copy.tempDir, { scan });
      else if (!(scan && closing.signal.aborted))
        fs.rmSync(path.join(copy.tempDir, ownMark), { force: true });
    } catch (error) {
      log(`A copy of a repository could not be marked as in use (${error.code}).`);
    }
  }

  function take(session, { scan = false, visit: isVisit = false } = {}) {
    const copy = copyOf(session);
    const held = { folder: session.repoPath, copy: copy?.id, scan, visit: isVisit };
    holds.add(held);
    if (copy) {
      if (scan && !isCollected(copy)) scanned.add(copy.id);
      touch(copy);
      mark(copy);
    }
    return function release() {
      if (!holds.delete(held)) return;
      if (copy) {
        touch(copy);
        mark(copy);
      }
      // Also the copies in a folder that this one lies above.
      for (const id of scanned) {
        const done = store.sessions.get(id);
        if (!done) scanned.delete(id);
        else if (!closing.signal.aborted && !inUse(done)) void remove(done);
      }
    };
  }
  const hold = (session, { scan } = {}) => take(session, { scan });

  /** The copy was looked at after its scan. One that uses it now, or waits for its files, has its own look coming. */
  function forgetScan(copy) {
    if (![...holds].some(held => held.copy === copy.id && held.scan)) scanned.delete(copy.id);
  }

  /** Whether somebody uses a copy, which is at `at`: at it, in it, or a folder above it. */
  function inUse(copy, { visits: counted = true, at = copy.tempDir } = {}) {
    return [...holds].some(held => {
      if (held.visit && !counted) return false;
      if (held.copy) return held.copy === copy.id;
      return isIn(held.folder, at) || isIn(at, held.folder);
    });
  }

  /** Which of KEPT another workspace in the copy is, or null. */
  function openedIn(copy) {
    let found = null;
    for (const other of store.sessions.values()) {
      if (other.id === copy.id) continue;
      for (const folder of [other.repoPath, other.tempDir]) {
        if (!folder || !isIn(folder, copy.tempDir)) continue;
        if (!sameFolder(folder, copy.repoPath)) return KEPT.openedInside;
        found = KEPT.opened;
      }
    }
    return found;
  }

  const localGit = (copy, root) => (args, options) =>
    execFile('git', args, {
      env: isConnected(copy) ? gitEnvironment(root) : localGitEnvironment(root),
      signal: closing.signal,
      timeout: GIT_MS,
      maxBuffer: GIT_OUTPUT,
      windowsHide: true,
      ...options,
    });

  /** Whether the copy, which is at root now, is exactly what was fetched from source: see sourceOf(). */
  async function isUntouched(copy, root, source) {
    const name = path.basename(copy.repoPath);
    const repoPath = path.join(root, name);
    try {
      if (!fs.readdirSync(root).every(entry => entry === name || MARK.test(entry))) return false;
      if (!isCollected(copy))
        return await untouchedCopy({
          git: localGit(copy, root),
          repoPath,
          commit: source.commit,
          url: source.url,
          tag: source.tag && source.branch,
        });
      // The workspace was made when all files had been collected. The clock of the files can be a little ahead.
      for (const entry of ['', ...(await fs.promises.readdir(repoPath, { recursive: true }))]) {
        const { mtimeMs } = await fs.promises.lstat(path.join(repoPath, entry));
        if (mtimeMs > copy.createdAt + 1000) return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Where a copy came from: its provenance, or for a typed address { url, branch, tag, commit }, and {} when that is
   * unknown. What was saved counts before what .git says now, and there only what the clone itself wrote: a person can
   * have changed the rest. It never holds a credential.
   */
  async function sourceOf(copy) {
    if (copy.provenance) return copy.provenance;
    const saved = known(copy, 'origin');
    if (COMMIT.test(saved.commit)) return saved;
    try {
      const read = async key => {
        const args = [
          `--git-dir=${path.join(copy.repoPath, '.git')}`,
          'config',
          '--local',
          '--get',
        ];
        const { stdout } = await localGit(copy, copy.tempDir)([...args, key], {
          cwd: copy.repoPath,
        });
        return stdout.trim();
      };
      const { url, commit } = clonedFrom(copy.repoPath);
      const [, kind, branch] = /^\+refs\/(heads|tags)\/([^:]+):/.exec(
        await read('remote.origin.fetch'),
      );
      const { href, search, hash } = cloneAddress(url, branch);
      if (search || hash || !COMMIT.test(commit)) return {};
      return { url: href, branch, commit, tag: kind === 'tags' };
    } catch {
      return {};
    }
  }
  /** Whether enough is known to fetch the files again. */
  function hasWayBack(copy, source = copy.provenance ?? known(copy, 'origin')) {
    if (isCollected(copy)) return false;
    if (!isConnected(copy)) return COMMIT.test(source.commit);
    const { provider, repository, webUrl, branch, commit } = source;
    return Boolean(provider && repository && webUrl && branch) && COMMIT.test(commit);
  }

  /**
   * What a crash or another process left beside a copy. Answers false while another process that lives fetches or
   * checks it, or was just faster here: then look again. Only for the copies of saved workspaces, by their names: the
   * temporary folder is never searched.
   */
  const recover = copy =>
    lookBeside(copy).catch(error => {
      if (isMissing(error)) return false;
      throw error;
    });
  async function lookBeside(copy) {
    const [aside, gone, fetched] = [ASIDE, GONE, FETCH].map(prefix => beside(copy, prefix));
    // First, because it can take long: another process may fetch the copy meanwhile.
    if (isFolder(gone)) await discardFolder(gone);
    if (isFolder(aside)) {
      if (isMarked(aside)) return false;
      if (kindOf(copy.tempDir) === 'missing') await move(aside, copy.tempDir);
      else if (!isWhole(copy))
        throw new HttpError(
          `The files of ${nameOf(copy)} are in ${aside}, because something else was saved in ${copy.tempDir}. Move that away, then try again.`,
          409,
        );
    }
    if (filesOf(copy) === 'here' && marksIn(copy.tempDir).some(one => one.alive && one.removing))
      return false;
    if (isFolder(fetched)) {
      const isNamed = fs.readdirSync(fetched).some(name => MARK.test(name));
      if (isNamed ? isMarked(fetched) : isYoung(fetched)) return false;
      try {
        // At once, so that the removal never meets the fetch that another process begins there next.
        fs.renameSync(fetched, gone);
      } catch {
        return false;
      }
      await discardFolder(gone);
    }
    return true;
  }

  /** Answers 'gone', 'kept', or 'busy': in use, or not possible now. */
  async function removeNow(copy, person) {
    const { signal } = closing;
    const isFree = at => !signal.aborted && !inUse(copy, { visits: !person, at }) && !isMarked(at);
    // A person may remove a copy that is open twice, not one with another workspace inside.
    const opened = () => {
      const reason = openedIn(copy);
      return person && reason === KEPT.opened ? null : reason;
    };
    const stay = reason => {
      if (signal.aborted) return 'busy';
      forgetScan(copy);
      if (known(copy, 'use').kept !== reason) {
        note(copy, 'use', { kept: reason });
        log(`${path.basename(copy.tempDir)} is kept (${reason}).`);
      }
      return 'kept';
    };
    if (!(await recover(copy))) return 'busy';
    if (filesOf(copy) !== 'here') {
      forgetScan(copy);
      return 'gone';
    }
    if (!isFree(copy.tempDir)) return 'busy';
    const before = opened();
    if (before) return stay(before);
    removing.add(copy.id);
    try {
      writeMark(copy.tempDir, { scan: true, removing: true });
    } catch (error) {
      // A person who deletes a copy may do so because the disk is full, and then nothing can be written.
      if (!person) throw error;
    }
    const source = await sourceOf(copy);
    if (!person && !isCollected(copy) && !hasWayBack(copy, source)) return stay(KEPT.unknownOrigin);
    if (!person && !(await isUntouched(copy, copy.tempDir, source))) return stay(KEPT.changed);
    const saveNotes = () =>
      (copy.provenance || note(copy, 'origin', source)) && note(copy, 'use', { kept: undefined });
    const isSaved = saveNotes();
    if (!isSaved && !person) return 'busy';

    // From here to the rename nothing is waited for, so nobody can come in between.
    store.refresh();
    const since = opened();
    if (since) return stay(since);
    if (!isFree(copy.tempDir)) return 'busy';
    const aside = beside(copy, ASIDE);
    try {
      fs.renameSync(copy.tempDir, aside);
    } catch {
      return 'busy'; // On Windows: a program has a file in it open.
    }
    // A file that was saved while the first look ran is seen now.
    const untouched = person || (await isUntouched(copy, aside, source));
    if (!untouched || !isFree(aside)) {
      await move(aside, copy.tempDir);
      return untouched ? 'busy' : stay(KEPT.changed);
    }
    const gone = beside(copy, GONE);
    await move(aside, gone);
    forgetScan(copy);
    await discardFolder(gone);
    if (!isSaved) saveNotes(); // A disk that was full has room now.
    return 'gone';
  }
  function remove(copy, { person = false } = {}) {
    const work = () =>
      removeNow(copy, person).finally(() => {
        removing.delete(copy.id);
        mark(copy);
      });
    return onCopy(copy, work).catch(error => {
      if (person && error instanceof HttpError) throw error;
      log(`${path.basename(copy.tempDir)} could not be removed (${reasonOf(error)}).`);
      return 'busy';
    });
  }

  /** Fetches the commit into folder; false when the server no longer has it. */
  async function getCommit(copy, folder, { signal, work }) {
    if (isConnected(copy)) return restoreSource(copy, { work, tempDir: folder, signal });
    const { url, branch, tag, commit } = known(copy, 'origin');
    const environment = await cloneEnvironment(cloneAddress(url, branch), lookup);
    const git = (args, { cwd, signal: stopped }) =>
      execFile('git', [...FOR_COPIES, ...args], {
        cwd,
        env: environment(folder),
        signal: stopped,
        timeout: GIT_MS,
        maxBuffer: GIT_OUTPUT,
        windowsHide: true,
      });
    const repoPath = path.join(folder, path.basename(copy.repoPath));
    const asked = { git, diskLimits, directory: folder, repoPath, url, branch, tag, commit };
    try {
      return await fetchCommit({ ...asked, depth: 20, signal });
    } catch (error) {
      if (error instanceof HttpError || signal.aborted) throw error;
      throw new HttpError(
        `The files of ${nameOf(copy)} could not be fetched again. Check network access and your Git credentials, then try again.`,
        502,
      );
    }
  }
  /** Fetches a copy into its folder, unless another process has just begun to. */
  async function fetchAgain(copy, { signal, work }) {
    const name = nameOf(copy);
    if (!hasWayBack(copy))
      throw new HttpError(
        isCollected(copy)
          ? 'The collected files were removed because nobody used them for two days, or to make room. Start the review again to collect them.'
          : `The files of ${name} are gone, and Threatlint cannot tell where they came from. Clone the repository again as a new workspace.`,
        410,
      );
    if (filesOf(copy) !== 'away') {
      const entries = fs.readdirSync(copy.tempDir);
      if (!entries.every(entry => MARK.test(entry)))
        throw new HttpError(
          `The files of ${name} cannot be fetched again: something else is in ${copy.tempDir}. Move it away, then try again.`,
          409,
        );
      for (const entry of entries) fs.rmSync(path.join(copy.tempDir, entry), { force: true });
      fs.rmdirSync(copy.tempDir);
    }
    const folder = beside(copy, FETCH);
    try {
      if (!mountedStorageDirectory(path.dirname(folder))) throw new Error('not mounted');
      fs.mkdirSync(folder, { mode: 0o700 });
    } catch (error) {
      if (error.code === 'EEXIST') return;
      throw noStorage();
    }
    try {
      writeMark(folder, { scan: scanned.has(copy.id) });
      const attempt = async () => {
        await discardFolder(path.join(folder, path.basename(copy.repoPath)));
        return getCommit(copy, folder, { signal, work });
      };
      if (!(await diskLimits.cloning(attempt, { wait: signal }))) {
        const { commit } = copy.provenance ?? known(copy, 'origin');
        throw new HttpError(
          `The commit ${commit.slice(0, 7)} of ${name} is no longer on its server, so its files cannot be fetched again. Clone the repository again as a new workspace.`,
          410,
        );
      }
      checkAbort(signal);
      await move(folder, copy.tempDir).catch(() => {
        throw noStorage();
      });
    } catch (error) {
      await discardFolder(folder);
      throw error;
    }
  }
  /** Makes sure that the files of a copy are here. It waits for another process that checks or fetches them. */
  async function bring(copy, { signal, work, onFetch }) {
    checkAbort(signal);
    for (;;) {
      if (await recover(copy)) {
        if (!isWhole(copy)) {
          onFetch();
          await fetchAgain(copy, { signal, work });
        }
        // Looked at once more after the mark: another process may have moved the folder just before it.
        mark(copy);
        if (isWhole(copy)) return;
      }
      await wait(LOOK_MS, undefined, { signal });
    }
  }
  /** bring(), once for all who need the copy at the same time; it is stopped when the last of them has gone. */
  async function present(copy, { signal, work = null, onFetch }) {
    checkAbort(signal);
    let shared = fetches.get(copy.id);
    if (!shared) {
      const controller = new AbortController();
      const listeners = new Set();
      shared = { waiting: 0, controller, listeners, event: null };
      const tell = () => {
        if (shared.event) return;
        shared.event = { name: nameOf(copy) };
        for (const listener of listeners) listener(shared.event);
      };
      const stop = AbortSignal.any([controller.signal, closing.signal]);
      shared.done = onCopy(copy, () => bring(copy, { signal: stop, work, onFetch: tell }));
      fetches.set(copy.id, shared);
    }
    const { controller, done, event, listeners } = shared;
    if (onFetch) {
      listeners.add(onFetch);
      if (event) onFetch(event);
    }
    shared.waiting++;
    let onAbort;
    const stopped = new Promise((_resolve, reject) => {
      onAbort = () => reject(Object.assign(new Error('Run cancelled'), { name: 'AbortError' }));
      signal?.addEventListener('abort', onAbort, { once: true });
    });
    try {
      await Promise.race([done, stopped]);
    } finally {
      signal?.removeEventListener('abort', onAbort);
      listeners.delete(onFetch);
      if (--shared.waiting === 0) {
        controller.abort();
        fetches.delete(copy.id);
      }
    }
  }

  async function use(session, { scan, signal, work, onFetch } = {}) {
    const release = take(session, { scan });
    try {
      const copy = copyOf(session);
      if (copy) await present(copy, { signal, work, onFetch });
      return release;
    } catch (error) {
      release();
      throw error;
    }
  }

  async function fetchAhead(sessions, { signal, work } = {}) {
    for (const session of sessions) {
      if (signal?.aborted) return;
      // One that fails says so when its own turn comes.
      await use(session, { signal, work }).then(
        release => release(),
        () => {},
      );
    }
  }

  function visit(session, { scan } = {}) {
    const copy = copyOf(session);
    if (!copy) return;
    const before = visits.get(copy.id);
    const release = take(session, { scan, visit: true });
    const quiet = setTimeout(() => {
      visits.delete(copy.id);
      release();
    }, HOUR);
    quiet.unref?.();
    visits.set(copy.id, { quiet, release });
    if (!before) return;
    clearTimeout(before.quiet);
    before.release();
  }

  function available(session) {
    const copy = copyOf(session);
    return (copy && filesOf(copy) !== 'here') || fs.existsSync(session.repoPath);
  }
  /** Also while it is looked at under another name, it is here. */
  const isHere = copy => filesOf(copy) === 'here' || isFolder(beside(copy, ASIDE));
  function state(session) {
    if (!isRepositoryCopy(session) || filesOf(session) === 'other') return null;
    if (!isHere(session))
      return { files: 'away', ...(hasWayBack(session) ? {} : { reason: KEPT.unknownOrigin }) };
    const isBroken = filesOf(session) === 'here' && !isWhole(session);
    const reason = isBroken ? KEPT.changed : known(session, 'use').kept;
    return reason ? { files: 'kept', reason } : { files: 'here' };
  }

  async function discard(session) {
    if (state(session) === null)
      throw new HttpError('Threatlint removes only the copies of repositories that it made.', 409);
    // Not after a fetch or a review that runs: the person would wait for it, only to be refused.
    const answer = inUse(session, { visits: false })
      ? 'busy'
      : await remove(session, { person: true });
    if (answer === 'gone') return;
    throw new HttpError(
      answer === 'kept'
        ? 'A folder of this copy is open as a workspace of its own, so the copy is kept.'
        : 'This copy is in use. Wait until the work on it has ended and close programs that have its files open, then try again.',
      409,
    );
  }

  async function makeRoom({ enough }) {
    let any = false;
    const byUse = copies()
      .map(copy => ({ copy, at: lastUse(copy) }))
      .sort((one, other) => one.at - other.at);
    for (const { copy } of byUse) {
      if (filesOf(copy) !== 'here' || inUse(copy)) continue;
      if (await enough()) break;
      // Asked again: a removal behind a fetch that waits for a place would never end.
      if (!inUse(copy) && (await remove(copy)) === 'gone') any = true;
    }
    return any;
  }

  async function lookAt(copy) {
    if (!(await onCopy(copy, () => recover(copy))) || filesOf(copy) !== 'here') return;
    const dead = marksIn(copy.tempDir).filter(one => !one.alive);
    // Its scan was cut off by a crash, or by the end of the Workbench.
    if (!isCollected(copy) && dead.some(one => one.scan)) scanned.add(copy.id);
    if (scanned.has(copy.id) || now() - lastUse(copy) >= TWO_DAYS) await remove(copy);
    for (const { place } of dead) fs.rmSync(place, { force: true });
  }
  async function pass() {
    let isDone = true;
    store.refresh();
    for (const copy of copies()) {
      if (closing.signal.aborted) return false;
      try {
        await lookAt(copy);
      } catch (error) {
        isDone = false;
        log(`${path.basename(copy.tempDir)} could not be cleaned up (${reasonOf(error)}).`);
      }
    }
    if (!notes || !isFolder(notes)) return isDone;
    const names = fs.readdirSync(notes);
    // After the names: one of them may be of a new workspace. Not refresh(), which does not say when it could not read.
    const saved = createStore(directory).sessions;
    for (const name of names) {
      const [id] = name.split('.');
      if (!saved.has(id) && !store.sessions.has(id))
        fs.rmSync(path.join(notes, name), { force: true });
    }
    return isDone;
  }
  function sweep() {
    sweeping ??= pass()
      .catch(error => {
        log(`Copies of repositories were not cleaned up (${reasonOf(error)}).`);
        return false;
      })
      .finally(() => {
        sweeping = null;
      });
    return sweeping;
  }

  function start() {
    void sweep();
    timer = setInterval(sweep, TWO_DAYS);
    timer.unref?.();
  }
  async function close() {
    closing.abort();
    clearInterval(timer);
    for (const { quiet } of visits.values()) clearTimeout(quiet);
    const late = new AbortController();
    await Promise.race([
      Promise.all(running),
      wait(CLOSE_MS, undefined, { signal: late.signal }).catch(() => {}),
    ]);
    late.abort();
    owner.release();
  }

  return Object.freeze({
    use,
    hold,
    fetchAhead,
    visit,
    available,
    state,
    discard,
    makeRoom,
    sweep,
    start,
    close,
  });
}

const NO_COPIES = Object.freeze({
  use: async () => () => {},
  hold: () => () => {},
  fetchAhead: async () => {},
  visit() {},
  available: session => fs.existsSync(session.repoPath),
});

module.exports = { createRepositoryCopies, NO_COPIES, KEPT };
