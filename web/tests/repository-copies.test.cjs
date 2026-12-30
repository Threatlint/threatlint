'use strict';

/**
 * Feature: the copies of repositories go after each scan and come back when they are needed
 * (lib/repository-copies.cjs). Real git on made-up repositories; the clones are those of workspaces.cjs. A second
 * Workbench on the same saved workspaces stands for another process: each has an owner of its own.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: pause } = require('node:timers/promises');
const { createDiskLimits } = require('../lib/disk-limits.cjs');
const { createRepositoryCopies } = require('../lib/repository-copies.cjs');
const { createStore } = require('../lib/store.cjs');
const { createWorkspaces } = require('../lib/workspaces.cjs');
const { repositoryServer } = require('./helpers/repository-copies.cjs');
const { git } = require('./helpers/test-git.cjs');
const { until } = require('./helpers/wait.cjs');

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const SCAN = { scan: true };

/** A server, the saved workspaces, and Workbenches over them; `clock` is what they take for the time. */
function world(t) {
  const server = repositoryServer(t);
  const state = path.join(server.root, 'state');
  const clock = { now: Date.now() };
  const log = [];
  function workbench(options = {}) {
    const store = createStore(state);
    const copies = createRepositoryCopies({
      store,
      diskLimits: createDiskLimits({
        statfs: async () => ({ bsize: 4096, blocks: 1e9, bavail: 1e9 }),
      }),
      execFile: server.execFile,
      now: () => clock.now,
      log: line => log.push(line),
      ...options,
    });
    t.after(() => copies.close());
    return { store, copies, open: repoPath => createWorkspaces({ store }).open({ repoPath }) };
  }
  return { server, state, clock, log, workbench, ...workbench() };
}
/** A world with one clone, which a scan has just used. */
async function scanned(t, options) {
  const w = world(t);
  const copy = await w.server.clone(w.store, options);
  return { ...w, copy, commit: head(copy.repoPath) };
}
const head = repoPath => git(repoPath, ['rev-parse', 'HEAD']).trim();
const beside = (copy, step) =>
  path.join(path.dirname(copy.tempDir), `threatlint-${step}-${copy.tempDir.slice(-6)}`);
const isGone = ({ tempDir }) => !fs.existsSync(tempDir);
const gone = copy =>
  until(
    () =>
      isGone(copy) && !fs.existsSync(beside(copy, 'aside')) && !fs.existsSync(beside(copy, 'gone')),
    'the copy to go',
  );
const kept = (copies, copy, reason) =>
  until(() => copies.state(copy).reason === reason, `the copy to be kept: ${reason}`);
async function scan(copies, session) {
  const release = await copies.use(session, SCAN);
  release();
}
/** Removes the copy as after a scan. */
async function removed({ copies, copy }) {
  await scan(copies, copy);
  await gone(copy);
}
/** The files with what is known of the copies. */
const KNOWN = 'repository-copies';
const known = state => fs.readdirSync(path.join(state, KNOWN)).sort();
/** What a process that crashed left in a folder that it used. */
const deadMark = fields =>
  JSON.stringify({ owner: { id: crypto.randomUUID(), pid: process.pid, uptime: 0 }, ...fields });
const MARK = '.threatlint-use-00000000-0000-4000-8000-000000000000.json';

describe('Feature: a copy goes after the last scan', () => {
  it('Scenario: Given a clone, when a scan of it has ended, then the files are gone, and the workspace gets the same commit at the same path again, although the branch moved on', async t => {
    const { server, copies, copy, commit } = await scanned(t);
    assert.deepEqual(copies.state(copy), { files: 'here' });
    await removed({ copies, copy });
    assert.deepEqual([copies.state(copy), copies.available(copy)], [{ files: 'away' }, true]);

    assert.notEqual(server.commit({ 'app.js': 'newer\n' }), commit);
    const events = [];
    const release = await copies.use(copy, { ...SCAN, onFetch: event => events.push(event) });
    assert.deepEqual(events, [{ name: 'team/app' }]);
    assert.equal(head(copy.repoPath), commit);
    assert.equal(git(copy.repoPath, ['rev-parse', '--abbrev-ref', 'HEAD']).trim(), 'main');
    assert.equal(fs.readFileSync(path.join(copy.repoPath, 'app.js'), 'utf8'), 'one\n');
    assert.equal(fs.existsSync(beside(copy, 'fetch')), false);
    // The copy that was fetched again goes like the first one.
    release();
    release();
    await gone(copy);
  });

  it('Scenario: Given a scan beside a question in the chat, when one of them ends, then the copy stays until the other has ended too', async t => {
    for (const first of ['scan', 'question']) {
      const { copies, copy } = await scanned(t);
      const uses = { scan: await copies.use(copy, SCAN), question: await copies.use(copy) };
      uses[first]();
      delete uses[first];
      assert.equal(isGone(copy), false);
      Object.values(uses)[0]();
      await gone(copy);
    }
  });

  it('Scenario: Given only questions, when they end, then the copy stays until nothing used it for two days', async t => {
    const { clock, copies, copy } = await scanned(t);
    clock.now += DAY;
    (await copies.use(copy))();
    clock.now += 2 * DAY - HOUR;
    await copies.sweep();
    assert.equal(isGone(copy), false);
    clock.now += HOUR;
    await copies.sweep();
    assert.equal(isGone(copy), true);
  });

  it('Scenario: Given an AI tool that uses a clone, when no call came for an hour, then the copy goes, and each call begins the hour again', async t => {
    const { copies, copy } = await scanned(t);
    t.mock.timers.enable({ apis: ['setTimeout'] });
    copies.visit(copy, SCAN);
    t.mock.timers.tick(HOUR - 1);
    copies.visit(copy);
    t.mock.timers.tick(HOUR - 1);
    assert.equal(await copies.makeRoom({ enough: async () => false }), false);
    assert.equal(isGone(copy), false);
    t.mock.timers.tick(1);
    t.mock.timers.reset();
    await gone(copy);
  });

  it('Scenario: Given a copy that is being deleted, when the next scan waits for its files, then the copy goes after that one too', async t => {
    const { server, store, copies, copy } = await scanned(t);
    const other = await server.clone(store);
    server.after = args => {
      if (!args.includes('status') || !args.some(word => word.includes('threatlint-aside-')))
        return;
      server.after = null;
      // Work elsewhere ends: one more look at this copy waits behind this one.
      copies.hold(other)();
    };
    await scan(copies, copy);
    await until(() => isGone(copy) && !fs.existsSync(beside(copy, 'aside')), 'the copy to go');
    await scan(copies, copy);
    await gone(copy);
  });

  it('Scenario: Given a clone of a tag, when it is fetched again, then it is that tag', async t => {
    const w = world(t);
    fs.writeFileSync(
      path.join(w.server.served, '.git', 'refs', 'tags', 'v1'),
      `${head(w.server.served)}\n`,
    );
    const copy = await w.server.clone(w.store, { branch: 'v1' });
    await removed({ ...w, copy });
    (await w.copies.use(copy))();
    assert.equal(
      git(copy.repoPath, ['rev-parse', 'refs/tags/v1', 'HEAD']).split('\n')[0],
      head(copy.repoPath),
    );
  });
});

describe('Feature: a folder that a person opened is never removed or changed', () => {
  const listing = folder =>
    fs
      .readdirSync(folder, { recursive: true })
      .sort()
      .map(name => [name, fs.lstatSync(path.join(folder, name)).mtimeMs]);
  /** Folders that look like a copy but for one thing: { folder, repoPath, isTemp, tempDir }. */
  const CASES = {
    'opened by a person': ({ folder }) => ({ repoPath: folder('threatlint-Ab12Cd') }),
    'with another name': ({ folder }) => ({ isTemp: true, tempDir: folder('my-project') }),
    'with the name of the folder of a run': ({ folder }) => ({
      isTemp: true,
      tempDir: folder('threatlint-avit-Ab12Cd'),
    }),
    'whose repository is somewhere else': ({ folder }) => ({
      isTemp: true,
      tempDir: folder('threatlint-Ab12Cd'),
      repoPath: folder('threatlint-Ef34Gh'),
    }),
    'that a link leads to': ({ folder, root }) => {
      const tempDir = path.join(root, 'tmp', 'threatlint-Ab12Cd');
      fs.symlinkSync(folder('elsewhere'), tempDir, 'junction');
      return { isTemp: true, tempDir };
    },
    'whose repository is a link': ({ folder, root }) => {
      const tempDir = path.join(root, 'tmp', 'threatlint-Ab12Cd');
      fs.mkdirSync(tempDir);
      fs.symlinkSync(folder('elsewhere'), path.join(tempDir, 'repo'), 'junction');
      return { isTemp: true, tempDir };
    },
  };
  for (const [what, make] of Object.entries(CASES))
    it(`Scenario: Given a folder ${what}, when a scan used it, room is needed and two days pass, then nothing in it changed`, async t => {
      const { server, clock, store, copies } = world(t);
      const folder = name => {
        const made = path.join(server.temporary, name);
        fs.mkdirSync(path.join(made, 'repo'), { recursive: true });
        git(path.join(made, 'repo'), ['init', '-q']);
        return made;
      };
      const { tempDir = null, isTemp = false, ...rest } = make({ folder, root: server.root });
      const { repoPath = path.join(tempDir, 'repo') } = rest;
      const session = store.sessions.get(store.create(repoPath, isTemp, tempDir));
      const before = listing(server.temporary);
      await scan(copies, session);
      copies.visit(session, SCAN);
      clock.now += 3 * DAY;
      assert.equal(await copies.makeRoom({ enough: async () => false }), false);
      await copies.sweep();
      await assert.rejects(copies.discard(session), { status: 409 });
      assert.equal(copies.state(session), null);
      assert.equal(copies.available(session), true);
      assert.deepEqual(listing(server.temporary), before);
    });

  for (const [what, inside, reason] of [
    ['the clone itself', '', 'opened'],
    ['a folder in it', 'src', 'opened_inside'],
    ['a folder in it that is gone since', 'src', 'opened_inside', true],
  ])
    it(`Scenario: Given a clone whose folder is reached through a link, when a person opened ${what}, then the copy stays`, async t => {
      const w = world(t);
      const link = path.join(w.server.root, 'link');
      fs.symlinkSync(w.server.temporary, link, 'junction');
      const copy = await w.server.clone(w.store, { folder: link });
      const opened = path.join(w.server.temporary, path.basename(copy.tempDir), 'repo', inside);
      w.store.create(opened);
      if (what.endsWith('since')) fs.rmSync(opened, { recursive: true });
      await scan(w.copies, copy);
      await kept(w.copies, copy, reason);
      assert.equal(isGone(copy), false);
      if (reason === 'opened') return;
      await assert.rejects(w.copies.discard(copy), { status: 409, message: /open as a workspace/ });
      assert.equal(isGone(copy), false);
    });

  it('Scenario: Given a clone that is looked at, when another process opens a folder in it before it is moved, then the copy stays where it is', async t => {
    const { server, workbench, copies, copy } = await scanned(t);
    const other = workbench();
    server.after = args => {
      if (!args.includes('status')) return;
      server.after = null;
      other.open(path.join(copy.repoPath, 'src'));
    };
    await scan(copies, copy);
    await kept(copies, copy, 'opened_inside');
    assert.equal(fs.existsSync(path.join(copy.repoPath, 'src')), true);
  });

  it('Scenario: Given a scan of a folder above a clone, when a scan of the clone ends, then the copy stays until the other has ended', async t => {
    const { server, store, copies, copy } = await scanned(t);
    const above = store.sessions.get(store.create(server.root));
    const release = await copies.use(above, SCAN);
    await scan(copies, copy);
    assert.equal(isGone(copy), false);
    release();
    await gone(copy);
    assert.equal(fs.existsSync(server.temporary), true);
  });
});

describe('Feature: work that exists nowhere else is kept', () => {
  it('Scenario: Given a clone with an edit, when a scan ends, then the copy is kept with the reason, and it goes when a person confirms it', async t => {
    const { copies, copy, commit, log } = await scanned(t);
    fs.appendFileSync(path.join(copy.repoPath, 'app.js'), 'mine\n');
    await scan(copies, copy);
    await kept(copies, copy, 'changed');
    assert.deepEqual(fs.readdirSync(copy.tempDir), ['repo']);
    assert.match(log.join('\n'), /is kept \(changed\)/);

    const release = await copies.use(copy);
    await assert.rejects(copies.discard(copy), { status: 409, message: /in use/ });
    release();
    copies.visit(copy); // the hour of an AI tool does not hold up a person
    await copies.discard(copy);
    assert.deepEqual(copies.state(copy), { files: 'away' });
    (await copies.use(copy))();
    assert.equal(head(copy.repoPath), commit);
    assert.deepEqual(copies.state(copy), { files: 'here' });
  });

  it('Scenario: Given a file that is saved after the first look at the copy, when it was moved, then it comes back and is kept with that file', async t => {
    const { server, copies, copy } = await scanned(t);
    const mine = path.join(copy.repoPath, 'mine.txt');
    server.after = args => {
      if (!args.includes('status')) return;
      server.after = null;
      fs.writeFileSync(mine, 'mine\n');
    };
    await scan(copies, copy);
    await kept(copies, copy, 'changed');
    assert.equal(fs.readFileSync(mine, 'utf8'), 'mine\n');
    assert.equal(fs.existsSync(beside(copy, 'aside')), false);
  });

  for (const [what, change, reason, deleted] of [
    [
      'a file beside the repository',
      copy => fs.writeFileSync(path.join(copy.tempDir, 'notes'), 'x'),
      'changed',
      { files: 'away' },
    ],
    [
      'another address, with a sign-in in it',
      copy => {
        const address = `https://user:${'x'.repeat(4)}@other.example.test/app.git`;
        git(copy.repoPath, ['config', 'remote.origin.url', address]);
      },
      'changed',
      { files: 'away' },
    ],
    [
      'a commit, after which git forgot where HEAD was',
      copy => {
        git(copy.repoPath, ['commit', '-q', '--allow-empty', '-m', 'mine']);
        fs.writeFileSync(path.join(copy.repoPath, '.git', 'logs', 'HEAD'), '');
        git(copy.repoPath, ['reset', '-q', '--hard']);
      },
      'unknown_origin',
      { files: 'away', reason: 'unknown_origin' },
    ],
  ])
    it(`Scenario: Given ${what}, when a scan ends, then the copy is kept, and once a person deleted it, it says whether it can come back`, async t => {
      const { state, copies, copy, commit } = await scanned(t);
      change(copy);
      await scan(copies, copy);
      await kept(copies, copy, reason);
      assert.equal(isGone(copy), false);
      for (const name of known(state))
        assert.doesNotMatch(fs.readFileSync(path.join(state, KNOWN, name), 'utf8'), /user:/);
      await copies.discard(copy);
      assert.deepEqual(copies.state(copy), deleted);
      if (deleted.reason) return void (await assert.rejects(copies.use(copy), { status: 410 }));
      (await copies.use(copy))();
      assert.equal(head(copy.repoPath), commit);
    });

  it('Scenario: Given a copy that was fetched again, when a person begins a repository of their own in its place, then it is kept, although it has one commit only', async t => {
    const { copies, copy } = await scanned(t);
    await removed({ copies, copy });
    (await copies.use(copy))();
    fs.rmSync(path.join(copy.repoPath, '.git'), { recursive: true });
    git(copy.repoPath, ['init', '-q', '--initial-branch=main']);
    git(copy.repoPath, ['add', '--', 'app.js', 'src']);
    git(copy.repoPath, ['commit', '-q', '-m', 'mine']);
    await scan(copies, copy);
    await kept(copies, copy, 'changed');
    assert.equal(isGone(copy), false);
  });

  it('Scenario: Given a clone that is also open as a second workspace, when a person deletes the copy, then either workspace gets the files again', async t => {
    const { store, copies, copy, commit } = await scanned(t);
    const second = store.sessions.get(store.create(copy.repoPath));
    await copies.discard(copy);
    assert.deepEqual([copies.state(second), copies.available(second)], [null, true]);
    (await copies.use(second))();
    assert.equal(head(second.repoPath), commit);
  });

  it('Scenario: Given a state folder that cannot be written, when a scan ends, then nothing is removed', async t => {
    const { state, copies, copy, log } = await scanned(t);
    fs.writeFileSync(path.join(state, KNOWN), 'in the way');
    await scan(copies, copy);
    await copies.close();
    assert.equal(isGone(copy), false);
    assert.match(log.join('\n'), /could not be saved/);
  });
});

describe('Feature: what a person set for all repositories of the computer does not keep a copy', () => {
  it('Scenario: Given settings that change what git writes into a new repository, when scans of a clone end, then it goes each time, and it says no to what would hold its folder', async t => {
    const w = world(t);
    w.server.settings = {
      'branch.autoSetupRebase': 'always',
      'clone.defaultRemoteName': 'upstream',
      'core.logAllRefUpdates': 'false',
      'core.sharedRepository': 'group',
      'core.splitIndex': 'true',
      'init.defaultRefFormat': 'reftable',
    };
    const copy = await w.server.clone(w.store);
    const saved = () =>
      ['core.fsmonitor', 'core.splitIndex'].map(name =>
        git(copy.repoPath, ['config', '--local', '--get', name]).trim(),
      );
    assert.deepEqual(saved(), ['false', 'false']);
    await removed({ ...w, copy });
    const release = await w.copies.use(copy, SCAN);
    assert.deepEqual(saved(), ['false', 'false']);
    release();
    await gone(copy);
  });
});

describe('Feature: no hook runs in a copy, and none is written into it', () => {
  it('Scenario: Given Git LFS on this computer and a hook in the repository, when a copy is looked at and fetched again, then the hook did not run, and Git LFS wrote nothing into the files, so the copy goes each time', async t => {
    const w = world(t);
    const { server, copies } = w;
    server.commit({ '.gitattributes': '*.js filter=lfs\n' });
    const copy = await server.clone(w.store);
    const [ran, asked] = ['ran', 'asked'].map(name =>
      path.join(server.root, name).replaceAll('\\', '/'),
    );
    // Like the filter of Git LFS, it puts a hook where git says that hooks belong.
    const filter = `"echo x > '${asked}'; echo x > \\"$(git rev-parse --git-path hooks)/pre-push\\"; cat"`;
    const settings = `[filter "lfs"]\n\tclean = ${filter}\n\tsmudge = ${filter}\n`;
    const hook = `#!/bin/sh\necho x > '${ran}'\n`;
    // The tests keep the settings of the computer away from git, so they are in the copy while git runs.
    let restore = () => {};
    server.before = (args, { cwd }) => {
      if (!args.includes('status') && !args.includes('checkout')) return;
      const [config, hooks] = ['config', 'hooks'].map(name => path.join(cwd, '.git', name));
      const before = fs.readFileSync(config);
      fs.appendFileSync(config, settings);
      fs.mkdirSync(hooks);
      fs.writeFileSync(path.join(hooks, 'post-checkout'), hook, { mode: 0o755 });
      if (args.includes('status')) fs.utimesSync(path.join(cwd, 'app.js'), 1, 1); // so that git looks into it
      restore = () => {
        fs.writeFileSync(config, before);
        fs.rmSync(hooks, { recursive: true });
        restore = () => {};
      };
    };
    server.after = () => restore();
    await removed({ copies, copy });
    assert.equal(fs.existsSync(asked), true, 'the filter ran while the copy was looked at');
    fs.rmSync(asked);
    const release = await copies.use(copy, SCAN);
    assert.equal(fs.existsSync(asked), true, 'the filter ran at the checkout');
    const files = ['.git', '.gitattributes', 'app.js', 'src'];
    assert.deepEqual(fs.readdirSync(copy.repoPath).sort(), files);
    release();
    await gone(copy);
    assert.equal(fs.existsSync(ran), false, 'the hook did not run');
  });
});

describe('Feature: the files come back, or the reason is said', () => {
  it('Scenario: Given several who need the files at once, when one stops, then the others get them from one fetch, and when all stop, the fetch ends and leaves nothing', async t => {
    const { server, copies, copy, commit } = await scanned(t);
    await removed({ copies, copy });
    const fetches = () => server.runs.filter(args => args.includes('fetch')).length;
    let reached;
    const atServer = () => new Promise(resolve => (reached = resolve));
    let go;
    server.before = (args, { signal }) => {
      if (!args.includes('fetch')) return null;
      reached();
      return new Promise((resolve, reject) => {
        go = resolve;
        signal.addEventListener('abort', () => reject(new Error('stopped')), { once: true });
      });
    };
    const stop = new AbortController();
    let waiting = atServer();
    const stopped = assert.rejects(copies.use(copy, { signal: stop.signal }), {
      name: 'AbortError',
    });
    const second = copies.use(copy);
    await waiting;
    stop.abort();
    await stopped;
    go();
    (await second)();
    assert.deepEqual([head(copy.repoPath), fetches()], [commit, 1]);

    await removed({ copies, copy });
    const both = new AbortController();
    waiting = atServer();
    const all = [1, 2].map(() =>
      assert.rejects(copies.use(copy, { signal: both.signal }), { name: 'AbortError' }),
    );
    await waiting;
    both.abort();
    await Promise.all(all);
    await until(() => !fs.existsSync(beside(copy, 'fetch')), 'the folder of the fetch to go');
    assert.equal(isGone(copy), true);
    server.before = null;
    (await copies.use(copy))();
    assert.equal(head(copy.repoPath), commit);
  });

  it('Scenario: Given a server that fails or no longer has the commit, when the files are needed, then the reason is said, nothing is left, and a later try works', async t => {
    const { server, copies, copy, commit } = await scanned(t);
    await removed({ copies, copy });
    const { served } = server;
    const failing = (status, message) => async () => {
      await assert.rejects(copies.use(copy, SCAN), { status, message });
      assert.deepEqual(fs.readdirSync(server.temporary), []);
      assert.equal(copies.available(copy), true);
    };
    server.served = path.join(server.root, 'nowhere');
    fs.mkdirSync(server.served);
    await failing(502, /files of team\/app could not be fetched again/)();
    server.served = repositoryServer(t, { 'app.js': 'rewritten\n' }).served;
    await failing(410, new RegExp(`commit ${commit.slice(0, 7)} of team/app is no longer`))();
    server.served = served;
    // One that fails does not keep fetchAhead from the next.
    const missing = { ...copy, id: 'unknown', tempDir: beside(copy, 'Zz9Zz9') };
    missing.repoPath = path.join(missing.tempDir, 'repo');
    await copies.fetchAhead([missing, copy]);
    assert.equal(head(copy.repoPath), commit);
  });

  it('Scenario: Given something else at the place of the copy, when the files are needed, then it is not touched', async t => {
    const { copies, copy } = await scanned(t);
    await removed({ copies, copy });
    fs.mkdirSync(copy.tempDir);
    fs.writeFileSync(path.join(copy.tempDir, 'mine.txt'), 'mine\n');
    await assert.rejects(copies.use(copy), { status: 409, message: /something else is in/ });
    assert.deepEqual(fs.readdirSync(copy.tempDir), ['mine.txt']);
  });

  it('Scenario: Given a program that saved a file of the copy again after it went, when a review needs the files, then it does not run on that one file, and a person can delete it', async t => {
    const { copies, copy, commit } = await scanned(t);
    await removed({ copies, copy });
    const saved = path.join(copy.repoPath, 'src', 'lib.js');
    fs.mkdirSync(path.dirname(saved), { recursive: true });
    fs.writeFileSync(saved, 'mine\n');
    await assert.rejects(copies.use(copy, SCAN), { status: 409, message: /something else is in/ });
    assert.equal(fs.readFileSync(saved, 'utf8'), 'mine\n');
    assert.deepEqual(copies.state(copy), { files: 'kept', reason: 'changed' });
    await copies.discard(copy);
    (await copies.use(copy))();
    assert.equal(head(copy.repoPath), commit);
  });

  it('Scenario: Given a copy of a connected source, when it went after a scan, then its source is asked for that commit, for the work that needs it', async t => {
    const w = world(t);
    const asked = [];
    const { store, copies } = w.workbench({
      restoreSource: async (session, { work, tempDir, signal }) => {
        asked.push([session.id, work, path.basename(tempDir), signal.aborted]);
        if (asked.length === 1) return false;
        fs.cpSync(path.join(w.server.root, 'again'), path.join(tempDir, 'repository'), {
          recursive: true,
        });
        return true;
      },
    });
    const tempDir = path.join(w.server.temporary, 'threatlint-scm-Ab12Cd');
    const repoPath = path.join(tempDir, 'repository');
    fs.renameSync(
      (await w.server.clone(createStore(null))).repoPath,
      path.join(w.server.root, 'again'),
    );
    fs.cpSync(path.join(w.server.root, 'again'), repoPath, { recursive: true });
    const copy = store.sessions.get(
      store.create(repoPath, true, tempDir, null, {
        provider: 'github',
        repository: 'team/app',
        webUrl: 'https://git.example.test/team/app',
        branch: 'main',
        commit: head(repoPath),
      }),
    );
    await removed({ copies, copy });
    const work = { org: 'org_one' };
    await assert.rejects(copies.use(copy, { work }), {
      status: 410,
      message: /no longer on its server/,
    });
    (await copies.use(copy, { work }))();
    assert.deepEqual(asked[1], [copy.id, work, 'threatlint-fetch-Ab12Cd', false]);
    assert.equal(head(repoPath), copy.provenance.commit);
  });
});

describe('Feature: a crash or another process never loses or blocks a copy', () => {
  for (const [step, prepare] of [
    ['while it was looked at', () => {}],
    [
      'after it was moved, before the second look',
      copy => fs.renameSync(copy.tempDir, beside(copy, 'aside')),
    ],
    ['before it was deleted', copy => fs.renameSync(copy.tempDir, beside(copy, 'gone'))],
    [
      'while it was fetched',
      copy => {
        fs.renameSync(copy.tempDir, beside(copy, 'fetch'));
        fs.rmSync(path.join(beside(copy, 'fetch'), 'repo', 'app.js'));
      },
    ],
    [
      'between the folder and its first file',
      copy => {
        for (const name of fs.readdirSync(copy.tempDir))
          fs.rmSync(path.join(copy.tempDir, name), { recursive: true });
      },
    ],
  ])
    it(`Scenario: Given a process that ended ${step}, when the copy is needed again, then it is whole`, async t => {
      const { workbench, copies, copy, commit } = await scanned(t);
      // Once removed and fetched, so that the way back is known.
      await removed({ copies, copy });
      (await copies.use(copy))();
      await copies.close();
      fs.writeFileSync(path.join(copy.tempDir, MARK), deadMark({ scan: true, removing: true }));
      prepare(copy);
      const next = workbench();
      assert.equal(next.copies.available(next.store.sessions.get(copy.id)), true);
      (await next.copies.use(next.store.sessions.get(copy.id)))();
      assert.equal(head(copy.repoPath), commit);
      assert.equal(git(copy.repoPath, ['status', '--porcelain']), '');
      for (const name of ['aside', 'gone', 'fetch'])
        assert.equal(fs.existsSync(beside(copy, name)), false, name);
    });

  it('Scenario: Given a scan that the end of the Workbench cut off, when the next one starts, then it removes the copy at once, and one that only a question used stays', async t => {
    const { workbench, server, store, copies, copy } = await scanned(t);
    const asked = await server.clone(store);
    const releases = [await copies.use(copy, SCAN), await copies.use(asked)];
    await copies.close();
    for (const release of releases) release();
    const next = workbench();
    next.copies.start();
    await next.copies.sweep();
    assert.deepEqual([isGone(copy), isGone(asked)], [true, false]);
    assert.deepEqual(fs.readdirSync(asked.tempDir), ['repo']);
  });

  it('Scenario: Given two processes, when one uses the copy, then the other leaves it there, and one that needs files that the other is looking at waits', async t => {
    const { workbench, server, copies, copy, commit } = await scanned(t);
    const other = workbench();
    const same = other.store.sessions.get(copy.id);
    const release = await other.copies.use(same);
    await scan(copies, copy);
    await copies.sweep();
    assert.equal(isGone(copy), false);
    release();

    let needed;
    server.after = args => {
      // The second look, in the moved folder.
      if (!args.includes('status') || !args.some(word => word.includes('threatlint-aside-')))
        return;
      server.after = null;
      needed = other.copies.use(same);
    };
    await scan(copies, copy);
    await until(() => needed, 'the copy to be moved');
    (await needed)();
    assert.equal(head(copy.repoPath), commit);
  });

  it('Scenario: Given a copy whose removal a crash cut off, when one process fetches it while another still clears up, then both get the files', async t => {
    const { workbench, server, copies, copy, commit } = await scanned(t);
    await removed({ copies, copy });
    const other = workbench();
    const rest = beside(copy, 'gone');
    fs.mkdirSync(rest);
    const [cleared, fetching] = [Promise.withResolvers(), Promise.withResolvers()];
    const { rm } = fs.promises;
    t.mock.method(fs.promises, 'rm', async (folder, options) => {
      await rm(folder, options);
      if (folder !== rest) return;
      cleared.resolve();
      await fetching.promise;
    });
    server.before = async args => {
      if (!args.includes('fetch')) return;
      server.before = null;
      fetching.resolve();
      await pause(50); // The slower one looks once more now.
    };
    const slower = copies.use(copy);
    await cleared.promise;
    const uses = [slower, other.copies.use(other.store.sessions.get(copy.id))];
    for (const release of await Promise.all(uses)) release();
    assert.equal(head(copy.repoPath), commit);
  });

  it('Scenario: Given a process that looks at a copy, when it also uses the copy for a moment, then its mark still tells the others to wait', async t => {
    const { server, copies, copy } = await scanned(t);
    let mark;
    server.after = args => {
      if (!args.includes('status')) return;
      server.after = null;
      copies.hold(copy)();
      const name = fs.readdirSync(copy.tempDir).find(one => one.startsWith('.threatlint-use-'));
      mark = JSON.parse(fs.readFileSync(path.join(copy.tempDir, name), 'utf8'));
    };
    await removed({ copies, copy });
    assert.equal(mark.removing, true);
  });

  it('Scenario: Given a copy that a crash left under another name, when a program saved a file at its place since, then use and deletion say where the copy is, and it is used again once that file is away', async t => {
    const { copies, copy, commit, log } = await scanned(t);
    const aside = beside(copy, 'aside');
    fs.writeFileSync(path.join(copy.repoPath, 'mine.txt'), 'mine\n');
    fs.renameSync(copy.tempDir, aside);
    fs.mkdirSync(copy.repoPath, { recursive: true });
    fs.writeFileSync(path.join(copy.repoPath, 'app.js'), 'saved later\n');
    const isTold = error => error.status === 409 && error.message.includes(aside);
    await assert.rejects(copies.use(copy, SCAN), isTold);
    await assert.rejects(copies.discard(copy), isTold);
    assert.equal(await copies.sweep(), false);
    assert.ok(log.at(-1).includes(aside), log.at(-1));
    assert.deepEqual(fs.readdirSync(copy.repoPath), ['app.js']);
    fs.renameSync(copy.tempDir, path.join(path.dirname(copy.tempDir), 'moved away'));
    (await copies.use(copy))();
    await kept(copies, copy, 'changed'); // the scan that failed above looks at it only now
    assert.equal(head(copy.repoPath), commit);
    assert.equal(fs.readFileSync(path.join(copy.repoPath, 'mine.txt'), 'utf8'), 'mine\n');
  });

  it('Scenario: Given a workspace of another process, when its list cannot be read during a pass, then what is known of its copy stays, so the files still come back', async t => {
    const { workbench, server, store, copies, state } = world(t);
    const other = workbench();
    const copy = await server.clone(store);
    await removed({ copies, copy });
    const { readFileSync } = fs;
    const reading = t.mock.method(fs, 'readFileSync', (file, ...rest) => {
      if (file === path.join(state, 'sessions.json'))
        throw Object.assign(new Error('unreadable'), { code: 'EIO' });
      return readFileSync(file, ...rest);
    });
    assert.equal(await other.copies.sweep(), false);
    reading.mock.restore();
    assert.equal(await other.copies.sweep(), true);
    (await copies.use(copy))();
    assert.equal(fs.existsSync(path.join(copy.repoPath, 'app.js')), true);
  });

  it('Scenario: Given a copy that a crash left under another name, when another process brings it back a moment earlier, then this one goes on with it', async t => {
    const { copies, copy, commit } = await scanned(t);
    const aside = beside(copy, 'aside');
    fs.renameSync(copy.tempDir, aside);
    const { renameSync } = fs;
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (from === aside && fs.existsSync(aside)) renameSync(from, to); // the other process
      return renameSync(from, to);
    });
    (await copies.use(copy))();
    assert.equal(head(copy.repoPath), commit);
  });

  it('Scenario: Given two copies, when one of them is used, then nothing that is known of the other is written, so no process can lose how to get it again', async t => {
    const { server, store, state, copies, copy } = await scanned(t);
    const other = await server.clone(store);
    const written = t.mock.method(fs, 'renameSync');
    copies.hold(other)();
    const names = written.mock.calls
      .map(({ arguments: [, to] }) => path.relative(state, to))
      .filter(name => !name.startsWith('..'));
    assert.deepEqual(names, [path.join(KNOWN, `${other.id}.use.json`)]);
    await removed({ copies, copy });
    assert.deepEqual(known(state), [
      ...[`${copy.id}.origin.json`, `${copy.id}.use.json`, `${other.id}.use.json`].sort(),
    ]);
  });

  it('Scenario: Given an earlier version that saved the workspaces once, when the Workbench is started again, then the files still come back, and what is known of a workspace that ended is forgotten', async t => {
    const { workbench, state, server, store, copies, copy, commit } = await scanned(t);
    const ended = await server.clone(store);
    await removed({ copies, copy });
    await removed({ copies, copy: ended });
    await copies.close();
    const ids = () => [...new Set(known(state).map(name => name.split('.')[0]))];
    assert.deepEqual(ids(), [copy.id, ended.id].sort());
    const sessions = path.join(state, 'sessions.json');
    const FIELDS = [
      'id',
      'repoPath',
      'isTempRepo',
      'tempDir',
      'provenance',
      'createdAt',
      'updatedAt',
      'reports',
    ];
    const saved = JSON.parse(fs.readFileSync(sessions, 'utf8')).filter(({ id }) => id !== ended.id);
    fs.writeFileSync(sessions, JSON.stringify(saved, FIELDS));

    const next = workbench();
    await next.copies.sweep();
    assert.deepEqual(ids(), [copy.id]);
    (await next.copies.use(next.store.sessions.get(copy.id)))();
    assert.equal(head(copy.repoPath), commit);
  });
});

describe('Feature: copies make room', () => {
  it('Scenario: Given copies in use and not, when room is needed, then those that nobody uses go, the least recently used first, until there is enough', async t => {
    const { server, clock, store, copies, copy: first } = await scanned(t);
    const [second, third] = [await server.clone(store), await server.clone(store)];
    for (const copy of [second, third, first]) {
      clock.now += 2 * HOUR;
      (await copies.use(copy))();
    }
    const there = () => [first, second, third].map(copy => !isGone(copy));
    assert.equal(await copies.makeRoom({ enough: async () => true }), false);
    const release = copies.hold(second);
    assert.equal(await copies.makeRoom({ enough: async () => isGone(third) }), true);
    assert.deepEqual(there(), [true, true, false]);
    assert.equal(await copies.makeRoom({ enough: async () => false }), true);
    assert.deepEqual(there(), [false, true, false]);
    release();
  });
});

describe('Feature: a disk without any space', () => {
  it('Scenario: Given that nothing can be written, when a person deletes a copy, then it goes, and its files can still be fetched again', async t => {
    const { server, copies, copy, commit } = await scanned(t);
    const { writeFileSync } = fs;
    t.mock.method(fs, 'writeFileSync', (...args) => {
      if (fs.readdirSync(server.temporary).length)
        throw Object.assign(new Error('full'), { code: 'ENOSPC' });
      return writeFileSync(...args);
    });
    // Without a person, how to get it again has to be saved first.
    assert.equal(await copies.makeRoom({ enough: async () => false }), false);
    await copies.discard(copy);
    assert.equal(isGone(copy), true);
    fs.writeFileSync.mock.restore();
    (await copies.use(copy))();
    assert.equal(head(copy.repoPath), commit);
  });
});

describe('Feature: the files that a *-Shell fleet review collected', () => {
  function collected(w, files = { 'app/package.json': '{}' }) {
    const tempDir = path.join(w.server.temporary, 'threatlint-xshell-Ab12Cd');
    const repoPath = path.join(tempDir, 'inputs');
    for (const [name, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(repoPath, name)), { recursive: true });
      fs.writeFileSync(path.join(repoPath, name), content);
    }
    const provenance = { kind: 'xshell-collection', repository: 'fleet' };
    return w.store.sessions.get(w.store.create(repoPath, true, tempDir, null, provenance));
  }

  it('Scenario: Given collected files, when the review ends, then they stay for two days, and afterwards the text says how to get them', async t => {
    const w = world(t);
    const copy = collected(w);
    await scan(w.copies, copy);
    await w.copies.sweep();
    assert.equal(isGone(copy), false);
    w.clock.now += 2 * DAY + HOUR;
    await w.copies.sweep();
    assert.deepEqual([isGone(copy), w.copies.available(copy)], [true, true]);
    await assert.rejects(w.copies.use(copy), { status: 410, message: /Start the review again/ });
  });

  it('Scenario: Given a collected file that was edited since, when two days have passed, then all are kept', async t => {
    const w = world(t);
    const copy = collected(w);
    const later = new Date(copy.createdAt + 5000);
    fs.utimesSync(path.join(copy.repoPath, 'app', 'package.json'), later, later);
    w.clock.now += 3 * DAY;
    await w.copies.sweep();
    assert.deepEqual(w.copies.state(copy), { files: 'kept', reason: 'changed' });
  });
});
