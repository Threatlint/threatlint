'use strict';

/**
 * Feature: one person's work cannot use up the disk (lib/disk-limits.cjs). Free space, sizes and the clock are
 * made up here; what a caller does with a refusal is in the caller's own suite (helpers/full-disk.cjs).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createDiskLimits, folderBytes } = require('../lib/disk-limits.cjs');
const { temporaryDirectory } = require('./helpers/fs-env.cjs');
const { fullDisk, FULL } = require('./helpers/full-disk.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

const GB = 1024 ** 3;
const HOME = path.resolve('/home/profile');
const folder = name => path.join(HOME, 'tmp', name);
const refusedAs = code => error => {
  assert.equal(error.code, code, error.stack);
  return true;
};
const until = signal => new Promise(resolve => signal.addEventListener('abort', resolve));

/**
 * Limits over a made-up disk: `disk` has the total and free GB, and the GB of home (what no running clone holds)
 * and of each folder. They can change while a scenario runs, and `looking` holds up a look at home. `measured`
 * lists what was measured.
 */
function limitsOver(disk, options = {}) {
  const measured = [];
  const state = { total: 100, free: 50, home: 0, now: 0, ...disk };
  const limits = createDiskLimits({
    home: HOME,
    checkMs: 1,
    now: () => state.now,
    statfs: async () => ({
      bsize: 4096,
      blocks: (state.total * GB) / 4096,
      bavail: (state.free * GB) / 4096,
    }),
    measure: async (directory, { skip } = {}) => {
      measured.push(directory);
      if (directory !== HOME) return (state[path.basename(directory)] ?? 0) * GB;
      await state.looking?.();
      const kept = (state.kept ?? []).filter(name => !skip(folder(name)));
      return (state.home + kept.reduce((sum, name) => sum + state[name], 0)) * GB;
    },
    ...options,
  });
  return { limits, state, measured, homes: () => measured.filter(item => item === HOME).length };
}
const shared = disk => limitsOver(disk, { budget: 10 * GB });

describe('Feature: the disk keeps some free space, in both apps', () => {
  for (const [total, free, room] of [
    [100, 2, true],
    [100, 1.9, false],
    [20, 1, true],
    [20, 0.9, false],
  ])
    it(`Scenario: Given ${free} GB free of ${total} GB, when a checkout starts, then it is ${room ? 'admitted' : 'refused before anything is written'}`, async () => {
      const { limits, measured } = limitsOver({ total, free });
      let ran = false;
      const started = limits.within(folder('a'), async () => {
        ran = true;
        return 'done';
      });
      if (room) assert.equal(await started, 'done');
      else await assert.rejects(started, refusedAs('disk_full'));
      assert.equal(ran, room);
      assert.deepEqual(measured, [], 'a computer of one person has no budget to measure');
    });

  it('Scenario: Given a clone that runs, when the free space falls below the floor, then it is stopped, and the refusal comes only once it has ended', async () => {
    const { limits, state } = limitsOver();
    let ended = false;
    const clone = limits.within(folder('a'), async signal => {
      state.free = 1;
      await until(signal);
      await new Promise(resolve => setImmediate(resolve));
      ended = true;
      throw Object.assign(new Error('Run cancelled'), { name: 'AbortError' });
    });
    await assert.rejects(clone, refusedAs('disk_full'));
    assert.equal(ended, true);
  });

  it('Scenario: Given free space that cannot be read, when a checkout starts, then it is refused', async () => {
    const { limits } = limitsOver({}, { statfs: () => Promise.reject(new Error('EIO')) });
    await assert.rejects(limits.admit(HOME), refusedAs('disk_unknown'));
  });

  it('Scenario: Given a checkout with room, when its own work fails, or its person or the closing Workbench stops it, then that ending is what the caller sees', async () => {
    const { limits } = limitsOver();
    const controller = new AbortController();
    const failure = new Error('no such branch');
    const failing = limits.within(folder('a'), () => Promise.reject(failure));
    await assert.rejects(failing, error => error === failure);
    const stopped = limits.within(
      folder('b'),
      async signal => {
        controller.abort();
        assert.equal(signal.aborted, true);
        throw failure;
      },
      { signal: controller.signal },
    );
    await assert.rejects(stopped, error => error === failure);
    // The Workbench closes: git is no longer in its process group, so nothing else would end it.
    const closed = limits.within(folder('d'), async signal => {
      limits.close();
      return signal.aborted;
    });
    assert.equal(await closed, true);
    // Stopped while it was still being asked for: the work gets a signal that says so.
    const late = limits.within(folder('c'), async signal => signal.aborted, controller);
    assert.equal(await late, true);
  });
});

describe('Feature: a profile of a shared server has a budget', () => {
  it('Scenario: Given a profile over its budget, when anything is cloned or checked out, then it is refused, saying the limit and who can help', async () => {
    const { limits } = shared({ home: 11 });
    await assert.rejects(limits.admit(HOME), error => {
      assert.match(error.message, /may use 10 GB.*reports.*administrator of this server/s);
      assert.equal(error.status, 507);
      return refusedAs('storage_full')(error);
    });
  });

  it('Scenario: Given a clone that grows past the budget, when it is looked at, then it is stopped', async () => {
    const { limits, state } = shared({ home: 6 });
    const clone = limits.within(folder('a'), signal => {
      state.a = 5;
      return until(signal);
    });
    await assert.rejects(clone, refusedAs('storage_full'));
  });

  it('Scenario: Given a clone that ended between two looks, when it is over the budget, then it is refused all the same', async () => {
    const { limits, state } = shared({ home: 6 }, { checkMs: 60_000 });
    const clone = limits.within(folder('a'), async () => {
      state.a = 5;
      return 'cloned';
    });
    await assert.rejects(clone, refusedAs('storage_full'));
  });

  it('Scenario: Given two clones that fit alone but not together, when both grow, then the one that is looked at first is stopped and the other goes on', async () => {
    const { limits, state } = shared({ home: 4 });
    const grow = (name, gigabytes) =>
      limits.within(folder(name), async signal => {
        state[name] = gigabytes;
        await Promise.race([until(signal), new Promise(resolve => setTimeout(resolve, 100))]);
        return name;
      });
    const endings = await Promise.allSettled([grow('a', 4), grow('b', 4)]);
    const refused = endings.filter(ending => ending.status === 'rejected');
    assert.ok(refused.length >= 1);
    for (const { reason } of refused) refusedAs('storage_full')(reason);
  });

  it('Scenario: Given a clone that was kept, when the next one is asked for within a minute, then it counts without measuring the profile again', async () => {
    const { limits, state, homes } = shared({ home: 4, kept: ['a'], a: 0 });
    await limits.within(folder('a'), async () => {
      state.a = 5;
    });
    await limits.admit(HOME);
    assert.equal(homes(), 1);
    state.now = 60_000;
    await limits.admit(HOME);
    assert.equal(homes(), 2);
  });

  it('Scenario: Given a remembered size over the budget, when the space was freed since, then it is measured again before anything is refused', async () => {
    const { limits, state, homes } = shared({ home: 4, a: 5 });
    await limits.within(folder('a'), async () => {}); // removed by its caller afterwards
    state.b = 3;
    await limits.within(folder('b'), async () => {});
    assert.equal(homes(), 2);
  });
});

describe('Feature: home takes long to measure', () => {
  const turns = () => new Promise(resolve => setTimeout(resolve, 20));

  it('Scenario: Given a clone that fails while home is measured, when its folder is still there, then it counts once and another clone has room', async () => {
    const { limits, state, measured } = shared({ home: 3, kept: ['a'], a: 4 });
    let fail, look;
    const first = limits.within(
      folder('a'),
      () => new Promise((_resolve, reject) => (fail = reject)),
    );
    const failed = assert.rejects(first, /no such branch/);
    while (!measured.includes(folder('a'))) await turns();
    const looked = new Promise(resolve => {
      state.looking = () => {
        resolve();
        return new Promise(go => (look = go));
      };
    });
    state.now = 60_000;
    const second = limits.within(folder('b'), async () => 'cloned');
    await looked;
    fail(new Error('no such branch'));
    await failed;
    state.looking = null;
    look();
    assert.equal(await second, 'cloned');
  });

  it('Scenario: Given a home whose measurement does not end, when a clone alone passes the budget, then it is stopped without waiting', async () => {
    const { limits, state } = shared({ home: 5 });
    const clone = limits.within(folder('a'), signal => {
      state.looking = () => {
        state.a = 11;
        return new Promise(() => {});
      };
      state.a = 6;
      return until(signal);
    });
    await assert.rejects(clone, refusedAs('storage_full'));
  });
});

describe('Feature: a Workbench clones two repositories at once', () => {
  it('Scenario: Given two that run, when a third is asked for, then it is refused before it starts, and a place is free again when one has ended, failed or not', async () => {
    const { limits } = limitsOver();
    let fail;
    const first = limits.cloning(() => new Promise((_resolve, reject) => (fail = reject)));
    let finish;
    const second = limits.cloning(() => new Promise(resolve => (finish = resolve)));
    const never = () => assert.fail('a third clone started');
    await assert.rejects(limits.cloning(never), error => {
      assert.equal(error.status, 429);
      return refusedAs('clone_limit')(error);
    });
    // What nobody asked for by hand waits instead, until it has its turn or is stopped.
    const stop = new AbortController();
    const stopped = limits.cloning(never, { wait: stop.signal });
    const waiting = limits.cloning(async () => 'waited', { wait: new AbortController().signal });
    stop.abort();
    await assert.rejects(stopped, { name: 'AbortError' });
    fail(new Error('Clone failed'));
    await assert.rejects(first, /Clone failed/);
    assert.equal(await waiting, 'waited');
    assert.equal(await limits.cloning(async () => 'third'), 'third');
    finish();
    await second;
  });
});

describe('Feature: copies of repositories that nobody uses make room', () => {
  /** A profile over its budget; `copies` are the GB that can go, one after the other. */
  function crowded(copies, disk) {
    const asked = [];
    const over = limitsOver(
      { home: 11, ...disk },
      {
        budget: 10 * GB,
        makeRoom: async ({ enough }) => {
          let any = false;
          while (copies.length && !(await enough())) {
            over.state.home -= copies.shift();
            any = true;
          }
          asked.push(any);
          return any;
        },
      },
    );
    return { ...over, asked };
  }

  it('Scenario: Given a profile over its budget, when a clone starts, then only as much goes as is needed, and the clone runs', async () => {
    const copies = [1, 2, 3];
    const { limits, state, asked } = crowded(copies);
    assert.equal(await limits.within(folder('a'), async () => 'cloned'), 'cloned');
    assert.deepEqual([state.home, copies, asked], [10, [2, 3], [true]]);
  });

  for (const [what, copies] of [
    ['nothing can go', []],
    ['what can go is not enough', [0.5]],
  ])
    it(`Scenario: Given a profile over its budget, when ${what}, then the clone is refused before it starts`, async () => {
      const { limits } = crowded(copies);
      const never = () => assert.fail('the clone started');
      await assert.rejects(limits.within(folder('a'), never), refusedAs('storage_full'));
    });

  it('Scenario: Given a clone that is stopped because the room ended, when copies can go, then it starts once more from nothing, and a second stop is final', async () => {
    for (const [grows, ending] of [
      [[8, 8], 'cloned'],
      [[8, 11], 'refused'],
    ]) {
      const { limits, state, asked } = crowded([3, 2], { home: 5 });
      const sizes = [...grows];
      let stopped = 0;
      const attempt = () =>
        limits.within(folder('a'), async signal => {
          state.a = sizes.shift();
          await Promise.race([until(signal), new Promise(resolve => setTimeout(resolve, 50))]);
          // Stopped at once: nobody was asked for room while it ran.
          assert.equal(asked.length, stopped);
          if (signal.aborted) stopped++;
          return 'cloned';
        });
      const clone = limits.cloning(() => {
        state.a = 0;
        return attempt();
      });
      if (ending === 'cloned') assert.equal(await clone, 'cloned');
      else await assert.rejects(clone, refusedAs('storage_full'));
      assert.deepEqual([sizes, asked[0], state.home], [[], true, 0]);
    }
  });
});

describe('Feature: a folder is measured as what it takes on the disk', () => {
  function tree(t) {
    const root = temporaryDirectory(t, 'threatlint-disk-limits-');
    fs.mkdirSync(path.join(root, 'repo', 'src'), { recursive: true });
    fs.writeFileSync(path.join(root, 'repo', 'large'), Buffer.alloc(64 * 1024, 1));
    for (let index = 0; index < 40; index++)
      fs.writeFileSync(path.join(root, 'repo', 'src', `empty-${index}`), '');
    return root;
  }

  it('Scenario: Given a tree, when it is measured, then every entry counts, empty ones too, a skipped folder does not, and it ends early past a limit', async t => {
    const root = tree(t);
    const all = await folderBytes(root);
    assert.ok(all >= 64 * 1024 + 42 * 4096, `${all}`);
    const skipped = path.join(root, 'repo', 'src');
    const rest = await folderBytes(root, { skip: file => file === skipped });
    assert.ok(rest >= 64 * 1024 && rest <= all - 40 * 4096, `${rest} of ${all}`);
    const early = await folderBytes(root, { limit: 1 });
    assert.ok(early > 1 && early < all, `${early} of ${all}`);
    assert.equal(await folderBytes(path.join(root, 'gone')), 0);
  });

  it('Scenario: Given a link to a folder elsewhere, when its folder is measured, then what the link leads to does not count', async t => {
    const elsewhere = tree(t);
    const root = temporaryDirectory(t, 'threatlint-disk-link-');
    fs.symlinkSync(elsewhere, path.join(root, 'link'), 'junction');
    assert.ok((await folderBytes(root)) < 64 * 1024);
  });
});

describe('Feature: what cannot be measured has no room', () => {
  for (const [code, call] of [
    ['ENAMETOOLONG', 'lstat'],
    ['ENAMETOOLONG', 'opendir'],
    ['EMFILE', 'opendir'],
  ])
    it(`Scenario: Given ${call} that fails with ${code}, when a folder is measured, then it has no size, not 0 bytes`, async t => {
      const root = temporaryDirectory(t, 'threatlint-disk-unread-');
      fs.mkdirSync(path.join(root, 'deep'));
      const failing = async file => {
        if (path.basename(file) === 'deep') throw Object.assign(new Error(code), { code });
        return fs.promises[call](file);
      };
      const filesystem = {
        lstat: fs.promises.lstat,
        opendir: fs.promises.opendir,
        [call]: failing,
      };
      await assert.rejects(folderBytes(root, { filesystem }), { code });
    });

  it('Scenario: Given a clone that writes what cannot be measured, when it is looked at, then it is stopped, saying so', async () => {
    const unread = Object.assign(new Error('name too long'), { code: 'ENAMETOOLONG' });
    const { limits } = limitsOver(
      {},
      { budget: 10 * GB, measure: async file => (file === HOME ? 0 : Promise.reject(unread)) },
    );
    await assert.rejects(limits.within(folder('a'), until), error => {
      assert.match(error.message, /size of your Threatlint storage could not be read/);
      return refusedAs('disk_unknown')(error);
    });
  });
});

describe('Feature: a Workbench answers a refusal in words', () => {
  it('Scenario: Given a full disk, when a repository is cloned over HTTP, then the answer has the reason and its code, and no workspace is made', async t => {
    const { api } = await startWorkbench(t, {
      diskLimits: fullDisk(),
      integrations: { execFile: async () => assert.fail('git ran') },
    });
    const { status, body } = await api('/api/session/clone', { url: 'https://example.test/r.git' });
    assert.deepEqual([status, body.error, body.code], [507, FULL, 'storage_full']);
    assert.deepEqual((await api('/api/sessions')).body, []);
  });
});

describe('Feature: no clone or checkout goes around the limits', () => {
  const WEB = path.join(__dirname, '..');
  const read = file => fs.readFileSync(path.join(WEB, file), 'utf8');
  const sources = fs
    .readdirSync(path.join(WEB, 'lib'), { recursive: true })
    .filter(file => file.endsWith('.cjs'))
    .map(file => `lib/${file.replaceAll(path.sep, '/')}`);

  it('Scenario: Given every module, when it runs git clone or a command that checks out, copies or collects source, then it asks the limits', () => {
    // --resolve-avits is the CLI's own review of an AVIT, and runtime_workbench copies a workspace.
    const writes =
      /^\s*'(?:clone|--collect-dir|--resolve-avits)',$|^\s*'fetch',\n\s*'--|\['avit', 'checkout'|'checkout', reference|'threatlint\.runtime_workbench'/m;
    const cloning = sources.filter(file => writes.test(read(file)));
    assert.deepEqual(cloning.sort(), [
      'lib/avit-review.cjs',
      'lib/fetch-commit.cjs',
      'lib/runtime-sandbox.cjs',
      'lib/scan-import/write-back.cjs',
      'lib/scanner-batch.cjs',
      'lib/scm.cjs',
      'lib/two-shell-fleet.cjs',
      'lib/workspaces.cjs',
    ]);
    // As many questions as commands that write source.
    for (const file of cloning) {
      const text = read(file);
      const commands = text.match(new RegExp(writes, 'gm')).length;
      assert.equal(text.match(/diskLimits\.within\(/g)?.length, commands, file);
    }
  });

  it('Scenario: Given every module, when it runs avit resolve, which can clone the branch, then it forbids that', () => {
    const resolving = sources.filter(file => /'avit',\s*'resolve'/.test(read(file)));
    assert.deepEqual(resolving, ['lib/avit-review-policy.cjs']);
    assert.match(read(resolving[0]), /^ {4}'--no-clone',$/m);
    // What this suite would not see: avit semgrep clones like resolve, and has no such option.
    for (const file of sources) assert.doesNotMatch(read(file), /'avit',\s*'semgrep'/, file);
  });

  it('Scenario: Given server.js, when it makes a service that clones or checks out, then it hands over its one set of limits', () => {
    const server = read('server.js');
    assert.equal(server.match(/createDiskLimits\(/g).length, 1);
    for (const factory of [
      'createSourceManagers',
      'createSandboxRuntime',
      'registerWorkspaceRoutes',
      'createWorkspaces',
      'createScannerBatch',
      'createAvitBatch',
      'createTwoShellFleet',
      'createWorkingCopies',
      'createScanImports',
      'registerTriageRoutes',
    ]) {
      const call = new RegExp(`\\b${factory}\\((?:app, )?\\{[^;]*?\\bdiskLimits\\b[^;]*?\\}\\)`);
      assert.match(server, call, factory);
    }
  });
});
