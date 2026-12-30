'use strict';

/**
 * Feature: a connected source gives the files of an earlier checkout again (lib/scm.cjs restore, and restore of
 * lib/routes/sources.cjs, which finds the connection). The source manager is the real one over the made-up providers
 * of helpers/scm-fixture.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { fullDisk } = require('./helpers/full-disk.cjs');
const { savedTokenRoutes } = require('./helpers/saved-token-routes.cjs');
const { world, gitHeader, SETUPS, TOKEN, COMMIT } = require('./helpers/scm-fixture.cjs');

const setup = name => SETUPS.find(item => item.name === name);
const failing = stderr => Object.assign(new Error('git failed'), { stderr });
const NOT_OURS = failing('fatal: remote error: upload-pack: not our ref');
const isFetch = args => args.includes('fetch');

/** A source manager with one connection and its repository, and restore() of an earlier checkout into a new folder. */
async function connected(t, item, options = {}) {
  const w = world(t, { installation: item.installation, ...options });
  const { id } = await w.manager.connect(item.input);
  const [repo] = (await w.manager.repositories(id)).repositories;
  const tempDir = path.join(w.root, 'threatlint-fetch-Ab12Cd');
  fs.mkdirSync(tempDir);
  const asked = { repositoryId: repo.id, branch: 'main', commit: COMMIT, tempDir };
  return { ...w, id, tempDir, restore: input => w.manager.restore(id, { ...asked, ...input }) };
}

describe('Feature: the source manager puts one commit into a folder', () => {
  for (const item of SETUPS)
    it(`Scenario: Given a ${item.name} connection, when a checkout is restored, then only the fetch gets the credential, for the address of that repository`, async t => {
      const { executions, restore } = await connected(t, item);
      assert.equal(await restore(), true);
      const reaching = executions.filter(({ env }) => gitHeader(env));
      assert.equal(reaching.length, 1);
      const [{ args }] = reaching;
      assert.ok(isFetch(args) && args.includes('--depth=1'), args.join(' '));
      assert.deepEqual(args.slice(-2), [
        item.expect.cloneUrl,
        `+${COMMIT}:refs/remotes/origin/main`,
      ]);
      const last = executions.at(-1).args;
      assert.deepEqual(last.slice(-5), ['checkout', '--quiet', '--detach', COMMIT, '--']);
      assert.equal(JSON.stringify(executions.map(run => run.args)).includes(TOKEN), false);
    });

  for (const [what, refuses, answer, fetches] of [
    [
      'takes no commit by its number',
      args => isFetch(args) && args.at(-1).includes(COMMIT),
      true,
      2,
    ],
    [
      'no longer has the commit',
      args => (isFetch(args) && args.at(-1).includes(COMMIT)) || args.includes('cat-file'),
      false,
      2,
    ],
  ])
    it(`Scenario: Given a server that ${what}, when a checkout is restored, then the branch is asked for, and the answer is ${answer}`, async t => {
      const { executions, restore } = await connected(t, setup('github-user'), {
        execute: args => {
          if (refuses(args)) throw NOT_OURS;
        },
      });
      assert.equal(await restore(), answer);
      const asked = executions.filter(({ args }) => isFetch(args));
      assert.equal(asked.length, fetches);
      assert.equal(asked.at(-1).args.at(-1), '+refs/heads/main:refs/remotes/origin/main');
    });

  it('Scenario: Given a sign-in that ended, when a checkout is restored, then it says so and asks for nothing else', async t => {
    const { executions, restore } = await connected(t, setup('github-user'), {
      execute: args => {
        if (isFetch(args)) throw failing('remote: HTTP Basic: Access denied');
      },
    });
    await assert.rejects(restore(), { code: 'SCM_AUTHORIZATION_FAILED' });
    assert.equal(executions.filter(({ args }) => isFetch(args)).length, 1);
  });

  for (const [what, input] of [
    ['a repository that was not listed', { repositoryId: '999' }],
    ['a branch that is an option', { branch: '--upload-pack=x' }],
    ['a commit that is none', { commit: '--force' }],
  ])
    it(`Scenario: Given ${what}, when a checkout is restored, then git never runs`, async t => {
      const { executions, restore } = await connected(t, setup('github-user'));
      await assert.rejects(restore(input), { name: 'SourceManagerError', status: 400 });
      assert.deepEqual(executions, []);
    });
});

describe('Feature: the right connection is found for the files of a workspace', () => {
  const ONE = { project: 'https://team.example.test', githubId: 1, org: 'org_one' };
  const TWO = { ...ONE, org: 'org_two' };

  /** The sources of a Workbench where `open` is the open organization; `saved` are the saved connections. */
  function sources(t, { open = null, live = [], saved = async () => [], ...options } = {}) {
    let scope = open;
    const w = world(t, options);
    const asked = [];
    const { facade } = savedTokenRoutes(t, {
      scm: w.manager,
      store: { scope: () => scope },
      ownSources: () => !scope,
      savedInputs: async question => {
        asked.push(question);
        return saved(question);
      },
      organizationName: id => ({ org_one: 'One', org_two: 'Two' })[id],
    });
    const tempDir = path.join(w.root, 'threatlint-fetch-Ab12Cd');
    fs.mkdirSync(tempDir);
    const connect = () => Promise.all(live.map(name => w.manager.connect(setup(name).input)));
    /** A checkout of the repository that this setup reaches. */
    const session = (name, organization) => {
      const { input, expect } = setup(name);
      const { provider } = input;
      const { fullName: repository, webUrl } = expect;
      const provenance = { provider, repository, webUrl, branch: 'main', commit: COMMIT };
      return { id: 'workspace', provenance, ...(organization ? { organization } : {}) };
    };
    const restore = (workspace, more) =>
      facade.restore(workspace, { work: workspace.organization ?? null, tempDir, ...more });
    /** Opens another organization, as server.js does it. */
    const change = to => {
      scope = to;
      facade.dropUnused();
    };
    return { ...w, facade, asked, connect, session, restore, change };
  }
  const saves =
    (...names) =>
    async () =>
      names.map(name => async () => ({ connectionId: name, ...setup(name).input }));

  it('Scenario: Given a live connection that has the repository, when its files are needed, then it serves and stays, and no saved one is opened', async t => {
    const s = sources(t, { live: ['github-user'], saved: () => assert.fail('asked') });
    await s.connect();
    assert.equal(await s.restore(s.session('github-user')), true);
    assert.equal(s.manager.list().length, 1);
  });

  it('Scenario: Given a live connection with a repository of the same name on another server, when the files are needed, then the saved connection of the right one serves once and is gone afterwards', async t => {
    const s = sources(t, {
      live: ['gitlab-self-managed'],
      saved: async () => [
        async () => {
          throw new Error('locked');
        },
        ...(await saves('gitlab-com')()),
      ],
    });
    await s.connect();
    assert.equal(await s.restore(s.session('gitlab-com')), true);
    assert.deepEqual(s.asked, [{ provider: 'gitlab', work: null }]);
    const fetched = s.executions.filter(({ args }) => isFetch(args));
    assert.deepEqual(
      fetched.map(({ args }) => args.at(-2)),
      [setup('gitlab-com').expect.cloneUrl],
    );
    assert.deepEqual(
      s.manager.list().map(({ host }) => host),
      [setup('gitlab-self-managed').expect.host],
    );
  });

  it('Scenario: Given a saved connection whose fetch fails or is stopped, when it has served, then it is gone all the same, and the ending is said', async t => {
    const stop = new AbortController();
    const endings = [
      [
        () => Promise.reject(failing('fatal: unable to access: Could not resolve host')),
        'SCM_GIT_NETWORK_FAILED',
      ],
      [() => Promise.reject(failing('remote: Access denied')), 'source_not_connected'],
      [() => assert.fail('git ran'), 'storage_full', { diskLimits: fullDisk() }],
      [
        () => {
          stop.abort();
          throw new Error('stopped');
        },
        undefined,
      ],
    ];
    for (const [ending, code, options] of endings) {
      const s = sources(t, {
        saved: saves('github-user'),
        execute: args => (isFetch(args) ? ending() : null),
        ...options,
      });
      await assert.rejects(
        s.restore(s.session('github-user'), code ? {} : { signal: stop.signal }),
        error => {
          if (code) assert.equal(error.code, code);
          assert.equal(String(error.message).includes(TOKEN), false);
          return true;
        },
      );
      assert.deepEqual(s.manager.list(), []);
    }
  });

  it('Scenario: Given a saved connection of an organization that fetches, when another organization is opened, then nobody ever saw the connection, it ends with the fetch, and the text says what to open', async t => {
    const fetching = Promise.withResolvers();
    const ended = Promise.withResolvers();
    t.after(() => ended.resolve());
    const s = sources(t, {
      open: ONE,
      saved: saves('github-user'),
      execute: args => {
        if (!isFetch(args)) return null;
        fetching.resolve();
        return ended.promise;
      },
    });
    const restored = assert.rejects(s.restore(s.session('github-user', ONE)), {
      code: 'organization_changed',
      message: /while Two is open\. Open One, then/,
    });
    await fetching.promise;
    assert.deepEqual([await s.facade.list(), s.manager.list()], [[], []]);
    s.change(TWO);
    ended.resolve(); // git answers, but its connection has ended
    await restored;
    assert.equal(
      s.executions.some(({ args }) => args.includes('checkout')),
      false,
    );
  });

  it('Scenario: Given no connection that has the repository, when the files are needed, then the text says what to connect', async t => {
    const s = sources(t, { saved: saves('gitlab-self-managed') });
    await assert.rejects(s.restore(s.session('gitlab-com')), {
      status: 412,
      message:
        'acme/svc cannot be fetched again: its source is not connected. Connect it again under Settings → Integrations.',
    });
    assert.deepEqual(s.manager.list(), []);
  });

  for (const [what, open, organization, work, message] of [
    ['another organization is open', TWO, ONE, ONE, /while Two is open\. Open One, then/],
    ['no organization is open', null, ONE, ONE, /while no organization is open\. Open One, then/],
    [
      'an organization is open, for own work',
      ONE,
      undefined,
      null,
      /while One is open\. Close the/,
    ],
    [
      'the work is of another organization than the files',
      ONE,
      ONE,
      TWO,
      /cannot be fetched again/,
    ],
  ])
    it(`Scenario: Given that ${what}, when the files are needed, then no connection is used, and the text says what to open`, async t => {
      const s = sources(t, { open, live: ['github-user'], saved: saves('github-user') });
      await s.connect();
      const requests = s.requests.length;
      await assert.rejects(s.restore(s.session('github-user', organization), { work }), {
        code: 'organization_changed',
        status: 409,
        message,
      });
      assert.deepEqual([s.requests.length, s.asked, s.executions], [requests, [], []]);
    });
});
