'use strict';

/**
 * Feature: a change is confirmed on the confirmation page, the whole way: asked for at a route of the
 * desktop app or of the web app, kept by the real migrations on PostgreSQL, confirmed in the page's own
 * files with the Edge Function's own code, and seen in the app again. The Workbench, the web gateway, its
 * database link and the credential services are the real ones. Supabase's Auth and PostgREST are
 * helpers/supabase-pg.cjs's; GitHub, the model service, Auth0 and the workers are fakes.
 *
 * Alice made Acme and administers it. Bob is an analyst whom the web gateway added, so nobody has
 * confirmed him. What each kind of request asks, says and refuses in detail is in confirm-page.test.cjs,
 * helpers/confirmed-changes.cjs and shared-library-org-confirmations-rls.test.cjs.
 *
 * Skipped unless THREATLINT_TEST_DATABASE_URL names a disposable loopback server.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { describe, it } = require('node:test');
const { confirmBrowser, ORIGIN } = require('./helpers/confirm-page.cjs');
const {
  credentialService,
  webCredentialService,
  pageCredentialService,
} = require('./helpers/credential-service.cjs');
const { browse, ALICE_GITHUB } = require('./helpers/supabase-auth-stub.cjs');
const { BOB_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const {
  supabaseProject,
  asGateway,
  gatewayPools,
  ageConfirmations,
  SKIP,
} = require('./helpers/supabase-pg.cjs');
const { startWebGateway, lookupAt } = require('./helpers/web-organizations.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { organizationFailure } = require('../lib/shared-library/organizations.cjs');
const { createProjectLink } = require('../lib/web-organizations/project-link.cjs');

const PAGE = `${ORIGIN}/`;
const SHARED = '/api/shared-library';
const MIGRATIONS = Object.freeze([
  ...['0001', '0002', '0003', '0004', '0005', '0006', '0007', '0008', '0009', '0010', '0011'],
  '0012',
]);
const ADDRESS = 'https://models.example.com/acme';
const MODEL = 'claude-opus-5-6';
const [KEY, NEW_KEY] = ['marker-key-one', 'marker-key-two'];
const FORM = Object.freeze({
  ...{ provider: 'claude', kind: 'model', name: 'Everyday', enabled: true, isDefault: false },
  ...{ baseUrl: ADDRESS, model: '' },
});
const madeAt = '2020-01-01T00:00:00Z';
const account = ({ login, githubId }) => ({
  ...{ login, id: Number(githubId), type: 'User', created_at: madeAt },
});
const ACCOUNTS = Object.freeze({
  [`/users/${BOB_GITHUB.login}`]: account(BOB_GITHUB),
  '/users/bobb': account({ login: 'bobb', githubId: '81' }),
  '/users/bob-b': account({ login: 'bob-b', githubId: '82' }),
});
const USE = 'Use it for the reviews of everybody in Acme';
const WEB = 'The web app may use';

/** The project with Acme, its services for secrets, and a browser of Alice's at the page. */
async function acmeProject(t, { later } = {}) {
  const project = await supabaseProject(t, {
    ...{ migrations: MIGRATIONS, later, people: [ALICE_GITHUB, BOB_GITHUB] },
  });
  const { db } = project;
  const toService = {
    'threatlint-credentials': await credentialService(project.fetchImpl),
    'threatlint-credentials-web': await webCredentialService(project.fetchImpl),
  };
  const fetchImpl = async (url, init) => {
    const [, service] = /^\/functions\/v1\/([a-z-]+)$/.exec(new URL(url).pathname) ?? [];
    return toService[service]?.(new Request(url, init)) ?? project.fetchImpl(url, init);
  };
  /** Everything the page's function was given a key for, as the model service saw it. */
  const listed = [];
  const page = await pageCredentialService(
    async (url, init) => {
      if (!String(url).startsWith(ADDRESS)) return project.fetchImpl(url, init);
      listed.push(new Headers(init.headers).get('x-api-key'));
      return Response.json({ data: [{ id: MODEL, display_name: 'Claude Opus' }] });
    },
    { pageOrigin: ORIGIN },
  );
  const browser = confirmBrowser(
    { stub: project },
    { person: ALICE_GITHUB, accounts: ACCOUNTS, service: (_body, request) => page(request) },
  );
  /** What a computer of the person asks the project itself. */
  const desk = async (person, path, body) => {
    const headers = {
      ...{ apikey: project.key, Authorization: `Bearer ${await project.signIn(person)}` },
      'Content-Type': 'application/json',
    };
    const url = `${project.url}${path}`;
    const answer = await fetchImpl(url, { method: 'POST', headers, body: JSON.stringify(body) });
    const said = await answer.json();
    assert.equal(answer.status, 200, `${path}: ${JSON.stringify(said)}`);
    return said;
  };
  const rpc = (person, name, args = {}) => desk(person, `/rest/v1/rpc/threatlint_${name}`, args);
  for (const person of [ALICE_GITHUB, BOB_GITHUB]) await rpc(person, 'sync_me');
  const acme = await rpc(ALICE_GITHUB, 'create_organization', {
    ...{ p_name: 'Acme', p_request: crypto.randomUUID() },
  });
  await asGateway(
    db,
    `SELECT public.threatlint_gw_add_member(p_actor => $1::bigint, p_org => $2, p_github_id => $3::bigint,
       p_login => $4, p_name => $4, p_role => 'analyst')`,
    [ALICE_GITHUB.githubId, acme.id, BOB_GITHUB.githubId, BOB_GITHUB.login],
  );
  await rpc(BOB_GITHUB, 'accept_organization', { p_org: acme.id });

  const createPool = gatewayPools(db);
  const config = { url: project.url, key: project.key, database: {} };
  const link = createProjectLink({ config, fetchImpl, createPool, log: assert.fail });
  db.beforeDrop.push(() => link.close());
  const open = { action: 'open', organization: acme.id, purpose: 'review' };
  return {
    ...{ project, db, acme, browser, listed, fetchImpl, createPool },
    /** The key that a review gets, on Alice's computer and on the web. Refused: what the app tells. */
    keyOnComputer: async integration => {
      const path = '/functions/v1/threatlint-credentials';
      return (await desk(ALICE_GITHUB, path, { ...open, integration })).secrets.apiKey;
    },
    keyOnWeb: () =>
      link
        .forPerson(ALICE_GITHUB.githubId)
        .invoke('threatlint-credentials', open)
        .then(
          ({ secrets }) => secrets.apiKey,
          error => organizationFailure(error, { name: 'Acme' }).code,
        ),
  };
}

/** Each app with Alice signed in and Acme open: ask(method, route, body) -> { status, body }. */
const APPS = Object.freeze({
  'the desktop app': async (t, { project, db, acme, fetchImpl }, page) => {
    t.mock.method(console, 'error', () => {});
    const quiet = { debounceMs: 3_600_000, intervalMs: 3_600_000 };
    const harness = await startWorkbench(t, {
      env: {
        ...{ ...project.env, THREATLINT_PROFILE_WORKER: undefined },
        THREATLINT_CONFIRM_URL: page ?? undefined,
      },
      integrations: { sharedLibrary: { fetchImpl, timings: quiet } },
    });
    db.beforeDrop.push(() => harness.close());
    const { signIn } = (await harness.api(`${SHARED}/sign-in`, {})).body;
    await browse(project, signIn.link, { user: ALICE_GITHUB });
    for (const [step, body] of [
      ['sign-in/confirm', { accept: true }],
      ['organizations/open', { organization: acme.id }],
    ]) {
      const answer = await harness.api(`${SHARED}/${step}`, body);
      assert.equal(answer.status, 200, `${step}: ${JSON.stringify(answer.body)}`);
    }
    return {
      ask: harness.request,
      connections: '/api/management/connections',
      changesItself: true,
    };
  },
  'the web app': async (t, { project, db, acme, fetchImpl, createPool }, page) => {
    const logs = [];
    const { signIn } = await startWebGateway(t, {
      page,
      within: async () => ({
        ...{ stub: project, fetchImpl, createPool, logs, closers: db.beforeDrop },
        ...{ lookup: lookupAt({}), now: Date.now, log: line => logs.push(line) },
      }),
    });
    const browser = await signIn(ALICE_GITHUB);
    const opened = await browser.post(`${SHARED}/organizations/open`, { organization: acme.id });
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
    return {
      ask: (method, route, json) => browser.get(route, { method, json }),
      ...{ connections: `${SHARED}/connections`, changesItself: false },
    };
  },
});

for (const [name, startApp] of Object.entries(APPS)) {
  /** The app over the project, and the steps of a person who goes from it to the page and back. */
  async function start(t, { page = PAGE, later } = {}) {
    const here = await acmeProject(t, { later });
    const { ask, connections, changesItself } = await startApp(t, here, page);
    const query = `?organization=${here.acme.id}`;
    const send = async (...request) => {
      const { status, body } = await ask(...request);
      assert.equal(status, 200, `${request[1]}: ${JSON.stringify(body)}`);
      return body;
    };
    const change = (method, route, body) => ask(method, `${connections}${route}${query}`, body);
    const read = () => send('GET', `${connections}${query}`);
    const follow = (id, step = '') =>
      send(
        step ? 'POST' : 'GET',
        `${SHARED}/confirmations/${id}${step}${query}`,
        step ? {} : undefined,
      );
    /** Asks for the change and opens its link: the request and the page. */
    async function toPage(request) {
      const { status, body } = await request;
      assert.equal(status, 200, JSON.stringify(body));
      assert.deepEqual(Object.keys(body), ['confirmation']);
      const { id, link, state } = body.confirmation;
      assert.deepEqual([link, state], [`${PAGE}#${id}`, 'waiting']);
      return { id, page: await here.browser.open(link.slice(PAGE.length + 1)) };
    }
    /** The same, confirmed after fill(page) with the button of that name. */
    async function confirmed(request, button, fill = () => {}) {
      const { id, page: shown } = await toPage(request);
      await fill(shown);
      await shown.press(button);
      assert.match(shown.text(), /^Done /);
      assert.equal((await follow(id)).state, 'confirmed');
      return read();
    }
    return {
      ...{ ...here, ask, changesItself, change, read, follow, toPage, confirmed },
      members: () => send('GET', `${SHARED}/members${query}`),
      confirmBob: () =>
        ask('POST', `${SHARED}/members/confirm`, {
          ...{ organization: here.acme.id, member: { githubId: BOB_GITHUB.githubId } },
          role: 'analyst',
        }),
    };
  }
  const bobIn = ({ members }) => members.find(({ login }) => login === BOB_GITHUB.login);
  /** The connection with its key, chosen for everybody and allowed on the web. */
  const added = ({ confirmed, change }) =>
    confirmed(change('POST', '/connect', FORM), 'Add', async page => {
      page.type('Gateway address', `${ADDRESS}/`);
      page.type('API key', KEY);
      await page.press('Load models');
      page.type('Model', MODEL);
      page.tick(USE);
      page.tick(WEB);
    });

  describe(
    `Feature: changes from ${name} to the page and back, on PostgreSQL`,
    { skip: SKIP },
    () => {
      it('Scenario: Given a new model service, when it is added, its key replaced, the web allowed again, another one made the default and chosen, and the first one removed, then each is done as it was confirmed and the keys open where they may', async t => {
        const here = await start(t);
        const { change, confirmed, keyOnComputer, keyOnWeb } = here;
        const first = await added(here);
        const [{ id, revision, baseUrl, model, hasApiKey }] = first.connections;
        assert.deepEqual([baseUrl, model, hasApiKey], [ADDRESS, MODEL, true]);
        assert.deepEqual(
          [first.organizationModel.integration, first.webModel.allowed, here.listed],
          [id, true, [KEY]],
        );
        assert.deepEqual([await keyOnComputer(id), await keyOnWeb()], [KEY, KEY]);

        const form = { ...FORM, id, model };
        const replaced = await confirmed(
          change('POST', '/connect', { ...form, revision }),
          'Save the change',
          page => {
            page.tick('Replace the saved API key');
            page.type('API key', NEW_KEY);
            page.tick(USE);
          },
        );
        assert.equal(replaced.webModel.allowed, false);
        assert.deepEqual(
          [await keyOnComputer(id), await keyOnWeb()],
          [NEW_KEY, 'web_model_not_allowed'],
        );

        const from = replaced.organizationModel.id;
        const allowed = await confirmed(
          change('POST', '/web-model', { allowed: true, from }),
          'Allow',
          page => page.tick(WEB),
        );
        assert.equal(allowed.webModel.allowed, true);
        assert.equal(await keyOnWeb(), NEW_KEY);

        const two = await confirmed(
          change('POST', '/connect', { ...FORM, name: 'Next', baseUrl: '', model }),
          'Add',
          page => page.type('API key', KEY),
        );
        const next = two.connections.find(connection => connection.name === 'Next');
        const preferred = await confirmed(
          change('POST', `/${next.id}/default`, {}),
          'Use by default',
          page => page.tick('Use it by default'),
        );
        assert.deepEqual(
          preferred.connections
            .filter(({ isDefault }) => isDefault)
            .map(connection => connection.id),
          [next.id],
        );
        const chosen = await confirmed(
          change('POST', '/organization-model', { integration: next.id, from }),
          'Use for everybody',
          page => page.tick(USE),
        );
        assert.deepEqual(
          [chosen.organizationModel.integration, chosen.webModel.allowed, await keyOnWeb()],
          [next.id, false, 'web_model_not_allowed'],
        );
        const last = await confirmed(change('DELETE', `/${id}`), 'Remove');
        assert.deepEqual(
          last.connections.map(connection => connection.id),
          [next.id],
        );
      });

      it('Scenario: Given requests that are cancelled in the app or on the page, too old, or answered twice with another address, when the app asks for them, then it hears so and nothing has changed', async t => {
        const here = await start(t);
        const { change, toPage, follow, read, db } = here;
        const before = await added(here);
        const [{ id }] = before.connections;
        const removal = () => toPage(change('DELETE', `/${id}`));

        const inApp = await removal();
        assert.equal((await follow(inApp.id, '/decline')).state, 'declined');
        await inApp.page.press('Remove');
        assert.match(inApp.page.text(), /^Nothing was changed This request was cancelled\./);

        const onPage = await removal();
        await onPage.page.press('Cancel');
        assert.equal((await follow(onPage.id)).state, 'declined');

        const old = await removal();
        await ageConfirmations(db, 16 * 60_000);
        await old.page.press('Remove');
        assert.match(old.page.text(), /^Nothing was changed .*too old/);
        assert.equal((await follow(old.id)).state, 'expired');

        const moved = {
          ...FORM,
          id,
          revision: 1,
          model: MODEL,
          baseUrl: 'https://other.example.com',
        };
        const swapped = await toPage(change('POST', '/connect', moved));
        swapped.page.type('API key', NEW_KEY);
        for (const [typed, words] of [
          ['https://mine.example.com', /This is not what the request says\./],
          ['https://mine.example.org', /somebody changed it on the way/],
        ]) {
          assert.equal((await follow(swapped.id)).state, 'waiting');
          swapped.page.type('Gateway address', typed);
          await swapped.page.press('Save the change');
          assert.match(swapped.page.text(), words);
        }
        assert.equal((await follow(swapped.id)).state, 'declined');
        assert.deepEqual(await read(), before);
        assert.deepEqual([await here.keyOnComputer(id), await here.keyOnWeb()], [KEY, KEY]);
      });

      it('Scenario: Given a member whom nobody confirmed, when two wrong accounts are entered and then the right one for a new request, then only the last confirms them', async t => {
        const here = await start(t);
        const { toPage, confirmed, confirmBob, follow, members } = here;
        const show = async (page, login) => {
          page.type('GitHub username or account number', login);
          await page.press('Show the account');
        };
        const before = await members();
        assert.deepEqual(
          [before.canConfirm, bobIn(before).confirmed, before.organization.confirmationPage],
          [true, false, PAGE],
        );
        const wrong = await toPage(confirmBob());
        for (const login of ['bobb', 'bob-b']) {
          assert.equal((await follow(wrong.id)).state, 'waiting');
          await show(wrong.page, login);
          await wrong.page.press('Yes, this is the person: analyst');
        }
        assert.match(wrong.page.text(), /The account you entered is not the one/);
        assert.equal((await follow(wrong.id)).state, 'declined');
        assert.equal(bobIn(await members()).confirmed, false);
        await confirmed(confirmBob(), 'Yes, this is the person: analyst', page =>
          show(page, `@${BOB_GITHUB.login}`),
        );
        assert.equal(bobIn(await members()).confirmed, true);
      });

      for (const [what, options] of [
        ['a project without 0013', { later: false }],
        ['no address of a page', { page: null }],
      ])
        it(`Scenario: Given ${what}, when a connection is saved and a member confirmed, then the desktop app does it itself and the web app refuses`, async t => {
          const here = await start(t, options);
          const before = await here.read();
          assert.equal('confirmsOnPage' in before.organization, false);
          const saved = await here.change('POST', '/connect', {
            ...FORM,
            model: MODEL,
            apiKey: KEY,
          });
          const confirmed = await here.confirmBob();
          if (here.changesItself) {
            assert.deepEqual(
              [saved.status, confirmed.status],
              [200, 200],
              JSON.stringify(saved.body),
            );
            assert.equal(await here.keyOnComputer(saved.body.connections[0].id), KEY);
          } else
            for (const { status, body } of [saved, confirmed])
              assert.deepEqual([status, body.code], [409, 'no_confirmation_page'], body.error);
          assert.equal((await here.read()).connections.length, here.changesItself ? 1 : 0);
          assert.equal(bobIn(await here.members()).confirmed, here.changesItself);
        });
    },
  );
}
