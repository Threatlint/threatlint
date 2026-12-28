'use strict';

/**
 * Feature: the connections of an organization of the team library's Supabase project in the web app
 * (lib/gateway/organization-connections.cjs, mounted by organization-routes.cjs). The gateway is the real
 * one over the project of helpers/web-organizations.cjs. It reads the model services alone and opens no
 * secret. What an administrator changes, there and in the members and the GitHub organization, is each line of
 * helpers/confirmed-changes.cjs and a few more: it goes on with the token of the person's own sign-in, which
 * is searched for everywhere else. How long that token is kept is kept-tokens.test.cjs.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const { noService } = require('./helpers/credential-service.cjs');
const { ALICE_GITHUB, OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { BOB_GITHUB, CAROL_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const { withModels, CHANGES } = require('./helpers/confirmed-changes.cjs');
const { startWebGateway } = require('./helpers/web-organizations.cjs');

const SHARED = '/api/shared-library';
const CONNECTIONS = `${SHARED}/connections`;
const MARKER = ['marker', 'secret', '5d13'].join('-');
const SAVED = ['saved', 'secret', '8c02'].join('-');
const CLAUDE = Object.freeze({ provider: 'claude', kind: 'model' });

/**
 * person in a browser with Acme open, who signed in with token, which has these claims. They are a member
 * with role, and Alice is an administrator.
 */
async function start(t, { person = OCTOCAT, role = 'administrator', claims } = {}) {
  const context = await startWebGateway(t);
  const { project, signIn } = context;
  const acme = project.organization({ name: 'Acme' });
  if (person !== ALICE_GITHUB) project.member(acme, person, role);
  const browser = await signIn(person, { claims });
  const opened = await browser.post(`${SHARED}/organizations/open`, { organization: acme.id });
  assert.equal(opened.status, 200, JSON.stringify(opened.body));
  const send = (method, route, json) => {
    const path = route.startsWith('/api')
      ? route
      : `${CONNECTIONS}${route}?organization=${acme.id}`;
    return browser.get(path, { method, json });
  };
  return { ...context, acme, browser, send, token: browser.token };
}

describe('Feature: the connections of an organization in the web app', () => {
  it('Scenario: Given model services and a tracker, when an administrator and a viewer read, then both see the model services alone, and what this app may not do', async t => {
    for (const role of ['administrator', 'viewer']) {
      const here = await withModels(await start(t, { role }));
      await here.alice('save_integration', {
        ...{ p_integration: crypto.randomUUID(), p_revision: 0, p_secrets: {} },
        p_connection: {
          ...{ provider: 'jira', name: 'Jira', enabled: true, isDefault: true },
          fields: { baseUrl: 'https://acme.atlassian.net', project: 'SEC', issueType: 'Task' },
        },
      });
      const { status, body } = await here.send('GET', '');
      assert.equal(status, 200, JSON.stringify(body));
      const { can, kinds, canChange } = body.organization;
      assert.deepEqual(
        [can, kinds, canChange],
        [{ openSaved: false }, ['model'], role === 'administrator'],
      );
      assert.deepEqual(
        body.connections.map(({ provider, hasApiKey }) => [provider, hasApiKey]),
        [
          ['claude', true],
          ['claude', true],
        ],
      );
      const history = await here.send('GET', `/${here.chosen}/history`);
      assert.equal(history.status, 200, JSON.stringify(history.body));
      assert.deepEqual(
        [...new Set(history.body.entries.map(({ by }) => by))],
        [ALICE_GITHUB.login],
      );
      assert.deepEqual(here.opened, [], 'no secret was opened');
    }
  });

  it('Scenario: Given the web app, when no organization is open, then it has no connection', async t => {
    const here = await start(t);
    const personal = await here.signIn(ALICE_GITHUB);
    for (const query of ['', `?organization=${here.acme.id}`]) {
      const { status, body } = await personal.get(`${CONNECTIONS}${query}`);
      assert.deepEqual([status, body.code], [409, 'organization_changed'], query);
    }
  });

  it('Scenario: Given a model that is allowed on the web, when an administrator ends that here, then it is over, also in a suspended organization', async t => {
    const here = await withModels(await start(t));
    await here.alice('set_web_model', { p_choice: here.choice });
    assert.equal((await here.send('GET', '')).body.webModel.allowed, true);
    here.project.suspend(here.acme);
    const { status, body } = await here.send('POST', '/web-model', { allowed: false });
    assert.equal(status, 200, JSON.stringify(body));
    assert.equal(body.webModel.allowed, false);
  });

  it('Scenario: Given a form over 8 kB, or more than 100 changes of one person, when they are sent, then they are refused, and the list is still read', async t => {
    const here = await start(t);
    const large = { provider: 'claude', kind: 'model', name: 'x'.repeat(9000) };
    assert.equal((await here.send('POST', '/connect', large)).status, 413);
    // Opening Acme and the large form were two of them.
    const answers = await Promise.all(
      Array.from({ length: 99 }, () => here.send('DELETE', '/nobodys')),
    );
    const counts = Map.groupBy(answers, ({ status }) => status);
    assert.deepEqual([counts.get(404).length, counts.get(429).length], [98, 1]);
    const [{ body }] = counts.get(429);
    assert.equal(body.code, 'rate_limited');
    assert.equal((await here.send('GET', '')).status, 200);
  });

  it('Scenario: Given nobody signed in, when any of these routes is asked, then it is refused', async t => {
    const { call, acme } = await start(t);
    for (const [route, options] of [
      [CONNECTIONS, {}],
      [`${CONNECTIONS}/connect?organization=${acme.id}`, { json: {} }],
    ])
      assert.equal((await call(route, options)).status, 401, route);
  });
});

describe('Feature: an administrator changes an organization in the web app', () => {
  const AGAIN = 'Sign in again to make this change.';
  const ago = seconds => ({ iat: Math.floor(Date.now() / 1000) - seconds });
  /** A sign-in that is good for the web app, and too old for a change. */
  const OLD = { ...ago(8 * 3600 + 60), exp: ago(-3600).iat };
  const bearer = token => ({ headers: { Authorization: `Bearer ${token}` } });
  const changesOf = ({ opened }) => opened.map(({ action, change }) => change ?? action);
  const memberOf = ({ acme }, more) => ({
    ...{ organization: acme.id, member: { githubId: CAROL_GITHUB.githubId }, ...more },
  });
  /** Every kind of change that needs the person's own sign-in: [what, request(here)]. */
  const STEPS = [
    ...CHANGES,
    ['the models of a saved key', ({ chosen }) => ['POST', '/models', { ...CLAUDE, id: chosen }]],
    ...[
      ['somebody is invited', 'invite', { login: 'dave-acme', role: 'analyst' }],
      ['a role is raised', 'role', { role: 'administrator' }],
      ['a role is confirmed', 'confirm', { role: 'analyst' }],
    ].map(([what, step, more]) => [
      ...[what, here => ['POST', `${SHARED}/members/${step}`, memberOf(here, more)]],
    ]),
    [
      'the role of the GitHub organization is raised',
      ({ acme }) => [
        ...['POST', `${SHARED}/github-access/role`],
        { organization: acme.id, role: 'administrator' },
      ],
    ],
  ];
  /** Acme with everything that STEPS change, and an administrator there in a browser. */
  async function ready(t, options) {
    const here = await withModels(await start(t, options));
    const { project, access, acme, credentials, stub, tokenOf } = here;
    project.member(acme, CAROL_GITHUB, 'analyst', { confirmed: false });
    access.link(acme, { by: ALICE_GITHUB, role: 'analyst' });
    const sealing = {
      ...{ action: 'seal', organization: acme.id, integration: here.chosen, provider: 'claude' },
      ...{ fields: {}, secrets: { apiKey: SAVED }, personToken: tokenOf(ALICE_GITHUB) },
    };
    const sealed = await credentials.handle(
      new Request(stub.url, { method: 'POST', body: JSON.stringify(sealing) }),
    );
    const [secret] = project.integrations.get(here.chosen).secrets;
    secret.ciphertext = (await sealed.json()).secrets.apiKey;
    credentials.models = (url, headers) => {
      here.modelsAsked = [...(here.modelsAsked ?? []), [url, headers.get('x-api-key')]];
      return Response.json({ data: [{ id: 'claude-x', display_name: 'Claude X' }] });
    };
    return here;
  }

  it('Scenario: Given an administrator who signed in, when they make each change, then the project is asked for it with their sign-in alone, says that it came from the web, and the token is nowhere else', async t => {
    for (const [what, requestOf] of STEPS) {
      const claims = ago(7 * 3600);
      const here = await ready(t, { claims });
      const { project, stub, workers, directory, logs, token } = here;
      const [asked, told] = [stub.calls.length, project.events.length];
      const { status, body } = await here.send(...requestOf(here));
      assert.equal(status, 200, `${what}: ${JSON.stringify(body)}`);
      assert.ok(here.opened.length, what);
      assert.ok(
        here.opened.every(({ personToken }) => personToken === token),
        what,
      );
      const changed = stub.calls
        .slice(asked)
        .filter(({ path }) => /_(?:save|remove|set|allow|add|invite|confirm)_?/.test(path));
      for (const { method, path, body: sent } of changed) {
        assert.match(path, /threatlint_svc_/, `${what}: ${method}`);
        assert.equal(sent.p_actor, Number(OCTOCAT.githubId), what);
      }
      const events = project.events.slice(told);
      assert.ok(events.length || /models|connection is saved/.test(what), what);
      assert.deepEqual([...new Set(events.map(({ app }) => app))].filter(Boolean), [
        ...(events.length ? ['web'] : []),
      ]);

      await here.browser.get('/api/scans');
      assert.ok(workers.requests.some(({ url }) => url === '/api/scans'));
      const files = fs
        .readdirSync(directory, { recursive: true, withFileTypes: true })
        .filter(file => file.isFile())
        .map(file => fs.readFileSync(path.join(file.parentPath, file.name), 'utf8'));
      const elsewhere = [body, logs, stub.calls, workers.requests, [...workers.handed], files];
      for (const secret of [token, 'typed-key', SAVED])
        assert.equal(JSON.stringify(elsewhere).includes(secret), false, `${what}: ${secret}`);
    }
  });

  it('Scenario: Given a sign-in that is over eight hours old, when any of these changes is made, then 403 asks for a new one and nothing was asked for, and with a new one the same request is done, and the next needs none', async t => {
    const here = await ready(t, { claims: OLD });
    const { project, acme, browser, tokenOf } = here;
    // Their own memberships may be read again meanwhile, which is no change.
    const events = () => project.events.filter(({ kind }) => kind !== 'person_synced').length;
    const before = [events(), changesOf(here)];
    for (const [what, requestOf] of STEPS) {
      const { status, body } = await here.send(...requestOf(here));
      assert.deepEqual([status, body], [403, { error: AGAIN, code: 'sign_in_again' }], what);
    }
    assert.deepEqual([events(), changesOf(here)], before);
    assert.equal((await here.send('GET', '')).status, 200, 'the session goes on');

    const invite = login => [
      `${SHARED}/members/invite`,
      { organization: acme.id, login, role: 'analyst' },
    ];
    const renewed = bearer(tokenOf(OCTOCAT));
    assert.equal((await browser.post(...invite('dave-acme'), renewed)).status, 200);
    assert.equal((await browser.post(...invite('erin-acme'))).status, 200);
    assert.deepEqual(changesOf(here), ['invite', 'invite']);
  });

  it('Scenario: Given a new sign-in that is not good, when a change is sent with it, then 403 says so, nothing is done, and the token from before stays', async t => {
    const here = await ready(t);
    const { acme, browser, tokenOf, token, opened } = here;
    const route = `${SHARED}/members/invite`;
    const form = { organization: acme.id, login: 'dave-acme', role: 'analyst' };
    for (const [what, sent, error = AGAIN] of [
      ['no token', crypto.randomBytes(20).toString('hex')],
      ['too old', tokenOf(OCTOCAT, { claims: OLD })],
      [
        ...['another account', tokenOf(ALICE_GITHUB)],
        'You signed in with another GitHub account. Switch to the one you use here on github.com, then try again.',
      ],
    ]) {
      const { status, body } = await browser.post(route, form, bearer(sent));
      assert.deepEqual([status, body], [403, { error, code: 'sign_in_again' }], what);
    }
    assert.deepEqual(opened, []);
    assert.equal((await browser.post(route, form)).status, 200);
    assert.deepEqual(
      opened.map(({ personToken }) => personToken),
      [token],
    );
  });

  it('Scenario: Given a sign-in that is over eight hours old, when the model on the web is ended, an invitation is taken back or somebody is removed, then none is needed', async t => {
    const here = await ready(t, { claims: OLD });
    const { project, acme, browser, opened } = here;
    await here.alice('set_web_model', { p_choice: here.choice });
    const invitation = project.invitation(acme, 'dave-acme');
    const organization = acme.id;
    for (const [route, json] of [
      [`${CONNECTIONS}/web-model?organization=${organization}`, { allowed: false }],
      [`${SHARED}/members/revoke`, { organization, invitation }],
      [`${SHARED}/members/remove`, memberOf(here)],
    ])
      assert.equal((await browser.post(route, json)).status, 200, route);
    assert.deepEqual(opened, []);
  });

  it('Scenario: Given a member whom an administrator adds, or confirms, when the members are read, then they are confirmed, by whom and in the web app is told', async t => {
    const here = await ready(t);
    const { acme, browser, signIn } = here;
    const list = await browser.get(`${SHARED}/members?organization=${acme.id}`);
    assert.equal(list.body.canConfirm, true);
    const { status, body } = await browser.post(
      `${SHARED}/members/confirm`,
      memberOf(here, { role: 'analyst' }),
    );
    assert.equal(status, 200, JSON.stringify(body));
    const { confirmed, confirmedBy, confirmedAt, confirmedOnWeb } = body.members.find(
      ({ login }) => login === CAROL_GITHUB.login,
    );
    assert.deepEqual([confirmed, confirmedBy.login, confirmedOnWeb], [true, OCTOCAT.login, true]);
    assert.ok(Date.parse(confirmedAt));

    const { login } = BOB_GITHUB;
    const organization = acme.id;
    await browser.post(`${SHARED}/members/find`, { organization, login });
    const added = await browser.post(`${SHARED}/members/add`, {
      ...{ organization, login, githubId: BOB_GITHUB.githubId, role: 'analyst' },
    });
    assert.equal(added.status, 200, JSON.stringify(added.body));
    await signIn(BOB_GITHUB).then(bob =>
      bob.post(`${SHARED}/organizations/accept`, { organization }),
    );
    const read = (await browser.get(`${SHARED}/members?organization=${organization}`)).body;
    const bob = read.members.find(member => member.login === login);
    assert.deepEqual([bob.confirmed, bob.confirmedBy.login], [true, OCTOCAT.login]);
  });

  it('Scenario: Given a typed key or a saved one, when its models are loaded, then the credential service asks for them, and a service that does not list them is told', async t => {
    const here = await ready(t);
    const models = more => here.send('POST', '/models', { ...CLAUDE, ...more });
    const listed = { models: [{ id: 'claude-x', name: 'Claude X' }], manual: false };
    for (const [more, key] of [
      [{ apiKey: MARKER }, MARKER],
      [{ id: here.chosen }, SAVED],
    ]) {
      const { status, body } = await models(more);
      assert.deepEqual([status, body], [200, listed]);
      assert.equal(here.modelsAsked.at(-1)[1], key);
    }
    here.credentials.models = () => new Response(null, { status: 401 });
    const refused = await models({ apiKey: MARKER });
    assert.deepEqual([refused.status, refused.body.code], [400, 'not_listed']);
    assert.match(refused.body.error, /^The models could not be listed\. Check the key/);
    assert.equal(JSON.stringify(here.logs).includes(MARKER), false);
  });

  it('Scenario: Given a project whose services do not know the web app’s sign-in, when a change is made, then it is told to ask the library owner', async t => {
    const here = await ready(t);
    here.credentials.handle = await noService();
    const { status, body } = await here.send('DELETE', `/${here.other}`);
    assert.deepEqual([status, body.code], [503, 'sign_in_not_configured']);
    assert.match(body.error, /^This project is not set up to change organizations on the web/);
  });
});
