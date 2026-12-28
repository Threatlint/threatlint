'use strict';

/**
 * Feature: the connections of an organization of the team library's Supabase project in the web app
 * (lib/gateway/organization-connections.cjs, mounted by organization-routes.cjs). The gateway is the real
 * one over the project of helpers/web-organizations.cjs. What a change does there and in the desktop app
 * alike is the table of helpers/confirmed-changes.cjs; here is what only this app is: it opens no secret,
 * shows model services alone, confirms members on the page too, and never has the page on its own host.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { describe, it } = require('node:test');
const { createWebApp } = require('../web-server.cjs');
const { ALICE_GITHUB, OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { BOB_GITHUB, CAROL_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const { describeConfirmedChanges, withModels, PAGE } = require('./helpers/confirmed-changes.cjs');
const { startWebGateway } = require('./helpers/web-organizations.cjs');

const SHARED = '/api/shared-library';
const CONNECTIONS = `${SHARED}/connections`;

/** person in a browser with Acme open; person is a member with role, and Alice an administrator. */
async function start(t, { page = PAGE, person = OCTOCAT, role = 'administrator' } = {}) {
  const context = await startWebGateway(t, { page });
  const { project, signIn } = context;
  const acme = project.organization({ name: 'Acme' });
  if (person !== ALICE_GITHUB) project.member(acme, person, role);
  const browser = await signIn(person);
  const opened = await browser.post(`${SHARED}/organizations/open`, { organization: acme.id });
  assert.equal(opened.status, 200, JSON.stringify(opened.body));
  const send = (method, route, json) => {
    const path = route.startsWith('/api')
      ? route
      : `${CONNECTIONS}${route}?organization=${acme.id}`;
    return browser.get(path, { method, json });
  };
  return { ...context, acme, browser, send };
}

describeConfirmedChanges('the web app', { start, changesItself: false });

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
        [{ change: false, openSaved: false }, ['model'], role === 'administrator'],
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

  it('Scenario: Given the web app, when the models of a key are asked for, or no organization is open, then there is no such route, and no connection', async t => {
    const here = await start(t);
    const typed = { provider: 'claude', apiKey: ['typed', 'key'].join('-') };
    assert.equal((await here.send('POST', '/models', typed)).status, 404);
    const personal = await here.signIn(ALICE_GITHUB);
    for (const query of ['', `?organization=${here.acme.id}`]) {
      const { status, body } = await personal.get(`${CONNECTIONS}${query}`);
      assert.deepEqual([status, body.code], [409, 'organization_changed'], query);
    }
  });

  it('Scenario: Given a suspended organization, when an administrator reads, removes and chooses, then the list is there, the removal is confirmed on the page, and the choice is refused there', async t => {
    const here = await withModels(await start(t));
    const { project, acme, chosen, other, choice } = here;
    project.suspend(acme);
    const { body } = await here.send('GET', '');
    assert.deepEqual([body.organization.canChange, body.connections.length], [true, 2]);
    const confirm = async (choices, ...request) => {
      const asked = await here.send(...request);
      assert.equal(asked.status, 200, JSON.stringify(asked.body));
      const args = { p_request: asked.body.confirmation.id, p_choices: choices };
      return project.call(OCTOCAT, 'threatlint_confirm', args);
    };
    const choose = { integration: other, from: choice };
    const refused = await confirm(
      { useForOrganization: true },
      ...['POST', '/organization-model', choose],
    );
    assert.match(refused.body.message, /^suspended:/);
    const removed = await confirm({}, 'DELETE', `/${other}`);
    assert.equal(removed.status, 200, JSON.stringify(removed.body));
    const after = await here.send('GET', '');
    assert.deepEqual(
      after.body.connections.map(({ id }) => id),
      [chosen],
    );
  });

  it('Scenario: Given a form over 8 kB, or more than 100 changes of one person, when they are sent, then they are refused, nothing is asked for, and the list is still read', async t => {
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
    assert.equal(here.project.confirmationRequests.size, 0);
  });

  it('Scenario: Given nobody signed in, when any of these routes is asked, then it is refused', async t => {
    const { call, acme } = await start(t);
    for (const [route, options] of [
      [CONNECTIONS, {}],
      [`${CONNECTIONS}/connect?organization=${acme.id}`, { json: {} }],
      [`${SHARED}/confirmations/${crypto.randomUUID()}`, {}],
    ])
      assert.equal((await call(route, options)).status, 401, route);
  });

  it('Scenario: Given a page on the host of the web app, when it starts, then it says why it does not', () => {
    for (const confirmUrl of ['https://app.example.com/', 'https://app.example.com:8443/'])
      assert.throws(
        () =>
          createWebApp({
            origin: 'https://app.example.com',
            webOrganizations: { config: { confirmUrl } },
          }),
        /THREATLINT_CONFIRM_URL must name another host than THREATLINT_WEB_ORIGIN/,
      );
  });
});

describe('Feature: an administrator confirms a member from the web app', () => {
  const memberOf = ({ githubId }) => ({ githubId });
  const started = async (t, options) => {
    const here = await start(t, options);
    const { project, acme, browser } = here;
    project.member(acme, CAROL_GITHUB, 'analyst', { confirmed: false });
    const confirm = role =>
      browser.post(`${SHARED}/members/confirm`, {
        ...{ organization: acme.id, member: memberOf(CAROL_GITHUB), role },
      });
    const list = async () => (await browser.get(`${SHARED}/members?organization=${acme.id}`)).body;
    return { ...here, confirm, list };
  };
  const isConfirmed = ({ members }) =>
    members.find(({ githubId }) => githubId === CAROL_GITHUB.githubId).confirmed;

  it('Scenario: Given the page, when a member is confirmed, then it is asked for there, and done once it is confirmed', async t => {
    const { project, confirm, list, acme } = await started(t);
    const before = await list();
    assert.deepEqual(
      [before.canConfirm, isConfirmed(before), before.organization],
      [true, false, { id: acme.id, name: 'Acme', confirmsOnPage: true, confirmationPage: PAGE }],
    );
    const { status, body } = await confirm('analyst');
    assert.equal(status, 200, JSON.stringify(body));
    const { id, kind, state, link } = body.confirmation;
    assert.deepEqual([kind, state, link], ['confirm_member', 'waiting', `${PAGE}#${id}`]);
    assert.equal(isConfirmed(await list()), false);
    const answer = await project.call(OCTOCAT, 'threatlint_confirm', {
      ...{ p_request: id, p_choices: { typed: { member: CAROL_GITHUB.githubId } } },
    });
    assert.equal(answer.status, 200, JSON.stringify(answer.body));
    assert.equal(isConfirmed(await list()), true);
  });

  it('Scenario: Given no page, or an analyst, when a member is confirmed, then it is refused and nobody is confirmed', async t => {
    const without = await started(t, { page: null });
    assert.equal((await without.list()).canConfirm, false);
    const { status, body } = await without.confirm('analyst');
    assert.deepEqual([status, body.code], [409, 'no_confirmation_page']);
    const analyst = await started(t, { person: BOB_GITHUB, role: 'analyst' });
    assert.equal((await analyst.list()).canConfirm, false);
    assert.equal((await analyst.confirm('analyst')).status, 403);
    for (const { project } of [without, analyst])
      assert.equal(
        project.events.some(({ kind }) => kind === 'member_confirmed'),
        false,
      );
  });
});
