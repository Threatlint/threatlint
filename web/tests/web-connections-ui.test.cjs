'use strict';

/**
 * Feature: Settings > Integrations of the web app shows and changes the model services of the open
 * organization, in a second view above the web app's own connections (management.js). The real page
 * scripts run on the elements of index.html, and what they send for the organization goes to the real
 * gateway (helpers/web-organizations.cjs). The web app's own connections are the worker's, and answered
 * here. Each kind of change is held by gateway-organization-connections.test.cjs, and what it shows by
 * organization-integrations-ui.test.cjs, with the same scripts in the desktop app.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { PROVIDERS } = require('../lib/issue-trackers.cjs');
const { withModels } = require('./helpers/confirmed-changes.cjs');
const { settle } = require('./helpers/dom.cjs');
const { organizationPage } = require('./helpers/management.cjs');
const { OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { startWebGateway } = require('./helpers/web-organizations.cjs');

const SHARED = '/api/shared-library';
const CONNECTIONS = `${SHARED}/connections`;
const OTHER = 'Other';
const OWN = {
  ...{ id: 'own-jira', provider: 'jira', kind: 'tracker', name: 'Web Jira', enabled: true },
  ...{ baseUrl: 'https://web.atlassian.net', hasToken: true },
};

async function until(predicate, what) {
  const end = Date.now() + 5000;
  while (!predicate()) {
    if (Date.now() > end) assert.fail(`never happened: ${what}`);
    await settle();
  }
}

/** What the worker answers for the web app's own connections, with the address of what was sent there. */
function workerOf() {
  const sent = [];
  const answers = {
    '/api/management/connections': { connections: [OWN], providers: PROVIDERS },
    '/api/management/findings': { findings: [] },
    '/api/management/issue-sources': { sources: [] },
  };
  const answer = (url, body, method) => {
    if (method !== 'GET') sent.push(`${method} ${url}`);
    return {
      status: 200,
      body: answers[url.split('?')[0]] ?? answers['/api/management/connections'],
    };
  };
  return { sent, answer };
}

/**
 * Settings > Integrations of a member of Acme in the web app, or of somebody with no organization open.
 * Alice saved two model services there and chose the first. The person signed in signedInAgo seconds ago, and
 * windows() counts how often they were asked to sign in again.
 */
async function integrations(
  t,
  { role = 'administrator', isOpen = true, before, signedInAgo = 0 } = {},
) {
  const { project, signIn, tokenOf } = await startWebGateway(t);
  const acme = project.organization({ name: 'Acme' });
  project.member(acme, OCTOCAT, role);
  const here = await withModels({ project, acme });
  const iat = Math.floor(Date.now() / 1000) - signedInAgo;
  const browser = await signIn(OCTOCAT, { claims: { iat } });
  let windows = 0;
  const signInAgain = async () => {
    windows += 1;
    return tokenOf(OCTOCAT);
  };
  if (isOpen) {
    const opened = await browser.post(`${SHARED}/organizations/open`, { organization: acme.id });
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
  }
  await before?.(here);
  const worker = workerOf();
  const p = organizationPage({
    api: (url, json, method, { authorization } = {}) =>
      url.startsWith('/api/management')
        ? worker.answer(url, json, method)
        : browser.get(url, {
            ...{ method, json },
            ...(authorization ? { headers: { Authorization: authorization } } : {}),
          }),
    organization: isOpen ? { id: acme.id, name: 'Acme', role } : null,
    ...{ web: true, isWhole: true, globals: { ThreatlintAuth: { signInAgain } } },
  });
  const { $ } = p;
  p.ready();
  await until(() => p.requests.length, 'the start of the page');
  await settle(20);
  p.section('integrations');
  const rowsOf = prefix => [
    ...$(`${prefix}management-connections`).querySelectorAll('.integration-row'),
  ];
  await until(() => rowsOf('').length, 'the web app’s own rows');
  if (isOpen) await until(() => rowsOf('shared-').length, 'the rows of Acme');
  await settle(20);
  const row = (id, prefix = 'shared-') =>
    rowsOf(prefix).find(({ dataset }) => dataset.integration === id);
  const cardOf = name =>
    [...row('claude').querySelectorAll('.management-connection')].find(card =>
      card.textContent.includes(name),
    );
  const labels = element => [...element.querySelectorAll('button')].map(b => b.textContent);
  const press = (element, text) =>
    [...element.querySelectorAll('button')].find(b => b.textContent === text).click();
  const submit = name => $(name).dispatchEvent(new Event('submit', { cancelable: true }));
  let heard = 0;
  p.document.addEventListener('threatlint:organization-model', () => heard++);
  /** How often General was told to read the organization's model again since the page is ready. */
  const modelNews = () => heard;
  const changesSent = () =>
    p.requests.filter(({ url, method }) => url.startsWith(CONNECTIONS) && method !== 'GET');
  return {
    ...{ ...p, ...here, worker, row, rowsOf, cardOf, labels, press, submit },
    ...{ changesSent, modelNews, windows: () => windows },
  };
}

describe('Feature: the model services of the organization in the web app', () => {
  it('Scenario: Given Acme open, when Integrations opens, then its model services come first under the heading of the desktop app, with nothing else of Acme, the web app’s own connections follow, and the button in General leads to it', async t => {
    const p = await integrations(t);
    const panel = p.$('settings-integrations');
    assert.equal(panel.hidden, false);
    const headings = [...panel.querySelectorAll('h2, h3')]
      .filter(heading => heading.closest('dialog, [hidden]')?.contains(panel) !== false)
      .map(({ textContent }) => textContent);
    assert.deepEqual(headings.slice(0, 2), ['Integrations', 'Model services of Acme']);
    assert.equal(headings.filter(text => text === 'Model services of Acme').length, 1);
    assert.ok(headings.length > 3, 'the groups of the web app’s own connections');
    assert.deepEqual(
      p.rowsOf('shared-').filter(({ dataset }) => p.row(dataset.integration, '')),
      [],
      'no service is offered twice',
    );
    assert.match(p.row('jira', '').textContent, /Web Jira/);
    assert.equal(p.$('shared-organization-note').textContent.includes('Jira'), false);
    assert.equal(p.$('management-scope').hidden, false);
    p.section('models');
    await until(
      () => p.document.activeElement?.textContent === 'Model services of Acme',
      'the focus',
    );
  });

  for (const [who, options, note, buttons] of [
    [
      'an administrator',
      {},
      'Administrators change them. A connection is not tested when it is saved.',
      ['History', 'Edit', 'Use for the organization', 'Set default', 'Remove'],
    ],
    [
      'an administrator while Acme is suspended',
      { before: ({ project, acme }) => project.suspend(acme) },
      'Administrators change them. A connection is not tested when it is saved.',
      ['History', 'Edit', 'Use for the organization', 'Set default', 'Remove'],
    ],
    ...['analyst', 'viewer'].map(role => [
      ...[`an ${role}`.replace('an v', 'a v'), { role }],
      ...['Only an administrator of Acme can change them.', ['History']],
    ]),
  ])
    it(`Scenario: Given ${who}, when Integrations opens, then both model services are listed with what this person can do, and nothing else is offered`, async t => {
      const p = await integrations(t, options);
      const [about, services, , ...rest] = p
        .$('shared-organization-note')
        .textContent.split(/(?<=\.) /);
      assert.equal(about, 'These are the model services of Acme.');
      assert.equal(services, 'Every member sees the same.');
      assert.equal(rest.join(' ').replaceAll('’', "'"), note.replaceAll('’', "'"));
      const isOffered = buttons.length > 1;
      assert.deepEqual(p.labels(p.cardOf(OTHER)).sort(), [...buttons].sort());
      const enabled = [...p.cardOf(OTHER).querySelectorAll('button')].filter(b => !b.disabled);
      assert.equal(enabled.length, buttons.length);
      assert.equal(p.labels(p.row('gemini')).includes('Connect'), isOffered);
      const use = p.$('shared-organization-model-web');
      assert.equal(Boolean(use) && !use.disabled, isOffered);
      assert.doesNotMatch(p.$('settings-integrations').textContent, /desktop app/);
    });

  it('Scenario: Given no organization open, when Integrations opens, then the page has the web app’s own connections alone and asks for no others', async t => {
    const p = await integrations(t, { isOpen: false });
    assert.equal(p.$('shared-connections').hidden, true);
    assert.equal(p.$('shared-connections').children.length, 0);
    assert.deepEqual(
      p.requests.filter(({ url }) => url.startsWith(SHARED)),
      [],
    );
  });
});

describe('Feature: an administrator changes the model services in the web app', () => {
  /** Fills in the dialog of a new service, and saves it. */
  const enter = p => {
    p.press(p.row('gemini'), 'Connect');
    assert.equal(p.$('shared-management-connection-dialog').open, true);
    assert.ok(!p.$('management-connection-dialog').open);
    p.$('shared-management-connection-name').value = 'Gemini key';
    p.$('shared-management-connection-apiKey').value = 'typed';
    p.$('shared-management-connection-enabled').checked = true;
    p.submit('shared-management-connection-form');
  };
  const dialogOf = p => p.$('shared-management-connection-dialog');

  it('Scenario: Given a new service, when it is entered with its key, then it is listed with who saved the key, the typed key is gone from the page, and the web app’s own connections are as before', async t => {
    const p = await integrations(t);
    enter(p);
    await until(() => !dialogOf(p).open, 'the saved service');
    assert.match(p.row('gemini').textContent, /Gemini key.*Saved by @octocat on /);
    assert.equal(p.$('shared-management-connection-apiKey').value, '');
    assert.deepEqual([p.toasts, p.worker.sent, p.windows()], [['Google Gemini saved.'], [], 0]);
  });

  it('Scenario: Given a service, when its removal is answered with yes, then it is gone from its row and listed as removed in the web app, with its history', async t => {
    const p = await integrations(t);
    const removed = p.$('shared-organization-removed');
    assert.equal(removed.hidden, true);
    p.press(p.cardOf(OTHER), 'Remove');
    await until(() => p.toasts.length, 'the removal');
    assert.deepEqual([p.confirmed.length, p.toasts], [1, ['Connection removed.']]);
    assert.equal(p.cardOf(OTHER), undefined);
    assert.equal(removed.hidden, false);
    assert.match(removed.textContent, /Other, removed by @octocat on .* in the web app/);
    p.press(removed, 'History');
    const list = p.$('shared-management-history-list');
    await until(() => /alice-acme/.test(list.textContent), 'the history');
    const entries = [...list.querySelectorAll('p')].map(({ textContent }) => textContent);
    assert.match(entries[0], /^Removed by @octocat on .* in the web app$/);
    assert.match(entries.at(-1), /^Added by @alice-acme on .* \d{4}$/);
  });

  it('Scenario: Given a sign-in of nine hours ago, when a service is saved, then the page asks for a new one over the filled form, makes the change after it, and does not ask again for the next change', async t => {
    const p = await integrations(t, { signedInAgo: 9 * 3600 });
    enter(p);
    await until(() => p.$('sign-in-again-dialog').open, 'the question');
    assert.equal(dialogOf(p).open, true);
    assert.equal(p.windows(), 0);
    p.$('sign-in-again-button').click();
    assert.equal(p.windows(), 1);
    await until(() => !dialogOf(p).open, 'the saved service');
    assert.match(p.row('gemini').textContent, /Gemini key/);
    p.press(p.cardOf(OTHER), 'Remove');
    await until(() => p.toasts.length > 1, 'the next change');
    assert.deepEqual([p.toasts, p.windows()], [['Google Gemini saved.', 'Connection removed.'], 1]);
  });

  it('Scenario: Given a sign-in of nine hours ago, when the question is closed, then the form stays as it was filled, says that nothing was changed, and the service is not there', async t => {
    const p = await integrations(t, { signedInAgo: 9 * 3600 });
    enter(p);
    await until(() => p.$('sign-in-again-dialog').open, 'the question');
    p.$('sign-in-again-dialog').close();
    const error = p.$('shared-management-connection-error');
    await until(() => error.textContent, 'the reason');
    assert.match(error.textContent, /sign in/i);
    assert.equal(dialogOf(p).open, true);
    assert.equal(p.$('shared-management-connection-name').value, 'Gemini key');
    assert.doesNotMatch(p.row('gemini').textContent, /Gemini key/);
  });

  it('Scenario: Given a model that the web app uses, when an administrator ends that, then it ends at once and General hears of it once', async t => {
    const p = await integrations(t, {
      before: ({ alice, choice }) => alice('set_web_model', { p_choice: choice }),
    });
    const use = p.$('shared-organization-model-web');
    assert.equal(use.checked, true);
    use.checked = false;
    use.dispatchEvent(new Event('change'));
    await until(() => p.toasts.length, 'the answer');
    assert.deepEqual(p.toasts, ['The web app no longer uses the organization model.']);
    assert.equal(p.modelNews(), 1);
  });
});

describe('Feature: each view of the web app’s Integrations acts on its own connections', () => {
  it('Scenario: Given both dialogs open, when the one of the web app is saved, then only the web app’s own address gets it, and the organization’s dialog stays as it was filled', async t => {
    const p = await integrations(t);
    p.press(p.cardOf(OTHER), 'Edit');
    p.$('shared-management-connection-name').value = 'Not sent';
    p.press(p.row('jira', ''), 'Manage');
    p.press(p.row('jira', ''), 'Edit');
    assert.equal(p.$('management-connection-name').value, 'Web Jira');
    p.submit('management-connection-form');
    await until(() => !p.$('management-connection-dialog').open, 'the saved connection');
    assert.deepEqual(p.worker.sent, ['POST /api/management/connections/connect']);
    assert.deepEqual(p.changesSent(), []);
    assert.equal(p.$('shared-management-connection-dialog').open, true);
    assert.equal(p.$('shared-management-connection-name').value, 'Not sent');
  });
});
