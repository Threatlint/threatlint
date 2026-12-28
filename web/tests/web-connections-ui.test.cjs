'use strict';

/**
 * Feature: Settings > Integrations of the web app shows and changes the model services of the open
 * organization, in a second view above the web app's own connections (management.js). The real page
 * scripts run on the elements of index.html, and what they send for the organization goes to the real
 * gateway (helpers/web-organizations.cjs). The web app's own connections are the worker's, and answered
 * here. What every change does in the project is held by helpers/confirmed-changes.cjs, and the view in
 * the desktop app by organization-integrations-ui.test.cjs.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { PROVIDERS } = require('../lib/issue-trackers.cjs');
const { confirmationTabs } = require('./helpers/confirmation-tabs.cjs');
const { withModels, PAGE } = require('./helpers/confirmed-changes.cjs');
const { codec } = require('./helpers/credential-service.cjs');
const { settle } = require('./helpers/dom.cjs');
const { organizationPage } = require('./helpers/management.cjs');
const { OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { startWebGateway } = require('./helpers/web-organizations.cjs');

const SHARED = '/api/shared-library';
const CONNECTIONS = `${SHARED}/connections`;
const HOST = new URL(PAGE).host;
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
 * Alice saved two model services there and chose the first. blocked is a browser that opens no tab.
 */
async function integrations(
  t,
  { role = 'administrator', page = PAGE, isOpen = true, before, blocked } = {},
) {
  const { project, signIn } = await startWebGateway(t, { page });
  const acme = project.organization({ name: 'Acme' });
  project.member(acme, OCTOCAT, role);
  const here = await withModels({ project, acme });
  const browser = await signIn(OCTOCAT);
  if (isOpen) {
    const opened = await browser.post(`${SHARED}/organizations/open`, { organization: acme.id });
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
  }
  await before?.(here);
  const worker = workerOf();
  const tabs = confirmationTabs({ blocked });
  const p = organizationPage({
    api: (url, json, method) =>
      url.startsWith('/api/management')
        ? worker.answer(url, json, method)
        : browser.get(url, { method, json }),
    organization: isOpen ? { id: acme.id, name: 'Acme', role } : null,
    ...{ web: true, isWhole: true, globals: tabs.globals },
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
  const waiting = () => [...project.confirmationRequests.values()];
  /** The person confirms the last request on the page, and comes back. */
  const confirm = async (choices, secrets) => {
    await until(() => $('confirmation-dialog').open, 'the dialog that waits');
    assert.equal(tabs.opened.at(-1).url, `${PAGE}#${waiting().at(-1).id}`);
    const { status, body } = await project.call(OCTOCAT, 'threatlint_confirm', {
      ...{ p_request: waiting().at(-1).id, p_choices: choices, p_secrets: secrets },
    });
    assert.equal(status, 200, JSON.stringify(body));
    tabs.comeBack();
    await until(() => p.toasts.length, 'the end of the change');
    await settle(10);
  };
  let heard = 0;
  p.document.addEventListener('threatlint:organization-model', () => heard++);
  /** How often General was told to read the organization's model again since the page is ready. */
  const modelNews = () => heard;
  const changesSent = () =>
    p.requests.filter(({ url, method }) => url.startsWith(CONNECTIONS) && method !== 'GET');
  return {
    ...{ ...p, ...here, tabs, worker, row, rowsOf, cardOf, labels, press, submit, waiting },
    ...{ confirm, changesSent, modelNews },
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
      `Administrators change them, and confirm each change on ${HOST}. A connection is not tested when it is saved.`,
      ['History', 'Edit', 'Use for the organization', 'Set default', 'Remove'],
    ],
    [
      'an administrator while Acme is suspended',
      { before: ({ project, acme }) => project.suspend(acme) },
      `Administrators change them, and confirm each change on ${HOST}. A connection is not tested when it is saved.`,
      ['History', 'Edit', 'Use for the organization', 'Set default', 'Remove'],
    ],
    [
      'an administrator without a confirmation page',
      { page: null },
      'Connections can be changed here when the library’s owner has set up the confirmation page. Until then, administrators change them in the Threatlint desktop app, in Settings → Integrations.',
      ['History'],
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
      if (options.page !== null)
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
  it('Scenario: Given a new service, when it is entered, then no key is asked for here, and once it is confirmed on the page with its key and model, its row shows it', async t => {
    const p = await integrations(t);
    p.press(p.row('gemini'), 'Connect');
    assert.equal(p.$('shared-management-connection-dialog').open, true);
    assert.ok(!p.$('management-connection-dialog').open);
    assert.equal(p.$('shared-management-save-connection').textContent, 'Continue');
    for (const field of p.$('shared-management-connection-form').querySelectorAll('input'))
      if (field.type === 'password')
        assert.ok(field.closest('[hidden]'), `${field.id} is not offered`);
    p.$('shared-management-connection-name').value = 'Gemini key';
    p.$('shared-management-connection-enabled').checked = true;
    p.submit('shared-management-connection-form');
    await p.confirm({}, { apiKey: codec.seal('x', 'y') });
    assert.match(p.row('gemini').textContent, /Gemini key/);
    assert.equal(p.$('shared-management-connection-dialog').open, false);
    assert.deepEqual(p.worker.sent, [], 'the web app’s own connections are as before');
  });

  const useOnWeb = isUsed => p => {
    const use = p.$('shared-organization-model-web');
    use.checked = isUsed;
    use.dispatchEvent(new Event('change'));
  };
  for (const [what, press, kind, choices, isDone, news] of [
    [
      'another name',
      p => {
        p.press(p.cardOf(OTHER), 'Edit');
        p.$('shared-management-connection-name').value = 'Renamed';
        p.submit('shared-management-connection-form');
      },
      ...['save_connection', {}, p => p.cardOf('Renamed'), 0],
    ],
    [
      'another model of the organization',
      p => p.press(p.cardOf(OTHER), 'Use for the organization'),
      ...['choose_model', { useForOrganization: true }],
      p => !p.labels(p.cardOf(OTHER)).includes('Use for the organization'),
      1,
    ],
    [
      'the use in the web app',
      useOnWeb(true),
      ...['allow_web_model', { allowWeb: true }],
      p => p.$('shared-organization-model-web').checked,
      1,
    ],
    [
      'a removal',
      p => p.press(p.cardOf(OTHER), 'Remove'),
      ...['remove_connection', {}, p => !p.cardOf(OTHER), 0],
    ],
  ])
    it(`Scenario: Given ${what}, when it is pressed and confirmed on the page, then the list shows it, General hears of it once if it changes the model or its use, and the web app’s own connections stay`, async t => {
      const p = await integrations(t);
      press(p);
      await p.confirm(choices);
      assert.equal(p.waiting().at(-1).kind, kind);
      assert.ok(isDone(p), 'the list shows it');
      assert.equal(p.modelNews(), news);
      assert.deepEqual(p.worker.sent, []);
      assert.match(p.row('jira', '').textContent, /Web Jira/);
    });

  it('Scenario: Given a model that the web app uses, when an administrator ends that without a confirmation page, then it ends at once and General hears of it once', async t => {
    const p = await integrations(t, {
      page: null,
      before: ({ alice, choice }) => alice('set_web_model', { p_choice: choice }),
    });
    assert.equal(p.$('shared-organization-model-web').checked, true);
    useOnWeb(false)(p);
    await until(() => p.toasts.length, 'the answer');
    assert.deepEqual(p.toasts, ['The web app no longer uses the organization model.']);
    assert.deepEqual([p.waiting().length, p.tabs.opened.length], [0, 0]);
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
