'use strict';

/**
 * Feature: the Integrations page while an organization is open (web/public/management-organization.js
 * with management-models.js, management-connections.js and management-integrations.js). The real page scripts run in the
 * fake DOM, and their requests go to a whole Workbench (helpers/organization-workbench.cjs), so
 * what the page sends and what the server answers are the real ones. That the page without an
 * organization is as before is held by ui-management-integrations-invariants.test.cjs.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { DetailEvent, plain, settle } = require('./helpers/dom.cjs');
const { connectionsNotUsed } = require('../lib/routes/organization-integrations.cjs');
const { confirmationTabs } = require('./helpers/confirmation-tabs.cjs');
const { PAGE } = require('./helpers/confirmed-changes.cjs');
const { organizationPage } = require('./helpers/management.cjs');
const { callName } = require('./helpers/supabase-orgs-fake.cjs');
const { noService } = require('./helpers/credential-service.cjs');
const { BOB_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const { OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { BASE, MARKER, inAcme } = require('./helpers/organization-workbench.cjs');

const NOT_YET = 'A token cannot be saved for an organization yet. You can save the rest.';

async function until(predicate, what) {
  const end = Date.now() + 5000;
  while (!predicate()) {
    if (Date.now() > end) assert.fail(`never happened: ${what}`);
    await settle();
  }
}

/** The Management page of the person of a Workbench, on the Integrations settings unless closed. */
async function pageOf(
  { api, acme },
  { storage = new Map(), settings = true, before, globals } = {},
) {
  const page = organizationPage({
    ...{ api, storage, before, globals, organization: { id: acme.id, name: 'Acme' } },
  });
  const { $, requests, section } = page;
  page.profile.noTickets = () => connectionsNotUsed({ name: 'Acme' }).message; // role-controls.test.cjs holds the page's
  const answered = () => $('organization-note').textContent;
  page.ready();
  await until(answered, 'the connections loaded when the page started');
  if (settings) {
    section('integrations');
    await until(() => $('management-connections').querySelectorAll('li').length, 'the rows');
    await settle(20);
  }
  const row = id =>
    [...$('management-connections').querySelectorAll('.integration-row')].find(
      item => item.dataset.integration === id,
    );
  const action = id => row(id).querySelector('.integration-row-actions button');
  const card = id => row(id).querySelector('.management-connection');
  const buttons = element => [...element.querySelectorAll('button')].map(item => item.textContent);
  const press = (element, text) =>
    [...element.querySelectorAll('button')].find(item => item.textContent === text).click();
  const submit = async form => {
    const before = requests.length;
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    await until(() => requests.length > before, 'the request of a form');
  };
  return {
    ...page,
    ...{ row, action, card, buttons, press, submit },
  };
}

const facts = card =>
  Object.fromEntries(
    [...card.querySelectorAll('dt')].map((term, at) => [
      term.textContent,
      card.querySelectorAll('dd')[at].textContent,
    ]),
  );

describe('Feature: an administrator changes the organization’s connections', () => {
  it('Scenario: Given Acme open, when Jira is connected in the dialog, then the request names Acme, the row lists who saved the token and when, and the typed token is gone from the page', async t => {
    const here = await inAcme(t);
    const page = await pageOf(here);
    assert.match(page.$('organization-note').textContent, /connections of Acme/);
    assert.equal(page.$('management-scope').hidden, true);
    page.action('jira').click();
    assert.equal(page.$('management-save-connection').textContent, 'Save');
    assert.equal(page.$('management-connection-token-source').hidden, true);
    page.$('management-field-baseUrl').value = 'https://acme.atlassian.net';
    page.$('management-field-username').value = 'bot@example.com';
    page.$('management-field-project').value = 'SEC';
    page.$('management-field-issueType').value = 'Task';
    page.$('management-connection-token').value = MARKER;
    page.$('management-connection-enabled').checked = true;
    await page.submit(page.$('management-connection-form'));
    await until(() => page.card('jira'), 'the saved connection');
    assert.equal(page.requests.at(-1).url, `${BASE}/connect?organization=${here.acme.id}`);
    assert.equal(page.$('management-connection-token').value, '');
    const shown = facts(page.card('jira'));
    assert.match(shown['API token'], /^Saved by @octocat on /);
    assert.match(shown['Last changed'], /^by @octocat on /);
    assert.equal(shown['Jira site URL'], 'https://acme.atlassian.net');
    assert.equal(page.document.body.textContent.includes(MARKER), false);
    assert.deepEqual(page.toasts, ['Jira saved.']);
  });

  it('Scenario: Given a saved connection, when its card is shown, then it offers no test and no use as a source, and an edit names the revision it started from', async t => {
    const here = await inAcme(t);
    await here.save({});
    const page = await pageOf(here);
    assert.deepEqual(page.buttons(page.card('jira')), ['History', 'Edit', 'Remove']);
    page.press(page.card('jira'), 'Edit');
    page.$('management-connection-name').value = 'Tickets';
    await page.submit(page.$('management-connection-form'));
    assert.equal(page.requests.at(-1).body.revision, 1);
    await until(() => page.toasts.length, 'the answer');
    assert.match(page.card('jira').textContent, /Tickets/);
  });

  it('Scenario: Given somebody changed the connection after the dialog opened, when it is saved, then the dialog stays open and says who changed it', async t => {
    const here = await inAcme(t);
    const { id } = (await here.save({})).body.connections[0];
    const page = await pageOf(here);
    page.press(page.card('jira'), 'Edit');
    await here.aliceSaves({ name: 'Hers' }, {}, { id, from: 1 });
    await page.submit(page.$('management-connection-form'));
    await until(() => page.$('management-connection-error').textContent, 'the refusal');
    assert.match(page.$('management-connection-error').textContent, /alice-acme/);
    assert.equal(page.$('management-connection-dialog').open, true);
  });

  it('Scenario: Given a project without the credential service, when a connection is entered, then its secret is closed with one sentence and the rest is saved', async t => {
    const here = await inAcme(t, 'administrator', { service: noService });
    const page = await pageOf(here);
    page.action('semgrep').click();
    const token = page.$('management-connection-token');
    assert.deepEqual([token.disabled, token.required], [true, false]);
    assert.equal(page.$('management-token-note').textContent, NOT_YET);
    page.$('management-connection-enabled').checked = true;
    await page.submit(page.$('management-connection-form'));
    await until(() => page.card('semgrep'), 'the saved connection');
    assert.equal('API token' in facts(page.card('semgrep')), false);
  });

  it('Scenario: Given a connection, when it is removed, then the question names Acme and it leaves the page', async t => {
    const here = await inAcme(t);
    await here.save({});
    const page = await pageOf(here);
    page.press(page.card('jira'), 'Remove');
    await until(() => !page.card('jira'), 'the removal');
    assert.equal(
      page.confirmed[0],
      'Remove Jira from Acme? Its saved secrets are deleted, for every member.',
    );
  });

  it('Scenario: Given the keyboard on a button of a card, when its request is answered or refused, then the keyboard stays in that row', async t => {
    const here = await inAcme(t);
    for (const name of ['First', 'Second', 'Third']) await here.save({ name });
    const page = await pageOf(here);
    const cards = () => [...page.row('jira').querySelectorAll('.management-connection')];
    const press = async (name, text) => {
      const card = cards().find(item => item.textContent.includes(name));
      const button = [...card.querySelectorAll('button')].find(item => item.textContent === text);
      button.focus();
      const said = page.toasts.length;
      button.click();
      await until(() => page.toasts.length > said, text);
      await settle(5);
      return button;
    };
    await press('Second', 'Set default');
    assert.ok(page.document.activeElement === page.action('jira'), 'the row’s own button');
    // Somebody else removes the last one: what this page still shows of it is refused.
    const { body } = await here.api(BASE);
    await here.remove(body.connections.find(item => item.name === 'Third').id);
    for (const text of ['Set default', 'Remove']) {
      const refused = await press('Third', text);
      assert.doesNotMatch(page.toasts.at(-1), /now the default|removed\.$/, text);
      assert.ok(page.document.activeElement === refused, `the refused button: ${text}`);
    }
  });

  it('Scenario: Given the services that have a settings form on a computer, when Acme is open, then each is one saved connection, DefectDojo is one row, and a form’s own status changes nothing', async t => {
    const page = await pageOf(await inAcme(t));
    assert.equal(page.row('defectdojo'), undefined);
    for (const id of ['servicenow', 'sonarqube', 'semgrep', 'openai', 'defectdojo-tracker'])
      assert.equal(page.action(id).textContent, 'Connect', id);
    page.document.dispatchEvent(
      new DetailEvent('threatlint:integration-status', {
        detail: { integration: 'servicenow', connected: true },
      }),
    );
    assert.equal(page.action('servicenow').textContent, 'Connect');
    page.section('defectdojo');
    await until(() => page.$('management-connection-dialog').open, 'the DefectDojo form');
    assert.equal(page.$('management-connection-provider').value, 'defectdojo');
    assert.notEqual(page.$('integration-connect-dialog').open, true);
  });
});

for (const role of ['analyst', 'viewer'])
  describe(`Feature: the ${role} sees the same configuration, read-only`, () => {
    it('Scenario: Given a connection and a setting of Acme, when the page is read, then both show with who and when, and nothing on it changes them', async t => {
      const here = await inAcme(t, role);
      await here.aliceSaves({}, { token: here.sealed });
      await here.alice('threatlint_set_setting', {
        ...{ p_name: 'general_model', p_value: 'opus', p_from: null },
      });
      const page = await pageOf(here);
      assert.match(page.$('organization-note').textContent, /Only an administrator of Acme can/);
      assert.equal(page.action('jira').textContent, 'Show');
      assert.equal(page.action('gitlab').hidden, true);
      page.action('jira').click();
      const card = page.card('jira');
      assert.equal(card.parentNode.hidden, false);
      assert.match(facts(card)['API token'], /^Saved by @alice-acme on /);
      assert.deepEqual(page.buttons(card), ['History']);
      const settings = page.$('organization-settings-list');
      assert.equal(settings.querySelectorAll('input, select, textarea, button').length, 0);
      const before = page.requests.length;
      page.section('gitlab');
      await settle(20);
      assert.notEqual(page.$('management-connection-dialog').open, true);
      assert.equal(
        page.requests.slice(before).every(({ method }) => method === 'GET'),
        true,
      );
    });
  });

describe('Feature: the connections of the open organization cannot be read', () => {
  const missing = () => ({ status: 404, body: { code: 'PGRST202', message: 'No function' } });
  const unreachable = () => ({ status: 503, body: {} });
  const list = callName('threatlint_integrations');

  for (const role of ['viewer', 'administrator'])
    for (const [what, fail, said] of [
      ['a library without migration 0005', missing, /^This library cannot keep connections yet\./],
      ['a library that cannot be reached', unreachable, /could not be reached/],
    ])
      it(`Scenario: Given ${what}, when the page of the ${role} opens, then it says so, and nothing of this computer can be seen, connected or edited in its place`, async t => {
        const here = await inAcme(t, role);
        here.stub.failures[list] = fail;
        const page = await pageOf(here, { settings: false });
        for (const section of ['integrations', 'jira', 'servicenow', 'semgrep']) {
          page.section(section);
          await settle(20);
        }
        for (const event of ['threatlint:integration-status', 'threatlint:integration-connected'])
          page.document.dispatchEvent(
            new DetailEvent(event, { detail: { integration: 'semgrep', connected: true } }),
          );
        assert.match(page.$('management-connections-error').textContent, said);
        assert.match(page.$('organization-note').textContent, /^Acme is open, but/);
        assert.equal(page.$('organization-note').hidden, false);
        assert.equal(page.$('management-scope').hidden, true);
        assert.equal(page.$('management-connections').children.length, 0);
        for (const dialog of ['management-connection-dialog', 'integration-connect-dialog'])
          assert.notEqual(page.$(dialog).open, true, dialog);
        assert.ok(page.requests.every(({ method }) => method === 'GET'));

        delete here.stub.failures[list];
        page.section('integrations');
        await until(() => page.row('jira'), 'the rows once the library answers');
        assert.equal(page.$('management-connections-error').textContent, '');
        assert.equal(page.action('jira').hidden, role === 'viewer');
      });
});

describe('Feature: the page says which connections of Acme Threatlint uses', () => {
  it('Scenario: Given a connection with a token and one without, when the rows are read, then the one is Saved and the other has No token, never Connected, only the first can be tested, and the note says which are used', async t => {
    const here = await inAcme(t);
    await here.aliceSaves({}, { token: here.sealed });
    await here.aliceSaves({
      ...{ provider: 'azure-devops', name: 'Azure' },
      fields: { organization: 'acme', signIn: 'pat' },
    });
    const page = await pageOf(here);
    const badge = id => page.row(id).querySelector('.integration-status').textContent;
    assert.deepEqual([badge('jira'), badge('azure-devops')], ['Saved', 'No token']);
    const tested = id => page.buttons(page.card(id)).includes('Test');
    assert.deepEqual([tested('jira'), tested('azure-devops')], [true, false]);
    assert.match(
      page.$('organization-note').textContent,
      /uses the ones for source control, Jira, Azure Boards and GitHub Issues/,
    );
  });

  it('Scenario: Given a person who left after their computer received a token, when an administrator reads the page, then it lists what to replace until a new one is saved', async t => {
    const here = await inAcme(t);
    const { id } = await here.aliceSaves({}, { token: here.sealed });
    await here.uses(BOB_GITHUB, id);
    const page = await pageOf(here);
    assert.equal(page.$('organization-received').hidden, true);
    here.project.end(here.acme, BOB_GITHUB, 'removed');
    page.section('integrations');
    await until(() => !page.$('organization-received').hidden, 'the list');
    const listed = () => page.$('organization-received-list').textContent;
    assert.match(
      listed(),
      new RegExp(`^@${BOB_GITHUB.login} left on .*Jira: API token, received on `),
    );
    here.project.member(here.acme, BOB_GITHUB, 'viewer');
    page.section('integrations');
    await until(() => !/ left on /.test(listed()), 'the same person as a viewer');
    assert.match(
      listed(),
      new RegExp(`^@${BOB_GITHUB.login} is a viewer nowJira: API token, received on `),
    );
    await here.aliceSaves({}, { token: here.sealed }, { id, from: 1 });
    page.section('integrations');
    await until(() => page.$('organization-received').hidden, 'the list to end');
  });

  const TICKETS = ['management-sync', 'management-create', 'management-import'];
  const withTicketButtons = document => {
    for (const id of TICKETS)
      document.register(id, 'button').setAttribute('data-management-write', '');
  };
  const issues = async here => {
    const page = await pageOf(here, { settings: false, before: withTicketButtons });
    page.document.dispatchEvent(
      new DetailEvent('threatlint:view', { detail: { view: 'management' } }),
    );
    await until(() => page.$('management-findings').textContent, 'the inbox');
    await settle(20);
    return page;
  };

  it('Scenario: Given a tracker of Acme, when Issue management opens, then it gives the server’s own reason instead of a way to Settings, and what would be refused cannot be pressed', async t => {
    const here = await inAcme(t);
    await here.aliceSaves({}, { token: here.sealed });
    const refused = await here.api('/api/management/findings/sync', {}, 'POST');
    assert.equal(refused.status, 409);
    const page = await issues(here);
    for (const id of ['management-pull-sources', 'management-findings']) {
      assert.ok(page.$(id).textContent.includes(refused.body.error), id);
      assert.doesNotMatch(page.$(id).textContent, /Settings|Manage integrations/, id);
    }
    for (const id of TICKETS)
      assert.deepEqual([page.$(id).disabled, page.$(id).title], [true, refused.body.error], id);
  });

  it('Scenario: Given a finding in the report reader, when a ticket is to be made of it, then the dialog says why it cannot, offers no tracker of Acme and sends nothing', async t => {
    const here = await inAcme(t);
    await here.aliceSaves({}, { token: here.sealed });
    const page = await issues(here);
    page.document.dispatchEvent(new DetailEvent('threatlint:ticket-create', { detail: {} }));
    await until(() => page.$('management-ticket-dialog').open, 'the dialog');
    assert.match(
      page.$('management-ticket-error').textContent,
      /^Threatlint cannot use the connections of Acme for this yet/,
    );
    assert.equal(page.$('management-ticket-submit').disabled, true);
    const choices = [...page.$('management-ticket-tracker').querySelectorAll('option')];
    assert.deepEqual(
      choices.map(item => item.textContent),
      ['No issue tracker can be used yet'],
    );
  });
});

describe('Feature: the history of a connection', () => {
  it('Scenario: Given a connection that was renamed, when its history is opened, then each change says what, who and when, and a name is text, never markup', async t => {
    const here = await inAcme(t, 'viewer');
    const { id } = await here.aliceSaves();
    await here.aliceSaves({ name: '<img src=x>' }, {}, { id, from: 1 });
    const page = await pageOf(here);
    page.press(page.card('jira'), 'History');
    const list = page.$('management-history-list');
    await until(() => list.querySelectorAll('ul').length, 'the history');
    assert.match(list.textContent, /by @alice-acme on /);
    assert.match(list.textContent, /Jira → <img src=x>/);
    assert.equal(list.querySelectorAll('img').length, 0);
    assert.equal(page.$('management-history-title').textContent, 'History of <img src=x>');
  });
});

describe('Feature: the model of the organization', () => {
  const line = page => page.document.querySelector('.organization-model-line').textContent;
  const web = page => page.document.querySelector('#organization-model-web');
  const webNote = page =>
    page.document.querySelector('.organization-model-line').parentNode.querySelector('.field-note')
      ?.textContent;
  /** Ticks or clears the box, and waits for the answer. */
  const setWeb = async (page, allowed) => {
    const said = page.toasts.length;
    web(page).focus();
    web(page).checked = allowed;
    web(page).dispatchEvent(new Event('change'));
    await until(() => page.toasts.length > said, 'the answer');
    await settle(5);
  };
  const tagged = card => card.querySelectorAll('.model-tag').length === 1;
  const OPENAI = { provider: 'openai', name: 'OpenAI key', model: 'gpt-6-sol' };
  const idOf = (saved, name) => saved.body.connections.find(item => item.name === name).id;
  /** Acme with Claude as its model, and a page that counts what General hears. */
  async function withModel(t, role) {
    const here = await inAcme(t, role);
    const saved = await here.saveModel({ useForOrganization: true });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    return { here, claude: idOf(saved, 'Anthropic key') };
  }

  it('Scenario: Given no model yet, when a key is typed, its models are loaded and one is saved, then the key goes to the shown service on that press alone, and the organization has the model', async t => {
    const asked = [];
    const upstream = async (url, init) => {
      asked.push([String(url), new Headers(init.headers).get('x-api-key')]);
      return Response.json({
        data: [{ id: 'claude-opus-5-6', display_name: 'Claude Opus 5.6' }],
      });
    };
    const here = await inAcme(t, 'administrator', { integrations: { fetchImpl: upstream } });
    const page = await pageOf(here);
    let heard = 0;
    page.document.addEventListener('threatlint:organization-model', () => heard++);
    assert.equal(line(page), 'No organization model is chosen.');
    page.action('claude').click();
    page.$('management-connection-enabled').checked = true;
    assert.equal(page.$('management-connection-model').hidden, false);
    assert.equal(page.$('management-model-use').checked, true, 'there is none yet');
    assert.equal(page.$('management-model-use').disabled, true, 'nothing to use yet');
    page.$('management-connection-apiKey').value = MARKER;
    assert.deepEqual(asked, []);
    page.$('management-model-load').click();
    await until(
      () => page.$('management-model-source').textContent.includes('available'),
      'models',
    );
    assert.equal(page.$('management-model-source').textContent, '1 model available with this key');
    assert.deepEqual(
      asked.map(([url, key]) => [new URL(url).host, key]),
      [['api.anthropic.com', MARKER]],
    );
    page.$('management-model').value = 'claude-opus-5-6';
    page.$('management-model').dispatchEvent(new Event('change'));
    assert.equal(page.$('management-model-use').disabled, false);
    await page.submit(page.$('management-connection-form'));
    await until(() => page.card('claude'), 'the saved connection');
    const { body } = page.requests.at(-1);
    assert.deepEqual(
      [body.model, body.effort, body.useForOrganization, body.organizationModelFrom],
      ['claude-opus-5-6', '', true, null],
    );
    assert.equal(line(page), 'Organization model: Claude Opus 5.6 from Anthropic');
    assert.equal(tagged(page.card('claude')), true);
    assert.equal(heard, 1);
    assert.equal(page.document.body.textContent.includes(MARKER), false);
  });

  it('Scenario: Given two connections with a model, when the other one is to be used, then the question names what it replaces, and only a yes changes it', async t => {
    const { here } = await withModel(t);
    await here.saveModel(OPENAI);
    const page = await pageOf(here);
    assert.equal(page.buttons(page.card('claude')).includes('Use for the organization'), false);
    page.answers.confirm = false;
    page.press(page.card('openai'), 'Use for the organization');
    assert.equal(line(page), 'Organization model: Claude Opus 5.6 from Anthropic');
    page.answers.confirm = true;
    page.press(page.card('openai'), 'Use for the organization');
    await until(() => page.toasts.length, 'the answer');
    assert.deepEqual(
      page.confirmed,
      Array(2).fill(
        'Use GPT-6 Sol from OpenAI for the reviews of Acme? This replaces Claude Opus 5.6 from Anthropic. People who chose their own model keep it.',
      ),
    );
    assert.equal(line(page), 'Organization model: GPT-6 Sol from OpenAI');
    assert.deepEqual([tagged(page.card('claude')), tagged(page.card('openai'))], [false, true]);
  });

  it('Scenario: Given the connection with the model, when it is turned off or removed, then the question names the effect first, and a no sends nothing', async t => {
    const { here } = await withModel(t);
    const page = await pageOf(here);
    const effect =
      /Claude Opus 5\.6 from Anthropic is the organization model\. Acme then has none, and nobody can review with it until you choose another\.$/;
    page.answers.confirm = false;
    page.press(page.card('claude'), 'Edit');
    assert.equal(page.$('management-model-use-label').hidden, true);
    page.$('management-connection-enabled').checked = false;
    const before = page.requests.length;
    page.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
    page.press(page.card('claude'), 'Remove');
    await settle(20);
    assert.equal(page.requests.length, before);
    assert.equal(page.confirmed.length, 2);
    for (const question of page.confirmed) assert.match(question, effect);
    page.answers.confirm = true;
    page.press(page.card('claude'), 'Remove');
    await until(() => page.toasts.length, 'the removal');
    assert.equal(line(page), 'No organization model is chosen.');
  });

  it('Scenario: Given somebody chose another model while the dialog was open, when it is saved for the organization, then the page says that the connection was saved but not chosen, and closes the dialog', async t => {
    const { here, claude } = await withModel(t);
    const openai = idOf(await here.saveModel(OPENAI), 'OpenAI key');
    const page = await pageOf(here);
    page.press(page.card('openai'), 'Edit');
    page.$('management-model-use').checked = true;
    const { id } = (await here.api(BASE)).body.organizationModel;
    await here.choose(openai, id);
    const now = (await here.api(BASE)).body.organizationModel;
    await here.choose(claude, now.id);
    await page.submit(page.$('management-connection-form'));
    await until(() => page.toasts.length, 'the refusal');
    assert.match(
      page.toasts[0],
      /^The connection was saved, but it was not made the organization model\./,
    );
    assert.equal(page.$('management-connection-dialog').open, false);
  });

  it('Scenario: Given an analyst, when the page shows the model services, then they see which model it is and nothing to change it with', async t => {
    const here = await inAcme(t, 'analyst');
    const { id } = await here.aliceSaves(
      { provider: 'claude', name: 'Hers', fields: { model: 'claude-opus-5-6' } },
      { apiKey: here.sealed },
    );
    await here.alice('threatlint_set_organization_model', { p_integration: id, p_from: null });
    const page = await pageOf(here);
    assert.equal(line(page), 'Organization model: Claude Opus 5.6 from Anthropic');
    assert.deepEqual(page.buttons(page.card('claude')), ['History']);
    assert.equal(
      webNote(page),
      'The web app may not use it. An administrator can allow that here.',
    );
    assert.equal(web(page), null);
    const { model } = await here.alice('threatlint_organization_model', {});
    await here.alice('threatlint_set_web_model', { p_choice: model.id });
    page.section('integrations');
    await until(() => webNote(page) === 'The web app may use it too.', 'what Alice allowed');
  });

  it('Scenario: Given a model, when an administrator allows it on the web and ends that, then each is sent for Acme and the choice on the page, the page says what it means and who did it, and the keyboard stays', async t => {
    const { here } = await withModel(t);
    const page = await pageOf(here);
    assert.equal(web(page).checked, false);
    assert.equal(web(page).getAttribute('aria-describedby'), 'organization-model-web-note');
    assert.match(webNote(page), /receives the key for each review.* It does not save it\.$/);
    const { id } = (await here.api(BASE)).body.organizationModel;
    for (const [allowed, said] of [
      [true, 'The web app may use the organization model now.'],
      [false, 'The web app no longer uses the organization model.'],
    ]) {
      await setWeb(page, allowed);
      assert.equal(page.toasts.at(-1), said);
      const { url, body } = page.requests.at(-1);
      assert.equal(url, `${BASE}/web-model?organization=${here.acme.id}`);
      assert.deepEqual(plain(body), { allowed, from: id });
      assert.equal(web(page).checked, allowed);
      assert.equal(/ Allowed by @octocat on /.test(webNote(page)), allowed);
      assert.equal(page.document.activeElement, web(page));
    }
  });

  it('Scenario: Given a model that is allowed on the web, when another one is to be used, then the question says that the web app stops, and it does', async t => {
    const { here } = await withModel(t);
    await here.saveModel(OPENAI);
    const page = await pageOf(here);
    await setWeb(page, true);
    page.press(page.card('openai'), 'Use for the organization');
    await until(() => page.toasts.length === 2, 'the answer');
    assert.match(
      page.confirmed[0],
      / The web app then stops using the organization model until you allow it again\.$/,
    );
    assert.equal(web(page).checked, false);
  });

  it('Scenario: Given somebody chose another model since the page was read, when the web app is allowed to use it, then nothing is allowed and the page says why', async t => {
    const { here } = await withModel(t);
    const openai = idOf(await here.saveModel(OPENAI), 'OpenAI key');
    const page = await pageOf(here);
    await here.choose(openai, (await here.api(BASE)).body.organizationModel.id);
    await setWeb(page, true);
    assert.match(page.toasts[0], /changed the organization model after you opened it/);
    assert.equal(web(page).checked, false);
    assert.equal(web(page).disabled, false);
    assert.equal((await here.api(BASE)).body.webModel.allowed, false);
  });

  it('Scenario: Given a library without the permission for the web, when an administrator reads the page, then nothing is said of it', async t => {
    const { here } = await withModel(t);
    here.project.webModelPermissions = null;
    const page = await pageOf(here);
    assert.equal(line(page), 'Organization model: Claude Opus 5.6 from Anthropic');
    assert.equal(web(page), null);
    assert.equal(webNote(page), undefined);
  });
});

describe('Feature: with a confirmation page, a change of the connections is confirmed there', () => {
  const HOST = new URL(PAGE).host;
  const SAVED = { provider: 'claude', name: 'Anthropic key', model: 'claude-opus-5-6' };
  /** The page of an administrator of Acme, which has two model services, and what Alice saved. */
  async function withPage(t, { blocked } = {}) {
    const here = await inAcme(t, 'administrator', { env: { THREATLINT_CONFIRM_URL: PAGE } });
    for (const [name, model] of [
      [SAVED.name, SAVED.model],
      ['Other key', 'claude-sonnet-5'],
    ])
      await here.aliceSaves(
        { provider: 'claude', name, isDefault: false, fields: { model } },
        { apiKey: here.sealed },
      );
    const { connections } = (await here.api(BASE)).body;
    const [first] = connections.filter(({ name }) => name === SAVED.name);
    await here.alice('threatlint_set_organization_model', {
      ...{ p_integration: first.id, p_from: null },
    });
    const tabs = confirmationTabs({ blocked });
    const page = await pageOf(here, { globals: tabs.globals });
    const requests = () => [...here.project.confirmationRequests.values()];
    const dialog = page.$('confirmation-dialog');
    /** The person confirms the last request on the page, and comes back. */
    const confirm = async (choices = {}, secrets = {}) => {
      const { status, body } = await here.project.call(OCTOCAT, 'threatlint_confirm', {
        ...{ p_request: requests().at(-1).id, p_choices: choices, p_secrets: secrets },
      });
      assert.equal(status, 200, JSON.stringify(body));
      tabs.comeBack();
      await until(() => !dialog.open, 'the end of the dialog');
      await settle(10);
    };
    const cardOf = name =>
      [...page.row('claude').querySelectorAll('.management-connection')].find(card =>
        card.textContent.includes(name),
      );
    const asked = () => until(() => dialog.open, 'the dialog');
    return { ...page, here, tabs, dialog, confirm, cardOf, asked, waiting: requests };
  }

  it('Scenario: Given a new connection, when it is entered, then the dialog asks for no secret, the tab opens in the click and gets the link, and once confirmed there the row shows it', async t => {
    const p = await withPage(t);
    assert.match(
      p.$('organization-note').textContent,
      new RegExp(`confirm each change on ${HOST}`),
    );
    p.action('jira').click();
    assert.equal(p.$('management-save-connection').textContent, 'Continue');
    assert.match(
      p.$('management-connection-auth-note').textContent,
      new RegExp(`^${HOST} opens next\\. You enter the API token there, and confirm\\.`),
    );
    assert.equal(p.$('management-connection-token-row').hidden, true);
    assert.equal(p.$('management-connection-token').required, false);
    p.$('management-field-baseUrl').value = 'https://acme.atlassian.net';
    p.$('management-field-username').value = 'bot@example.com';
    p.$('management-field-project').value = 'SEC';
    p.$('management-field-issueType').value = 'Task';
    p.$('management-connection-enabled').checked = true;
    p.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
    const [tab] = p.tabs.opened;
    assert.deepEqual([tab.url, tab.opener], ['', null], 'opened before the answer');
    await p.asked();
    assert.equal(tab.url, `${PAGE}#${p.waiting().at(-1).id}`);
    assert.equal(p.$('confirmation-title').textContent, 'Save a connection');
    assert.equal(p.$('confirmation-host').textContent, HOST);
    p.$('confirmation-again').click();
    const again = p.tabs.opened.at(-1);
    assert.deepEqual([again.url, again.features], [tab.url, 'noopener']);
    assert.equal(p.card('jira'), null, 'nothing is changed yet');
    await p.confirm(
      { typed: { baseUrl: 'https://acme.atlassian.net', project: 'SEC' } },
      { token: p.here.sealed },
    );
    await until(() => p.toasts.length, 'the end');
    assert.match(facts(p.card('jira'))['API token'], /^Saved by @octocat on /);
    assert.equal(p.$('management-connection-dialog').open, false);
    assert.deepEqual(p.toasts, ['Jira saved.']);
  });

  for (const [what, press, kind, choices, said] of [
    [
      'a removal',
      p => p.press(p.cardOf('Other key'), 'Remove'),
      ...['remove_connection', {}, 'Connection removed.'],
    ],
    [
      'another model',
      p => p.press(p.cardOf('Other key'), 'Use for the organization'),
      ...[
        'choose_model',
        { useForOrganization: true },
        'Claude Sonnet 5 from Anthropic is now the organization model.',
      ],
    ],
    [
      'the use on the web',
      p => {
        const use = p.document.querySelector('#organization-model-web');
        use.checked = true;
        use.dispatchEvent(new Event('change'));
      },
      ...['allow_web_model', { allowWeb: true }, 'The web app may use the organization model now.'],
    ],
  ])
    it(`Scenario: Given ${what} in an app that opens no tab, when it is pressed, then no question comes first, the browser gets the link, and it is done once confirmed`, async t => {
      const p = await withPage(t, { blocked: true });
      press(p);
      await p.asked();
      assert.deepEqual(p.confirmed, []);
      assert.deepEqual(
        p.tabs.opened.map(({ url }) => url),
        ['', `${PAGE}#${p.waiting().at(-1).id}`],
      );
      assert.equal(p.waiting().at(-1).kind, kind);
      assert.deepEqual(p.toasts, []);
      await p.confirm(choices);
      await until(() => p.toasts.length, 'the end');
      assert.deepEqual(p.toasts, [said]);
    });

  it('Scenario: Given a model that the web app may use, when that is ended, then it is done at once and no tab opens', async t => {
    const p = await withPage(t);
    const { model } = await p.here.alice('threatlint_organization_model', {});
    await p.here.alice('threatlint_set_web_model', { p_choice: model.id });
    p.section('integrations');
    const use = () => p.document.querySelector('#organization-model-web');
    await until(() => use()?.checked, 'what Alice allowed');
    use().checked = false;
    use().dispatchEvent(new Event('change'));
    await until(() => p.toasts.length, 'the answer');
    assert.deepEqual(p.toasts, ['The web app no longer uses the organization model.']);
    assert.deepEqual(p.tabs.opened, []);
  });

  const CANCELLED = 'This was cancelled. Nothing was changed.';
  for (const [what, end, message, state] of [
    ['Cancel is pressed', p => p.$('confirmation-cancel').click(), CANCELLED, 'declined'],
    [
      'the dialog is closed with Escape',
      p => p.dialog.dispatchEvent(new Event('close')),
      ...[CANCELLED, 'declined'],
    ],
    [
      'nobody answers for 15 minutes',
      p => {
        p.here.project.ageConfirmations(16 * 60_000);
        p.tabs.comeBack();
      },
      ...[/^This was not confirmed within 15 minutes\. Nothing was changed\./, 'expired'],
    ],
    [
      'it cannot be cancelled',
      p => {
        p.here.stub.failures[callName('threatlint_decline_confirmation')] = () => ({
          ...{ status: 503, body: {} },
        });
        p.$('confirmation-cancel').click();
      },
      ...[/^The request could not be cancelled\. It ends by itself after 15 minutes/, 'waiting'],
    ],
  ])
    it(`Scenario: Given a form whose confirmation waits, when ${what}, then the form stays as it was filled and says why, and nothing is changed`, async t => {
      const p = await withPage(t);
      p.press(p.cardOf('Other key'), 'Edit');
      p.$('management-connection-name').value = 'Renamed';
      p.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await p.asked();
      end(p);
      await until(() => !p.dialog.open, 'the end of the dialog');
      await until(() => p.$('management-connection-error').textContent, 'the reason');
      const reason = p.$('management-connection-error').textContent;
      if (message instanceof RegExp) assert.match(reason, message);
      else assert.equal(reason, message);
      assert.equal(p.$('management-connection-dialog').open, true);
      assert.equal(p.$('management-connection-name').value, 'Renamed');
      assert.ok(p.cardOf('Other key'));
      const { id } = p.waiting().at(-1);
      delete p.here.stub.failures[callName('threatlint_decline_confirmation')];
      const { body } = await p.here.api(
        `/api/shared-library/confirmations/${id}?organization=${p.here.acme.id}`,
      );
      assert.equal(body.state, state);
    });

  it('Scenario: Given the library does not answer while a confirmation waits, when the person comes back again later, then the page still learns that it was confirmed', async t => {
    const p = await withPage(t);
    p.press(p.cardOf('Other key'), 'Remove');
    await p.asked();
    const name = callName('threatlint_confirmation_state');
    p.here.stub.failures[name] = () => ({ status: 503, body: {} });
    const before = p.requests.length;
    p.tabs.comeBack();
    await until(() => p.requests.length > before, 'the question');
    await settle(20);
    assert.equal(p.dialog.open, true);
    delete p.here.stub.failures[name];
    await p.confirm();
    await until(() => p.toasts.length, 'the removal');
    assert.deepEqual(p.toasts, ['Connection removed.']);
  });

  it('Scenario: Given a change that is refused, when it is asked for, then the empty tab closes, no dialog shows and the reason does', async t => {
    const p = await withPage(t);
    const { id } = (await p.here.api(BASE)).body.connections.find(
      ({ name }) => name === 'Other key',
    );
    const card = p.cardOf('Other key');
    await p.here.alice('threatlint_remove_integration', { p_integration: id });
    p.press(card, 'Remove');
    await until(() => p.toasts.length, 'the refusal');
    assert.equal(p.tabs.opened.length, 1);
    assert.equal(p.tabs.opened[0].closed, true);
    assert.notEqual(p.dialog.open, true);
  });

  it('Scenario: Given a model service, when its form opens, then only a model ID can be typed, an effort needs one, and nothing is chosen for the organization here', async t => {
    const p = await withPage(t);
    p.press(p.cardOf('Other key'), 'Edit');
    assert.equal(p.$('management-model-picker').hidden, true);
    assert.equal(p.$('management-model-use-label').hidden, true);
    assert.match(p.$('management-model-id-note').textContent, new RegExp(`on ${HOST}\\.$`));
    const id = p.$('management-model-id');
    assert.equal(id.value, 'claude-sonnet-5');
    assert.equal(p.$('management-model-effort').disabled, false);
    id.value = '';
    id.dispatchEvent(new Event('input'));
    assert.equal(p.$('management-model-effort').disabled, true);
    p.$('management-connection-enabled').checked = true;
    p.$('management-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await p.asked();
    const { body } = p.requests.findLast(({ method }) => method === 'POST');
    assert.deepEqual([body.model, body.effort], ['', '']);
    for (const name of ['useForOrganization', 'apiKey']) assert.equal(name in body, false, name);
  });
});

describe('Feature: every member is told of a connection that goes to a new place', () => {
  const moved = async here => {
    const { id } = await here.aliceSaves();
    await here.aliceSaves(
      { fields: { baseUrl: 'https://beta.atlassian.net', project: 'SEC', issueType: 'Task' } },
      {},
      { id, from: 1 },
    );
  };

  it('Scenario: Given an address Alice changed, when the octocat opens any page, then the notice names the address and Alice, and stays away once closed', async t => {
    const here = await inAcme(t, 'viewer');
    await moved(here);
    const page = await pageOf(here, { settings: false });
    assert.equal(page.$('organization-moved').hidden, false);
    assert.match(
      page.$('organization-moved-text').textContent,
      /changed to beta\.atlassian\.net \/ SEC by @alice-acme/,
    );
    page.$('organization-moved-close').click();
    assert.equal(page.$('organization-moved').hidden, true);
    const again = await pageOf(here, { settings: false, storage: page.storage });
    assert.equal(again.$('organization-moved').hidden, true);
  });

  it('Scenario: Given nothing moved, when a page opens, then no notice shows', async t => {
    const page = await pageOf(await inAcme(t), { settings: false });
    assert.equal(page.$('organization-moved').hidden, true);
    assert.deepEqual(plain([...page.storage]), []);
  });
});
