'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { confirmBrowser, ORIGIN } = require('./helpers/confirm-page.cjs');
const { codec, pageCredentialService } = require('./helpers/credential-service.cjs');
const { startOrganizationsProject, BOB_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const { ALICE_GITHUB, OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const {
  ORGANIZATION_PROVIDERS,
  addressFields,
  checkedConnection,
  providerOf,
} = require('../lib/organization-data/integration-providers.cjs');
const { fieldsScript, FIELDS_FILE } = require('../scripts/credential-bindings.cjs');
const { main, confirmPageFiles, headersOf, MESSAGES } = require('../scripts/confirm-page.cjs');

const MODEL = 'claude-opus-5-6';
const TYPED_KEY = 'marker-typed-key-7c1e';
const ACCOUNTS = Object.freeze({
  '/user': { login: 'alice-acme', id: 1000001, type: 'User' },
  '/users/octocat': {
    ...{ login: 'octocat', id: 583231, type: 'User', name: 'The Octocat' },
    created_at: '2011-01-25T18:44:36Z',
  },
  '/users/octocats': {
    login: 'octocats',
    id: 77,
    type: 'User',
    created_at: '2026-12-01T00:00:00Z',
  },
  '/user/77': { login: 'octocats', id: 77, type: 'User', created_at: '2026-12-01T00:00:00Z' },
  '/users/mona': { login: 'mona', id: 79, type: 'User', created_at: '2020-01-01T00:00:00Z' },
  '/users/acme': { login: 'acme', id: 78, type: 'Organization' },
});

/** What the app asks for when its form sends this. */
const checked = form =>
  checkedConnection({
    ...{ kind: providerOf(form.provider).kind, enabled: true, isDefault: false },
    ...form,
  });

/** Acme, which Alice administers, with two saved model services, and a browser of hers. */
async function start(t, { serviceAnswer = () => ({ body: { state: 'confirmed' } }) } = {}) {
  const project = await startOrganizationsProject(t);
  const acme = project.organization({ name: 'Acme' });
  project.organizations.get(acme.id).created_by = ALICE_GITHUB.githubId;
  const alice = async (name, args) => {
    const sent = { p_org: acme.id, ...args };
    const { status, body } = await project.call(ALICE_GITHUB, `threatlint_${name}`, sent);
    assert.equal(status, 200, JSON.stringify(body));
    return body;
  };
  const save = async (name, form = { provider: 'claude', model: MODEL }) => {
    const id = crypto.randomUUID();
    const { secrets, ...connection } = checked({ name, ...form });
    const [{ name: secret }] = providerOf(form.provider).secrets;
    await alice('save_integration', {
      ...{ p_integration: id, p_revision: 0, p_connection: connection },
      p_secrets: { ...secrets, [secret]: codec.seal('x', 'y') },
    });
    return id;
  };
  const ask = async (kind, values) =>
    (await alice('request_confirmation', { p_kind: kind, p_values: values })).id;
  const askSave = ({ id = crypto.randomUUID(), revision = 0, ...form }) => {
    const { provider, name, enabled, isDefault, fields } = checked(form);
    return ask('save_connection', {
      ...{ integration: id, revision: String(revision), provider, name },
      ...{ enabled: String(enabled), isDefault: String(isDefault) },
      ...Object.fromEntries(Object.entries(fields).map(([key, value]) => [`field.${key}`, value])),
    });
  };
  const sent = [];
  const browser = confirmBrowser(project, {
    ...{ person: ALICE_GITHUB, accounts: ACCOUNTS },
    service: (body, request) => {
      sent.push(body);
      return serviceAnswer(body, request);
    },
  });
  const stateOf = async id => (await alice('confirmation_state', { p_request: id })).state;
  return { project, acme, alice, save, ask, askSave, browser, sent, stateOf };
}
const connectionsOf = async ({ alice }) => (await alice('integrations', {})).integrations;

describe('Feature: the confirmation page confirms each kind of request', () => {
  const chosen = async here => {
    const id = await here.save('Everyday');
    const { model } = await here.alice('set_organization_model', {
      ...{ p_integration: id, p_from: null },
    });
    return { id, choice: model.id };
  };
  const KINDS = [
    {
      kind: 'remove_connection',
      ask: async here => here.ask('remove_connection', { integration: await here.save('Old') }),
      title: 'Remove a connection',
      says: ['It goes to Anthropic (Claude).', 'for every member of Acme'],
      values: ['Old', MODEL],
      button: 'Remove',
      done: 'Connection removed.',
      after: async here => assert.deepEqual(await connectionsOf(here), []),
    },
    {
      kind: 'default_connection',
      ask: async here => here.ask('default_connection', { integration: await here.save('Main') }),
      title: 'Change the default connection',
      says: ['What names no connection goes to it.'],
      values: ['Main', MODEL],
      isWider: true,
      ticks: ['Use it by default for Anthropic (Claude)'],
      button: 'Use by default',
      done: 'The default connection is changed.',
      after: async here => assert.equal((await connectionsOf(here))[0].isDefault, true),
    },
    {
      kind: 'choose_model',
      ask: async here => here.ask('choose_model', { integration: await here.save('Everyday') }),
      title: 'Choose the model of everybody’s reviews',
      says: ['with source code, go to it.'],
      values: ['Everyday', MODEL],
      isWider: true,
      ticks: ['Use it for the reviews of everybody in Acme'],
      offers: ['The web app may use this connection too'],
      button: 'Use for everybody',
      done: 'The organization model is changed.',
    },
    {
      kind: 'choose_model, none',
      ask: async here => {
        await chosen(here);
        return here.ask('choose_model', {});
      },
      title: 'Choose no model for Acme',
      says: ['Each person’s own model is used.', 'The model now'],
      values: ['Everyday'],
      about: [],
      button: 'Use no model',
      done: 'The organization model is changed.',
    },
    {
      kind: 'allow_web_model',
      ask: async here => {
        await chosen(here);
        return here.ask('allow_web_model', {});
      },
      title: 'Allow the organization model on the web',
      says: ['server then receives its key for each review'],
      values: ['Everyday', MODEL],
      isWider: true,
      ticks: ['The web app may use this connection too'],
      button: 'Allow',
      done: 'The web app may use the organization model now.',
    },
    {
      kind: 'save_connection, turned off',
      async ask(here) {
        const { id } = await chosen(here);
        const form = { provider: 'claude', name: 'Everyday', model: MODEL, enabled: false };
        return here.askSave({ id, revision: 1, ...form });
      },
      title: 'Turn off a connection',
      says: ['It is turned off', 'This was the model of everybody’s reviews.'],
      values: ['Everyday'],
      button: 'Turn off',
      done: 'Connection saved.',
      after: async here => assert.equal((await connectionsOf(here))[0].enabled, false),
    },
  ];
  for (const { kind, ask, title, says, isWider = false, ticks = [], offers = [], ...rest } of KINDS)
    it(`Scenario: Given a request ${kind}, when its page is opened, then it says what happens, the values apart from its own words, each tick starts empty and is needed, and one click confirms it`, async t => {
      const here = await start(t);
      const id = await ask(here);
      const page = await here.browser.open(id);
      const shown = page.text();
      assert.ok(shown.startsWith(title), shown);
      for (const words of [...says, 'You are @alice-acme', 'The organization is Acme'])
        assert.ok(shown.includes(words), `${words} in ${shown}`);
      assert.match(
        shown,
        /for the first time\. @alice-acme \(GitHub account 1000001\) made it on .*; it has 1 member\. Who made an organization in the web app is only its server’s word\./,
      );
      assert.deepEqual(page.values(), rest.values);
      assert.equal(page.main.className, isWider ? 'wider' : '');
      const names = page.ticks().map(({ checked }) => checked);
      assert.deepEqual(names, Array(ticks.length + offers.length).fill(false));
      if (ticks.length) {
        await page.press(rest.button);
        assert.match(page.text(), /Tick “.*” if you agree, or cancel\./);
        assert.equal(await here.stateOf(id), 'waiting');
      }
      for (const words of ticks) page.tick(words);
      await page.press(rest.button);
      assert.equal(page.text(), `Done ${rest.done} You can close this tab.`);
      assert.equal(await here.stateOf(id), 'confirmed');
      await rest.after?.(here);
      assert.equal(here.project.stub.logouts.length, 1);
      assert.deepEqual(here.sent, []);
      // The same link afterwards says what was done when, and not that this visit did something.
      const again = await here.browser.open(id);
      assert.match(
        again.text(),
        /^This was confirmed before It was confirmed on .*\. Nothing was changed now\. What was confirmed: /,
      );
      assert.deepEqual(again.values(), rest.about ?? rest.values.slice(0, 1));
    });

  it('Scenario: Given a request, when it is cancelled, too old, of another person or about something that is gone, then the page says so and nothing changes', async t => {
    const here = await start(t);
    const integration = await here.save('Old');
    const cancelled = await here.ask('remove_connection', { integration });
    await (await here.browser.open(cancelled)).press('Cancel');
    assert.equal(await here.stateOf(cancelled), 'declined');

    const id = await here.ask('remove_connection', { integration });
    here.browser.person = BOB_GITHUB;
    const foreign = await here.browser.open(id);
    assert.match(foreign.text(), /^This request is not there for you/);
    await foreign.press('Use another account');
    assert.equal(new URL(foreign.sentTo).searchParams.get('prompt'), 'select_account');
    here.browser.person = ALICE_GITHUB;
    assert.match((await here.browser.signedIn(foreign)).text(), /^Remove a connection/);

    const page = await here.browser.open(id);
    await here.alice('remove_integration', { p_integration: integration });
    await page.press('Remove');
    assert.match(page.text(), /^Nothing was changed This was changed after you asked for it/);
    assert.match((await here.browser.open(id)).text(), /^This was changed meanwhile/);
    assert.equal(await here.stateOf(id), 'declined');

    // A change of a connection that is gone is no new one, so its key is not asked for.
    const revived = { provider: 'claude', model: MODEL, revision: 1 };
    const id2 = await here.save('Second');
    const change = await here.askSave({ ...revived, id: id2, name: 'Renamed' });
    await here.alice('remove_integration', { p_integration: id2 });
    assert.match((await here.browser.open(change)).text(), /^This was changed meanwhile/);

    const old = await here.ask('choose_model', { integration: await here.save('Next') });
    here.project.ageConfirmations(16 * 60_000);
    assert.match((await here.browser.open(old)).text(), /^This request is too old/);
  });

  it('Scenario: Given a request that was just drawn or that lay behind another window, when its button is clicked, then nothing is confirmed until it was in front for a second and used, or clicked before', async t => {
    const here = await start(t);
    const id = await here.ask('remove_connection', { integration: await here.save('Old') });
    // The first read fails, so the request is drawn long after the page was opened and used.
    const { stub } = here.project;
    const { fetchImpl } = stub;
    stub.fetchImpl = async (url, init) => {
      if (!String(url).endsWith('/threatlint_confirmation')) return fetchImpl(url, init);
      stub.fetchImpl = fetchImpl;
      return new Response('', { status: 503 });
    };
    const page = await here.browser.open(id);
    assert.match(page.text(), /^The library does not answer/);
    await page.press('Try again');
    const click = async () => {
      page.button('Remove').click();
      await page.settled();
    };
    const refusedClick = async () => {
      await click();
      assert.match(page.text(), /Read this page first/);
      assert.equal(await here.stateOf(id), 'waiting');
    };
    await refusedClick();
    page.document.dispatchEvent(new Event('pointerdown'));
    page.now += 999;
    await refusedClick();
    page.document.hasFocus = () => false;
    page.window.dispatchEvent(new Event('blur'));
    page.now += 5000;
    page.document.hasFocus = () => true;
    page.window.dispatchEvent(new Event('focus'));
    page.now += 5000;
    // Assistive technology may send the click alone: the first one counts as the use of the page.
    await refusedClick();
    await click();
    assert.equal(await here.stateOf(id), 'confirmed');
  });

  it('Scenario: Given names with markup and signs that turn text around, when they are shown, then they are text and the signs are to be seen', async t => {
    const here = await start(t);
    const name = '<img src=x>';
    const id = await here.ask('remove_connection', { integration: await here.save(name) });
    const { organizations } = here.project;
    for (const [real, shown] of [
      ['Ac\u202eme', 'Ac\uFFFDme'],
      ...['\u3164', '\ufe0f', '\u034f', '\u2800', '\u00a0', '\u200b'].map(sign => [
        ...[`Acme${sign}`, 'Acme\uFFFD'],
      ]),
      ['Acme \u2764\ufe0f', 'Acme \u2764\ufe0f'],
    ]) {
      organizations.get(here.acme.id).name = real;
      const page = await here.browser.open(id);
      assert.deepEqual(page.values(), [name, MODEL]);
      assert.ok(page.text().includes(`The organization is ${shown}.`), JSON.stringify(real));
      assert.deepEqual([...page.main.querySelectorAll('img')], []);
    }
    // The browser's own spaces in a time are none of these signs.
    organizations.get(here.acme.id).name = 'Acme';
    assert.ok(!(await here.browser.open(id)).text().includes('\uFFFD'));
  });

  it('Scenario: Given a person in other organizations, when a request is shown, then it names them all, and warns when one looks like this one', async t => {
    const here = await start(t);
    const id = await here.ask('remove_connection', { integration: await here.save('Old') });
    const other = here.project.organization({ name: 'Beta' });
    const row = here.project.organizations.get(other.id);
    const looks = /Another organization of yours has this name, or one that looks like it\./;
    for (const [name, isLike] of [
      ...[
        'ACME',
        ' a c-me',
        'Acme\u3164',
        'Ac\ufe0fme',
        'A\u034fcme',
        'Acme\u2800',
        'Acme\u00a0',
      ].map(same => [same, true]),
      ...['\u0410cme', 'A\u0441m\u0435', '\uff21cme', '\u00c1cme'].map(same => [same, true]),
      ...['Beta', 'Acme Payments', '\u6771\u4eac'].map(another => [another, false]),
    ]) {
      row.name = name;
      const page = await here.browser.open(id);
      assert.equal(looks.test(page.text()), isLike, JSON.stringify(name));
      assert.match(page.text(), /You are, or were, also in .*\. Cancel if you mean one of these\./);
      assert.equal(page.values().length, 3);
    }
    // Every letter of the page's table, and as a capital. A capital sigma is the same before a space.
    const alike = [
      ...['a\u0430\u03b1', 'b\u0432\u03b2', 'c\u0441\u03f2', 'd\u0501', 'e\u0435\u03b5'],
      ...['h\u043d\u04bb', 'i\u0456\u03b9\u0131l1\u04cf', 'j\u0458\u03f3', 'k\u043a\u03ba'],
      ...[
        'm\u043c\u03bc',
        'n\u03b7\u0578',
        'o\u043e\u03bf0',
        'p\u0440\u03c1',
        'q\u051b',
        's\u0455',
      ],
      ...[
        't\u0442\u03c4',
        'u\u03c5\u057d',
        'v\u03bd\u0475',
        'w\u051d\u0461\u03c9',
        'x\u0445\u03c7',
      ],
      'y\u0443\u04af',
    ];
    const plain = alike.map(([letter, ...others]) => letter.repeat(others.length)).join('');
    const others = alike.map(([, ...each]) => each.join('')).join('');
    const acme = here.project.organizations.get(here.acme.id);
    for (const [name, another] of [
      ...[others, others.toUpperCase()].map(each => [plain, each]),
      ['\u03b1\u03c3\u03b1', '\u0391\u03a3 \u0391'],
    ]) {
      [acme.name, row.name] = [name, another];
      assert.match((await here.browser.open(id)).text(), looks, another);
    }
    acme.name = 'Acme';
    // Whoever has the gateway can delete an organization too, so a deleted one says when.
    row.deleted_at = here.project.organizations.get(here.acme.id).created_at;
    const deleted =
      /An organization of yours with this name, or one that looks like it, was deleted on /;
    for (const [name, isLike] of [
      ['\u0410cme', true],
      ['Beta', false],
    ]) {
      row.name = name;
      const text = (await here.browser.open(id)).text();
      assert.deepEqual([deleted.test(text), looks.test(text)], [isLike, false], name);
      assert.match(text, /also in \S+ \(deleted on [^)]+\)\. Cancel if you mean one of these\./);
    }
    row.deleted_at = null;
    const inThem = page => page.main.querySelectorAll('p.warning');
    assert.equal(inThem(await here.browser.open(id)).length, 2);
    // Once something was confirmed there, it is no warning any more.
    const { id: done } = await here.alice('request_confirmation', {
      ...{ p_kind: 'remove_connection', p_values: { integration: await here.save('More') } },
    });
    await here.project.call(ALICE_GITHUB, 'threatlint_confirm', { p_request: done });
    assert.equal(inThem(await here.browser.open(id)).length, 0);
  });
});

describe('Feature: a new address is typed, never shown', () => {
  /** A whole form of each service, and each address in it as a person may type it. */
  const TYPED = {
    'jira': { baseUrl: ' https://Acme.atlassian.net/ ', project: 'PAY ' },
    'azure-boards': { organization: 'north7', project: 'Payments' },
    'github-issues': { repository: 'acme/payments' },
    'github': { organization: 'north7' },
    'github-enterprise-cloud': { baseUrl: 'https://acme.ghe.com/', organization: 'north7' },
    'github-enterprise-server': { baseUrl: 'https://GitHub.example.com', organization: 'north7' },
    'github-app': { baseUrl: 'https://code.example.org/api/v3/' },
    'azure-devops': { organization: ' north7' },
    'gitlab': { baseUrl: 'https://gitlab.example.com/git/', organization: 'acme/payments' },
    'bitbucket': { organization: 'north7' },
    'bitbucket-server': { baseUrl: 'https://bitbucket.example.com:8443/' },
    'defectdojo': { baseUrl: 'https://dojo.example.com/api/v2/' },
    'servicenow': { instance: 'https://acme.service-now.com/' },
    'semgrep': { deployment: 'north7', baseUrl: 'https://semgrep.example.com/' },
    'sonarqube': {
      ...{ baseUrl: 'https://sonar.example.com/' },
      repositoryUrl: 'https://github.example.com/acme/payments',
    },
    'claude': { baseUrl: 'https://Models.example.com/v1/' },
    'bedrock': { region: 'us-west-2' },
    'foundry': { resource: 'Acme-Models' },
  };
  const MORE = {
    'jira': { username: 'alice@example.com', issueType: 'Task' },
    'azure-boards': { issueType: 'Bug' },
    'github-app': { appId: '1234', installationId: '5678' },
    'azure-devops': { signIn: 'pat' },
    'defectdojo': { test: '7' },
    'servicenow': { clientId: 'client-7' },
    'claude': { model: MODEL },
    'bedrock': { model: 'us.anthropic.claude-opus-5-6-v1' },
    'foundry': { family: 'claude', model: 'reviews' },
  };

  it('Scenario: Given every service with an address, when it is asked for, then the table has it', () => {
    const withAddress = ORGANIZATION_PROVIDERS.filter(({ id }) => addressFields(id).length);
    assert.deepEqual(
      withAddress.map(({ id }) => [id, [...addressFields(id)].sort()]).sort(),
      Object.entries(TYPED)
        .map(([id, typed]) => [id, Object.keys(typed).sort()])
        .sort(),
    );
    assert.equal(fs.readFileSync(FIELDS_FILE, 'utf8'), fieldsScript());
  });

  it('Scenario: Given a new connection to each service, when its addresses are typed as a person writes them, then they are sent as the app saves them and were never on the page', async t => {
    const here = await start(t);
    for (const [provider, typed] of Object.entries(TYPED)) {
      const form = { provider, name: 'New', ...MORE[provider], ...typed };
      const page = await here.browser.open(await here.askSave(form));
      const { fields } = checked(form);
      const { label, fields: rows, secrets } = providerOf(provider);
      assert.ok(page.text().startsWith(`Add ${label}`));
      const boxes = [...page.main.querySelectorAll('input')].filter(({ id }) =>
        id.startsWith('address-'),
      );
      assert.deepEqual(
        boxes.map(({ id, value }) => [id, value]),
        rows.filter(({ name }) => typed[name]).map(({ name }) => [`address-${name}`, '']),
      );
      for (const name of Object.keys(typed))
        assert.ok(!page.text().includes(fields[name]), `${provider} shows ${name}`);
      for (const box of boxes) box.value = typed[box.id.slice('address-'.length)];
      const secret = page.main.querySelector(`#secret-${secrets[0].name}`);
      secret.value =
        secrets[0].format === 'pem'
          ? ['-----BEGIN', 'PRIVATE KEY-----\nAAAA\n-----END', 'PRIVATE KEY-----'].join(' ')
          : TYPED_KEY;
      await page.press('Add');
      assert.match(page.text(), /^Done /, provider);
      const { choices, ...rest } = here.sent.pop();
      const wanted = Object.keys(typed).map(name => [name, fields[name]]);
      assert.deepEqual({ ...choices.typed }, Object.fromEntries(wanted));
      assert.deepEqual(
        [rest.action, { ...rest.secrets }],
        ['confirm', { [secrets[0].name]: secret.value }],
      );
    }
  });

  it('Scenario: Given an address that is not the typed one, when it is confirmed, then the page asks for a typing mistake once, says nothing about the right one and then ends the request', async t => {
    const here = await start(t);
    const form = { provider: 'claude', name: 'New', model: MODEL };
    const right = new URL('https://models.example.org');
    const id = await here.askSave({ ...form, baseUrl: right.origin });
    const page = await here.browser.open(id);
    page.type('API key', TYPED_KEY);
    await page.press('Add');
    assert.match(page.text(), /Enter the Gateway address\./);
    page.type('Gateway address', 'https://models.example.com');
    for (const attempt of [1, 2]) {
      await page.press('Add');
      assert.match(page.text(), /This is not what the request says\./, `attempt ${attempt}`);
    }
    assert.ok(!page.text().includes(right.hostname));
    page.type('Gateway address', 'https://models.example.net');
    await page.press('Add');
    assert.match(page.text(), /somebody changed it on the way\. Tell the owner of the library\./);
    assert.equal(await here.stateOf(id), 'declined');
    assert.deepEqual(here.sent, []);
  });
});

describe('Feature: whoever asked cannot speak for the page', () => {
  const SERVER = 'https://claude-gateway.example/acme';
  const SAYS = `Default. The Gateway address for Acme is ${SERVER} and has to be entered below`;
  /** A save whose values were put into the project past its rules. */
  async function opened(t, values) {
    const here = await start(t);
    const id = await here.askSave({ provider: 'claude', name: 'New', model: MODEL });
    Object.assign(here.project.confirmationRequests.get(id).values, {
      ...{ 'field.baseUrl': SERVER, ...values },
    });
    return here.browser.open(id);
  }
  const wordsOf = ({ main }) =>
    [...main.querySelectorAll('h1, h2, p, li, dt, label')].map(node => node.textContent).join('\n');

  for (const field of ['name', 'field.model'])
    it(`Scenario: Given a sentence with the address that has to be typed in ${field}, when the page is opened, then it is data, without the address, and no word of the page's own`, async t => {
      const page = await opened(t, { [field]: SAYS });
      const said = SAYS.replace(SERVER, '[what you enter below]');
      assert.ok(page.values().includes(said), page.values().join('\n'));
      assert.ok(!wordsOf(page).includes('has to be entered below'), wordsOf(page));
      assert.ok(!page.text().includes('claude-gateway.example'), page.text());
    });

  it('Scenario: Given the address that has to be typed in another spelling, when the page is opened, then none of it is there to copy', async t => {
    const here = await start(t);
    const id = await here.askSave({ provider: 'claude', name: 'New', model: MODEL });
    const { values } = here.project.confirmationRequests.get(id);
    const beta = here.project.organization({ name: 'Beta' });
    for (const [server, ...spellings] of [
      [
        SERVER,
        ...['Claude-Gateway.example', 'claude-gateway\u3002example', 'claude-gateway\uff0eexample'],
        ...[
          '\uff43laude-gateway.example',
          'claude-gate\u034fway.example',
          'claude%2dgateway.example',
        ],
        ...[
          'claude-g%61teway.example/acme',
          'https://claude-gateway.example.',
          '(claude-gateway.example)',
        ],
        'x@claude-gateway.example:443',
      ],
      ['https://xn--bcher-kva.example', 'b\u00fccher.example', 'https://B\u00dcCHER.example/x'],
      // Letters that normalize() and toLowerCase() read in another way than a browser.
      [
        'https://xn--laude-fde.gateway.example/v1',
        ...['https://\u03f2laude.gateway.example/v1', '(\u03f2laude\uff0egateway.example)'],
        ...['%CF%B2laude.gateway.example', '\u03c3laude.gateway.example'],
      ],
      [
        'https://xn---x-n9b0d.example',
        'https://\u0395\u03a3-x.example/v1',
        '\u03b5\u03c3-x.example',
      ],
      ['https://xn---x-n9b6c.example', '\u03b5\u03c2-x.example', '(\u03b5\u03c2-x\uff0eexample)'],
      ['https://shared.example/teams/%CE%91%CE%A3', '/teams/\u0391\u03a3:x'],
      ['https://192.0.2.7:8443', '192.0.2.7', '0xC0.0.2.7', 'https://3221225991/x'],
      ['https://[2001:db8::1]', '[2001:db8:0:0::1]'],
      ...[
        ['https://api.acme.ghe.com', 'https://acme.ghe.com', 'Acme.GHE.com', 'api.acme.ghe.com'],
        [
          'https://a!b.xn--bcher-kva.example/v1',
          'https://a!b.b\u00fccher.example/v1',
          '(https://a!b.b\u00fccher.example)',
        ],
        [
          'https://xn--laude-bha.example',
          '\u201chttps://\u00a9laude.example\u201d',
          '(\u00a9laude.example)',
        ],
        ['https://xn--laude-nha.example', '(https://\u00ablaude.example)'],
      ],
      ['https://shared.example/teams/acme-7', '/teams/acme-7', 'teams/acme-7/v1', 'teams%2Facme-7'],
    ])
      for (const spelling of spellings) {
        Object.assign(values, { 'field.baseUrl': server, 'name': `Use ${spelling} now` });
        here.project.organizations.get(beta.id).name = `Use ${spelling}`;
        values.provider = server.includes('.ghe.') ? 'github-enterprise-cloud' : 'claude';
        const page = await here.browser.open(id);
        const [other, name] = page.values();
        assert.equal(name, 'Use [what you enter below] now', spelling);
        assert.equal(other, 'Use [what you enter below]', spelling);
      }
    // Words that are not the address stay.
    const honest = 'Team gateway v1.2 (acme) at example.org/teams';
    Object.assign(values, { 'field.baseUrl': SERVER, 'name': honest });
    assert.equal((await here.browser.open(id)).values()[1], honest);
  });

  it('Scenario: Given a saved connection that gets a new address, when the page is opened, then what stays is shown whole, but for the new address itself', async t => {
    const here = await start(t);
    for (const [form, change, wanted] of [
      [
        {
          ...{ provider: 'github-enterprise-server', name: 'Our github' },
          ...{ baseUrl: 'https://github.acme.example', organization: 'platform' },
        },
        { organization: 'github' },
        ['Our github', 'https://github.acme.example/api/v3'],
      ],
      [
        {
          ...{ provider: 'sonarqube', name: 'Sonar', baseUrl: 'https://build.acme.example/old' },
          repositoryUrl: 'https://build.acme.example/team/repo',
        },
        { baseUrl: 'https://build.acme.example/sonar' },
        ['Sonar', 'https://[what you enter below]/team/repo'],
      ],
    ]) {
      const id = await here.save(form.name, form);
      const page = await here.browser.open(
        await here.askSave({ ...form, ...change, id, revision: 1 }),
      );
      const shown = [...page.main.querySelectorAll('dd')].map(node =>
        node.textContent.replace(/\s+/g, ' ').trim(),
      );
      for (const each of wanted) assert.ok(shown.includes(each), `${each} in ${shown.join(' | ')}`);
    }
  });

  it('Scenario: Given a choice that the service does not have, when the page is opened, then it says so without the value, and the request can only be cancelled', async t => {
    const page = await opened(t, { 'field.effort': SAYS });
    assert.match(page.text(), /Effort Not a known value\./);
    assert.ok(!page.text().includes('has to be entered below'), page.text());
    assert.deepEqual(page.buttons(), ['Use another account', 'Cancel']);
    assert.deepEqual([...page.main.querySelectorAll('input')], []);
    await page.press('Cancel');
    assert.match(page.text(), /^Nothing was changed/);
  });

  it('Scenario: Given a new project of a tracker whose query and account name it, when the page is opened, then only the project is left out of them', async t => {
    const here = await start(t);
    const form = {
      ...{ provider: 'jira', name: 'Security', username: 'sec@example.com', issueType: 'Task' },
      ...{ baseUrl: 'https://acme.atlassian.net', project: 'SEC' },
      triageQuery: 'project = SEC AND labels = security',
    };
    const page = await here.browser.open(await here.askSave(form));
    assert.deepEqual(page.values(), [
      ...['Security', '[what you enter below]@example.com', 'Task'],
      'project = [what you enter below] AND labels = security',
    ]);
  });
});

describe('Feature: a secret and the model of a connection', () => {
  const NEW = { provider: 'claude', name: 'New' };

  it('Scenario: Given a new model service without a model, when its key is typed, then the models of that key are offered, and the key goes to the service of the project only', async t => {
    const here = await start(t, {
      serviceAnswer: ({ action }) => ({
        body:
          action === 'models'
            ? { models: [{ id: MODEL, name: 'Claude Opus' }], manual: false }
            : { state: 'confirmed' },
      }),
    });
    const id = await here.askSave(NEW);
    const page = await here.browser.open(id);
    assert.equal(page.input('API key').type, 'password');
    assert.match(page.text(), /It is not shown again\. The desktop apps of its administrators and/);
    const [use, web] = page.ticks();
    assert.deepEqual([use.disabled, web.disabled], [true, true]);
    await page.press('Load models');
    assert.match(page.text(), /Enter the API key\./);
    page.type('API key', ` ${TYPED_KEY} `);
    await page.press('Load models');
    assert.deepEqual(JSON.parse(JSON.stringify(here.sent)), [
      { action: 'models', request: id, typed: {}, secrets: { apiKey: TYPED_KEY } },
    ]);
    page.type('Model', MODEL);
    assert.deepEqual([use.disabled, web.disabled], [false, true]);
    page.tick('Use it for the reviews of everybody in Acme');
    page.tick('The web app may use this connection too');
    // The web needs the choice before it.
    page.tick('Use it for the reviews of everybody in Acme');
    assert.deepEqual([web.checked, web.disabled], [false, true]);
    page.tick('Use it for the reviews of everybody in Acme');
    await page.press('Add');
    assert.deepEqual(JSON.parse(JSON.stringify(here.sent[1])), {
      ...{ action: 'confirm', request: id },
      choices: { model: MODEL, useForOrganization: true },
      secrets: { apiKey: TYPED_KEY },
    });
    const elsewhere = here.browser.asked.filter(([, url]) => !url.includes('/functions/'));
    assert.ok(!JSON.stringify(elsewhere).includes(TYPED_KEY));
    assert.ok(!page.text().includes(TYPED_KEY));
  });

  it('Scenario: Given the function that Supabase runs, when a key is typed, a model chosen and both ticks set, then the connection, the choice and the use on the web are there, and the key is saved sealed', async t => {
    let answer;
    const here = await start(t, { serviceAnswer: (_body, request) => answer(request) });
    const { stub } = here.project;
    answer = await pageCredentialService(
      async (url, init) =>
        new URL(url).host === 'api.anthropic.com'
          ? Response.json({ data: [{ id: MODEL, display_name: 'Claude Opus' }] })
          : stub.fetchImpl(url, init),
      { pageOrigin: ORIGIN },
    );
    const page = await here.browser.open(await here.askSave(NEW));
    page.type('API key', TYPED_KEY);
    await page.press('Load models');
    page.type('Model', MODEL);
    page.tick('Use it for the reviews of everybody in Acme');
    page.tick('The web app may use this connection too');
    await page.press('Add');
    assert.match(page.text(), /Connection saved\./);
    const [connection] = await connectionsOf(here);
    assert.deepEqual([connection.name, connection.fields.model], ['New', MODEL]);
    const { model } = await here.alice('organization_model', {});
    assert.equal(model.integration, connection.id);
    assert.equal((await here.alice('web_model', {})).allowed, true);
    assert.equal(JSON.stringify(stub.calls).includes(TYPED_KEY), false);
  });

  it('Scenario: Given models that cannot be listed, when the ID is typed instead, then it is sent', async t => {
    const here = await start(t, {
      serviceAnswer: ({ action }) =>
        action === 'models'
          ? {
              status: 422,
              body: { code: 'P0001', message: 'not_listed: the models could not be listed' },
            }
          : { body: { state: 'confirmed' } },
    });
    const page = await here.browser.open(await here.askSave(NEW));
    page.type('API key', TYPED_KEY);
    page.button('Load models').focus();
    await page.press('Load models');
    assert.match(page.text(), /The models could not be listed\. Check the key/);
    assert.equal(page.document.activeElement, page.button('Load models'));
    page.type('Model ID', 'claude\u202eopus');
    await page.press('Add');
    assert.match(page.text(), /This model ID has signs in it that cannot be seen\./);
    assert.equal(here.sent.length, 1);
    page.type('Model ID', 'claude opus [eu]');
    await page.press('Add');
    assert.equal(here.sent[1].choices.model, 'claude opus [eu]');
  });

  for (const [title, answer, words] of [
    [
      ...[
        'for an ended request',
        { status: 400, body: { code: 'P0001', message: 'conflict: it is over' } },
      ],
      /^Nothing was changed This was changed after you asked for it, or the request is too old\./,
    ],
    [
      ...[
        'for a busy project',
        { status: 503, body: { code: 'P0001', message: 'unavailable: try again' } },
      ],
      /The library does not answer\. What you typed is still here/,
    ],
  ])
    it(`Scenario: Given a refusal ${title}, when models are loaded, then the page does not blame the key`, async t => {
      const here = await start(t, { serviceAnswer: () => answer });
      const page = await here.browser.open(await here.askSave(NEW));
      page.type('API key', TYPED_KEY);
      await page.press('Load models');
      assert.match(page.text(), words);
      assert.ok(!page.text().includes('Check the key'), page.text());
    });

  it('Scenario: Given a keyboard on Load models, when models are listed or none is, then the status says how many and the focus goes to what comes next', async t => {
    let models = [{ id: MODEL }, { id: 'other' }];
    const here = await start(t, { serviceAnswer: () => ({ body: { models, manual: true } }) });
    const page = await here.browser.open(await here.askSave(NEW));
    page.type('API key', TYPED_KEY);
    for (const [listed, words, label] of [
      [models, '2 models are listed. Choose one.', 'Model'],
      [[models[0]], '1 model is listed. Choose one.', 'Model'],
      [[], 'No model is listed. Enter the model ID instead.', 'Model ID'],
    ]) {
      models = listed;
      page.button('Load models').focus();
      await page.press('Load models');
      assert.ok(page.text().includes(words), page.text());
      assert.equal(page.document.activeElement, page.input(label), words);
    }
  });

  for (const [provider, more, model] of [
    ['claude', {}, MODEL],
    ['foundry', { resource: 'acme-models' }, null],
  ])
    it(`Scenario: Given the organization’s model at ${provider}, when its connection is to be saved without a model, then the page saves it only with one`, async t => {
      const here = await start(t, {
        serviceAnswer: ({ action }) => ({
          body: action === 'models' ? { models: [{ id: MODEL }], manual: false } : undefined,
        }),
      });
      const family = provider === 'foundry' ? { family: 'claude' } : {};
      const form = { provider, name: 'Everyday', ...more };
      const id = await here.save('Everyday', { ...form, ...family, model: MODEL });
      await here.alice('set_organization_model', { p_integration: id, p_from: null });
      const request = await here.askSave({ ...form, id, revision: 1 });
      const page = await here.browser.open(request);
      await page.press('Save the change');
      assert.match(page.text(), /Choose a model, or cancel\./);
      assert.equal(await here.stateOf(request), 'waiting');
      if (!model) return;
      await page.press('Load models');
      page.type('Model', model);
      await page.press('Save the change');
      assert.match(page.text(), /^Done /);
      assert.equal((await connectionsOf(here))[0].fields.model, model);
      assert.equal((await here.alice('organization_model', {})).model.integration, id);
    });

  it('Scenario: Given the organization’s model that the web may use, when its key is replaced, then that is a tick of its own, everybody’s use is asked again and the page says that the web stops', async t => {
    const here = await start(t);
    const id = await here.save('Everyday');
    const { model } = await here.alice('set_organization_model', {
      ...{ p_integration: id, p_from: null },
    });
    await here.alice('set_web_model', { p_choice: model.id });
    const request = await here.askSave({ ...NEW, name: 'Renamed', id, revision: 1, model: MODEL });
    const page = await here.browser.open(request);
    assert.deepEqual(page.values(), ['Renamed', 'Everyday']);
    assert.ok(page.text().includes('The web app’s server can read its key now.'));
    assert.ok(!page.text().includes('can then no longer review'));
    assert.deepEqual([...page.main.querySelectorAll('input[type=password]')].length, 1);
    assert.equal(page.ticks().length, 1);
    page.tick('Replace the saved API key');
    page.type('API key', TYPED_KEY);
    assert.ok(page.text().includes('The web app can then no longer review with this model.'));
    await page.press('Save the change');
    assert.match(page.text(), /Tick “Use it for the reviews of everybody in Acme”/);
    page.tick('Use it for the reviews of everybody in Acme');
    page.tick('The web app may use this connection too');
    assert.ok(!page.text().includes('can then no longer review'));
    await page.press('Save the change');
    assert.deepEqual(
      { ...here.sent[0].choices },
      {
        ...{ replaceSecret: true, useForOrganization: true, allowWeb: true },
      },
    );
    // Without a new key the same request is a rename, and asks for nothing.
    await (await here.browser.open(request)).press('Save the change');
    assert.equal(here.sent.length, 1);
    assert.equal((await connectionsOf(here))[0].name, 'Renamed');
  });

  for (const [title, answer, words] of [
    ['is not there', { status: 404, body: { code: 'NOT_FOUND' } }, /has no service for that yet/],
    ['does not answer', { status: 503 }, /does not answer\. What you typed is still here/],
    // It may have been saved, so the page does not say that it was not.
    [
      'loses the answer',
      { status: 503, body: { code: 'P0001', message: 'unavailable: try again later' } },
      /does not answer\. What you typed is still here(?!.*Nothing was saved).*Try again/,
    ],
    [
      ...['refuses', { status: 400, body: { code: 'P0001', message: 'limit: enough for today' } }],
      / Enough for today\. Nothing was saved\./,
    ],
  ])
    it(`Scenario: Given the service for secrets, when it ${title}, then the page says so and what was typed stays`, async t => {
      const here = await start(t, { serviceAnswer: () => answer });
      const id = await here.askSave({ ...NEW, model: MODEL });
      const page = await here.browser.open(id);
      page.type('API key', TYPED_KEY);
      await page.press('Add');
      assert.match(page.text(), words);
      assert.equal(page.input('API key').value, TYPED_KEY);
      assert.equal(await here.stateOf(id), 'waiting');
    });
});

describe('Feature: a member is confirmed by the account that the administrator enters', () => {
  async function withMember(t) {
    const here = await start(t);
    here.project.member(here.acme, OCTOCAT, 'analyst', { confirmed: false, accepted: true });
    const values = { member: OCTOCAT.githubId, role: 'analyst' };
    const id = await here.ask('confirm_member', values);
    return { ...here, id, page: await here.browser.open(id) };
  }
  const show = async (page, typed) => {
    page.type('GitHub username or account number', typed);
    await page.press('Show the account');
  };

  it('Scenario: Given a request about a member, when their username is entered, then GitHub’s own profile is shown and a second click confirms them', async t => {
    const { page, id, browser, stateOf } = await withMember(t);
    assert.match(page.text(), /^Confirm a member as analyst/);
    assert.match(page.text(), /Do not take this from the Threatlint web app\./);
    assert.match(page.text(), /@alice-acme \(GitHub account 1000001\) added this member on /);
    for (const told of ['octocat', OCTOCAT.githubId]) assert.ok(!page.text().includes(told));
    assert.ok(!page.buttons().some(label => label.startsWith('Yes')));
    page.button('Show the account').focus();
    await show(page, '@octocat');
    assert.equal(page.document.activeElement.textContent, 'This is what GitHub says');
    assert.match(
      page.text(),
      /The Octocat @octocat, GitHub account 583231 The account was made on /,
    );
    const picture = page.main.querySelector('img').src;
    assert.equal(picture, 'https://avatars.githubusercontent.com/u/583231?s=144');
    const { href, rel } = page.main.querySelector('a');
    assert.deepEqual([href, rel], ['https://github.com/octocat', 'noopener noreferrer']);
    const [, , , headers] = browser.asked.find(([, url]) => url.endsWith('/users/octocat'));
    assert.match(headers.Authorization, /^Bearer provider-token-/);
    // Another name takes the profile away again.
    page.type('GitHub username or account number', 'octo');
    assert.equal(page.main.querySelector('img'), null);
    await show(page, 'octocat');
    // The profile has to be there for a second too.
    page.button('Yes, this is the person: analyst').click();
    await page.settled();
    assert.match(page.text(), /Read this page first/);
    await page.press('Yes, this is the person: analyst');
    assert.match(page.text(), /^Done The member is confirmed\./);
    assert.equal(await stateOf(id), 'confirmed');
  });

  it('Scenario: Given a request for another role than the member has, when its page is opened, then it names no role and ends the request', async t => {
    const here = await start(t);
    here.project.member(here.acme, OCTOCAT, 'viewer', { confirmed: false, accepted: true });
    const values = { member: OCTOCAT.githubId, role: 'administrator' };
    const id = await here.ask('confirm_member', values);
    const page = await here.browser.open(id);
    assert.match(page.text(), /^This was changed meanwhile/);
    assert.ok(!page.text().includes('viewer'));
    assert.equal(await here.stateOf(id), 'declined');
  });

  it('Scenario: Given an entry that is no name, nobody on GitHub or no person, when it is looked up, then the page says so and offers no confirmation', async t => {
    const { page, browser } = await withMember(t);
    for (const [typed, words] of [
      ['../orgs/acme', /Enter a GitHub username/],
      ['nobody-there', /GitHub does not show this account to you/],
      ['acme', /@acme is not a person on GitHub/],
    ]) {
      page.button('Show the account').focus();
      await show(page, typed);
      assert.match(page.text(), words);
      assert.notEqual(page.document.activeElement, page.document.body, typed);
      assert.ok(!page.buttons().some(label => label.startsWith('Yes')));
    }
    const hosts = browser.asked.map(([, url]) => new URL(url).hostname);
    assert.equal(hosts.filter(host => host === 'api.github.com').length, 2);
  });

  it('Scenario: Given the account of somebody else, when it is confirmed, then it may be a typing mistake once, and another wrong account ends the request', async t => {
    const { page, id, stateOf } = await withMember(t);
    await show(page, 'octocats');
    await page.press('Yes, this is the person');
    assert.match(page.text(), /This is not the account that the request is about\./);
    assert.equal(await stateOf(id), 'waiting');
    // The same account again is no other attempt.
    await show(page, '77');
    await page.press('Yes, this is the person');
    assert.equal(await stateOf(id), 'waiting');
    await show(page, 'mona');
    await page.press('Yes, this is the person');
    assert.match(page.text(), /The account you entered is not the one that the request is about\./);
    assert.equal(await stateOf(id), 'declined');
  });
});

describe('Feature: the sign-in of the page belongs to the tab that started it', () => {
  it('Scenario: Given a request, when the page signs in, then it uses PKCE, keeps no token and leaves no code in the address', async t => {
    const here = await start(t);
    const id = await here.ask('remove_connection', { integration: await here.save('Old') });
    const first = await here.browser.load(`/#${id}`);
    const { searchParams } = new URL(first.sentTo);
    assert.equal(searchParams.get('redirect_to'), `${ORIGIN}/`);
    assert.equal(searchParams.get('code_challenge_method'), 's256');
    const saved = JSON.parse([...here.browser.storage.values()][0]);
    assert.deepEqual(Object.keys(saved), ['id', 'verifier']);
    assert.ok(!first.sentTo.includes(saved.verifier) && !first.sentTo.includes(id));
    const page = await here.browser.signedIn(first);
    assert.match(page.text(), /^Remove a connection/);
    assert.equal(page.address, '/');
    assert.equal(here.browser.storage.size, 0);
  });

  it('Scenario: Given no request, when a member signs in, then the page says their own number and ends the sign-in', async t => {
    const here = await start(t);
    const page = await here.browser.open();
    assert.match(
      page.text(),
      /^You are @alice-acme Your GitHub account number is 1000001\. Tell this/,
    );
    assert.equal(here.project.stub.logouts.length, 1);
  });

  const CODE = '/?code=11111111-1111-4111-8111-111111111111';
  const VERIFIER = 'v'.repeat(43);
  const kept = values => ({ id: '', verifier: VERIFIER, ...values });
  for (const [title, address, saved, words] of [
    ['a code that this tab did not ask for', CODE, null, /not started in this tab/],
    ['a code with a broken verifier', CODE, kept({ verifier: 'x' }), /not started in this tab/],
    ['a code that the project does not know', CODE, kept(), /The sign-in did not finish/],
    ['a token in the address', '/#access_token=somebody', null, /This address is not complete/],
    ['a refusal of GitHub', '/?error=access_denied', kept(), /was cancelled or did not finish/],
  ])
    it(`Scenario: Given ${title}, when the page opens with it, then nobody is signed in`, async t => {
      const { browser, project } = await start(t);
      if (saved) browser.storage.set('threatlint.confirmation', JSON.stringify(saved));
      const page = await browser.load(address);
      assert.match(page.text(), /^You are not signed in/);
      assert.match(page.text(), words);
      assert.equal(browser.storage.size, 0);
      assert.equal(project.stub.issued, 0);
      const isAsked = browser.asked.length > 0;
      assert.equal(isAsked, saved?.verifier === VERIFIER && address === CODE);
    });
});

describe('Feature: the published page is what the source makes', () => {
  const ENV = {
    THREATLINT_SUPABASE_URL: 'https://abcdefghijklmnopqrst.supabase.co',
    THREATLINT_SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_example',
  };
  const run = (argv, more) => main({ argv, env: ENV, attempts: 2, restMs: 1, ...more });

  it('Scenario: Given the project, when the page is built, then it has every file, no script or style in its markup, and a policy that names only the project and GitHub', async t => {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-confirm-'));
    t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
    const { code } = await run(['--out', 'built'], { cwd: folder });
    assert.equal(code, 0);
    const read = name => fs.readFileSync(path.join(folder, 'built', name), 'utf8');
    const markup = read('index.html');
    const named = [...markup.matchAll(/(?:src|href)="\/([^"]+)"/g)].map(([, name]) => name);
    assert.deepEqual(
      fs.readdirSync(path.join(folder, 'built')).sort(),
      [...named, 'index.html', '_headers'].sort(),
    );
    assert.ok(!/<script(?![^>]*src=)|<style|style=|\son[a-z]+=/.test(markup));
    const headers = Object.fromEntries(headersOf(confirmPageFiles(ENV)));
    assert.equal(
      headers['Content-Security-Policy'],
      "default-src 'none'; script-src 'self'; style-src 'self'; connect-src https://abcdefghijklmnopqrst.supabase.co https://api.github.com; img-src https://avatars.githubusercontent.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'",
    );
    for (const [name, value] of [
      ['Cross-Origin-Opener-Policy', 'same-origin'],
      ['Cross-Origin-Resource-Policy', 'same-origin'],
      ['Origin-Agent-Cluster', '?1'],
      ['Referrer-Policy', 'no-referrer'],
      ['X-Content-Type-Options', 'nosniff'],
      ['Cache-Control', 'no-store'],
    ])
      assert.equal(headers[name], value);
    assert.ok(!read('_headers').includes('{{'));
  });

  for (const [title, env, message] of [
    [
      'a secret key',
      { THREATLINT_SUPABASE_PUBLISHABLE_KEY: ['sb', 'secret', 'x'].join('_') },
      'key',
    ],
    ['no key', { THREATLINT_SUPABASE_PUBLISHABLE_KEY: '' }, 'key'],
    ['another host', { THREATLINT_SUPABASE_URL: 'https://example.com' }, 'url'],
  ])
    it(`Scenario: Given ${title}, when the page is built, then nothing is written and the value is not repeated`, async () => {
      const { code, lines } = await run(['--out', 'never'], { env: { ...ENV, ...env } });
      assert.deepEqual([code, lines], [1, [`::error::${MESSAGES[message]}`]]);
      assert.ok(!fs.existsSync('never'));
    });

  /** A host that serves the built page, but for what change() makes of an answer. */
  const host =
    (change = answer => answer) =>
    async url => {
      const files = confirmPageFiles(ENV);
      const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
      const answer = { body: files.get(name), headers: Object.fromEntries(headersOf(files)) };
      const { body, ...init } = change({ name, ...answer });
      return new Response(body, init);
    };
  for (const [title, change, words] of [
    ['is the same', undefined, null],
    [
      'has another script',
      answer => (answer.name === 'confirm.js' ? { ...answer, body: 'other' } : answer),
      'confirm.js: other content',
    ],
    [
      'has a weaker policy',
      ({ headers, ...answer }) => ({
        ...answer,
        headers:
          answer.name === 'index.html'
            ? { ...headers, 'Content-Security-Policy': "default-src 'self'" }
            : headers,
      }),
      'index.html: another Content-Security-Policy',
    ],
    [
      'lacks a file',
      answer => (answer.name === 'fields.js' ? { status: 404 } : answer),
      'fields.js: HTTP 404',
    ],
  ])
    it(`Scenario: Given a published page that ${title}, when it is checked, then the check says so`, async () => {
      const { code, lines } = await run(['--check', `${ORIGIN}/`], { fetch: host(change) });
      assert.equal(code, words ? 1 : 0);
      assert.equal(lines.length, 1);
      if (words) assert.ok(lines[0].endsWith(`this source. ${words}`), lines[0]);
    });

  it('Scenario: Given a host that shows the new page only after a while, when it is checked, then it is asked again', async () => {
    let asked = 0;
    const late = host(answer => (++asked <= 6 ? { ...answer, body: 'old' } : answer));
    assert.equal((await run(['--check', ORIGIN], { fetch: late })).code, 0);
  });
});
