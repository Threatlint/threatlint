'use strict';

/**
 * Feature: the credential service of a project (deploy/supabase/functions/threatlint-credentials) is
 * the only place that opens an organization's saved secrets, and only for whom the database lets it. The
 * second feature is its entrance for the web app (threatlint-credentials-web), which takes only a ticket,
 * and the third the one for the confirmation page (threatlint-credentials-page), which seals only for
 * what the database says of a request. It runs here in Node with the database of helpers/supabase-orgs-fake.cjs; nothing leaves the machine.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { describe, it } = require('node:test');
const { createRecordCodec } = require('../lib/organization-records/codec.cjs');
const {
  ORGANIZATION_PROVIDERS,
  sealBinding,
} = require('../lib/organization-data/integration-providers.cjs');
const { listModels } = require('../lib/organization-data/model-services.cjs');
const {
  FILE,
  MODELS_FILE,
  bindingsModule,
  modelsModule,
} = require('../scripts/credential-bindings.cjs');
const {
  KEY,
  codec,
  credentialService,
  pageCredentialService,
  webCredentialService,
} = require('./helpers/credential-service.cjs');
const { SECRET_KEY } = require('./helpers/supabase-orgs-github-fake.cjs');
const {
  ALICE_GITHUB,
  KEY: PUBLISHABLE,
  OCTOCAT,
  PROJECT_URL,
} = require('./helpers/supabase-auth-stub.cjs');
const {
  BOB_GITHUB,
  CAROL_GITHUB,
  startOrganizationsProject,
} = require('./helpers/supabase-orgs-fake.cjs');

const ID = 'cccccccc-0000-4000-8000-00000000000c';
const OTHER_ID = 'dddddddd-0000-4000-8000-00000000000d';
const SECRET = 'marker-ünïcode-4d1e';
const FIELDS = Object.freeze({ baseUrl: 'https://acme.atlassian.net', project: 'SEC' });
const JIRA = Object.freeze({
  ...{ provider: 'jira', name: 'Jira', enabled: true, isDefault: true, fields: FIELDS },
});

/** Acme (Alice administers, Bob is an analyst, Carol a viewer) and its service. */
async function project(t, options) {
  const fake = await startOrganizationsProject(t);
  const acme = fake.organization({ name: 'Acme' });
  fake.member(acme, ALICE_GITHUB, 'administrator');
  fake.member(acme, BOB_GITHUB, 'analyst');
  fake.member(acme, CAROL_GITHUB, 'viewer');
  const logged = [];
  t.mock.method(console, 'error', (...parts) => logged.push(parts.join(' ')));
  let handle = await credentialService(fake.stub.fetchImpl, options);
  const tokens = new Map();
  async function ask(person, body, { headers = {}, method = 'POST' } = {}) {
    if (person && !tokens.has(person)) tokens.set(person, await fake.signIn(person));
    const response = await handle(
      new Request(`${PROJECT_URL}/functions/v1/threatlint-credentials`, {
        method,
        headers: {
          apikey: PUBLISHABLE,
          ...(person ? { Authorization: `Bearer ${tokens.get(person)}` } : {}),
          ...headers,
        },
        ...(method === 'POST'
          ? { body: typeof body === 'string' ? body : JSON.stringify(body) }
          : {}),
      }),
    );
    return { status: response.status, body: await response.json() };
  }
  const place = { organization: acme.id, integration: ID };
  return {
    ...{ fake, acme, logged, ask, place },
    seal: (person, change = {}) =>
      ask(person, {
        ...{ action: 'seal', ...place, provider: 'jira', fields: FIELDS },
        ...{ secrets: { token: SECRET }, ...change },
      }),
    open: (person, change = {}) =>
      ask(person, { action: 'open', ...place, purpose: 'review', ...change }),
    save: (token, change = {}) =>
      fake.call(ALICE_GITHUB, 'threatlint_save_integration', {
        ...{ p_org: acme.id, p_integration: ID, p_revision: 0, p_connection: JIRA },
        ...{ p_secrets: { token }, ...change },
      }),
    /** The same project with other keys. */
    async rekey(changed) {
      handle = await credentialService(fake.stub.fetchImpl, changed);
    },
  };
}
const codeOf = ({ status, body }) => [status, /^(\w+): /.exec(body.message)?.[1] ?? body.code];

describe('Feature: the credential service', () => {
  it('Scenario: Given the Workbench’s table of what each secret is bound to and its lists of models, when they are compared with the services’ copies, then they are the same', () => {
    for (const [file, made] of [
      [FILE, bindingsModule()],
      [MODELS_FILE, modelsModule()],
    ])
      assert.equal(
        fs.readFileSync(file, 'utf8').replaceAll('\r\n', '\n'),
        made,
        'run: node web/scripts/credential-bindings.cjs',
      );
  });

  it('Scenario: Given every provider and secret, when the service seals it, then the Workbench’s codec opens it with its own binding', async t => {
    const { ask, place } = await project(t);
    for (const { id: provider, fields: known, secrets } of ORGANIZATION_PROVIDERS) {
      const fields = Object.fromEntries(known.map(({ name }) => [name, `value of ${name}`]));
      const typed = Object.fromEntries(secrets.map(({ name }) => [name, `${SECRET} ${name}`]));
      const { status, body } = await ask(ALICE_GITHUB, {
        ...{ action: 'seal', ...place, provider, fields, secrets: typed },
      });
      assert.equal(status, 200, provider);
      for (const [name, text] of Object.entries(typed))
        assert.equal(
          codec.open(body.secrets[name], sealBinding({ ...place, provider, name, fields })),
          text,
        );
    }
  });

  it('Scenario: Given a saved secret, when an administrator or analyst uses the connection, then they get it opened and the receipt is written, and a viewer or stranger gets the database’s refusal', async t => {
    const { seal, save, open, fake } = await project(t);
    const sealed = (await seal(ALICE_GITHUB)).body.secrets.token;
    assert.equal((await save(sealed)).status, 200);
    for (const person of [ALICE_GITHUB, BOB_GITHUB]) {
      const { status, body } = await open(person);
      assert.equal(status, 200, JSON.stringify(body));
      assert.deepEqual([body.fields, body.secrets], [FIELDS, { token: SECRET }]);
    }
    assert.deepEqual(codeOf(await open(CAROL_GITHUB)), [403, 'forbidden']);
    assert.deepEqual(codeOf(await open(OCTOCAT)), [403, 'not_member']);
    assert.deepEqual(
      [...fake.integrations.get(ID).secrets[0].received_by.keys()].sort(),
      [ALICE_GITHUB, BOB_GITHUB].map(({ githubId }) => String(githubId)).sort(),
    );
  });

  it('Scenario: Given a connection that is turned off, when it is opened to test it, then only an administrator gets it, and an analyst leaves no receipt', async t => {
    const { seal, save, open, fake } = await project(t);
    const sealed = (await seal(ALICE_GITHUB)).body.secrets.token;
    await save(sealed, { p_connection: { ...JIRA, enabled: false, isDefault: false } });
    for (const purpose of ['test', 'review'])
      assert.notEqual((await open(BOB_GITHUB, { purpose })).status, 200, purpose);
    assert.deepEqual(codeOf(await open(BOB_GITHUB, { purpose: 'test' })), [403, 'forbidden']);
    assert.deepEqual([...fake.integrations.get(ID).secrets[0].received_by.keys()], []);
    const tested = await open(ALICE_GITHUB, { purpose: 'test' });
    assert.deepEqual([tested.status, tested.body.secrets], [200, { token: SECRET }]);
  });

  it('Scenario: Given anyone but an administrator, or a suspended organization, when a secret is to be sealed, then it is refused', async t => {
    const { seal, fake, acme } = await project(t);
    for (const [person, code] of [
      [BOB_GITHUB, 'forbidden'],
      [CAROL_GITHUB, 'forbidden'],
      [OCTOCAT, 'not_member'],
    ])
      assert.deepEqual(codeOf(await seal(person)), [403, code]);
    fake.suspend(acme, true);
    assert.deepEqual(codeOf(await seal(ALICE_GITHUB)), [400, 'suspended']);
  });

  it('Scenario: Given a sealed secret that was moved to another address or changed, when the connection is used, then it does not open and the answer holds neither form of it', async t => {
    const { seal, save, open, logged } = await project(t);
    const sealed = (await seal(ALICE_GITHUB)).body.secrets.token;
    const elsewhere = { ...JIRA, fields: { ...FIELDS, baseUrl: 'https://evil.atlassian.net' } };
    await save(sealed, { p_connection: elsewhere });
    const broken = `${sealed.slice(0, -6)}${sealed.at(-6) === 'A' ? 'B' : 'A'}${sealed.slice(-5)}`;
    const said = [await open(ALICE_GITHUB)];
    for (const [at, value] of [broken, codec.seal('x', 'another binding')].entries()) {
      await save(value, { p_revision: at + 1, p_connection: JIRA });
      said.push(await open(ALICE_GITHUB));
    }
    for (const answer of said) assert.deepEqual(codeOf(answer), [409, 'unreadable']);
    assert.doesNotMatch(JSON.stringify([said, logged]), /v1:|marker/);
  });

  it('Scenario: Given a new key, when the earlier one is kept as a previous key, then old secrets open and new ones use the new key; without it they do not open', async t => {
    const { seal, save, open, rekey } = await project(t);
    await save((await seal(ALICE_GITHUB)).body.secrets.token);
    const next = crypto.randomBytes(32);
    await rekey({ key: next.toString('base64'), previousKeys: ` ${KEY} ,` });
    assert.equal((await open(ALICE_GITHUB)).body.secrets.token, SECRET);
    const renewed = (await seal(ALICE_GITHUB)).body.secrets.token;
    assert.ok(createRecordCodec({ key: next }).sealedWith(renewed));
    await rekey({ key: next.toString('base64') });
    assert.deepEqual(codeOf(await open(ALICE_GITHUB)), [409, 'unreadable']);
  });

  it('Scenario: Given no key or one that is not 32 bytes, when anything is asked, then it says that it is not configured, and the database is not asked', async t => {
    const { seal, open, ask, rekey, fake } = await project(t);
    assert.deepEqual((await ask(ALICE_GITHUB, { action: 'status' })).body, { ready: true });
    const before = fake.stub.calls.length;
    for (const key of ['', 'c2hvcnQ=', 'not base64!']) {
      await rekey({ key });
      for (const answer of [
        await ask(ALICE_GITHUB, { action: 'status' }),
        await seal(ALICE_GITHUB),
        await open(ALICE_GITHUB),
      ])
        assert.deepEqual(codeOf(answer), [503, 'not_configured']);
    }
    assert.equal(fake.stub.calls.length, before);
  });

  it('Scenario: Given requests that are not as they must be, when they are sent, then each is refused before the database is asked', async t => {
    const { ask, seal, open, fake } = await project(t);
    await ask(ALICE_GITHUB, { action: 'status' });
    const before = fake.stub.calls.length;
    for (const [answer, status] of [
      [await ask(ALICE_GITHUB, null, { method: 'GET' }), 405],
      [await ask(null, { action: 'status' }), 401],
      [await ask(ALICE_GITHUB, { action: 'status' }, { headers: { origin: PROJECT_URL } }), 403],
      [await ask(ALICE_GITHUB, 'x'.repeat(129 * 1024)), 413],
      [await ask(ALICE_GITHUB, '{'), 400],
      [await ask(ALICE_GITHUB, []), 400],
      [await ask(ALICE_GITHUB, { action: 'toString' }), 400],
      [await open(ALICE_GITHUB, { organization: '../x' }), 400],
      [await open(ALICE_GITHUB, { integration: 'x' }), 400],
      [await open(ALICE_GITHUB, { purpose: 'Not one' }), 400],
      [await seal(ALICE_GITHUB, { provider: 'constructor' }), 400],
      [await seal(ALICE_GITHUB, { fields: { project: 5 } }), 400],
      [await seal(ALICE_GITHUB, { secrets: {} }), 400],
      [await seal(ALICE_GITHUB, { secrets: { password: SECRET } }), 400],
      [await seal(ALICE_GITHUB, { secrets: { token: 'x'.repeat(32 * 1024 + 1) } }), 400],
    ]) {
      assert.equal(answer.status, status, JSON.stringify(answer));
      assert.equal(JSON.stringify(answer).includes(SECRET), false);
    }
    assert.equal(fake.stub.calls.length, before);
  });

  it('Scenario: Given a database that is out of reach, when a secret is used, then it is unavailable and nothing else is said', async t => {
    const { open, rekey } = await project(t);
    await rekey({
      fetchImpl: async () => {
        throw new TypeError(`cannot reach ${SECRET}`);
      },
    });
    const answer = await open(ALICE_GITHUB);
    assert.deepEqual(codeOf(answer), [503, 'unavailable']);
    assert.equal(JSON.stringify(answer).includes(SECRET), false);
  });
});

describe('Feature: the credential service for the web app', () => {
  const MODEL = Object.freeze({
    ...{ provider: 'claude', name: 'Model service', enabled: true, isDefault: false },
    fields: { model: 'model-a', baseUrl: 'https://models.acme.example' },
  });
  const OPEN = '/rest/v1/rpc/threatlint_svc_open_web_model';
  const NO_TICKET = {
    code: '42501',
    message: 'forbidden: this ticket is not valid; ask for a new one',
  };

  /** Acme with an allowed model, whose key is sealed, and the function in front of its database. */
  async function webProject(t, options) {
    const parts = await project(t);
    const { fake, acme, seal, save, logged } = parts;
    const { body } = await seal(ALICE_GITHUB, {
      ...{ provider: 'claude', fields: MODEL.fields, secrets: { apiKey: SECRET } },
    });
    const change = { p_connection: MODEL, p_secrets: body.secrets };
    assert.equal((await save(null, change)).status, 200);
    const chosen = await fake.call(ALICE_GITHUB, 'threatlint_set_organization_model', {
      ...{ p_org: acme.id, p_integration: ID, p_from: null },
    });
    const allow = async p_choice =>
      fake.call(ALICE_GITHUB, 'threatlint_set_web_model', { p_org: acme.id, p_choice });
    assert.equal((await allow(chosen.body.model.id)).status, 200);
    const pool = await fake.gatewayPool().connect();
    const ticketFor = async ({ githubId }) => {
      const { rows } = await pool.query({
        text: 'SELECT public.threatlint_gw_web_model_ticket(p_actor => $1::bigint, p_org => $2::text) AS result',
        values: [githubId, acme.id],
      });
      return rows[0].result.ticket;
    };
    const calls = [];
    const fetchImpl = (url, init) => {
      calls.push({ path: new URL(url).pathname, headers: { ...init.headers } });
      return fake.stub.fetchImpl(url, init);
    };
    let handle = await webCredentialService(fetchImpl, options);
    async function ask(body, { headers = {}, method = 'POST' } = {}) {
      const response = await handle(
        new Request(`${PROJECT_URL}/functions/v1/threatlint-credentials-web`, {
          ...{ method, headers },
          ...(method === 'POST'
            ? { body: typeof body === 'string' ? body : JSON.stringify(body) }
            : {}),
        }),
      );
      return { status: response.status, body: await response.json() };
    }
    return {
      ...{ fake, logged, calls, ask, ticketFor, allow, openOnDesktop: parts.open },
      open: (ticket, more = {}) => ask({ action: 'open', ticket, purpose: 'review', ...more }),
      async configure(changed) {
        handle = await webCredentialService(fetchImpl, changed);
      },
    };
  }

  it('Scenario: Given a ticket when it is opened, whatever organization and connection the request names, then the answer is that of the desktop’s, once, and the database was asked with the project’s key', async t => {
    const { fake, open, openOnDesktop, ticketFor, calls } = await webProject(t);
    const other = fake.organization({ name: 'Beta' });
    const forged = { organization: other.id, integration: 'dddddddd-0000-4000-8000-00000000000d' };
    const ticket = await ticketFor(BOB_GITHUB);
    const opened = await open(ticket, { ...forged, actor: 1, p_ticket: 'x' });
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
    assert.deepEqual(opened, await openOnDesktop(BOB_GITHUB));
    assert.deepEqual(opened.body.secrets, { apiKey: SECRET });
    assert.deepEqual(calls, [
      {
        path: OPEN,
        headers: {
          ...{ 'Content-Type': 'application/json', Accept: 'application/json' },
          apikey: SECRET_KEY,
        },
      },
    ]);
    assert.deepEqual(await open(ticket), { status: 403, body: NO_TICKET });
  });

  it('Scenario: Given anything without a usable ticket, from a web page, or for another purpose when it is asked then it is refused before the database is', async t => {
    const { ask, open, ticketFor, calls } = await webProject(t);
    const ticket = await ticketFor(BOB_GITHUB);
    const Authorization = `Bearer ${'a'.repeat(40)}`;
    for (const [answer, status, code] of [
      [await ask({ action: 'status' }), 403, 'forbidden'],
      [await ask({ action: 'status' }, { headers: { Authorization } }), 403, 'forbidden'],
      [await ask({ action: 'open', purpose: 'review' }), 403, 'forbidden'],
      [await open(ticket.toUpperCase().replace(/^./, 'A')), 403, 'forbidden'],
      [await open(`${ticket}0`), 403, 'forbidden'],
      [await open([ticket]), 403, 'forbidden'],
      [await ask({ action: 'status', ticket }), 400, 'invalid'],
      [await ask({ action: 'seal', ticket, purpose: 'review' }), 400, 'invalid'],
      [await open(ticket, { purpose: 'test' }), 400, 'invalid'],
      [await open(ticket, { purpose: undefined }), 400, 'invalid'],
      [await ask(null, { method: 'GET' }), 405, 'invalid'],
      [await ask('{'), 400, 'invalid'],
      [await ask('x'.repeat(129 * 1024)), 413, 'invalid'],
      [await ask({ ticket }, { headers: { origin: PROJECT_URL } }), 403, 'forbidden'],
    ])
      assert.deepEqual(codeOf(answer), [status, code], JSON.stringify(answer));
    assert.deepEqual(calls, []);
    assert.equal((await open(ticket)).status, 200, 'it is still good');
  });

  it('Scenario: Given a service without a key, or without the project’s, when a ticket is opened then it is not configured, and the ticket is not used up', async t => {
    const { open, ticketFor, calls, configure } = await webProject(t);
    const ticket = await ticketFor(BOB_GITHUB);
    for (const missing of [
      { key: '' },
      { key: 'c2hvcnQ=' },
      { secretKeys: '', serviceRoleKey: '' },
      { secretKeys: '{"default":"sb_publishable_example"}' },
    ]) {
      await configure(missing);
      assert.deepEqual(codeOf(await open(ticket)), [503, 'not_configured']);
    }
    assert.deepEqual(calls, []);
    await configure({});
    assert.equal((await open(ticket)).status, 200);
  });

  it('Scenario: Given a permission that ended, a key that does not open and a database that fails when a ticket is opened then the answer says which, and no answer and no log line holds a ticket or a secret', async t => {
    const { open, ticketFor, configure, allow, logged, fake } = await webProject(t);
    const [first, second] = [await ticketFor(ALICE_GITHUB), await ticketFor(BOB_GITHUB)];
    await configure({ key: crypto.randomBytes(32).toString('base64') });
    const said = [await open(first)];
    assert.deepEqual(codeOf(said[0]), [409, 'unreadable']);
    await configure({});
    await allow(null);
    said.push(await open(second));
    assert.deepEqual(codeOf(said[1]), [403, 'forbidden']);
    for (const answer of [
      async () => {
        throw new TypeError(`cannot reach ${second}`);
      },
      async () => new Response(`<html>${second}`, { status: 502 }),
      async () => Response.json({ secrets: { apiKey: SECRET } }),
    ]) {
      await configure({ fetchImpl: answer });
      said.push(await open(second));
    }
    assert.deepEqual(said.slice(2).map(codeOf), [
      ...[
        [503, 'unavailable'],
        [503, 'unavailable'],
        [409, 'unreadable'],
      ],
    ]);
    const sealed = fake.integrations.get(ID).secrets[0].ciphertext;
    const text = JSON.stringify([said, logged]);
    for (const secret of [first, second, SECRET, sealed, SECRET_KEY, KEY])
      assert.equal(text.includes(secret), false);
  });
});

describe('Feature: the credential service for the confirmation page', () => {
  const PAGE = 'https://confirm.example.com';
  const TYPED = 'marker-key-4d1e';
  const GATEWAY = 'https://models.acme.example/anthropic';
  const NOT_LISTED = 'the models could not be listed; check the key, or enter the model ID';
  const MODEL = Object.freeze({
    ...{ integration: ID, revision: '0', provider: 'claude', name: 'Model service' },
    ...{ enabled: 'true', isDefault: 'false' },
  });
  const claude = data => ({ data, has_more: false });
  const ids = (...names) => ({ data: names.map(id => ({ id })) });

  /**
   * Acme, where Alice asked for something, and the function in front of its database. outside answers
   * every request that leaves the project, and sent has them.
   */
  async function pageProject(t, { outside = () => Response.json(claude([])), ...options } = {}) {
    const parts = await project(t);
    const { fake, acme, logged } = parts;
    const [sent, asked] = [[], []];
    const fetchImpl = async (url, init) => {
      if (String(url).startsWith(PROJECT_URL)) {
        asked.push(`${url} ${init.body}`);
        return fake.stub.fetchImpl(url, init);
      }
      sent.push({ url: String(url), headers: { ...init.headers }, redirect: init.redirect });
      return outside(String(url));
    };
    const handle = await pageCredentialService(fetchImpl, { pageOrigin: PAGE, ...options });
    const tokens = new Map();
    async function call(person, body, { origin = PAGE, method = 'POST' } = {}) {
      if (person && !tokens.has(person)) tokens.set(person, await fake.signIn(person));
      return handle(
        new Request(`${PROJECT_URL}/functions/v1/threatlint-credentials-page`, {
          method,
          headers: {
            apikey: PUBLISHABLE,
            ...(origin ? { Origin: origin } : {}),
            ...(person ? { Authorization: `Bearer ${tokens.get(person)}` } : {}),
          },
          ...(method === 'POST' ? { body: JSON.stringify(body) } : {}),
        }),
      );
    }
    async function ask(...args) {
      const response = await call(...args);
      const answer = { status: response.status, body: await response.json() };
      const said = JSON.stringify([answer, logged, asked]);
      assert.equal(
        said.includes(TYPED),
        false,
        'a key is in an answer, a log line or the database',
      );
      return answer;
    }
    return {
      ...{ ...parts, sent, asked, call, ask },
      /** Alice asks for a confirmation in an app: the id of the request. */
      async request(p_kind, p_values) {
        const { status, body } = await fake.call(ALICE_GITHUB, 'threatlint_request_confirmation', {
          ...{ p_org: acme.id, p_kind, p_values },
        });
        assert.equal(status, 200, JSON.stringify(body));
        return body.id;
      },
      models: (request, more = {}) =>
        ask(ALICE_GITHUB, { action: 'models', request, secrets: { apiKey: TYPED }, ...more }),
      confirm: (request, more = {}, person = ALICE_GITHUB) =>
        ask(person, { action: 'confirm', request, secrets: { apiKey: TYPED }, ...more }),
    };
  }

  it('Scenario: Given the page and other origins, when they ask with and without a preflight, then only the page is answered', async t => {
    const { call, asked } = await pageProject(t);
    const preflight = await call(null, null, { method: 'OPTIONS' });
    assert.deepEqual([preflight.status, await preflight.text()], [204, '']);
    const headersOf = ({ headers }) =>
      Object.fromEntries([...headers].filter(([name]) => /^(access-control|vary)/.test(name)));
    const allowed = { 'access-control-allow-origin': PAGE, vary: 'Origin' };
    assert.deepEqual(headersOf(preflight), {
      ...allowed,
      'access-control-allow-headers': 'authorization, apikey, content-type',
      'access-control-allow-methods': 'POST',
      'access-control-max-age': '600',
    });
    for (const [person, options, status, headers] of [
      [ALICE_GITHUB, { method: 'GET' }, 405, allowed],
      [null, {}, 401, allowed],
      [ALICE_GITHUB, {}, 400, allowed],
      ...[
        'https://confirm.example.com.evil.example',
        'http://confirm.example.com',
        'null',
        null,
      ].flatMap(origin => [
        [ALICE_GITHUB, { origin }, 403, { vary: 'Origin' }],
        [null, { origin, method: 'OPTIONS' }, 403, { vary: 'Origin' }],
      ]),
    ]) {
      const answer = await call(person, { action: 'open' }, options);
      const what = JSON.stringify([options, await answer.json()]);
      assert.deepEqual([answer.status, headersOf(answer)], [status, headers], what);
    }
    assert.deepEqual(asked, []);
  });

  it('Scenario: Given a service without the page’s origin, or without a key, when it is asked, then it is not configured and the database is not asked', async t => {
    for (const options of [
      ...['', PAGE.replace('https', 'http'), `${PAGE}/path`, '*'].map(pageOrigin => ({
        pageOrigin,
      })),
      { key: '' },
    ]) {
      const { confirm, asked } = await pageProject(t, options);
      assert.deepEqual(codeOf(await confirm(ID)), [503, 'not_configured'], JSON.stringify(options));
      assert.deepEqual(asked, []);
    }
  });

  it('Scenario: Given a typed key, when the request is confirmed with another organization, connection and address in the call, then the key is sealed for what the database says', async t => {
    const { fake, acme, request, confirm } = await pageProject(t);
    const id = await request('save_connection', {
      ...{ ...MODEL, 'field.baseUrl': GATEWAY, 'field.model': 'model-a' },
    });
    const { status, body } = await confirm(id, {
      ...{ organization: 'org_other', integration: OTHER_ID, provider: 'openai' },
      ...{ fields: { baseUrl: 'https://evil.example' }, connection: {} },
      choices: { typed: { baseUrl: GATEWAY }, useForOrganization: true },
    });
    assert.deepEqual([status, body.state], [200, 'confirmed'], JSON.stringify(body));
    const { ciphertext } = fake.integrations.get(ID).secrets[0];
    const fields = { baseUrl: GATEWAY, model: 'model-a' };
    const binding = sealBinding({
      ...{ organization: acme.id, integration: ID, provider: 'claude', name: 'apiKey', fields },
    });
    assert.equal(codec.open(ciphertext, binding), TYPED);
  });

  it('Scenario: Given requests of others, of another kind or none, and secrets that do not fit, when they are confirmed, then each is refused and nothing is saved', async t => {
    const { fake, request, confirm, ask, save } = await pageProject(t);
    const id = await request('save_connection', MODEL);
    await save(codec.seal('x', 'y'), { p_integration: OTHER_ID });
    const removal = await request('remove_connection', { integration: OTHER_ID });
    for (const [answer, code] of [
      [await confirm(id, {}, BOB_GITHUB), [400, 'not_found']],
      [await confirm(OTHER_ID), [400, 'not_found']],
      [await confirm(removal), [400, 'invalid']],
      [await confirm('x'), [400, 'invalid']],
      [await confirm(id, { secrets: {} }), [400, 'invalid']],
      [await confirm(id, { secrets: { token: TYPED } }), [400, 'invalid']],
      [await confirm(id, { secrets: undefined }), [400, 'invalid']],
      [await confirm(id, { choices: [] }), [400, 'invalid']],
      [await confirm(id, { choices: { allowWeb: true } }), [400, 'invalid']],
      [await ask(ALICE_GITHUB, { action: 'toString', request: id }), [400, 'invalid']],
    ])
      assert.deepEqual(codeOf(answer), code, JSON.stringify(answer));
    assert.deepEqual([...fake.integrations.keys()], [OTHER_ID]);
  });

  for (const [provider, fields, listed] of [
    ['claude', {}, claude([{ id: 'claude-a', display_name: 'Claude A' }, { id: `x-${TYPED}` }])],
    ['claude', { baseUrl: GATEWAY }, claude([{ id: 'claude-a' }])],
    ['openai', {}, ids('gpt-a', 'whisper-1')],
    ['gemini', {}, ids('models/gemini-a', 'models/gemini-b', 'models/embedding')],
    ['grok', {}, ids('grok-a', 'grok-imagine-b')],
    ['bedrock', { region: 'eu-west-1' }, ids('us.anthropic.claude-a', 'qwen.a', 'amazon.embed')],
    ['bedrock', { region: 'us-east-2' }, ids('openai.gpt-daybreak-a', 'openai.gpt-a')],
    ['foundry', { resource: 'acme' }, {}],
  ])
    it(`Scenario: Given a typed key of ${provider} ${JSON.stringify(fields)}, when the models are loaded, then the page asks the same place and gets the same answer as the Workbench`, async t => {
      const { request, models, sent } = await pageProject(t, {
        outside: () => Response.json(listed),
      });
      const values = Object.entries(fields).map(([name, value]) => [`field.${name}`, value]);
      const id = await request('save_connection', {
        ...{ ...MODEL, provider, ...Object.fromEntries(values) },
      });
      const { status, body } = await models(id, { typed: fields });
      assert.equal(status, 200, JSON.stringify(body));
      const own = [];
      const expected = await listModels(
        { provider, apiKey: TYPED, ...fields },
        {
          fetchImpl: async (url, { headers, redirect }) => {
            own.push({ url, headers: { ...headers }, redirect });
            return Response.json(listed);
          },
        },
      );
      assert.deepEqual(body, expected);
      assert.deepEqual(sent, own);
    });

  it('Scenario: Given a saved key, when models are loaded without a typed one, then it is used at its own address only, and no computer has received it', async t => {
    const { fake, acme, request, models, confirm, sent } = await pageProject(t);
    const first = await request('save_connection', { ...MODEL, 'field.baseUrl': GATEWAY });
    assert.equal((await confirm(first, { choices: { typed: { baseUrl: GATEWAY } } })).status, 200);
    const again = { ...MODEL, revision: '1' };
    const kept = await request('save_connection', { ...again, 'field.baseUrl': GATEWAY });
    assert.equal((await models(kept, { secrets: {} })).status, 200);
    assert.deepEqual(
      sent.map(({ url, headers }) => [url, headers['x-api-key']]),
      [[`${GATEWAY}/v1/models?limit=100`, TYPED]],
    );
    const { body } = await fake.call(ALICE_GITHUB, 'threatlint_received_secrets', {
      p_org: acme.id,
    });
    assert.deepEqual(body.people, []);
    const moved = 'https://other.acme.example';
    for (const [values, typed] of [
      [again, {}],
      [{ ...again, 'field.baseUrl': moved }, { baseUrl: moved }],
    ]) {
      const id = await request('save_connection', values);
      assert.deepEqual(codeOf(await models(id, { typed, secrets: {} })), [400, 'invalid']);
    }
    assert.equal(sent.length, 1);
  });

  it('Scenario: Given an address that was not typed as the request says, when models are loaded, then nothing goes out', async t => {
    const { fake, request, models, sent } = await pageProject(t);
    const id = await request('save_connection', { ...MODEL, 'field.baseUrl': GATEWAY });
    for (const typed of [
      ...[undefined, {}, [], { baseUrl: `${GATEWAY}/` }, { baseUrl: 'https://evil.example' }],
      ...[{ baseUrl: GATEWAY, model: 'x' }, { toString: GATEWAY }],
    ])
      assert.deepEqual(codeOf(await models(id, { typed })), [400, 'invalid']);
    const tracker = await request('save_connection', {
      ...{ ...MODEL, provider: 'jira', 'field.baseUrl': GATEWAY, 'field.project': 'SEC' },
    });
    const typed = { baseUrl: GATEWAY, project: 'SEC' };
    assert.deepEqual(codeOf(await models(tracker, { typed })), [400, 'invalid']);
    // Nor for a request that is over, and that is not told as a wrong key.
    fake.ageConfirmations(16 * 60_000);
    assert.deepEqual(codeOf(await models(id, { typed: { baseUrl: GATEWAY } })), [400, 'conflict']);
    assert.deepEqual(sent, []);
  });

  it('Scenario: Given an address that is not a public https name, when it was typed right, then no request goes there', async t => {
    const { fake, acme, request, models, sent } = await pageProject(t);
    for (const baseUrl of [
      ...[
        'http://models.acme.example',
        'https://localhost',
        'https://localhost.',
        'https://intranet',
      ],
      ...[
        'https://10.0.0.1',
        'https://0x7f.1',
        'https://2130706433',
        'https://[::1]:8443',
        'https://[x]',
      ],
      ...['https://api.localhost', 'https://metadata.google.internal', 'https://printer.local.'],
      ...['https://user@models.acme.example', `${GATEWAY}?to=x`, `${GATEWAY}#`],
    ]) {
      const id = await request('save_connection', { ...MODEL, 'field.baseUrl': GATEWAY });
      // Past the rules of the project, which refuses some of them itself.
      fake.confirmationRequests.get(id).values['field.baseUrl'] = baseUrl;
      const { status, body } = await models(id, { typed: { baseUrl } });
      assert.deepEqual([status, body.message], [422, `not_listed: ${NOT_LISTED}`], baseUrl);
      // Only so many may wait at a time.
      const args = { p_org: acme.id, p_request: id };
      await fake.call(ALICE_GITHUB, 'threatlint_decline_confirmation', args);
    }
    assert.deepEqual(sent, []);
  });

  for (const [what, outside] of [
    ['refuses the key', () => Response.json({ error: `no ${TYPED}` }, { status: 401 })],
    ['cannot be reached', () => Promise.reject(new TypeError(`no route with ${TYPED}`))],
    ['answers with something else', () => new Response(`<p>${TYPED}</p>`)],
    ['answers with no list', () => Response.json({ data: { id: TYPED } })],
    ['answers with more than 1 MiB', () => new Response(' '.repeat(1024 * 1024 + 1))],
  ])
    it(`Scenario: Given a service that ${what}, when models are loaded, then one sentence says so and nothing else is told`, async t => {
      const { request, models, logged } = await pageProject(t, { outside });
      const { status, body } = await models(await request('save_connection', MODEL));
      assert.deepEqual([status, body.message], [422, `not_listed: ${NOT_LISTED}`]);
      assert.deepEqual(logged, []);
    });
});
