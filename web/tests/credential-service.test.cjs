'use strict';

/**
 * Feature: the credential service of a project (deploy/supabase/functions/threatlint-credentials) is
 * the only place that opens an organization's saved secrets, and only for whom the database lets it. The
 * second feature is its entrance for the web app (threatlint-credentials-web), which takes a ticket for a
 * run and an administrator's own sign-in for a change, and the third how that lists the models of a key. It
 * runs here in Node with the database of helpers/supabase-orgs-fake.cjs and the Auth0 tenant of
 * helpers/auth0.cjs; nothing leaves the machine.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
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
  DIRECTORY,
  KEY,
  codec,
  credentialService,
  webCredentialService,
} = require('./helpers/credential-service.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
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

  const HOURS = 60 * 60;
  /** The real check of a sign-in to the web app, with a tenant of its own: { person, tokenOf }. */
  async function signIn() {
    const moduleOf = (name, file) =>
      import(pathToFileURL(path.join(DIRECTORY, `../threatlint-${name}`, file)).href);
    const { createPersonCheck } = await moduleOf('github-web', 'person-token.mjs');
    const { MAX_SIGN_IN_SECONDS } = await moduleOf('credentials-web', 'service.mjs');
    const tenant = createAuth0Fixture();
    const { audience, clientId } = tenant.configuration;
    return {
      tenant,
      person: createPersonCheck({
        ...{ issuer: tenant.issuer, audience, clientId, maxAgeSeconds: MAX_SIGN_IN_SECONDS },
        fetchImpl: (...call) => tenant.fetch(...call),
      }),
      /** An access token that the tenant gave the person age seconds ago. */
      tokenOf({ githubId }, { age = 0, ...claims } = {}) {
        const iat = Math.floor(Date.now() / 1000) - age;
        return tenant.issue({
          subject: `github|${githubId}`,
          claims: { iat, exp: iat + 24 * HOURS, ...claims },
        });
      },
    };
  }

  /** Acme with an allowed model, whose key is sealed, and the function in front of its database. */
  async function webProject(t) {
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
    const { person, tokenOf, tenant } = await signIn();
    const calls = [];
    /** What the model service was asked, which knows one model. */
    const listed = [];
    const fetchImpl = (url, init) => {
      if (!String(url).startsWith(PROJECT_URL)) {
        listed.push([String(url), new Headers(init.headers).get('x-api-key')]);
        return Promise.resolve(Response.json({ data: [{ id: 'model-a' }], has_more: false }));
      }
      calls.push({ path: new URL(url).pathname, headers: { ...init.headers } });
      return fake.stub.fetchImpl(url, init);
    };
    const configure = changed => webCredentialService(fetchImpl, { person, ...changed });
    let handle = await configure({});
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
      ...{ fake, acme, logged, calls, listed, tenant, tokenOf, ask, ticketFor, allow },
      openOnDesktop: parts.open,
      open: (ticket, more = {}) => ask({ action: 'open', ticket, purpose: 'review', ...more }),
      /** What the administrator Alice asks for, or whoever `who` is: with a sign-in of now. */
      signedIn: (body, who = ALICE_GITHUB) =>
        ask({ personToken: tokenOf(who), organization: acme.id, ...body }),
      async configure(changed) {
        handle = await configure(changed);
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
      [await ask({ action: 'change', ticket, purpose: 'review' }), 400, 'invalid'],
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

  describe('Rule: an administrator’s own sign-in, and nothing else, makes a change', () => {
    const RENAMED = { ...MODEL, name: 'Renamed' };
    const SEAL = { action: 'seal', integration: ID, provider: 'claude', fields: MODEL.fields };
    const LIST = { action: 'models', integration: ID, provider: 'claude', fields: MODEL.fields };
    const change = (name, values) => ({ action: 'change', change: name, values });
    const RAISE = change('set_role', { p_github_id: CAROL_GITHUB.githubId, p_role: 'analyst' });

    it('Scenario: Given an administrator’s sign-in when they seal a typed key and save it, whomever the request names, then the desktop app opens it, and the database was asked for them with the project’s key', async t => {
      const { signedIn, calls, fake, acme, openOnDesktop } = await webProject(t);
      const typed = `${SECRET} typed`;
      const naming = { p_actor: 1, actor: 1, githubId: 1 };
      const sealed = await signedIn({ ...SEAL, ...naming, secrets: { apiKey: typed } });
      assert.equal(sealed.status, 200, JSON.stringify(sealed.body));
      const saved = await signedIn({
        ...{ ...naming, p_org: 'org_other' },
        ...change('save_integration', {
          ...{ p_integration: ID, p_revision: 1 },
          ...{ p_connection: RENAMED, p_secrets: sealed.body.secrets },
        }),
      });
      assert.deepEqual([saved.body.name, saved.body.revision], ['Renamed', 2]);
      assert.equal(saved.body.changedBy.githubId, Number(ALICE_GITHUB.githubId));
      assert.deepEqual((await openOnDesktop(BOB_GITHUB)).body.secrets, { apiKey: typed });
      assert.deepEqual(
        calls.map(({ path: asked, headers }) => [asked, headers.apikey]),
        ['organization_state', 'save_integration'].map(name => [
          `/rest/v1/rpc/threatlint_svc_${name}`,
          SECRET_KEY,
        ]),
      );
      // One that answers nothing.
      assert.deepEqual(await signedIn(RAISE), { status: 200, body: null });
      const carols = await fake.call(CAROL_GITHUB, 'threatlint_organization_state', {
        p_org: acme.id,
      });
      assert.equal(carols.body.role, 'analyst');
    });

    it('Scenario: Given a typed key, or the saved one of the connection, when the models are listed then the service is asked with it, and the saved one goes to no other address', async t => {
      const { signedIn, listed, logged } = await webProject(t);
      const [typed, kept] = ['marker-typed-4d1e', 'marker-kept-4d1e'];
      const { body } = await signedIn({ ...SEAL, secrets: { apiKey: kept } });
      const saving = { p_integration: ID, p_revision: 1, p_connection: MODEL };
      await signedIn(change('save_integration', { ...saving, p_secrets: body.secrets }));
      const answers = [
        await signedIn({ ...LIST, integration: null, secrets: { apiKey: typed } }),
        await signedIn({ ...LIST, secrets: {} }),
      ];
      const models = [{ id: 'model-a', name: 'model-a' }];
      for (const answer of answers)
        assert.deepEqual(answer, { status: 200, body: { models, manual: false } });
      const asked = 'https://models.acme.example/v1/models';
      assert.ok(listed.every(([url]) => url.startsWith(asked)));
      assert.deepEqual(
        listed.map(([, key]) => key),
        [typed, kept],
      );
      for (const elsewhere of [
        { fields: { ...MODEL.fields, baseUrl: 'https://elsewhere.example' } },
        { fields: { model: 'model-a' } },
        { provider: 'openai' },
      ]) {
        const answer = await signedIn({ ...LIST, secrets: {}, ...elsewhere });
        assert.deepEqual(codeOf(answer), [400, 'invalid']);
        answers.push(answer);
      }
      assert.equal(listed.length, 2);
      for (const key of [typed, kept])
        assert.equal(JSON.stringify([answers, logged]).includes(key), false);
    });

    it('Scenario: Given no sign-in, one of more than eight hours ago or one that the tenant did not give for the web app when anything is asked with it then the answer is to sign in again, and the database is not asked', async t => {
      const { ask, signedIn, tokenOf, calls, listed, configure, acme } = await webProject(t);
      const other = createAuth0Fixture();
      const bodies = [
        { ...SEAL, secrets: { apiKey: SECRET } },
        { ...LIST, secrets: { apiKey: SECRET } },
        RAISE,
      ];
      for (const personToken of [
        ...[undefined, null, '', 5, 'x'.repeat(40), 'a'.repeat(64)],
        tokenOf(ALICE_GITHUB, { age: 8 * HOURS + 5 }),
        tokenOf(ALICE_GITHUB, { exp: 1 }),
        tokenOf(ALICE_GITHUB, { azp: 'other-client' }),
        other.issue({ subject: `github|${ALICE_GITHUB.githubId}` }),
      ])
        for (const body of bodies) {
          const answer = await ask({ organization: acme.id, ...body, personToken });
          assert.deepEqual(codeOf(answer), [403, 'sign_in_again'], body.action);
        }
      for (const [person, code] of [
        [{ ready: false }, 'sign_in_not_configured'],
        [{ ready: true, personIn: () => Promise.reject(new Error(SECRET)) }, 'unavailable'],
      ]) {
        await configure({ person });
        for (const body of bodies) assert.deepEqual(codeOf(await signedIn(body)), [503, code]);
      }
      assert.deepEqual([calls, listed], [[], []]);
      await configure({});
      const lasting = tokenOf(ALICE_GITHUB, { age: 8 * HOURS - 60 });
      assert.equal(
        (await ask({ organization: acme.id, ...RAISE, personToken: lasting })).status,
        200,
      );
    });

    it('Scenario: Given requests that are not as they must be when they come with a sign-in then each is refused before the database is asked', async t => {
      const { signedIn, ask, tokenOf, calls, listed, acme, configure } = await webProject(t);
      const seal = more => ({ ...SEAL, secrets: { apiKey: SECRET }, ...more });
      const list = more => ({ ...LIST, secrets: { apiKey: SECRET }, ...more });
      for (const body of [
        seal({ organization: '../x' }),
        seal({ integration: null }),
        seal({ provider: 'constructor' }),
        seal({ secrets: { token: SECRET } }),
        list({ integration: 'x' }),
        list({ provider: 'jira' }),
        list({ provider: 'toString' }),
        list({ fields: { baseUrl: 5 } }),
        list({ secrets: null }),
        list({ secrets: { apiKey: '' } }),
        list({ secrets: { apiKey: SECRET, token: SECRET } }),
        list({ integration: null, secrets: {} }),
        change('open_web_model', {}),
        change('use_integration', { p_integration: ID, p_purpose: 'test' }),
        change('organization_state', {}),
        change('toString', {}),
        change(['set_role'], {}),
        change('set_role', null),
        change('set_role', { ...RAISE.values, p_actor: 1 }),
        change('set_role', { ...RAISE.values, p_org: acme.id }),
        { action: 'constructor' },
      ]) {
        const answer = await signedIn(body);
        const code = body.action === 'constructor' ? [403, 'forbidden'] : [400, 'invalid'];
        assert.deepEqual(codeOf(answer), code, JSON.stringify(body));
        assert.equal(JSON.stringify(answer).includes(SECRET), false);
      }
      const personToken = tokenOf(ALICE_GITHUB);
      const page = { headers: { origin: PROJECT_URL } };
      const fromPage = await ask({ organization: acme.id, personToken, ...RAISE }, page);
      assert.deepEqual(codeOf(fromPage), [403, 'forbidden']);
      await configure({ key: '' });
      for (const body of [seal(), list({ secrets: {} })])
        assert.deepEqual(codeOf(await signedIn(body)), [503, 'not_configured']);
      await configure({ secretKeys: '', serviceRoleKey: '' });
      assert.deepEqual(codeOf(await signedIn(RAISE)), [503, 'not_configured']);
      assert.deepEqual(
        calls.map(({ path: asked }) => asked),
        ['/rest/v1/rpc/threatlint_svc_organization_state'],
        'only for the saved key',
      );
      assert.deepEqual(listed, []);
    });

    it('Scenario: Given an analyst, a stranger or a suspended organization when anything is asked with their sign-in then the refusal is the database’s, and nothing is sealed or listed', async t => {
      const { signedIn, listed, fake, acme } = await webProject(t);
      const bodies = [
        { ...SEAL, secrets: { apiKey: SECRET } },
        { ...LIST, secrets: { apiKey: SECRET } },
        { ...LIST, secrets: {} },
        change('remove_integration', { p_integration: ID }),
      ];
      for (const [who, code] of [
        [BOB_GITHUB, 'forbidden'],
        [OCTOCAT, 'not_member'],
      ])
        for (const body of bodies)
          assert.deepEqual(codeOf(await signedIn(body, who)), [403, code], body.action);
      fake.suspend(acme);
      for (const body of bodies.slice(0, 3))
        assert.equal(codeOf(await signedIn(body))[1], 'suspended', body.action);
      assert.deepEqual(listed, []);
    });
  });
});

describe('Feature: the models of a key, listed by the credential service for the web app', () => {
  const TYPED = 'marker-key-4d1e';
  const GATEWAY = 'https://models.acme.example/anthropic';
  const NOT_LISTED = {
    status: 422,
    body: {
      code: 'P0001',
      message: 'not_listed: the models could not be listed; check the key, or enter the model ID',
    },
  };
  const claude = data => ({ data, has_more: false });
  const ids = (...names) => ({ data: names.map(id => ({ id })) });
  /** modelsOf() of the service with a network that outside answers: { models(connection, key), sent }. */
  async function listing(outside = () => Response.json(claude([]))) {
    const file = path.join(`${DIRECTORY}-web`, 'model-listing.mjs');
    const { modelsOf } = await import(pathToFileURL(file).href);
    const sent = [];
    const fetchImpl = async (url, { headers, redirect }) => {
      sent.push({ url: String(url), headers: { ...headers }, redirect });
      return outside();
    };
    return { sent, models: (connection, key = TYPED) => modelsOf(fetchImpl, connection, key) };
  }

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
    it(`Scenario: Given a key of ${provider} ${JSON.stringify(fields)}, when its models are listed, then the service asks the same place and answers the same as the Workbench`, async () => {
      const { models, sent } = await listing(() => Response.json(listed));
      const answer = await models({ provider, fields });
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
      assert.deepEqual(answer, expected);
      assert.deepEqual(sent, own);
      assert.equal(JSON.stringify(answer).includes(TYPED), false, 'the key is in the answer');
    });

  it('Scenario: Given an address that is not a public https name, or a key that fits in no header, when the models are listed, then no request goes out', async () => {
    const { models, sent } = await listing();
    for (const baseUrl of [
      ...['http://models.acme.example', 'https://localhost', 'https://localhost.'],
      ...['https://intranet', 'https://10.0.0.1', 'https://0x7f.1', 'https://2130706433'],
      ...['https://[::1]:8443', 'https://[x]', 'https://api.localhost'],
      ...['https://metadata.google.internal', 'https://printer.local.'],
      ...['https://user@models.acme.example', `${GATEWAY}?to=x`, `${GATEWAY}#`],
      // Longer than a saved one can be, and it would take seconds to read.
      `${GATEWAY}${'/'.repeat(8192)}x`,
    ])
      await assert.rejects(
        models({ provider: 'claude', fields: { baseUrl } }),
        NOT_LISTED,
        baseUrl,
      );
    for (const key of ['', 'two words', `${TYPED}\n`])
      await assert.rejects(models({ provider: 'claude', fields: {} }, key), NOT_LISTED);
    await assert.rejects(models({ provider: 'jira', fields: { baseUrl: GATEWAY } }), NOT_LISTED);
    assert.deepEqual(sent, []);
  });

  for (const [what, outside] of [
    ['refuses the key', () => Response.json({ error: `no ${TYPED}` }, { status: 401 })],
    ['cannot be reached', () => Promise.reject(new TypeError(`no route with ${TYPED}`))],
    ['answers with something else', () => new Response(`<p>${TYPED}</p>`)],
    ['answers with no list', () => Response.json({ data: { id: TYPED } })],
    [
      'answers with a name that is no text',
      () => Response.json(claude([{ id: 'claude-a', display_name: { toString: null } }])),
    ],
    ['answers with more than 1 MiB', () => new Response(' '.repeat(1024 * 1024 + 1))],
  ])
    it(`Scenario: Given a model service that ${what}, when its models are listed, then one sentence says so and nothing else is told`, async () => {
      const { models } = await listing(outside);
      await assert.rejects(models({ provider: 'claude', fields: {} }), NOT_LISTED);
    });
});
