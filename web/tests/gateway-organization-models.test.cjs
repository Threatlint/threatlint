'use strict';

/**
 * Feature: the model of an organization of the team library's Supabase project in the web app
 * (lib/gateway/organization-models.cjs): what a worker is answered, who gets the key, how an administrator
 * ends it, and what a page reads of it. The gateway is the real one over the project of
 * helpers/web-organizations.cjs, with the real services; the workers there ask as a review does, over the
 * real routes (lib/routes/organization-model.cjs). Nothing reaches the network. The key may be in the answer
 * to the worker that asked and nowhere else: every page answer and log line is searched for it.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { once } = require('node:events');
const express = require('express');
const { createOrganizationModels } = require('../lib/gateway/organization-models.cjs');
const { createOrganizationPlaces } = require('../lib/gateway/organization-place.cjs');
const { credentialService } = require('./helpers/credential-service.cjs');
const { ALICE_GITHUB, OCTOCAT, PROJECT_URL } = require('./helpers/supabase-auth-stub.cjs');
const { callName, BOB_GITHUB, CAROL_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const { until } = require('./helpers/organization-library.cjs');
const { startWebGateway } = require('./helpers/web-organizations.cjs');

const STEP = '/api/shared-library/organizations';
const STOP = `${STEP}/web-model/stop`;
const MODEL = '/api/organization-model';
const TICKET = callName('threatlint_web_model_ticket');
const keyOf = name => `marker-key-of-${name}`;

/**
 * Acme and Beta, both of Alice, each with a model of its own that she allowed on the web, unless allowed is
 * false. Bob is an analyst of Acme. in(person, organization) is that person in a new browser, with their
 * worker: { browser, id, model }.
 */
async function allowedModels(t, { allowed = true } = {}) {
  const context = await startWebGateway(t);
  const { project, stub, signIn, workers } = context;
  const seal = await credentialService(stub.fetchImpl);
  const alice = async (name, args) => {
    const { status, body } = await project.call(ALICE_GITHUB, `threatlint_${name}`, args);
    assert.equal(status, 200, JSON.stringify(body));
    return body;
  };

  async function withModel(name) {
    const organization = project.organization({ name });
    const connection = {
      ...{ provider: 'claude', name: `${name} key`, enabled: true, isDefault: false },
      fields: { model: `claude-of-${name.toLowerCase()}` },
    };
    const id = crypto.randomUUID();
    const sealed = await seal(
      new Request(`${PROJECT_URL}/functions/v1/threatlint-credentials`, {
        method: 'POST',
        headers: {
          apikey: stub.key,
          Authorization: `Bearer ${await project.signIn(ALICE_GITHUB)}`,
        },
        body: JSON.stringify({
          ...{ action: 'seal', organization: organization.id, integration: id },
          ...{ provider: 'claude', fields: connection.fields, secrets: { apiKey: keyOf(name) } },
        }),
      }),
    );
    assert.equal(sealed.status, 200);
    const { secrets } = await sealed.json();
    const place = { p_org: organization.id };
    await alice('save_integration', {
      ...{
        ...place,
        p_integration: id,
        p_revision: 0,
        p_connection: connection,
        p_secrets: secrets,
      },
    });
    const choice = await alice('set_organization_model', {
      ...{ ...place, p_integration: id, p_from: null },
    });
    const allow = p_choice => alice('set_web_model', { ...place, p_choice });
    if (allowed) await allow(choice.model.id);
    return { ...organization, integration: id, choice: choice.model.id, allow };
  }
  const [acme, beta] = [await withModel('Acme'), await withModel('Beta')];
  project.member(acme, BOB_GITHUB, 'analyst');

  async function enter(person, organization) {
    const browser = await signIn(person);
    if (organization) {
      const opened = await browser.post(`${STEP}/open`, { organization: organization.id });
      assert.equal(opened.status, 200, JSON.stringify(opened.body));
    }
    const { id } = (await browser.get('/auth/session')).body.user;
    await browser.get('/api/agents');
    assert.ok(workers.running.has(id));
    return { browser, id, model: workers.modelOf(id) };
  }
  t.after(() => {
    for (const name of ['Acme', 'Beta'])
      assert.equal(context.logs.join('\n').includes(keyOf(name)), false, 'the key was logged');
  });
  return { ...context, acme, beta, in: enter };
}
/** The functions of migration 0011 are missing, as PostgreSQL says it. */
function without0011({ stub }) {
  for (const name of ['web_model', 'web_model_ticket', 'end_web_model'])
    stub.failures[callName(`threatlint_${name}`)] = () => ({
      ...{ status: 404, body: { code: '42883', message: 'function does not exist' } },
    });
}
/** The status, code and text of the refusal that work ends with. */
async function refused(work) {
  const error = await work.then(
    () => assert.fail('it was not refused'),
    cause => cause,
  );
  assert.equal(/marker-key/.test(`${error.message} ${error.stack}`), false);
  return [error.status, error.code, error.message];
}

describe('Feature: a worker asks for the organization model', () => {
  it('Scenario: Given an allowed model, when a review and a conversation ask for it, then each gets the key with a ticket of its own, and no other worker is told', async t => {
    const here = await allowedModels(t);
    const { acme, beta, workers, opened } = here;
    const bob = await here.in(BOB_GITHUB, acme);
    const alice = await here.in(ALICE_GITHUB, beta);
    assert.deepEqual(await bob.model.chosen(), { provider: 'claude', model: 'claude-of-acme' });
    assert.equal(opened.length, 0, 'the model alone needs no key');
    for (const purpose of ['review', 'chat']) {
      const settings = await bob.model.settings({ purpose });
      assert.deepEqual(
        [settings.provider, settings.key, settings.model, settings.pinned],
        ['claude', keyOf('Acme'), 'claude-of-acme', false],
      );
    }
    assert.deepEqual(
      opened.map(({ ticket, ...rest }) => [/^[0-9a-f]{64}$/.test(ticket), rest]),
      ['review', 'chat'].map(purpose => [true, { action: 'open', purpose }]),
    );
    assert.equal(new Set(opened.map(({ ticket }) => ticket)).size, 2);
    // Another organization, open at the same time: its own key, and only there.
    assert.equal((await alice.model.settings()).key, keyOf('Beta'));
    const [toBob, toAlice] = [bob.id, alice.id].map(id => JSON.stringify(workers.asked.get(id)));
    assert.equal(toBob.includes(keyOf('Beta')) || toAlice.includes(keyOf('Acme')), false);
  });

  it('Scenario: Given many questions at once, when they are asked, then every one is answered', async t => {
    const here = await allowedModels(t);
    const bob = await here.in(BOB_GITHUB, here.acme);
    const answers = await Promise.all(Array.from({ length: 12 }, () => bob.model.settings()));
    assert.deepEqual([...new Set(answers.map(({ key }) => key))], [keyOf('Acme')]);
  });

  for (const [what, prepare, status, code, text] of [
    [
      'the permission ended',
      ({ acme }) => acme.allow(null),
      ...[403, 'web_model_not_allowed'],
      /^Acme does not allow its model on the web yet\. Ask an administrator, or set up your own/,
    ],
    [
      'another model is chosen',
      async ({ project, acme }) => {
        const args = { p_org: acme.id, p_integration: null, p_from: acme.choice };
        await project.call(ALICE_GITHUB, 'threatlint_set_organization_model', args);
      },
      ...[
        412,
        'no_organization_model',
        /Acme has no model yet.*Threatlint desktop app, in Settings/,
      ],
    ],
    [
      'the person is a viewer by now',
      ({ project, acme }) => project.member(acme, BOB_GITHUB, 'viewer'),
      ...[403, 'viewer', /^You are a viewer in Acme/],
    ],
    [
      'nobody has confirmed the person',
      ({ project }) => project.confirmedRoles.splice(0),
      ...[403, 'not_confirmed', /has to be confirmed first\. Another administrator of Acme/],
    ],
    [
      'the organization is suspended',
      ({ project, acme }) => project.suspend(acme, true),
      ...[409, 'suspended', /^Acme is suspended/],
    ],
    [
      'the person was removed',
      ({ project, acme }) => project.end(acme, BOB_GITHUB),
      ...[403, 'not_member', /no longer have access to Acme/],
    ],
    [
      'GitHub does not confirm the membership',
      ({ stub }) =>
        (stub.failures[callName('threatlint_access')] = () => ({
          ...{ status: 200, body: { access: 'paused' } },
        })),
      ...[409, 'paused', /GitHub could not confirm/],
    ],
    [
      'the project does not answer',
      ({ stub }) => (stub.failures[TICKET] = () => ({ status: 503, body: {} })),
      ...[503, 'library_unavailable', /could not be reached/],
    ],
    [
      'the project is without migration 0011',
      without0011,
      ...[409, 'library_outdated', /^Acme cannot allow its model on the web yet/],
    ],
  ])
    it(`Scenario: Given a worker that got the key before, when ${what}, then the next question is refused with the reason, and no key is opened`, async t => {
      const here = await allowedModels(t);
      const { model } = await here.in(BOB_GITHUB, here.acme);
      assert.equal((await model.settings()).key, keyOf('Acme'));
      here.opened.length = 0;
      await prepare(here);
      const [gotStatus, gotCode, said] = await refused(model.settings());
      assert.deepEqual([gotStatus, gotCode], [status, code], said);
      assert.match(said, text);
      assert.equal(here.opened.length, 0);
      if (what !== 'the project does not answer' && what !== 'nobody has confirmed the person')
        assert.equal((await refused(model.chosen()))[1], code);
    });

  it('Scenario: Given a personal workspace, when its worker asks, then there is no organization, and the project is not asked', async t => {
    const here = await allowedModels(t);
    const { model } = await here.in(ALICE_GITHUB, null);
    const before = here.stub.calls.length;
    for (const ask of [() => model.chosen(), () => model.settings()])
      assert.deepEqual((await refused(ask())).slice(0, 2), [409, 'no_organization']);
    assert.equal(here.stub.calls.length, before);
  });

  it('Scenario: Given a question that names another person, organization or connection, or has another form, when the gateway fetches it, then only its purpose counts', async t => {
    const here = await allowedModels(t);
    const { id } = await here.in(BOB_GITHUB, here.acme);
    const { questions } = here.workers.running.get(id);
    const forged = {
      ...{ organization: here.beta.id, githubId: ALICE_GITHUB.githubId, user: 'alice' },
      integration: here.beta.integration,
    };
    const { next } = questions;
    // What a worker that somebody took over could send.
    const settings = await questions.ask(
      { kind: 'settings', purpose: 'review' },
      (questions.next = signal => next(signal).then(asked => asked && { ...asked, ...forged })),
    );
    assert.equal(settings.key, keyOf('Acme'));
  });

  it('Scenario: Given questions that nothing can be made of, when the gateway fetches them, then it goes on and answers the next one', async t => {
    // JSON that cannot be compared with a pattern: it says itself how it becomes a text, and cannot.
    const noText = { toString: 1, valueOf: 1 };
    const id = crypto.randomUUID();
    const questions = [
      ...[null, 5, { question: noText }, { question: { id: noText, kind: 'chosen' } }],
      { question: { id, kind: noText, purpose: noText } },
      { question: { id, kind: 'chosen', purpose: 'review' } },
    ];
    const [answers, app] = [[], express()];
    app.use(express.json());
    app.get('/internal/organization-model/question', (_req, res) =>
      res.json(questions.shift() ?? { question: null }),
    );
    const places = createOrganizationPlaces({ link: {}, membership: {} });
    const models = createOrganizationModels({ link: {}, places, timings: { restMs: 1 } });
    app.post('/internal/organization-model/answer', (req, res) => {
      answers.push(req.body);
      res.json({});
      models.close();
    });
    const server = app.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => {
      models.close();
      server.closeAllConnections();
      return new Promise(resolve => server.close(resolve));
    });
    const { port } = server.address();
    const worker = { port, workerPort: port, token: 'worker', alive: () => true };
    await models.serve({ id: 'one' }, worker);
    assert.deepEqual(
      answers.map(answer => [answer.id, answer.refusal.code]),
      [[id, 'no_organization']],
    );
  });

  it('Scenario: Given a ticket under way, when the worker is stopped, then the key is not sent any more', async t => {
    const here = await allowedModels(t);
    const { id, model } = await here.in(BOB_GITHUB, here.acme);
    const held = here.stub.hold(TICKET);
    const asked = refused(model.settings());
    await until(() => here.callsOf(TICKET).length > 0, 'the ticket');
    await here.workers.stopProfile(id);
    assert.equal((await asked)[0], 503);
    held.release();
    await until(() => here.opened.length > 0, 'the service');
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.equal(here.workers.asked.get(id), undefined);
  });
});

describe('Feature: a page reads and ends the organization model on the web', () => {
  it('Scenario: Given each role, when the status is read, then the gateway answers it with whether it is allowed, and who can end it; it holds no key', async t => {
    const here = await allowedModels(t);
    here.project.member(here.acme, CAROL_GITHUB, 'viewer');
    for (const [person, canStop] of [
      [ALICE_GITHUB, true],
      [BOB_GITHUB, false],
      [CAROL_GITHUB, false],
    ]) {
      const { browser } = await here.in(person, here.acme);
      const { status, body } = await browser.get(MODEL);
      assert.equal(status, 200, JSON.stringify(body));
      // All that the card of Settings > General reads (public/model-settings.js).
      assert.deepEqual(body, {
        organization: { id: here.acme.id, name: 'Acme', canChange: canStop },
        supported: true,
        model: {
          ...{ integration: here.acme.integration, name: 'Acme key', provider: 'claude' },
          ...{ service: 'Anthropic', model: 'claude-of-acme' },
          ...{ effort: '', destination: 'Anthropic' },
        },
        problem: null,
        web: { allowed: true, canStop },
      });
      assert.equal(JSON.stringify(body).includes('marker-key'), false);
    }
    without0011(here);
    const { browser } = await here.in(BOB_GITHUB, here.acme);
    assert.equal((await browser.get(MODEL)).body.web, null);
  });

  it('Scenario: Given no open organization, when the status is read, then the worker answers it', async t => {
    const here = await allowedModels(t);
    const { browser, id } = await here.in(OCTOCAT, null);
    assert.deepEqual((await browser.get(MODEL)).body, { worker: id, path: MODEL });
  });

  for (const suspended of [false, true])
    it(`Scenario: Given ${suspended ? 'a suspended' : 'an'} organization, when its administrator ends the use, then the answer says so, the next question gets no key, and it says who ended it`, async t => {
      const here = await allowedModels(t);
      const { project, acme } = here;
      const [alice, bob] = [await here.in(ALICE_GITHUB, acme), await here.in(BOB_GITHUB, acme)];
      if (suspended) project.suspend(acme, true);
      const { status, body } = await alice.browser.post(STOP, { organization: acme.id });
      assert.equal(status, 200, JSON.stringify(body));
      assert.deepEqual(body.web, { allowed: false, canStop: true });
      assert.equal(body.model.model, 'claude-of-acme');
      if (suspended) project.suspend(acme, false);
      assert.equal((await refused(bob.model.settings()))[1], 'web_model_not_allowed');
      const ended = project.events.find(({ kind }) => kind === 'web_model_ended');
      assert.equal(String(ended.actor), ALICE_GITHUB.githubId);
    });

  it('Scenario: Given an analyst, another organization than the open one, none, or no session, when the end is asked for, then it is refused and the model stays allowed', async t => {
    const here = await allowedModels(t);
    const { acme, beta, call } = here;
    const [alice, bob] = [await here.in(ALICE_GITHUB, acme), await here.in(BOB_GITHUB, acme)];
    const personal = await here.in(ALICE_GITHUB, null);
    for (const [browser, organization, status, code] of [
      [bob.browser, acme.id, 403, 'forbidden'],
      [alice.browser, beta.id, 409, 'organization_changed'],
      [alice.browser, undefined, 409, 'organization_changed'],
      [personal.browser, acme.id, 409, 'organization_changed'],
    ]) {
      const { status: got, body } = await browser.post(STOP, { organization });
      assert.deepEqual([got, body.code], [status, code], JSON.stringify(body));
    }
    assert.equal((await call(STOP, { json: { organization: acme.id } })).status, 401);
    assert.equal((await alice.browser.get(MODEL)).body.web.allowed, true);
  });

  it('Scenario: Given an administrator in the web app, when they try to allow the model without the confirmation page, then nothing does it, and nothing at the project changes', async t => {
    const here = await allowedModels(t, { allowed: false });
    const { project, acme } = here;
    const { browser, id } = await here.in(ALICE_GITHUB, acme);
    for (const [route, body, status] of [
      [`${STEP}/web-model`, { organization: acme.id, allowed: true, from: acme.choice }, 404],
      [
        `/api/shared-library/connections/web-model?organization=${acme.id}`,
        ...[{ allowed: true, from: acme.choice }, 409],
      ],
    ])
      assert.equal((await browser.post(route, body)).status, status, route);
    assert.equal(
      project.events.some(({ kind }) => /web_model/.test(kind)),
      false,
    );
    assert.equal((await refused(here.workers.modelOf(id).settings()))[1], 'web_model_not_allowed');
  });
});
