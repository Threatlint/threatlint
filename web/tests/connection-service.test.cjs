'use strict';

/**
 * Feature: the connections of an organization without a page (web/lib/organization-data/
 * connection-service.cjs). This file is the plain script: it gives the service a way to ask the
 * project, and calls it. No Express, server or route is loaded. What the app that asks may do is said
 * once, when the service is made, and refused by the service itself.
 *
 * The project is the one in memory of helpers/supabase-orgs-fake.cjs with the real credential service
 * in front of it; nothing reaches the network. What each function answers through the desktop app is
 * in organization-integrations-routes.test.cjs.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { createConnectionService } = require('../lib/organization-data/connection-service.cjs');
const { changeAndRead } = require('../lib/shared-library/change-and-read.cjs');
const { createSupabaseClient } = require('../lib/shared-library/client.cjs');
const { credentialService } = require('./helpers/credential-service.cjs');
const { ALICE_GITHUB, KEY, OCTOCAT, PROJECT_URL } = require('./helpers/supabase-auth-stub.cjs');
const { BOB_GITHUB, startOrganizationsProject } = require('./helpers/supabase-orgs-fake.cjs');

const MARKER = 'marker-secret-7b20';
const JIRA = Object.freeze({
  ...{ provider: 'jira', kind: 'tracker', name: 'Jira', enabled: true, isDefault: true },
  ...{ baseUrl: 'https://acme.atlassian.net', username: 'bot@example.com' },
  ...{ project: 'SEC', issueType: 'Task', token: MARKER },
});
const CLAUDE = Object.freeze({
  ...{ provider: 'claude', kind: 'model', name: 'Anthropic key', enabled: true },
  ...{ model: 'claude-opus-5-6', apiKey: MARKER },
});
const EVERYTHING = Object.freeze({ can: { openSaved: true }, kinds: null });
const MODELS_ONLY = Object.freeze({ can: {}, kinds: ['model'] });

/**
 * Acme, with Alice and the octocat as administrators. serviceFor(person, options) is the service for
 * one of them; asked are the connections whose models were asked for, opened the requests to open a
 * secret, and listed what the credential service is asked to list the models of.
 */
async function acmeProject(t) {
  const project = await startOrganizationsProject(t);
  const { fetchImpl } = project.stub;
  const acme = project.organization({ name: 'Acme' });
  for (const person of [ALICE_GITHUB, OCTOCAT]) project.member(acme, person, 'administrator');
  const handle = await credentialService(fetchImpl);
  const client = createSupabaseClient({
    ...{ url: PROJECT_URL, key: KEY },
    fetchImpl: (url, init) =>
      new URL(url).pathname.startsWith('/functions/')
        ? handle(new Request(url, init))
        : fetchImpl(url, init),
  });
  const asked = [];
  const opened = [];
  const listed = [];

  async function serviceFor(person, options) {
    const token = await project.signIn(person);
    const organization = { id: acme.id, name: 'Acme', role: 'administrator' };
    const ask = body =>
      client.invoke('threatlint-credentials', { ...body, organization: acme.id }, { token });
    const place = {
      ...{ org: acme.id, name: 'Acme', role: 'administrator', reader: String(person.githubId) },
      call: (name, args) =>
        client.rpc(`threatlint_${name}`, { p_org: acme.id, ...args }, { token }),
      change: ({ send, read, shown }) =>
        changeAndRead({ make: send, read, shown, sayFailed: () => {} }),
      credentials: {
        ready: async () => true,
        seal: async request => (await ask({ action: 'seal', ...request })).secrets,
        open(request) {
          opened.push(request);
          return ask({ action: 'open', ...request });
        },
        async models(request) {
          listed.push(request);
          return { models: [], manual: true };
        },
      },
    };
    return createConnectionService({
      access: {
        open: async () => organization,
        run: async (_org, _step, work) => work(place),
        settle: async () => {},
        close() {},
      },
      async listModels(connection) {
        asked.push(connection);
        return { models: [], manual: true };
      },
      ...options,
    });
  }
  return { project, acme, serviceFor, asked, opened, listed };
}

describe('Feature: a script uses the connections of an organization', () => {
  it('Scenario: Given a way to ask the project and everything allowed, when a script saves a model service, chooses it, allows it on the web, uses it and removes it, then each step answers as for a page, and no server or route was loaded', async t => {
    const { acme, serviceFor, asked } = await acmeProject(t);
    const service = await serviceFor(ALICE_GITHUB, EVERYTHING);
    const { id: org } = await service.open();
    assert.equal(org, acme.id);
    await service.save(org, JIRA);
    const saved = await service.save(org, { ...CLAUDE, useForOrganization: true });
    assert.deepEqual(saved.connections.map(({ provider }) => provider).toSorted(), [
      'claude',
      'jira',
    ]);
    assert.equal(JSON.stringify(saved).includes(MARKER), false);
    assert.deepEqual(['can' in saved.organization, 'kinds' in saved.organization], [false, false]);
    const { id: choice, integration: id } = saved.organizationModel;
    const allowed = await service.allowWebModel(org, { allowed: true, from: choice });
    assert.equal(allowed.webModel.allowed, true);
    assert.deepEqual(await service.webModel(org), allowed.webModel);
    assert.deepEqual(await service.organizationModel(org), {
      choosesModel: true,
      organizationModel: saved.organizationModel,
    });
    assert.equal((await service.use(org, id, 'review')).apiKey, MARKER);
    await service.listModels(org, { id, provider: 'claude' });
    assert.deepEqual(asked, [{ provider: 'claude', apiKey: MARKER }]);
    assert.equal((await service.setDefault(org, id)).connections.length, 2);
    const left = await service.remove(org, id);
    assert.deepEqual([left.connections.length, left.organizationModel], [1, null]);
    // The choice ended with its connection, in the same change.
    assert.deepEqual(
      (await service.history(org, id)).entries.slice(0, 2).map(entry => entry.text),
      ['Its model is no longer the organization model', 'Removed'],
    );
    assert.deepEqual(await service.list(org), left.connections);
    await service.settle();
    service.close();
    const loaded = Object.keys(require.cache).map(file => file.replaceAll('\\', '/'));
    assert.deepEqual(
      loaded.filter(file =>
        /\/node_modules\/(?:express|ws)\/|\/web\/(?:server\.js|lib\/routes\/)/.test(file),
      ),
      [],
    );
  });
});

describe('Feature: an app that may do less', () => {
  /** What Alice saved with everything allowed, and Bob received before he was removed. */
  async function limited(t, options) {
    const here = await acmeProject(t);
    const { project, acme } = here;
    const org = acme.id;
    const alice = await here.serviceFor(ALICE_GITHUB, EVERYTHING);
    await alice.save(org, JIRA);
    const { connections } = await alice.save(org, CLAUDE);
    const idOf = name => connections.find(({ provider }) => provider === name).id;
    project.member(acme, BOB_GITHUB, 'analyst');
    for (const { id } of connections) {
      const args = { p_org: org, p_integration: id, p_purpose: 'review' };
      project.call(BOB_GITHUB, 'threatlint_use_integration', args);
    }
    project.end(acme, BOB_GITHUB, 'removed');
    const service = await here.serviceFor(OCTOCAT, options);
    return { ...here, org, service, jira: idOf('jira'), claude: idOf('claude') };
  }

  it('Scenario: Given model services only, when the connections are read, then nothing of another kind is told, and the answer says what is limited', async t => {
    const { org, service, claude } = await limited(t, MODELS_ONLY);
    const { organization, connections, providers } = await service.read(org);
    assert.deepEqual([organization.can, organization.kinds], [{ openSaved: false }, ['model']]);
    assert.deepEqual([...new Set(providers.map(({ kind }) => kind))], ['model']);
    const ids = rows => rows.map(({ id }) => id);
    assert.deepEqual(
      [
        connections,
        organization.moved,
        organization.received[0].secrets,
        await service.list(org),
      ].map(ids),
      [[claude], [claude], [claude], [claude]],
    );
  });

  it('Scenario: Given model services only, when a tracker is named or sent, then it is refused as one that is not there, and stays as it was', async t => {
    const { org, service, project, jira } = await limited(t, MODELS_ONLY);
    const before = structuredClone(project.integrations.get(jira));
    for (const step of [
      () => service.remove(org, jira),
      () => service.setDefault(org, jira),
      () => service.history(org, jira),
      () => service.chooseModel(org, { integration: jira }),
      () => service.save(org, { ...CLAUDE, id: jira, revision: 1 }),
    ])
      await assert.rejects(step, { status: 404, code: 'not_found' });
    await assert.rejects(service.save(org, JIRA), {
      status: 400,
      message: 'Choose a supported connection type and provider',
    });
    assert.deepEqual(project.integrations.get(jira), before);
  });

  it('Scenario: Given an app that may not open a secret, when it does, then the service refuses before it asks, and the credential service lists the models of a typed key and of a saved one, for the address it was saved for', async t => {
    const { org, service, claude, opened, listed } = await limited(t, {
      ...MODELS_ONLY,
      listModels: undefined,
    });
    await assert.rejects(service.use(org, claude, 'review'), {
      ...{ status: 403, code: 'not_available' },
      message: 'This app cannot open a saved secret of an organization.',
    });
    const form = { id: claude, provider: 'claude' };
    await assert.rejects(service.listModels(org, { ...form, baseUrl: 'https://other.example' }), {
      status: 400,
    });
    assert.deepEqual([opened, listed], [[], []]);
    await service.listModels(org, { provider: 'claude', apiKey: MARKER });
    const answer = await service.listModels(org, form);
    assert.deepEqual(answer, { models: [], manual: true });
    const of = { provider: 'claude', fields: {} };
    assert.deepEqual(listed, [
      { ...of, integration: null, secrets: { apiKey: MARKER } },
      { ...of, integration: claude, secrets: {} },
    ]);
    assert.deepEqual(opened, []);
  });

  it('Scenario: Given an app that states nothing, when it reads or changes, then there is no connection for it', async t => {
    const { org, service, claude } = await limited(t, {});
    const { organization, connections, providers } = await service.read(org);
    assert.deepEqual(
      [connections, providers, organization.moved, organization.received],
      [[], [], [], []],
    );
    await assert.rejects(service.remove(org, claude), { status: 404 });
    await assert.rejects(service.use(org, claude, 'review'), { status: 403 });
  });
});
