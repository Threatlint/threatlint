'use strict';

/**
 * Feature: an administrator changes their organization, the whole way and in both apps: a route of the
 * desktop app or of the web app, the shared modules, the Edge Functions' own code in Node, and the real
 * migrations on PostgreSQL. Each scenario runs once in each app with the same requests, and expects the same,
 * but for the app that the project says it came from. The Workbench, the web gateway with the sign-ins it
 * keeps, its database link and the check of these sign-ins are the real ones. Supabase's Auth and PostgREST
 * are helpers/supabase-pg.cjs's; GitHub, the model service, Auth0 and the workers are fakes.
 *
 * Alice made Acme and administers it. What is refused, and to whom, is in
 * gateway-organization-connections.test.cjs and shared-library-org-web-changes-rls.test.cjs.
 *
 * Skipped unless THREATLINT_TEST_DATABASE_URL names a disposable loopback server.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const { describe, it } = require('node:test');
const { pathToFileURL } = require('node:url');
const {
  DIRECTORY,
  credentialService,
  webCredentialService,
} = require('./helpers/credential-service.cjs');
const { contents } = require('./helpers/organization-access.cjs');
const { browse, ALICE_GITHUB, OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { BOB_GITHUB, CAROL_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const { startGithubAccess } = require('./helpers/supabase-orgs-github-fake.cjs');
const { supabaseProject, gatewayPools, SKIP } = require('./helpers/supabase-pg.cjs');
const { searchAt, startWebGateway } = require('./helpers/web-organizations.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { organizationFailure } = require('../lib/shared-library/organizations.cjs');
const { createProjectLink } = require('../lib/web-organizations/project-link.cjs');

const SHARED = '/api/shared-library';
const ADDRESS = 'https://models.example.com/acme';
const NEXT_ADDRESS = 'https://models.example.org';
const MODEL = 'claude-opus-5-6';
const [KEY, NEW_KEY] = ['marker-key-one', 'marker-key-two'];
const FORM = Object.freeze({
  ...{ provider: 'claude', kind: 'model', name: 'Everyday', enabled: true, isDefault: false },
  ...{ baseUrl: ADDRESS, model: MODEL },
});
const CORP = 'acme-corp';

/** The project with Acme and the services in front of it. */
async function acmeProject(t) {
  const people = [ALICE_GITHUB, BOB_GITHUB, CAROL_GITHUB, OCTOCAT];
  const project = await supabaseProject(t, {
    ...{ migrations: ['0001', '0002', '0003', '0004'], people },
  });
  const { db } = project;
  const access = await startGithubAccess({ stub: project });
  const corp = access.github.organization({ login: CORP });
  access.github.member(corp, ALICE_GITHUB, { role: 'admin' });
  access.github.member(corp, OCTOCAT);
  /** What the model service was asked: [address, key]. */
  const listed = [];
  const modelService = async (url, init) => {
    listed.push([String(url).split('/v1/')[0], new Headers(init.headers).get('x-api-key')]);
    return Response.json({ data: [{ id: MODEL, display_name: 'Claude Opus' }] });
  };
  const services = {
    'threatlint-credentials': await credentialService(project.fetchImpl),
    'threatlint-credentials-web': await webCredentialService(project.fetchImpl),
  };
  const fetchImpl = async (url, init) => {
    const service = services[new URL(url).pathname.split('/functions/v1/')[1]];
    return service ? service(new Request(url, init)) : access.fetchImpl(url, init);
  };
  /** What a computer of the person asks the project itself. */
  const desk = async (person, route, body = {}) => {
    const headers = {
      ...{ apikey: project.key, Authorization: `Bearer ${await project.signIn(person)}` },
      'Content-Type': 'application/json',
    };
    const url = `${project.url}${route}`;
    const answer = await fetchImpl(url, { method: 'POST', headers, body: JSON.stringify(body) });
    const said = await answer.json();
    assert.equal(answer.status, 200, `${route}: ${JSON.stringify(said)}`);
    return said;
  };
  const rpc = (person, name, args) => desk(person, `/rest/v1/rpc/threatlint_${name}`, args);
  for (const person of people) await rpc(person, 'sync_me');
  const acme = await rpc(ALICE_GITHUB, 'create_organization', {
    ...{ p_name: 'Acme', p_request: crypto.randomUUID() },
  });

  const createPool = gatewayPools(db);
  const config = { url: project.url, key: project.key, database: {} };
  const link = createProjectLink({ config, fetchImpl, createPool, log: assert.fail });
  db.beforeDrop.push(() => link.close());
  const open = { action: 'open', organization: acme.id, purpose: 'review' };
  return {
    ...{ project, db, access, acme, listed, modelService, fetchImpl, createPool, desk, rpc },
    // The database is dropped before the test's own hooks run.
    inside: { after: work => db.beforeDrop.push(work), mock: t.mock },
    keyOnComputer: async integration =>
      (await desk(ALICE_GITHUB, '/functions/v1/threatlint-credentials', { ...open, integration }))
        .secrets.apiKey,
    /** The key that a review on the web gets, or the code of what it is told. */
    keyOnWeb: () =>
      link
        .forPerson(ALICE_GITHUB.githubId)
        .invoke('threatlint-credentials', open)
        .then(
          ({ secrets }) => secrets.apiKey,
          error => organizationFailure(error, { name: 'Acme' }).code,
        ),
  };
}

/** Each app with Alice signed in: ask(method, route, body, headers) -> { status, body }. */
const APPS = Object.freeze({
  'the desktop app': async ({ inside, project, fetchImpl, modelService }) => {
    inside.mock.method(console, 'error', () => {});
    const timings = { debounceMs: 3_600_000, intervalMs: 3_600_000 };
    const harness = await startWorkbench(inside, {
      env: { ...project.env, THREATLINT_PROFILE_WORKER: undefined },
      integrations: {
        ...{ fetchImpl: modelService, sharedLibrary: { fetchImpl, timings } },
        githubLookup: { fetchImpl: searchAt({}) },
      },
    });
    const { signIn } = (await harness.api(`${SHARED}/sign-in`, {})).body;
    await browse(project, signIn.link, { user: ALICE_GITHUB });
    await harness.api(`${SHARED}/sign-in/confirm`, { accept: true });
    return { ask: harness.request, connections: '/api/management/connections', isWeb: false };
  },
  'the web app': async ({ inside, project, access, createPool, modelService }) => {
    const gateway = await startWebGateway(inside, {
      ...{ project: { stub: { ...project }, createPool }, access },
    });
    const { credentials, provider, tokenOf } = gateway;
    const load = file => import(pathToFileURL(path.join(DIRECTORY, '..', file)).href);
    const { createPersonCheck } = await load('threatlint-github-web/person-token.mjs');
    const { MAX_SIGN_IN_SECONDS } = await load('threatlint-credentials-web/service.mjs');
    const { audience, clientId } = provider.configuration;
    credentials.models = modelService;
    credentials.handle = await webCredentialService(
      (url, init) =>
        (String(url).startsWith(project.url) ? project.fetchImpl : modelService)(url, init),
      {
        person: createPersonCheck({
          ...{ issuer: provider.issuer, audience, clientId, fetchImpl: provider.fetch },
          maxAgeSeconds: MAX_SIGN_IN_SECONDS,
        }),
      },
    );
    const browser = await gateway.signIn(ALICE_GITHUB);
    return {
      ask: (method, route, json, headers) => browser.get(route, { method, json, headers }),
      ...{ connections: `${SHARED}/connections`, isWeb: true },
      // Connecting a GitHub organization wants a sign-in of the last minutes (its own dialog asks for it).
      signedInNow: () => ({ Authorization: `Bearer ${tokenOf(ALICE_GITHUB)}` }),
    };
  },
});

for (const [name, startApp] of Object.entries(APPS)) {
  /** The app over the project, with Acme open there. */
  async function start(t) {
    const here = await acmeProject(t);
    const { ask, connections, ...app } = await startApp(here);
    const organization = here.acme.id;
    const send = async (...request) => {
      const { status, body } = await ask(...request);
      assert.equal(status, 200, `${request[1]}: ${JSON.stringify(body)}`);
      return body;
    };
    await send('POST', `${SHARED}/organizations/open`, { organization });
    return {
      ...{ ...here, ...app },
      connection: (method, route, body) =>
        send(method, `${connections}${route}?organization=${organization}`, body),
      people: (step, body, headers) =>
        send('POST', `${SHARED}/${step}`, { organization, ...body }, headers),
    };
  }

  describe(`Feature: an administrator changes an organization in ${name}`, { skip: SKIP }, () => {
    it('Scenario: Given a model service, when it is added, chosen, allowed on the web, given another address and key, replaced by another one and removed, then each is done, its key opens where it may, and the history says so', async t => {
      const here = await start(t);
      const { connection, listed, keyOnComputer, keyOnWeb, isWeb, db } = here;
      const typed = { ...FORM, apiKey: KEY };
      const offered = { models: [{ id: MODEL, name: 'Claude Opus' }], manual: false };
      assert.deepEqual(await connection('POST', '/models', typed), offered);
      const added = await connection('POST', '/connect', {
        ...{ ...typed, useForOrganization: true, organizationModelFrom: null },
      });
      const [{ id, revision, baseUrl, hasApiKey }] = added.connections;
      assert.deepEqual([baseUrl, hasApiKey, added.webModel.allowed], [ADDRESS, true, false]);
      assert.equal(added.organizationModel.integration, id);
      assert.deepEqual([await keyOnComputer(id), await keyOnWeb()], [KEY, 'web_model_not_allowed']);

      const from = added.organizationModel.id;
      const allowed = await connection('POST', '/web-model', { allowed: true, from });
      assert.deepEqual([allowed.webModel.allowed, await keyOnWeb()], [true, KEY]);
      assert.deepEqual(await connection('POST', '/models', { ...FORM, id }), offered);
      const moved = { ...FORM, id, revision, baseUrl: NEXT_ADDRESS, apiKey: NEW_KEY };
      const [after] = (await connection('POST', '/connect', moved)).connections;
      assert.deepEqual([after.baseUrl, after.revision], [NEXT_ADDRESS, 2]);
      assert.deepEqual([await keyOnComputer(id), await keyOnWeb()], [NEW_KEY, NEW_KEY]);
      assert.deepEqual(listed, [
        [ADDRESS, KEY],
        [ADDRESS, KEY],
      ]);

      const two = await connection('POST', '/connect', { ...typed, name: 'Next' });
      const next = two.connections.find(each => each.name === 'Next');
      const preferred = await connection('POST', `/${next.id}/default`, {});
      assert.deepEqual(
        preferred.connections.filter(each => each.isDefault).map(each => each.id),
        [next.id],
      );
      const choose = (integration, before) =>
        connection('POST', '/organization-model', { integration, from: before });
      assert.equal((await choose(null, from)).organizationModel, null);
      const chosen = await choose(next.id, null);
      assert.deepEqual(
        [chosen.organizationModel.integration, chosen.webModel.allowed, await keyOnWeb()],
        [next.id, false, 'web_model_not_allowed'],
      );
      const again = { allowed: true, from: chosen.organizationModel.id };
      assert.equal((await connection('POST', '/web-model', again)).webModel.allowed, true);
      const ended = await connection('POST', '/web-model', { allowed: false });
      assert.equal(ended.webModel.allowed, false);

      const last = await connection('DELETE', `/${id}`);
      assert.deepEqual(
        last.connections.map(each => each.id),
        [next.id],
      );
      // The choice ends with its connection, and the history has both in the order of the change.
      await connection('DELETE', `/${next.id}`);
      const { entries: ofNext } = await connection('GET', `/${next.id}/history`);
      assert.deepEqual(
        ofNext.slice(0, 2).map(entry => entry.text),
        ['Its model is no longer the organization model', 'Removed'],
      );
      const by = ALICE_GITHUB.login;
      const [{ at: _at, ...removed }] = last.removed;
      assert.deepEqual(removed, { id, name: 'Everyday', by, onWeb: isWeb });
      const { entries } = await connection('GET', `/${id}/history`);
      assert.deepEqual(
        entries.map(entry => entry.text),
        [
          'Removed',
          'API key removed with the connection',
          'Its model is no longer the organization model',
          'API key replaced',
          'Changed',
          'Its model was allowed in the web app',
          'Its model became the organization model',
          'API key saved',
          'Added',
        ],
      );
      assert.ok(entries.every(entry => entry.by === by && entry.onWeb === isWeb));
      const kept = JSON.stringify([await contents(db), here.project.calls]);
      for (const key of [KEY, NEW_KEY]) assert.equal(kept.includes(key), false);
    });

    it('Scenario: Given people of each kind, when they are added, invited, raised, confirmed, or come through a connected GitHub organization, then all of them may open the saved keys, by whose word is told', async t => {
      const { people, desk, rpc, acme, isWeb, signedInNow } = await start(t);
      const { login, githubId } = BOB_GITHUB;
      const role = 'analyst';
      assert.equal((await people('members/find', { login })).result, 'found');
      await people('members/add', { login, githubId, role });
      await people('members/invite', { login: CAROL_GITHUB.login, role });
      for (const person of [BOB_GITHUB, CAROL_GITHUB]) {
        await rpc(person, 'sync_me');
        await rpc(person, 'accept_organization', { p_org: acme.id });
      }
      const connected = await people(
        ...['github-access/connect', { githubOrganization: CORP, role: 'viewer' }],
        signedInNow?.(),
      );
      assert.equal(connected.link.githubOrganization.login, CORP);
      assert.equal((await people('github-access/role', { role })).link.defaultRole, role);
      await desk(OCTOCAT, '/functions/v1/threatlint-github', { action: 'check', scope: 'all' });

      const raised = { member: { githubId }, role: 'administrator' };
      const shown = ({ members }) =>
        Object.fromEntries(
          members.map(each => [
            each.login,
            [each.role, each.confirmed, each.confirmedBy?.login ?? null, each.confirmedOnWeb],
          ]),
        );
      const bob = shown(await people('members/role', raised))[login];
      assert.deepEqual(bob, ['administrator', false, null, null]);
      const { login: alice } = ALICE_GITHUB;
      // An invitation, and a GitHub organization, that Alice's word confirmed: the role came with it.
      assert.deepEqual(shown(await people('members/confirm', raised)), {
        [alice]: ['administrator', true, null, null],
        [login]: ['administrator', true, alice, isWeb],
        [CAROL_GITHUB.login]: [role, true, alice, isWeb],
        [OCTOCAT.login]: [role, true, alice, isWeb],
      });
    });
  });
}
