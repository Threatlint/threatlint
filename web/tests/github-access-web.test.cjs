'use strict';

/**
 * Feature: the web app's entrance of the GitHub access service
 * (deploy/supabase/functions/threatlint-github-web). It is the service of github-access-service.test.cjs,
 * whose callers show a ticket of the web gateway, and to connect also the person's own fresh sign-in.
 * The sign-in tokens are signed by the Auth0 tenant of helpers/auth0.cjs; nothing leaves the machine.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const { describe, it } = require('node:test');
const { pathToFileURL } = require('node:url');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const {
  SECRET_KEY,
  createClock,
  linkOf,
  refusal,
  startGithubProject,
} = require('./helpers/github-app-stub.cjs');
const { ALICE_GITHUB, OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');

const PERSON_TOKEN = path.join(
  __dirname,
  '../../deploy/supabase/functions/threatlint-github-web/person-token.mjs',
);
const ME = Number(OCTOCAT.githubId);
const ORG = 'org_acme';
const NOT_A_TICKET = [403, 'forbidden: this ticket is not valid; ask for a new one'];
const SIGN_IN_AGAIN = [
  403,
  'sign_in_again: sign in to Threatlint again, then connect the GitHub organization within five minutes',
];
const said = ({ status, body }) => [status, body.message];

/** The check of a person's sign-in with a tenant of its own, at the clock's time. */
async function signIn({ clock = createClock(), ...settings } = {}) {
  const { createPersonCheck } = await import(pathToFileURL(PERSON_TOKEN).href);
  const tenant = createAuth0Fixture();
  const { issuer } = tenant;
  const { audience, clientId } = tenant.configuration;
  const person = createPersonCheck({
    ...{ issuer, audience, clientId, fetchImpl: (...call) => tenant.fetch(...call) },
    ...{ now: clock.now, timers: clock.timers, ...settings },
  });
  const at = () => Math.floor(clock.now() / 1000);
  /** An access token of the tenant; age: how many seconds ago it was given. */
  const tokenOf = ({ githubId = ME, age = 0, by = tenant, header, ...claims } = {}) =>
    by.issue({
      header,
      subject: `github|${githubId}`,
      claims: { iat: at() - age, exp: at() - age + 3600, ...claims },
    });
  return { clock, tenant, person, tokenOf };
}

/** A project whose web entrance is open: the octocat owns the GitHub organization acme. */
async function webProject(settings) {
  const { clock, tenant, person, tokenOf } = await signIn(settings);
  const project = await startGithubProject({ clock, person });
  const acme = project.github.organization({ login: 'acme' });
  project.github.member(acme, OCTOCAT, { role: 'admin' });
  project.database.links = [linkOf(acme, OCTOCAT)];
  /** Asks as the gateway does: without anybody's Supabase token. */
  const ask = body => project.ask(body, { person: null });
  const ticket = (action, organization, who = OCTOCAT) =>
    project.ticketOf(who, action, organization);
  const connect = change =>
    ask({
      ...{ action: 'connect', organization: ORG, githubOrganization: 'acme' },
      ...{ ticket: ticket('connect', ORG), personToken: tokenOf(), ...change },
    });
  const askSignedIn = body => project.ask(body);
  return { ...project, tenant, tokenOf, ask, askSignedIn, ticket, connect };
}

describe('Feature: the web app’s entrance of the GitHub access service', () => {
  it('Scenario: Given a ticket for each action, when it is shown, then the service acts for whom the database says it is, whatever else the request names', async () => {
    const { ask, ticket, connect, database, github } = await webProject();
    const forged = { actor: 1, githubId: 1, p_actor: 1 };
    const status = await ask({ action: 'status', ticket: ticket('status'), ...forged });
    assert.deepEqual([status.status, status.body.ready], [200, true]);
    const check = await ask({ action: 'check', scope: 'mine', ticket: ticket('check'), ...forged });
    assert.deepEqual([check.status, check.body.joined], [200, 1]);
    const connected = await connect(forged);
    assert.equal(connected.status, 200);
    assert.equal(connected.body.link.githubOrganization.login, 'acme');

    const actors = database.calls.flatMap(({ args }) => args.p_actor ?? []);
    assert.deepEqual([...new Set(actors)], [ME]);
    assert.ok(database.calls.every(({ name }) => name.startsWith('threatlint_svc_')));
    for (const { headers } of database.calls) assert.equal(headers.get('apikey'), SECRET_KEY);
    const told = JSON.stringify(
      github.calls.map(({ path: to, body, headers }) => [to, body, [...headers]]),
    );
    for (const { args } of database.calls)
      if (args.p_ticket) assert.equal(told.includes(args.p_ticket), false, 'GitHub sees no ticket');
  });

  it('Scenario: Given something that is no ticket, when anything is asked, then it is refused before the database is asked, a Supabase token included', async () => {
    const { ask, askSignedIn, database, github } = await webProject();
    for (const ticket of [
      undefined,
      null,
      '',
      5,
      'a'.repeat(63),
      'A'.repeat(64),
      ['a'.repeat(64)],
      { toString: 1, valueOf: 1 },
    ])
      for (const body of [
        { action: 'status' },
        { action: 'check', scope: 'all' },
        { action: 'connect', organization: ORG, githubOrganization: 'acme' },
      ])
        assert.deepEqual(
          said(await ask({ ...body, ticket })),
          NOT_A_TICKET,
          JSON.stringify(ticket),
        );
    assert.deepEqual(said(await askSignedIn({ action: 'status' })), NOT_A_TICKET);
    assert.deepEqual([database.calls.length, github.calls.length], [0, 0]);
  });

  it('Scenario: Given a ticket that is used, unknown, or for another action or organization, when it is shown, then all get the same refusal, it is used up, and GitHub is not asked', async () => {
    const { ask, ticket, connect, database, github } = await webProject();
    const once = ticket('check');
    assert.equal((await ask({ action: 'check', scope: 'mine', ticket: once })).status, 200);
    const calls = github.calls.length;
    const others = [
      { action: 'check', scope: 'mine', ticket: once },
      { action: 'check', scope: 'mine', ticket: 'a'.repeat(64) },
      { action: 'check', scope: 'mine', ticket: ticket('status') },
      { action: 'check', scope: 'mine', ticket: ticket('connect', ORG) },
      { action: 'status', ticket: ticket('check') },
      { action: 'status', ticket: ticket('status', ORG) },
    ];
    for (const body of others) assert.deepEqual(said(await ask(body)), NOT_A_TICKET);
    for (const change of [
      { ticket: ticket('check') },
      { ticket: ticket('connect', 'org_other') },
      { ticket: ticket('connect') },
    ])
      assert.deepEqual(said(await connect(change)), NOT_A_TICKET);
    assert.equal(github.calls.length, calls);
    assert.deepEqual(database.argsOf('svc_web_github_connect'), []);
    // Only the three default tickets that a change replaced are left.
    assert.equal(database.tickets.size, 3);
  });

  it('Scenario: Given a person who did not sign in to the web app within five minutes, when the gateway connects in their name, then it is refused and nothing is recorded', async () => {
    const { connect, ticket, tokenOf, database, github, clock } = await webProject();
    const old = tokenOf();
    clock.at += 5 * 60_000 + 1000;
    for (const personToken of [
      undefined,
      null,
      '',
      'x',
      {},
      old,
      tokenOf({ githubId: ALICE_GITHUB.githubId }),
    ])
      assert.deepEqual(said(await connect({ personToken })), SIGN_IN_AGAIN);
    // Somebody else's ticket with the octocat's sign-in.
    assert.deepEqual(
      said(await connect({ ticket: ticket('connect', ORG, ALICE_GITHUB) })),
      SIGN_IN_AGAIN,
    );
    assert.equal(github.calls.length, 0);
    assert.deepEqual(database.argsOf('svc_web_github_connect'), []);
    assert.equal((await connect()).status, 200);
  });

  it('Scenario: Given a project without migration 0013, when an owner connects, then the missing function is told as it is, and one that every request needs is still an outage', async () => {
    const { connect, database } = await webProject();
    const message = 'Could not find the function';
    const missing = () => refusal(404, 'PGRST202', message);
    database.rpc.threatlint_svc_web_github_connect = missing;
    assert.deepEqual(await connect(), { status: 404, body: { code: 'PGRST202', message } });
    database.rpc.threatlint_svc_github_ticket = missing;
    assert.equal((await connect()).status, 503);
  });

  it('Scenario: Given a gateway without the settings of its sign-in, or a tenant that does not answer, when someone connects, then it says so, and checks go on', async () => {
    for (const change of [
      { issuer: '' },
      { audience: '' },
      { clientId: '' },
      { issuer: 'http://tenant.auth0.test/' },
    ]) {
      const { connect, ask, ticket, database } = await webProject(change);
      assert.deepEqual(said(await connect()), [
        503,
        'not_configured: the sign-in of the web app is not set up here',
      ]);
      assert.equal(database.calls.length, 0, 'the ticket is still good');
      assert.equal(
        (await ask({ action: 'check', scope: 'mine', ticket: ticket('check') })).status,
        200,
      );
      assert.equal((await ask({ action: 'status', ticket: ticket('status') })).status, 200);
    }
    const { connect, github } = await webProject({
      fetchImpl: async () => new Response('no', { status: 500 }),
    });
    assert.deepEqual(said(await connect()), [
      503,
      'unavailable: the sign-in service did not answer',
    ]);
    assert.equal(github.calls.length, 0);
  });

  it('Scenario: Given a database that refuses or answers in another form, when a ticket is shown, then its own refusals are passed on and nothing else is', async () => {
    const { ask, ticket, database, github } = await webProject();
    for (const [answer, expected] of [
      [
        refusal(400, 'P0001', 'limit: try again in a moment'),
        [400, 'limit: try again in a moment'],
      ],
      [refusal(500, 'XX000', 'a detail'), [503, 'unavailable: the database did not answer']],
      [{ githubId: '1', action: 'status' }, [503, 'unavailable: the database did not answer']],
      [null, [503, 'unavailable: the database did not answer']],
    ]) {
      database.rpc.threatlint_svc_github_ticket = () => answer;
      assert.deepEqual(said(await ask({ action: 'status', ticket: ticket('status') })), expected);
    }
    assert.equal(github.calls.length, 0);
  });
});

describe('Feature: the check of a person’s own sign-in', () => {
  it('Scenario: Given a token of the tenant for the web app, when it is checked, then it proves the person’s GitHub number for five minutes', async () => {
    const { person, tokenOf } = await signIn();
    assert.equal(person.ready, true);
    for (const token of [
      tokenOf(),
      tokenOf({ age: 300 }),
      tokenOf({ age: -30 }),
      tokenOf({ aud: 'https://threatlint.dev/api' }),
      tokenOf({ azp: undefined, client_id: 'fixture-client' }),
    ])
      assert.equal(await person.personIn(token), ME);
  });

  const OTHERS = [
    ['an old one', { age: 301 }],
    ['one of the future', { age: -120 }],
    ['one that is over', { age: 100, exp: 0 }],
    ['one that is not valid yet', { nbf: 4_000_000_000 }],
    ['one without a time', { iat: undefined }],
    ['one with a time in another form', { exp: '4000000000' }],
    ['one of another issuer', { iss: 'https://other.auth0.test/' }],
    ['one for another service', { aud: 'https://other.example/api' }],
    ['one for no service', { aud: undefined }],
    ['one for another app', { azp: 'other-client' }],
    ['one for another app by its other name', { client_id: 'other-client' }],
    ['one for no app', { azp: undefined }],
    ['one of a machine', { gty: 'client-credentials' }],
    ['one of someone acting for the person', { act: { sub: 'auth0|support' } }],
    ['one of another sign-in method', { sub: `google-oauth2|${ME}` }],
    ['one of a company’s GitHub', { sub: `github-enterprise|${ME}` }],
    ['one with more behind the number', { sub: `github|${ME}|x` }],
    ['one whose subject is no text', { sub: { toString: 1, valueOf: 1 } }],
    ['one with a number that is none', { sub: 'github|0' }],
    ['one with a number too large to be exact', { sub: 'github|9007199254740993' }],
  ];
  for (const [name, claims] of OTHERS)
    it(`Scenario: Given ${name}, when it is checked, then it proves nobody, and the tenant’s keys are not asked for`, async () => {
      const { person, tokenOf, tenant } = await signIn();
      assert.equal(await person.personIn(tokenOf(claims)), null);
      assert.deepEqual(tenant.requests, []);
    });

  it('Scenario: Given a token that the tenant did not sign as it is, when it is checked, then it proves nobody', async () => {
    const { person, tokenOf, tenant } = await signIn();
    const token = tokenOf();
    const [head, body, signature] = token.split('.');
    const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
    const { kid } = JSON.parse(Buffer.from(head, 'base64url'));
    const mac = data => crypto.createHmac('sha256', kid).update(data).digest('base64url');
    const symmetric = `${part({ alg: 'HS256', typ: 'JWT', kid })}.${body}`;
    for (const forged of [
      `${head}.${tokenOf({ githubId: 7 }).split('.')[1]}.${signature}`,
      // Signed by the tenant's key, and still not a token it gives for a sign-in.
      tokenOf({ header: { alg: 'none' } }),
      tokenOf({ header: { alg: 'RS512' } }),
      tokenOf({ header: { crit: ['x'] } }),
      tokenOf({ header: { kid: undefined } }),
      `${symmetric}.${mac(symmetric)}`,
      `${part([])}.${body}.${signature}`,
      `${head}.${body}.`,
      `${head}.${body}`,
      `${token}.x`,
      ` ${token}`,
      tokenOf({ by: createAuth0Fixture() }),
      'x'.repeat(9000),
    ])
      assert.equal(await person.personIn(forged), null, forged.slice(0, 60));
    assert.equal(await person.personIn(token), ME);
    assert.ok(tenant.requests.every(url => url === `${tenant.issuer}.well-known/jwks.json`));
  });

  it('Scenario: Given keys that were read, when more tokens come, then they are kept for ten minutes, and an unknown key asks again once a minute at most', async () => {
    const { person, tokenOf, tenant, clock } = await signIn();
    const stranger = createAuth0Fixture();
    const reads = () => tenant.requests.length;
    await Promise.all([1, 2, 3].map(() => person.personIn(tokenOf())));
    assert.equal(reads(), 1);
    for (let n = 0; n < 5; n += 1)
      assert.equal(await person.personIn(tokenOf({ by: stranger })), null);
    assert.equal(reads(), 1);
    clock.at += 61_000;
    for (let n = 0; n < 5; n += 1)
      assert.equal(await person.personIn(tokenOf({ by: stranger })), null);
    assert.equal(reads(), 2);
    clock.at += 9 * 60_000;
    assert.equal(await person.personIn(tokenOf()), ME);
    assert.equal(reads(), 2);
    clock.at += 61_000;
    assert.equal(await person.personIn(tokenOf()), ME);
    assert.equal(reads(), 3);
  });

  it('Scenario: Given a tenant whose keys may not sign so, when a token is checked, then none of them counts', async () => {
    for (const change of [{ use: 'enc' }, { alg: 'RS512' }, { kty: 'oct' }]) {
      const made = await signIn({
        fetchImpl: async (...call) => {
          const { keys } = await (await made.tenant.fetch(...call)).json();
          return Response.json({ keys: keys.map(key => ({ ...key, ...change })) });
        },
      });
      assert.equal(await made.person.personIn(made.tokenOf()), null, JSON.stringify(change));
    }
  });
});
