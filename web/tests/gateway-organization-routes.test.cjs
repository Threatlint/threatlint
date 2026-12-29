'use strict';

/**
 * Feature: the web app with the organizations of the team library's Supabase project, through HTTP
 * (lib/gateway/organization-routes.cjs and the switch in web-server.cjs). The gateway is the real one over
 * the project of helpers/web-organizations.cjs. What the steps themselves do is tested with the shared
 * modules; this is about the browser session: which organization it is in, when it gets another one, and
 * when it ends.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createWebApp } = require('../web-server.cjs');
const { PROFILE_WORKER } = require('../lib/capabilities.cjs');
const trackers = require('../lib/issue-trackers.cjs');
const {
  PERMISSIONS,
  roleRefusal,
  suspendedConnectionsText,
  suspendedText,
} = require('../lib/permissions.cjs');
const { ALICE_GITHUB } = require('./helpers/supabase-auth-stub.cjs');
const { callName, BOB_GITHUB, CAROL_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const { until } = require('./helpers/organization-library.cjs');
const { startWebGateway } = require('./helpers/web-organizations.cjs');

const MINUTE = 60_000;
const SHARED = '/api/shared-library';
const STEP = `${SHARED}/organizations`;
const [ACCESS, SYNC, OPEN, LEAVE, MEMBERS, TICKET, LINK] = [
  ...['threatlint_access', 'threatlint_sync_me', 'threatlint_open_organization'],
  ...['threatlint_leave_organization', 'threatlint_members', 'threatlint_github_ticket'],
  'threatlint_github_link',
].map(callName);
const DOWN = () => ({ status: 503, body: { message: 'down' } });
const PAUSED = () => ({ status: 200, body: { access: 'paused' } });
const SSO = { subject: 'samlp|acme|somebody' };
/** The steps that only an administrator may make, below SHARED. One is written as Express takes it too. */
const ROLE_STEPS = [
  ...['add', 'invite', 'revoke', 'role', 'confirm', 'remove'].map(step => `members/${step}`),
  ...['connect', 'role', 'disconnect'].map(step => `github-access/${step}`),
  ...['organizations/delete', 'organizations/web-model/stop', 'Members/Find/'],
  ...['', '/connect', '/models', '/organization-model', '/web-model', '/x/default'].map(
    step => `connections${step}`,
  ),
]
  .map(step => ['POST', step])
  .concat([['DELETE', 'connections/x']]);
/** The headers of a browser that loads a page. */
const PAGE = { headers: { Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8' } };

/** Alice administers Acme and Beta, and Bob is an analyst of Acme. */
async function acmeAndBeta(t) {
  const context = await startWebGateway(t);
  const { project, signIn } = context;
  const [acme, beta] = ['Acme', 'Beta'].map(name => project.organization({ name }));
  project.member(acme, BOB_GITHUB, 'analyst');
  /** person in a new browser, with organization open. */
  async function enter(person, organization) {
    const browser = await signIn(person);
    const opened = await browser.post(`${STEP}/open`, { organization: organization.id });
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
    return browser;
  }
  return { ...context, acme, beta, enter };
}
/** The organization of the browser's session, or null for the personal workspace. */
async function openIn(browser) {
  const { status, body } = await browser.get('/auth/session');
  assert.equal(status, 200, JSON.stringify(body));
  return body.user.company?.organizationId ?? null;
}

describe('Feature: another organization for a browser session', () => {
  it('Scenario: Given a person who signs in, when they open an organization, another one and none, then each gives a new session of the same person that lives no longer, and the old one ends', async t => {
    const { acme, beta, signIn, at, web, call } = await acmeAndBeta(t);
    const alice = await signIn(ALICE_GITHUB);
    const profile = alice.user;
    const expiry = browser =>
      web.auth.authenticate({ headers: { cookie: browser.cookie } }).expiresAt;
    const first = expiry(alice);
    assert.equal(await openIn(alice), null);
    let before = alice.cookie;
    for (const [step, json, organization] of [
      ['open', { organization: acme.id }, acme],
      ['open', { organization: beta.id }, beta],
      ['not-now', {}, null],
    ]) {
      const { status, body, cookie, headers } = await alice.post(`${STEP}/${step}`, json);
      assert.equal(status, 200, JSON.stringify(body));
      assert.ok(cookie && cookie !== before);
      assert.match(headers.get('set-cookie'), /HttpOnly.*SameSite=/i);
      assert.equal(await openIn(alice), organization?.id ?? null);
      assert.equal((await at(before).get('/auth/session')).status, 401);
      assert.ok(expiry(alice) <= first);
      const { user } = (await alice.get('/auth/session')).body;
      assert.deepEqual([user.displayName, user.email], [profile.displayName, profile.email]);
      if (organization) {
        assert.deepEqual(user.company, {
          ...{ slug: organization.slug, name: organization.name, organizationId: organization.id },
        });
        assert.notEqual(user.id, profile.id);
        assert.equal((await alice.get(`/c/${organization.slug}/`)).status, 200);
        assert.equal((await alice.get('/api/scans')).body.worker, user.id);
      } else assert.equal(user.id, profile.id);
      before = alice.cookie;
    }
    assert.equal((await call(`${STEP}/open`, { json: { organization: acme.id } })).status, 401);
  });

  it('Scenario: Given steps that open nothing else, when they are done, then the session stays and no cookie is sent', async t => {
    const { project, acme, beta, enter } = await acmeAndBeta(t);
    const gamma = project.organization({ name: 'Gamma', by: CAROL_GITHUB });
    project.member(gamma, ALICE_GITHUB, 'viewer', { accepted: false });
    const delta = project.organization({ name: 'Delta', by: CAROL_GITHUB });
    project.member(delta, ALICE_GITHUB, 'viewer');
    const alice = await enter(ALICE_GITHUB, acme);
    for (const [route, json] of [
      ['organizations/open', { organization: acme.id }],
      ['organizations/decline', { organization: gamma.id }],
      ['organizations/leave', { organization: delta.id }],
      ['organizations/refresh', { check: true }],
      ['members/invite', { organization: acme.id, login: 'carol-beta', role: 'viewer' }],
    ]) {
      const { status, body, cookie } = await alice.post(`${SHARED}/${route}`, json);
      assert.deepEqual([status, cookie], [200, undefined], `${route}: ${JSON.stringify(body)}`);
    }
    assert.equal(await openIn(alice), acme.id);
    assert.ok(beta);
  });

  it('Scenario: Given a person without an organization, when they create one or accept an invitation, then they are in it', async t => {
    const { project, acme, signIn } = await acmeAndBeta(t);
    project.member(acme, CAROL_GITHUB, 'viewer', { accepted: false });
    const carol = await signIn(CAROL_GITHUB);
    const old = carol.cookie;
    const accepted = await carol.post(`${STEP}/accept`, { organization: acme.id });
    assert.equal(accepted.status, 200, JSON.stringify(accepted.body));
    assert.notEqual(carol.cookie, old);
    const session = (await carol.get('/auth/session')).body;
    assert.deepEqual([session.role, session.user.company.name], ['viewer', 'Acme']);

    const request = crypto.randomUUID();
    const created = await carol.post(`${STEP}/create`, { name: 'Gamma', request });
    assert.equal(created.status, 200, JSON.stringify(created.body));
    const now = (await carol.get('/auth/session')).body;
    assert.deepEqual([now.role, now.user.company.name], ['administrator', 'Gamma']);
  });

  it('Scenario: Given an open organization, when its administrator deletes it or a member leaves it, then they are personal again, and their socket and worker end', async t => {
    const { acme, beta, enter, workers, at } = await acmeAndBeta(t);
    for (const [person, organization, step, json] of [
      [BOB_GITHUB, acme, 'leave', {}],
      [ALICE_GITHUB, beta, 'delete', { name: 'Beta' }],
    ]) {
      const browser = await enter(person, organization);
      const { id } = (await browser.get('/auth/session')).body.user;
      const socket = await browser.socket();
      assert.equal(socket.status, 101);
      const old = browser.cookie;
      const done = await browser.post(`${STEP}/${step}`, {
        ...{ organization: organization.id, ...json },
      });
      assert.equal(done.status, 200, JSON.stringify(done.body));
      assert.equal(await openIn(browser), null);
      assert.equal((await at(old).get('/auth/session')).status, 401);
      assert.ok(workers.stopped.includes(id));
      await until(() => !socket.isOpen(), 'the end of the socket');
    }
  });

  it('Scenario: Given two opens at once in one session, when they are done, then the first one counts, the second is 409, and the project was asked for one', async t => {
    const { acme, beta, enter, at, callsOf, project, stub, web } = await acmeAndBeta(t);
    const gamma = project.organization({ name: 'Gamma' });
    const alice = await enter(ALICE_GITHUB, acme);
    const opens = callsOf(OPEN).length;
    let arrived = 0;
    // Before Express, which changes the address as it goes.
    web.server.prependListener('request', ({ url }) => (arrived += url === `${STEP}/open` ? 1 : 0));
    const held = stub.hold(OPEN);
    const both = [beta, gamma].map(({ id }) =>
      at(alice.cookie).post(`${STEP}/open`, { organization: id }),
    );
    await until(() => arrived === 2 && callsOf(OPEN).length > opens, 'both steps');
    // One more round trip: the second step has been read and waits for its turn.
    assert.equal((await at(alice.cookie).get(SHARED)).status, 200);
    held.release();
    const [first, second] = await Promise.all(both);
    const [won, refused] = first.status === 200 ? [first, second] : [second, first];
    assert.equal(won.status, 200);
    assert.deepEqual([refused.status, refused.body.code], [409, 'profile_changed']);
    assert.equal(refused.cookie, undefined);
    assert.equal(callsOf(OPEN).length, opens + 1);
  });
});

describe('Feature: a step while other things go on', () => {
  for (const [step, name, target] of [
    ['open', OPEN, 'beta'],
    ['leave', LEAVE, 'acme'],
    ['leave', SYNC, 'acme'],
  ])
    it(`Scenario: Given ${step} whose ${name === SYNC ? 'sync' : 'call'} takes long, when the page asks for the status meanwhile, then that changes nothing, and the step brings the new session`, async t => {
      const context = await acmeAndBeta(t);
      const { acme, enter, at, stub, callsOf } = context;
      const browser = await enter(step === 'open' ? ALICE_GITHUB : BOB_GITHUB, acme);
      const old = browser.cookie;
      const before = callsOf(name).length;
      const held = stub.hold(name);
      const running = browser.post(`${STEP}/${step}`, { organization: context[target].id });
      await until(() => callsOf(name).length > before, 'the call');
      const meanwhile = await at(old).get(SHARED);
      assert.deepEqual([meanwhile.status, meanwhile.cookie], [200, undefined]);
      held.release();
      const done = await running;
      assert.equal(done.status, 200, JSON.stringify(done.body));
      assert.ok(done.cookie);
      assert.equal(await openIn(browser), step === 'open' ? context.beta.id : null);
      assert.equal((await at(old).get('/auth/session')).status, 401);
    });

  it('Scenario: Given somebody in two browsers, when they leave in one while the other reads, then the other one’s session has ended when the leave answers', async t => {
    const { acme, enter, stub, callsOf } = await acmeAndBeta(t);
    const [one, other] = [await enter(BOB_GITHUB, acme), await enter(BOB_GITHUB, acme)];
    const held = stub.hold(MEMBERS);
    const reading = other.get(`${SHARED}/members?organization=${acme.id}`);
    await until(() => callsOf(MEMBERS).length > 0, 'the read');
    assert.equal((await one.post(`${STEP}/leave`, { organization: acme.id })).status, 200);
    assert.equal((await other.get('/auth/session')).status, 401);
    held.release();
    const late = await reading;
    assert.notEqual(late.status, 200);
    assert.equal(late.cookie, undefined);
    assert.equal(await openIn(one), null);
  });

  it('Scenario: Given a step under way, when the person signs out, then nothing brings the session back', async t => {
    const { acme, beta, enter, at, stub, callsOf } = await acmeAndBeta(t);
    const alice = await enter(ALICE_GITHUB, acme);
    const before = callsOf(OPEN).length;
    const held = stub.hold(OPEN);
    const opening = at(alice.cookie).post(`${STEP}/open`, { organization: beta.id });
    await until(() => callsOf(OPEN).length > before, 'the call');
    const old = alice.cookie;
    assert.equal((await alice.post('/auth/logout')).status, 200);
    held.release();
    const late = await opening;
    assert.deepEqual([late.status, late.cookie], [409, undefined]);
    assert.equal((await at(old).get('/auth/session')).status, 401);
  });

  it('Scenario: Given a step that has just replaced the session, when the page signs out with the cookie it still has, then the new session ends too', async t => {
    const { acme, beta, enter, at } = await acmeAndBeta(t);
    const alice = await enter(ALICE_GITHUB, acme);
    const old = alice.cookie;
    const { id } = (await alice.get('/auth/session')).body.user;
    assert.equal((await alice.post(`${STEP}/open`, { organization: beta.id })).status, 200);
    const signOut = profile =>
      at(old).post('/auth/logout', {}, { headers: { 'X-Threatlint-Profile': profile } });
    assert.equal((await signOut(crypto.randomUUID())).status, 409);
    assert.equal((await signOut(id)).status, 200);
    assert.equal((await alice.get('/auth/session')).status, 401);
  });

  it('Scenario: Given an open under way, when the page is reloaded and nobody waits for the answer, then the session goes on as it was', async t => {
    const { acme, beta, enter, stub, callsOf, web } = await acmeAndBeta(t);
    const alice = await enter(ALICE_GITHUB, acme);
    const before = callsOf(OPEN).length;
    const held = stub.hold(OPEN);
    const page = new AbortController();
    let closed = false;
    web.server.prependOnceListener('request', (_req, res) =>
      res.once('close', () => (closed = true)),
    );
    const opening = alice.post(`${STEP}/open`, { organization: beta.id }, { signal: page.signal });
    await until(() => callsOf(OPEN).length > before, 'the call');
    page.abort();
    await assert.rejects(opening, { name: 'AbortError' });
    await until(() => closed, 'the end of the connection');
    held.release();
    assert.equal((await alice.post(`${STEP}/refresh`, { check: true })).status, 200);
    assert.equal(await openIn(alice), acme.id);
    const { organization } = (await alice.get(SHARED)).body;
    assert.equal(organization.active.id, acme.id);
  });
});

describe('Feature: a membership that ended or cannot be confirmed', () => {
  it('Scenario: Given a removed member, when they go on, then their session, socket and worker end at once, and a sign-in opens their personal workspace', async t => {
    const { acme, enter, signIn, workers } = await acmeAndBeta(t);
    const [alice, bob] = [await enter(ALICE_GITHUB, acme), await enter(BOB_GITHUB, acme)];
    const { id } = (await bob.get('/auth/session')).body.user;
    const socket = await bob.socket();
    const removed = await alice.post(`${SHARED}/members/remove`, {
      ...{ organization: acme.id, member: { githubId: BOB_GITHUB.githubId } },
    });
    assert.equal(removed.status, 200, JSON.stringify(removed.body));
    assert.ok(workers.stopped.includes(id));
    await until(() => !socket.isOpen(), 'the end of the socket');
    const next = await bob.get('/api/scans');
    assert.deepEqual([next.status, next.headers.get('x-threatlint-auth')], [401, 'required']);
    assert.equal((await bob.socket()).status, 401);
    assert.equal(await openIn(await signIn(BOB_GITHUB)), null);
  });

  it('Scenario: Given a loss that the page’s own sync finds, when it asks for the status, then 401 says which access ended, and one that the project denies changes nothing', async t => {
    const { project, acme, enter, stub, at, advance } = await acmeAndBeta(t);
    const bob = await enter(BOB_GITHUB, acme);
    const denied = await enter(BOB_GITHUB, acme);
    // The sync says that there is none; the direct question says that there still is.
    stub.failures[SYNC] = () => ({
      ...{ status: 200 },
      body: {
        person: { githubId: Number(BOB_GITHUB.githubId), login: BOB_GITHUB.login, name: null },
        ...{ organizations: [], invitations: [], lastOrgId: null },
      },
    });
    advance(6 * MINUTE);
    const kept = await denied.post(`${STEP}/refresh`, { now: true });
    assert.equal(kept.cookie, undefined);
    assert.equal(await openIn(denied), acme.id);
    delete stub.failures[SYNC];
    assert.equal((await denied.get(SHARED)).status, 200);

    project.end(acme, BOB_GITHUB);
    const lost = await bob.post(`${STEP}/refresh`, { now: true });
    assert.deepEqual([lost.status, lost.body.code], [401, 'access_ended']);
    assert.equal(lost.body.error, 'Your access to Acme ended. Sign in again.');
    assert.equal(lost.headers.get('x-threatlint-auth'), 'required');
    assert.equal((await at(bob.cookie).get('/auth/session')).status, 401);
  });

  for (const [what, refuse, status, code] of [
    ['does not answer', DOWN, 503, 'access_unknown'],
    ['says paused', PAUSED, 409, 'paused'],
    ['says no', () => ({ status: 200, body: { access: 'lost' } }), 403, 'not_member'],
  ])
    it(`Scenario: Given a project that ${what} right after an open, when the session would change, then it stays, and the page’s status has its organization again`, async t => {
      const { acme, beta, enter, stub } = await acmeAndBeta(t);
      const alice = await enter(ALICE_GITHUB, acme);
      stub.failures[ACCESS] = ({ body }) => (body.p_org === beta.id ? refuse() : null);
      const refused = await alice.post(`${STEP}/open`, { organization: beta.id });
      assert.deepEqual([refused.status, refused.body.code], [status, code]);
      assert.equal(refused.cookie, undefined);
      assert.equal(await openIn(alice), acme.id);
      await alice.post(`${STEP}/refresh`, { now: true });
      assert.equal((await alice.get(SHARED)).body.organization.active.id, acme.id);
    });

  it('Scenario: Given an outage, when somebody in an organization goes on, then 503 says so, they can sign out, and nobody’s session ends', async t => {
    const { acme, enter, signIn, stub, advance, at } = await acmeAndBeta(t);
    const [alice, bob] = [await enter(ALICE_GITHUB, acme), await enter(BOB_GITHUB, acme)];
    const personal = await signIn(CAROL_GITHUB);
    stub.failures[ACCESS] = DOWN;
    advance(10_000);
    const refused = await alice.get('/api/scans');
    assert.deepEqual([refused.status, refused.body.code], [503, 'access_unknown']);
    assert.equal(refused.headers.get('retry-after'), '5');
    assert.equal((await alice.socket()).status, 503);
    assert.equal((await personal.get('/api/scans')).status, 200);
    const old = bob.cookie;
    assert.equal((await bob.post('/auth/logout')).status, 200);
    delete stub.failures[ACCESS];
    assert.equal((await alice.get('/api/scans')).status, 200);
    assert.equal((await at(old).get('/auth/session')).status, 401);
  });

  it('Scenario: Given a member through GitHub whose hour is over, when GitHub does not answer and then does, then they are refused with the reason, can open another one, and go on without a new sign-in', async t => {
    const { project, access, enter, stub, advance, acme } = await acmeAndBeta(t);
    access.link(acme, { by: ALICE_GITHUB, role: 'analyst', members: [CAROL_GITHUB] });
    const own = project.organization({ name: 'Own', by: CAROL_GITHUB });
    const carol = await enter(CAROL_GITHUB, acme);
    const second = await enter(CAROL_GITHUB, acme);
    stub.failures[TICKET] = DOWN;
    advance(61 * MINUTE);
    const paused = await carol.get('/api/scans');
    assert.deepEqual([paused.status, paused.body.code], [409, 'paused']);
    assert.match(paused.body.error, /member of Acme\./);
    assert.equal((await carol.socket()).status, 409);
    // The page has the gateway's sentence, not the desktop's about reports that wait on this computer.
    const { status, body } = await carol.post(`${STEP}/refresh`, { now: true });
    assert.deepEqual([status, body.organization.startRefused], [200, paused.body.error]);
    const other = await carol.post(`${STEP}/open`, { organization: own.id });
    assert.equal(other.status, 200, JSON.stringify(other.body));
    assert.equal(await openIn(carol), own.id);
    delete stub.failures[TICKET];
    advance(MINUTE);
    assert.equal((await second.get('/api/scans')).status, 200);
  });
});

describe('Feature: the pages learn of the shared organizations and of what became of theirs', () => {
  it('Scenario: Given the shared organizations, when the configuration and the session are read, then both name them, and a company in the address changes nothing', async t => {
    const { acme, enter, signIn, call } = await acmeAndBeta(t);
    const configuration = await call('/auth/config');
    assert.equal(configuration.status, 200);
    assert.deepEqual(
      [configuration.body.provider, configuration.body.organizations],
      ['auth0', 'supabase'],
    );
    for (const slug of [acme.slug, 'nothing']) {
      const { status, body } = await call(`/auth/config?company=${slug}`);
      assert.deepEqual([status, body], [200, configuration.body], slug);
    }
    for (const browser of [await signIn(ALICE_GITHUB), await enter(ALICE_GITHUB, acme)])
      assert.equal((await browser.get('/auth/session')).body.organizations, 'supabase');
  });

  for (const { code, status, refuse, isLate = false } of [
    { code: 'paused', status: 409, refuse: PAUSED },
    { code: 'paused', status: 409, refuse: PAUSED, isLate: true },
    { code: 'access_unknown', status: 503, refuse: DOWN },
    { code: 'access_unknown', status: 503, refuse: DOWN, isLate: true },
    { code: 'profile_capacity', status: 503, isLate: true },
  ])
    it(`Scenario: Given ${code} ${isLate ? 'while the worker starts' : 'at the gate'}, when a page is loaded, then ${isLate ? 'it is there' : 'the browser goes to the sign-in page'}, and any request of the page gets the refusal`, async t => {
      const { acme, enter, stub, advance, web } = await acmeAndBeta(t);
      const alice = await enter(ALICE_GITHUB, acme);
      const begin = () => {
        if (refuse) stub.failures[ACCESS] = refuse;
        else throw Object.assign(new Error('All in use.'), { status, code, retryAfter: 30 });
        advance(10_000);
      };
      const { acquire } = web.workers;
      if (isLate)
        t.mock.method(web.workers, 'acquire', async user => {
          begin();
          return acquire(user);
        });
      else begin();
      const ask = (route, options) => {
        if (isLate) {
          delete stub.failures[ACCESS];
          advance(10_000);
        }
        return alice.get(route, options);
      };
      const page = await ask(`/c/${acme.slug}/?next=https://evil.example/`, PAGE);
      assert.deepEqual(
        [page.status, page.headers.get('location')],
        isLate ? [200, null] : [302, '/login'],
      );
      assert.equal(page.cookie, undefined);
      const signIn = await ask('/login', PAGE);
      assert.equal(signIn.status, 200, 'the sign-in page itself sends nobody on');
      for (const [route, options] of [
        ['/api/scans', PAGE],
        ['/API/scans', PAGE],
        ...(isLate
          ? []
          : [
              [`/c/${acme.slug}/`, { headers: { Accept: '*/*' } }],
              ['/', { ...PAGE, json: {} }],
            ]),
      ]) {
        const refused = await ask(route, options);
        assert.deepEqual([refused.status, refused.body.code], [status, code], route);
      }
    });

  for (const [code, status, refuse] of [
    ['paused', 409, PAUSED],
    ['access_unknown', 503, DOWN],
  ])
    it(`Scenario: Given an open organization that is ${code}, when the page asks for its session, then the answer names the user, and only a step from a page of that profile is taken`, async t => {
      const { acme, beta, enter, signIn, call, stub, advance } = await acmeAndBeta(t);
      const personal = await signIn(ALICE_GITHUB);
      const alice = await enter(ALICE_GITHUB, acme);
      const { id } = (await alice.get('/auth/session')).body.user;
      stub.failures[ACCESS] = ({ body }) => (body.p_org === acme.id ? refuse() : null);
      advance(10_000);
      const answer = await alice.get('/auth/session');
      const { error, ...rest } = answer.body;
      assert.deepEqual([answer.status, rest], [status, { code, user: { id } }]);
      assert.match(error, /Try again shortly\.$/);
      assert.equal(answer.headers.get('retry-after'), code === 'paused' ? null : '5');
      assert.deepEqual((await call('/auth/session')).body, { error: 'Sign in to continue' });

      const open = profile =>
        alice.post(
          `${STEP}/open`,
          { organization: beta.id },
          { headers: { 'X-Threatlint-Profile': profile } },
        );
      const refused = await open(personal.user.id);
      assert.deepEqual([refused.status, refused.body.code], [409, 'profile_changed']);
      assert.equal((await open(id)).status, 200);
      assert.equal(await openIn(alice), beta.id);
    });

  it('Scenario: Given a loss that the check of the sockets finds first, when the page asks for its session, then 401 says which access ended, another cookie hears nothing, and after a sign-out it is the plain 401', async t => {
    const { project, acme, enter, signIn, at, call, advance } = await acmeAndBeta(t);
    const bob = await enter(BOB_GITHUB, acme);
    const socket = await bob.socket();
    assert.equal(socket.status, 101);
    project.end(acme, BOB_GITHUB);
    advance(4000);
    // Every sign-in has the sockets checked at once.
    const carol = await signIn(CAROL_GITHUB);
    await until(() => !socket.isOpen(), 'the end of the socket');

    const plain = { error: 'Sign in to continue' };
    for (let again = 0; again < 2; again++) {
      const lost = await bob.get('/auth/session');
      assert.equal(lost.status, 401);
      assert.equal(lost.headers.get('x-threatlint-auth'), 'required');
      assert.deepEqual(lost.body, {
        ...{ error: 'Your access to Acme ended. Sign in again.', code: 'access_ended' },
      });
    }
    const stranger = `threatlint_session=${crypto.randomBytes(32).toString('base64url')}`;
    assert.deepEqual((await at(stranger).get('/auth/session')).body, plain);
    assert.deepEqual((await call('/auth/session')).body, plain);
    assert.equal(await openIn(carol), null);

    const old = bob.cookie;
    assert.equal((await bob.post('/auth/logout')).status, 200);
    const after = await at(old).get('/auth/session');
    assert.deepEqual([after.status, after.body], [401, plain]);
  });
});

describe('Feature: what a member may do is the project’s to say', () => {
  it('Scenario: Given each role and a suspension, when the session and an API call are made, then they follow the project, and a configured administrator and a header have no say', async t => {
    const { project, acme, enter, advance } = await acmeAndBeta(t);
    // The gateway is configured with Bob as an administrator.
    const bob = await enter(BOB_GITHUB, acme);
    for (const [role, isSuspended] of [
      ['analyst', false],
      ['viewer', false],
      ['administrator', false],
      ['administrator', true],
      ['analyst', true],
      ['viewer', true],
    ]) {
      project.member(acme, BOB_GITHUB, role);
      project.suspend(acme, isSuspended);
      advance(4000);
      const { body } = await bob.get('/auth/session');
      const { review } = PERMISSIONS[role];
      const isStopped = isSuspended && review;
      assert.equal(/suspended/.test(body.explanation ?? ''), isStopped);
      assert.equal(/You are a viewer in Acme/.test(body.explanation ?? ''), !review);
      const writes = await bob.post('/api/scans', {});
      assert.equal(writes.status, isStopped ? 409 : review ? 200 : 403, role);
      assert.equal((await bob.socket()).status, review && !isStopped ? 101 : 403);
      const own = await bob.get('/api/access');
      assert.deepEqual([own.status, own.body.role, own.body.members], [200, role, []]);
      for (const answered of [body, own.body]) {
        assert.deepEqual(answered.capabilities, PROFILE_WORKER.capabilities);
        assert.deepEqual(answered.permissions, { ...PERMISSIONS[role] });
        assert.equal('suspended' in answered, false);
      }
    }
  });

  for (const role of ['administrator', 'analyst', 'viewer'])
    it(`Scenario: Given ${role === 'viewer' ? 'a viewer' : `an ${role}`} whose worker has what a tracker and a source need, when Acme is suspended, then ${role === 'viewer' ? 'they are refused for the role as before' : 'the worker ends, what the desktop lets go on goes on, and nothing starts'}, and no worker gets a secret`, async t => {
      const { project, acme, enter, workers, web, advance } = await acmeAndBeta(t);
      const alice = await enter(ALICE_GITHUB, acme);
      const connections = '/api/management/connections';
      const token = crypto.randomBytes(20).toString('hex');
      const save = async row => {
        const { status, body } = await alice.post(connections, { ...row, token });
        assert.equal(status, 200, JSON.stringify(body));
        return body.connection.id;
      };
      const source = await save({
        ...{ name: 'Source', kind: 'scm', provider: 'github', organization: 'acme' },
      });
      const tracker = await save({
        ...{ name: 'Issues', kind: 'tracker', provider: 'github-issues' },
        repository: 'acme/app',
      });
      project.member(acme, BOB_GITHUB, role);
      const bob = await enter(BOB_GITHUB, acme);
      const { id } = (await bob.get('/auth/session')).body.user;
      const mayReview = role !== 'viewer';
      const hasSecret = () => workers.requests.some(({ text }) => text.includes(token));
      for (const route of ['/api/trackers', '/api/sidekick/loadouts'])
        assert.equal((await bob.get(route)).status, 200, route);
      assert.equal(hasSecret(), mayReview);

      project.suspend(acme, true);
      advance(4000);
      [workers.requests, workers.stopped].forEach(list => (list.length = 0));
      assert.equal((await bob.get('/api/trackers')).status, 200);
      assert.deepEqual(workers.stopped, mayReview ? [id] : []);
      const named = { id: tracker, provider: 'github-issues', name: 'Issues', isDefault: false };
      const handed = workers.requests.find(({ url }) => url === '/internal/management/trackers');
      assert.deepEqual(JSON.parse(handed.text), { connections: [], choices: [named] });

      const goesOn = { status: 200 };
      const forRole = { status: 403, body: roleRefusal(role) };
      const refused = textOf => ({
        ...{ status: 409, body: { error: textOf('Acme'), code: 'suspended' } },
      });
      const [stopped, unchanged] = [suspendedText, suspendedConnectionsText].map(refused);
      const work = mayReview ? { goesOn, stopped, unchanged } : null;
      const settings = role === 'administrator' ? { goesOn, unchanged } : null;
      for (const [method, route, expected] of [
        ['POST', '/api/scan-import/x/cancel', work?.goesOn],
        ['DELETE', '/api/scm/connections/x', work?.goesOn],
        ['GET', '/api/scm/connections', work?.goesOn],
        ['POST', '/api/session/clone', work?.goesOn],
        ['POST', '/api/models', work?.goesOn],
        ['POST', '/api/design-inputs', work?.goesOn],
        ['POST', '/api/sidekick/avit/search', work?.goesOn],
        ['POST', '/api/Semgrep/Settings/', settings?.goesOn],
        ['POST', '/api/scan-import', work?.stopped],
        ['POST', '/api/security-scanner/scans', work?.stopped],
        ['POST', '/api/issue-trackers/github/triage', work?.stopped],
        ['POST', '/api/servicenow/attach-review', work?.stopped],
        ['POST', '/api/intelligence/findings/resolve', work?.stopped],
        ['GET', '/api/sidekick/owner', work?.stopped],
        ['POST', '/api/sidekick/branches', work?.stopped],
        ['POST', '/api/management/findings/pull', work?.stopped],
        ['POST', '/api/mcp', work?.stopped],
        ['POST', `${connections}/${source}/activate`, work?.unchanged],
        ['POST', connections, settings?.unchanged],
        ['POST', `${connections}/${source}/test`, settings?.unchanged],
        ['POST', `${connections}/${source}/default`, settings?.unchanged],
        ['DELETE', `${connections}/${source}`, settings?.goesOn],
      ]) {
        const { status, body } = expected ?? forRole;
        workers.acquired.length = 0;
        const answer = await bob.get(route, { method, ...(method === 'GET' ? {} : { json: {} }) });
        const what = `${method} ${route}: ${JSON.stringify(answer.body)}`;
        assert.equal(answer.status, status, what);
        if (body) assert.deepEqual([answer.body, workers.acquired], [body, []], what);
      }
      // Any report, as the role may: this one is not there.
      const { mock: remove } = t.mock.method(web.library, 'remove');
      const removed = await bob.get('/api/library/reports/x', { method: 'DELETE' });
      assert.equal(removed.status, mayReview ? 404 : 403, JSON.stringify(removed.body));
      const removers = remove.calls.map(call => call.arguments[2]);
      assert.deepEqual(removers, mayReview ? [{ id, manageFindings: true }] : []);
      assert.equal(hasSecret(), false);
      assert.deepEqual(workers.stopped, mayReview ? [id] : [], 'the later worker goes on');
    });

  for (const [what, routeOf, textOf] of [
    [...['a source', id => `/api/management/connections/${id}/activate`], suspendedConnectionsText],
    ['a job that reaches repositories', () => '/api/sidekick/jobs', suspendedText],
    ['a triage of tickets', () => '/api/issue-trackers/github/triage', suspendedText],
  ])
    it(`Scenario: Given ${what} that was let through before the suspension, when the worker runs after it, then nothing starts there and it gets no secret`, async t => {
      const { project, acme, enter, workers, web, advance } = await acmeAndBeta(t);
      const alice = await enter(ALICE_GITHUB, acme);
      const token = crypto.randomBytes(20).toString('hex');
      const ids = [];
      for (const row of [
        { name: 'Source', kind: 'scm', provider: 'github', organization: 'acme' },
        { name: 'Issues', kind: 'tracker', provider: 'github-issues', repository: 'acme/app' },
      ]) {
        const { body } = await alice.post('/api/management/connections', { ...row, token });
        ids.push(body.connection.id);
      }
      const bob = await enter(BOB_GITHUB, acme);
      await bob.get('/api/scans');
      const { id } = (await bob.get('/auth/session')).body.user;
      const { acquire } = web.workers;
      const [asked, gate] = [Promise.withResolvers(), Promise.withResolvers()];
      t.mock.method(web.workers, 'acquire', async user => {
        asked.resolve();
        await gate.promise;
        return acquire(user);
      });
      workers.requests.length = 0;
      const waiting = bob.post(routeOf(ids[0]), {});
      await asked.promise;
      project.suspend(acme, true);
      advance(4000);
      assert.equal((await bob.get('/auth/session')).status, 200);
      assert.deepEqual(workers.stopped, [id]);
      gate.resolve();
      const { status, body } = await waiting;
      assert.deepEqual([status, body.error], [409, textOf('Acme')]);
      const isPrivate = ({ url }) => url.startsWith('/internal/management/');
      assert.ok(workers.requests.every(isPrivate), 'the request itself never gets there');
      assert.ok(!workers.requests.some(({ text }) => text.includes(token)));
    });

  it('Scenario: Given an analyst and a viewer, when they send a change of the connections, the members or the GitHub organization, then they are refused for the role before the form is read or a sign-in is asked for, and the status read next has that role', async t => {
    const { project, acme, enter, advance, opened } = await acmeAndBeta(t);
    // An administrator of Acme so far: what counts is the role of now.
    project.member(acme, CAROL_GITHUB, 'administrator');
    const people = {
      analyst: await enter(BOB_GITHUB, acme),
      viewer: await enter(CAROL_GITHUB, acme),
    };
    // The check that the page makes each minute: the next one is not due when her role changes.
    await people.viewer.post(`${STEP}/refresh`, { check: true });
    project.member(acme, CAROL_GITHUB, 'viewer');
    advance(4000);
    for (const [role, browser] of Object.entries(people)) {
      const refusal = {
        error: `Your ${role} role cannot perform this action`,
        code: 'role_forbidden',
      };
      for (const [method, step] of ROLE_STEPS) {
        const { status, body } = await browser.get(`${SHARED}/${step}`, { method, json: {} });
        assert.deepEqual([status, body], [403, refusal], `${role}: ${method} ${step}`);
        const { organization } = (await browser.get(SHARED)).body;
        assert.equal(organization.active.role, role, `the status after ${method} ${step}`);
      }
      const large = await browser.post(`${SHARED}/members/add`, { login: 'x'.repeat(9000) });
      assert.deepEqual([large.status, large.body], [403, refusal], `${role}: a large form`);
      for (const read of ['members', 'github-access', 'connections']) {
        const { status } = await browser.get(`${SHARED}/${read}?organization=${acme.id}`);
        assert.equal(status, 200, `${role}: ${read}`);
      }
    }
    assert.deepEqual(opened, []);
  });

  it('Scenario: Given a viewer, and an analyst and an administrator of a suspended organization, when they accept, refresh, open and leave, then each step works, and the suspension takes no change of the members from the administrator', async t => {
    for (const [role, isSuspended] of [
      ['viewer', false],
      ['analyst', true],
      ['administrator', true],
    ]) {
      const { project, acme, beta, enter, advance } = await acmeAndBeta(t);
      project.member(acme, BOB_GITHUB, role);
      project.member(beta, BOB_GITHUB, 'viewer', { accepted: false });
      const bob = await enter(BOB_GITHUB, acme);
      project.suspend(acme, isSuspended);
      // Past the moment for which the gateway keeps what it knows of a membership.
      advance(4000);
      const invitation = { organization: acme.id, login: 'dave-acme', role: 'viewer' };
      const invited = await bob.post(`${SHARED}/members/invite`, invitation);
      assert.equal(invited.status, role === 'administrator' ? 200 : 403, role);
      for (const [step, organization, open] of [
        ['refresh', undefined, acme],
        ['accept', beta.id, beta],
        ['open', acme.id, acme],
        ['leave', acme.id, null],
      ]) {
        const { status, body } = await bob.post(`${STEP}/${step}`, { organization });
        assert.equal(status, 200, `${role}: ${step}: ${JSON.stringify(body)}`);
        assert.equal(await openIn(bob), open?.id ?? null, `${role}: ${step}`);
      }
    }
  });

  it('Scenario: Given a role that cannot be read, when a member goes on, then the steps of their own work, and a change says what the step itself finds', async t => {
    const { acme, enter, stub, advance } = await acmeAndBeta(t);
    const bob = await enter(BOB_GITHUB, acme);
    stub.failures[ACCESS] = DOWN;
    advance(10_000);
    const find = await bob.post(`${SHARED}/members/find`, { organization: acme.id, login: 'x' });
    assert.deepEqual([find.status, find.body.code], [403, 'forbidden']);
    for (const step of ['refresh', 'not-now']) {
      const { status, body } = await bob.post(`${STEP}/${step}`);
      assert.equal(status, 200, `${step}: ${JSON.stringify(body)}`);
    }
    assert.equal(await openIn(bob), null);
  });

  it('Scenario: Given the old organization routes, when they are asked, then they answer where organizations are, and neither Auth0 nor a role file is used', async t => {
    const { acme, enter, directory } = await acmeAndBeta(t);
    const alice = await enter(ALICE_GITHUB, acme);
    for (const [method, route] of [
      ['GET', '/auth/organizations'],
      ['POST', '/auth/organizations'],
      ['POST', '/auth/invitations/accept'],
      ['GET', '/api/access/invitations'],
      ['POST', '/api/access/invitations'],
      ['POST', '/api/access/members'],
      ['DELETE', '/api/access/members/github%7C1'],
    ]) {
      const { status, body } = await alice.get(route, {
        ...{ method, json: method === 'GET' ? undefined : { role: 'administrator' } },
      });
      assert.deepEqual([status, body.code], [409, 'organizations_moved'], `${method} ${route}`);
    }
    const files = fs.readdirSync(directory, { recursive: true }).map(String);
    assert.deepEqual(
      files.filter(file => path.basename(file) === 'access.json' && /organizations/.test(file)),
      [],
    );
  });

  it('Scenario: Given a sign-in that names an organization, when it is made, then it is refused, and one without GitHub gets a personal workspace alone', async t => {
    const { acme, signIn } = await acmeAndBeta(t);
    for (const options of [
      { claims: { org_id: acme.id } },
      { headers: { 'x-threatlint-company': acme.slug } },
    ]) {
      const { answer } = await signIn(ALICE_GITHUB, options);
      assert.deepEqual([answer.status, answer.body.code], [403, 'organization_sign_in_off']);
      assert.equal(answer.cookie, undefined);
    }
    const somebody = await signIn(SSO);
    const { body } = await somebody.get(SHARED);
    assert.deepEqual([body.state, body.person], ['signed_out', null]);
    const opening = await somebody.post(`${STEP}/open`, { organization: acme.id });
    assert.deepEqual([opening.status, opening.body.code], [409, 'github_needed']);
    assert.equal(await openIn(somebody), null);
  });
});

describe('Feature: an owner connects a GitHub organization', () => {
  const GITHUB = `${SHARED}/github-access`;
  const AGAIN = 'Sign in with GitHub again to connect.';
  const ANOTHER =
    'You signed in with another GitHub account. Switch to the one you use here on github.com, then choose Connect again.';
  const ago = seconds => ({ iat: Math.floor(Date.now() / 1000) - seconds });

  /** Alice, in Acme, owns acme-corp on GitHub, where the app is installed, and Carol is a member of it. */
  async function owner(t) {
    const context = await acmeAndBeta(t);
    const { access, acme, enter } = context;
    const corp = access.github.organization({ login: 'acme-corp' });
    access.github.member(corp, ALICE_GITHUB, { role: 'admin' });
    access.github.member(corp, CAROL_GITHUB);
    const form = { organization: acme.id, githubOrganization: 'acme-corp', role: 'viewer' };
    const connect = (browser, token, { json = {}, headers } = {}) =>
      browser.post(
        `${GITHUB}/connect`,
        { ...form, ...json },
        { headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers } },
      );
    return { ...context, alice: await enter(ALICE_GITHUB, acme), connect };
  }

  it('Scenario: Given a fresh sign-in of the same account, when an owner connects, then the organization is connected, every answer has the places, only the GitHub access service gets the token, and a member of it finds the organization', async t => {
    const { THREATLINT_MAX_PROFILES: before } = process.env;
    process.env.THREATLINT_MAX_PROFILES = '5';
    t.after(() => {
      if (before === undefined) delete process.env.THREATLINT_MAX_PROFILES;
      else process.env.THREATLINT_MAX_PROFILES = before;
    });
    const { access, acme, alice, connect, logs, signIn, stub, tokenOf } = await owner(t);
    const token = tokenOf(ALICE_GITHUB, { claims: ago(200) });
    const connected = await connect(alice, token);
    assert.equal(connected.status, 200, JSON.stringify(connected.body));
    assert.equal(connected.body.link.githubOrganization.login, 'acme-corp');
    assert.equal(connected.cookie, undefined);
    const sent = access.served.filter(body => JSON.stringify(body).includes(token));
    assert.deepEqual(
      sent.map(({ action, personToken }) => [action, personToken]),
      [['connect', token]],
    );
    const elsewhere = JSON.stringify([connected.body, logs, stub.calls]);
    assert.equal(elsewhere.includes(token), false, 'the token went elsewhere');

    const carol = await signIn(CAROL_GITHUB);
    const { list } = (await carol.post(`${STEP}/refresh`)).body.organization;
    assert.deepEqual(
      list.map(({ name, role, lasting }) => [name, role, lasting]),
      [['Acme', 'viewer', false]],
    );

    const organization = acme.id;
    const answers = [
      connected,
      await alice.get(`${GITHUB}?organization=${organization}`),
      await alice.post(`${GITHUB}/role`, { organization, role: 'analyst' }),
      await alice.post(`${GITHUB}/disconnect`, { organization }),
    ];
    assert.deepEqual(
      answers.map(({ status, body }) => [status, body.places]),
      Array(4).fill([200, 5]),
    );
  });

  it('Scenario: Given a token that does not prove a fresh sign-in of the same account, when an owner connects, then 403 says to sign in again before any ticket is asked for, and the session goes on', async t => {
    const { acme, alice, callsOf, connect, logs, tokenOf } = await owner(t);
    const of = (claims, person = ALICE_GITHUB) => tokenOf(person, { claims });
    const fresh = of({});
    const [head, body] = fresh.split('.');
    const before = [callsOf(TICKET).length, logs.length];
    for (const [what, token, { error = AGAIN, ...options } = {}] of [
      ['none', null],
      ['one in the body', null, { json: { personToken: fresh } }],
      ['another scheme', null, { headers: { Authorization: `DPoP ${fresh}` } }],
      ['no token', crypto.randomBytes(20).toString('hex')],
      ['a wrong signature', [head, body, of({ jti: 'other' }).split('.')[2]].join('.')],
      ['a wrong issuer', of({ iss: 'https://other.auth0.test/' })],
      ['a wrong audience', of({ aud: 'https://other.example/api' })],
      ['no openid', of({ scope: 'profile email' })],
      ['no scope', of({ scope: undefined })],
      ['a scope of another form', of({ scope: 5 })],
      ['too old', of(ago(245))],
      ['of the future', of(ago(-120))],
      ['an iat of another form', of({ iat: ago(0).iat + 0.5 })],
      ['expired', of({ exp: ago(1).iat })],
      ['longer than the service takes', of({ more: 'x'.repeat(8 * 1024) })],
      ['another client', of({ azp: 'other-client' })],
      ['a machine', of({ gty: 'client-credentials' })],
      ['another account', of({}, BOB_GITHUB), { error: ANOTHER }],
    ]) {
      const answer = await connect(alice, token, options);
      const refused = { error, code: 'sign_in_again' };
      assert.deepEqual([answer.status, answer.body], [403, refused], what);
      assert.equal(answer.headers.get('x-threatlint-auth'), null, what);
    }
    assert.deepEqual([callsOf(TICKET).length, logs.length], before);
    assert.equal(await openIn(alice), acme.id);
  });

  it('Scenario: Given a sign-in service that does not answer, when an owner connects with a fresh sign-in, then 503 says to try later and the log says why, and it works once the service answers', async t => {
    const { alice, callsOf, connect, logs, signInService, tokenOf } = await owner(t);
    // Past the ten minutes for which the SDK keeps what it knows of the service.
    const start = Date.now();
    t.mock.method(Date, 'now', () => start + 11 * 60_000);
    const token = tokenOf(ALICE_GITHUB, { claims: { ...ago(0), exp: ago(-600).iat } });
    const [tickets, lines] = [callsOf(TICKET).length, logs.length];
    const failures = [
      () => {
        throw new TypeError('fetch failed');
      },
      () => new Response(null, { status: 503 }),
      address => (address.includes('jwks') ? new Response(null, { status: 429 }) : null),
    ];
    for (const fail of failures) {
      signInService.fail = fail;
      const { status, body } = await connect(alice, token);
      assert.deepEqual([status, body.code], [503, 'sign_in_unavailable'], String(fail));
      assert.equal(body.error, 'Your sign-in could not be checked just now. Try again shortly.');
    }
    assert.equal(callsOf(TICKET).length, tickets);
    const line =
      'Organizations: a sign-in could not be checked, as the sign-in service did not answer.';
    assert.deepEqual(logs.slice(lines), Array(failures.length).fill(line));
    signInService.fail = null;
    assert.equal((await connect(alice, token)).status, 200);
  });

  it('Scenario: Given a fresh sign-in, when the request comes without a session or from the page of another profile, then it is refused before the token is looked at', async t => {
    const { alice, at, connect, tokenOf } = await owner(t);
    const bad = tokenOf(BOB_GITHUB);
    assert.equal((await connect(at(null), bad)).status, 401);
    const headers = { 'X-Threatlint-Profile': crypto.randomUUID() };
    const { status, body } = await connect(alice, bad, { headers });
    assert.deepEqual([status, body.code], [409, 'profile_changed']);
  });

  it('Scenario: Given somebody who signed in without GitHub, when they connect with a fresh sign-in, then they are told to use GitHub', async t => {
    const { connect, signIn, tokenOf } = await owner(t);
    const { status, body } = await connect(await signIn(SSO), tokenOf(SSO));
    assert.deepEqual([status, body.code], [409, 'github_needed']);
  });

  it('Scenario: Given four connects that wait for GitHub, when somebody signs in, then they get in', async t => {
    const { acme, alice, callsOf, connect, enter, signIn, stub, tokenOf } = await owner(t);
    const browsers = [alice];
    while (browsers.length < 4) browsers.push(await enter(ALICE_GITHUB, acme));
    const before = callsOf(LINK).length;
    const held = stub.hold(LINK);
    const waiting = browsers.map(browser => connect(browser, tokenOf(ALICE_GITHUB)));
    await until(() => callsOf(LINK).length === before + 4, 'the four connects');
    assert.equal((await signIn(CAROL_GITHUB)).answer.status, 200);
    held.release();
    const statuses = (await Promise.all(waiting)).map(({ status }) => status);
    assert.deepEqual(statuses.sort(), [200, 409, 409, 409]);
  });
});

describe('Feature: the edges of the organization routes', () => {
  it('Scenario: Given requests that are not the page’s own, when they come, then none reaches the modules or a worker', async t => {
    const { acme, beta, enter, workers, callsOf } = await acmeAndBeta(t);
    const alice = await enter(ALICE_GITHUB, acme);
    workers.acquired.length = 0;
    const [opens, tickets] = [OPEN, TICKET].map(name => callsOf(name).length);
    const json = { organization: beta.id };
    const foreign = { json, headers: { Origin: 'https://evil.example' } };
    assert.equal((await alice.get(`${STEP}/open`, foreign)).status, 403);
    for (const options of [
      { json, headers: { 'x-threatlint-profile': crypto.randomUUID() } },
      { json, route: `${STEP}/open?_profile=${crypto.randomUUID()}` },
    ]) {
      const { status, body } = await alice.get(options.route ?? `${STEP}/open`, options);
      assert.deepEqual([status, body.code], [409, 'profile_changed']);
    }
    const large = await alice.post(`${STEP}/open`, { organization: 'x'.repeat(9000) });
    assert.equal(large.status, 413);
    for (const route of ['sync', 'sign-in', 'consent', 'nothing', 'organizations'])
      assert.equal((await alice.post(`${SHARED}/${route}`)).status, 404, route);
    assert.equal((await alice.post('/API/Shared-Library/consent')).status, 404);
    assert.deepEqual(
      [workers.acquired, callsOf(OPEN).length, callsOf(TICKET).length],
      [[], opens, tickets],
    );
  });

  it('Scenario: Given an address of an organization, when it is opened, then only the session’s own is served, and every other one goes to the sign-in page alike', async t => {
    const { acme, beta, enter, call } = await acmeAndBeta(t);
    const alice = await enter(ALICE_GITHUB, acme);
    assert.equal((await alice.get(`/c/${acme.slug}/`)).status, 200);
    const inside = await alice.get(`/c/${acme.slug}/login`);
    assert.equal(inside.headers.get('location'), `/c/${acme.slug}/`);
    for (const answer of [
      await alice.get(`/c/${beta.slug}/`),
      await alice.get('/c/nothing/'),
      await call(`/c/${acme.slug}/`),
    ])
      assert.deepEqual([answer.status, answer.headers.get('location')], [302, '/login']);
  });

  it('Scenario: Given many steps of one person, when a hundred are used up, then 429 in every organization of theirs, and the page’s own refresh goes on', async t => {
    const { acme, enter, signIn } = await acmeAndBeta(t);
    const bob = await signIn(BOB_GITHUB);
    // Refused by the form of the id, before the project is asked.
    for (let n = 0; n < 99; n++)
      assert.equal((await bob.post(`${STEP}/decline`, { organization: 'no' })).status, 400);
    const opened = await bob.post(`${STEP}/open`, { organization: acme.id });
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
    const full = await bob.post(`${STEP}/decline`, { organization: 'no' });
    assert.deepEqual([full.status, full.headers.get('retry-after')], [429, '900']);
    assert.equal((await bob.post(`${STEP}/refresh`)).status, 200);
    assert.equal((await enter(ALICE_GITHUB, acme)).user.company, undefined);
  });

  it('Scenario: Given a saved connection and an open socket of a removed member, when the project does not answer about them, then their worker is handed none, and a stopped one is not started', async t => {
    const { acme, enter, workers, stub, web, advance } = await acmeAndBeta(t);
    const [alice, bob] = [await enter(ALICE_GITHUB, acme), await enter(BOB_GITHUB, acme)];
    const { id } = (await bob.get('/auth/session')).body.user;
    const save = name =>
      alice.post('/api/management/connections', {
        ...{ name, kind: 'scm', provider: 'github', organization: 'acme' },
        token: crypto.randomBytes(20).toString('hex'),
      });
    assert.equal((await save('First')).status, 200);
    assert.equal((await bob.socket()).status, 101);
    await until(() => workers.handed.get(id)?.length === 1, 'the first hand-over');
    stub.failures[ACCESS] = ({ body }) =>
      String(body.p_actor) === BOB_GITHUB.githubId ? DOWN() : null;
    advance(4000);
    assert.equal((await save('Second')).status, 200);
    await until(() => workers.handed.get(id)?.length === 0, 'the empty hand-over');
    await web.workers.stopProfile(id);
    workers.acquired.length = 0;
    delete stub.failures[ACCESS];
    assert.equal((await save('Third')).status, 200);
    await alice.get('/api/scans');
    assert.equal(workers.acquired.includes(id), false);
  });

  it('Scenario: Given an administrator whose change waits behind another one, when they are removed, then it is refused when its turn comes', async t => {
    const { project, acme, enter } = await acmeAndBeta(t);
    project.member(acme, CAROL_GITHUB, 'administrator');
    const [alice, carol] = [await enter(ALICE_GITHUB, acme), await enter(CAROL_GITHUB, acme)];
    const connections = '/api/management/connections';
    const row = name => ({
      ...{ name, kind: 'scm', provider: 'github', organization: 'acme' },
      token: crypto.randomBytes(20).toString('hex'),
    });
    const { connection } = (await alice.post(connections, row('First'))).body;
    let release;
    const asked = new Promise(resolve => {
      t.mock.method(trackers, 'testConnection', () => {
        resolve();
        return new Promise(done => (release = done));
      });
    });
    const testing = alice.post(`${connections}/${connection.id}/test`);
    await asked;
    const waiting = carol.post(connections, row('Planted'));
    assert.equal((await carol.get(connections)).status, 200);
    const member = { githubId: CAROL_GITHUB.githubId };
    const removed = await alice.post(`${SHARED}/members/remove`, { organization: acme.id, member });
    assert.equal(removed.status, 200, JSON.stringify(removed.body));
    release({ ok: true });
    assert.equal((await testing).status, 200);
    const { status, body } = await waiting;
    assert.deepEqual([status, body], [401, { error: 'Sign in to continue' }]);
    const names = (await alice.get(connections)).body.connections.map(({ name }) => name);
    assert.deepEqual(names, ['First']);
  });

  it('Scenario: Given a gateway that still has organizations of Auth0, when it starts with the switch, then it says why it does not until they are set aside', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-switch-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const start = companies =>
      createWebApp({
        ...{ directory, origin: 'http://127.0.0.1:4100', mode: 'process', companies },
        ...{ workers: { close: async () => {} }, supabaseUsers: false, log: () => {} },
        auth0: { domain: 'tenant.auth0.test', clientId: 'c', audience: 'https://a.example/api' },
        webOrganizations: {
          config: { url: 'https://p.example', key: 'k', host: 'p.example', database: {} },
        },
      });
    const refused = { message: /still has organizations of Auth0/ };
    const seeded = [{ slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' }];
    for (let again = 0; again < 2; again++) assert.throws(() => start(seeded), refused);
    // docs/web-app.md, "Set organizations aside": no seeds, and the saved list has another name.
    const list = path.join(directory, 'organizations.json');
    const beta = { slug: 'beta', name: 'Beta', organizationId: 'org_Beta123' };
    fs.writeFileSync(list, JSON.stringify({ version: 1, companies: [beta] }));
    assert.throws(() => start([]), refused);
    fs.renameSync(list, `${list}.auth0`);
    await start([]).close();
    assert.equal(fs.existsSync(list), false);
  });
});
