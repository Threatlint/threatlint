'use strict';

/**
 * Specification of gateway session liveness (web/lib/gateway/live-sessions.cjs) over fakes: the current
 * company of a session, the cached organization membership check, and the sweep that closes WebSocket
 * tunnels whose session or role no longer allows them.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createLiveSessions } = require('../lib/gateway/live-sessions.cjs');
const { createMembership } = require('../lib/gateway/membership.cjs');
const { createAccessControl } = require('../lib/rbac.cjs');
const { createAuth } = require('../lib/web-auth.cjs');

const ISSUER = 'https://tenant.auth0.test/';
const ACME = { slug: 'acme', organizationId: 'org_Acme' };

function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

/** Fakes for auth, companies, organizations and access, with a request per profile id. */
function fakes({ member = async () => true, available = true } = {}) {
  const state = { closing: false, revoked: [], memberCalls: [], roles: new Map() };
  const sessions = new Map();
  const auth = {
    authenticate: req => sessions.get(req.profile) || null,
    identity: id => ({ issuer: ISSUER, subject: `github|${id}` }),
    revoke: identity => state.revoked.push(identity),
  };
  const companies = { forOrganization: id => (id === ACME.organizationId ? ACME : null) };
  const organizations = {
    available,
    member: (identity, organizationId) => {
      state.memberCalls.push([identity.subject, organizationId]);
      return member(identity, organizationId);
    },
  };
  const access = {
    permissionsFor: user => {
      const role = state.roles.get(user.id) || 'analyst';
      if (role === 'broken') throw new Error('broken role store');
      return { role, permissions: { review: role !== 'viewer' } };
    },
  };
  /** Signs a profile in; company members carry a stale copy of the company that activeSession refreshes. */
  function signIn(id, { company = true } = {}) {
    sessions.set(id, {
      user: { id, ...(company ? { company: { organizationId: ACME.organizationId } } : {}) },
    });
    return { profile: id };
  }
  const signOut = id => sessions.delete(id);
  return {
    state,
    signIn,
    signOut,
    deps: { auth, companies, organizations, access, isClosing: () => state.closing },
  };
}

function live(t, deps) {
  const sessions = createLiveSessions(deps);
  t.after(() => sessions.stopSweep());
  return sessions;
}

function tunnel(req) {
  const value = {
    req,
    socket: {
      destroyed: false,
      destroy() {
        this.destroyed = true;
      },
    },
    upstream: {
      destroyed: false,
      destroy() {
        this.destroyed = true;
      },
    },
  };
  return value;
}

/** Workers that run for the given users, work in those `working` names, and the ids that were stopped. */
function running(...users) {
  const entries = new Map(users.map(user => [user.id, user]));
  const stopped = [];
  const working = new Set();
  let leases = 0;
  return {
    stopped,
    working,
    openLeases: () => leases,
    add: user => entries.set(user.id, user),
    remove: id => entries.delete(id),
    workers: {
      runningIds: () => [...entries.keys()],
      leaseIfReady(id) {
        if (!entries.has(id)) return null;
        leases++;
        return { worker: {}, user: entries.get(id), release: () => leases-- };
      },
      isWorking: async id => working.has(id),
      async stopProfile(id) {
        stopped.push(id);
        return entries.delete(id);
      },
    },
  };
}

describe('Feature: active sessions carry the current company', () => {
  it('Scenario: Given a personal session when it is read then it is returned unchanged', t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const req = world.signIn('alice', { company: false });
    assert.deepEqual(sessions.activeSession(req), { user: { id: 'alice' } });
  });

  it('Scenario: Given a company session when it is read then the company comes from the company store, and an unknown company gives null', t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    assert.deepEqual(sessions.activeSession(req).user.company, ACME);
    world.deps.companies.forOrganization = () => null;
    assert.equal(sessions.activeSession(req), null);
  });

  it('Scenario: Given no session when it is read then null is returned', t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    assert.equal(sessions.activeSession({ profile: 'nobody' }), null);
  });
});

describe('Feature: verified sessions check organization membership', () => {
  it('Scenario: Given a company member when verified twice then Management is asked once, and fresh asks again', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    assert.equal((await sessions.verifiedSession(req)).user.id, 'bob');
    assert.equal((await sessions.verifiedSession(req)).user.id, 'bob');
    assert.equal(world.state.memberCalls.length, 1);
    await sessions.verifiedSession(req, { fresh: true });
    assert.equal(world.state.memberCalls.length, 2);
  });

  it('Scenario: Given an injected clock at T when a member is verified before T+5000 and at T+5000 then Management is asked once and then again', async t => {
    let time = 1_000_000;
    const world = fakes();
    const sessions = live(t, { ...world.deps, now: () => time });
    const req = world.signIn('bob');
    await sessions.verifiedSession(req);
    time += 4999;
    await sessions.verifiedSession(req);
    assert.equal(world.state.memberCalls.length, 1);
    time += 1;
    await sessions.verifiedSession(req);
    assert.equal(world.state.memberCalls.length, 2);
  });

  it('Scenario: Given an injected clock when a cached check has expired and another identity is verified then the expired check is pruned and asked again later', async t => {
    let time = 0;
    const world = fakes();
    const sessions = live(t, { ...world.deps, now: () => time });
    await sessions.verifiedSession(world.signIn('bob'));
    time += 5000;
    await sessions.verifiedSession(world.signIn('carol'));
    await sessions.verifiedSession(world.signIn('bob'));
    assert.deepEqual(
      world.state.memberCalls.map(([subject]) => subject),
      ['github|bob', 'github|carol', 'github|bob'],
    );
  });

  it('Scenario: Given a cached membership when forgetMemberships() runs then the next verification asks Management again', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    await sessions.verifiedSession(req);
    sessions.forgetMemberships();
    await sessions.verifiedSession(req);
    assert.equal(world.state.memberCalls.length, 2);
    assert.equal('membershipChecks' in sessions, false, 'the cache itself is not exposed');
  });

  it('Scenario: Given concurrent verifications of one member when the check is pending then they share one Management call', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    const both = Promise.all([sessions.verifiedSession(req), sessions.verifiedSession(req)]);
    gate.resolve(true);
    const [first, second] = await both;
    assert.equal(first.user.id, 'bob');
    assert.equal(second.user.id, 'bob');
    assert.equal(world.state.memberCalls.length, 1);
  });

  it('Scenario: Given a personal session or no Management when verified then no membership call is made', async t => {
    const world = fakes({ available: false });
    const sessions = live(t, world.deps);
    assert.equal((await sessions.verifiedSession(world.signIn('bob'))).user.id, 'bob');
    assert.equal(
      (await sessions.verifiedSession(world.signIn('alice', { company: false }))).user.id,
      'alice',
    );
    assert.deepEqual(world.state.memberCalls, []);
  });

  it('Scenario: Given a member that Management no longer lists when verified then the identity is revoked for that organization and the result is null', async t => {
    const world = fakes({ member: async () => false });
    const sessions = live(t, world.deps);
    assert.equal(await sessions.verifiedSession(world.signIn('bob')), null);
    assert.deepEqual(world.state.revoked, [
      { issuer: ISSUER, subject: 'github|bob', organizationId: ACME.organizationId },
    ]);
  });

  it('Scenario: Given the gateway closing before or during verification then the result is null', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    const pending = sessions.verifiedSession(req);
    world.state.closing = true;
    gate.resolve(true);
    assert.equal(await pending, null);
    assert.equal(await sessions.verifiedSession(req), null);
    assert.deepEqual(world.state.revoked, []);
  });

  it('Scenario: Given a session revoked while Management answers when verified then the re-read session is null', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    const req = world.signIn('bob');
    const pending = sessions.verifiedSession(req);
    world.signOut('bob');
    gate.resolve(true);
    assert.equal(await pending, null);
  });

  it('Scenario: Given 10000 live membership checks when a new identity is verified then it throws the organization-unavailable error, and a cached identity still verifies', async t => {
    // Pending checks are never pruned, so the cap is reached without waiting on the 5 s expiry.
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    const pending = [];
    for (let index = 0; index < 10000; index++)
      pending.push(sessions.verifiedSession(world.signIn(`member${index}`)));
    await assert.rejects(sessions.verifiedSession(world.signIn('late')), error => {
      assert.equal(error.status, 503);
      assert.equal(error.code, 'organization_management_unavailable');
      return true;
    });
    const cached = sessions.verifiedSession(world.signIn('member0'));
    gate.resolve(true);
    assert.equal((await cached).user.id, 'member0');
    await Promise.all(pending);
    assert.equal(world.state.memberCalls.length, 10000);
  });

  it('Scenario: Given an injected membership cap of 3 when a fourth identity is verified then it throws the organization-unavailable error, and a cached identity still verifies', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, { ...world.deps, membershipCap: 3 });
    const pending = [0, 1, 2].map(index =>
      sessions.verifiedSession(world.signIn(`member${index}`)),
    );
    // The refusal comes before any await, so it has settled by the next macrotask; a check that is not
    // refused waits on the gate, and the race reports it instead of hanging.
    const late = await Promise.race([
      sessions.verifiedSession(world.signIn('late')).then(
        () => 'verified',
        error => error,
      ),
      new Promise(resolve => setImmediate(() => resolve('still pending'))),
    ]);
    assert.equal(late.status, 503, String(late));
    assert.equal(late.code, 'organization_management_unavailable');
    const cached = sessions.verifiedSession(world.signIn('member0'));
    gate.resolve(true);
    assert.equal((await cached).user.id, 'member0');
    await Promise.all(pending);
    assert.equal(world.state.memberCalls.length, 3);
  });
});

describe('Feature: a background library sync publishes only for a current company member', () => {
  // The profile a worker was last acquired for: no request and no session cookie come with it.
  const bob = Object.freeze({
    id: 'bob',
    displayName: 'Bob',
    company: Object.freeze({ organizationId: ACME.organizationId }),
  });

  it('Scenario: Given a personal profile when a background sync asks then it may publish without a membership call', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    assert.equal(await sessions.mayPublish({ id: 'alice' }), true);
    assert.deepEqual(world.state.memberCalls, []);
  });

  it('Scenario: Given a company member when a background sync asks twice and a request is verified then each may proceed on one shared, cached Management call', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    assert.equal(await sessions.mayPublish(bob), true);
    assert.equal(await sessions.mayPublish(bob), true);
    assert.equal((await sessions.verifiedSession(world.signIn('bob'))).user.id, 'bob');
    assert.deepEqual(world.state.memberCalls, [['github|bob', ACME.organizationId]]);
  });

  it('Scenario: Given a member that Management no longer lists when a background sync asks then it may not publish and the identity is revoked for that organization', async t => {
    const world = fakes({ member: async () => false });
    const sessions = live(t, world.deps);
    assert.equal(await sessions.mayPublish(bob), false);
    assert.deepEqual(world.state.revoked, [
      { issuer: ISSUER, subject: 'github|bob', organizationId: ACME.organizationId },
    ]);
  });

  it('Scenario: Given no Management when a background sync asks for a member of a registered company then it may publish without a call, and a company that is no longer registered may not', async t => {
    const world = fakes({ available: false });
    const sessions = live(t, world.deps);
    assert.equal(await sessions.mayPublish(bob), true);
    assert.equal(
      await sessions.mayPublish({ ...bob, company: { organizationId: 'org_Gone' } }),
      false,
    );
    assert.deepEqual(world.state.memberCalls, []);
  });

  it('Scenario: Given Management failing, an unknown identity, no profile id, or the gateway closing before or during the check when a background sync asks then it may not publish and nothing is revoked', async t => {
    const failing = fakes({
      member: async () => {
        throw new Error('Management unavailable');
      },
    });
    const sessions = live(t, failing.deps);
    assert.equal(await sessions.mayPublish(bob), false, 'Management failed');
    assert.equal(await sessions.mayPublish({}), false, 'no profile id');
    failing.deps.auth.identity = () => null;
    assert.equal(await sessions.mayPublish(bob), false, 'unknown identity');
    failing.state.closing = true;
    assert.equal(await sessions.mayPublish({ id: 'alice' }), false, 'closing');
    assert.deepEqual(failing.state.revoked, []);

    const gate = deferred();
    const answering = fakes({ member: () => gate.promise });
    const during = live(t, answering.deps);
    const pending = during.mayPublish(bob);
    answering.state.closing = true;
    gate.resolve(false);
    assert.equal(await pending, false, 'closed while Management answered');
    assert.deepEqual(answering.state.revoked, []);
  });
});

describe('Feature: the tunnel sweep closes sockets that lost their session or role', () => {
  it('Scenario: Given a tracked tunnel whose session was revoked locally when the sweep runs then its socket and upstream are destroyed before any verification resolves', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    const kept = tunnel(world.signIn('alice', { company: false })),
      revoked = tunnel(world.signIn('bob'));
    sessions.trackTunnel(kept);
    sessions.trackTunnel(revoked);
    world.signOut('bob');
    const sweeping = sessions.expireTunnels();
    assert.equal(revoked.socket.destroyed, true);
    assert.equal(revoked.upstream.destroyed, true);
    assert.equal(kept.socket.destroyed, false);
    gate.resolve(true);
    await sweeping;
  });

  it('Scenario: Given a tunnel whose role store throws or whose member was demoted to viewer when the sweep runs then the tunnel is closed', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const broken = tunnel(world.signIn('carol')),
      demoted = tunnel(world.signIn('dave'));
    sessions.trackTunnel(broken);
    sessions.trackTunnel(demoted);
    world.state.roles.set('carol', 'broken');
    world.state.roles.set('dave', 'viewer');
    await sessions.expireTunnels();
    assert.equal(broken.socket.destroyed, true);
    assert.equal(demoted.socket.destroyed, true);
  });

  it('Scenario: Given a sweep whose verification is still running when a second sweep starts then the second does only the synchronous pass', async t => {
    const gate = deferred();
    const world = fakes({ member: () => gate.promise });
    const sessions = live(t, world.deps);
    sessions.trackTunnel(tunnel(world.signIn('bob')));
    const first = sessions.expireTunnels();
    await sessions.expireTunnels();
    assert.equal(world.state.memberCalls.length, 1);
    gate.resolve(true);
    await first;
  });

  it('Scenario: Given a member that Management no longer lists when the sweep verifies then the tunnel is closed', async t => {
    const world = fakes({ member: async () => false });
    const sessions = live(t, world.deps);
    const removed = tunnel(world.signIn('bob'));
    sessions.trackTunnel(removed);
    await sessions.expireTunnels();
    assert.equal(removed.socket.destroyed, true);
  });

  it('Scenario: Given a tunnel tracked with trackTunnel when its session is revoked then the sweep closes it, and once untracked a sweep leaves it alone', async t => {
    const world = fakes();
    const sessions = live(t, world.deps);
    const swept = tunnel(world.signIn('bob')),
      left = tunnel(world.signIn('carol'));
    const untrackSwept = sessions.trackTunnel(swept);
    const untrackLeft = sessions.trackTunnel(left);
    untrackLeft();
    world.signOut('bob');
    world.signOut('carol');
    await sessions.expireTunnels();
    assert.equal(swept.socket.destroyed, true);
    assert.equal(left.socket.destroyed, false, 'an untracked tunnel is not swept');
    untrackSwept();
    sessions.closeTunnels();
    assert.equal(left.socket.destroyed, false, 'closeTunnels skips an untracked tunnel');
  });

  it('Scenario: Given an injected 20 ms sweep when a tracked session is revoked then the interval closes its tunnel without an explicit sweep', async t => {
    const world = fakes();
    const sessions = live(t, { ...world.deps, sweepMs: 20 });
    const revoked = tunnel(world.signIn('bob'));
    sessions.trackTunnel(revoked);
    world.signOut('bob');
    const started = Date.now();
    while (!revoked.socket.destroyed && Date.now() - started < 500)
      await new Promise(resolve => setTimeout(resolve, 5));
    assert.equal(revoked.socket.destroyed, true, 'the 20 ms interval swept the tunnel');
  });

  it('Scenario: Given new live sessions when they are created then the sweep interval does not keep the process alive', t => {
    const timers = () => process.getActiveResourcesInfo().filter(kind => kind === 'Timeout').length;
    const before = timers();
    live(t, fakes().deps);
    assert.equal(timers(), before);
  });

  it('Scenario: Given tracked tunnels when closeTunnels() runs then every socket and upstream is destroyed synchronously, without verification', t => {
    const world = fakes({ member: () => new Promise(() => {}) });
    const sessions = live(t, world.deps);
    const first = tunnel(world.signIn('bob')),
      second = tunnel(world.signIn('alice', { company: false }));
    second.upstream = null;
    sessions.trackTunnel(first);
    sessions.trackTunnel(second);
    sessions.closeTunnels();
    assert.equal(first.socket.destroyed, true);
    assert.equal(first.upstream.destroyed, true);
    assert.equal(second.socket.destroyed, true);
    assert.deepEqual(world.state.memberCalls, []);
  });

  it('Scenario: Given an injected 20 ms sweep when stopSweep() runs then a revoked tunnel is no longer swept by the interval', async t => {
    const world = fakes();
    const sessions = live(t, { ...world.deps, sweepMs: 20 });
    sessions.stopSweep();
    const revoked = tunnel(world.signIn('bob'));
    sessions.trackTunnel(revoked);
    world.signOut('bob');
    await new Promise(resolve => setTimeout(resolve, 100));
    assert.equal(revoked.socket.destroyed, false);
    assert.equal('sweep' in sessions || 'tunnels' in sessions, false);
  });
});

describe('Feature: work stops when its member may not work in the company any more', () => {
  const member = (id, organizationId = ACME.organizationId) => ({
    id,
    company: { organizationId },
  });

  it('Scenario: Given running workers when the check runs then those of a removed member, a lost membership and a company that is gone stop, that of a viewer only while work runs in it, and nobody else’s', async t => {
    const world = fakes({ member: async identity => identity.subject !== 'github|left' });
    world.state.roles.set('viewer', 'viewer');
    world.state.roles.set('reader', 'viewer');
    const { permissionsFor } = world.deps.access;
    world.deps.access.permissionsFor = user => {
      if (user.id === 'removed') throw Object.assign(new Error('removed'), { status: 403 });
      return permissionsFor(user);
    };
    const work = running(
      member('analyst'),
      member('viewer'),
      member('reader'),
      member('removed'),
      member('left'),
      member('elsewhere', 'org_Gone'),
      { id: 'personal' },
    );
    for (const id of ['analyst', 'viewer', 'personal']) work.working.add(id);
    const sessions = live(t, { ...world.deps, workers: work.workers });
    await sessions.stopLostWork();
    assert.deepEqual(work.stopped, ['viewer', 'removed', 'left', 'elsewhere']);
    assert.equal(work.openLeases(), 0);
  });

  it('Scenario: Given a role store that cannot be read or a membership check that fails when the check runs then no work stops', async t => {
    const world = fakes({
      member: async () => {
        throw new Error('unavailable');
      },
    });
    world.state.roles.set('broken', 'broken');
    const work = running(member('broken'), member('analyst'));
    const sessions = live(t, { ...world.deps, workers: work.workers });
    await sessions.stopLostWork();
    assert.deepEqual(work.stopped, []);
    assert.equal(work.openLeases(), 0);
  });

  it('Scenario: Given a member who becomes a viewer elsewhere when the period passes then their worker stops by itself, and none after stopSweep()', async t => {
    const world = fakes();
    const work = running(member('bob'), member('carol'));
    work.working.add('bob').add('carol');
    const sessions = live(t, { ...world.deps, workers: work.workers, workCheckMs: 10 });
    await new Promise(resolve => setTimeout(resolve, 40));
    assert.deepEqual(work.stopped, []);
    world.state.roles.set('bob', 'viewer');
    const started = Date.now();
    while (!work.stopped.length && Date.now() - started < 1000)
      await new Promise(resolve => setTimeout(resolve, 5));
    assert.deepEqual(work.stopped, ['bob']);
    sessions.stopSweep();
    world.state.roles.set('carol', 'viewer');
    await new Promise(resolve => setTimeout(resolve, 50));
    assert.deepEqual(work.stopped, ['bob']);
  });
});

describe('Feature: what the Supabase project says of a member holds for sessions, sockets, publishing and work', () => {
  const HOUR = 60 * 60_000;
  const ALICE = '1000001';
  const BOB = '1000002';
  const BETA = 'org_Beta';
  const MEMBER = {
    ...{ access: 'member', role: 'administrator', suspended: false },
    ...{ slug: 'acme', name: 'Acme' },
  };
  const FAILS = () => Promise.reject(new Error('gone'));
  const HANGS = () => new Promise(() => {});

  /** Real sessions, roles and remembered answers over a project that answers as state.says tells it. */
  function world(t) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-live-members-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const state = { asked: [], looked: [], rounds: 0, time: 1_000_000, github: async () => false };
    const answers = new Map();
    const says = (person, answer, organization = ACME.organizationId) =>
      answers.set(`${person} ${organization}`, answer);
    const auth = createAuth({ directory });
    const link = {
      forPerson: person => ({
        async access(organization) {
          state.asked.push([person, organization]);
          const answer = answers.get(`${person} ${organization}`) ?? MEMBER;
          return typeof answer === 'function' ? answer() : answer;
        },
      }),
    };
    const membership = createMembership({ link, auth, issuer: ISSUER, now: () => state.time });
    const access = createAccessControl({
      ...{ directory, adminSubjects: [`github|${BOB}`], issuer: ISSUER, membership },
    });
    const freshness = {
      look: person => {
        state.looked.push(person);
        return state.github();
      },
      round: async () => (state.rounds += 1),
    };
    const work = running();
    const sessions = live(t, {
      ...{ auth, access, membership, freshness, workers: work.workers, isClosing: () => false },
      ...{ companies: null, organizations: null, stopWaitMs: 50 },
    });
    /** Signs a person in, with an open socket and a worker in which work runs; without an organization for null. */
    async function enter(person, organizationId = ACME.organizationId, provider = 'github') {
      const company = organizationId ? { slug: 'old', name: 'Old', organizationId } : undefined;
      const { token } = auth.establish({
        ...{ issuer: ISSUER, subject: `${provider}|${person}`, email: '', displayName: person },
        ...{ expiresAt: Date.now() + HOUR, company },
      });
      const req = { headers: { cookie: `threatlint_session=${token}` } };
      const { user, tokenHash } = auth.authenticate(req);
      const socket = tunnel(req);
      if (provider === 'github') await sessions.verifiedSession(req);
      sessions.trackTunnel(socket);
      work.add(user);
      work.working.add(user.id);
      const isLive = () => auth.isLive(tokenHash);
      return { req, user, tokenHash, isLive, isOpen: () => !socket.socket.destroyed };
    }
    const advance = ms => (state.time += ms);
    return { state, says, auth, access, sessions, work, enter, advance, directory };
  }

  const ROWS = [
    { what: 'an administrator', answer: MEMBER, session: 'administrator', publishes: true },
    {
      ...{ what: 'an analyst', answer: { ...MEMBER, role: 'analyst' } },
      ...{ session: 'analyst', publishes: true },
    },
    {
      ...{ what: 'a viewer', answer: { ...MEMBER, role: 'viewer' }, session: 'viewer' },
      ...{ publishes: true, socketCloses: true, workStops: true },
    },
    {
      ...{ what: 'a suspended administrator', answer: { ...MEMBER, suspended: true } },
      ...{ session: 'administrator', socketCloses: true, workStops: true },
    },
    {
      what: 'a viewer of a suspended organization',
      answer: { ...MEMBER, role: 'viewer', suspended: true },
      ...{ session: 'viewer', socketCloses: true, workStops: true },
    },
    ...['not_accepted', 'lost'].map(word => ({
      ...{ what: word, answer: { access: word }, session: null, ends: true },
      ...{ socketCloses: true, workStops: true },
    })),
    {
      ...{ what: 'paused', answer: { access: 'paused' }, socketCloses: true, stopsInAnHour: true },
      refusal: { status: 409, code: 'paused', message: /member of Acme\./ },
    },
    ...[
      ['no answer', FAILS],
      ['a bad answer', { access: 'yes' }],
      [
        'a refusal of the database',
        () => Promise.reject(Object.assign(new Error(), { status: 403 })),
      ],
    ].map(([what, answer]) => ({
      ...{ what, answer, stopsInAnHour: true, refusal: { status: 503, code: 'access_unknown' } },
    })),
  ];
  for (const row of ROWS)
    it(`Scenario: Given ${row.what}, when a member's session, socket, sync and work are checked, then each does what the table says`, async t => {
      const { answer, session, refusal, ends = false } = row;
      const inPlace = async () => {
        const place = world(t);
        const alice = await place.enter(ALICE);
        place.says(ALICE, answer);
        place.advance(3000);
        return { ...place, alice };
      };
      const [request, sweep, sync, check] = await Promise.all([1, 2, 3, 4].map(inPlace));

      const asking = request.sessions.verifiedSession(request.alice.req);
      if (refusal) await assert.rejects(asking, refusal);
      else if (session) {
        const { user } = await asking;
        assert.deepEqual(user.company, { ...ACME, name: 'Acme' });
        assert.equal(request.access.permissionsFor(user).role, session);
      } else assert.equal(await asking, null);

      await sweep.sessions.expireTunnels();
      assert.equal(sweep.alice.isOpen(), !row.socketCloses, 'socket');

      assert.equal(await sync.sessions.mayPublish(sync.alice.user), row.publishes ?? false);

      await check.sessions.stopLostWork();
      assert.equal(check.work.stopped.length, row.workStops ? 1 : 0, 'work');
      check.advance(HOUR);
      await check.sessions.stopLostWork();
      assert.equal(
        check.work.stopped.length,
        row.workStops || row.stopsInAnHour ? 1 : 0,
        'an hour',
      );
      assert.equal(check.work.openLeases(), 0);
      assert.equal(check.state.rounds, 2, 'GitHub is asked at each check');

      for (const place of [request, sweep, sync, check]) assert.equal(place.alice.isLive(), !ends);
    });

  it('Scenario: Given a viewer without running work, when the check runs, then their worker goes on, also in a suspended organization', async t => {
    const { says, enter, work, sessions, advance } = world(t);
    await enter(ALICE);
    await enter(BOB);
    work.working.clear();
    says(ALICE, { ...MEMBER, role: 'viewer' });
    says(BOB, { ...MEMBER, role: 'viewer', suspended: true });
    advance(3000);
    await sessions.stopLostWork();
    assert.deepEqual(work.stopped, []);
  });

  for (const [how, hear] of [
    ['a request', ({ sessions, analyst }) => sessions.verifiedSession(analyst.req)],
    ['the check of the sockets', ({ sessions }) => sessions.expireTunnels()],
    ['a sync', ({ sessions, analyst }) => sessions.mayPublish(analyst.user)],
    ['the check of the workers', ({ sessions }) => sessions.stopLostWork()],
    ['a change that is looked at', ({ sessions }) => sessions.recheck(ACME.organizationId)],
  ])
    it(`Scenario: Given an analyst whose organization is suspended, when ${how} hears of it first, then their worker ends once although nothing runs in it, one that starts later works on, and the next suspension ends that`, async t => {
      const place = world(t);
      const { says, enter, sessions, work, advance } = place;
      const analyst = await enter(ALICE);
      const { id } = analyst.user;
      work.working.clear();
      const answer = { ...MEMBER, role: 'analyst' };
      says(ALICE, { ...answer, suspended: true });
      advance(3000);
      await hear({ ...place, analyst });
      assert.deepEqual(work.stopped, [id]);
      // A clone is allowed there, and runs in a worker that has just started.
      work.add(analyst.user);
      work.working.add(id);
      const laterChecks = async () => {
        advance(3000);
        await sessions.verifiedSession(analyst.req);
        await sessions.stopLostWork();
        await sessions.recheck(ACME.organizationId);
      };
      await laterChecks();
      // No answer and a pause say nothing about the suspension.
      for (const unclear of [{ access: 'paused' }, FAILS]) {
        says(ALICE, unclear);
        advance(3000);
        await sessions.stopLostWork();
      }
      says(ALICE, { ...answer, suspended: true });
      await laterChecks();
      assert.deepEqual(work.stopped, [id]);
      says(ALICE, answer);
      await laterChecks();
      says(ALICE, { ...answer, suspended: true });
      await laterChecks();
      assert.deepEqual(work.stopped, [id, id]);
      assert.equal(work.openLeases(), 0);
    });

  for (const [how, stop] of [
    ['answers that it did not', async () => false],
    ['fails', () => Promise.reject(new Error('no answer'))],
  ])
    it(`Scenario: Given a suspension, when the stop of a worker ${how}, then it is tried again, and requests go on meanwhile`, async t => {
      const { says, enter, sessions, work, advance } = world(t);
      const alice = await enter(ALICE);
      const { stopProfile } = work.workers;
      let tries = 0;
      work.workers.stopProfile = id => (++tries === 1 ? stop() : stopProfile(id));
      says(ALICE, { ...MEMBER, suspended: true });
      advance(3000);
      assert.equal((await sessions.verifiedSession(alice.req)).user.id, alice.user.id);
      await new Promise(setImmediate);
      await sessions.stopLostWork();
      assert.deepEqual([tries, work.stopped], [2, [alice.user.id]]);
    });

  it('Scenario: Given a sign-in without GitHub that says it is in an organization, when it is used, then it ends and nobody is asked', async t => {
    const { enter, sessions, state } = world(t);
    const sso = await enter('acme|sso', undefined, 'samlp');
    assert.equal(await sessions.verifiedSession(sso.req), null);
    assert.equal(sso.isLive(), false);
    assert.deepEqual(state.asked, []);
  });

  it('Scenario: Given a paused member, when GitHub confirms them, then the request goes on, and without an answer it does not', async t => {
    const { says, enter, sessions, state, advance } = world(t);
    const alice = await enter(ALICE);
    says(ALICE, { access: 'paused' });
    advance(3000);
    await assert.rejects(sessions.verifiedSession(alice.req), { code: 'paused' });
    state.github = async () => {
      says(ALICE, MEMBER);
      return true;
    };
    assert.equal((await sessions.verifiedSession(alice.req)).user.id, alice.user.id);
    assert.deepEqual(state.looked, [ALICE, ALICE]);
  });

  it('Scenario: Given a paused member whose page asks for much at once, when GitHub was asked, then the project is asked once for all of it', async t => {
    const { says, enter, sessions, state, advance } = world(t);
    const alice = await enter(ALICE);
    says(ALICE, { access: 'paused' });
    advance(3000);
    const gate = deferred();
    state.github = () => gate.promise;
    state.asked.length = 0;
    const asking = Array.from({ length: 20 }, () => sessions.verifiedSession(alice.req));
    const answers = Promise.allSettled(asking);
    await new Promise(setImmediate);
    says(ALICE, MEMBER);
    gate.resolve(true);
    assert.ok((await answers).every(({ value }) => value?.user.id === alice.user.id));
    assert.deepEqual([state.looked.length, state.asked.length], [1, 2]);
  });

  it('Scenario: Given a session store that cannot be written, when a member is lost, then their socket and work end all the same, and they get no answer', async t => {
    const { says, enter, sessions, work, advance, auth } = world(t);
    const [alice, bob] = [await enter(ALICE), await enter(BOB)];
    auth.revoke = () => {
      throw new Error('disk full');
    };
    for (const person of [ALICE, BOB]) says(person, { access: 'lost' });
    await sessions.recheck(ACME.organizationId);
    assert.deepEqual([alice.isOpen(), bob.isOpen()], [false, false]);
    assert.deepEqual(work.stopped.sort(), [alice.user.id, bob.user.id].sort());
    work.add(alice.user);
    advance(3000);
    await sessions.stopLostWork();
    assert.equal(work.stopped.length, 3);
    assert.equal(await sessions.mayPublish(alice.user), false);
    await assert.rejects(sessions.verifiedSession(alice.req), { message: 'disk full' });
  });

  it('Scenario: Given a suspension that ended, when the member goes on, then everything opens again in the same session', async t => {
    const { says, enter, sessions, access, advance } = world(t);
    const alice = await enter(ALICE);
    says(ALICE, { ...MEMBER, suspended: true });
    advance(3000);
    const { user } = await sessions.verifiedSession(alice.req);
    const { permissions, explanation } = access.permissionsFor(user);
    assert.equal(permissions.review, false);
    assert.match(explanation, /suspended/);
    says(ALICE, MEMBER);
    advance(3000);
    const again = await sessions.verifiedSession(alice.req);
    assert.equal(access.permissionsFor(again.user).permissions.review, true);
  });

  it('Scenario: Given a project that does not answer, when sweeps go on, then a socket stays until the last answer is nine seconds old', async t => {
    const { says, enter, sessions, advance } = world(t);
    const alice = await enter(ALICE);
    says(ALICE, FAILS);
    for (let second = 1; second <= 9; second++) {
      advance(1000);
      await sessions.expireTunnels();
      assert.equal(alice.isOpen(), true, `after ${second} seconds`);
    }
    advance(1000);
    await sessions.expireTunnels();
    assert.equal(alice.isOpen(), false);
    assert.equal(alice.isLive(), true);
  });

  it('Scenario: Given an organization the project never answers about, when a member of another one is removed, then their socket and work end all the same', async t => {
    const { says, enter, sessions, work, advance } = world(t);
    const alice = await enter(ALICE);
    const bob = await enter(BOB, BETA);
    says(ALICE, HANGS);
    says(BOB, { access: 'lost' }, BETA);
    advance(3000);
    void sessions.expireTunnels();
    void sessions.stopLostWork();
    await new Promise(setImmediate);
    assert.deepEqual([alice.isOpen(), bob.isOpen()], [true, false]);
    assert.deepEqual(work.stopped, [bob.user.id]);
  });

  it('Scenario: Given a step of a session, when its person is lost meanwhile, then that session gets 409 and lives until the step ends, and their others end', async t => {
    const { says, enter, sessions, advance } = world(t);
    const [acting, other] = [await enter(ALICE), await enter(ALICE)];
    const gate = deferred();
    const step = sessions.whileChanging(acting, () => gate.promise);
    assert.equal(sessions.isChanging(acting.tokenHash), true);
    says(ALICE, { access: 'lost' });
    advance(3000);
    await assert.rejects(sessions.verifiedSession(acting.req), {
      ...{ status: 409, code: 'profile_changed' },
    });
    assert.deepEqual([acting.isLive(), other.isLive()], [true, false]);
    gate.resolve('done');
    assert.equal(await step, 'done');
    assert.equal(sessions.isChanging(acting.tokenHash), false);
    assert.equal(await sessions.verifiedSession(acting.req), null);
    assert.equal(acting.isLive(), false);
  });

  it('Scenario: Given two steps of one session, when the first replaces the session or fails, then the second is refused or gets its turn', async t => {
    const { enter, sessions, auth } = world(t);
    const alice = await enter(ALICE);
    const order = [];
    const failing = sessions.whileChanging(alice, async () => {
      order.push('fails');
      throw new Error('no');
    });
    const replacing = sessions.whileChanging(alice, () => {
      order.push('replaces');
      return auth.replace(alice.tokenHash, { company: null });
    });
    const late = sessions.whileChanging(alice, () => order.push('late'));
    await assert.rejects(failing, { message: 'no' });
    await replacing;
    await assert.rejects(late, { status: 409, code: 'profile_changed' });
    assert.deepEqual(order, ['fails', 'replaces']);
    assert.equal(sessions.isChanging(alice.tokenHash), false);
  });

  it('Scenario: Given a change in an organization, when it is looked at again, then who lost it is closed and stopped before that answers, a slow stop is not waited for, and other organizations are not asked about', async t => {
    const { says, enter, sessions, state, work } = world(t);
    const [alice, bob] = [await enter(ALICE), await enter(BOB)];
    const elsewhere = await enter(ALICE, BETA);
    const { stopProfile } = work.workers;
    work.workers.stopProfile = id => {
      void stopProfile(id);
      return HANGS();
    };
    says(ALICE, { access: 'lost' });
    state.asked.length = 0;
    await sessions.recheck(ACME.organizationId);
    assert.deepEqual(work.stopped, [alice.user.id]);
    assert.deepEqual(
      [alice, bob, elsewhere].map(({ isOpen }) => isOpen()),
      [false, true, true],
    );
    assert.deepEqual(
      [alice, bob, elsewhere].map(({ isLive }) => isLive()),
      [false, true, true],
    );
    assert.deepEqual(state.asked.sort(), [
      [ALICE, ACME.organizationId],
      [BOB, ACME.organizationId],
    ]);
  });

  it('Scenario: Given somebody who leaves in one browser, when the change is looked at, then the session of their other browser ends although nothing of it is open', async t => {
    const { says, enter, sessions, work } = world(t);
    const acting = await enter(ALICE, BETA);
    const other = await enter(ALICE);
    sessions.closeTunnels();
    work.remove(other.user.id);
    says(ALICE, { access: 'lost' });
    await sessions.whileChanging(acting, () => sessions.recheck(ACME.organizationId));
    assert.deepEqual([acting.isLive(), other.isLive()], [true, false]);
  });

  for (const [where, organizationId] of [
    ['another organization', BETA],
    ['their personal workspace', null],
  ])
    it(`Scenario: Given somebody who acts in ${where}, when a suspended organization of theirs is looked at, then the worker they act in goes on`, async t => {
      const { says, enter, sessions, work, advance } = world(t);
      const acting = await enter(ALICE, organizationId);
      says(ALICE, { ...MEMBER, suspended: true });
      advance(3000);
      await sessions.whileChanging(acting, () => sessions.recheck(ACME.organizationId));
      assert.deepEqual(work.stopped, []);
    });

  it('Scenario: Given somebody who acts in a suspended organization, when another one of theirs is looked at, then the worker that started later is not ended again', async t => {
    const { says, enter, sessions, work, advance } = world(t);
    const acting = await enter(ALICE);
    says(ALICE, { ...MEMBER, suspended: true });
    advance(3000);
    await sessions.verifiedSession(acting.req);
    work.add(acting.user);
    await sessions.whileChanging(acting, () => sessions.recheck(BETA));
    await sessions.verifiedSession(acting.req);
    await sessions.stopLostWork();
    assert.deepEqual(work.stopped, [acting.user.id]);
  });

  it('Scenario: Given roles from the project, when this gateway is asked to keep some of its own, then it writes none and a configured administrator has no say', async t => {
    const { says, enter, access, directory } = world(t);
    const bob = await enter(BOB);
    says(BOB, { ...MEMBER, role: 'viewer' });
    const identity = { issuer: ISSUER, subject: `github|${BOB}` };
    for (const change of [
      () => access.observe(bob.user, identity),
      () => access.update(bob.user, { userId: bob.user.id, role: 'administrator' }),
      () => access.assignIdentity(bob.user, { ...identity, role: 'administrator' }),
      () => access.updateIdentity(bob.user, { ...identity, role: 'administrator' }),
      () => access.removeIdentity(bob.user, identity),
      () => access.grantCreator(identity, bob.user.company),
      () => access.acceptInvitation(identity, bob.user.company, 'administrator'),
      () => access.wasRemoved(identity, bob.user.company),
      () => access.role(bob.user),
    ])
      assert.throws(change, { message: 'The roles of organizations are in the Supabase project' });
    assert.deepEqual(access.access(bob.user).members, []);
    assert.equal(fs.existsSync(path.join(directory, 'management')), false);
  });
});
