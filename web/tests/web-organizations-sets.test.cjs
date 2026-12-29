'use strict';

/**
 * Feature: the shared organization modules for the people of the web app (lib/web-organizations/
 * module-sets.cjs and person-session.cjs): one set for each browser session, which works for that person
 * and that session alone. The project, the link to it and GitHub are helpers/web-organizations.cjs's. What each step of the modules does is tested with them (shared-library-members.test.cjs
 * and its neighbours); this is about what the web app adds: whose set it is, and when it ends.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createGitHubNames } = require('../lib/web-organizations/github-number.cjs');
const { createModuleSets } = require('../lib/web-organizations/module-sets.cjs');
const { ALICE_GITHUB } = require('./helpers/supabase-auth-stub.cjs');
const { callName, BOB_GITHUB, CAROL_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const { until } = require('./helpers/organization-library.cjs');
const { startWebProject } = require('./helpers/web-organizations.cjs');

const MINUTE = 60_000;
const SYNC = callName('threatlint_sync_me');
const MEMBERS = callName('threatlint_members');
const DOWN = { status: 503, body: { message: 'down' } };
const ENDED = { status: 409, code: 'not_signed_in' };
const NO_ANSWER = { status: 503, code: 'library_unavailable' };

/** The web app's part: a project, its link, and browser sessions of people. */
async function webApp(t) {
  const context = await startWebProject(t);
  const { link, lookup, now, log, closers } = context;
  const told = [];
  const sweeps = [];
  /** The browser sessions, by token hash. */
  const sessions = new Map();
  const sets = createModuleSets({
    ...{ link, lookup, names: createGitHubNames({ lookup, now }), project: 'project.example' },
    onAccessChanged: async (org, tokenHash) => void told.push([org, tokenHash]),
    timers: {
      ...{ setTimeout, clearTimeout, clearInterval() {} },
      setInterval: sweep => void sweeps.push(sweep),
    },
    ...{ now, log, isLive: tokenHash => sessions.get(tokenHash).live },
  });
  closers.push(() => sets.close());
  /** A browser session of person with this organization open. */
  function browser(person, organization = null) {
    const session = { tokenHash: crypto.randomBytes(32).toString('hex'), live: true };
    sessions.set(session.tokenHash, session);
    const set = () =>
      sets.setFor({
        ...{ tokenHash: session.tokenHash, githubId: person.githubId, organization },
        isLive: () => session.live,
      });
    return Object.assign(session, {
      set,
      /** The set's modules, once the project has said who the person is. */
      async shared() {
        const { shared } = set();
        await until(() => shared.status().organization?.state === 'ready', 'the first sync');
        return shared;
      },
      end() {
        session.live = false;
        return sets.end(session.tokenHash);
      },
    });
  }
  return {
    ...{ ...context, sets, told, browser },
    sweep: () => sweeps.forEach(sweep => sweep()),
  };
}
const loginsOf = ({ members }) => members.map(({ login }) => login).sort();

describe('Feature: whose set it is', () => {
  it('Scenario: Given a person without an organization, when they sign in, create one and go on in it, then the browser session is told to change, and the next one has it open', async t => {
    const { browser, stub } = await webApp(t);
    const first = browser(ALICE_GITHUB);
    const { shared, openChange } = first.set();
    assert.equal(shared.status().organization.state, 'checking');
    await first.shared();
    const { organization, ...status } = shared.status();
    assert.deepEqual(status, {
      ...{ configured: true, project: 'project.example', method: 'github', state: 'signed_in' },
      schema: '0004',
      person: { githubId: '1000001', login: 'alice-acme', name: 'alice-acme' },
      ...{ active: false, organizations: 0 },
    });
    assert.deepEqual([organization.screen, organization.waiting], ['create', []]);
    assert.equal(openChange(), null);

    const request = crypto.randomUUID();
    const created = await shared.organizations.create({ name: 'Acme', request });
    const { id } = created.organization.active;
    assert.deepEqual(openChange(), { organization: id, isLost: false });
    await first.end();
    assert.equal(shared.status().state, 'signed_out');
    await assert.rejects(shared.members.list(id), ENDED);

    const second = browser(ALICE_GITHUB, id);
    const again = await second.shared();
    assert.equal(again.status().organization.active.name, 'Acme');
    assert.equal(second.set().openChange(), null);
    assert.deepEqual(loginsOf(await again.members.list(id)), ['alice-acme']);
    const actors = stub.calls.flatMap(({ body }) => body.p_actor ?? []);
    assert.deepEqual([...new Set(actors.map(String))], [ALICE_GITHUB.githubId]);
  });

  it('Scenario: Given two people, and one of them in two browsers, when all work at once, then each set answers for its own person and its own organization', async t => {
    const { browser, project, stub } = await webApp(t);
    const acme = project.organization({ name: 'Acme' });
    const beta = project.organization({ name: 'Beta', by: CAROL_GITHUB });
    project.member(beta, ALICE_GITHUB, 'viewer');
    const all = [
      [ALICE_GITHUB, acme, 'administrator', ['alice-acme']],
      [CAROL_GITHUB, beta, 'administrator', ['alice-acme', 'carol-beta']],
      [ALICE_GITHUB, beta, 'viewer', ['alice-acme', 'carol-beta']],
    ];
    const sets = await Promise.all(all.map(([person, org]) => browser(person, org.id).shared()));
    const held = stub.hold(MEMBERS);
    const reading = sets.map((shared, n) => shared.members.list(all[n][1].id));
    held.release();
    for (const [n, list] of (await Promise.all(reading)).entries()) {
      const [person, org, role, logins] = all[n];
      assert.deepEqual([list.role, loginsOf(list)], [role, logins]);
      const { person: who, organization } = sets[n].status();
      assert.deepEqual([who.githubId, organization.active.id], [person.githubId, org.id]);
      assert.deepEqual(
        list.members.filter(({ you }) => you).map(({ githubId }) => githubId),
        [person.githubId],
      );
    }
    for (const [n, other] of [
      [0, beta],
      [1, acme],
    ])
      await assert.rejects(sets[n].members.list(other.id), {
        ...{ status: 409, code: 'organization_changed' },
      });
    await sets[0].organizations.notNow();
    assert.equal(sets[2].status().organization.active.id, beta.id);
  });

  it('Scenario: Given a browser session, when it is asked for with another person or organization, or without a session, then that is refused', async t => {
    const { browser, sets, project } = await webApp(t);
    const acme = project.organization({ name: 'Acme' });
    const { tokenHash, set } = browser(ALICE_GITHUB, acme.id);
    assert.equal(set(), set(), 'one set');
    const same = { tokenHash, githubId: '1000001', organization: acme.id, isLive: () => true };
    for (const change of [{ githubId: '1000002' }, { organization: null }])
      assert.throws(() => sets.setFor({ ...same, ...change }), /never changes/);
    for (const change of [{ tokenHash: '' }, { tokenHash: 'b', githubId: 'alice' }])
      assert.throws(() => sets.setFor({ ...same, ...change }), TypeError);
  });

  it('Scenario: Given an answer about another account, when a person’s memberships are read, then it is not taken, and nothing works until there is a right one', async t => {
    const { browser, project, stub } = await webApp(t);
    const acme = project.organization({ name: 'Acme' });
    stub.failures[SYNC] = () => ({
      status: 200,
      body: {
        person: { githubId: 1000002, login: 'bob-acme' },
        organizations: [],
        canCreate: true,
      },
    });
    const { shared, openChange } = browser(ALICE_GITHUB, acme.id).set();
    await until(() => shared.status().organization.state === 'offline', 'the failure');
    assert.equal(shared.status().person.login, null);
    assert.equal(openChange(), null, 'no organization is lost by it');
    await assert.rejects(shared.members.list(acme.id), NO_ANSWER);
    await assert.rejects(shared.githubAccess.read(acme.id), NO_ANSWER);
    await assert.rejects(shared.organizations.delete({ organization: acme.id }), NO_ANSWER);
    delete stub.failures[SYNC];
    await shared.organizations.refresh({ now: true });
    assert.equal((await shared.members.list(acme.id)).role, 'administrator');
  });
});

describe('Feature: what happens elsewhere', () => {
  it('Scenario: Given an administrator who removes someone, when that person goes on, then the web app is told which organization to check, and their browser session has lost it', async t => {
    const { browser, project, told } = await webApp(t);
    const acme = project.organization({ name: 'Acme' });
    project.member(acme, BOB_GITHUB, 'analyst');
    const alice = browser(ALICE_GITHUB, acme.id);
    const bob = browser(BOB_GITHUB, acme.id);
    const [hers, his] = await Promise.all([alice.shared(), bob.shared()]);
    const member = { githubId: BOB_GITHUB.githubId };
    await hers.members.remove({ organization: acme.id, member });
    assert.deepEqual(told, [[acme.id, alice.tokenHash]]);
    await assert.rejects(his.members.list(acme.id), {
      ...{ status: 403, code: 'not_member' },
    });
    assert.deepEqual(bob.set().openChange(), { organization: null, isLost: true });
    assert.equal(alice.set().openChange(), null);
  });

  it('Scenario: Given an invitation by username and a GitHub organization, when the people sign in, then they are found by what GitHub says of their account', async t => {
    const { browser, project, access, github, advance } = await webApp(t);
    const acme = project.organization({ name: 'Acme' });
    access.link(acme, { by: ALICE_GITHUB, role: 'analyst', members: [BOB_GITHUB] });
    project.invitation(acme, 'carol-beta', 'viewer');
    advance(1000);
    const carol = await browser(CAROL_GITHUB).shared();
    assert.equal(carol.status().organization.screen, 'invitation');
    const bob = await browser(BOB_GITHUB).shared();
    const [entry] = bob.status().organization.list;
    assert.deepEqual([entry.id, entry.role, entry.accepted], [acme.id, 'analyst', true]);

    const alice = await browser(ALICE_GITHUB, acme.id).shared();
    const { link } = await alice.githubAccess.read(acme.id);
    assert.equal(link.githubOrganization.login, 'acme-corp');
    assert.ok(access.served.every(({ ticket }) => /^[0-9a-f]{64}$/.test(ticket)));

    // A GitHub that does not answer keeps nobody out who is in.
    github.down = true;
    const again = await browser(BOB_GITHUB, acme.id).shared();
    assert.equal(again.status().organization.active.id, acme.id);
  });
});

describe('Feature: an organization that GitHub does not confirm just now', () => {
  for (const { what, open, github, outcome } of [
    { what: 'is open in a new browser session', open: true, github: 'silent', outcome: 'paused' },
    { what: 'is not open', open: false, github: 'silent', outcome: 'paused' },
    { what: 'is not open and GitHub confirms it', open: false, github: 'yes', outcome: 'opened' },
  ])
    it(`Scenario: Given one that ${what}, when the person opens it, then it is ${outcome}, and never lost`, async t => {
      const { browser, project, stub, access, advance } = await webApp(t);
      const acme = project.organization({ name: 'Acme' });
      access.link(acme, { by: ALICE_GITHUB, role: 'analyst', members: [BOB_GITHUB] });
      await browser(BOB_GITHUB).shared();
      advance(61 * MINUTE);
      const ticket = callName('threatlint_github_ticket');
      stub.failures[ticket] = () => DOWN;
      const bob = browser(BOB_GITHUB, open ? acme.id : null);
      const shared = await bob.shared();
      const { active, paused } = shared.status().organization;
      assert.deepEqual(paused, [{ id: acme.id, name: 'Acme' }]);
      assert.equal(active?.paused, open ? true : undefined);
      advance(2 * MINUTE);
      if (github === 'yes') delete stub.failures[ticket];
      const opening = shared.organizations.open(acme.id);
      if (outcome === 'paused') await assert.rejects(opening, { status: 409, code: 'paused' });
      else assert.equal((await opening).organization.active.id, acme.id);
      const change = outcome === 'opened' ? { organization: acme.id, isLost: false } : null;
      assert.deepEqual(bob.set().openChange(), change);
    });
});

describe('Feature: the end of a set', () => {
  it('Scenario: Given a call under way, when its browser session ends, then the late answer is given to nobody, and nothing more is asked', async t => {
    const { browser, project, stub } = await webApp(t);
    const acme = project.organization({ name: 'Acme' });
    const alice = browser(ALICE_GITHUB, acme.id);
    const shared = await alice.shared();
    const held = stub.hold(MEMBERS);
    const reading = shared.members.list(acme.id);
    await until(() => stub.calls.some(({ name }) => name === MEMBERS), 'the call');
    const waiting = shared.organizations.notNow();
    const refused = Promise.all([reading, waiting].map(work => assert.rejects(work, ENDED)));
    alice.live = false;
    const calls = stub.calls.length;
    assert.equal(shared.status().person, null);
    assert.equal(shared.status().organization, undefined);
    held.release();
    await refused;
    await alice.end();
    assert.equal(stub.calls.length, calls);
  });

  it('Scenario: Given a set that nobody uses, when ten minutes are over, then it is closed, one that works stays, and the next one still knows what the person chose', async t => {
    const { browser, stub, project, advance, sweep, callsOf } = await webApp(t);
    const acme = project.organization({ name: 'Acme' });
    project.member(acme, BOB_GITHUB, 'viewer', { accepted: false });
    const bob = browser(BOB_GITHUB);
    const shared = await bob.shared();
    assert.equal((await shared.organizations.notNow()).organization.screen, null);
    const alice = browser(ALICE_GITHUB, acme.id);
    const hers = await alice.shared();
    const used = [bob.set(), alice.set()];
    advance(9 * MINUTE);
    sweep();
    assert.deepEqual([bob.set(), alice.set()], used);
    const held = stub.hold(MEMBERS);
    const reading = hers.members.list(acme.id);
    advance(11 * MINUTE);
    sweep();
    assert.equal(alice.set(), used[1]);
    assert.notEqual(bob.set(), used[0]);
    held.release();
    await reading;
    const next = bob.set();
    await until(() => !next.isWorking(), 'the sync of the new set');
    assert.equal(callsOf(SYNC).length, 3);
    const { notNow, screen } = next.shared.status().organization;
    assert.deepEqual([notNow, screen], [true, null]);
    // A browser session that ended leaves nothing.
    await bob.end();
    bob.live = true;
    assert.equal((await bob.shared()).status().organization.screen, 'invitation');
  });

  it('Scenario: Given a step that opened another organization, when the browser session is replaced or keeps its own, then the next set knows what the person chose, and has that session’s organization open', async t => {
    const { browser, project, sets } = await webApp(t);
    const [acme, beta] = ['Acme', 'Beta'].map(name => project.organization({ name }));
    project.member(
      project.organization({ name: 'Gamma', by: CAROL_GITHUB }),
      ALICE_GITHUB,
      'viewer',
      {
        accepted: false,
      },
    );
    const first = browser(ALICE_GITHUB, acme.id);
    const shared = await first.shared();
    await shared.organizations.notNow();
    assert.deepEqual(first.set().openChange(), { organization: null, isLost: false });
    sets.reset(first.tokenHash);
    assert.equal(first.set().openChange(), null);
    const again = await first.shared();
    assert.equal(again.status().organization.active.id, acme.id);

    await again.organizations.notNow();
    const second = browser(ALICE_GITHUB);
    sets.replace(first.tokenHash, second.tokenHash);
    first.live = false;
    const { organization } = (await second.shared()).status();
    assert.deepEqual([organization.notNow, organization.screen], [true, null]);
    const third = browser(ALICE_GITHUB, beta.id);
    sets.replace('unknown', third.tokenHash);
    assert.equal((await third.shared()).status().organization.active.id, beta.id);
  });

  it('Scenario: Given 1001 people who all work, when each comes back, then each still has the set that they had', async t => {
    const { browser, sets, stub } = await webApp(t);
    stub.failures[SYNC] = () => DOWN;
    const people = Array.from({ length: 1001 }, () => browser(ALICE_GITHUB));
    const had = people.map(person => person.set());
    assert.equal(new Set(had).size, 1001);
    assert.ok(people.every((person, index) => person.set() === had[index]));
    await sets.close();
  });

  it('Scenario: Given a closed set whose browser session then expires, when the sweep comes by, then what it knew is forgotten', async t => {
    const { browser, project, advance, sweep } = await webApp(t);
    project.member(project.organization({ name: 'Acme' }), BOB_GITHUB, 'viewer', {
      accepted: false,
    });
    const bob = browser(BOB_GITHUB);
    await (await bob.shared()).organizations.notNow();
    advance(11 * MINUTE);
    sweep();
    bob.live = false;
    sweep();
    bob.live = true;
    assert.equal((await bob.shared()).status().organization.screen, 'invitation');
  });

  it('Scenario: Given a gateway that stops, when a set is asked for, then 503, and those there were are closed', async t => {
    const { browser, sets, stub } = await webApp(t);
    stub.failures[SYNC] = () => DOWN;
    const alice = browser(ALICE_GITHUB);
    const { shared } = alice.set();
    await sets.close();
    assert.equal(shared.status().state, 'signed_out');
    assert.throws(() => alice.set(), NO_ANSWER);
    await assert.rejects(shared.organizations.refresh(), NO_ANSWER);
  });
});
