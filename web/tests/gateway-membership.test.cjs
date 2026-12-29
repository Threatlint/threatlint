'use strict';

/**
 * Feature: what people may do right now in the organizations of the Supabase project, as the web gateway
 * asks and remembers it (lib/gateway/membership.cjs), and how it has GitHub asked about them
 * (lib/gateway/github-freshness.cjs). The project's link is a fake here, and time stands still.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createMembership } = require('../lib/gateway/membership.cjs');
const { createGithubFreshness } = require('../lib/gateway/github-freshness.cjs');
const { PERMISSIONS, suspendedText } = require('../lib/permissions.cjs');
const { SupabaseError } = require('../lib/shared-library/client.cjs');

const ISSUER = 'https://tenant.example/';
const ACME = 'org_Acme';
const BETA = 'org_Beta';
const MINUTE = 60_000;
const MEMBER = { access: 'member', role: 'analyst', suspended: false, slug: 'acme', name: 'Acme' };
const UNKNOWN = { status: 503, code: 'access_unknown' };
const LOST = { access: 'lost' };
const alice = { id: 'alice', company: { slug: 'old', name: 'Old', organizationId: ACME } };
const IDENTITIES = {
  alice: { issuer: ISSUER, subject: 'github|1000001' },
  bob: { issuer: ISSUER, subject: 'github|1000002' },
  sso: { issuer: ISSUER, subject: 'samlp|acme|sso' },
};

/** The project's answers are given by hand: questions[n].give(answer) or .fail(error). */
function gateway({ answer } = {}) {
  let time = 1_000_000;
  const questions = [];
  const now = () => time;
  const link = {
    forPerson: githubId => ({
      access(organization) {
        if (answer !== undefined) {
          questions.push({ githubId, organization });
          return Promise.resolve(answer);
        }
        return new Promise((give, fail) => questions.push({ githubId, organization, give, fail }));
      },
    }),
  };
  const auth = { identity: id => IDENTITIES[id] ?? null };
  const membership = createMembership({ link, auth, issuer: ISSUER, now });
  return { membership, questions, now, advance: ms => (time += ms) };
}

describe('Feature: the answer that counts', () => {
  it('Scenario: Given an answer, when it is asked for again, then it is given for three seconds, counts for nine from its question, and is asked for once by many', async () => {
    const { membership, questions, advance } = gateway();
    const many = [1, 2, 3].map(() => membership.ask('alice', ACME));
    assert.throws(() => membership.permissionsFor(alice), UNKNOWN);
    advance(2000);
    questions[0].give(MEMBER);
    for (const answer of await Promise.all(many)) assert.deepEqual(answer, MEMBER);
    assert.deepEqual(membership.permissionsFor(alice), {
      role: 'analyst',
      permissions: PERMISSIONS.analyst,
    });
    advance(999);
    await membership.ask('alice', ACME);
    assert.equal(questions.length, 1);
    advance(1);
    const next = membership.ask('alice', ACME);
    assert.equal(questions.length, 2);
    advance(6000);
    membership.permissionsFor(alice);
    advance(1);
    assert.throws(() => membership.permissionsFor(alice), UNKNOWN);
    questions[1].give({ ...MEMBER, role: 'viewer' });
    assert.equal((await next).role, 'viewer');
    assert.equal(membership.permissionsFor(alice).role, 'viewer');
    assert.deepEqual(questions[0].githubId, '1000001');
  });

  it('Scenario: Given questions that overlap, when a later one is answered first, then the earlier answer changes nothing', async () => {
    const { membership, questions } = gateway();
    const first = membership.ask('alice', ACME);
    const second = membership.ask('alice', ACME, { fresh: true });
    questions[1].give(LOST);
    assert.deepEqual(await second, LOST);
    questions[0].give(MEMBER);
    assert.deepEqual(await first, LOST);
    assert.throws(() => membership.permissionsFor(alice), { status: 403 });
  });

  it('Scenario: Given a change in the organization, when a question from before it is answered, then its answer is not taken and the project is asked again', async () => {
    const { membership, questions } = gateway();
    const settled = membership.ask('alice', ACME);
    const other = membership.ask('alice', BETA);
    questions[0].give(MEMBER);
    questions[1].give(MEMBER);
    await Promise.all([settled, other]);
    const before = membership.ask('alice', ACME, { fresh: true });
    membership.changed(ACME);
    assert.equal(membership.permissionsFor(alice).role, 'analyst', 'who may not wait has it still');
    const after = membership.ask('alice', ACME);
    await membership.ask('alice', BETA);
    assert.equal(questions.length, 4);
    questions[2].give(MEMBER);
    questions[3].give(LOST);
    assert.deepEqual(await Promise.all([before, after]), [LOST, LOST]);
    assert.equal(questions.length, 4);
  });

  it('Scenario: Given a question that hangs, when a change comes and nobody asks, then the hanging one asks again itself', async () => {
    const { membership, questions } = gateway();
    const asking = membership.ask('alice', ACME);
    membership.changed(ACME);
    questions[0].fail(new Error('gone'));
    await new Promise(setImmediate);
    questions[1].give(MEMBER);
    assert.deepEqual(await asking, MEMBER);
  });
});

describe('Feature: what is no answer', () => {
  for (const [what, answer] of [
    ['nothing', null],
    ['true', true],
    ['another word', { access: 'yes' }],
    ['no role', { ...MEMBER, role: 'owner' }],
    ['no word about a suspension', { ...MEMBER, suspended: null }],
    ['a bad address', { ...MEMBER, slug: 'api' }],
    ['no name', { ...MEMBER, name: ' \u0007 ' }],
  ])
    it(`Scenario: Given ${what} from the project, when it is asked, then the access is unknown`, async () => {
      const { membership } = gateway({ answer });
      await assert.rejects(membership.ask('alice', ACME), { ...UNKNOWN, retryAfter: 5 });
      assert.throws(() => membership.permissionsFor(alice), UNKNOWN);
    });

  it('Scenario: Given a member, when the project refuses or fails, then what was known goes on until it is too old', async () => {
    const { membership, questions, advance } = gateway();
    const first = membership.ask('alice', ACME);
    questions[0].give(MEMBER);
    await first;
    advance(4000);
    const refused = Object.assign(new SupabaseError('forbidden', 'not_member', 'no'), {
      status: 403,
    });
    const asking = membership.ask('alice', ACME);
    questions[1].fail(refused);
    await assert.rejects(asking, UNKNOWN);
    assert.equal(membership.permissionsFor(alice).role, 'analyst');
    advance(5001);
    assert.throws(() => membership.permissionsFor(alice), UNKNOWN);
  });

  it('Scenario: Given a sign-in without GitHub, or no organization, when it is asked about, then nobody is a member and a mistake is one', async () => {
    const { membership, questions } = gateway();
    for (const id of ['sso', 'nobody']) {
      assert.deepEqual(await membership.ask(id, ACME), LOST);
      assert.throws(() => membership.permissionsFor({ ...alice, id }), { status: 403 });
      assert.equal(membership.numberOf(id), null);
    }
    for (const org of [null, undefined, 'acme', 'org_a b'])
      await assert.rejects(membership.ask('alice', org), TypeError);
    assert.equal(questions.length, 0);
  });
});

describe('Feature: what an answer means', () => {
  for (const { answer, permissions, refusal, isStopped = false } of [
    { answer: { ...MEMBER, role: 'administrator' }, permissions: PERMISSIONS.administrator },
    { answer: { ...MEMBER, suspended: true }, permissions: PERMISSIONS.viewer, isStopped: true },
    {
      answer: { ...MEMBER, role: 'viewer', suspended: true },
      permissions: PERMISSIONS.viewer,
    },
    { answer: { access: 'paused' }, refusal: { status: 409, code: 'paused' } },
    { answer: { access: 'not_accepted' }, refusal: { status: 403 } },
    { answer: LOST, refusal: { status: 403 } },
  ])
    it(`Scenario: Given ${[answer.access, answer.role, answer.suspended ? 'suspended' : ''].filter(Boolean).join(', ')}, when permissions are read, then ${refusal ? `it is ${refusal.status}` : isStopped ? 'they are those of a viewer, and say why' : 'they are those of the role'}`, async () => {
      const { membership } = gateway({ answer });
      await membership.ask('alice', ACME);
      if (refusal) return assert.throws(() => membership.permissionsFor(alice), refusal);
      assert.deepEqual(membership.permissionsFor(alice), {
        ...{ role: answer.role, permissions },
        ...(isStopped
          ? { explanation: suspendedText(answer.name), suspended: { name: answer.name } }
          : {}),
      });
    });

  it('Scenario: Given an organization with another name now, when its company is read, then it has the new one, cut to what a session keeps', async () => {
    const name = `${'a'.repeat(119)}😀b`;
    const { membership } = gateway({ answer: { ...MEMBER, name } });
    assert.deepEqual(membership.companyOf(alice), alice.company);
    await membership.ask('alice', ACME);
    assert.deepEqual(membership.companyOf(alice), {
      ...{ slug: 'acme', name: 'a'.repeat(119), organizationId: ACME },
    });
  });

  it('Scenario: Given a member the project stops answering about, when an hour is over, then the grace is too', async () => {
    const { membership, questions, advance } = gateway();
    assert.equal(membership.isOverdue('alice', ACME), false);
    const first = membership.ask('alice', ACME);
    advance(MINUTE);
    questions[0].give(MEMBER);
    await first;
    const again = membership.ask('alice', ACME);
    advance(59 * MINUTE);
    questions[1].fail(new Error('gone'));
    await assert.rejects(again, UNKNOWN);
    assert.equal(membership.isOverdue('alice', ACME), false);
    advance(1);
    assert.equal(membership.isOverdue('alice', ACME), true);
  });

  it('Scenario: Given a person whom nobody asked about for an hour, when another one is asked about, then only the first is forgotten', async () => {
    const { membership, questions, advance } = gateway({ answer: MEMBER });
    await membership.ask('alice', ACME);
    advance(1000);
    await membership.ask('bob', ACME);
    await membership.ask('alice', ACME);
    assert.deepEqual(membership.inUse(0), ['1000002', '1000001']);
    advance(60 * MINUTE);
    await membership.ask('bob', BETA);
    assert.deepEqual(membership.inUse(Infinity), ['1000002', '1000001']);
    advance(1);
    await membership.ask('bob', BETA);
    assert.deepEqual(membership.inUse(Infinity), ['1000002']);
    assert.equal(questions.length, 3);
  });
});

describe('Feature: GitHub is asked while people use the web app', () => {
  const WHOLE = { joined: 0, ended: 0, complete: true, more: false, throttled: false, refused: [] };
  function freshness(answer) {
    let time = 1_000_000;
    const github = { answer, people: ['1000001', '1000500'], asked: [] };
    const logs = [];
    const link = {
      forPerson: githubId => ({
        async invoke(name, json, { timeout }) {
          assert.deepEqual([name, json], ['threatlint-github', { action: 'check', scope: 'mine' }]);
          assert.equal(timeout, 13_000);
          github.asked.push(githubId);
          if (github.answer instanceof Error) throw github.answer;
          return github.answer;
        },
      }),
    };
    const checks = createGithubFreshness({
      ...{ link, membership: { inUse: () => github.people }, now: () => time },
      log: message => logs.push(message),
    });
    return { github, logs, ...checks, advance: ms => (time += ms) };
  }

  it('Scenario: Given people in use, when rounds go on, then each is asked about every 20 minutes, not all at once, and those who left are not', async () => {
    const { github, round, advance } = freshness(WHOLE);
    const perMinute = [];
    for (let minute = 0; minute <= 40; minute++) {
      const before = github.asked.length;
      await Promise.all([round(), round()]);
      perMinute.push(github.asked.length - before);
      advance(MINUTE);
    }
    assert.equal(Math.max(...perMinute), 1);
    for (const person of github.people)
      assert.equal(github.asked.filter(asked => asked === person).length, 2);
    github.people = [];
    advance(21 * MINUTE);
    const before = github.asked.length;
    await round();
    assert.equal(github.asked.length, before);
  });

  it('Scenario: Given a paused person, when requests come, then they share one question, at most one a minute', async () => {
    const { github, look, advance } = freshness(WHOLE);
    assert.deepEqual(await Promise.all([look('1000001'), look('1000001')]), [true, true]);
    assert.equal(await look('1000001'), false);
    advance(MINUTE);
    assert.equal(await look('1000001'), true);
    assert.equal(github.asked.length, 2);
  });

  it('Scenario: Given GitHub that does not answer, when it is asked, then again after a minute, and the log names nobody', async () => {
    const { github, logs, look, round, advance } = freshness(
      new SupabaseError('unavailable', 'timeout', 'about 1000001'),
    );
    assert.equal(await look('1000001'), false);
    github.answer = { ...WHOLE, complete: false };
    advance(MINUTE);
    await round();
    advance(MINUTE);
    github.answer = WHOLE;
    await round();
    advance(MINUTE);
    await round();
    assert.equal(github.asked.filter(person => person === '1000001').length, 3);
    assert.deepEqual(logs, [
      'Organizations: GitHub was not asked about a member (unavailable timeout).',
    ]);
  });

  it('Scenario: Given a project without access through GitHub, when it says so, then nobody is asked about for ten minutes', async () => {
    const { github, logs, look, advance } = freshness(
      new SupabaseError('not_found', 'PGRST202', 'no such function'),
    );
    assert.equal(await look('1000001'), false);
    assert.equal(await look('1000002'), false);
    advance(10 * MINUTE);
    await look('1000002');
    assert.deepEqual([github.asked, logs], [['1000001', '1000002'], []]);
  });
});
