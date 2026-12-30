'use strict';

/**
 * Feature: the web app's way to the organizations at the team library's project
 * (lib/web-organizations/project-link.cjs): what it sends to PostgreSQL, how a failure is told to the shared
 * modules, its time limits, and the tickets for the GitHub access service. The connections are a fake pool,
 * or PostgreSQL with the real migrations when THREATLINT_TEST_DATABASE_URL names a disposable server; that
 * both answer the functions alike is shared-library-organizations-conformance.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { SupabaseError } = require('../lib/shared-library/client.cjs');
const { createProjectLink, WEB_CHANGES } = require('../lib/web-organizations/project-link.cjs');
const { SKIP, supabaseDatabase, gatewayPools } = require('./helpers/supabase-pg.cjs');
const { until } = require('./helpers/organization-library.cjs');

const ALICE = '1000001';
const BOB = '1000002';
const PASSWORD = crypto.randomBytes(16).toString('hex');
const TICKET = 'a'.repeat(64);
const CONFIG = Object.freeze({
  url: 'https://abcdefghijklmnopqrst.supabase.co',
  key: 'sb_publishable_AAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB',
  host: 'abcdefghijklmnopqrst.supabase.co',
  database: { host: 'db.example', port: 5432, user: 'threatlint_gateway', password: PASSWORD },
});
const failure = (code, message = 'said by the database') =>
  Object.assign(new Error(message), code ? { code } : {});

/** A link over fake pools. answer(query, pool) is what PostgreSQL does; service(body) the function. */
function linked(t, { answer = () => null, connect, service, timings } = {}) {
  const seen = { pools: {}, queries: [], released: [], service: [], logs: [] };
  const createPool = options => {
    const name = options.application_name;
    const pool = { options, listeners: {}, ended: false };
    seen.pools[name] = pool;
    return {
      on: (event, listener) => (pool.listeners[event] = listener),
      async connect() {
        await connect?.(name);
        return {
          on() {},
          removeListener() {},
          release: isOver => seen.released.push(Boolean(isOver)),
          async query(query) {
            seen.queries.push({ ...query, pool: name });
            const result = (await answer(query, name)) ?? null;
            // access() asks for many in one statement.
            return { rows: [query.values[0]].flat().map(() => ({ result })) };
          },
        };
      },
      end: async () => (pool.ended = true),
    };
  };
  const link = createProjectLink({
    ...{ config: CONFIG, createPool, timings, log: message => seen.logs.push(message) },
    async fetchImpl(url, init) {
      const body = JSON.parse(init.body);
      seen.service.push({ url: String(url), headers: new Headers(init.headers), body });
      const { status = 200, ...said } = (await service?.(body)) ?? { ready: true };
      return Response.json(said, { status });
    },
  });
  t.after(() => link.close());
  return { link, seen };
}
/** The words of migration 0012. */
const DESKTOP_ONLY =
  'the connections, model and settings of an organization are changed only in the Threatlint desktop app';
/** The SupabaseError that work ends with: its kind and code. It names nothing it should not. */
async function failed(work) {
  const error = await work.then(
    () => assert.fail('it did not fail'),
    cause => cause,
  );
  assert.ok(error instanceof SupabaseError, String(error?.stack));
  for (const secret of [PASSWORD, CONFIG.database.host, TICKET, ALICE])
    assert.equal(`${error.message} ${error.stack}`.includes(secret), false);
  return [error.kind, error.code];
}

describe('Feature: a call of the project', () => {
  it('Scenario: Given a person, when a module calls a function, then its twin is called with their number first and every value as a parameter', async t => {
    const { link, seen } = linked(t, { answer: () => ({ done: true }) });
    const alice = link.forPerson(ALICE);
    const org = "org_a'); drop table people; --";
    const asked = { p_org: org, p_github_id: BOB };
    assert.deepEqual(await alice.rpc('threatlint_remove_member', asked), { done: true });
    await alice.syncPerson({ login: 'alice', name: null, freshAt: '2026-12-27T12:00:00.000Z' });
    await alice.syncPerson();
    assert.deepEqual(
      seen.queries.map(({ text, values, pool }) => [text, values, pool]),
      [
        [
          'SELECT public.threatlint_gw_remove_member(p_actor => $1::bigint, p_org => $2::text, p_github_id => $3::bigint) AS result',
          [ALICE, org, BOB],
          'threatlint-web-work',
        ],
        ...[
          ['alice', null, '2026-12-27T12:00:00.000Z'],
          [null, null, null],
        ].map(values => [
          'SELECT public.threatlint_gw_sync_person(p_actor => $1::bigint, p_login => $2::text, p_name => $3::text, p_fresh_at => $4::timestamptz) AS result',
          [ALICE, ...values],
          'threatlint-web-work',
        ]),
      ],
    );
  });

  it('Scenario: Given the history of a connection, when it is asked for, then every value is a parameter of its type', async t => {
    const { link, seen } = linked(t, { answer: () => ({}) });
    const alice = link.forPerson(ALICE);
    const id = '6f1c1f0e-3b1a-4d7e-9a51-0c2b7c1f4e11';
    await alice.rpc('threatlint_integration_history', { p_org: 'org_a', p_integration: id });
    assert.deepEqual(
      seen.queries.map(({ text, values }) => [text.slice('SELECT public.'.length), values]),
      [
        [
          'threatlint_gw_integration_history(p_actor => $1::bigint, p_org => $2::text, p_integration => $3::uuid) AS result',
          [ALICE, 'org_a', id],
        ],
      ],
    );
  });

  it('Scenario: Given a name, an argument or a person that is not one of ours, when it is asked for, then nothing is sent', async t => {
    const { link, seen } = linked(t);
    const alice = link.forPerson(ALICE);
    for (const name of [
      'threatlint_gw_members',
      'threatlint_sync_person',
      'threatlint_access',
      'threatlint_github_ticket',
      'threatlint_web_model_ticket',
      'threatlint_report_file_ticket',
      'threatlint_id_taken',
      'threatlint_set_web_model',
      'threatlint_use_integration',
      'threatlint_set_setting',
      'threatlint_constructor',
      'members',
      'threatlint_members(p_actor => 1)',
      null,
    ])
      await assert.rejects(alice.rpc(name, {}), TypeError, String(name));
    for (const args of [{ p_actor: BOB }, { p_org: 'org_a', 'p_x) --': 1 }])
      await assert.rejects(alice.rpc('threatlint_members', args), TypeError);
    const open = { action: 'open', organization: 'org_a', purpose: 'review' };
    for (const change of [
      ...[{ action: 'check' }, { action: 'change' }, { action: 'status' }],
      ...[{ purpose: 'check' }, { purpose: undefined }, { organization: undefined }],
    ])
      await assert.rejects(
        alice.invoke('threatlint-credentials', { ...open, ...change }),
        TypeError,
        JSON.stringify(change),
      );
    await assert.rejects(alice.invoke('threatlint-github', { action: 'remove' }), TypeError);
    for (const person of [Number(ALICE), '0', '01', '', '1 or 1=1', null, `${ALICE}\n`])
      assert.throws(() => link.forPerson(person), TypeError);
    assert.deepEqual([seen.queries.length, seen.service.length], [0, 0]);
    assert.ok(Object.isFrozen(alice));
  });

  for (const [what, error, said, isOver = false] of [
    ['refuses the person', failure('42501', 'not_member: no'), ['forbidden', 'not_member']],
    ['refuses the step', failure('P0001', 'last_admin: no'), ['refused', 'last_admin']],
    ['has the row locked', failure('55P03'), ['unavailable', '55P03']],
    ['gave the call up', failure('57014'), ['unavailable', '57014']],
    ['has no such function', failure('42883'), ['not_found', 'PGRST202']],
    [
      'does not take this login for the gateway',
      failure('42501', 'forbidden: only the Threatlint web gateway may call this'),
      ['unavailable', 'not_the_gateway'],
    ],
    ['is shut down', failure('57P01'), ['unavailable', '57P01'], true],
    ['breaks the connection', failure('08006'), ['unavailable', '08006'], true],
    ['is gone', failure('ECONNRESET', PASSWORD), ['unavailable', 'network'], true],
    ['is gone as it is written to', failure('EPIPE'), ['unavailable', 'network'], true],
    ['does not answer', failure(null, 'Query read timeout'), ['unavailable', 'timeout'], true],
  ])
    it(`Scenario: Given a database that ${what}, when it is called, then the modules hear it as from the client, and the connection is ${isOver ? 'given up' : 'kept'}`, async t => {
      const { link, seen } = linked(t, {
        answer() {
          throw error;
        },
      });
      const { rpc } = link.forPerson(ALICE);
      const [kind, code] = await failed(rpc('threatlint_members', { p_org: 'org_a' }));
      assert.deepEqual([kind, code], said);
      assert.deepEqual(seen.released, [isOver]);
      assert.deepEqual(seen.logs, []);
    });

  for (const [what, error, code] of [
    ['the password is wrong', failure('28P01', `no ${PASSWORD}`), '28P01'],
    ['there are too many connections', failure('53300'), '53300'],
    ['nobody listens', failure('ECONNREFUSED', 'connect db.example:5432'), 'network'],
    ['none is free in time', failure(null, 'timeout exceeded when trying to connect'), 'timeout'],
  ])
    it(`Scenario: Given ${what}, when a connection is needed, then the project is unavailable, which says nothing about the person`, async t => {
      const { link } = linked(t, {
        connect() {
          throw error;
        },
      });
      const alice = link.forPerson(ALICE);
      assert.deepEqual(await failed(alice.access('org_a')), ['unavailable', code]);
      assert.deepEqual(await failed(alice.rpc('threatlint_members', { p_org: 'org_a' })), [
        'unavailable',
        code,
      ]);
    });

  it('Scenario: Given the two pools, when they are made, then each has its own size and time limits, and an idle connection that breaks is only logged', async t => {
    const { link, seen } = linked(t, { answer: () => ({ access: 'lost' }) });
    const { 'threatlint-web-work': work, 'threatlint-web-access': access } = seen.pools;
    assert.deepEqual([work.options.max, access.options.max], [8, 2]);
    assert.equal(work.options.password, PASSWORD);
    const asked = [];
    const client = { query: async query => asked.push(query.text) };
    for (const { options } of [work, access]) await options.onConnect(client);
    assert.deepEqual(asked, [
      "SET statement_timeout = 25000; SET TIME ZONE 'UTC'",
      "SET statement_timeout = 3000; SET TIME ZONE 'UTC'",
    ]);
    await link.forPerson(ALICE).access('org_a');
    const [{ pool, query_timeout: limit }] = seen.queries;
    assert.equal(pool, 'threatlint-web-access');
    assert.ok(limit > 0 && limit <= 3000);
    work.listeners.error(failure('ECONNRESET', PASSWORD));
    assert.deepEqual(seen.logs, ['Shared library: an idle database connection ended (network).']);
    // The pool says that it has ended before its connections have, and a server may end them first.
    await link.close();
    work.listeners.error(failure('57P01', PASSWORD));
    assert.equal(seen.logs.length, 1);
  });

  it('Scenario: Given connections that are slow to come, when access is asked for, then its time limit begins with the connection, and a caller whose own time is over is not answered', async t => {
    const { link, seen } = linked(t, {
      timings: { accessMs: 120 },
      connect: () => new Promise(resolve => setTimeout(resolve, 100)),
      answer: () => ({ access: 'lost' }),
    });
    const alice = link.forPerson(ALICE);
    assert.deepEqual(await alice.access('org_a'), { access: 'lost' });
    assert.equal(seen.queries[0].query_timeout, 120);
    const late = alice.invoke('threatlint-github', { action: 'status' }, { timeout: 120 });
    assert.deepEqual(await failed(late), ['unavailable', 'timeout']);
    assert.deepEqual([seen.queries.length, seen.released], [1, [false, false]]);
  });

  /** A link whose database answers each person with their own number, after answerMs. seen.inUse: connections. */
  function crowded(t, { answerMs = 0, timings, connect = () => {} } = {}) {
    const seen = { statements: [], inUse: 0 };
    const access = values => values[0].map(result => ({ result }));
    const link = createProjectLink({
      ...{ config: CONFIG, timings, fetchImpl: assert.fail },
      createPool: ({ max }) => ({
        on() {},
        async connect() {
          assert.ok((seen.inUse += 1) <= max, 'nobody waits inside the pool');
          try {
            await connect(seen);
          } catch (error) {
            seen.inUse -= 1;
            throw error;
          }
          return {
            ...{ on() {}, removeListener() {}, release: () => (seen.inUse -= 1) },
            async query({ values }) {
              seen.statements.push(values);
              await new Promise(resolve => setTimeout(resolve, answerMs));
              return { rows: max === 2 ? access(values) : [{ result: values[0] }] };
            },
          };
        },
        end: async () => {},
      }),
    });
    t.after(() => link.close());
    const people = Array.from({ length: 1200 }, (_, n) => String(1000001 + n));
    return { link, seen, people };
  }

  it('Scenario: Given 1200 people and two slow connections, when access is asked for all of them at once, then each gets their own answer, in statements of at most 500', async t => {
    const { link, seen, people } = crowded(t, {
      answerMs: 60,
      timings: { accessMs: 70, accessWaitMs: 1000 },
    });
    const answers = await Promise.all(people.map(person => link.forPerson(person).access('org_a')));
    assert.deepEqual(answers, people);
    assert.ok(seen.statements.length <= 4, `${seen.statements.length} statements`);
    assert.ok(seen.statements.every(([actors]) => actors.length <= 500));
    assert.equal(seen.inUse, 0);
  });

  it('Scenario: Given 200 people whose calls need longer together than a new connection may take, when they call at once, then none is refused', async t => {
    const { link, seen, people } = crowded(t, { answerMs: 5, timings: { connectMs: 30 } });
    const some = people.slice(0, 200);
    const calls = some.map(person =>
      link.forPerson(person).rpc('threatlint_members', { p_org: 'org_a' }),
    );
    assert.deepEqual(await Promise.all(calls), some);
    assert.deepEqual([seen.statements.length, seen.inUse], [200, 0]);
  });

  it('Scenario: Given a database that refuses the second connection, when many ask, then the first one answers them all, and with none everybody is told at once', async t => {
    let isDown = false;
    const { link, people } = crowded(t, {
      connect({ inUse }) {
        if (inUse > 1 || isDown) throw failure('53300');
      },
    });
    const ask = () => people.slice(0, 5).map(person => link.forPerson(person).access('org_a'));
    assert.deepEqual(await Promise.all(ask()), people.slice(0, 5));
    isDown = true;
    for (const said of await Promise.all(ask().map(failed)))
      assert.deepEqual(said, ['unavailable', '53300']);
  });

  it('Scenario: Given connections that all hang, when one more person asks, then they are told after the time to wait, and nothing is sent for them', async t => {
    const { link, seen, people } = crowded(t, { answerMs: 300, timings: { accessWaitMs: 50 } });
    const [first, second, third] = people.map(link.forPerson);
    const held = [first.access('org_a')];
    await until(() => seen.statements.length === 1, 'the first statement');
    held.push(second.access('org_a'));
    await until(() => seen.statements.length === 2, 'the second statement');
    assert.deepEqual(await failed(third.access('org_a')), ['unavailable', 'timeout']);
    await Promise.all(held);
    assert.deepEqual([seen.statements.length, seen.inUse], [2, 0]);
  });

  it('Scenario: Given one person with as many lists as may wait, when they and others ask, then two of theirs are asked at a time, others and what opens a report come next, and one more list is refused at once', async t => {
    const waiting = [];
    const { link, seen } = linked(t, {
      answer: () => new Promise(resolve => waiting.push(resolve)),
    });
    const [alice, bob] = [ALICE, BOB].map(link.forPerson);
    const place = { p_org: 'org_a' };
    const list = count =>
      Array.from({ length: count }, () => alice.rpc('threatlint_members', place));
    const lists = list(2);
    await until(() => waiting.length === 2, 'the first two');
    lists.push(...list(100));
    assert.deepEqual(await failed(alice.rpc('threatlint_members', place)), ['unavailable', 'busy']);
    const others = [
      bob.rpc('threatlint_members', place),
      alice.rpc('threatlint_get_report', { ...place, p_id: 'r-1' }),
      alice.invoke('threatlint-report-files', {
        ...{ action: 'download', organization: 'org_a', id: 'r-1', version: 'v-1' },
      }),
    ];
    await until(() => waiting.length === 5, 'the others');
    const asked = seen.queries.map(({ text }) => /gw_(\w+)/.exec(text)[1]);
    assert.deepEqual(asked, [
      ...['members', 'members', 'members', 'get_report', 'report_file_ticket'],
    ]);
    // An answer without a ticket is the answer: the service is not asked.
    const answering = setInterval(() => waiting.splice(0).forEach(answer => answer({})), 1);
    t.after(() => clearInterval(answering));
    assert.equal((await Promise.all([...lists, ...others])).length, 105);
    assert.equal(seen.queries.length, 105);
  });

  /** A link whose calls wait for end(name), which answers the oldest one of that name. asked() counts by name. */
  function held(t, timings) {
    const open = [];
    // The only lists of findings here are searches.
    const nameOf = ({ text }) => /gw_(\w+)/.exec(text)[1].replace('list_findings', 'search');
    const { link } = linked(t, {
      ...{ timings },
      answer: query =>
        new Promise(resolve => open.push({ name: nameOf(query), actor: query.values[0], resolve })),
    });
    const asked = name => open.filter(call => call.name === name).map(({ actor }) => actor);
    function end(name) {
      const [call] = open.splice(
        open.findIndex(each => each.name === name),
        1,
      );
      call.resolve({});
    }
    const org = { p_org: 'org_a' };
    const as = n => link.forPerson(String(1000001 + n));
    return {
      ...{ asked, end },
      list: n => as(n).rpc('threatlint_members', org),
      clean: n =>
        as(n).invoke('threatlint-report-files', { action: 'remove', organization: 'org_a' }),
      search: (n, options) =>
        as(n).rpc('threatlint_list_findings', { ...org, p: { q: 'x' } }, options),
      publish: n =>
        as(n).rpc('threatlint_publish_report', { ...org, p_report: {}, p_findings: [] }),
      state: (n, isHeld) => as(n).rpc('threatlint_report_state', { ...org, p_id: 'r' }, { isHeld }),
    };
  }
  const numbers = (...people) => people.map(n => String(1000001 + n));

  for (const [kind, name, atOnce] of [
    ['search', 'search', 2],
    ['publish', 'publish_report', 3],
  ])
    it(`Scenario: Given two people whose lists take all they may, when each has a ${kind} waiting too and somebody else asks for one, then theirs is asked at once, and ${atOnce} at a time of all people, one of each`, async t => {
      const here = held(t);
      const calls = [0, 0, 0, 1, 1, 1].map(n => here.list(n));
      await until(() => here.asked('members').length === 4, 'the lists');
      calls.push(here[kind](0), here[kind](1), here[kind](2));
      await until(() => here.asked(name).length === 1, 'the one of somebody else');
      assert.deepEqual(here.asked(name), numbers(2));

      const more = [2, 3, 4, 5].map(n => here[kind](n));
      await until(() => here.asked(name).length === atOnce, `${atOnce} at a time`);
      assert.deepEqual(here.asked(name), numbers(2, 3, 4).slice(0, atOnce));
      const ending = setInterval(() => {
        for (const each of [name, 'members']) {
          assert.ok(here.asked(name).length <= atOnce);
          if (here.asked(each).length) here.end(each);
        }
      }, 1);
      t.after(() => clearInterval(ending));
      assert.equal((await Promise.all([...calls, ...more])).length, 13);
    });

  it('Scenario: Given somebody whose lists take all they may, when a file is opened for them, then its first question is asked at once, and the same question without a place waits', async t => {
    const here = held(t);
    const calls = [here.list(0), here.list(0), here.state(0, false), here.state(0, true)];
    await until(() => here.asked('report_state').length === 1, 'the one that holds a place');
    assert.equal(here.asked('members').length, 2);
    for (const name of ['report_state', 'members', 'members']) here.end(name);
    await until(() => here.asked('report_state').length === 1, 'the other one');
    here.end('report_state');
    assert.equal((await Promise.all(calls)).length, 4);
  });

  it('Scenario: Given somebody whose two lists hang, when a third one has waited its time, then their own calls are the reason, and a file that is to be removed was asked for at once', async t => {
    const here = held(t, { waitMs: 60 });
    const calls = [here.list(0), here.list(0)];
    await until(() => here.asked('members').length === 2, 'the lists');
    const third = failed(here.list(0));
    calls.push(here.clean(0));
    await until(() => here.asked('report_file_ticket').length === 1, 'the clean-up');
    assert.deepEqual(await third, ['unavailable', 'busy']);
    for (const name of ['members', 'members', 'report_file_ticket']) here.end(name);
    assert.equal((await Promise.all(calls)).length, 3);
  });

  it('Scenario: Given searches of one person that wait, when their readers go, then these are not asked, and a tenth search is refused only while eight wait', async t => {
    const here = held(t);
    const gone = new AbortController();
    const first = here.search(0);
    await until(() => here.asked('search').length === 1, 'the first search');
    const dropped = Array.from({ length: 8 }, () => here.search(0, { signal: gone.signal }));
    assert.deepEqual(await failed(here.search(0)), ['unavailable', 'busy']);
    gone.abort();
    for (const each of dropped) assert.deepEqual(await failed(each), ['unavailable', 'dropped']);
    assert.deepEqual(await failed(here.search(0, { signal: gone.signal })), [
      'unavailable',
      'dropped',
    ]);
    const last = here.search(0);
    here.end('search');
    await until(() => here.asked('search').length === 1, 'the last search');
    here.end('search');
    assert.equal((await Promise.all([first, last])).length, 2);
  });

  it('Scenario: Given a call whose end lets two others go, when it ends, then both are asked, on two connections', async t => {
    const here = held(t);
    const calls = [here.search(0), here.search(1), here.list(0)];
    await until(
      () => here.asked('search').length === 2 && here.asked('members').length,
      'all three',
    );
    // Now the first person has all that one person may, and searches all that searches may.
    calls.push(here.list(0), here.search(2));
    here.end('search');
    await until(() => here.asked('members').length === 2, 'the list');
    assert.deepEqual(here.asked('search'), numbers(1, 2));
    for (const name of ['search', 'search', 'members', 'members']) here.end(name);
    assert.equal((await Promise.all(calls)).length, 5);
  });

  it('Scenario: Given a link that closes, when it is called again, then nothing is sent', async t => {
    const { link, seen } = linked(t);
    const alice = link.forPerson(ALICE);
    await link.close();
    assert.ok(Object.values(seen.pools).every(pool => pool.ended));
    assert.deepEqual(await failed(alice.access('org_a')), ['unavailable', 'closed']);
    assert.deepEqual(await failed(alice.invoke('threatlint-github', { action: 'status' })), [
      'unavailable',
      'closed',
    ]);
    assert.equal(seen.queries.length, 0);
  });
});

describe('Feature: asking the GitHub access service', () => {
  const connect = {
    ...{ action: 'connect', organization: 'org_a', githubOrganization: 'acme' },
  };

  it('Scenario: Given each action, when it is asked for, then a ticket for exactly that is got first and shown, and no token of a person is sent', async t => {
    const { link, seen } = linked(t, { answer: () => ({ ticket: TICKET }) });
    const alice = link.forPerson(ALICE);
    for (const body of [{ action: 'status' }, { action: 'check', scope: 'all' }, connect])
      assert.deepEqual(await alice.invoke('threatlint-github', body), { ready: true });
    assert.deepEqual(
      seen.queries.map(({ values }) => values),
      [
        [ALICE, 'status'],
        [ALICE, 'check'],
        [ALICE, 'connect', 'org_a'],
      ],
    );
    assert.deepEqual(
      seen.service.map(({ body }) => body),
      [
        { action: 'status', ticket: TICKET },
        { action: 'check', scope: 'all', ticket: TICKET },
        { ...connect, ticket: TICKET },
      ],
    );
    for (const { url, headers } of seen.service) {
      assert.equal(url, `${CONFIG.url}/functions/v1/threatlint-github-web`);
      assert.equal(headers.get('apikey'), CONFIG.key);
      assert.equal(headers.get('authorization')?.includes('person') ?? false, false);
    }
  });

  it('Scenario: Given a service that repeats the ticket in its refusal, when it is told to the modules, then the ticket is not in it', async t => {
    const { link } = linked(t, {
      answer: () => ({ ticket: TICKET }),
      service: () => ({ status: 400, code: 'P0001', message: `invalid: ${TICKET}` }),
    });
    const [kind] = await failed(link.forPerson(ALICE).invoke('threatlint-github', connect));
    assert.equal(kind, 'refused');
  });

  for (const [what, refused, otherwise] of [
    [
      'takes no changes from the web any more',
      { status: 403, code: '42501', message: `forbidden: ${DESKTOP_ONLY}` },
      ['forbidden', 'forbidden'],
    ],
    [
      'has no function for them yet',
      { status: 404, code: 'PGRST202', message: 'Could not find the function' },
      ['not_found', 'PGRST202'],
    ],
  ])
    it(`Scenario: Given a project that ${what}, when somebody connects, then that is told, and not that they own nothing or that nothing answers`, async t => {
      const { link } = linked(t, {
        answer: () => ({ ticket: TICKET }),
        service: () => refused,
      });
      const { invoke } = link.forPerson(ALICE);
      assert.deepEqual(await failed(invoke('threatlint-github', connect)), [
        ...['refused', 'sign_in_not_configured'],
      ]);
      const check = { action: 'check', scope: 'all' };
      assert.deepEqual(await failed(invoke('threatlint-github', check)), otherwise);
    });

  it('Scenario: Given one person in two sessions and another person, when all ask at once, then only the same person’s same action waits, and a failure holds nobody up', async t => {
    const gates = [];
    const { link, seen } = linked(t, {
      answer: () => ({ ticket: TICKET }),
      service: () => new Promise(resolve => gates.push(resolve)),
    });
    const check = { action: 'check', scope: 'mine' };
    const ask = (person, body = check) => link.forPerson(person).invoke('threatlint-github', body);
    const first = failed(ask(ALICE));
    const second = ask(ALICE);
    const others = [ask(BOB), ask(ALICE, { action: 'status' })];
    await until(() => gates.length === 3, 'three questions');
    assert.equal(seen.queries.length, 3, 'the second waits before it has a ticket');
    gates[0]({ status: 503, message: 'down' });
    assert.equal((await first)[0], 'unavailable');
    await until(() => gates.length === 4, 'the second question');
    for (const answer of gates.slice(1)) answer({ ready: true });
    await Promise.all([second, ...others]);
  });

  it('Scenario: Given a caller’s time limit, when it is over before its turn or while the ticket is got, then each hears so at once, and the service is not asked', async t => {
    let release;
    const gate = new Promise(resolve => (release = resolve));
    const { link, seen } = linked(t, {
      answer: () => gate.then(() => ({ ticket: TICKET })),
    });
    const { invoke } = link.forPerson(ALICE);
    const asked = [1, 2].map(() => failed(invoke('threatlint-github', connect, { timeout: 300 })));
    assert.deepEqual(await Promise.all(asked), Array(2).fill(['unavailable', 'timeout']));
    const next = invoke('threatlint-github', connect);
    assert.equal(seen.queries.length, 1);
    assert.ok(seen.queries[0].query_timeout <= 300);
    release();
    assert.deepEqual(await next, { ready: true });
    assert.deepEqual([seen.queries.length, seen.service.length], [2, 1]);
  });

  it('Scenario: Given a ticket that comes with too little time left, when the service would be asked, then it is not', async t => {
    const { link, seen } = linked(t, {
      timings: { enoughMs: 250 },
      answer: () => new Promise(resolve => setTimeout(resolve, 200, { ticket: TICKET })),
    });
    const { invoke } = link.forPerson(ALICE);
    assert.deepEqual(await failed(invoke('threatlint-github', connect, { timeout: 400 })), [
      'unavailable',
      'timeout',
    ]);
    assert.deepEqual([seen.queries.length, seen.service.length], [1, 0]);
  });
});

describe('Feature: opening the model that an organization allows on the web', () => {
  const open = { action: 'open', organization: 'org_a', purpose: 'chat' };
  const INVOKED = 'threatlint-credentials';

  it('Scenario: Given an organization, when its model is opened, then the service gets a ticket for that person and organization, and nothing that names them', async t => {
    const { link, seen } = linked(t, {
      answer: () => ({ ticket: TICKET }),
      service: () => ({ id: 'x' }),
    });
    const named = { ...open, integration: 'y', actor: BOB };
    assert.deepEqual(await link.forPerson(ALICE).invoke(INVOKED, named), { id: 'x' });
    const [{ text, values }] = seen.queries;
    assert.match(
      text,
      /threatlint_gw_web_model_ticket\(p_actor => \$1::bigint, p_org => \$2::text\)/,
    );
    assert.deepEqual(values, [ALICE, 'org_a']);
    const [{ url, headers, body }] = seen.service;
    assert.equal(url, `${CONFIG.url}/functions/v1/threatlint-credentials-web`);
    assert.equal(headers.get('apikey'), CONFIG.key);
    assert.deepEqual(body, { action: 'open', purpose: 'chat', ticket: TICKET });
  });

  it('Scenario: Given a refused ticket, a project without them, or a service that repeats the ticket, when the model is opened, then the modules hear why, and never the ticket', async t => {
    for (const [answer, expected, isServiceAsked] of [
      [
        () => Promise.reject(failure('42501', 'web_model_not_allowed: no')),
        ['forbidden', 'web_model_not_allowed'],
        false,
      ],
      [() => Promise.reject(failure('42883')), ['not_found', 'PGRST202'], false],
      [() => ({ ticket: TICKET }), ['forbidden', 'forbidden'], true],
    ]) {
      const { link, seen } = linked(t, {
        answer,
        service: () => ({ status: 403, code: '42501', message: `forbidden: ${TICKET}` }),
      });
      assert.deepEqual(await failed(link.forPerson(ALICE).invoke(INVOKED, open)), expected);
      assert.equal(seen.service.length === 1, isServiceAsked);
    }
  });
});

describe('Feature: the files of an organization’s reports', () => {
  const INVOKED = 'threatlint-report-files';
  const place = { organization: 'org_a' };
  const version = { id: 'r-1', version: 'b'.repeat(24) };
  const upload = {
    ...{ action: 'upload', ...place, ...version },
    ...{ origin: '99999999-9999-4999-8999-999999999999', sizes: { md: 3 } },
  };
  const remove = { action: 'remove', ...place };

  it('Scenario: Given each action, when it is asked for, then the ticket is for exactly that, lists go as JSON, and the service hears nothing but the ticket', async t => {
    const { link, seen } = linked(t, {
      answer: () => ({ ticket: TICKET }),
      service: () => ({ files: {} }),
    });
    const alice = link.forPerson(ALICE);
    const download = { action: 'download', ...place, ...version };
    for (const body of [upload, download, remove])
      assert.deepEqual(await alice.invoke(INVOKED, body), { files: {} });
    const rest = [version.id, version.version];
    assert.deepEqual(
      seen.queries.map(({ values }) => values),
      [
        [ALICE, 'org_a', 'upload', ...rest, upload.origin, '{"md":3}'],
        [ALICE, 'org_a', 'download', ...rest, null, null],
        [ALICE, 'org_a', 'remove', null, null, null, null],
      ],
    );
    assert.match(
      seen.queries[0].text,
      /threatlint_gw_report_file_ticket\(.*p_sizes => \$7::jsonb\)/,
    );
    for (const { url, headers, body } of seen.service) {
      assert.equal(url, `${CONFIG.url}/functions/v1/threatlint-report-files-web`);
      assert.deepEqual([headers.get('apikey'), body], [CONFIG.key, { ticket: TICKET }]);
    }
  });

  it('Scenario: Given an upload that has nothing to do, when a ticket is asked for, then that is the answer and the service is not asked', async t => {
    const { link, seen } = linked(t, { answer: () => ({ status: 'unchanged' }) });
    const answer = await link.forPerson(ALICE).invoke(INVOKED, upload);
    assert.deepEqual([answer, seen.service], [{ status: 'unchanged' }, []]);
  });

  for (const [what, { database = () => ({ ticket: TICKET }), says }, expected] of [
    [
      'the database refuses the report',
      { database: () => Promise.reject(failure('P0001', 'library_owner_conflict: other')) },
      ['refused', 'library_owner_conflict'],
    ],
    [
      'the project has no such function in its database',
      { database: () => Promise.reject(failure('42883')) },
      ['not_found', 'PGRST202'],
    ],
    [
      'the service was not deployed',
      { says: { status: 404, code: 'NOT_FOUND', message: 'Requested function was not found' } },
      ['unavailable', /^report_files_/],
    ],
    [
      'the ticket came too late',
      {
        says: {
          status: 403,
          code: '42501',
          message: `forbidden: this ticket is not valid; ${TICKET}`,
        },
      },
      ['unavailable', 'report_files_forbidden'],
    ],
    [
      'the service has no key of the project',
      { says: { status: 503, code: 'P0001', message: 'not_configured: ask the owner' } },
      ['unavailable', /^report_files_/],
    ],
    [
      'the access of the person ended since the ticket',
      { says: { status: 403, code: '42501', message: 'not_member: you are not a member' } },
      ['forbidden', 'not_member'],
    ],
  ])
    it(`Scenario: Given that ${what}, when files are asked for, then trouble of the service is told as that, a refusal as the refusal, and never the ticket`, async t => {
      const { link } = linked(t, { answer: database, service: () => says });
      const [kind, code] = await failed(link.forPerson(ALICE).invoke(INVOKED, upload));
      assert.equal(kind, expected[0]);
      if (expected[1] instanceof RegExp) assert.match(code, expected[1]);
      else assert.equal(code, expected[1]);
    });
});

describe('Feature: a change with the person’s own sign-in', () => {
  const TOKEN = ['signed', 'in', 'for', 'alice'].join('.');
  const INVOKED = 'threatlint-credentials';
  const typed = ['typed', 'secret'].join('-');
  const sealing = {
    ...{ action: 'seal', organization: 'org_a', integration: 'x', provider: 'claude' },
    ...{ fields: {}, secrets: { apiKey: typed } },
  };

  it('Scenario: Given each change, when a module makes it, then the credential service gets it with the token, and the database login is never asked', async t => {
    const { link, seen } = linked(t, { service: () => ({ done: true }) });
    const alice = link.forPerson(ALICE);
    for (const [name, keys] of Object.entries(WEB_CHANGES)) {
      const values = Object.fromEntries(keys.map(key => [key, `${key} of ${name}`]));
      const args = { p_org: 'org_a', ...values };
      const answer = await alice.rpc(`threatlint_${name}`, args, { token: TOKEN });
      assert.deepEqual(answer, { done: true });
      const { url, headers, body } = seen.service.at(-1);
      assert.equal(url, `${CONFIG.url}/functions/v1/threatlint-credentials-web`);
      assert.equal(headers.get('authorization')?.includes(TOKEN) ?? false, false);
      assert.deepEqual(body, {
        ...{ action: 'change', organization: 'org_a', personToken: TOKEN },
        ...{ change: name, values },
      });
      for (const wrong of [{ p_actor: BOB }, { p_more: 1 }])
        await assert.rejects(
          alice.rpc(`threatlint_${name}`, { ...args, ...wrong }, { token: TOKEN }),
          TypeError,
        );
    }
    await alice.invoke(INVOKED, sealing, { token: TOKEN });
    assert.deepEqual(seen.service.at(-1).body, { ...sealing, personToken: TOKEN });
    assert.equal(seen.queries.length, 0);
    assert.equal(seen.service.length, Object.keys(WEB_CHANGES).length + 1);
  });

  it('Scenario: Given no token, when a change is made or a key is typed, then a new sign-in is asked for, and nothing is sent', async t => {
    const { link, seen } = linked(t);
    const alice = link.forPerson(ALICE);
    for (const token of [undefined, null, ''])
      for (const work of [
        alice.rpc('threatlint_set_github_role', { p_org: 'org_a', p_role: 'viewer' }, { token }),
        alice.invoke(INVOKED, sealing, { token }),
      ])
        assert.deepEqual(await failed(work), ['refused', 'sign_in_again']);
    assert.deepEqual([seen.queries.length, seen.service.length], [0, 0]);
  });

  for (const [what, said, expected, ofSealing = expected] of [
    [
      'is not there',
      { status: 404, code: 'NOT_FOUND', message: 'Requested function was not found' },
      ['refused', 'sign_in_not_configured'],
    ],
    [
      'knows only tickets',
      {
        ...{ status: 403, code: '42501' },
        message: 'forbidden: this ticket is not valid; ask for a new one',
      },
      ['refused', 'sign_in_not_configured'],
    ],
    [
      'has no function for it in the database',
      { status: 404, code: 'PGRST202', message: 'Could not find the function' },
      ['refused', 'sign_in_not_configured'],
    ],
    [
      'hears from the database that only the desktop app may',
      {
        ...{ status: 403, code: '42501' },
        message: `forbidden: ${DESKTOP_ONLY}`,
      },
      ['refused', 'sign_in_not_configured'],
    ],
    [
      'takes no old sign-in',
      { status: 403, code: 'P0001', message: 'sign_in_again: sign in again' },
      ['refused', 'sign_in_again'],
    ],
    [
      'has no key of the project',
      { status: 503, code: 'P0001', message: 'not_configured: no key' },
      ['refused', 'sign_in_not_configured'],
      ['refused', 'not_configured'],
    ],
    [
      'heard nothing from the database',
      { status: 503, code: 'P0001', message: 'unavailable: no answer' },
      ['unavailable', 'not_answered'],
      ['refused', 'unavailable'],
    ],
    [
      'repeats what it was sent',
      ({ personToken, secrets }) => ({
        ...{ status: 403, code: '42501' },
        message: `forbidden: ${personToken} ${secrets?.apiKey}`,
      }),
      ['forbidden', 'forbidden'],
    ],
  ])
    it(`Scenario: Given a service that ${what}, when a change is made or a key is typed, then the modules hear why, and neither the token nor the key is in it`, async t => {
      const { link } = linked(t, {
        service: body => (typeof said === 'function' ? said(body) : said),
      });
      const alice = link.forPerson(ALICE);
      const options = { token: TOKEN };
      const works = [
        alice.rpc('threatlint_remove_integration', { p_org: 'org_a', p_integration: 'x' }, options),
        alice.invoke(INVOKED, sealing, options),
      ];
      const errors = await Promise.all(works.map(work => work.catch(error => error)));
      assert.deepEqual(
        errors.map(({ kind, code }) => [kind, code]),
        [expected, ofSealing],
      );
      assert.doesNotMatch(errors.map(({ stack }) => stack).join(), new RegExp(`${TOKEN}|${typed}`));
    });
});

describe('Feature: the same link on PostgreSQL', () => {
  it(
    'Scenario: Given the gateway’s role, when two people use one link, then each is who they are, times are UTC, a refusal keeps the connection, and a call that takes too long is given up',
    { skip: SKIP },
    async t => {
      const db = await supabaseDatabase(t, { migrations: ['0001', '0002', '0003', '0004'] });
      const pools = [];
      const link = createProjectLink({
        config: CONFIG,
        timings: { statementMs: 400, accessMs: 400 },
        createPool(options) {
          const pool = gatewayPools(db)(options);
          pools.push(pool);
          return pool;
        },
      });
      t.after(() => link.close());
      const [alice, bob] = [ALICE, BOB].map(link.forPerson);
      const freshAt = new Date().toISOString();
      const me = await alice.syncPerson({ login: 'alice-acme', name: 'Alice', freshAt });
      assert.deepEqual(me.person, { githubId: 1000001, login: 'alice-acme', name: 'Alice' });
      const acme = await alice.rpc('threatlint_create_organization', {
        ...{ p_name: 'Acme', p_request: crypto.randomUUID() },
      });
      assert.match(acme.createdAt, /\+00:00$/);
      const here = { p_org: acme.id };
      assert.deepEqual(await failed(bob.rpc('threatlint_members', here)), [
        'forbidden',
        'not_member',
      ]);
      assert.deepEqual(await bob.access(acme.id), { access: 'lost' });
      assert.equal((await alice.access(acme.id)).role, 'administrator');
      assert.equal(pools[0].totalCount, 1);

      const holder = await db.pool.connect();
      try {
        await holder.query('BEGIN');
        await holder.query('SELECT 1 FROM threatlint_private.organizations FOR UPDATE');
        const late = alice.rpc('threatlint_remove_member', { ...here, p_github_id: BOB });
        assert.deepEqual(await failed(late), ['unavailable', '57014']);
        assert.equal((await alice.access(acme.id)).role, 'administrator', 'nobody waits for it');
      } finally {
        await holder.query('ROLLBACK');
        holder.release();
      }
      await alice.rpc('threatlint_delete_organization', here);
      assert.deepEqual(await alice.access(acme.id), { access: 'lost' });
    },
  );
});
