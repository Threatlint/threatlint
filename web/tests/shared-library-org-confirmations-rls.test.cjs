'use strict';

/**
 * Requests for a confirmation: migration 0013 (deploy/supabase/migrations/0013_threatlint_confirmations.sql)
 * over 0001 to 0012 on a real PostgreSQL server, checked against
 * deploy/supabase/organizations-contract.md, section 19. What each kind asks, shows and does is in
 * helpers/organizations-conformance.cjs, which runs against this database too. Here is who may do what,
 * what holds when two things happen at once, and what somebody with the web gateway's login gets.
 *
 * Alice made Acme and administers it, and Bob is an analyst. Acme has a model service at an address of
 * its own, which is its model and allowed on the web. `gate` calls with the web gateway's login, for
 * whomever it names.
 *
 * The first feature reads the file. The others are skipped unless THREATLINT_TEST_DATABASE_URL names a
 * disposable loopback server (helpers/supabase-pg.cjs).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  supabaseDatabase,
  migrationSql,
  personRole,
  transaction,
  runAs,
  addGithubPerson,
  ageConfirmations,
  SKIP,
  ANON_ROLE,
  GATEWAY_ROLE,
} = require('./helpers/supabase-pg.cjs');
const { readmeStatements } = require('./helpers/owner-readme.cjs');
const {
  ORGANIZATION_PROVIDERS,
  addressFields,
} = require('../lib/organization-data/integration-providers.cjs');

const BEFORE = Object.freeze([
  ...['0001', '0002', '0003', '0004', '0005', '0006', '0007', '0008', '0009', '0010', '0011'],
  '0012',
]);
const MIGRATIONS = Object.freeze([...BEFORE, '0013']);
const TABLES = Object.freeze([
  ...['confirmation_requests', 'confirmation_request_values', 'confirmation_answers'],
]);
const person = (n, githubId, login) =>
  Object.freeze({
    userId: `${String(n).repeat(8)}-${String(n).repeat(4)}-4${String(n).repeat(3)}-8${String(n).repeat(3)}-${String(n).repeat(12)}`,
    ...{ githubId, login, name: login, email: `${login}@example.com` },
  });
const ALICE = person(1, 1000001, 'alice');
const BOB = person(2, 1000002, 'bob');
const EVE = person(4, 1000004, 'eve');
const SERVICE_ROLE = Object.freeze({
  role: 'service_role',
  claims: Object.freeze({ role: 'service_role' }),
});
/** The format of a sealed secret, of nothing: the project cannot tell. */
const sealed = byte => `v1:0123abcd:${Buffer.alloc(40, byte).toString('base64')}`;
const [SEALED, NEW_SEALED] = [sealed(7), sealed(9)];
const GATEWAY = 'https://models.acme.example/one';

// ── Calls ────────────────────────────────────────────────────────────────────

const TYPES = Object.freeze({
  ...{ p_org: 'text', p_login: 'text', p_name: 'text', p_role: 'text', p_kind: 'text' },
  ...{ p_purpose: 'text', p_ticket: 'text', p_request: 'uuid', p_integration: 'uuid' },
  ...{ p_revision: 'integer', p_from: 'bigint', p_choice: 'bigint', p_actor: 'bigint' },
  p_github_id: 'bigint',
});
const statement = (name, args) => [
  `SELECT public.threatlint_${name}(${Object.keys(args)
    .map((key, n) => `${key} => $${n + 1}::${TYPES[key] ?? 'jsonb'}`)
    .join(', ')}) AS result`,
  Object.values(args).map(value =>
    value && typeof value === 'object' ? JSON.stringify(value) : value,
  ),
];
/** public.threatlint_<name> as a person or a role, each argument named as PostgREST passes it. */
async function desk(db, who, name, args = {}) {
  const { rows } = await runAs(db, who.userId ? personRole(who) : who, ...statement(name, args));
  return rows[0].result;
}
/** public.threatlint_gw_<name> as the web gateway, for the person. */
const gate = (db, who, name, args = {}) =>
  desk(db, GATEWAY_ROLE, `gw_${name}`, { p_actor: who.githubId, ...args });

const refusal = (state, code) => error => {
  assert.equal(error.code, state, error.message);
  assert.ok(String(error.message).startsWith(`${code}:`), `expected ${code}: ${error.message}`);
  return true;
};
const FORBIDDEN = refusal('42501', 'forbidden');
const NOT_FOUND = refusal('P0001', 'not_found');
const CONFLICT = refusal('P0001', 'conflict');
const INVALID = refusal('P0001', 'invalid');
const DENIED = error => (assert.match(error.message, /permission denied/), true);

const all = async (db, sql, params = []) => (await db.query(sql, params)).rows;
/** Everything this database keeps of organizations, for "nothing changed". */
async function contents(db) {
  const names = await all(
    db,
    `SELECT tablename AS name FROM pg_tables WHERE schemaname = 'threatlint_private'
     AND tablename <> 'schema_version' ORDER BY 1`,
  );
  const kept = {};
  for (const { name } of names)
    kept[name] = await all(
      db,
      `SELECT to_jsonb(r)::text AS row FROM threatlint_private.${name} r ORDER BY 1`,
    );
  return kept;
}

// ── The project ──────────────────────────────────────────────────────────────

const MODEL = Object.freeze({
  ...{ provider: 'claude', name: 'Model service', enabled: true, isDefault: false },
  fields: { model: 'model-a', baseUrl: GATEWAY },
});
/** The values of a request that saves the connection. */
const saving = (integration, revision, { fields, ...change } = {}) => ({
  ...{ integration, revision: String(revision) },
  ...{ provider: 'claude', name: 'Model service', enabled: 'true', isDefault: 'false', ...change },
  ...Object.fromEntries(
    Object.entries(fields ?? MODEL.fields).map(([name, value]) => [`field.${name}`, value]),
  ),
});

/** Acme with its people and its model, asking on the web and answering on the page. */
async function project(t, options = { migrations: MIGRATIONS }) {
  const db = await supabaseDatabase(t, options);
  for (const each of [ALICE, BOB, EVE]) {
    await addGithubPerson(db, each);
    await desk(db, each, 'sync_me');
  }
  const create = async (who, p_name) =>
    (await desk(db, who, 'create_organization', { p_name, p_request: crypto.randomUUID() })).id;
  const acme = await create(ALICE, 'Acme');
  const place = { p_org: acme };
  const add = async (who, p_role, act = desk) => {
    const { githubId: p_github_id, login: p_login } = who;
    await act(db, ALICE, 'add_member', { ...place, p_github_id, p_login, p_name: p_login, p_role });
    await desk(db, who, 'accept_organization', place);
  };
  await add(BOB, 'analyst');
  const key = crypto.randomUUID();
  await desk(db, ALICE, 'save_integration', {
    ...{ ...place, p_integration: key, p_revision: 0, p_connection: MODEL },
    p_secrets: { apiKey: SEALED },
  });
  const { model } = await desk(db, ALICE, 'set_organization_model', {
    ...{ ...place, p_integration: key, p_from: null },
  });
  await desk(db, ALICE, 'set_web_model', { ...place, p_choice: model.id });
  const ticket = async () => (await gate(db, BOB, 'web_model_ticket', place)).ticket;
  return {
    ...{ db, acme, place, key, create, add, ticket },
    /** Asked by the gateway in the name of the person: the id of the request. */
    ask: async (p_kind, p_values = {}, who = ALICE) =>
      (await gate(db, who, 'request_confirmation', { ...place, p_kind, p_values })).id,
    confirm: async (p_request, p_choices = {}, p_secrets = {}, who = ALICE) =>
      (await desk(db, who, 'confirm', { p_request, p_choices, p_secrets })).state,
    useTicket: p_ticket =>
      desk(db, SERVICE_ROLE, 'svc_open_web_model', { p_ticket, p_purpose: 'review' }),
  };
}

/** first runs and stays open; second waits for it; first commits: the outcome of second. */
async function inTurn(db, who, first, second) {
  const held = await transaction(db, personRole(who));
  try {
    await held.client.query(...statement(...first));
    const waiting = Promise.allSettled([second()]);
    const end = Date.now() + 2500;
    for (let blocked = 0; !blocked;) {
      assert.ok(Date.now() < end, 'the second waits for the first');
      [{ blocked }] = await all(
        db,
        'SELECT count(*)::int AS blocked FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid))',
        [held.pid],
      );
    }
    await held.end(true);
    return (await waiting)[0];
  } finally {
    await held.end(false);
  }
}

describe('Feature: the file of 0013', () => {
  it('Scenario: Given its wrappers when they are read then the gateway’s ask, read the state and take back, and none reads, confirms or gives a secret', () => {
    const wrappers = [
      ...migrationSql('0013').matchAll(
        /^create or replace function public\.threatlint_(\w+)\([^]*?^as \$\$([^]*?)^\$\$;$/gm,
      ),
    ].map(([, name, body]) => [name, /threatlint_private\.(op_\w+)/.exec(body)[1]]);
    assert.deepEqual(
      wrappers.filter(([name]) => name.startsWith('gw_')),
      [
        ['gw_request_confirmation', 'op_request_confirmation'],
        ['gw_confirmation_state', 'op_confirmation_state'],
        ['gw_decline_confirmation', 'op_decline_confirmation'],
      ],
    );
    assert.equal(wrappers.length, 9);
  });
});

describe('Feature: who may ask, and who confirms', { skip: SKIP }, () => {
  it('Scenario: Given every role when it calls the functions of the others, or reaches for the tables, then it is refused, and no row is changed or deleted by anybody', async t => {
    const { db, place, ask } = await project(t);
    const id = await ask('allow_web_model');
    const request = { p_request: id };
    const asking = {
      request_confirmation: { ...place, p_kind: 'allow_web_model', p_values: {} },
      confirmation_state: { ...place, ...request },
      decline_confirmation: { ...place, ...request },
    };
    const answering = { confirmation: request, confirm: request, confirmation_secrets: request };
    for (const role of [ANON_ROLE, SERVICE_ROLE, GATEWAY_ROLE])
      for (const [name, args] of Object.entries({ ...asking, ...answering }))
        await assert.rejects(desk(db, role, name, args), DENIED, `${role.role} ${name}`);
    for (const role of [ANON_ROLE, SERVICE_ROLE, personRole(ALICE)])
      for (const [name, args] of Object.entries(asking))
        await assert.rejects(
          desk(db, role, `gw_${name}`, { p_actor: ALICE.githubId, ...args }),
          DENIED,
          `${role.role} gw_${name}`,
        );
    for (const role of [ANON_ROLE, SERVICE_ROLE, GATEWAY_ROLE, personRole(ALICE)])
      for (const table of TABLES)
        await assert.rejects(
          runAs(db, role, `SELECT * FROM threatlint_private.${table}`, []),
          DENIED,
        );
    await desk(db, ALICE, 'decline_confirmation', { ...place, ...request });
    for (const [table, column] of [
      ['confirmation_requests', 'kind'],
      ['confirmation_request_values', 'value'],
      ['confirmation_answers', 'answered_at'],
    ])
      for (const sql of [
        `DELETE FROM threatlint_private.${table}`,
        `UPDATE threatlint_private.${table} SET ${column} = ${column}`,
        `TRUNCATE threatlint_private.${table} CASCADE`,
      ])
        await assert.rejects(db.query(sql), /(append_only|hard_delete_refused): /, sql);
  });

  it('Scenario: Given the gateway’s login that sets the claims of the administrator itself when it confirms then it is refused, and Alice does it with her own sign-in', async t => {
    const { db, key, ask, confirm } = await project(t);
    const id = await ask('remove_connection', { integration: key });
    const posing = { ...GATEWAY_ROLE, claims: personRole(ALICE).claims };
    await assert.rejects(desk(db, posing, 'confirm', { p_request: id }), DENIED);
    assert.equal(await confirm(id), 'confirmed');
  });

  it('Scenario: Given an administrator whom the gateway made when it asks in her name, or she confirms what was asked before she lost her confirmed role, then it is refused', async t => {
    const { db, place, key, add, ask, confirm } = await project(t);
    await add(EVE, 'administrator', gate);
    const removal = ['remove_connection', { integration: key }];
    await assert.rejects(ask(...removal, EVE), FORBIDDEN);
    await assert.rejects(ask(...removal, BOB), FORBIDDEN);
    const confirming = { ...place, p_github_id: EVE.githubId };
    await desk(db, ALICE, 'confirm_member', confirming);
    const id = await ask(...removal, EVE);
    for (const p_role of ['analyst', 'administrator'])
      await gate(db, ALICE, 'set_role', { ...confirming, p_role });
    await assert.rejects(confirm(id, {}, {}, EVE), FORBIDDEN);
    await assert.rejects(confirm(id), NOT_FOUND);
  });

  it('Scenario: Given a connection of another organization when a request names it then it is not there, and saving over it is refused', async t => {
    const { db, create, ask, confirm } = await project(t);
    const beta = await create(EVE, 'Beta');
    const theirs = crypto.randomUUID();
    await desk(db, EVE, 'save_integration', {
      ...{ p_org: beta, p_integration: theirs, p_revision: 0, p_connection: MODEL },
      p_secrets: { apiKey: SEALED },
    });
    for (const kind of ['remove_connection', 'default_connection', 'choose_model'])
      await assert.rejects(ask(kind, { integration: theirs }), NOT_FOUND);
    await assert.rejects(ask('save_connection', saving(theirs, 1)), CONFLICT);
    const kept = await contents(db);
    const id = await ask('save_connection', saving(theirs, 0));
    const shown = await desk(db, ALICE, 'confirmation', { p_request: id });
    assert.deepEqual(
      [shown.connection.before, shown.connection.savedSecrets, shown.asks.newSecret.typed],
      [null, [], ['baseUrl']],
    );
    await assert.rejects(confirm(id, { typed: { baseUrl: GATEWAY } }), INVALID);
    assert.deepEqual((await contents(db)).integrations, kept.integrations);
  });
});

describe('Feature: what the page asks', { skip: SKIP }, () => {
  it('Scenario: Given an administrator of more organizations than the page names when it reads a request then it has the 20 earliest that there are and the 20 earliest that were deleted', async t => {
    const { db, ask } = await project(t);
    await db.query(
      `WITH made AS (
         INSERT INTO threatlint_private.organizations (id, slug, name, deleted_at)
         SELECT 'org_' || lpad(n::text, 32, '0'), 'other-' || n, 'Other ' || n,
           CASE WHEN n % 2 = 0 THEN now() END
         FROM generate_series(1, 42) n RETURNING id
       )
       INSERT INTO threatlint_private.memberships (org_id, github_id, role, via, added_at, accepted_at)
       SELECT id, $1, 'viewer', 'creator', now() - right(id, 2)::int * interval '1 day', now() FROM made`,
      [ALICE.githubId],
    );
    const p_request = await ask('allow_web_model');
    const { others } = (await desk(db, ALICE, 'confirmation', { p_request })).organization;
    const wanted = Array.from({ length: 40 }, (_, n) => 42 - n);
    assert.deepEqual(
      others.map(({ name, deletedAt }) => [name, deletedAt !== null]),
      wanted.map(n => [`Other ${n}`, n % 2 === 0]),
    );
  });

  it('Scenario: Given each provider’s address when any part of it changes then the whole new part has to be typed, and nothing else has', async t => {
    const { db, place, ask } = await project(t);
    const valueOf = ({ name, type, options }, which) => {
      if (options) return options.filter(({ value }) => value).at(which).value;
      return type === 'url' ? `https://${name}.example/${which}` : `${name}${which}`;
    };
    for (const { id: provider, fields } of ORGANIZATION_PROVIDERS) {
      const address = addressFields(provider);
      const before = Object.fromEntries(fields.map(field => [field.name, valueOf(field, 0)]));
      const typedOf = async (integration, now, revision = 0) => {
        const values = saving(integration, revision, { provider, fields: now });
        const id = await ask('save_connection', values);
        const { asks } = await desk(db, ALICE, 'confirmation', { p_request: id });
        await gate(db, ALICE, 'decline_confirmation', { ...place, p_request: id });
        return asks.savedSecret.typed.toSorted();
      };
      assert.deepEqual(
        await typedOf(crypto.randomUUID(), before),
        address.toSorted(),
        `a new ${provider}`,
      );
      const id = crypto.randomUUID();
      await desk(db, ALICE, 'save_integration', {
        ...{ ...place, p_integration: id, p_revision: 0, p_secrets: {} },
        p_connection: { provider, name: 'Saved', enabled: true, isDefault: false, fields: before },
      });
      for (const field of fields)
        assert.deepEqual(
          await typedOf(id, { ...before, [field.name]: valueOf(field, 1) }, 1),
          address.includes(field.name) ? [field.name] : [],
          `${provider}: ${field.name}`,
        );
    }
  });

  for (const [what, fields, needed] of [
    ['a new key', MODEL.fields, { replaceSecret: true }],
    [
      'another address on the same host',
      { ...MODEL.fields, baseUrl: `${GATEWAY}/two` },
      { typed: { baseUrl: `${GATEWAY}/two` } },
    ],
  ])
    it(`Scenario: Given a model that the web app may use when it gets ${what} without the tick for the web then neither a ticket from before nor a new one opens it; with the tick it is allowed`, async t => {
      const { key, ask, confirm, ticket, useTicket, db, place } = await project(t);
      const old = await ticket();
      const choices = { ...needed, useForOrganization: true };
      const secrets = { apiKey: NEW_SEALED };
      const first = await ask('save_connection', saving(key, 1, { fields }));
      const { useForOrganization: _use, ...without } = choices;
      await assert.rejects(confirm(first, without, secrets), INVALID);
      assert.equal(await confirm(first, choices, secrets), 'confirmed');
      await assert.rejects(useTicket(old), FORBIDDEN);
      await assert.rejects(ticket(), FORBIDDEN);
      const again = await ask('save_connection', saving(key, 2, { fields }));
      const allowed = { replaceSecret: true, useForOrganization: true, allowWeb: true };
      assert.equal(await confirm(again, allowed, secrets), 'confirmed');
      assert.deepEqual((await useTicket(await ticket())).secrets, secrets);
      // Not opened by a computer.
      const { people } = await desk(db, ALICE, 'received_secrets', place);
      assert.deepEqual(people, []);
    });

  it('Scenario: Given a tick for the web on a connection that is not the organization’s model when it is confirmed then nothing at all is saved, and the web still opens only the model', async t => {
    const { db, ask, confirm, ticket, useTicket } = await project(t);
    const id = await ask('save_connection', saving(crypto.randomUUID(), 0));
    const kept = await contents(db);
    const typed = { typed: { baseUrl: GATEWAY } };
    await assert.rejects(
      confirm(id, { ...typed, allowWeb: true }, { apiKey: NEW_SEALED }),
      INVALID,
    );
    assert.deepEqual(await contents(db), kept);
    assert.deepEqual((await useTicket(await ticket())).secrets, { apiKey: SEALED });
  });
});

describe('Feature: an answer counts once', { skip: SKIP }, () => {
  it('Scenario: Given one request when it is confirmed twice, or taken back meanwhile, then it runs once and both hear that it is confirmed', async t => {
    const { db, place, key, ask, confirm } = await project(t);
    const values = saving(key, 1, { name: 'Renamed' });
    for (const second of [
      id => confirm(id),
      async p_request =>
        (await gate(db, ALICE, 'decline_confirmation', { ...place, p_request })).state,
    ]) {
      const [{ revision }] = await all(db, 'SELECT revision FROM threatlint_private.integrations');
      const id = await ask('save_connection', { ...values, revision: String(revision) });
      const said = await inTurn(db, ALICE, ['confirm', { p_request: id }], () => second(id));
      assert.equal(said.value, 'confirmed', String(said.reason));
      const [now] = await all(db, 'SELECT revision FROM threatlint_private.integrations');
      assert.equal(now.revision, revision + 1);
    }
  });

  it('Scenario: Given a request that waits while the connection is changed when it is confirmed then it is told that it is out of date', async t => {
    const { db, place, key, ask, confirm } = await project(t);
    const id = await ask('remove_connection', { integration: key });
    const change = {
      ...{ ...place, p_integration: key, p_revision: 1 },
      p_connection: { ...MODEL, name: 'Changed' },
    };
    const said = await inTurn(db, ALICE, ['save_integration', change], () => confirm(id));
    CONFLICT(said.reason);
  });
});

describe('Feature: applying 0013', { skip: SKIP }, () => {
  it('Scenario: Given a project without 0012 when 0013 is applied then it refuses and changes nothing', async t => {
    const db = await supabaseDatabase(t, { migrations: BEFORE.slice(0, -1), later: false });
    await assert.rejects(
      db.migrate('0013'),
      /Apply 0012_threatlint_confirmed_configuration.sql first/,
    );
    const [{ made }] = await all(
      db,
      "SELECT to_regclass('threatlint_private.confirmation_requests') AS made",
    );
    assert.equal(made, null);
  });

  it('Scenario: Given requests of every state when 0002 and 0006 to 0013 are applied again, in any order, then nothing changes, the rules hold, and the README’s query shows what was confirmed', async t => {
    const { db, place, key, ask, confirm } = await project(t);
    const renamed = saving(key, 1, { name: 'Renamed' });
    assert.equal(await confirm(await ask('save_connection', renamed)), 'confirmed');
    await gate(db, ALICE, 'decline_confirmation', {
      ...{ ...place, p_request: await ask('allow_web_model') },
    });
    const old = await ask('allow_web_model');
    await ageConfirmations(db, 15 * 60_000);
    const waiting = await ask('remove_connection', { integration: key });
    const before = await contents(db);
    for (const migration of [
      ...['0013', '0012', '0011', '0002', '0006', '0007', '0008', '0009', '0010', '0013', '0011'],
    ]) {
      await db.migrate(migration);
      assert.deepEqual(await contents(db), before, migration);
    }
    await assert.rejects(confirm(old, { allowWeb: true }), CONFLICT);
    assert.equal(await confirm(waiting), 'confirmed');

    const [listing] = readmeStatements('confirmation_request_values');
    const listed = (await all(db, listing)).map(({ slug, confirmed_by, kind, asked_in, what }) => [
      ...[slug, confirmed_by, kind, asked_in, what.includes(key)],
    ]);
    assert.deepEqual(listed, [
      ['acme', 'alice', 'remove_connection', 'web app', true],
      ['acme', 'alice', 'save_connection', 'web app', true],
    ]);
  });
});
