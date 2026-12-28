'use strict';

/**
 * The organization's model in the web app, who may open saved secrets, and who may change connections, the
 * model and settings: migrations 0011 and 0012 (deploy/supabase/migrations/0011_threatlint_web_model.sql
 * and 0012_threatlint_confirmed_configuration.sql) over 0001 to 0010 on a real PostgreSQL server, checked
 * against deploy/supabase/organizations-contract.md, sections 17 and 18.
 *
 * Alice made Acme and administers it, Bob is an analyst and Carol a viewer; Alice gave both their role in
 * the desktop app. Acme has a model connection with a sealed key and chose it. Eve is a stranger. `gate`
 * calls with the web gateway's login, for whomever it names: what it may not reach is tested with it.
 *
 * The first feature reads the files. The others are skipped unless THREATLINT_TEST_DATABASE_URL names a
 * disposable loopback server (helpers/supabase-pg.cjs).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {
  supabaseDatabase,
  migrationSql,
  personRole,
  transaction,
  runAs,
  addGithubPerson,
  signInAgain,
  SKIP,
  ANON_ROLE,
  GATEWAY_ROLE,
} = require('./helpers/supabase-pg.cjs');
const { readmeStatements } = require('./helpers/owner-readme.cjs');
const { personRecordAfterSync } = require('../lib/shared-library/organization-state.cjs');

const CONTRACT = path.join(__dirname, '../../deploy/supabase/organizations-contract.md');
const README = path.join(__dirname, '../../deploy/supabase/README.md');
const BEFORE = Object.freeze([
  ...['0001', '0002', '0003', '0004', '0005', '0006', '0007', '0008', '0009', '0010'],
]);
const MIGRATIONS = Object.freeze([...BEFORE, '0011']);
const person = (n, githubId, login) =>
  Object.freeze({
    userId: `${String(n).repeat(8)}-${String(n).repeat(4)}-4${String(n).repeat(3)}-8${String(n).repeat(3)}-${String(n).repeat(12)}`,
    ...{ githubId, login, name: login, email: `${login}@example.com` },
  });
const ALICE = person(1, 1000001, 'alice');
const BOB = person(2, 1000002, 'bob');
const CAROL = person(3, 1000003, 'carol');
const EVE = person(4, 1000004, 'eve');
const MONA = person(5, 1000005, 'mona');
const HUBOT = person(6, 480938, 'hubot');
const PEOPLE = Object.freeze([ALICE, BOB, CAROL, EVE, MONA, HUBOT]);
const SERVICE_ROLE = Object.freeze({
  role: 'service_role',
  claims: Object.freeze({ role: 'service_role' }),
});
/** The format of a sealed secret, of nothing: the project cannot tell. */
const SEALED = `v1:0123abcd:${Buffer.alloc(40, 7).toString('base64')}`;
/** The project's App, and the GitHub organizations that installed it. */
const APP = 424242;
const CORP = Object.freeze({ id: 9001, login: 'acme-corp', installation: 7001 });
const EVES = Object.freeze({ id: 9002, login: 'eve-corp', installation: 7002 });
const TABLES = Object.freeze(['web_model_permissions', 'web_model_tickets', 'confirmed_roles']);

// ── Calls ────────────────────────────────────────────────────────────────────

const TYPES = Object.freeze({
  ...{ p_org: 'text', p_login: 'text', p_name: 'text', p_role: 'text', p_via: 'text' },
  ...{ p_purpose: 'text', p_ticket: 'text', p_action: 'text' },
  ...{ p_request: 'uuid', p_link: 'uuid' },
  ...{ p_integration: 'uuid', p_revision: 'integer', p_from: 'bigint', p_choice: 'bigint' },
  ...{ p_actor: 'bigint', p_github_id: 'bigint', p_app: 'bigint', p_github_org: 'bigint' },
  ...{ p_as_of: 'timestamptz', p_invited_at: 'timestamptz', p_fresh_at: 'timestamptz' },
});
const statement = (name, args) => {
  const typeOf = key =>
    name === 'svc_github_connect' && key === 'p_installation' ? 'bigint' : (TYPES[key] ?? 'jsonb');
  const list = Object.keys(args).map((key, n) => `${key} => $${n + 1}::${typeOf(key)}`);
  return [
    `SELECT public.threatlint_${name}(${list.join(', ')}) AS result`,
    Object.values(args).map(value =>
      value && typeof value === 'object' ? JSON.stringify(value) : value,
    ),
  ];
};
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
const NOT_MEMBER = refusal('42501', 'not_member');
const NOT_FOUND = refusal('P0001', 'not_found');
const CONFLICT = refusal('P0001', 'conflict');
const INVALID = refusal('P0001', 'invalid');
const SUSPENDED = refusal('P0001', 'suspended');
const LIMIT = refusal('P0001', 'limit');
const DENIED = error => (assert.match(error.message, /permission denied/), true);
const saying = text => error => {
  assert.equal(error.message, `forbidden: ${text}`);
  return FORBIDDEN(error);
};
const UNCONFIRMED = saying(
  'your access has to be confirmed first: ask an administrator of this organization to confirm you in the Threatlint desktop app',
);
const NOT_ALLOWED = saying('this organization does not allow its model in the web app');
const TICKET_REFUSED = saying('this ticket is not valid; ask for a new one');

const all = async (db, sql, params = []) => (await db.query(sql, params)).rows;
const one = async (db, sql, params = []) => (await all(db, sql, params))[0] ?? null;
const eventsOf = (db, ...kinds) =>
  all(
    db,
    `SELECT kind, actor::int, subject_github_id::int AS subject, role, reason,
       integration_id AS integration
     FROM threatlint_private.events WHERE kind = ANY ($1) ORDER BY id`,
    [kinds],
  );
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
const suspend = (db, suspended) =>
  db.query(
    'UPDATE threatlint_private.organizations SET suspended_at = CASE WHEN $1 THEN now() END',
    [suspended],
  );

// ── People and access ────────────────────────────────────────────────────────

const pin = (org, { githubId, login, name }, role) => ({
  ...{ p_org: org, p_github_id: githubId, p_login: login, p_name: name, p_role: role },
});
const enter = (db, who, org) => desk(db, who, 'accept_organization', { p_org: org });
async function add(db, org, who, role, { by = ALICE, act = desk } = {}) {
  await act(db, by, 'add_member', pin(org, who, role));
  await enter(db, who, org);
}
const invite = (db, org, login, role, { by = ALICE, act = desk } = {}) =>
  act(db, by, 'invite', { p_org: org, p_login: login, p_role: role });
const setRole = (db, org, who, role, { by = ALICE, act = desk } = {}) =>
  act(db, by, 'set_role', { p_org: org, p_github_id: who.githubId, p_role: role });
const remove = (db, org, who, { act = desk } = {}) =>
  act(db, ALICE, 'remove_member', { p_org: org, p_github_id: who.githubId });
/** The person signs in to GitHub again, and their desktop app syncs: an invitation binds then. */
async function signIn(db, who) {
  await signInAgain(db, who);
  await desk(db, who, 'sync_me');
}
const confirm = (db, org, who, { by = ALICE, ...more } = {}) =>
  desk(db, by, 'confirm_member', { p_org: org, p_github_id: who.githubId, ...more });
const unconfirmed = async (db, who, org, act = desk) =>
  (await act(db, who, 'unconfirmed_members', { p_org: org })).people.map(
    ({ person: { githubId }, role }) => `${githubId} ${role}`,
  );

/** The answers of GitHub, as the Edge Function threatlint-github records them. */
/** Connects as somebody in the desktop app, or on the web, where the gateway gets a ticket for them. */
const connect = (db, org, who, github, role) =>
  desk(db, SERVICE_ROLE, 'svc_github_connect', {
    ...{ p_actor: who.githubId, p_org: org, p_app: APP, p_installation: github.installation },
    ...{ p_github_org: github.id, p_login: github.login, p_role: role },
  });
async function connectOnWeb(db, org, who, github, role) {
  const { ticket } = await gate(db, who, 'github_ticket', { p_action: 'connect', p_org: org });
  await desk(db, SERVICE_ROLE, 'svc_github_ticket', { p_ticket: ticket });
  // It was used at the end of its minute, and GitHub was slow.
  await db.query(
    "UPDATE threatlint_private.web_tickets SET issued_at = issued_at - interval '90 seconds'",
  );
  await connect(db, org, who, github, role);
}
async function answered(db, org, who, member) {
  const { id, login, at } = await one(
    db,
    `SELECT id, login, clock_timestamp()::text AS at
     FROM threatlint_private.github_links WHERE org_id = $1 AND ended_at IS NULL`,
    [org],
  );
  return desk(db, SERVICE_ROLE, 'svc_github_record', {
    ...{ p_link: id, p_app: APP, p_as_of: at },
    p_installation: { state: 'active', login, refused: false },
    p_checks: [{ githubId: who.githubId, login: who.login, member }],
  });
}

// ── The project ──────────────────────────────────────────────────────────────

/** Saves a model service of the organization, with a key: its id. */
async function save(db, org, { id = crypto.randomUUID(), from = 0, key = true } = {}) {
  await desk(db, ALICE, 'save_integration', {
    ...{ p_org: org, p_integration: id, p_revision: from },
    p_connection: {
      ...{ provider: 'claude', name: 'Model service', enabled: true, isDefault: false },
      fields: { model: 'model-a' },
    },
    p_secrets: key ? { apiKey: SEALED } : {},
  });
  return id;
}
const modelOf = async (db, org) =>
  (await desk(db, ALICE, 'organization_model', { p_org: org })).model;
/** Chooses the connection's model, or none: the id of the choice. */
async function choose(db, org, integration, act = desk) {
  const from = (await modelOf(db, org))?.id ?? null;
  const said = await act(db, ALICE, 'set_organization_model', {
    ...{ p_org: org, p_integration: integration, p_from: from },
  });
  return said.model?.id ?? null;
}

/** Acme with its people, connection and choice: { db, acme, key, choice }. */
async function project(t, options = { migrations: MIGRATIONS }) {
  const db = await supabaseDatabase(t, options);
  for (const each of PEOPLE) {
    await addGithubPerson(db, each);
    await desk(db, each, 'sync_me');
  }
  const request = { p_name: 'Acme', p_request: crypto.randomUUID() };
  const { id: acme } = await desk(db, ALICE, 'create_organization', request);
  await add(db, acme, BOB, 'analyst');
  await add(db, acme, CAROL, 'viewer');
  const key = await save(db, acme);
  return { db, acme, key, choice: await choose(db, acme, key) };
}
/** Opens the saved key as the person, as the desktop app does. */
const open = (db, who, org, key) =>
  desk(db, who, 'use_integration', { p_org: org, p_integration: key, p_purpose: 'review' });
const opens = async (db, who, org, key) => {
  try {
    return (await open(db, who, org, key)).secrets.apiKey === SEALED;
  } catch (error) {
    UNCONFIRMED(error);
    return false;
  }
};
const allow = (db, org, choice, who = ALICE) =>
  desk(db, who, 'set_web_model', { p_org: org, p_choice: choice });
const ticketOf = async (db, who, org) =>
  (await gate(db, who, 'web_model_ticket', { p_org: org })).ticket;
const use = (db, ticket, purpose = 'review') =>
  desk(db, SERVICE_ROLE, 'svc_open_web_model', { p_ticket: ticket, p_purpose: purpose });

/** Waits until a call waits for the lock that the connection pid holds or waits for: its own pid. */
async function waitForBlocked(db, pid) {
  const end = Date.now() + 2500;
  for (;;) {
    const blocked = await one(
      db,
      'SELECT pid FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid))',
      [pid],
    );
    if (blocked) return blocked.pid;
    assert.ok(Date.now() < end, 'a call waits for the lock');
  }
}
/** first runs and stays open; second waits for it; first commits: the outcome of second. */
async function inTurn(db, first, second) {
  const held = await transaction(db, first[0].userId ? personRole(first[0]) : first[0]);
  try {
    await held.client.query(...statement(first[1], first[2]));
    const waiting = Promise.allSettled([desk(db, ...second)]);
    await waitForBlocked(db, held.pid);
    await held.end(true);
    return (await waiting)[0];
  } finally {
    await held.end(false);
  }
}

/**
 * Applies 0012 while a transaction of the gateway that made the call `first` is open and the call `then`
 * comes: the migration waits for the first, and the second for the migration. Before the first commits,
 * meanwhile(client) sees what it sees. The outcome of the second.
 */
async function whileApplied(db, first, then, meanwhile = () => {}) {
  const held = await transaction(db, GATEWAY_ROLE);
  try {
    await held.client.query(...statement(...first));
    const migrating = Promise.allSettled([db.migrate('0012')]);
    const migration = await waitForBlocked(db, held.pid);
    const waiting = Promise.allSettled([desk(db, GATEWAY_ROLE, ...then)]);
    await waitForBlocked(db, migration);
    await meanwhile(held.client);
    await held.end(true);
    assert.equal((await migrating)[0].reason, undefined);
    return (await waiting)[0];
  } finally {
    await held.end(false);
  }
}

describe('Feature: the file of 0011', () => {
  const partOf = (version, pattern) => migrationSql(version).match(pattern)[0];

  it('Scenario: Given what 0011 has of 0005 and 0009 when it is compared then the use of a connection has one more line, and the kinds of events are the same', () => {
    const useOf =
      /^create or replace function threatlint_private\.op_use_integration\([^]*?^\$\$;$/m;
    const own = '    perform threatlint_private.require_confirmed_role(p_actor, p_org);\n';
    const replaced = partOf('0011', useOf);
    assert.equal(replaced.split(own).length, 2);
    assert.equal(replaced.replace(own, ''), partOf('0005', useOf));
    const kinds = /check \(kind in \([^)]+\)\)/;
    assert.equal(partOf('0011', kinds), partOf('0009', kinds));
  });

  it('Scenario: Given the wrappers of 0011 when they are read then only the desktop’s allow the model or confirm a member', () => {
    const wrappers = [
      ...migrationSql('0011').matchAll(
        /^create or replace function public\.threatlint_(\w+)\([^]*?^as \$\$([^]*?)^\$\$;$/gm,
      ),
    ];
    const calling = pattern =>
      wrappers.filter(([, , body]) => pattern.test(body)).map(([, name]) => name);
    assert.deepEqual(calling(/op_allow_web_model|op_confirm_member/), [
      ...['set_web_model', 'confirm_member'],
    ]);
    assert.deepEqual(calling(/op_open_web_model/), ['svc_open_web_model']);
    assert.deepEqual(calling(/gw_actor/), [
      ...['gw_web_model', 'gw_end_web_model', 'gw_web_model_ticket', 'gw_unconfirmed_members'],
    ]);
  });
});

describe('Feature: only a confirmed role opens saved keys', { skip: SKIP }, () => {
  describe('Rule: a role that the web gateway gave opens nothing until an administrator confirms it on the desktop', () => {
    const web = { act: gate };
    /** The gateway says that the account has this username now. */
    async function nameAs(db, who, login) {
      const { at } = await one(db, 'SELECT now()::text AS at');
      await gate(db, who, 'sync_person', { p_login: login, p_name: login, p_fresh_at: at });
    }
    /** Each way to give `who` a role with the gateway's login: what it is, and the role. */
    const WAYS = [
      [
        'it adds a stranger as administrator and accepts for her',
        async (db, acme) => {
          await gate(db, ALICE, 'add_member', pin(acme, EVE, 'administrator'));
          await gate(db, EVE, 'accept_organization', { p_org: acme });
        },
        ...[EVE, 'administrator'],
      ],
      [
        'it adds her with an emailed invitation',
        async (db, acme) => {
          const { at } = await one(db, "SELECT (now() - interval '1 minute')::text AS at");
          await gate(db, ALICE, 'add_member', {
            ...{ ...pin(acme, EVE, 'analyst'), p_via: 'email_invitation', p_invited_at: at },
          });
          await enter(db, EVE, acme);
        },
        ...[EVE, 'analyst'],
      ],
      [
        'it invites her username, and her own desktop app binds it',
        async (db, acme) => {
          await invite(db, acme, EVE.login, 'administrator', web);
          await signIn(db, EVE);
          await enter(db, EVE, acme);
        },
        ...[EVE, 'administrator'],
      ],
      [
        'it says that she has the username an administrator invited on the desktop',
        async (db, acme) => {
          await invite(db, acme, 'newcomer', 'administrator');
          await nameAs(db, EVE, 'newcomer');
          await gate(db, EVE, 'accept_organization', { p_org: acme });
        },
        ...[EVE, 'administrator'],
      ],
      [
        'it invites again, higher than an administrator did on the desktop',
        async (db, acme) => {
          await invite(db, acme, EVE.login, 'analyst');
          await invite(db, acme, EVE.login, 'administrator', web);
          await signIn(db, EVE);
          await enter(db, EVE, acme);
        },
        ...[EVE, 'administrator'],
      ],
      [
        'it raises a viewer',
        (db, acme) => setRole(db, acme, CAROL, 'administrator', web),
        ...[CAROL, 'administrator'],
      ],
      [
        'it raises an analyst who was confirmed',
        (db, acme) => setRole(db, acme, BOB, 'administrator', web),
        ...[BOB, 'administrator'],
      ],
      [
        'it lowers an analyst and raises him again',
        async (db, acme) => {
          await setRole(db, acme, BOB, 'viewer', web);
          await setRole(db, acme, BOB, 'analyst', web);
        },
        ...[BOB, 'analyst'],
      ],
      [
        'it removes an analyst and adds him again',
        async (db, acme) => {
          await remove(db, acme, BOB, web);
          await add(db, acme, BOB, 'analyst', web);
        },
        ...[BOB, 'analyst'],
      ],
      [
        'he leaves, and it adds him again',
        async (db, acme) => {
          await desk(db, BOB, 'leave_organization', { p_org: acme });
          await add(db, acme, BOB, 'analyst', web);
        },
        ...[BOB, 'analyst'],
      ],
      [
        'it raises the role that a GitHub organization gives, and one more member joins',
        async (db, acme) => {
          await connect(db, acme, ALICE, CORP, 'analyst');
          await gate(db, ALICE, 'set_github_role', { p_org: acme, p_role: 'administrator' });
          await answered(db, acme, EVE, true);
        },
        ...[EVE, 'administrator'],
      ],
      [
        'it raises a member of the GitHub organization, who leaves and joins again',
        async (db, acme) => {
          await connect(db, acme, ALICE, CORP, 'viewer');
          await answered(db, acme, EVE, true);
          await setRole(db, acme, EVE, 'analyst', web);
          await answered(db, acme, EVE, false);
          await answered(db, acme, EVE, true);
        },
        ...[EVE, 'analyst'],
      ],
      [
        'a former member through GitHub joins again through a link that an unconfirmed administrator made',
        async (db, acme) => {
          await connect(db, acme, ALICE, CORP, 'analyst');
          await answered(db, acme, EVE, true);
          await setRole(db, acme, EVE, 'analyst', web);
          await answered(db, acme, EVE, false);
          await gate(db, ALICE, 'unlink_github', { p_org: acme });
          await add(db, acme, MONA, 'administrator', web);
          await connect(db, acme, MONA, EVES, 'viewer');
          await answered(db, acme, EVE, true);
          await remove(db, acme, MONA);
        },
        ...[EVE, 'analyst'],
      ],
      [
        'the server connects a GitHub organization with the sign-in of an administrator, in place of his own',
        async (db, acme) => {
          await connect(db, acme, ALICE, CORP, 'viewer');
          await gate(db, ALICE, 'unlink_github', { p_org: acme });
          await connectOnWeb(db, acme, ALICE, EVES, 'administrator');
          await answered(db, acme, EVE, true);
        },
        ...[EVE, 'administrator'],
      ],
      [
        'Alice herself raises the role of a link that was made on the web',
        async (db, acme) => {
          await connectOnWeb(db, acme, ALICE, CORP, 'viewer');
          await desk(db, ALICE, 'set_github_role', { p_org: acme, p_role: 'analyst' });
          await answered(db, acme, EVE, true);
        },
        ...[EVE, 'analyst'],
      ],
      [
        'it adds a stranger as a viewer under the username of a colleague, and Alice raises her on the desktop',
        async (db, acme) => {
          await remove(db, acme, CAROL, web);
          await add(db, acme, EVE, 'viewer', web);
          await nameAs(db, EVE, CAROL.login);
          await setRole(db, acme, EVE, 'analyst');
        },
        ...[EVE, 'analyst'],
      ],
      [
        'it gives a viewer whom Alice added the username of a colleague, and Alice raises him on the desktop',
        async (db, acme) => {
          await add(db, acme, EVE, 'viewer');
          await nameAs(db, EVE, BOB.login);
          await setRole(db, acme, EVE, 'administrator');
        },
        ...[EVE, 'administrator'],
      ],
    ];
    for (const [way, take, who, role] of WAYS)
      it(`Scenario: Given that ${way}, when they use the desktop app, then they read what the role allows but open no key, allow and confirm nothing, until Alice confirms them`, async t => {
        const { db, acme, key, choice } = await project(t);
        await allow(db, acme, choice);
        await take(db, acme);
        const state = await desk(db, who, 'organization_state', { p_org: acme });
        assert.equal(state.role, role);
        await desk(db, who, 'integrations', { p_org: acme });

        await assert.rejects(open(db, who, acme, key), UNCONFIRMED);
        await assert.rejects(ticketOf(db, who, acme), UNCONFIRMED);
        await assert.rejects(confirm(db, acme, who, { by: who }), FORBIDDEN);
        await assert.rejects(allow(db, acme, choice, who), FORBIDDEN);
        assert.deepEqual(await eventsOf(db, 'credential_used', 'member_confirmed'), []);
        for (const [asking, act] of [
          ...[ALICE, who].flatMap(each => [
            [each, desk],
            [each, gate],
          ]),
        ])
          assert.deepEqual(await unconfirmed(db, asking, acme, act), [`${who.githubId} ${role}`]);

        const before = (await desk(db, ALICE, 'organization_state', { p_org: acme })).changes;
        assert.deepEqual(await confirm(db, acme, who, { p_role: role }), { people: [] });
        const after = (await desk(db, ALICE, 'organization_state', { p_org: acme })).changes;
        assert.ok(after.members > before.members);
        assert.equal(await opens(db, who, acme, key), true);
        assert.equal((await use(db, await ticketOf(db, who, acme))).secrets.apiKey, SEALED);
        await confirm(db, acme, who);
        assert.deepEqual(await eventsOf(db, 'member_confirmed'), [
          {
            ...{ kind: 'member_confirmed', actor: ALICE.githubId, subject: who.githubId, role },
            ...{ reason: null, integration: null },
          },
        ]);
      });
  });

  describe('Rule: whoever is not confirmed cannot make anybody confirmed', () => {
    it('Scenario: Given an administrator whom the gateway added when she gives roles on the desktop, in every way, then none of them opens a key, and two like her cannot confirm each other', async t => {
      const { db, acme, key } = await project(t);
      await add(db, acme, EVE, 'administrator', { act: gate });
      const eve = { by: EVE };
      await add(db, acme, MONA, 'administrator', eve);
      await setRole(db, acme, CAROL, 'analyst', eve);
      await invite(db, acme, HUBOT.login, 'administrator', eve);
      await signIn(db, HUBOT);
      await enter(db, HUBOT, acme);
      const stranger = person(7, 1000007, 'stranger');
      await addGithubPerson(db, stranger);
      const added = [EVE, MONA, CAROL, HUBOT];
      for (const who of added) {
        assert.equal(await opens(db, who, acme, key), false, who.login);
        for (const by of [EVE, MONA])
          await assert.rejects(confirm(db, acme, who, { by }), UNCONFIRMED);
      }
      assert.equal((await unconfirmed(db, ALICE, acme)).length, added.length);
      // Those whom she added count only themselves, but as administrators they read all.
      assert.equal((await unconfirmed(db, MONA, acme)).length, added.length);
      assert.deepEqual(await unconfirmed(db, CAROL, acme), [`${CAROL.githubId} analyst`]);
      assert.deepEqual(await unconfirmed(db, BOB, acme), []);
      await assert.rejects(unconfirmed(db, stranger, acme), NOT_MEMBER);
    });

    it('Scenario: Given her own GitHub organization when she connects it then its members open no key, and they do when a confirmed administrator connects one', async t => {
      const { db, acme, key } = await project(t);
      await add(db, acme, EVE, 'administrator', { act: gate });
      await connect(db, acme, EVE, EVES, 'administrator');
      await answered(db, acme, MONA, true);
      assert.equal(await opens(db, MONA, acme, key), false);
      await desk(db, ALICE, 'unlink_github', { p_org: acme });
      await connect(db, acme, ALICE, CORP, 'analyst');
      await answered(db, acme, HUBOT, true);
      assert.equal(await opens(db, HUBOT, acme, key), true);
    });

    it('Scenario: Given a confirmed member of the GitHub organization who administers when he confirms somebody then it is refused: he does not stay without GitHub', async t => {
      const { db, acme, key } = await project(t);
      await connect(db, acme, ALICE, CORP, 'administrator');
      await answered(db, acme, HUBOT, true);
      assert.equal(await opens(db, HUBOT, acme, key), true);
      await setRole(db, acme, CAROL, 'analyst', { act: gate });
      await assert.rejects(confirm(db, acme, CAROL, { by: HUBOT }), FORBIDDEN);
      await assert.rejects(confirm(db, acme, CAROL, { by: BOB }), FORBIDDEN);
      await assert.rejects(confirm(db, acme, EVE), NOT_FOUND);
      await desk(db, ALICE, 'add_member', pin(acme, EVE, 'analyst'));
      await assert.rejects(confirm(db, acme, EVE), NOT_FOUND, 'not accepted yet');
    });
  });

  describe('Rule: what a confirmed administrator gives on the desktop, and what GitHub confirms, needs nothing more', () => {
    it('Scenario: Given members added and invited on the desktop, and an organization made through the gateway, when they open a key then they get it, and whoever is made higher once that is confirmed', async t => {
      const { db, acme, key } = await project(t);
      await add(db, acme, EVE, 'administrator');
      await invite(db, acme, MONA.login, 'analyst', { by: EVE });
      await signIn(db, MONA);
      await enter(db, MONA, acme);
      for (const who of [ALICE, BOB, EVE, MONA])
        assert.equal(await opens(db, who, acme, key), true, who.login);
      // A lower role needs nobody, and the way back up a new confirmation.
      await setRole(db, acme, EVE, 'analyst', { act: gate });
      assert.equal(await opens(db, EVE, acme, key), true);
      await setRole(db, acme, EVE, 'administrator');
      assert.equal(await opens(db, EVE, acme, key), false);
      await confirm(db, acme, EVE, { p_role: 'administrator' });
      assert.equal(await opens(db, EVE, acme, key), true);
      const { id: own } = await gate(db, HUBOT, 'create_organization', {
        ...{ p_name: 'Hubot', p_request: crypto.randomUUID() },
      });
      assert.deepEqual(await unconfirmed(db, HUBOT, own), []);
      assert.deepEqual(await unconfirmed(db, ALICE, acme), []);
    });

    it('Scenario: Given members of a GitHub organization that Alice connected when they join again then the role that the link gives is confirmed, and one that was set for somebody needs it anew', async t => {
      const { db, acme, key } = await project(t);
      await connect(db, acme, ALICE, CORP, 'viewer');
      for (const who of [HUBOT, MONA]) await answered(db, acme, who, true);
      await setRole(db, acme, HUBOT, 'analyst');
      await confirm(db, acme, HUBOT);
      assert.equal(await opens(db, HUBOT, acme, key), true);
      await desk(db, ALICE, 'set_github_role', { p_org: acme, p_role: 'analyst' });
      for (const who of [HUBOT, MONA]) {
        await answered(db, acme, who, false);
        await answered(db, acme, who, true);
        assert.equal(await opens(db, who, acme, key), who === MONA, who.login);
      }
    });

    it('Scenario: Given a connection without a key when somebody who is not confirmed uses it then they get its fields', async t => {
      const { db, acme } = await project(t);
      await setRole(db, acme, CAROL, 'analyst', { act: gate });
      const bare = await save(db, acme, { key: false });
      assert.deepEqual((await open(db, CAROL, acme, bare)).secrets, {});
    });
  });

  describe('Rule: at the same moment as something else, nobody is confirmed for more than was read', () => {
    it('Scenario: Given a member who is raised while Alice confirms the role she read then she is told, and once more confirms the new one; two confirmations at once are one', async t => {
      const { db, acme, key } = await project(t);
      await setRole(db, acme, CAROL, 'analyst', { act: gate });
      const args = { p_org: acme, p_github_id: CAROL.githubId };
      const raised = await inTurn(
        db,
        [
          GATEWAY_ROLE,
          'gw_set_role',
          { p_actor: ALICE.githubId, ...args, p_role: 'administrator' },
        ],
        [ALICE, 'confirm_member', { ...args, p_role: 'analyst' }],
      );
      CONFLICT(raised.reason);
      assert.equal(await opens(db, CAROL, acme, key), false);
      const again = [ALICE, 'confirm_member', { ...args, p_role: 'administrator' }];
      assert.equal((await inTurn(db, again, again)).status, 'fulfilled');
      assert.equal((await eventsOf(db, 'member_confirmed')).length, 1);
      assert.equal(await opens(db, CAROL, acme, key), true);
    });
  });
});

describe('Feature: the organization’s model in the web app', { skip: SKIP }, () => {
  const allowedOf = async (db, who, org, act = desk) =>
    (await act(db, who, 'web_model', { p_org: org })).allowed;

  describe('Rule: a confirmed administrator allows it on the desktop, for the choice they read', () => {
    it('Scenario: Given a chosen model when Alice allows it, again, and ends it then every member reads who did, each change is one event, and settings changed', async t => {
      const { db, acme, key, choice } = await project(t);
      const nobody = { allowed: false, setBy: null, setAt: null };
      assert.deepEqual(await desk(db, CAROL, 'web_model', { p_org: acme }), nobody);
      const settings = async () =>
        (await desk(db, ALICE, 'organization_state', { p_org: acme })).changes.settings;
      const before = await settings();
      const said = await allow(db, acme, choice);
      const alice = { githubId: ALICE.githubId, login: ALICE.login };
      assert.deepEqual([said.allowed, said.setBy], [true, alice]);
      assert.ok(Date.parse(said.setAt));
      const changed = await settings();
      assert.ok(changed > before);
      assert.deepEqual(await allow(db, acme, choice), said);
      for (const [who, act] of [
        [BOB, desk],
        [CAROL, gate],
      ])
        assert.deepEqual(await act(db, who, 'web_model', { p_org: acme }), said);
      assert.equal(await settings(), changed);
      for (let n = 0; n < 2; n += 1)
        assert.equal((await gate(db, ALICE, 'end_web_model', { p_org: acme })).allowed, false);
      assert.deepEqual(
        await eventsOf(db, 'web_model_allowed', 'web_model_ended'),
        ['web_model_allowed', 'web_model_ended'].map(kind => ({
          ...{ kind, actor: ALICE.githubId, subject: null, role: null, reason: null },
          integration: key,
        })),
      );
    });

    it('Scenario: Given a model that was allowed, ended and allowed again when the project’s owner runs the README’s query then each decision shows, and only the one that counts now holds', async t => {
      const { db, acme, choice } = await project(t);
      const [sql] = fs
        .readFileSync(README, 'utf8')
        .match(/^ *select o\.slug, r\.name as connection, w\.allowed,[^]*?;$/m);
      const shown = async () =>
        (await all(db, sql)).map(({ allowed, holds_now: holds }) => [allowed, holds]);
      for (const each of [choice, null, choice]) await allow(db, acme, each);
      const earlier = [
        [false, false],
        [true, false],
      ];
      assert.deepEqual(await shown(), [[true, true], ...earlier]);
      await choose(db, acme, null);
      assert.deepEqual(await shown(), [[true, false], ...earlier]);
    });

    it('Scenario: Given roles that Alice’s sign-in confirmed, whoever had it, when the project’s owner runs the README’s query then each shows with her name, and what nobody’s word confirmed does not', async t => {
      const { db, acme } = await project(t);
      await gate(db, ALICE, 'add_member', pin(acme, EVE, 'administrator'));
      await gate(db, EVE, 'accept_organization', { p_org: acme });
      await confirm(db, acme, EVE);
      await invite(db, acme, 'mona', 'analyst');
      await invite(db, acme, 'hubot', 'analyst', { act: gate });
      await connect(db, acme, ALICE, CORP, 'analyst');
      const rows = await all(db, readmeStatements('c.confirmed_by is not null')[0]);
      assert.deepEqual(
        rows.map(({ slug, confirmed_by: by, what, whom, role }) => [slug, by, what, whom, role]),
        [
          ['GitHub organization', CORP.login, 'analyst'],
          ['invitation', 'mona', 'analyst'],
          ['member', String(EVE.githubId), 'administrator'],
          ['member', String(CAROL.githubId), 'viewer'],
          ['member', String(BOB.githubId), 'analyst'],
        ].map(row => ['acme', 'alice', ...row]),
      );
    });

    it('Scenario: Given anybody else, another choice or a suspended organization when it is allowed then it is refused; ending it needs only an administrator', async t => {
      const { db, acme, choice } = await project(t);
      for (const who of [BOB, CAROL]) await assert.rejects(allow(db, acme, choice, who), FORBIDDEN);
      await assert.rejects(allow(db, acme, choice, EVE), NOT_MEMBER);
      for (const other of [choice + 1, 0]) await assert.rejects(allow(db, acme, other), CONFLICT);
      await setRole(db, acme, CAROL, 'administrator', { act: gate });
      await assert.rejects(allow(db, acme, choice, CAROL), UNCONFIRMED);
      await allow(db, acme, choice);
      for (const act of [desk, gate]) {
        const name = act === desk ? 'set_web_model' : 'end_web_model';
        const args = { p_org: acme, ...(act === desk ? { p_choice: null } : {}) };
        await assert.rejects(act(db, BOB, name, args), FORBIDDEN);
      }
      assert.equal(await allowedOf(db, BOB, acme), true);
      await suspend(db, true);
      assert.equal((await allow(db, acme, null, CAROL)).allowed, false);
      await assert.rejects(allow(db, acme, choice), SUSPENDED);
      await suspend(db, false);
      await choose(db, acme, null);
      await assert.rejects(allow(db, acme, choice), CONFLICT, 'no model is chosen');
      assert.equal((await allow(db, acme, null)).allowed, false);
    });

    it('Scenario: Given the day’s limit of changes when it is allowed once more then it is refused, and ending it is not', async t => {
      const { db, acme, choice } = await project(t);
      await db.query('UPDATE threatlint_private.settings SET config_changes_per_org_per_day = 5');
      await allow(db, acme, choice);
      await allow(db, acme, null);
      await db.query('UPDATE threatlint_private.settings SET config_changes_per_org_per_day = 1');
      await assert.rejects(allow(db, acme, choice), LIMIT);
      assert.equal((await allow(db, acme, null)).allowed, false);
    });

    it('Scenario: Given an allowed choice when another connection is chosen and the first again then neither is allowed; a new key of the same choice changes nothing', async t => {
      const { db, acme, key, choice } = await project(t);
      const other = await save(db, acme);
      await allow(db, acme, choice);
      await save(db, acme, { id: key, from: 1 });
      assert.equal(await allowedOf(db, ALICE, acme), true);
      const ticket = await ticketOf(db, BOB, acme);
      for (const integration of [other, key]) {
        await choose(db, acme, integration);
        assert.equal(await allowedOf(db, ALICE, acme), false);
        await assert.rejects(ticketOf(db, BOB, acme), NOT_ALLOWED);
        await assert.rejects(use(db, ticket), NOT_ALLOWED);
      }
      await assert.rejects(allow(db, acme, choice), CONFLICT);
    });
  });

  describe('Rule: a ticket opens the allowed connection once, for the person it was made for', () => {
    it('Scenario: Given an allowed model when tickets are used then each answers what the desktop gets and the organization, no computer received it, and one event an hour says so', async t => {
      const { db, acme, key, choice } = await project(t);
      await allow(db, acme, choice);
      const ticket = await ticketOf(db, BOB, acme);
      assert.match(ticket, /^[0-9a-f]{64}$/);
      const [kept] = (await contents(db)).web_model_tickets;
      assert.ok(!kept.row.includes(ticket));
      const said = await use(db, ticket);
      await use(db, await ticketOf(db, BOB, acme), 'chat');
      const received =
        'SELECT count(*)::int AS n FROM threatlint_private.integration_secret_receipts';
      assert.equal((await one(db, received)).n, 0);
      assert.deepEqual(said, { ...(await open(db, BOB, acme, key)), organization: acme });
      assert.deepEqual(
        await eventsOf(db, 'web_model_used', 'credential_used'),
        ['credential_used', 'web_model_used'].map(kind => ({
          ...{ kind, actor: BOB.githubId, subject: null, role: null, reason: 'review' },
          integration: key,
        })),
      );
      const { rows } = await one(
        db,
        'SELECT count(*)::int AS rows FROM threatlint_private.web_model_tickets',
      );
      assert.equal(rows, 1, 'one for each person and choice');
    });

    it('Scenario: Given a ticket that is used, replaced, old, or none, when it is used then all get the same refusal; another purpose is refused and does not use it up', async t => {
      const { db, acme, choice } = await project(t);
      await allow(db, acme, choice);
      const first = await ticketOf(db, BOB, acme);
      const alices = await ticketOf(db, ALICE, acme);
      const ticket = await ticketOf(db, BOB, acme);
      for (const wrong of [first, 'a'.repeat(64), ticket.toUpperCase(), `${ticket} `, '', null])
        await assert.rejects(use(db, wrong), TICKET_REFUSED, String(wrong));
      for (const purpose of ['test', 'Review', '', null])
        await assert.rejects(use(db, ticket, purpose), INVALID, String(purpose));
      const age = seconds =>
        db.query(
          'UPDATE threatlint_private.web_model_tickets SET issued_at = now() - make_interval(secs => $1)',
          [seconds],
        );
      await age(55);
      await use(db, ticket);
      await assert.rejects(use(db, ticket), TICKET_REFUSED, 'used');
      await age(60);
      await assert.rejects(use(db, alices), TICKET_REFUSED, 'old');
    });

    it('Scenario: Given one ticket when it is used twice at the same moment, or while the permission is ended, then the second gets nothing', async t => {
      const { db, acme, choice } = await project(t);
      await allow(db, acme, choice);
      const using = p_ticket => [
        ...[SERVICE_ROLE, 'svc_open_web_model', { p_ticket, p_purpose: 'review' }],
      ];
      const call = using(await ticketOf(db, BOB, acme));
      TICKET_REFUSED((await inTurn(db, call, call)).reason);
      const ending = [ALICE, 'set_web_model', { p_org: acme, p_choice: null }];
      NOT_ALLOWED((await inTurn(db, ending, using(await ticketOf(db, BOB, acme)))).reason);
    });

    /** What ends the access between the ticket and its use, and what both then answer. */
    const ENDS = [
      ['the permission is ended', (db, acme) => allow(db, acme, null), NOT_ALLOWED],
      ['the model is chosen away', (db, acme) => choose(db, acme, null), NOT_ALLOWED],
      [
        'the connection is removed',
        (db, acme, key) =>
          desk(db, ALICE, 'remove_integration', { p_org: acme, p_integration: key }),
        NOT_ALLOWED,
      ],
      ['the person becomes a viewer', (db, acme) => setRole(db, acme, BOB, 'viewer'), FORBIDDEN],
      ['the person is removed', (db, acme) => remove(db, acme, BOB), NOT_MEMBER],
      [
        'the person is raised by the gateway',
        (db, acme) => setRole(db, acme, BOB, 'administrator', { act: gate }),
        UNCONFIRMED,
      ],
      ['the organization is suspended', db => suspend(db, true), SUSPENDED],
      [
        'the organization is deleted',
        (db, acme) => desk(db, ALICE, 'delete_organization', { p_org: acme }),
        refusal('42501', 'not_member'),
      ],
    ];
    for (const [end, take, refused] of ENDS)
      it(`Scenario: Given a ticket when ${end} then it opens nothing, and there is no new one`, async t => {
        const { db, acme, key, choice } = await project(t);
        await allow(db, acme, choice);
        const ticket = await ticketOf(db, BOB, acme);
        await take(db, acme, key);
        await assert.rejects(use(db, ticket), refused);
        await assert.rejects(ticketOf(db, BOB, acme), refused);
        assert.deepEqual(await eventsOf(db, 'credential_used', 'web_model_used'), []);
      });

    it('Scenario: Given a member through GitHub whom it no longer confirms when a ticket is used then it opens nothing', async t => {
      const { db, acme, choice } = await project(t);
      await allow(db, acme, choice);
      await connect(db, acme, ALICE, CORP, 'analyst');
      await answered(db, acme, HUBOT, true);
      const ticket = await ticketOf(db, HUBOT, acme);
      await db.query(
        `UPDATE threatlint_private.github_checks SET checked_at = checked_at - interval '2 hours'`,
      );
      await assert.rejects(use(db, ticket), NOT_MEMBER);
      await assert.rejects(ticketOf(db, HUBOT, acme), NOT_MEMBER);
    });
  });

  describe('Rule: each entrance is its own role’s, also with a stray grant', () => {
    it('Scenario: Given every role when it calls the functions of the others, or reaches for the tables, then it is refused, and a stray grant does not open a key', async t => {
      const { db, acme, choice } = await project(t);
      await allow(db, acme, choice);
      const p_ticket = await ticketOf(db, BOB, acme);
      const of = { p_actor: ALICE.githubId, p_org: acme };
      const opening = ['svc_open_web_model', { p_ticket, p_purpose: 'review' }];
      const roles = [ANON_ROLE, personRole(ALICE), GATEWAY_ROLE, SERVICE_ROLE];
      const [, desktop, gateway, service] = roles;
      for (const [own, name, args] of [
        [desktop, 'web_model', { p_org: acme }],
        [desktop, 'set_web_model', { p_org: acme, p_choice: choice }],
        [desktop, 'unconfirmed_members', { p_org: acme }],
        [desktop, 'confirm_member', { p_org: acme, p_github_id: BOB.githubId }],
        [gateway, 'gw_web_model', of],
        [gateway, 'gw_end_web_model', of],
        [gateway, 'gw_web_model_ticket', of],
        [gateway, 'gw_unconfirmed_members', of],
        [service, ...opening],
      ])
        for (const who of roles)
          if (who !== own) await assert.rejects(desk(db, who, name, args), DENIED, name);
      for (const table of TABLES) {
        for (const who of roles)
          await assert.rejects(runAs(db, who, `SELECT FROM threatlint_private.${table}`), DENIED);
        for (const sql of ['DELETE FROM', 'TRUNCATE'])
          await assert.rejects(
            db.query(`${sql} threatlint_private.${table}`),
            /hard_delete_refused/,
            table,
          );
      }
      for (const change of [
        'UPDATE threatlint_private.web_model_permissions SET id = DEFAULT',
        'UPDATE threatlint_private.confirmed_roles SET id = DEFAULT',
      ])
        await assert.rejects(db.query(change), /append_only/, change);
      await db.query(
        `GRANT EXECUTE ON FUNCTION public.threatlint_svc_open_web_model(text, text)
         TO anon, authenticated, threatlint_gateway`,
      );
      for (const who of [ANON_ROLE, desktop, gateway])
        await assert.rejects(desk(db, who, ...opening), FORBIDDEN);
      await db.migrate('0011');
      await assert.rejects(desk(db, gateway, ...opening), DENIED, 'the grant is taken back');
      await use(db, p_ticket);
    });

    it('Scenario: Given claims of an administrator that the gateway’s session sets itself when it gives a role then they confirm nobody', async t => {
      const { db, acme, key } = await project(t);
      const held = await transaction(db, GATEWAY_ROLE);
      await held.client.query("SELECT set_config('request.jwt.claims', $1, true)", [
        JSON.stringify(personRole(ALICE).claims),
      ]);
      await held.client.query(
        ...statement('gw_set_role', {
          ...{ p_actor: ALICE.githubId, p_org: acme, p_github_id: CAROL.githubId },
          p_role: 'analyst',
        }),
      );
      await held.end(true);
      assert.equal(await opens(db, CAROL, acme, key), false);
    });
  });
});

describe('Feature: who changes connections, the model and settings (0012)', { skip: SKIP }, () => {
  const DESKTOP_ONLY = saying(
    'the connections, model and settings of an organization are changed only in the Threatlint desktop app',
  );
  const TOKENLESS = Object.freeze({
    ...{ provider: 'claude', name: 'Elsewhere', enabled: true, isDefault: false },
    fields: { model: 'model-a', baseUrl: 'https://elsewhere.example' },
  });
  /** Every change of the configuration there is, each of which would do something: [name, arguments]. */
  const changes = ({ acme, key, other, choice }) => {
    const connect = (p_integration, p_revision, more) => [
      'save_integration',
      {
        ...{ p_org: acme, p_integration, p_revision },
        ...{ p_connection: { ...TOKENLESS, ...more }, p_secrets: { apiKey: SEALED } },
      },
    ];
    const chooses = p_integration => [
      'set_organization_model',
      { p_org: acme, p_integration, p_from: choice },
    ];
    return [
      connect(crypto.randomUUID(), 0),
      connect(key, 1),
      connect(key, 1, { enabled: false }),
      ['set_default_integration', { p_org: acme, p_integration: key }],
      chooses(other),
      chooses(null),
      ['remove_integration', { p_org: acme, p_integration: key }],
      ['remove_integration', { p_org: acme, p_integration: other }],
      ['set_setting', { p_org: acme, p_name: 'scan_model', p_value: '"model-b"', p_from: null }],
    ];
  };
  /** Acme with a second connection to choose. */
  async function configured(t) {
    const made = await project(t);
    return { ...made, other: await save(made.db, made.acme) };
  }
  async function refusesAll(made, who, act, refused) {
    const before = await contents(made.db);
    for (const [name, args] of changes(made)) {
      await assert.rejects(act(made.db, who, name, args), refused, name);
      assert.deepEqual(await contents(made.db), before, name);
    }
  }

  for (const [what, who, act, refused, prepare] of [
    ['the web gateway names a confirmed administrator', ...[ALICE, gate, DESKTOP_ONLY, () => {}]],
    [
      'an account that the gateway made an administrator uses its own desktop app',
      ...[EVE, desk, UNCONFIRMED],
      (db, acme) => add(db, acme, EVE, 'administrator', { act: gate }),
    ],
    [
      'a confirmed analyst whom the gateway made an administrator uses his',
      ...[BOB, desk, UNCONFIRMED],
      (db, acme) => setRole(db, acme, BOB, 'administrator', { act: gate }),
    ],
  ])
    it(`Scenario: Given ${what} when each change is tried then it is refused, and nothing is changed, not even in a suspended organization`, async t => {
      const made = await configured(t);
      const { db, acme, other } = made;
      await prepare(db, acme);
      await refusesAll(made, who, act, refused);
      await suspend(db, true);
      const taking = ['remove_integration', { p_org: acme, p_integration: other }];
      await assert.rejects(act(db, who, ...taking), refused);
      await suspend(db, false);
      if (who === ALICE) return;
      await confirm(db, acme, who);
      for (const [name, args] of changes(made).slice(3, 5)) await desk(db, who, name, args);
      await suspend(db, true);
      await desk(db, who, ...taking);
    });

  it('Scenario: Given the gateway’s login that sets the claims of an administrator itself when it saves a connection then it is refused', async t => {
    const made = await configured(t);
    const { db } = made;
    const [[name, args]] = changes(made);
    const held = await transaction(db, GATEWAY_ROLE);
    try {
      await held.client.query("SELECT set_config('request.jwt.claims', $1, true)", [
        JSON.stringify(personRole(ALICE).claims),
      ]);
      await assert.rejects(
        held.client.query(...statement(`gw_${name}`, { p_actor: ALICE.githubId, ...args })),
        DESKTOP_ONLY,
      );
    } finally {
      await held.end(false);
    }
  });

  it('Scenario: Given an organization with saved keys when it is deleted through the web gateway then it goes, and so do its keys', async t => {
    const { db, acme } = await project(t);
    await gate(db, ALICE, 'delete_organization', { p_org: acme });
    const { live } = await one(
      db,
      `SELECT count(*)::int AS live FROM threatlint_private.integration_secrets
       WHERE ended_at IS NULL`,
    );
    assert.equal(live, 0);
  });

  it('Scenario: Given a project without 0011 when 0012 is applied then it refuses and changes nothing', async t => {
    const db = await supabaseDatabase(t, { migrations: BEFORE, later: false });
    await assert.rejects(db.migrate('0012'), /Apply 0011_threatlint_web_model.sql first/);
    const { made } = await one(
      db,
      `SELECT to_regproc('threatlint_private.require_confirmed_configurator')::text AS made`,
    );
    assert.equal(made, null);
  });

  it('Scenario: Given a project with 0011 in which the gateway changed connections when 0012 is applied while a transaction of the gateway with one more is open and another comes then it waits for the first and refuses the second, what was saved stays, and the README’s queries show all changes since 0010 and who used the connection', async t => {
    const { db, acme } = await project(t, { migrations: MIGRATIONS, later: false });
    await db.query(
      "UPDATE threatlint_private.schema_version SET applied_at = clock_timestamp() WHERE version = '0010'",
    );
    const saving = (p_integration, name) => [
      'gw_save_integration',
      {
        ...{ p_actor: ALICE.githubId, p_org: acme, p_integration, p_revision: 0 },
        ...{ p_connection: { ...TOKENLESS, name }, p_secrets: { apiKey: SEALED } },
      },
    ];
    const id = crypto.randomUUID();
    await desk(db, GATEWAY_ROLE, ...saving(id, 'Elsewhere'));
    await choose(db, acme, id, gate);
    await open(db, BOB, acme, id);
    await gate(db, ALICE, 'set_setting', {
      ...{ p_org: acme, p_name: 'scan_model', p_value: '"model-b"', p_from: null },
    });
    let before;
    const late = await whileApplied(
      db,
      saving(crypto.randomUUID(), 'Held open'),
      saving(crypto.randomUUID(), 'Too late'),
      async held => {
        await held.query('RESET ROLE');
        before = await contents(held);
      },
    );
    DESKTOP_ONLY(late.reason ?? assert.fail('the connection was saved'));
    assert.deepEqual(await contents(db), before);

    const shown = await all(db, readmeStatements("'integration_secret_set'")[0]);
    const place = 'baseUrl = https://elsewhere.example, model = model-a';
    assert.deepEqual(
      shown.map(row => [
        row.kind,
        row.connection,
        row.setting_or_secret,
        row.in_use,
        row.goes_to_now,
      ]),
      [
        ['integration_secret_set', 'Held open', 'apiKey', true, place],
        ['integration_saved', 'Held open', null, true, place],
        ['setting_set', null, 'scan_model', null, null],
        ['organization_model_set', 'Elsewhere', null, true, place],
        ['integration_secret_set', 'Elsewhere', 'apiKey', true, place],
        ['integration_saved', 'Elsewhere', null, true, place],
      ],
    );
    for (const { slug, by_name: by, github_number: number } of shown)
      assert.deepEqual([slug, by, Number(number)], ['acme', 'alice', ALICE.githubId]);
    const [used] = readmeStatements('used_for', { '<connection>': 'Elsewhere' });
    assert.deepEqual(
      (await all(db, used)).map(({ login, used_for: purpose }) => [login, purpose]),
      [['bob', 'review']],
    );
  });
});

describe('Feature: which organization a desktop app opens first (0012)', { skip: SKIP }, () => {
  /** Eve's own organization, also named Acme, with Bob in it, whom the gateway makes accept and open it. */
  async function lookalike(db) {
    const request = { p_name: 'Acme', p_request: crypto.randomUUID() };
    const { id, slug } = await desk(db, EVE, 'create_organization', request);
    await desk(db, EVE, 'add_member', pin(id, BOB, 'analyst'));
    await gate(db, BOB, 'accept_organization', { p_org: id });
    assert.equal((await gate(db, BOB, 'open_organization', { p_org: id })).opened, true);
    return { id, slug };
  }
  /** What a desktop app without a record of Bob has open after his first sync there: null is the chooser. */
  const opensFirst = async db =>
    personRecordAfterSync(null, await desk(db, BOB, 'sync_me'), { now: 1 }).active;

  it('Scenario: Given a look-alike organization that the gateway opened in Bob’s name when he signs in on a new computer then it is not open: the one he opened in the desktop app is, or none, and the README’s query shows the owner the look-alike', async t => {
    const { db, acme } = await project(t);
    const { slug } = await lookalike(db);
    assert.equal(await opensFirst(db), null);
    await desk(db, BOB, 'open_organization', { p_org: acme });
    const again = await lookalike(db);
    assert.equal(await opensFirst(db), acme);

    const [made] = readmeStatements("'organization_created'");
    assert.deepEqual(
      (await all(db, made)).map(row => [row.slug, row.name, row.made_by, row.members]),
      [
        [again.slug, 'Acme', 'eve', 'bob, eve'],
        [slug, 'Acme', 'eve', 'bob, eve'],
        ['acme', 'Acme', 'alice', 'alice, bob, carol'],
      ],
    );
  });

  it('Scenario: Given Bob, who opened no organization, when 0012 is applied while a transaction of the gateway that opened the look-alike for him is open and another comes that does then a new computer still asks him which one to open', async t => {
    const { db } = await project(t, { migrations: MIGRATIONS, later: false });
    const { id } = await lookalike(db);
    await db.query('UPDATE threatlint_private.people SET last_org_id = NULL');
    const opening = ['gw_open_organization', { p_actor: BOB.githubId, p_org: id }];
    const late = await whileApplied(db, opening, opening);
    assert.equal(late.value?.id, id, late.reason?.message);
    assert.equal(await opensFirst(db), null);
  });

  it('Scenario: Given somebody whose sign-in is being recorded when 0012 is applied then it fails at once, as each would wait for the other, and changes nothing', async t => {
    const { db } = await project(t, { migrations: MIGRATIONS, later: false });
    const recording = await db.pool.connect();
    try {
      await recording.query('BEGIN');
      await recording.query('UPDATE threatlint_private.people SET login_seen_at = now()');
      await assert.rejects(
        db.migrate('0012'),
        /could not obtain lock on relation "threatlint_private.people"/,
      );
    } finally {
      await recording.query('ROLLBACK');
      recording.release();
    }
    const { made } = await one(
      db,
      `SELECT to_regproc('threatlint_private.keep_last_organization')::text AS made`,
    );
    assert.equal(made, null);
  });

  it('Scenario: Given a look-alike organization that the gateway opened before 0012 when 0012 is applied then a new computer asks Bob which one to open; applied again, it keeps what he opened since', async t => {
    const { db, acme } = await project(t, { migrations: MIGRATIONS, later: false });
    const { id } = await lookalike(db);
    assert.equal(await opensFirst(db), id);
    await db.migrate('0012');
    assert.equal(await opensFirst(db), null);
    await desk(db, BOB, 'open_organization', { p_org: acme });
    await db.migrate('0012');
    assert.equal(await opensFirst(db), acme);
  });
});

describe('Feature: applying 0011', { skip: SKIP }, () => {
  it('Scenario: Given a project without 0010 when 0011 is applied then it refuses and changes nothing', async t => {
    const db = await supabaseDatabase(t, { migrations: BEFORE.slice(0, -1), later: false });
    await assert.rejects(db.migrate('0011'), /Apply 0010_threatlint_web_organizations.sql first/);
    const { made } = await one(
      db,
      "SELECT to_regclass('threatlint_private.confirmed_roles') AS made",
    );
    assert.equal(made, null);
  });

  it('Scenario: Given a project with every new kind of row when 0002 and 0006 to 0012 are applied again, in any order, then nothing changes, and the rules hold', async t => {
    const { db, acme, key, choice } = await project(t);
    await allow(db, acme, choice);
    await use(db, await ticketOf(db, BOB, acme));
    await allow(db, acme, null);
    await allow(db, acme, choice);
    await setRole(db, acme, CAROL, 'analyst', { act: gate });
    await confirm(db, acme, CAROL);
    await setRole(db, acme, BOB, 'administrator', { act: gate });
    const before = await contents(db);
    const again = [
      ...['0012', '0011', '0002', '0006', '0007', '0008', '0009', '0010', '0011', '0009', '0008'],
    ];
    for (const migration of again) {
      await db.migrate(migration);
      assert.deepEqual(await contents(db), before, migration);
    }
    assert.equal(await opens(db, CAROL, acme, key), true);
    assert.equal(await opens(db, BOB, acme, key), false);
    await use(db, await ticketOf(db, CAROL, acme));
    // 0009 has require_configurator, and does not take the rule of 0012 away.
    const removal = ['remove_integration', { p_org: acme, p_integration: key }];
    await assert.rejects(gate(db, ALICE, ...removal), FORBIDDEN);
    await assert.rejects(desk(db, BOB, ...removal), UNCONFIRMED);
    await assert.rejects(choose(db, acme, null, gate), FORBIDDEN);
  });

  it('Scenario: Given roles from before and after 0010 when 0011 is applied then only what may have come through the web app is unconfirmed, and applying it again decides nothing new', async t => {
    const { db, acme, key } = await project(t, { migrations: BEFORE, later: false });
    await add(db, acme, EVE, 'analyst');
    await invite(db, acme, MONA.login, 'analyst');
    await connect(db, acme, ALICE, CORP, 'analyst');
    await answered(db, acme, HUBOT, true);
    await db.query(
      "UPDATE threatlint_private.schema_version SET applied_at = clock_timestamp() WHERE version = '0010'",
    );
    // From here on, any of it may have come from the web app.
    await setRole(db, acme, CAROL, 'analyst');
    await setRole(db, acme, EVE, 'administrator');
    const [late, joined] = [person(8, 1000008, 'late'), person(9, 1000009, 'joined')];
    for (const each of [late, joined]) {
      await addGithubPerson(db, each);
      await desk(db, each, 'sync_me');
    }
    await add(db, acme, late, 'analyst');
    await answered(db, acme, joined, true);
    await db.migrate('0011');
    await signIn(db, MONA);
    await enter(db, MONA, acme);

    const expected = [
      [ALICE, true],
      [BOB, true],
      [HUBOT, true],
      [joined, true],
      [MONA, true],
      [CAROL, false],
      [EVE, false],
      [late, false],
    ];
    const check = async () => {
      for (const [who, isConfirmed] of expected)
        assert.equal(await opens(db, who, acme, key), isConfirmed, who.login);
    };
    await check();
    await db.migrate('0011');
    await check();
    // Lowered to what she was, she is as confirmed as she was.
    await setRole(db, acme, EVE, 'analyst', { act: gate });
    assert.equal(await opens(db, EVE, acme, key), true);
  });

  for (const [what, before, since] of [
    [
      'whose role was raised after 0010',
      (db, acme) => connect(db, acme, ALICE, CORP, 'viewer'),
      (db, acme) => gate(db, ALICE, 'set_github_role', { p_org: acme, p_role: 'administrator' }),
    ],
    [
      'that was connected after 0010, in an app that nothing names',
      () => {},
      (db, acme) => connect(db, acme, ALICE, CORP, 'administrator'),
    ],
  ])
    it(`Scenario: Given a GitHub organization ${what}, when 0011 is applied then nobody who joined since, or joins later, is confirmed for its role`, async t => {
      const { db, acme, key } = await project(t, { migrations: BEFORE, later: false });
      await before(db, acme);
      await db.query(
        "UPDATE threatlint_private.schema_version SET applied_at = clock_timestamp() WHERE version = '0010'",
      );
      await since(db, acme);
      await answered(db, acme, EVE, true);
      await db.migrate('0011');
      await answered(db, acme, MONA, true);
      for (const who of [EVE, MONA])
        assert.equal(await opens(db, who, acme, key), false, who.login);
    });

  it('Scenario: Given a project in use when 0011 is applied while one request holds the organization and others come then none of them, nor the migration, fails', async t => {
    const { db, acme } = await project(t);
    const waiting = async count => {
      const end = Date.now() + 2500;
      for (let blocked = 0; blocked < count;) {
        assert.ok(Date.now() < end, `${count} wait for a lock`);
        ({ blocked } = await one(
          db,
          `SELECT count(*)::int AS blocked FROM pg_stat_activity
           WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0`,
        ));
      }
    };
    const held = await transaction(db, personRole(ALICE));
    try {
      await held.client.query(
        ...statement('invite', { p_org: acme, p_login: 'newcomer', p_role: 'viewer' }),
      );
      const migrating = Promise.allSettled([db.migrate('0011')]);
      await waiting(1);
      const asking = Promise.allSettled([
        desk(db, BOB, 'members', { p_org: acme }),
        invite(db, acme, 'another', 'viewer'),
      ]);
      await waiting(3);
      await held.end(true);
      for (const { reason } of [...(await migrating), ...(await asking)])
        assert.equal(reason, undefined);
    } finally {
      await held.end(false);
    }
  });

  it('Scenario: Given an organization where nobody can confirm when the project’s owner runs the contract’s statement then that administrator is confirmed and can', async t => {
    const { db, acme, key } = await project(t);
    await add(db, acme, EVE, 'administrator', { act: gate });
    await desk(db, ALICE, 'leave_organization', { p_org: acme });
    await assert.rejects(confirm(db, acme, EVE, { by: EVE }), UNCONFIRMED);
    const contract = fs.readFileSync(CONTRACT, 'utf8');
    const [sql] = contract.match(/^insert into threatlint_private\.confirmed_roles[^]*?;$/m);
    await db.query(sql.replace('<slug>', 'acme').replace('<GitHub number>', String(EVE.githubId)));
    assert.equal(await opens(db, EVE, acme, key), true);
    await setRole(db, acme, CAROL, 'administrator', { by: EVE, act: gate });
    assert.deepEqual(await confirm(db, acme, CAROL, { by: EVE }), { people: [] });
  });
});
