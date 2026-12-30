'use strict';

/**
 * Acme on a real PostgreSQL server, with people, roles, a model connection and its choice, for the suites
 * about who may open and change what (shared-library-org-web-model-rls, -web-changes-rls and -web-reports-rls).
 *
 * Alice made Acme and administers it, Bob is an analyst and Carol a viewer; Alice gave both their role in
 * the desktop app. Acme has a model connection with a sealed key and chose it. Eve is a stranger.
 *
 *   project(t, { migrations, later })   -> { db, acme, key, choice }
 *   desk(db, who, name, args)           public.threatlint_<name> as a person, or as a role
 *   gate(db, who, name, args)           threatlint_gw_<name> with the web gateway's login, for the person
 *   service(db, who, name, args)        threatlint_svc_<name> as an Edge Function of the web app, for them
 *   the rest                            one step each, by default Alice's in the desktop app
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  supabaseDatabase,
  personRole,
  transaction,
  runAs,
  addGithubPerson,
  signInAgain,
  GATEWAY_ROLE,
  SERVICE_ROLE,
} = require('./supabase-pg.cjs');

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
/** The format of a sealed secret, of nothing: the project cannot tell. */
const SEALED = `v1:0123abcd:${Buffer.alloc(40, 7).toString('base64')}`;
/** The project's App, and the GitHub organizations that installed it. */
const APP = 424242;
const CORP = Object.freeze({ id: 9001, login: 'acme-corp', installation: 7001 });
const EVES = Object.freeze({ id: 9002, login: 'eve-corp', installation: 7002 });

// ── Calls ────────────────────────────────────────────────────────────────────

const TYPES = Object.freeze({
  ...{ p_org: 'text', p_login: 'text', p_name: 'text', p_role: 'text', p_via: 'text' },
  ...{ p_purpose: 'text', p_ticket: 'text', p_action: 'text' },
  ...{ p_id: 'text', p_version: 'text', p_origin: 'text' },
  ...{ p_request: 'uuid', p_link: 'uuid' },
  ...{ p_integration: 'uuid', p_revision: 'integer', p_from: 'bigint', p_choice: 'bigint' },
  ...{ p_actor: 'bigint', p_github_id: 'bigint', p_app: 'bigint', p_github_org: 'bigint' },
  ...{ p_as_of: 'timestamptz', p_invited_at: 'timestamptz', p_fresh_at: 'timestamptz' },
});
const statement = (name, args) => {
  const typeOf = key =>
    name.endsWith('github_connect') && key === 'p_installation'
      ? 'bigint'
      : (TYPES[key] ?? 'jsonb');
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
/** public.threatlint_svc_<name> as an Edge Function of the web app that checked the person's sign-in. */
const service = (db, who, name, args = {}) =>
  desk(db, SERVICE_ROLE, `svc_${name}`, { p_actor: who.githubId, ...args });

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

/** Connects as somebody in the desktop app, or on the web, where the gateway gets a ticket for them. */
const connect = (db, org, who, github, role, name = 'github_connect') =>
  service(db, who, name, {
    ...{ p_org: org, p_app: APP, p_installation: github.installation },
    ...{ p_github_org: github.id, p_login: github.login, p_role: role },
  });
async function connectOnWeb(db, org, who, github, role, name) {
  const { ticket } = await gate(db, who, 'github_ticket', { p_action: 'connect', p_org: org });
  await desk(db, SERVICE_ROLE, 'svc_github_ticket', { p_ticket: ticket });
  // It was used at the end of its minute, and GitHub was slow.
  await db.query(
    "UPDATE threatlint_private.web_tickets SET issued_at = issued_at - interval '90 seconds'",
  );
  await connect(db, org, who, github, role, name);
}
/** The answer of GitHub, as the Edge Function threatlint-github records it. */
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

module.exports = {
  ALICE,
  APP,
  BEFORE,
  BOB,
  CAROL,
  CONFLICT,
  CORP,
  DENIED,
  EVE,
  EVES,
  FORBIDDEN,
  HUBOT,
  INVALID,
  LIMIT,
  MIGRATIONS,
  MONA,
  NOT_ALLOWED,
  NOT_FOUND,
  NOT_MEMBER,
  PEOPLE,
  SEALED,
  SUSPENDED,
  TICKET_REFUSED,
  TYPES,
  UNCONFIRMED,
  add,
  all,
  allow,
  answered,
  choose,
  confirm,
  connect,
  connectOnWeb,
  contents,
  desk,
  enter,
  eventsOf,
  gate,
  inTurn,
  invite,
  modelOf,
  one,
  open,
  opens,
  person,
  pin,
  project,
  refusal,
  remove,
  save,
  saying,
  service,
  setRole,
  signIn,
  statement,
  suspend,
  ticketOf,
  unconfirmed,
  use,
  waitForBlocked,
};
