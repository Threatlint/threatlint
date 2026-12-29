'use strict';

/**
 * What an administrator changes in the web app: migration 0013
 * (deploy/supabase/migrations/0013_threatlint_web_changes.sql) over 0001 to 0012 on a real PostgreSQL
 * server, checked against deploy/supabase/organizations-contract.md, section 19. The people and Acme are
 * those of helpers/organization-access.cjs. `service` calls as the Edge Functions do, with the project's
 * secret key, for the person whose sign-in they checked; `gate` with the web gateway's login, for whomever
 * it names, which still changes nothing of this.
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
  SKIP,
  ANON_ROLE,
  GATEWAY_ROLE,
  SERVICE_ROLE,
} = require('./helpers/supabase-pg.cjs');
const {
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
  MIGRATIONS,
  MONA,
  NOT_FOUND,
  NOT_MEMBER,
  SEALED,
  SUSPENDED,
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
  one,
  open,
  opens,
  person,
  pin,
  project,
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
} = require('./helpers/organization-access.cjs');
const { README, readmeStatements } = require('./helpers/owner-readme.cjs');
const { sealBinding } = require('../lib/organization-data/integration-providers.cjs');
const { WEB_FUNCTIONS } = require('../lib/web-organizations/project-link.cjs');
const { codec, webCredentialService } = require('./helpers/credential-service.cjs');

const SUPABASE = path.dirname(README);
const OWN_SIGN_IN = saying("this is changed only with the administrator's own sign-in");
const DESKTOP_ONLY = saying(
  'the connections, model and settings of an organization are changed only in the Threatlint desktop app',
);
const TO_0012 = Object.freeze({ migrations: [...MIGRATIONS, '0012'], later: false });
const connection = (more = {}) => ({
  ...{ provider: 'claude', name: 'From the web', enabled: true, isDefault: false },
  ...{ fields: { model: 'model-a' }, ...more },
});
/** Somebody who joins last. */
const LATE = person(7, 1000007, 'late');
const refOf = ({ githubId, login }) => ({ githubId, login });
/** The app of every event of these kinds. */
const appsOf = async (db, ...kinds) =>
  (
    await all(
      db,
      'SELECT kind, app FROM threatlint_private.events WHERE kind = ANY ($1) ORDER BY id',
      [kinds],
    )
  ).map(({ kind, app }) => `${kind} ${app}`);

/** Everything that only a confirmed administrator may do, each of which would do something. */
const forConfirmed = ({ acme, key, other, choice }) => [
  ['organization_state', { p_org: acme }],
  ['use_integration', { p_org: acme, p_integration: key, p_purpose: 'test' }],
  [
    'save_integration',
    {
      ...{ p_org: acme, p_integration: crypto.randomUUID(), p_revision: 0 },
      ...{ p_connection: connection(), p_secrets: { apiKey: SEALED } },
    },
  ],
  ['set_default_integration', { p_org: acme, p_integration: other }],
  ['allow_web_model', { p_org: acme, p_choice: choice }],
  ['confirm_member', { p_org: acme, p_github_id: MONA.githubId, p_role: 'analyst' }],
  ['set_organization_model', { p_org: acme, p_integration: other, p_from: choice }],
  ['remove_integration', { p_org: acme, p_integration: key }],
];
/** What any administrator may do, as in the desktop app. */
const forAdministrators = ({ acme }) => [
  ['add_member', pin(acme, HUBOT, 'viewer')],
  ['invite', { p_org: acme, p_login: 'newcomer', p_role: 'viewer' }],
  ['set_role', { p_org: acme, p_github_id: CAROL.githubId, p_role: 'analyst' }],
  ['set_github_role', { p_org: acme, p_role: 'analyst' }],
  [
    'web_github_connect',
    {
      ...{ p_org: acme, p_app: APP, p_installation: CORP.installation, p_github_org: CORP.id },
      ...{ p_login: CORP.login, p_role: 'analyst' },
    },
  ],
];
/** Acme with a second connection, a GitHub organization, and Mona, whose role nobody confirmed. */
async function furnished(t, options) {
  const made = await project(t, options);
  const other = await save(made.db, made.acme);
  await add(made.db, made.acme, MONA, 'analyst', { act: gate });
  await connect(made.db, made.acme, ALICE, CORP, 'viewer');
  return { ...made, other };
}

describe('Feature: the file of 0013', () => {
  it('Scenario: Given the operations that it replaces when they are compared with those before then only lines were added', () => {
    for (const [version, name] of [
      ['0005', 'op_integrations'],
      ['0005', 'op_integration_history'],
      ['0011', 'op_unconfirmed_members'],
    ]) {
      const linesOf = from =>
        migrationSql(from)
          .match(
            new RegExp(
              `^create or replace function threatlint_private\\.${name}\\([^]*?^\\$\\$;$`,
              'm',
            ),
          )[0]
          .split('\n')
          // Where something follows now, there is a comma or an end is moved.
          .map(line => line.replace(/[\s,;)]+$/, '').trim())
          .filter(Boolean);
      const now = linesOf('0013');
      let at = 0;
      for (const line of linesOf(version)) {
        const found = now.findIndex((each, n) => n >= at && each.startsWith(line));
        assert.notEqual(found, -1, `${name}: ${line}`);
        at = found + 1;
      }
    }
  });

  it('Scenario: Given its documents when the library owner follows them then the contract names the row of every migration since 0004, and the functions go live only behind a web server that delivers the page itself', () => {
    const contract = fs.readFileSync(path.join(SUPABASE, 'organizations-contract.md'), 'utf8');
    const rows = contract.split('\n').find(line => line.startsWith('- **`schema_version('));
    for (const file of fs.readdirSync(path.join(SUPABASE, 'migrations'))) {
      const version = file.slice(0, 4);
      if (version >= '0004') assert.ok(rows.includes(`'${version}'`), version);
    }
    const steps = fs
      .readFileSync(README, 'utf8')
      .split('### An administrator')[1]
      .split('**Turn it on.**')[1];
    const checked = [...steps.matchAll(/web\/lib\/routes\/page-files\.cjs/g)].map(
      ({ index }) => index,
    );
    assert.equal(checked.length, 2, 'of the release, and on the server');
    assert.ok(checked[1] < steps.indexOf('supabase functions deploy'));
  });

  it('Scenario: Given a project without 0013 when an administrator reads the limits then every change that the web app can still make is named', () => {
    const limits = fs.readFileSync(path.join(SUPABASE, '../../docs/shared-library.md'), 'utf8');
    const line = limits.split('\n').find(each => /does not have migration 0013/.test(each));
    for (const [name, words] of Object.entries({
      remove_member: 'remove a member',
      revoke_invitation: 'withdraw an invitation',
      unlink_github: 'disconnect the GitHub organization',
      end_web_model: 'end the organization model on the web',
      delete_organization: 'delete the organization',
    })) {
      assert.ok(Object.hasOwn(WEB_FUNCTIONS, name), name);
      assert.ok(line.includes(words), words);
    }
  });
});

describe('Feature: an administrator’s changes in the web app', { skip: SKIP }, () => {
  describe('Rule: the service makes them for a confirmed administrator, and the gateway none', () => {
    it('Scenario: Given a confirmed administrator when the service makes each change for them then it is made, as in the desktop app, and every event says that it came from the web app', async t => {
      const made = await furnished(t);
      const { db, key } = made;
      const { last } = await one(db, 'SELECT max(id) AS last FROM threatlint_private.events');
      const said = {};
      for (const [name, args] of [...forAdministrators(made).slice(0, 4), ...forConfirmed(made)])
        said[name] = await service(db, ALICE, name, args);
      assert.equal(said.organization_state.role, 'administrator');
      assert.deepEqual(said.use_integration.secrets, { apiKey: SEALED });
      assert.equal(said.save_integration.name, 'From the web');
      assert.equal(said.allow_web_model.allowed, true);
      assert.equal(said.set_role, null);
      assert.deepEqual(said.remove_integration, { id: key });
      const events = await all(
        db,
        `SELECT kind, actor::int, app FROM threatlint_private.events WHERE id > $1 ORDER BY id`,
        [last],
      );
      for (const kind of [
        ...['member_added', 'invitation_created', 'role_set', 'github_role_set'],
        ...['credential_used', 'integration_saved', 'integration_secret_set'],
        ...['integration_default_set', 'web_model_allowed', 'member_confirmed'],
        ...['organization_model_set', 'integration_secret_ended', 'integration_removed'],
      ])
        assert.ok(
          events.some(event => event.kind === kind),
          kind,
        );
      for (const { kind, actor, app } of events)
        assert.deepEqual([actor, app], [ALICE.githubId, 'web'], kind);
      const { receipts } = await one(
        db,
        'SELECT count(*)::int AS receipts FROM threatlint_private.integration_secret_receipts',
      );
      assert.equal(receipts, 0, 'the key is on no computer');
    });

    for (const [what, who, refused, own, prepare] of [
      ['an analyst', BOB, FORBIDDEN, FORBIDDEN],
      ['a stranger', EVE, NOT_MEMBER, NOT_MEMBER],
      [
        'an administrator whom the gateway added',
        ...[EVE, UNCONFIRMED, null],
        (db, acme) => add(db, acme, EVE, 'administrator', { act: gate }),
      ],
      [
        'an analyst whom the gateway made an administrator',
        ...[BOB, UNCONFIRMED, null],
        (db, acme) => setRole(db, acme, BOB, 'administrator', { act: gate }),
      ],
    ])
      it(`Scenario: Given ${what} when the service is asked for each change then it is refused, and nothing is changed`, async t => {
        const made = await furnished(t);
        const { db, acme } = made;
        await prepare?.(db, acme);
        const before = await contents(db);
        for (const [name, args] of forConfirmed(made))
          await assert.rejects(service(db, who, name, args), refused, name);
        if (own)
          for (const [name, args] of forAdministrators(made))
            await assert.rejects(service(db, who, name, args), own, name);
        assert.deepEqual(await contents(db), before);
      });

    it('Scenario: Given the functions of the service when any other role calls them, even with a grant, then it is refused, and so are the gateway’s own, with the claims of an administrator too', async t => {
      const made = await furnished(t);
      const { db, key, acme } = made;
      const named = [...forConfirmed(made), ...forAdministrators(made)].map(([name, args]) => [
        `svc_${name}`,
        { p_actor: ALICE.githubId, ...args },
      ]);
      const roles = [ANON_ROLE, personRole(ALICE), GATEWAY_ROLE];
      const before = await contents(db);
      for (const who of roles)
        for (const [name, args] of named)
          await assert.rejects(desk(db, who, name, args), DENIED, `${who.role} ${name}`);
      const { granting } = await one(
        db,
        `SELECT string_agg(format('GRANT EXECUTE ON FUNCTION %s TO anon, authenticated,
             threatlint_gateway', p.oid::regprocedure), '; ') AS granting
         FROM pg_proc p WHERE p.proname LIKE 'threatlint\\_svc\\_%'`,
      );
      await db.query(granting);
      for (const who of roles)
        for (const [name, args] of named)
          await assert.rejects(desk(db, who, name, args), FORBIDDEN, `${who.role} ${name}`);
      // As the gateway itself, which can set any claims and the mark of the web app's functions.
      for (const claims of [personRole(ALICE).claims, SERVICE_ROLE.claims]) {
        const posing = { role: GATEWAY_ROLE.role, claims };
        for (const [name, args] of named)
          await assert.rejects(desk(db, posing, name, args), FORBIDDEN, name);
        const saving = { p_actor: ALICE.githubId, ...forConfirmed(made)[2][1] };
        await assert.rejects(desk(db, posing, 'gw_save_integration', saving), OWN_SIGN_IN);
      }
      assert.deepEqual(await contents(db), before);
      const opening = { p_org: acme, p_integration: key, p_purpose: 'review' };
      await assert.rejects(gate(db, ALICE, 'use_integration', opening), /does not exist/);
    });

    it('Scenario: Given a suspended organization, a role that changed since, none, and values that are not right when the service asks then the refusals are those of the desktop app', async t => {
      const made = await furnished(t);
      const { db, acme, key, choice } = made;
      const confirming = { p_org: acme, p_github_id: MONA.githubId };
      const saving = { p_org: acme, p_integration: key, p_revision: 0, p_secrets: {} };
      for (const [name, args, refused] of [
        ['confirm_member', { ...confirming, p_role: 'administrator' }, CONFLICT],
        ['confirm_member', { ...confirming, p_role: null }, INVALID],
        [
          'confirm_member',
          { ...confirming, p_github_id: EVE.githubId, p_role: 'viewer' },
          NOT_FOUND,
        ],
        ['save_integration', { ...saving, p_connection: connection() }, CONFLICT],
        ['set_organization_model', { p_org: acme, p_integration: key, p_from: null }, CONFLICT],
        ['allow_web_model', { p_org: acme, p_choice: Number(choice) + 1000 }, CONFLICT],
      ])
        await assert.rejects(service(db, ALICE, name, args), refused, name);
      await suspend(db, true);
      for (const [name, args] of forConfirmed(made).filter(([each]) =>
        ['save_integration', 'use_integration', 'allow_web_model'].includes(each),
      ))
        await assert.rejects(service(db, ALICE, name, args), SUSPENDED, name);
      assert.equal(
        (await service(db, ALICE, 'organization_state', { p_org: acme })).suspended,
        true,
      );
    });

    it('Scenario: Given an administrator who is made an analyst while the service allows the model for her when both are done then the one that waited is refused; two saves of one revision are one', async t => {
      const { db, acme, key, choice } = await project(t);
      await add(db, acme, EVE, 'administrator');
      const allowing = { p_actor: EVE.githubId, p_org: acme, p_choice: choice };
      const lowered = await inTurn(
        db,
        [ALICE, 'set_role', { p_org: acme, p_github_id: EVE.githubId, p_role: 'analyst' }],
        [SERVICE_ROLE, 'svc_allow_web_model', allowing],
      );
      FORBIDDEN(lowered.reason ?? assert.fail('the model was allowed'));
      const saving = [
        SERVICE_ROLE,
        'svc_save_integration',
        {
          ...{ p_actor: ALICE.githubId, p_org: acme, p_integration: key, p_revision: 1 },
          ...{ p_connection: connection(), p_secrets: {} },
        },
      ];
      CONFLICT((await inTurn(db, saving, saving)).reason);
    });
  });

  describe('Rule: whom a confirmed administrator adds, invites or connects on the web needs nothing more, as on the desktop', () => {
    /** Each way to give `who` a role, with the entrance's own way to connect: the role they get. */
    const WAYS = {
      'adds a member': async (db, acme, by, act) => {
        await add(db, acme, HUBOT, 'administrator', { by, act });
        return HUBOT;
      },
      'invites a username': async (db, acme, by, act) => {
        await invite(db, acme, HUBOT.login, 'analyst', { by, act });
        await signIn(db, HUBOT);
        await enter(db, HUBOT, acme);
        return HUBOT;
      },
      'invites again with a higher role': async (db, acme, by, act) => {
        await invite(db, acme, HUBOT.login, 'viewer', { by: ALICE, act: gate });
        await invite(db, acme, HUBOT.login, 'analyst', { by, act });
        await signIn(db, HUBOT);
        await enter(db, HUBOT, acme);
        return HUBOT;
      },
      'connects a GitHub organization': async (db, acme, by, act, connecting) => {
        await connecting(db, acme, by, EVES, 'analyst');
        await answered(db, acme, HUBOT, true);
        return HUBOT;
      },
      'raises the role of a GitHub organization that Alice connected': async (
        db,
        acme,
        by,
        act,
      ) => {
        await connect(db, acme, ALICE, CORP, 'viewer');
        await act(db, by, 'set_github_role', { p_org: acme, p_role: 'analyst' });
        await answered(db, acme, HUBOT, true);
        return HUBOT;
      },
      'raises the role of a GitHub organization that nobody confirmed': async (
        ...[db, acme, by, act]
      ) => {
        await connectOnWeb(db, acme, ALICE, CORP, 'viewer');
        await act(db, by, 'set_github_role', { p_org: acme, p_role: 'analyst' });
        await answered(db, acme, HUBOT, true);
        return HUBOT;
      },
      'raises a member': async (db, acme, by, act) => {
        await setRole(db, acme, CAROL, 'analyst', { by, act });
        return CAROL;
      },
    };
    const onWeb = (...args) => connectOnWeb(...args, 'web_github_connect');
    for (const [way, take] of Object.entries(WAYS))
      it(`Scenario: Given an administrator who ${way}, when it is done in the desktop app, by the web app’s service and by the gateway, then the first two confirm the same, and the gateway and an unconfirmed administrator nobody`, async t => {
        const outcomes = [];
        for (const [by, act, connecting] of [
          [ALICE, desk, connect],
          [ALICE, service, onWeb],
          [EVE, desk, connect],
          [EVE, service, onWeb],
          [ALICE, gate, connectOnWeb],
        ]) {
          const { db, acme, key } = await project(t);
          await add(db, acme, EVE, 'administrator', { act: gate });
          const who = await take(db, acme, by, act, connecting);
          outcomes.push(await opens(db, who, acme, key));
          await db.drop();
        }
        const confirms = !/nobody confirmed|raises a member/.test(way);
        assert.deepEqual(outcomes, [confirms, confirms, false, false, false]);
      });

    it('Scenario: Given a member who was raised on the web when the administrator confirms the new role there then they open keys', async t => {
      const { db, acme, key } = await project(t);
      await setRole(db, acme, CAROL, 'analyst', { act: service });
      assert.equal(await opens(db, CAROL, acme, key), false);
      const args = { p_org: acme, p_github_id: CAROL.githubId, p_role: 'analyst' };
      assert.deepEqual((await service(db, ALICE, 'confirm_member', args)).people, []);
      assert.equal(await opens(db, CAROL, acme, key), true);
    });
  });

  describe('Rule: both apps read where a change was made', () => {
    it('Scenario: Given a connection that was changed in both apps when any member reads its history then each entry says which app, with the choice of its model and the permission for the web', async t => {
      const { db, acme } = await project(t);
      const id = crypto.randomUUID();
      const saving = {
        ...{ p_org: acme, p_integration: id, p_revision: 0 },
        ...{ p_connection: connection(), p_secrets: { apiKey: SEALED } },
      };
      await service(db, ALICE, 'save_integration', saving);
      const choice = await choose(db, acme, id);
      await service(db, ALICE, 'allow_web_model', { p_org: acme, p_choice: choice });
      await gate(db, ALICE, 'end_web_model', { p_org: acme });
      await allow(db, acme, choice);
      await choose(db, acme, null, service);
      await save(db, acme, { id, from: 1, key: false });
      await service(db, ALICE, 'remove_integration', { p_org: acme, p_integration: id });
      for (const [who, act] of [
        [CAROL, desk],
        [BOB, gate],
      ]) {
        const { entries } = await act(db, who, 'integration_history', {
          ...{ p_org: acme, p_integration: id },
        });
        for (const { by } of entries) assert.deepEqual(by, refOf(ALICE));
        const seen = entries.map(({ kind, app }) => `${kind} ${app}`);
        assert.deepEqual(seen, [
          ...['removed web', 'secret_ended web', 'saved null', 'organization_model_cleared web'],
          ...['web_model_allowed null', 'web_model_ended web', 'web_model_allowed web'],
          ...['organization_model_set null', 'secret_set web', 'saved web'],
        ]);
      }
    });

    it('Scenario: Given connections that were removed when the connections are read then the last twenty of 90 days are there, with who removed them, when and in which app', async t => {
      const { db, acme, key } = await project(t);
      const remove = (act, id) =>
        act(db, ALICE, 'remove_integration', { p_org: acme, p_integration: id });
      const read = async () => (await desk(db, CAROL, 'integrations', { p_org: acme })).removed;
      assert.deepEqual(await read(), []);
      const other = await save(db, acme);
      await remove(service, other);
      await remove(desk, key);
      const removed = await read();
      assert.deepEqual(
        removed.map(({ at, ...entry }) => (assert.ok(Date.parse(at)), entry)),
        [
          [key, null],
          [other, 'web'],
        ].map(([id, app]) => ({
          ...{ id, provider: 'claude', name: 'Model service', by: refOf(ALICE), app },
        })),
      );
      // Written as the project's owner: twenty more, and one that is long gone.
      await db.query(
        `WITH more AS (
           INSERT INTO threatlint_private.integrations
             (id, org_id, provider, revision, created_by, created_at, deleted_at, deleted_by)
           SELECT gen_random_uuid(), org_id, provider, 1, created_by, created_at,
             now() - n * interval '4 days 12 hours', created_by
           FROM threatlint_private.integrations, generate_series(1, 21) n WHERE id = $1
           RETURNING id, created_by
         )
         INSERT INTO threatlint_private.integration_revisions
           (integration_id, revision, name, enabled, moved, changed_by)
         SELECT id, 1, 'Older', true, false, created_by FROM more`,
        [key],
      );
      const later = await read();
      assert.equal(later.length, 20);
      assert.deepEqual(later.slice(0, 2), removed);
      await db.query(
        'UPDATE threatlint_private.integrations SET deleted_at = deleted_at - $1::interval WHERE deleted_at IS NOT NULL',
        ['60 days'],
      );
      assert.equal((await read()).length, 8);
    });

    it('Scenario: Given members whom somebody confirmed when an administrator reads who is not then they also read by whom the others are, when and in which app, and nobody else does', async t => {
      const { db, acme } = await project(t);
      await add(db, acme, HUBOT, 'analyst', { act: service });
      await add(db, acme, MONA, 'analyst', { act: gate });
      const [listing] = readmeStatements("where e.app = 'web'");
      const shown = (await all(db, listing)).map(row => [row.kind, row.by_name, row.role]);
      assert.deepEqual(
        shown.filter(([kind]) => kind === 'member_added'),
        [MONA, HUBOT].map(() => ['member_added', 'alice', 'analyst']),
        'the README’s query',
      );
      const args = { p_org: acme, p_github_id: MONA.githubId, p_role: 'analyst' };
      const said = await service(db, ALICE, 'confirm_member', args);
      const expected = [
        [MONA, 'web'],
        [HUBOT, 'web'],
        [CAROL, null],
        [BOB, null],
      ].map(([who, app]) => ({ person: refOf(who), by: refOf(ALICE), app }));
      for (const read of [
        said,
        await desk(db, ALICE, 'unconfirmed_members', { p_org: acme }),
        await gate(db, ALICE, 'unconfirmed_members', { p_org: acme }),
      ]) {
        assert.deepEqual(
          read.confirmed.map(({ at, ...entry }) => (assert.ok(Date.parse(at)), entry)),
          expected,
        );
        assert.deepEqual(read.people, []);
      }
      // Raised, she is not confirmed any more.
      await setRole(db, acme, MONA, 'administrator', { act: gate });
      const { confirmed } = await desk(db, ALICE, 'unconfirmed_members', { p_org: acme });
      assert.deepEqual(
        confirmed.map(({ person: { login } }) => login),
        [HUBOT.login, CAROL.login, BOB.login],
      );
      assert.deepEqual(await desk(db, BOB, 'unconfirmed_members', { p_org: acme }), { people: [] });
    });

    it('Scenario: Given members who came with an invitation or a GitHub organization when an administrator reads who confirmed them then it is whose word that was, in which app, and a viewer whom nothing confirmed is not there', async t => {
      const { db, acme } = await project(t);
      const byWhom = async () =>
        (await desk(db, ALICE, 'unconfirmed_members', { p_org: acme })).confirmed
          .map(({ person, by, app }) => `${person.login} ${by.login} ${app}`)
          .filter(text => !/^(?:bob|carol) /.test(text));
      await invite(db, acme, HUBOT.login, 'administrator', { act: service });
      await signIn(db, HUBOT);
      await enter(db, HUBOT, acme);
      // Bound by the gateway, whose word does not count: she needs none as a viewer.
      await invite(db, acme, MONA.login, 'viewer');
      await gate(db, MONA, 'sync_person', {
        ...{ p_login: MONA.login, p_name: MONA.name },
        p_fresh_at: new Date().toISOString(),
      });
      await enter(db, MONA, acme);
      assert.deepEqual(await byWhom(), ['hubot alice web']);

      await connectOnWeb(db, acme, ALICE, CORP, 'viewer', 'web_github_connect');
      await answered(db, acme, EVE, true);
      await desk(db, ALICE, 'set_github_role', { p_org: acme, p_role: 'analyst' });
      const joined = [`${EVE.login} alice web`, 'hubot alice web'];
      assert.deepEqual(await byWhom(), joined, 'the later word is not about her');
      // A word for the member itself comes first.
      await setRole(db, acme, HUBOT, 'analyst');
      await setRole(db, acme, HUBOT, 'administrator');
      await confirm(db, acme, HUBOT);
      assert.deepEqual(await byWhom(), ['hubot alice null', joined[0]]);
    });

    it('Scenario: Given a step of another administrator that began before somebody joined through GitHub and came after it when an administrator reads who confirmed them then it is not the later one', async t => {
      const { db, acme } = await project(t);
      await add(db, acme, HUBOT, 'administrator');
      await connect(db, acme, ALICE, CORP, 'viewer');
      const slow = await transaction(db, personRole(HUBOT));
      try {
        await answered(db, acme, EVE, true);
        const raising = { p_org: acme, p_role: 'analyst' };
        await slow.client.query(...statement('set_github_role', raising));
        await slow.end(true);
      } finally {
        await slow.end(false);
      }
      const { confirmed } = await desk(db, ALICE, 'unconfirmed_members', { p_org: acme });
      const eve = confirmed.find(({ person: { githubId } }) => githubId === EVE.githubId);
      assert.equal(eve.by.login, ALICE.login);
    });

    it('Scenario: Given members whose role, account or GitHub organization the project’s owner confirmed after the gateway changed it when an administrator reads who confirmed them then nobody is named, and a role that only became lower keeps its name', async t => {
      const { db, acme } = await project(t);
      const byWhom = async () =>
        (await desk(db, ALICE, 'unconfirmed_members', { p_org: acme })).confirmed.map(
          ({ person, by }) => `${person.login} ${by.login}`,
        );
      const ownerConfirms = who =>
        db.query(
          `INSERT INTO threatlint_private.confirmed_roles (membership_id, role)
           SELECT id, role FROM threatlint_private.memberships
           WHERE org_id = $1 AND github_id = $2 AND ended_at IS NULL`,
          [acme, who.githubId],
        );
      const raise = who => setRole(db, acme, who, 'administrator', { act: gate });
      // Bob was added, and Hubot invited and bound by the gateway. Eve joined before the link was raised.
      await invite(db, acme, HUBOT.login, 'analyst');
      await gate(db, HUBOT, 'sync_person', {
        ...{ p_login: HUBOT.login, p_name: HUBOT.name },
        p_fresh_at: new Date().toISOString(),
      });
      await enter(db, HUBOT, acme);
      await invite(db, acme, MONA.login, 'administrator');
      await signIn(db, MONA);
      await enter(db, MONA, acme);
      await connect(db, acme, ALICE, CORP, 'viewer');
      await answered(db, acme, EVE, true);
      const vouched = ['bob alice', 'carol alice', 'eve alice', 'mona alice'];
      assert.deepEqual((await byWhom()).sort(), vouched);
      await setRole(db, acme, MONA, 'analyst');
      assert.deepEqual((await byWhom()).sort(), vouched, 'her role became lower');

      for (const who of [BOB, EVE, MONA]) await raise(who);
      assert.equal((await unconfirmed(db, ALICE, acme)).length, 4);
      for (const who of [BOB, EVE, HUBOT, MONA]) await ownerConfirms(who);
      assert.deepEqual(await unconfirmed(db, ALICE, acme), []);
      assert.deepEqual(await byWhom(), ['carol alice']);

      // The owner's word for the GitHub organization's role is nobody's for who joins after it.
      await gate(db, ALICE, 'set_github_role', { p_org: acme, p_role: 'analyst' });
      await db.query(
        `INSERT INTO threatlint_private.confirmed_roles (link_id, role)
         SELECT id, default_role FROM threatlint_private.github_links WHERE ended_at IS NULL`,
      );
      await answered(db, acme, LATE, true);
      assert.deepEqual(await unconfirmed(db, ALICE, acme), []);
      assert.deepEqual(await byWhom(), ['carol alice']);
    });

    it('Scenario: Given what the gateway, a ticket, GitHub’s answers and an insert that says otherwise write when the events are read then only the web app’s say so', async t => {
      const { db, acme, choice } = await project(t);
      await allow(db, acme, choice);
      await use(db, await ticketOf(db, BOB, acme));
      await invite(db, acme, 'newcomer', 'viewer', { act: gate });
      await connect(db, acme, ALICE, CORP, 'viewer');
      await answered(db, acme, EVE, true);
      assert.deepEqual(
        await appsOf(
          db,
          ...['web_model_allowed', 'web_model_used', 'invitation_created', 'github_linked'],
        ),
        [
          ...['web_model_allowed null', 'web_model_used web', 'invitation_created web'],
          'github_linked null',
        ],
      );
      await db.query(
        `INSERT INTO threatlint_private.events (org_id, kind, actor, app)
         VALUES ($1, 'organization_opened', $2, 'web')`,
        [acme, ALICE.githubId],
      );
      assert.deepEqual((await appsOf(db, 'organization_opened')).slice(-1), [
        'organization_opened null',
      ]);
    });
  });

  it('Scenario: Given the Edge Function over this database when an administrator saves a connection with a typed key then the desktop app opens it, and the function’s refusals are the database’s', async t => {
    const { db, acme } = await project(t);
    const fetchImpl = async (url, { headers, body }) => {
      assert.ok(headers.apikey ?? headers.Authorization);
      try {
        const args = JSON.parse(body);
        const name = new URL(url).pathname.split('/threatlint_')[1];
        return Response.json(await desk(db, SERVICE_ROLE, name, args));
      } catch ({ code, message }) {
        return Response.json({ code, message }, { status: code === '42501' ? 403 : 400 });
      }
    };
    let signedIn = ALICE.githubId;
    const handle = await webCredentialService(fetchImpl, {
      person: { ready: true, personIn: async () => signedIn },
    });
    const ask = async body => {
      const request = { personToken: 'checked', organization: acme, ...body };
      const response = await handle(
        new Request('https://project.example/', { method: 'POST', body: JSON.stringify(request) }),
      );
      return { status: response.status, body: await response.json() };
    };
    const id = crypto.randomUUID();
    const place = { provider: 'claude', fields: { model: 'model-a' } };
    const sealing = {
      action: 'seal',
      integration: id,
      ...place,
      secrets: { apiKey: 'test-typed-key' },
    };
    const { secrets } = (await ask(sealing)).body;
    const values = {
      ...{ p_integration: id, p_revision: 0, p_connection: connection(), p_secrets: secrets },
    };
    const change = { action: 'change', change: 'save_integration', values };
    assert.equal((await ask(change)).body.revision, 1);
    const used = await open(db, BOB, acme, id);
    const binding = { organization: acme, integration: id, ...place, name: 'apiKey' };
    assert.equal(codec.open(used.secrets.apiKey, sealBinding(binding)), 'test-typed-key');
    const raising = { p_github_id: CAROL.githubId, p_role: 'analyst' };
    const raised = await ask({ action: 'change', change: 'set_role', values: raising });
    assert.deepEqual(raised, { status: 200, body: null });

    signedIn = BOB.githubId;
    for (const body of [sealing, change]) {
      const refused = await ask(body);
      assert.equal(refused.status, 403);
      assert.match(refused.body.message, /^forbidden: /);
    }
    assert.equal((await eventsOf(db, 'integration_saved')).length, 2);
  });
});

describe('Feature: applying 0013', { skip: SKIP }, () => {
  const functionsOf = async db =>
    (
      await all(
        db,
        `SELECT p.oid::regprocedure::text AS name, pg_get_function_result(p.oid) AS result
         FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace
           AND p.proname LIKE 'threatlint\\_%' ORDER BY 1`,
      )
    ).map(({ name, result }) => `${name}: ${result}`);

  it('Scenario: Given a project without 0012 when 0013 is applied then it refuses and changes nothing', async t => {
    const db = await supabaseDatabase(t, { migrations: [...BEFORE, '0011'], later: false });
    await assert.rejects(
      db.migrate('0013'),
      /Apply 0012_threatlint_confirmed_configuration.sql first/,
    );
    const { made } = await one(
      db,
      "SELECT to_regproc('threatlint_private.svc_administrator')::text AS made",
    );
    assert.equal(made, null);
  });

  it('Scenario: Given a project with 0012 in use when 0013 is applied, and again, then every row stays, no function that a released app calls is gone or answers another type, and what was done before names no app', async t => {
    const { db, acme, key, choice } = await project(t, TO_0012);
    await allow(db, acme, choice);
    await setRole(db, acme, CAROL, 'analyst', { act: gate });
    const [before, functions] = [await contents(db), await functionsOf(db)];
    await db.migrate('0013');
    const upgraded = await contents(db);
    for (const [table, rows] of Object.entries(before))
      if (table !== 'events') assert.deepEqual(upgraded[table], rows, table);
    const withoutApp = ({ row }) => {
      const { app, ...rest } = JSON.parse(row);
      assert.equal(app, null);
      return rest;
    };
    const byId = (a, b) => a.id - b.id;
    assert.deepEqual(
      upgraded.events.map(withoutApp).sort(byId),
      before.events.map(({ row }) => JSON.parse(row)).sort(byId),
    );
    const now = await functionsOf(db);
    assert.deepEqual(
      functions.filter(each => !now.includes(each)),
      ['threatlint_gw_use_integration(bigint,text,uuid,text): jsonb'],
    );
    await db.migrate('0013');
    assert.deepEqual(await contents(db), upgraded);
    assert.deepEqual(await functionsOf(db), now);
    assert.deepEqual(await unconfirmed(db, ALICE, acme), [`${CAROL.githubId} analyst`]);
    assert.equal(await opens(db, BOB, acme, key), true);
  });

  it('Scenario: Given that 0012 is applied again when the web app changes anything then all of it is refused and nobody is added unconfirmed, while the desktop app goes on and the model still ends on the web, until 0013 is applied again', async t => {
    const made = await furnished(t);
    const { db, acme, choice } = made;
    await db.migrate('0012');
    const before = await contents(db);
    const granting = forAdministrators(made).filter(([name]) => name !== 'set_role');
    await desk(db, ALICE, 'unlink_github', { p_org: acme });
    await connect(db, acme, ALICE, CORP, 'viewer');
    const linked = await contents(db);
    for (const [name, args] of [...forConfirmed(made), ...granting.slice(0, 3)]) {
      await assert.rejects(service(db, ALICE, name, args), DESKTOP_ONLY, name);
      assert.deepEqual(await contents(db), linked, name);
    }
    await desk(db, ALICE, 'unlink_github', { p_org: acme });
    await assert.rejects(service(db, ALICE, ...granting[3]), DESKTOP_ONLY);
    assert.deepEqual(linked.integrations, before.integrations);
    await allow(db, acme, choice);
    assert.equal((await gate(db, ALICE, 'end_web_model', { p_org: acme })).allowed, false);
    await db.migrate('0013');
    for (const [name, args] of forConfirmed(made)) await service(db, ALICE, name, args);
  });

  it('Scenario: Given a request that is writing when 0013 is applied then it waits for that request, and for one that lasts it gives up and changes nothing', async t => {
    const { db, acme } = await project(t, TO_0012);
    const held = await transaction(db, personRole(ALICE));
    try {
      await held.client.query(
        ...statement('invite', { p_org: acme, p_login: 'newcomer', p_role: 'viewer' }),
      );
      await assert.rejects(db.migrate('0013'), /lock timeout/);
    } finally {
      await held.end(true);
    }
    const { made } = await one(
      db,
      "SELECT to_regproc('threatlint_private.svc_administrator')::text AS made",
    );
    assert.equal(made, null);
    await db.migrate('0013');
    await confirm(db, acme, CAROL);
  });
});
