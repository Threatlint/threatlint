'use strict';

/**
 * The reports of an organization in the web app (deploy/supabase/migrations/0015_threatlint_web_reports.sql)
 * on a real PostgreSQL server. What each function answers and refuses is a case of
 * helpers/organizations-conformance.cjs, which runs against the database too; here is what only the
 * database has: applying it, its rights, what a ticket leaves behind, and two calls at once. The people and
 * Acme are those of helpers/organization-access.cjs.
 *
 * The first feature reads the file. The other is skipped unless THREATLINT_TEST_DATABASE_URL names a
 * disposable loopback server (helpers/supabase-pg.cjs).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  asGateway,
  migrationSql,
  personRole,
  SKIP,
  ANON_ROLE,
  GATEWAY_ROLE,
  SERVICE_ROLE,
} = require('./helpers/supabase-pg.cjs');
const {
  ALICE,
  BEFORE,
  BOB,
  CAROL,
  DENIED,
  TICKET_REFUSED,
  all,
  contents,
  desk,
  gate,
  inTurn,
  project,
  refusal,
} = require('./helpers/organization-access.cjs');
const { readmeStatements } = require('./helpers/owner-readme.cjs');

const TO_0014 = Object.freeze({
  migrations: [...BEFORE, '0011', '0012', '0013', '0014'],
  later: false,
});
const ORIGIN = '88888888-8888-4888-8888-888888888888';
const upload = (org, id, md = 10) => ({
  ...{ p_org: org, p_action: 'upload', p_id: id, p_version: 'a'.repeat(24), p_origin: ORIGIN },
  p_sizes: { md },
});
const ticketFor = async (db, who, args) => (await gate(db, who, 'report_file_ticket', args)).ticket;
const use = (db, ticket) => desk(db, SERVICE_ROLE, 'svc_report_files', { p_ticket: ticket });

describe('Feature: the file of 0015', () => {
  it('Scenario: Given the list of left-over files that it replaces, when it is compared with that of 0004, then only whose files they are is asked in another way', () => {
    const listOf = version =>
      migrationSql(version)
        .match(/^create or replace function threatlint_private\.op_stale_objects\([^]*?^\$\$;$/m)[0]
        .replace(/^ *--.*\n/gm, '');
    const [before, now] = [
      'o.owner_id = p_uploader::text',
      'o.owner_id is not distinct from p_uploader::text',
    ];
    assert.equal(listOf('0015').split(now).length, 2);
    assert.equal(listOf('0015').replace(now, before), listOf('0004'));
  });
});

describe('Feature: the files of reports in the web app, in a real project', { skip: SKIP }, () => {
  it('Scenario: Given a project without 0014, when 0015 is applied, then it refuses and changes nothing', async t => {
    const { db } = await project(t, { ...TO_0014, migrations: TO_0014.migrations.slice(0, -1) });
    const before = await contents(db);
    await assert.rejects(db.migrate('0015'), /Apply 0014_threatlint_sealed_reports.sql first/);
    assert.deepEqual(await contents(db), before);
  });

  it('Scenario: Given a project with 0014 in use, when 0015 is applied, and again after the ones before it, then every row stays and a ticket from before is good', async t => {
    const { db, acme } = await project(t, TO_0014);
    const before = await contents(db);
    await db.migrate('0015');
    assert.deepEqual(await contents(db), { ...before, report_file_tickets: [] });
    const ticket = await ticketFor(db, BOB, upload(acme, 'r-1'));
    const kept = await contents(db);
    for (const version of ['0014', '0013', '0012', '0011', '0010', '0015'])
      await db.migrate(version);
    assert.deepEqual(await contents(db), kept);
    assert.equal((await use(db, ticket)).action, 'upload');
  });

  it('Scenario: Given the functions and tickets of 0015, when any other role asks for them, then it is refused, and no ticket is deleted', async t => {
    const { db, acme } = await project(t);
    const place = { p_org: acme };
    const actor = { p_actor: ALICE.githubId, ...place };
    const report = { ...actor, p_id: 'r-1' };
    const roles = {
      anon: ANON_ROLE,
      person: personRole(ALICE),
      gateway: GATEWAY_ROLE,
      service: SERVICE_ROLE,
    };
    for (const [allowed, name, args] of [
      ['person', 'report_state', { ...place, p_id: 'r-1' }],
      ['gateway', 'gw_publish_report', { ...actor, p_report: {}, p_findings: {} }],
      ['gateway', 'gw_delete_report', report],
      ['gateway', 'gw_my_versions', actor],
      ['gateway', 'gw_list_reports', actor],
      ['gateway', 'gw_list_findings', actor],
      ['gateway', 'gw_facets', actor],
      ['gateway', 'gw_get_report', report],
      ['gateway', 'gw_report_state', report],
      ['gateway', 'gw_report_file_ticket', { ...actor, p_action: 'remove' }],
      ['service', 'svc_report_files', { p_ticket: 'f'.repeat(64) }],
    ])
      for (const [role, claims] of Object.entries(roles))
        if (role !== allowed)
          await assert.rejects(desk(db, claims, name, args), DENIED, `${role} ${name}`);
    await ticketFor(db, ALICE, { ...place, p_action: 'remove' });
    for (const sql of ['DELETE FROM', 'TRUNCATE'])
      await assert.rejects(db.query(`${sql} threatlint_private.report_file_tickets`));
    assert.equal((await all(db, 'SELECT 1 FROM threatlint_private.report_file_tickets')).length, 1);
  });

  it('Scenario: Given a ticket, when what the project keeps is read, then the ticket is not in it, and of two uses at once one is refused', async t => {
    const { db, acme } = await project(t);
    // The README's own statement, with which the project's owner checks the Storage.
    const [statement] = readmeStatements('threatlint_gw_report_file_ticket', {
      ...{ '<GitHub number>': BOB.githubId, '<org_id>': acme },
    });
    const { rows } = await asGateway(db, statement);
    const { ticket } = rows[0].threatlint_gw_report_file_ticket;
    assert.equal(JSON.stringify(await contents(db)).includes(ticket), false);
    const call = [SERVICE_ROLE, 'svc_report_files', { p_ticket: ticket }];
    const second = await inTurn(db, call, call);
    assert.equal(second.status, 'rejected');
    TICKET_REFUSED(second.reason);
  });

  it('Scenario: Given a person who asks for two tickets at once, when the second is used, then it has waited for the first, and only the used one counts for their day', async t => {
    const { db, acme } = await project(t);
    const call = id => [
      GATEWAY_ROLE,
      'gw_report_file_ticket',
      { p_actor: BOB.githubId, ...upload(acme, id, 60_000) },
    ];
    const second = await inTurn(db, call('r-1'), call('r-2'));
    const spent = () => all(db, 'SELECT file_bytes::int FROM threatlint_private.publish_hours');
    assert.deepEqual(await spent(), []);
    const { files } = await use(db, second.value.ticket);
    assert.deepEqual(files, { md: `${acme}/r-2/${'a'.repeat(24)}/report.md` });
    assert.deepEqual(await spent(), [{ file_bytes: 60_000 }]);
  });

  it('Scenario: Given an analyst who is made a viewer while their ticket is used, when both are done, then the use that waited is refused', async t => {
    const { db, acme } = await project(t);
    const ticket = await ticketFor(db, BOB, upload(acme, 'r-1'));
    const second = await inTurn(
      db,
      [ALICE, 'set_role', { p_org: acme, p_github_id: BOB.githubId, p_role: 'viewer' }],
      [SERVICE_ROLE, 'svc_report_files', { p_ticket: ticket }],
    );
    assert.equal(second.status, 'rejected');
    refusal('42501', 'forbidden')(second.reason);
    assert.equal(second.reason.message, 'forbidden: a viewer cannot publish to this organization');
  });

  it('Scenario: Given an organization that is deleted, when a ticket from before is used or a new one is asked for, then both are refused', async t => {
    const { db, acme } = await project(t);
    const args = { p_org: acme, p_action: 'remove' };
    const ticket = await ticketFor(db, ALICE, args);
    await desk(db, ALICE, 'delete_organization', { p_org: acme });
    const refused = refusal('42501', 'not_member');
    await assert.rejects(use(db, ticket), refused);
    await assert.rejects(ticketFor(db, ALICE, args), refused);
    await assert.rejects(ticketFor(db, CAROL, args), refused);
  });
});
