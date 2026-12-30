'use strict';

/**
 * The count of the web gateway's organizations (lib/data/organization-count.cjs and the command
 * organizations-count.cjs), over records written by the gateway's own stores: in files, and, when
 * THREATLINT_TEST_DATABASE_URL names a PostgreSQL server on this machine, in a throwaway schema. Both
 * must give the same numbers and change nothing.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { createCompanies } = require('../lib/companies.cjs');
const { createAccessControl } = require('../lib/rbac.cjs');
const { createDatabase } = require('../lib/data/database.cjs');
const { loadDocumentSnapshot } = require('../lib/data/documents.cjs');
const { createFileReportLibrary } = require('../lib/data/report-library-file.cjs');
const { createPgReportLibrary } = require('../lib/data/report-library-pg.cjs');
const {
  countOrganizations,
  countInDatabase,
  describeCount,
  fileSource,
} = require('../lib/data/organization-count.cjs');
const { publishedReport, files, ALICE } = require('./helpers/library-conformance.cjs');
const { temporaryDirectory } = require('./helpers/fs-env.cjs');
const { loopbackUrl } = require('./helpers/supabase-pg.cjs');

const COMMAND = path.join(__dirname, '..', 'organizations-count.cjs');
const ISSUER = 'https://tenant.auth0.test/';
const ACME = { slug: 'acme-team', name: 'Acme Secret Name', organizationId: 'org_Acme123' };
const BETA = { slug: 'beta-team', name: 'Beta Secret Name', organizationId: 'org_Beta456' };
/** In the list of a Supabase project, so in none of this gateway. */
const OTHER = 'org_Other1';
const LATEST = Date.UTC(2026, 10, 5, 12);
const URL_TEXT = process.env.THREATLINT_TEST_DATABASE_URL || '';
const SKIP = loopbackUrl(URL_TEXT)
  ? false
  : 'set THREATLINT_TEST_DATABASE_URL to a loopback postgres:// URL to run against PostgreSQL';

const EXPECTED = [
  {
    slug: 'acme-team',
    members: { total: 4, github: 2, other: 1, removed: 1, unknown: 0 },
    administrators: { total: 2, github: 1 },
    takenOut: 1,
    reports: { count: 2, latest: LATEST },
    settings: true,
    problems: [],
  },
  {
    slug: 'beta-team',
    members: { total: 0, github: 0, other: 0, removed: 0, unknown: 0 },
    administrators: { total: 0, github: 0 },
    takenOut: 0,
    reports: { count: 0, latest: null },
    settings: false,
    problems: ['no administrator who signs in with GitHub'],
  },
];

const ELSEWHERE = { organizations: 1, count: 1, latest: LATEST - 1000 };

const stateDirectory = t => temporaryDirectory(t, 'threatlint-count-');
const folderOf = (root, id) =>
  path.join(root, 'management/organizations', crypto.createHash('sha256').update(id).digest('hex'));

/** Two organizations and one member list that belongs to none, as the gateway's stores save them. */
function saveRecords(root) {
  const companies = createCompanies({ directory: root, companies: [] });
  companies.remember(BETA);
  companies.remember(ACME);
  const access = createAccessControl({ directory: root, adminSubjects: [], issuer: ISSUER });
  const who = subject => ({ issuer: ISSUER, subject });
  access.grantCreator(who('github|1'), ACME);
  access.acceptInvitation(who('github|2'), ACME, 'viewer');
  access.acceptInvitation(who('samlp|acme|3'), ACME, 'administrator');
  access.grantCreator(who('github|9'), { ...ACME, organizationId: 'org_Gone789' });
  // A retired sign-in and a removal: what older gateways and Settings > Access leave in the file.
  const file = path.join(folderOf(root, ACME.organizationId), 'access.json');
  const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
  saved.members.push({ ...saved.members[1], subject: 'apple|4' });
  saved.removed.push({ ...who('github|5'), userId: null });
  fs.writeFileSync(file, JSON.stringify(saved));
  fs.writeFileSync(
    path.join(folderOf(root, ACME.organizationId), 'integration-management.json'),
    '{"version":3,"connections":["SEALED"]}',
  );
  const profiles = [ACME.organizationId, OTHER, OTHER, 'org_Empty1'].map(organizationId => ({
    company: { organizationId },
  }));
  fs.writeFileSync(
    path.join(root, 'identities.json'),
    JSON.stringify({ version: 3, users: [{ email: 'octocat@example.test' }, ...profiles] }),
  );
}
async function publishReports(library) {
  const scope = `org:${ACME.organizationId}`;
  const deleted = publishedReport({ createdAt: LATEST + 1000 });
  await library.upsert(scope, ALICE, publishedReport(), files());
  await library.upsert(scope, ALICE, publishedReport({ createdAt: LATEST }), files());
  await library.upsert(scope, ALICE, deleted, files());
  await library.remove(scope, deleted.id, { id: ALICE.id });
  await library.upsert(
    `org:${OTHER}`,
    ALICE,
    publishedReport({ createdAt: LATEST - 1000 }),
    files(),
  );
}

/** Every file under root with its content and time of change. */
function contents(root) {
  return fs
    .readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile())
    .map(entry => path.join(entry.parentPath, entry.name))
    .sort()
    .map(file => [file, fs.readFileSync(file, 'hex'), fs.statSync(file).mtimeMs]);
}
async function savedInFiles(t) {
  const root = stateDirectory(t);
  saveRecords(root);
  await publishReports(createFileReportLibrary({ directory: path.join(root, 'library') }));
  return root;
}
const countFiles = root =>
  countOrganizations(fileSource(root), { directory: root, companiesFile: '' });

describe('Feature: counting the organizations of a gateway that runs from files', () => {
  it('Scenario: Given organizations, members, reports and a member list of no organization, when they are counted, then each number is right and no file changes', async t => {
    const root = await savedInFiles(t);
    const before = contents(root);
    assert.deepEqual(await countFiles(root), {
      where: 'files',
      organizations: EXPECTED,
      elsewhere: ELSEWHERE,
      unlisted: 1,
    });
    assert.deepEqual(contents(root), before);
  });

  it('Scenario: Given members saved before subjects were, when they are counted, then their sign-in is unknown', async t => {
    const root = await savedInFiles(t);
    fs.writeFileSync(
      path.join(folderOf(root, ACME.organizationId), 'access.json'),
      JSON.stringify({ version: 1, members: [{ userId: ALICE.id, role: 'administrator' }] }),
    );
    const [acme] = (await countFiles(root)).organizations;
    assert.deepEqual(acme.members, { total: 1, github: 0, other: 0, removed: 0, unknown: 1 });
    assert.deepEqual(acme.problems, ['no administrator who signs in with GitHub']);
  });

  it('Scenario: Given a member list and a report that cannot be read, when they are counted, then both are reported and the other organization is still counted', async t => {
    const root = await savedInFiles(t);
    fs.writeFileSync(
      path.join(folderOf(root, ACME.organizationId), 'access.json'),
      '{"version":9}',
    );
    const reports = path.join(
      root,
      'library',
      crypto.createHash('sha256').update(`org:${ACME.organizationId}`).digest('hex'),
      'reports',
    );
    fs.writeFileSync(path.join(reports, fs.readdirSync(reports)[0]), 'not json');
    const [acme, beta] = (await countFiles(root)).organizations;
    assert.deepEqual(acme.problems, [
      'its member list could not be read',
      'its reports could not be read',
    ]);
    assert.deepEqual(beta, EXPECTED[1]);
  });
});

describe('Feature: the lines of the count', () => {
  const result = { where: 'files', organizations: EXPECTED, elsewhere: ELSEWHERE, unlisted: 1 };

  it('Scenario: Given a count, when it is described, then it holds numbers, dates and problems, and web addresses only when asked', () => {
    const text = describeCount(result).join('\n');
    assert.match(text, /^Organizations in the web app: 2 \(read from files; nothing was changed\)/);
    assert.match(text, /saved role: 4 \(GitHub 2, SSO 1, removed sign-in 1, unknown 0\)/);
    assert.match(text, /Shared reports: 2, the latest from 2026-11-05/);
    assert.match(text, /in Supabase: 1, in 1 organization\(s\), the latest from 2026-11-05/);
    assert.match(text, /CHECK: no administrator who signs in with GitHub/);
    assert.match(text, /CHECK: 1 saved member list\(s\) belong to no organization/);
    assert.doesNotMatch(text, /acme|beta|github\|/);
    assert.match(
      describeCount(result, { names: true }).join('\n'),
      /Organization 1 \(\/c\/acme-team\/\)/,
    );
  });
});

describe('Feature: a report with a creation time no date can hold', () => {
  it('Scenario: Given such a report, when the count is described, then its date is unknown and the rest is shown', () => {
    const [acme, beta] = EXPECTED;
    const strange = { ...acme, reports: { count: 1, latest: Number.MAX_SAFE_INTEGER } };
    const text = describeCount({
      ...{ where: 'files', organizations: [strange, beta], unlisted: 0 },
      elsewhere: { organizations: 0, count: 0, latest: null },
    }).join('\n');
    assert.match(text, /Shared reports: 1, the latest from an unknown date/);
    assert.match(text, /Organization 2/);
    assert.match(text, /in Supabase: 0$/m);
  });
});

describe('Feature: the organizations-count command', () => {
  const run = (root, args = [], env = {}) =>
    promisify(execFile)(process.execPath, [COMMAND, ...args], {
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        ...env,
        THREATLINT_WEB_STATE_DIR: root,
      },
      windowsHide: true,
    }).then(
      output => ({ code: 0, ...output }),
      error => ({ code: error.code, stdout: error.stdout, stderr: error.stderr }),
    );

  it('Scenario: Given a serving gateway that holds the state lock, when the command runs, then it prints the count without names or people and leaves everything as it was', async t => {
    const root = await savedInFiles(t);
    fs.writeFileSync(path.join(root, 'gateway.lock'), JSON.stringify({ pid: process.pid }));
    const before = contents(root);
    const { code, stdout, stderr } = await run(root);
    assert.equal(code, 0, stderr);
    assert.match(stdout, /Organizations in the web app: 2/);
    assert.match(stdout, /If the gateway uses PostgreSQL/);
    assert.doesNotMatch(stdout, /acme|beta|Secret Name|github\||org_|octocat|SEALED/i);
    assert.deepEqual(contents(root), before);
  });

  for (const [given, args, env, code, message] of [
    ['an unknown option', ['--fix'], {}, 2, /^Usage: /],
    ['a state directory that does not exist', [], {}, 1, /There is no gateway state in /],
    [
      'a malformed database URL',
      [],
      { THREATLINT_DATABASE_URL: 'mysql://user:hunter2@127.0.0.1/x' },
      1,
      /THREATLINT_DATABASE_URL must start with postgres:/,
    ],
  ])
    it(`Scenario: Given ${given}, when the command runs, then it fails with a message, creates nothing and shows no password`, async t => {
      const root = path.join(stateDirectory(t), 'state');
      const result = await run(root, args, env);
      assert.equal(result.code, code);
      assert.match(result.stderr, message);
      assert.doesNotMatch(result.stderr, /hunter2/);
      assert.equal(result.stdout, '');
      assert.equal(fs.existsSync(root), false);
    });
});

describe('Feature: counting the organizations of a gateway on PostgreSQL', { skip: SKIP }, () => {
  /** A new schema, dropped after the scenario, and the gateway URL whose connections use it. */
  async function schemaUrl(t) {
    const { Pool } = require('pg');
    const schema = `threatlint_count_${crypto.randomBytes(6).toString('hex')}`;
    const admin = new Pool({ connectionString: URL_TEXT, max: 1 });
    // Generated from hex digits only, so it is safe as an identifier.
    await admin.query(`CREATE SCHEMA ${schema}`);
    t.after(async () => {
      await admin.query(`DROP SCHEMA ${schema} CASCADE`);
      await admin.end();
    });
    const url = new URL(URL_TEXT);
    url.searchParams.set('options', `-c search_path=${schema}`);
    /** Each table with its rows and the transaction that last wrote each. */
    const state = async () => {
      const { rows } = await admin.query(
        `SELECT table_name AS name, query_to_xml(format(
           'SELECT xmin::text AS written_by, ctid::text AS place FROM %I.%I ORDER BY 2',
           table_schema, table_name), false, false, '')::text AS rows
         FROM information_schema.tables WHERE table_schema = $1 ORDER BY 1`,
        [schema],
      );
      return Object.fromEntries(rows.map(each => [each.name, each.rows]));
    };
    return { url: url.href, state };
  }

  it('Scenario: Given the same records in the database and other, older files, when they are counted beside a serving gateway, then the database is counted and nothing is written', async t => {
    const { url, state } = await schemaUrl(t);
    const root = stateDirectory(t);
    const db = createDatabase({ url, log: () => {} });
    try {
      await db.lockGateway();
      await db.migrate();
      saveRecords(root);
      await loadDocumentSnapshot(db, { root });
      await publishReports(createPgReportLibrary({ db }));
      fs.writeFileSync(path.join(root, 'organizations.json'), '{"version":1,"companies":[]}');
      const before = await state();
      assert.deepEqual(await countInDatabase(url, { directory: root, companiesFile: '' }), {
        where: 'PostgreSQL',
        organizations: EXPECTED,
        elsewhere: ELSEWHERE,
        unlisted: 1,
      });
      assert.deepEqual(await state(), before);
    } finally {
      await db.close();
    }
  });

  it('Scenario: Given a database no gateway used yet, when it is counted, then the message says so and no table is created', async t => {
    const { url, state } = await schemaUrl(t);
    await assert.rejects(
      countInDatabase(url, { directory: stateDirectory(t), companiesFile: '' }),
      /holds no gateway records yet/,
    );
    assert.deepEqual(await state(), {});
  });
});
