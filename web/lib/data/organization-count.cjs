'use strict';

/**
 * Counts the web gateway's organizations and how much each is used, for an operator who decides what
 * happens to them (web/organizations-count.cjs is the command). It only reads: it takes no lock, imports
 * no file, applies no migration and writes nothing, so it can run beside a serving gateway.
 *
 * The records are read where the gateway keeps them (documents.cjs): in PostgreSQL when it has a
 * database, because the files are old copies then, else in the state directory. A database is read in one
 * read-only transaction.
 *
 * Organizations that are not in the gateway's own list, as those of a team library's Supabase project, have
 * no records of members here. Of these it counts the reports in the gateway's library, and finds them by the
 * profiles that people have in them (web-auth.cjs).
 *
 * The answer holds numbers, dates and web addresses (slugs), never a person, an email address or an
 * organization's name.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { createCompanies } = require('../companies.cjs');
const { permittedSubject } = require('../auth0-config.cjs');
const { checkedUrl } = require('./database.cjs');
const { createFileDocuments, documentKey } = require('./documents.cjs');

const FOLDER = 'management/organizations';
const PROFILES = 'identities.json';
const HASH = /^[0-9a-f]{64}$/;
const ACCESS = /^management\/organizations\/([0-9a-f]{64})\/access\.json$/;
const REPORT_FILE = /^[0-9a-f]{64}\.json$/;

const sha256 = text => crypto.createHash('sha256').update(text).digest('hex');
const refuseWrite = () => {
  throw new Error('The count never writes');
};

/** The records of a gateway that runs from files. reports() counts the live reports of a scope. */
function fileSource(directory) {
  if (!fs.existsSync(directory))
    throw new Error(
      `There is no gateway state in ${directory}. Set THREATLINT_WEB_STATE_DIR as the gateway has it.`,
    );
  const files = createFileDocuments();
  const names = folder => {
    try {
      return fs.readdirSync(folder);
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
  };
  return {
    where: 'files',
    documents: { read: files.read, write: refuseWrite },
    accessHashes: names(path.join(directory, FOLDER)).filter(
      name => HASH.test(name) && fs.existsSync(path.join(directory, FOLDER, name, 'access.json')),
    ),
    async reports(scope) {
      const folder = path.join(directory, 'library', sha256(scope), 'reports');
      const found = { count: 0, latest: null };
      for (const name of names(folder).filter(value => REPORT_FILE.test(value))) {
        let text;
        try {
          text = await fs.promises.readFile(path.join(folder, name), 'utf8');
        } catch (error) {
          // The gateway may replace or remove a file while this reads.
          if (error.code === 'ENOENT') continue;
          throw error;
        }
        const report = JSON.parse(text);
        if (report.deletedAt) continue;
        found.count++;
        found.latest = Math.max(found.latest ?? 0, Number(report.createdAt) || 0);
      }
      return found;
    },
  };
}

/** The records of a gateway with PostgreSQL. query runs in the caller's read-only transaction. */
async function databaseSource(query, directory) {
  const { rows } = await query(
    // The saved connections are only looked for: their (encrypted) text never leaves the database.
    `SELECT name, CASE WHEN name LIKE '%/integration-management.json' THEN '' ELSE body END AS body
     FROM documents WHERE name IN ('organizations.json', '${PROFILES}') OR name LIKE '${FOLDER}/%'`,
  );
  const bodies = new Map(rows.map(row => [row.name, row.body]));
  return {
    where: 'PostgreSQL',
    documents: {
      read: file => bodies.get(documentKey(directory, file)) ?? null,
      write: refuseWrite,
    },
    accessHashes: [...bodies.keys()].flatMap(name => ACCESS.exec(name)?.[1] ?? []),
    async reports(scope) {
      const answer = await query(
        `SELECT count(*) AS count, max(created_at) AS latest FROM library_reports
         WHERE scope = $1 AND deleted_at IS NULL`,
        [scope],
      );
      const [{ count, latest }] = answer.rows;
      return { count: Number(count), latest: latest === null ? null : Number(latest) };
    },
  };
}

/** How a saved member signs in: github, other (SSO), removed (a retired sign-in) or unknown. */
function signInOf(member) {
  if (!member.subject) return 'unknown';
  if (member.subject.startsWith('github|')) return 'github';
  return permittedSubject(member.subject) ? 'other' : 'removed';
}

/** What access.json says about an organization's members (rbac.cjs keeps it). */
function membersIn(text) {
  const counted = {
    members: { total: 0, github: 0, other: 0, removed: 0, unknown: 0 },
    administrators: { total: 0, github: 0 },
    takenOut: 0,
  };
  if (text === null) return counted;
  const data = JSON.parse(text);
  if (![1, 2].includes(data?.version) || !Array.isArray(data.members)) throw new Error();
  for (const member of [...data.members, ...(data.legacyMembers || [])]) {
    const signIn = signInOf(member);
    counted.members.total++;
    counted.members[signIn]++;
    if (member.role !== 'administrator') continue;
    counted.administrators.total++;
    if (signIn === 'github') counted.administrators.github++;
  }
  counted.takenOut = (data.removed || []).length;
  return counted;
}

/** The live reports of the organizations that people have a profile in, but of none in listed. */
async function reportsElsewhere(source, directory, listed) {
  const { users = [] } = JSON.parse(source.documents.read(path.join(directory, PROFILES)) ?? '{}');
  const ids = new Set(users.flatMap(({ company }) => company?.organizationId ?? []));
  const found = { organizations: 0, count: 0, latest: null };
  for (const id of [...ids].filter(each => !listed.has(each))) {
    const { count, latest } = await source.reports(`org:${id}`);
    if (!count) continue;
    found.organizations++;
    found.count += count;
    found.latest = Math.max(found.latest ?? 0, latest);
  }
  return found;
}

/**
 * { where, organizations, unlisted, elsewhere }: for each organization the gateway knows, by web address,
 * its counts and `problems`; unlisted is how many saved member lists belong to none of them, and elsewhere
 * the reports of organizations that are none of them (reportsElsewhere).
 */
async function countOrganizations(source, { directory, companiesFile } = {}) {
  const companies = createCompanies({
    directory,
    documents: source.documents,
    file: companiesFile,
  }).all();
  const organizations = [];
  const known = new Set();
  for (const { slug, organizationId } of companies) {
    const hash = sha256(organizationId);
    known.add(hash);
    const read = name => source.documents.read(path.join(directory, FOLDER, hash, name));
    const problems = [];
    let counted = null,
      reports = null;
    try {
      counted = membersIn(read('access.json'));
      if (!counted.administrators.github)
        problems.push('no administrator who signs in with GitHub');
    } catch {
      problems.push('its member list could not be read');
    }
    try {
      reports = await source.reports(`org:${organizationId}`);
    } catch (error) {
      // A failed statement ends the transaction, so every later answer would fail as well.
      if (source.where === 'PostgreSQL') throw error;
      problems.push('its reports could not be read');
    }
    organizations.push({
      slug,
      ...counted,
      reports,
      settings: read('integration-management.json') !== null,
      problems,
    });
  }
  organizations.sort((a, b) => (a.slug < b.slug ? -1 : 1));
  const listed = new Set(companies.map(({ organizationId }) => organizationId));
  return {
    where: source.where,
    organizations,
    elsewhere: await reportsElsewhere(source, directory, listed),
    unlisted: source.accessHashes.filter(hash => !known.has(hash)).length,
  };
}

/** Counts in the database at url, in one read-only transaction on a connection of its own. */
async function countInDatabase(url, options) {
  const connectionString = checkedUrl(url);
  // Lazy: only a gateway configured with a database loads the driver.
  const { Client } = require('pg');
  const client = new Client({
    connectionString,
    application_name: 'threatlint-organizations-count',
    connectionTimeoutMillis: 10_000,
    statement_timeout: 30_000,
    query_timeout: 35_000,
  });
  // A connection that ends between two statements fails the next one; without this it ends the process.
  client.on('error', () => {});
  try {
    await client.connect();
    await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    const query = (text, params) => client.query(text, params);
    const result = await countOrganizations(
      await databaseSource(query, options.directory),
      options,
    );
    await client.query('ROLLBACK');
    return result;
  } catch (error) {
    if (error.code === '42P01')
      throw new Error(
        'The database holds no gateway records yet: the gateway never started with it.',
      );
    throw error;
  } finally {
    await client.end().catch(() => {});
  }
}

/** The date of a time in milliseconds. A Workbench names it, so it may be past what a Date can hold. */
function day(time) {
  const date = new Date(time);
  return Number.isNaN(date.getTime()) ? 'an unknown date' : date.toISOString().slice(0, 10);
}

const latestOf = ({ latest }) => (latest ? `, the latest from ${day(latest)}` : '');

/** The lines the command prints. Web addresses are left out unless names is set. */
function describeCount({ where, organizations, unlisted, elsewhere }, { names = false } = {}) {
  const lines = [
    `Organizations in the web app: ${organizations.length} (read from ${where}; nothing was changed)`,
  ];
  organizations.forEach((organization, index) => {
    const { slug, members, administrators, takenOut, reports, settings, problems } = organization;
    lines.push('', `Organization ${index + 1}${names ? ` (/c/${slug}/)` : ''}`);
    if (members)
      lines.push(
        `  Members with a saved role: ${members.total} (GitHub ${members.github}, SSO ${members.other}, removed sign-in ${members.removed}, unknown ${members.unknown})`,
        `  Administrators: ${administrators.total}, of whom ${administrators.github} sign in with GitHub`,
        `  People removed from it: ${takenOut}`,
      );
    if (reports) lines.push(`  Shared reports: ${reports.count}${latestOf(reports)}`);
    lines.push(`  Integration records (deleted ones included): ${settings ? 'yes' : 'no'}`);
    for (const problem of problems) lines.push(`  CHECK: ${problem}`);
  });
  lines.push(
    '',
    `Shared reports of organizations that are not in the list, such as those in Supabase: ${elsewhere.count}${elsewhere.count ? `, in ${elsewhere.organizations} organization(s)${latestOf(elsewhere)}` : ''}`,
  );
  if (unlisted)
    lines.push(
      '',
      `CHECK: ${unlisted} saved member list(s) belong to no organization in the list.`,
    );
  lines.push(
    '',
    'These are the records this gateway saved, not checked against Auth0 or Supabase: an organization or a member removed only there still counts.',
    'Not counted: organizations this gateway never saw, people who never opened the organization, and open invitations.',
  );
  return lines;
}

module.exports = { countOrganizations, countInDatabase, describeCount, fileSource };
