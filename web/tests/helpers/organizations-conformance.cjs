'use strict';

/**
 * The contract of 0004 to 0015 as the desktop's clients meet it over HTTP, as one list of cases that
 * runs against two projects: the one in memory (helpers/supabase-orgs-fake.cjs with
 * helpers/supabase-orgs-data-fake.cjs, helpers/supabase-orgs-decisions-fake.cjs,
 * helpers/supabase-orgs-github-fake.cjs, helpers/supabase-orgs-web-model-fake.cjs,
 * helpers/supabase-orgs-web-changes-fake.cjs, helpers/supabase-orgs-library-fake.cjs and
 * helpers/supabase-orgs-web-reports-fake.cjs), always, and PostgreSQL with the real migrations behind helpers/supabase-pg.cjs, when there is a database. The
 * fakes are what the other organization tests trust; this list keeps them honest.
 *
 *   runOrganizationsConformance({ describe, it, sides })   sides: { name, skip, start }, two of them
 *
 * Each case runs once on each side with its own assertions. Every answer and, at its end, the whole
 * audit trail and the number of rows of the organizations' tables go into a transcript, and a third
 * test compares the two: same statuses, SQLSTATEs, codes, texts, keys, values and events. Ids,
 * versions and times are replaced by their order of appearance, so only what the project decides is
 * compared. A place where the sides are known to differ says so with side.unlike(why, { memory,
 * postgres }, value): both answers are pinned there, and neither is compared.
 *
 * A side is a project with one interface:
 *
 *   signIn(person)            a new GitHub sign-in on some device: an access token
 *   signInTwice(person)       the same for a user with a second, email identity
 *   authorize(url, { user })  the browser at the authorize URL: { status, location }
 *   as(person)                an actor: { rpc(name, args), upload(name, bytes, options),
 *                             download(name), remove(names), publish(org, report, options) } with a
 *                             token of their own; each answers { status, body } and is noted
 *   service(name, args)       a function of 0008 as the Edge Function calls it, with the project's
 *                             secret key: { status, body }, noted unless told otherwise
 *   linkOf(org)               the id of its live link to a GitHub organization
 *   time(ago), later(ms)      now, or ago ms before it, as the project writes it; what is known of
 *                             GitHub becomes ms older, as if that time had passed
 *   snapshot()                { <table>: '<rows> <digest>' } of every table there is, files included
 *   events()                  the audit trail, oldest first
 *   settings(changes), suspend(org, on), quotas(org, { bytes }), age(ms, name)
 *                             what the project owner, or time, does
 *   stored(person, names)     the files are in Storage, one byte each, as person's uploads, or the web
 *                             app's when the person has userId null
 *   quietly(org, person, role)   sets a role without the rules of set_role
 *   ownerConfirms(org, person, role)   the project owner confirms the role that a member has
 *   publishing(person, { outlasts }), busy(org)   another transaction holds the person's publish
 *                             lock, or the organization's row, until end() is called. outlasts tells
 *                             the project in memory to refuse at once what PostgreSQL refuses after 3 s
 *   counts()                  { <table>: rows } of the organizations' tables, for the transcript
 *   gatewayQuery(statement)   a statement of the web gateway's login: its rows, or it throws as pg does
 *   web                       true when the web gateway is in the middle (below)
 *
 * Cases that say { web: true } run a second time with the web gateway in the middle: what an actor asks
 * is sent as project-link.cjs writes it, wherever the gateway has a function for it, and what needs the
 * person's own sign-in as the credential service's entrance for the web asks once it has checked that.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const model = require('../../lib/data/library-model.cjs');
const { agentIdsMatching } = require('../../lib/agents.cjs');
const { createSupabaseClient } = require('../../lib/shared-library/client.cjs');
const {
  createOrganizationRepository,
} = require('../../lib/shared-library/organization-repository.cjs');
const { reportArgument, UPLOAD_TYPES } = require('../../lib/shared-library/repository-rows.cjs');
const {
  OCTOCAT,
  ALICE_GITHUB,
  githubIdentity,
  emailIdentity,
} = require('./supabase-auth-stub.cjs');
const { BOB_GITHUB, CAROL_GITHUB } = require('./supabase-orgs-fake.cjs');
const { SECRET_KEY, githubFunction } = require('./supabase-orgs-github-fake.cjs');
const { reportFilesService, asking } = require('./report-files-service.cjs');
const { startOrganizationsLibrary } = require('./supabase-orgs-library-fake.cjs');
const {
  supabaseProject,
  addIdentity,
  asGateway,
  postgrestStatus,
  SKIP,
  BUCKET,
} = require('./supabase-pg.cjs');
const {
  accessStatement,
  statementOf,
  WEB_CHANGES,
  WEB_FUNCTIONS,
} = require('../../lib/web-organizations/project-link.cjs');
const { publishedReport, finding } = require('./library-conformance.cjs');

/** In nobody's organization, unless a case says so. */
const DAVE = Object.freeze({
  githubId: '1000004',
  login: 'Dave-Acme',
  name: 'Dave (@dave)',
  email: 'dave@example.com',
  userId: '55555555-5555-4555-8555-555555555555',
});
const PEOPLE = Object.freeze([OCTOCAT, ALICE_GITHUB, BOB_GITHUB, CAROL_GITHUB, DAVE]);
const HERE = '99999999-9999-4999-8999-999999999999';
/** The installation that is the web app's. */
const ON_WEB = '88888888-8888-4888-8888-888888888888';
const NO_ORG = `org_${'0'.repeat(32)}`;
const MD = Buffer.from('# Report\n\nÄ finding.\n');
const PDF = Buffer.from([0x25, 0x50, 0x44, 0x46, 0, 0xff, 0xfe, 0x80]);
const DOCX = Buffer.from([0x50, 0x4b, 3, 4, 0, 0xc3, 0x28]);
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?\+00:00$/;

const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const newVersion = () => crypto.randomBytes(12).toString('hex');
const fileName = (org, report, format = 'md') =>
  `${org.id}/${report.id}/${report.version}/report.${format}`;
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

/** A report as the publisher sends it, in a new version. Its id is the case's, so lists have an order. */
const report = (id, fields = {}) => publishedReport({ id, version: newVersion(), ...fields });

/** The arguments of threatlint_publish_report for report with these files. */
function publishArguments(org, published, files) {
  const value = model.normalizePublishedReport(published);
  return {
    p_org: org.id,
    p_report: {
      ...reportArgument(value, files, HERE),
      source_kind: published.sourceKind ?? value.sourceKind,
      agents: agentIdsMatching(value.agentId),
      artifacts: Object.fromEntries(
        Object.entries(files).map(([format, bytes]) => [
          format,
          { sha256: sha256(bytes), size: bytes.length },
        ]),
      ),
    },
    p_findings: value.findings,
  };
}

// ── Transcripts ──────────────────────────────────────────────────────────────

const MOMENTS = new Set(['published_at', 'updated_at']);

/** value with ids, versions and times named by their order of appearance, keys in one order. */
function plainWith(names) {
  const named = (kind, text) => {
    const key = text.toLowerCase();
    if (!names.has(key)) names.set(key, `<${kind} ${names.size + 1}>`);
    return names.get(key);
  };
  const text = value =>
    TIME.test(value)
      ? '<time>'
      : value
          // The fake gives a quota's name, and not the sentence after it.
          .replace(/^(library_quota_exceeded:\w+): .*$/s, '$1')
          .replace(/org_[0-9a-f]{32}/g, id => (id === NO_ORG ? id : named('org', id)))
          .replace(/\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b/gi, id => named('id', id))
          .replace(/\b[0-9a-f]{24}\b/g, id => named('version', id));
  return function plain(value, key = '') {
    if (typeof value === 'string') return text(value);
    if (typeof value === 'number' && MOMENTS.has(key)) return '<ms>';
    if (Array.isArray(value)) return value.map(item => plain(item));
    if (!value || typeof value !== 'object') return value;
    // Keys that are ids are named too, in the order of the names their values got.
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map(name => [text(name), plain(value[name], name)]),
    );
  };
}

// ── The sides ────────────────────────────────────────────────────────────────

/** What both sides share: actors over HTTP, and the transcript. */
function withActors(side) {
  const plain = plainWith(new Map());
  side.transcript = [];
  side.note = (what, value) => {
    side.transcript.push([what, plain(structuredClone(value))]);
    return value;
  };
  side.unlike = (_why, answers, value) => assert.deepEqual(value, answers[side.kind]);

  async function send(target, { token, headers = {}, ...init }) {
    const response = await side.fetchImpl(`${side.config.url}${target}`, {
      ...init,
      headers: {
        ...(token
          ? { apikey: side.config.key, Authorization: `Bearer ${token}` }
          : { apikey: SECRET_KEY }),
        ...headers,
      },
    });
    const bytes = Buffer.from(await response.arrayBuffer());
    return { status: response.status, bytes };
  }
  /**
   * { status, body }: body undefined when a 204 has none. The sides write SQL's null differently (its
   * own case below pins that), and either is null here.
   */
  const parsed = ({ status, bytes }) => ({
    status,
    body: bytes.length ? JSON.parse(bytes.toString('utf8')) : status === 204 ? undefined : null,
  });
  /** A Storage answer: { status, code, statusCode }, or { status, body }. */
  const stored = (answer, body) => {
    // Never a policy's answer: PostgreSQL failed (a time limit on a slow server), so say what it said.
    assert.ok(answer.status < 500, answer.bytes.toString('utf8'));
    return answer.status === 200
      ? { status: 200, body }
      : {
          status: answer.status,
          code: parsed(answer).body.code,
          statusCode: parsed(answer).body.statusCode,
        };
  };

  const caller =
    (who, token) =>
    async (name, args = {}, { note = true } = {}) => {
      const answer = parsed(
        await send(`/rest/v1/rpc/threatlint_${name}`, {
          token,
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(args),
        }),
      );
      return note ? side.note(`${who}: ${name}`, answer) : answer;
    };
  side.service = caller('service', null);

  side.actor = (person, token) => {
    const who = person.login;
    const rpc = caller(who, token);
    const object = (name, prefix = '') =>
      `/storage/v1/object/${prefix}${BUCKET}/${name.split('/').map(encodeURIComponent).join('/')}`;
    const actor = {
      person,
      token,
      rpc,
      /** The answer's body; a refusal fails the case. */
      async ask(name, args) {
        const answer = await actor.rpc(name, args);
        assert.ok([200, 204].includes(answer.status), `${name}: ${JSON.stringify(answer.body)}`);
        return answer.body;
      },
      async upload(name, bytes = MD, { type, upsert = true, metadata } = {}) {
        const answer = await send(object(name), {
          token,
          method: 'POST',
          headers: {
            'Content-Type': type ?? UPLOAD_TYPES[name.split('.').pop()] ?? 'text/markdown',
            'x-upsert': String(upsert),
            ...(metadata
              ? { 'x-metadata': Buffer.from(JSON.stringify(metadata)).toString('base64') }
              : {}),
          },
          body: bytes,
        });
        return side.note(`${who}: upload`, stored(answer));
      },
      async download(name) {
        const answer = await send(object(name, 'authenticated/'), { token, method: 'GET' });
        return side.note(`${who}: download`, stored(answer, sha256(answer.bytes)));
      },
      /** body: the names that went, in order. */
      async remove(names) {
        const answer = await send(`/storage/v1/object/${BUCKET}`, {
          token,
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ prefixes: names }),
        });
        const gone =
          answer.status === 200
            ? parsed(answer)
                .body.map(row => row.name)
                .sort()
            : null;
        return side.note(`${who}: remove`, stored(answer, gone));
      },
      /** The uploads, then the publish; change(arguments) edits its arguments. */
      async publish(org, published, { files = { md: MD }, change = args => args } = {}) {
        for (const [format, bytes] of Object.entries(files))
          assert.equal((await actor.upload(fileName(org, published, format), bytes)).status, 200);
        return rpc('publish_report', change(publishArguments(org, published, files)));
      },
    };
    return actor;
  };
  side.as = async person => side.actor(person, await side.signIn(person));
  return side;
}

async function memorySide(t) {
  const project = await startOrganizationsLibrary(t);
  const { stub } = project;
  let offset = 0;
  stub.now = () => Date.now() + offset;
  const rowsOf = map => [...map.values()];
  return withActors({
    kind: 'memory',
    config: stub.config,
    fetchImpl: (url, init) => stub.fetchImpl(url, init),
    now: () => stub.now(),
    advance: ms => {
      offset += ms;
    },
    signIn: async person => project.signIn(person),
    signInTwice: async person =>
      project.signIn({ ...person, identities: [githubIdentity(person), emailIdentity(person)] }),
    authorize: (url, outcome) => stub.authorize(url, outcome),
    settings: async changes => void Object.assign(project.settings, changes),
    suspend: async (org, on = true) => project.suspend(org, on),
    quotas: async (org, quotas) => project.quotas(org, quotas),
    age: async (ms, name) => project.age(ms, name),
    stored: async (person, names) => {
      for (const name of names)
        project.objects.set(name, {
          ...{ bytes: Buffer.from('x'), owner: person.userId, contentType: 'text/markdown' },
          ...{ created_at: stub.now() * 1000, updated_at: stub.now() * 1000 },
        });
    },
    quietly: async (org, person, role) => project.quietly(org, person, role),
    ownerConfirms: async (org, person, role) => void project.member(org, person, role),
    publishing: async (person, options) => {
      const held = project.publishing(person, options);
      return { end: async () => held.end() };
    },
    busy: async org => {
      project.busy(org);
      return { end: async () => project.busy(org, false) };
    },
    gatewayQuery: async statement =>
      (await (await project.gatewayPool().connect()).query(statement)).rows,
    linkOf: async org =>
      rowsOf(project.github.links).find(row => row.org_id === org.id && row.ended_at === null).id,
    time: async ago => project.time(ago),
    later: async ms => project.github.age(ms),
    events: async () => project.events.map(({ id: _id, at: _at, ...event }) => event),
    snapshot: async () => {
      const reports = rowsOf(project.reports);
      const tables = {
        people: rowsOf(project.people),
        organizations: rowsOf(project.organizations),
        memberships: rowsOf(project.memberships),
        invitations: rowsOf(project.invitations),
        events: project.events,
        integrations: rowsOf(project.integrations),
        settings: project.organizationSettings,
        models: project.organizationModels,
        permissions: project.webModelPermissions,
        tickets: rowsOf(project.webModelTickets),
        fileTickets: rowsOf(project.reportFileTickets),
        confirmed: project.confirmedRoles.map(({ grant, ...row }) => [grant.id, row]),
        decisions: project.decisions,
        links: rowsOf(project.github.links),
        checks: rowsOf(project.github.checks),
        scans: rowsOf(project.github.scans),
        reports: reports.map(({ versions: _versions, ...row }) => row),
        versions: reports.flatMap(row => [...row.versions]),
        objects: [...project.objects].map(([name, { bytes, ...row }]) => [
          name,
          row,
          sha256(bytes),
        ]),
      };
      return Object.fromEntries(
        Object.entries(tables).map(([name, rows]) => [
          name,
          `${rows.length} ${sha256(JSON.stringify(rows))}`,
        ]),
      );
    },
    counts: async () => ({
      people: project.people.size,
      organizations: project.organizations.size,
      memberships: project.memberships.size,
      invitations: project.invitations.size,
      events: project.events.length,
      integrations: project.integrations.size,
      settings: project.organizationSettings.length,
      models: project.organizationModels.length,
      permissions: project.webModelPermissions.length,
      tickets: project.webModelTickets.size,
      fileTickets: project.reportFileTickets.size,
      confirmed: project.confirmedRoles.length,
      decisions: project.decisions.length,
      links: project.github.links.size,
      checks: project.github.checks.size,
      scans: project.github.scans.size,
      reports: project.reports.size,
      versions: rowsOf(project.reports).reduce((sum, row) => sum + row.versions.size, 0),
      objects: project.objects.size,
    }),
  });
}

/** The times of what a project knows of GitHub. */
const GITHUB_TIMES = Object.freeze({
  github_links: ['linked_at', 'looked_at', 'suspended_at', 'refused_since'],
  github_checks: ['checked_at', 'unanswered_at', 'asked_at'],
  github_scans: [
    ...['started_at', 'scanned_at', 'handed_at', 'moved_at', 'connect_at', 'connect_hour_at'],
  ],
  web_tickets: ['issued_at'],
  web_model_tickets: ['issued_at'],
  report_file_tickets: ['issued_at'],
});

async function postgresSide(t) {
  const project = await supabaseProject(t, {
    migrations: ['0001', '0002', '0003', '0004', '0005', '0006', '0007', '0008', '0009'],
    people: PEOPLE,
  });
  const { db } = project;
  /** sql runs in a transaction that stays open, with its locks, until end(). */
  async function held(sql, params) {
    const client = await db.pool.connect();
    await client.query('BEGIN');
    await client.query(sql, params);
    return {
      end: async () => {
        await client.query('ROLLBACK');
        client.release();
      },
    };
  }
  const tables = async () =>
    (
      await db.query(
        `SELECT n.nspname || '.' || quote_ident(c.relname) AS name
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind IN ('r', 'p') AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
         ORDER BY 1`,
      )
    ).rows.map(row => row.name);
  return withActors({
    kind: 'postgres',
    project,
    config: project.config,
    fetchImpl: project.fetchImpl,
    now: project.now,
    advance: project.advance,
    signIn: project.signIn,
    signInTwice: async person => {
      const token = await project.signIn(person);
      await addIdentity(db, person.userId, {
        provider: 'email',
        providerId: person.userId,
        identityData: { sub: person.userId, email: person.email, email_verified: true },
      });
      return token;
    },
    authorize: project.authorize,
    settings: changes =>
      db.query(
        `UPDATE threatlint_private.settings SET ${Object.keys(changes)
          .map((name, n) => `${name} = $${n + 1}`)
          .join(', ')}`,
        Object.values(changes),
      ),
    suspend: (org, on = true) =>
      db.query(
        `UPDATE threatlint_private.organizations
         SET suspended_at = CASE WHEN $2::boolean THEN now() END WHERE id = $1`,
        [org.id, on],
      ),
    quotas: (org, { bytes = null } = {}) =>
      db.query('UPDATE threatlint_private.organizations SET byte_quota = $2 WHERE id = $1', [
        org.id,
        bytes,
      ]),
    age: (ms, name) => project.ageObjects(ms, name === undefined ? null : [name]),
    stored: (person, names) =>
      db.query(
        `INSERT INTO storage.objects (bucket_id, name, owner_id, metadata, user_metadata)
         SELECT $1, name, $2, '{"size": 1, "mimetype": "text/markdown"}', '{}'
         FROM unnest($3::text[]) AS name`,
        [BUCKET, person.userId, names],
      ),
    quietly: (org, person, role) =>
      db.query(
        `UPDATE threatlint_private.memberships SET role = $3
         WHERE org_id = $1 AND github_id = $2 AND ended_at IS NULL`,
        [org.id, person.githubId, role],
      ),
    ownerConfirms: (org, person, role) =>
      db.query(
        `INSERT INTO threatlint_private.confirmed_roles (membership_id, role)
         SELECT id, role FROM threatlint_private.memberships
         WHERE org_id = $1 AND github_id = $2 AND role = $3 AND ended_at IS NULL`,
        [org.id, person.githubId, role],
      ),
    publishing: person =>
      held("SELECT pg_advisory_xact_lock(hashtext('threatlint_publish'), hashtext($1))", [
        person.githubId,
      ]),
    busy: org =>
      held('SELECT 1 FROM threatlint_private.organizations WHERE id = $1 FOR UPDATE', [org.id]),
    gatewayQuery: async ({ text, values }) => (await asGateway(db, text, values)).rows,
    linkOf: async org =>
      (
        await db.query(
          'SELECT id FROM threatlint_private.github_links WHERE org_id = $1 AND ended_at IS NULL',
          [org.id],
        )
      ).rows[0].id,
    time: async (ago = 0) =>
      (
        await db.query(
          'SELECT to_jsonb(now() - make_interval(secs => $1::double precision / 1000)) AS at',
          [ago],
        )
      ).rows[0].at,
    later: async ms => {
      for (const [table, columns] of Object.entries(GITHUB_TIMES))
        await db.query(
          `UPDATE threatlint_private.${table} SET ${columns
            .map(name => `${name} = ${name} - make_interval(secs => $1::double precision / 1000)`)
            .join(', ')}`,
          [ms],
        );
    },
    events: async () =>
      (
        await db.query(
          `SELECT to_jsonb(e) - 'id' - 'at' AS event FROM threatlint_private.events e ORDER BY e.id`,
        )
      ).rows.map(row => row.event),
    snapshot: async () => {
      const { rows } = await db.query(
        (await tables())
          .map(
            name =>
              `SELECT '${name}' AS name, count(*) || ' ' ||
                 md5(coalesce(string_agg(x::text, E'\\n' ORDER BY x::text), '')) AS held
               FROM ${name} x`,
          )
          .join(' UNION ALL '),
      );
      return Object.fromEntries(rows.map(row => [row.name, row.held]));
    },
    counts: async () =>
      (
        await db.query(`SELECT to_jsonb(c) AS counts FROM (SELECT
          (SELECT count(*) FROM threatlint_private.people) AS people,
          (SELECT count(*) FROM threatlint_private.organizations) AS organizations,
          (SELECT count(*) FROM threatlint_private.memberships) AS memberships,
          (SELECT count(*) FROM threatlint_private.invitations) AS invitations,
          (SELECT count(*) FROM threatlint_private.events) AS events,
          (SELECT count(*) FROM threatlint_private.integrations) AS integrations,
          (SELECT count(*) FROM threatlint_private.organization_settings) AS settings,
          (SELECT count(*) FROM threatlint_private.organization_models) AS models,
          (SELECT count(*) FROM threatlint_private.web_model_permissions) AS permissions,
          (SELECT count(*) FROM threatlint_private.web_model_tickets) AS tickets,
          (SELECT count(*) FROM threatlint_private.report_file_tickets) AS "fileTickets",
          (SELECT count(*) FROM threatlint_private.confirmed_roles) AS confirmed,
          (SELECT count(*) FROM threatlint_private.finding_decisions) AS decisions,
          (SELECT count(*) FROM threatlint_private.github_links) AS links,
          (SELECT count(*) FROM threatlint_private.github_checks) AS checks,
          (SELECT count(*) FROM threatlint_private.github_scans) AS scans,
          (SELECT count(*) FROM public.threatlint_reports) AS reports,
          (SELECT count(*) FROM public.threatlint_report_versions) AS versions,
          (SELECT count(*) FROM storage.objects) AS objects) c`)
      ).rows[0].counts,
  });
}

const MEMORY = Object.freeze({ name: 'in memory', skip: false, start: memorySide });
const POSTGRES = Object.freeze({ name: 'on PostgreSQL', skip: SKIP, start: postgresSide });

/** threatlint_svc_<name> for the person, whose sign-in an Edge Function has checked. */
const asPerson = (side, { githubId }, name, args) =>
  side.service(`svc_${name}`, {
    ...{ p_actor: Number(githubId), p_org: args.p_org },
    ...Object.fromEntries(WEB_CHANGES[name].map(key => [key, args[key] ?? null])),
  });

/** The side, with people who come through the web app: GitHub is asked for their name as they sign in. */
const throughWeb = ({ name: where, skip, start }) => ({
  ...{ name: `${where}, through the web gateway`, skip },
  async start(t) {
    const side = await start(t);
    side.web = true;
    const { as } = side;
    side.as = async person => {
      const actor = await as(person);
      const { rpc } = actor;
      const known = { p_login: person.login, p_name: person.name, p_fresh_at: await side.time() };
      actor.rpc = async (name, args = {}, options = {}) => {
        const [twin, given] = name === 'sync_me' ? ['sync_person', known] : [name, args];
        if (Object.hasOwn(WEB_CHANGES, name)) {
          const answer = await asPerson(side, person, name, args);
          return answer.body === null ? { status: 204, body: undefined } : answer;
        }
        if (!Object.hasOwn(WEB_FUNCTIONS, twin)) return rpc(name, args, options);
        let answer;
        try {
          const [{ result }] = await side.gatewayQuery(statementOf(twin, person.githubId, given));
          // Nothing, of a function that answers nothing.
          answer =
            result === null || result === ''
              ? { status: 204, body: undefined }
              : { status: 200, body: result };
        } catch (error) {
          if (!error.code) throw error;
          const { code, message, detail: details = null, hint = null } = error;
          answer = { status: postgrestStatus(code), body: { code, message, details, hint } };
        }
        return side.note(`${person.login}: gw_${twin}`, answer);
      };
      return actor;
    };
    return side;
  },
});

// ── What the cases share ─────────────────────────────────────────────────────

const DENIED = new Set(['not_signed_in', 'not_member', 'not_accepted', 'forbidden']);

/** An RPC's refusal, by the contract's code (§2) or a bare SQLSTATE with its status. */
function refused(answer, code, status) {
  const { body } = answer;
  const said = JSON.stringify(answer);
  if (status !== undefined) {
    assert.deepEqual([answer.status, body.code], [status, code], said);
    return;
  }
  const denied = DENIED.has(code);
  assert.equal(answer.status, denied ? 403 : 400, said);
  assert.equal(body.code, denied ? '42501' : 'P0001', said);
  assert.ok(body.message.startsWith(`${code}: `), said);
  assert.deepEqual(Object.keys(body).sort(), ['code', 'details', 'hint', 'message']);
}
const deniedByStorage = answer =>
  assert.deepEqual(answer, { status: 400, code: 'AccessDenied', statusCode: '403' });

/** person is added to org by the administrator, and accepts unless told otherwise: their actor. */
async function join(side, administrator, org, person, role = 'analyst', { accept = true } = {}) {
  const member = await side.as(person);
  await administrator.ask('add_member', {
    p_org: org.id,
    p_github_id: Number(person.githubId),
    p_login: person.login,
    p_name: person.name,
    p_role: role,
  });
  if (accept) {
    await member.ask('sync_me');
    await member.ask('accept_organization', { p_org: org.id });
  }
  return member;
}

const create = (actor, name = 'Acme') =>
  actor.ask('create_organization', { p_name: name, p_request: crypto.randomUUID() });
const removeMember = (administrator, org, person) =>
  administrator.ask('remove_member', { p_org: org.id, p_github_id: Number(person.githubId) });

/** Alice administers Acme; the octocat is an analyst there. */
async function acmeWith(side) {
  const alice = await side.as(ALICE_GITHUB);
  await alice.ask('sync_me');
  const acme = await create(alice);
  const octocat = await join(side, alice, acme, OCTOCAT);
  return { alice, acme, octocat };
}

/** The arguments each function takes beside p_org, valid ones. */
const ORGANIZATION_CALLS = Object.freeze({
  accept_organization: {},
  decline_organization: {},
  open_organization: {},
  leave_organization: {},
  delete_organization: {},
  members: {},
  add_member: { p_github_id: 1000003, p_login: 'carol-beta', p_name: 'Carol', p_role: 'viewer' },
  invite: { p_login: 'carol-beta', p_role: 'viewer' },
  revoke_invitation: { p_invitation: 'aaaaaaaa-0000-4000-8000-00000000000a' },
  set_role: { p_github_id: 583231, p_role: 'viewer' },
  remove_member: { p_github_id: 583231 },
});
const LIBRARY_CALLS = Object.freeze({
  publish_report: { p_report: {}, p_findings: [] },
  delete_report: { p_id: 'nobodys' },
  my_versions: {},
  id_taken: { p_id: 'nobodys' },
  list_reports: {},
  list_findings: {},
  facets: {},
  get_report: { p_id: 'nobodys' },
  report_state: { p_id: 'nobodys' },
  organization_state: {},
  metric_reports: {},
  metric_facts: { p_reports: [{ id: 'nobodys', version: 'a' }] },
});
/** The format of a sealed secret (0005), of nothing: the project cannot tell. */
const SEALED = `v1:0123abcd:${Buffer.alloc(40, 7).toString('base64')}`;
const JIRA = Object.freeze({
  provider: 'jira',
  name: 'Jira',
  enabled: true,
  isDefault: false,
  fields: { baseUrl: 'https://acme.example', project: 'SEC' },
});
const CONNECTION = 'cccccccc-0000-4000-8000-00000000000c';
/** The functions of 0005. */
const DATA_CALLS = Object.freeze({
  integrations: {},
  save_integration: { p_integration: CONNECTION, p_revision: 0, p_connection: JIRA },
  remove_integration: { p_integration: CONNECTION },
  set_default_integration: { p_integration: CONNECTION },
  integration_history: { p_integration: CONNECTION },
  use_integration: { p_integration: CONNECTION, p_purpose: 'review' },
  received_secrets: {},
  organization_settings: {},
  set_setting: { p_name: 'report_footer', p_value: 'Acme', p_from: null },
});
/** The functions of 0009. */
const MODEL_CALLS = Object.freeze({
  organization_model: {},
  set_organization_model: { p_integration: null },
});
/** The functions of 0011. */
const WEB_MODEL_CALLS = Object.freeze({
  web_model: {},
  set_web_model: { p_choice: null },
  unconfirmed_members: {},
  confirm_member: { p_github_id: 583231 },
});
/** Evidence as threatlint_record_decision takes it: verified, unless a case says otherwise. */
const evidence = (more = {}) => ({
  ...{ path: 'src/pay.js', line: 12, reference: '', quote: 'authorize(user)', kind: 'code' },
  ...{ verified: true, method: 'read the source', refutes: null, ...more },
});
/** A decision that stands for a finding nobody decided yet. */
const decision = (more = {}) => ({
  disposition: 'TRUE POSITIVE',
  reason: 'The caller is never checked.',
  safeBehavior: '',
  evidence: [evidence()],
  basis: [{ claim: 'No check runs first.', evidence: [{ decision: null, position: 0 }] }],
  ...more,
});
/** The functions of 0006. */
const DECISION_CALLS = Object.freeze({
  decisions: {},
  report_decisions: { p_report: 'nobodys' },
  record_decision: {
    p_findings: [{ report: 'nobodys', version: 'a', position: 0, from: null }],
    p_decision: decision(),
  },
});
/** The desktop's functions of 0008. */
const GITHUB_CALLS = Object.freeze({
  github_link: {},
  set_github_role: { p_role: 'viewer' },
  unlink_github: {},
  github_caller: {},
});
const EVERY_CALL = Object.freeze({
  ...ORGANIZATION_CALLS,
  ...LIBRARY_CALLS,
  ...DATA_CALLS,
  ...MODEL_CALLS,
  ...WEB_MODEL_CALLS,
  ...DECISION_CALLS,
  ...GITHUB_CALLS,
});
const ADMINISTRATORS_ONLY = [
  ...['delete_organization', 'add_member', 'invite', 'revoke_invitation', 'set_role'],
  ...['remove_member', 'save_integration', 'remove_integration', 'set_default_integration'],
  ...['set_setting', 'received_secrets', 'set_github_role', 'unlink_github', 'github_caller'],
  ...['set_organization_model', 'set_web_model', 'confirm_member'],
];
// ── The cases: people, organizations, members and invitations ────────────────

/** The lastOrgId of who opened org: none on the web, where the gateway only says who did (0012). */
const openedLast = (side, org) => (side.web ? null : org.id);

const CASES = [];
/** One case: Given/when/then, and what it does on a side; web: also through the web gateway. */
const given = (scenario, run, { web = false } = {}) => CASES.push({ scenario, run, web });

given(
  'a person’s first sign-in, when they sync, create, open and sync again, then the answers have exactly the contract’s keys and types',
  async side => {
    const alice = await side.as(ALICE_GITHUB);
    assert.deepEqual(await alice.ask('sync_me'), {
      person: { githubId: 1000001, login: 'alice-acme', name: 'Alice' },
      organizations: [],
      paused: [],
      canCreate: true,
      lastOrgId: null,
      minimumClient: null,
      retrySoon: false,
    });
    const acme = await create(alice, '  Acme ');
    assert.match(acme.id, /^org_[0-9a-f]{32}$/);
    assert.match(acme.createdAt, TIME);
    assert.match(acme.addedAt, TIME);
    assert.deepEqual(
      { ...acme, id: '', createdAt: '', addedAt: '' },
      {
        ...{ id: '', slug: 'acme', name: 'Acme', role: 'administrator', accepted: true },
        ...{ opened: false, suspended: false, addedBy: null, addedAt: '', createdAt: '' },
        ...{ via: 'creator', lasting: true },
      },
    );
    assert.equal((await alice.ask('open_organization', { p_org: acme.id })).opened, true);
    const octocat = await join(side, alice, acme, OCTOCAT, 'viewer', { accept: false });
    await create(alice, 'beta');
    const own = await alice.ask('sync_me');
    assert.equal(own.lastOrgId, acme.id);
    assert.deepEqual(
      own.organizations.map(entry => entry.name),
      ['Acme', 'beta'],
    );
    const [entry] = (await octocat.ask('sync_me')).organizations;
    assert.deepEqual(entry.addedBy, { githubId: 1000001, login: 'alice-acme' });
    assert.deepEqual([entry.role, entry.accepted, entry.opened], ['viewer', false, false]);
    // A login is kept in lower case, and a name with an at sign not at all.
    const dave = await side.as(DAVE);
    assert.deepEqual((await dave.ask('sync_me')).person, {
      githubId: 1000004,
      login: 'dave-acme',
      name: null,
    });
  },
);

given(
  'a user with two identities, when each function is called, then none knows a GitHub person, and a token the project does not know is 401',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const twice = side.actor(BOB_GITHUB, await side.signInTwice(BOB_GITHUB));
    const calls = { ...EVERY_CALL, stale_objects: {} };
    for (const [name, args] of Object.entries(calls))
      refused(await twice.rpc(name, { p_org: acme.id, ...args }), 'not_signed_in');
    refused(await twice.rpc('sync_me'), 'not_signed_in');
    refused(
      await twice.rpc('create_organization', { p_name: 'Beta', p_request: crypto.randomUUID() }),
      'not_signed_in',
    );
    deniedByStorage(await twice.upload(fileName(acme, report('r-1'))));
    const forged = side.actor(alice.person, 'forged');
    const answer = await forged.rpc('sync_me', {}, { note: false });
    refused(answer, 'PGRST301', 401);
  },
);

given(
  'an organization that never was, one of others, one the person was removed from and a deleted one, when each function names it, then all answer the same not_member',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    await side.settings({ orgs_per_creator_per_day: 10 });
    const others = await create(alice, 'Beta');
    const deleted = await create(alice, 'Gone');
    await join(side, alice, deleted, OCTOCAT, 'administrator');
    await alice.ask('delete_organization', { p_org: deleted.id });
    await removeMember(alice, acme, OCTOCAT);
    const said = new Set();
    for (const org of [NO_ORG, others.id, acme.id, deleted.id])
      for (const [name, args] of Object.entries(EVERY_CALL)) {
        const answer = await octocat.rpc(name, { p_org: org, ...args });
        refused(answer, 'not_member');
        said.add(JSON.stringify(answer));
      }
    assert.equal(said.size, 1);
    for (const org of [NO_ORG, others.id, acme.id, deleted.id])
      assert.deepEqual(await octocat.ask('stale_objects', { p_org: org }), []);
    assert.deepEqual((await octocat.ask('sync_me')).organizations, []);
  },
);

given(
  'an addition that is not accepted yet, when the functions are called, then only accept, decline and leave are open to it',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB, 'administrator', { accept: false });
    for (const [name, args] of Object.entries(EVERY_CALL))
      if (!['accept_organization', 'decline_organization', 'leave_organization'].includes(name))
        refused(await bob.rpc(name, { p_org: acme.id, ...args }), 'not_accepted');
    await bob.ask('leave_organization', { p_org: acme.id });
    refused(await bob.rpc('accept_organization', { p_org: acme.id }), 'not_member');
  },
);

given(
  'an analyst and a viewer, when they call what administrators do, then it is forbidden, and the members list has no invitations for them',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const carol = await join(side, alice, acme, CAROL_GITHUB, 'viewer');
    for (const actor of [octocat, carol]) {
      for (const name of ADMINISTRATORS_ONLY)
        refused(await actor.rpc(name, { p_org: acme.id, ...EVERY_CALL[name] }), 'forbidden');
      const list = await actor.ask('members', { p_org: acme.id });
      assert.deepEqual(Object.keys(list), ['members']);
      assert.equal(list.members.length, 3);
    }
    refused(await carol.publish(acme, report('r-1'), { files: {} }), 'forbidden');
  },
);

given(
  'names and requests of every kind, when organizations are created, then the bad ones are invalid, a repeated request answers the same one, and slugs are the project’s',
  async side => {
    await side.settings({ orgs_per_creator: 100, orgs_per_creator_per_day: 100 });
    const alice = await side.as(ALICE_GITHUB);
    const bob = await side.as(BOB_GITHUB);
    const asks = (actor, p_name, p_request = crypto.randomUUID()) =>
      actor.rpc('create_organization', { p_name, p_request });
    for (const name of [
      '',
      '   ',
      null,
      'a'.repeat(81),
      'a\nb',
      '\tAcme',
      'a\u200bb',
      '\u202eAcme',
    ])
      refused(await asks(alice, name), 'invalid');
    refused(await asks(alice, 'Acme', null), 'invalid');
    const request = crypto.randomUUID();
    const first = await asks(alice, 'Acme', request);
    assert.deepEqual(await asks(alice, 'Another name', request.toUpperCase()), first);
    assert.notEqual((await asks(bob, 'Acme', request)).body.id, first.body.id);
    const slugs = [];
    for (const name of [
      ...['Acme', 'Admin', 'Crème Brûlée & Co.', '日本', 'X', '--', 'İstanbul Straße', 'ﬁne'],
      ...['a'.repeat(80), 'a'.repeat(79), '\u{1f600}'.repeat(80), 'www', 'Ångström №5', 'Łódź'],
    ])
      slugs.push((await asks(alice, name)).body.slug);
    assert.deepEqual(slugs.slice(0, 7), [
      ...['acme-3', 'admin-2', 'creme-brulee-co', 'org', 'org-x', 'org-2', slugs[6]],
    ]);
    // Who left an organization is not told about it by their old request.
    await join(side, alice, first.body, OCTOCAT, 'administrator');
    await alice.ask('leave_organization', { p_org: first.body.id });
    refused(await asks(alice, 'Acme', request), 'not_member');
  },
);

given(
  'each limit on creating, when it is reached, then create refuses with limit and canCreate is false for the person’s own limits',
  async side => {
    const alice = await side.as(ALICE_GITHUB);
    await alice.ask('sync_me');
    const asks = () =>
      alice.rpc('create_organization', { p_name: 'Acme', p_request: crypto.randomUUID() });
    const canCreate = async () => (await alice.ask('sync_me')).canCreate;
    const acme = await asks();
    assert.equal(acme.status, 200);
    for (const [limits, itself] of [
      [{ organizations_enabled: false }, false],
      [{ organizations_enabled: true, orgs_per_creator: 1 }, false],
      [{ orgs_per_creator: 10, orgs_per_creator_per_day: 1 }, false],
      [{ orgs_per_creator_per_day: 3, daily_new_orgs: 1 }, true],
    ]) {
      await side.settings(limits);
      refused(await asks(), 'limit');
      assert.equal(await canCreate(), itself, JSON.stringify(limits));
    }
    // One deleted counts for the day, and for the person's number only if it ever held a report.
    await side.settings({ daily_new_orgs: 500, orgs_per_creator: 1 });
    await alice.ask('delete_organization', { p_org: acme.body.id });
    const next = await asks();
    assert.equal(next.status, 200);
    await alice.publish(next.body, report('r-1'));
    await alice.ask('delete_report', { p_org: next.body.id, p_id: 'r-1' });
    await alice.ask('delete_organization', { p_org: next.body.id });
    refused(await asks(), 'limit');
    assert.equal(await canCreate(), false);
    await side.settings({ orgs_per_creator: 2 });
    assert.equal((await asks()).status, 200);
  },
);

given(
  'the day’s budget of new people is spent, when people who are not recorded yet sync, create or accept, then each is refused with limit and nothing is kept',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB, 'analyst', { accept: false });
    await side.settings({ daily_new_people: 2 });
    const before = await side.snapshot();
    refused(await bob.rpc('sync_me'), 'limit');
    refused(await bob.rpc('accept_organization', { p_org: acme.id }), 'limit');
    refused(
      await bob.rpc('create_organization', { p_name: 'Beta', p_request: crypto.randomUUID() }),
      'limit',
    );
    assert.deepEqual(await side.snapshot(), before);
    assert.equal((await alice.rpc('sync_me')).status, 200);
    await side.settings({ daily_new_people: 3 });
    assert.equal((await bob.ask('accept_organization', { p_org: acme.id })).accepted, true);
  },
);

given(
  'additions, when they are accepted, declined, opened or left, then each step holds, a repeated one changes nothing it should not, and the last administrator stays',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const events = (await side.events()).length;
    await octocat.ask('accept_organization', place);
    assert.equal((await side.events()).length, events);
    refused(await octocat.rpc('decline_organization', place), 'conflict');
    const bob = await join(side, alice, acme, BOB_GITHUB, 'viewer', { accept: false });
    assert.equal((await bob.rpc('decline_organization', place)).status, 204);
    refused(await bob.rpc('decline_organization', place), 'not_member');
    refused(await alice.rpc('leave_organization', place), 'last_admin');
    // An administrator who has not accepted is no other administrator.
    await join(side, alice, acme, CAROL_GITHUB, 'administrator', { accept: false });
    refused(await alice.rpc('leave_organization', place), 'last_admin');
    await octocat.ask('open_organization', place);
    await octocat.ask('open_organization', place);
    assert.equal((await octocat.ask('sync_me')).lastOrgId, openedLast(side, acme));
    assert.equal((await octocat.rpc('leave_organization', place)).status, 204);
    const after = await octocat.ask('sync_me');
    assert.deepEqual([after.organizations, after.lastOrgId], [[], null]);
  },
  { web: true },
);

given(
  'an administrator who added people is demoted, when those people look, then what they had not accepted is gone, and an addition whose maker is no administrator is refused',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB, 'administrator');
    const carol = await join(side, bob, acme, CAROL_GITHUB, 'analyst', { accept: false });
    // Not by set_role, which would have ended the addition.
    await side.quietly(acme, BOB_GITHUB, 'analyst');
    refused(await carol.rpc('accept_organization', { p_org: acme.id }), 'forbidden');
    await side.quietly(acme, BOB_GITHUB, 'administrator');
    await bob.ask('invite', { p_org: acme.id, p_login: 'dave-acme', p_role: 'viewer' });
    await alice.ask('set_role', { p_org: acme.id, p_github_id: 1000002, p_role: 'analyst' });
    refused(await carol.rpc('accept_organization', { p_org: acme.id }), 'not_member');
    const dave = await side.as(DAVE);
    assert.deepEqual((await dave.ask('sync_me')).organizations, []);
    assert.deepEqual((await alice.ask('members', { p_org: acme.id })).invitations, []);
  },
);

given(
  'members of every kind, when an administrator and an analyst list them, then an addition that is not accepted shows what was typed and no account',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    await join(side, alice, acme, CAROL_GITHUB, 'viewer', { accept: false });
    await alice.ask('invite', { p_org: acme.id, p_login: 'BOB-acme', p_role: 'analyst' });
    await alice.ask('invite', { p_org: acme.id, p_login: 'mona-cat_octo', p_role: 'viewer' });
    const bob = await side.as(BOB_GITHUB);
    assert.equal((await bob.ask('sync_me')).organizations[0].accepted, false);
    const list = await alice.ask('members', { p_org: acme.id });
    assert.deepEqual(
      list.members.map(member => [member.githubId, member.login, member.name, member.via]),
      [
        [1000001, 'alice-acme', 'Alice', 'creator'],
        [583231, 'octocat', 'The Octocat', 'github_account'],
        [null, 'carol-beta', null, 'github_account'],
        [null, 'bob-acme', null, 'github_login'],
      ],
    );
    const [, , , bound] = list.members;
    assert.match(bound.invitation, /^[0-9a-f-]{36}$/);
    assert.equal(bound.invitedAs, 'bob-acme');
    assert.deepEqual(
      list.invitations.map(open => Object.keys(open).sort()),
      [['createdAt', 'expiresAt', 'id', 'invitedBy', 'login', 'role']],
    );
    const [open] = list.invitations;
    assert.equal(Date.parse(open.expiresAt) - Date.parse(open.createdAt), 7 * 86_400_000);
    const seen = (await octocat.ask('members', { p_org: acme.id })).members;
    assert.equal(seen[3].invitation, null);
    // A binding is reached by its invitation only, never by the account.
    refused(
      await alice.rpc('set_role', { p_org: acme.id, p_github_id: 1000002, p_role: 'viewer' }),
      'not_found',
    );
    refused(
      await alice.rpc('remove_member', { p_org: acme.id, p_github_id: 1000002 }),
      'not_found',
    );
    const revoke = { p_org: acme.id, p_invitation: bound.invitation };
    assert.equal((await alice.rpc('revoke_invitation', revoke)).status, 204);
    refused(await alice.rpc('revoke_invitation', revoke), 'not_found');
    assert.deepEqual((await bob.ask('sync_me')).organizations, []);
  },
  { web: true },
);

given(
  'an addition by number, when its arguments are wrong, the person is there already or a limit is reached, then it is refused for that, limits first',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const valid = { p_org: acme.id, ...ORGANIZATION_CALLS.add_member };
    const add = change => alice.rpc('add_member', { ...valid, ...change });
    for (const change of [
      ...[{ p_github_id: null }, { p_github_id: 0 }, { p_github_id: -1 }, { p_login: null }],
      ...[
        { p_login: '' },
        { p_login: '-bob' },
        { p_login: 'bob acme' },
        { p_login: 'b'.repeat(40) },
      ],
      ...[{ p_role: null }, { p_role: 'owner' }, { p_role: 'Viewer' }],
    ])
      refused(await add(change), 'invalid');
    const octocat = { p_github_id: 583231, p_login: 'octocat' };
    refused(await add(octocat), 'conflict');
    await side.settings({ members_per_org: 2 });
    refused(await add(octocat), 'limit');
    await side.settings({ members_per_org: 500, adds_per_org_per_hour: 1 });
    refused(await add(octocat), 'limit');
    refused(
      await alice.rpc('invite', { p_org: acme.id, p_login: 'bob-acme', p_role: 'viewer' }),
      'limit',
    );
    await side.settings({ adds_per_org_per_hour: 100 });
    const added = (await add({ p_github_id: '1000003', p_login: ' Carol-Beta ' })).body;
    assert.deepEqual([added.githubId, added.login, added.name], [1000003, 'carol-beta', 'Carol']);
    assert.deepEqual([added.accepted, added.invitation], [false, null]);
  },
  { web: true },
);

given(
  'an invitation by username, when the person signs in before and after it, then only the later sign-in binds it, a new one supersedes it, and an ended membership blocks older ones',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const place = { p_org: acme.id };
    const invite = (p_login, p_role) => alice.rpc('invite', { ...place, p_login, p_role });
    for (const [login, role] of [
      ...[
        ['', 'viewer'],
        [null, 'viewer'],
        ['a@b', 'viewer'],
        ['bob-acme', 'reader'],
      ],
      ['bob-acme', null],
    ])
      refused(await invite(login, role), 'invalid');
    let bob = await side.as(BOB_GITHUB);
    await bob.ask('sync_me');
    const old = (await invite('bob-acme', 'analyst')).body;
    assert.deepEqual((await bob.ask('sync_me')).organizations, []);
    await side.settings({ pending_per_org: 1 });
    refused(await invite('carol-beta', 'viewer'), 'limit');
    assert.equal((await invite('bob-acme', 'viewer')).status, 200);
    refused(await alice.rpc('revoke_invitation', { ...place, p_invitation: old.id }), 'not_found');
    bob = await side.as(BOB_GITHUB);
    const [entry] = (await bob.ask('sync_me')).organizations;
    assert.deepEqual([entry.role, entry.addedBy.login], ['viewer', 'alice-acme']);
    await bob.ask('accept_organization', place);
    await side.settings({ pending_per_org: 200 });
    // Bob is a member: this one is used up at his next sign-in, and his role stays.
    await invite('bob-acme', 'administrator');
    bob = await side.as(BOB_GITHUB);
    assert.equal((await bob.ask('sync_me')).organizations[0].role, 'viewer');
    // Removing him revokes what is open for his username.
    await invite('bob-acme', 'analyst');
    await removeMember(alice, acme, BOB_GITHUB);
    bob = await side.as(BOB_GITHUB);
    assert.deepEqual((await bob.ask('sync_me')).organizations, []);
    // Leaving does not, and what was made before he left never binds; a newer one does.
    await invite('bob-acme', 'viewer');
    bob = await side.as(BOB_GITHUB);
    await bob.ask('sync_me');
    await invite('bob-acme', 'analyst');
    await bob.ask('decline_organization', place);
    bob = await side.as(BOB_GITHUB);
    assert.deepEqual((await bob.ask('sync_me')).organizations, []);
    await invite('bob-acme', 'viewer');
    bob = await side.as(BOB_GITHUB);
    assert.equal((await bob.ask('sync_me')).organizations.length, 1);
  },
  { web: true },
);

given(
  'a username that moves to another account, when both sign in, then the invitation goes to who holds it now, and an older sign-in takes nothing back',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const bob = await side.as(BOB_GITHUB);
    await bob.ask('sync_me');
    await alice.ask('invite', { p_org: acme.id, p_login: 'bob-acme', p_role: 'viewer' });
    const heir = await side.as({ ...CAROL_GITHUB, login: 'bob-acme' });
    assert.equal((await heir.ask('sync_me')).organizations.length, 1);
    const old = await bob.ask('sync_me');
    assert.deepEqual([old.person.login, old.organizations], [null, []]);
    const renamed = await side.as({ ...BOB_GITHUB, login: 'bob-next' });
    assert.equal((await renamed.ask('sync_me')).person.login, 'bob-next');
  },
  { web: true },
);

given(
  'an organization that is full, when an invited person signs in, then nothing binds, the reason is on record, and it binds once there is room',
  async side => {
    const { alice, acme } = await acmeWith(side);
    await alice.ask('invite', { p_org: acme.id, p_login: 'bob-acme', p_role: 'viewer' });
    await side.settings({ members_per_org: 2 });
    const bob = await side.as(BOB_GITHUB);
    const answer = await bob.ask('sync_me');
    assert.deepEqual([answer.organizations, answer.retrySoon], [[], false]);
    assert.equal((await side.events()).at(-2).reason, 'organization_full');
    await side.settings({ members_per_org: 500 });
    assert.equal((await bob.ask('sync_me')).organizations.length, 1);
  },
);

given(
  'the only administrator, when their role changes or they are removed, then it is refused, and a member can be promoted, demoted and removed',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const set = (person, p_role) =>
      alice.rpc('set_role', { p_org: acme.id, p_github_id: Number(person.githubId), p_role });
    const remove = person =>
      alice.rpc('remove_member', { p_org: acme.id, p_github_id: Number(person.githubId) });
    refused(await set(ALICE_GITHUB, 'viewer'), 'last_admin');
    refused(await remove(ALICE_GITHUB), 'last_admin');
    refused(await set(OCTOCAT, 'Analyst'), 'invalid');
    refused(await set(DAVE, 'viewer'), 'not_found');
    refused(await remove(DAVE), 'not_found');
    assert.equal((await set(ALICE_GITHUB, 'administrator')).status, 204);
    assert.equal((await set(OCTOCAT, 'administrator')).status, 204);
    await octocat.ask('open_organization', { p_org: acme.id });
    assert.equal((await set(ALICE_GITHUB, 'analyst')).status, 204);
    refused(await set(OCTOCAT, 'viewer'), 'forbidden');
    await octocat.ask('set_role', { p_org: acme.id, p_github_id: 1000001, p_role: 'viewer' });
    assert.equal(
      (await octocat.rpc('remove_member', { p_org: acme.id, p_github_id: 1000001 })).status,
      204,
    );
    refused(await alice.rpc('members', { p_org: acme.id }), 'not_member');
    assert.equal((await octocat.ask('members', { p_org: acme.id })).members.length, 1);
  },
  { web: true },
);

given(
  'another transaction holds the organization, when members change it, publish or delete there, then each ends as busy, and a sign-in goes on and says to try again soon',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const kept = report('r-1');
    assert.equal((await octocat.publish(acme, kept)).body.status, 'published');
    await alice.ask('invite', { ...place, p_login: 'bob-acme', p_role: 'viewer' });
    const bob = await side.as(BOB_GITHUB);
    const before = await side.counts();
    const held = await side.busy(acme);
    const silent = { note: false };
    const answers = await Promise.all([
      alice.rpc('invite', { ...place, p_login: 'dave-acme', p_role: 'viewer' }, silent),
      octocat.rpc('open_organization', place, silent),
      octocat.rpc('leave_organization', place, silent),
      octocat.rpc('delete_report', { ...place, p_id: 'r-1' }, silent),
      octocat.rpc('publish_report', publishArguments(acme, report('r-2'), { md: MD }), silent),
    ]);
    for (const answer of answers) refused(side.note('busy', answer), '55P03', 500);
    // Reads, and a stranger's refusal, do not wait.
    assert.equal((await octocat.ask('list_reports', place)).total, 1);
    refused(await bob.rpc('accept_organization', place), 'not_member');
    assert.deepEqual(await side.counts(), before);
    const deferred = await bob.ask('sync_me');
    assert.deepEqual([deferred.organizations, deferred.retrySoon], [[], true]);
    await held.end();
    const later = await bob.ask('sync_me');
    assert.deepEqual([later.organizations.length, later.retrySoon], [1, false]);
  },
);

given(
  'arguments that are missing, too many, misspelt or of another type, when a function is called, then PostgREST answers before the function runs',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const place = { p_org: acme.id };
    const before = await side.snapshot();
    for (const [name, args] of [
      ['open_organization', {}],
      ['open_organization', { ...place, p_extra: 1 }],
      ['open_organization', { p_organization: acme.id }],
      ['sync_me', place],
      ['add_member', place],
      ['get_report', place],
      ['list_reports', { ...place, q: 'x' }],
      ['publish_report', { ...place, p_report: {} }],
      ['no_such_function', place],
    ])
      refused(await alice.rpc(name, args), 'PGRST202', 404);
    const add = { ...place, ...ORGANIZATION_CALLS.add_member };
    refused(await alice.rpc('add_member', { ...add, p_github_id: 'octocat' }), '22P02', 400);
    refused(await alice.rpc('add_member', { ...add, p_github_id: 1.5 }), '22P02', 400);
    refused(
      await alice.rpc('add_member', { ...add, p_github_id: '9223372036854775808' }),
      '22003',
      400,
    );
    refused(
      await alice.rpc('create_organization', { p_name: 'Beta', p_request: 'again' }),
      '22P02',
      400,
    );
    refused(await alice.rpc('open_organization', { p_org: null }), 'not_member');
    assert.deepEqual(await side.snapshot(), before);
  },
);

// ── The cases: signing in ────────────────────────────────────────────────────

given(
  'a browser that comes back from GitHub, when its code is exchanged, then a session with the one github identity is answered once, and a wrong, used or old code is refused',
  async side => {
    const verifier = crypto.randomBytes(32).toString('base64url');
    const authorize = async () => {
      const url = new URL(`${side.config.url}/auth/v1/authorize`);
      url.search = new URLSearchParams({
        provider: 'github',
        redirect_to: 'http://127.0.0.1:41234/auth/callback',
        code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
        code_challenge_method: 's256',
      });
      const { status, location } = await side.authorize(url.href, { user: ALICE_GITHUB });
      assert.equal(status, 302);
      return new URL(location).searchParams.get('code');
    };
    const exchange = async (auth_code, code_verifier = verifier) => {
      const answer = await side.fetchImpl(`${side.config.url}/auth/v1/token?grant_type=pkce`, {
        method: 'POST',
        headers: { apikey: side.config.key, 'Content-Type': 'application/json' },
        body: JSON.stringify({ auth_code, code_verifier }),
      });
      const body = await answer.json();
      return { status: answer.status, code: body.error_code ?? body.code, body };
    };
    const refusedWith = (answer, status, code) =>
      assert.deepEqual([answer.status, answer.code], [status, code], JSON.stringify(answer));
    const code = await authorize();
    refusedWith(await exchange(code, 'x'.repeat(43)), 400, 'bad_code_verifier');
    const { status, body } = await exchange(code);
    assert.equal(status, 200);
    assert.equal(body.user.id, ALICE_GITHUB.userId);
    assert.equal(body.user.app_metadata.provider, 'github');
    const [identity, ...others] = body.user.identities;
    assert.deepEqual(others, []);
    assert.deepEqual(
      [
        identity.provider,
        identity.id,
        identity.identity_data.sub,
        identity.identity_data.user_name,
      ],
      ['github', '1000001', '1000001', 'alice-acme'],
    );
    refusedWith(await exchange(code), 404, 'flow_state_not_found');
    const old = await authorize();
    side.advance(300_001);
    refusedWith(await exchange(old), 422, 'flow_state_expired');
    const alice = side.actor(ALICE_GITHUB, body.access_token);
    assert.equal((await alice.ask('sync_me')).person.githubId, 1000001);
  },
);

// ── The cases: reports ───────────────────────────────────────────────────────

given(
  'a report, when it is published, published again, changed and changed back, then each answer names the version, history stays, and an earlier version must say exactly what it said',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const files = { md: MD, pdf: PDF, docx: DOCX };
    const first = report('r-1');
    const second = { ...first, version: newVersion(), title: 'Changed' };
    const said = (version, previous) => ({
      ...{ status: 'published', id: 'r-1', version, previous_version: previous },
    });
    assert.deepEqual(
      (await octocat.publish(acme, first, { files })).body,
      said(first.version, null),
    );
    const { events, versions } = await side.counts();
    // The published files are there: only the call is sent again.
    const again = await octocat.rpc('publish_report', publishArguments(acme, first, files));
    assert.deepEqual(again.body, { status: 'unchanged', id: 'r-1', version: first.version });
    assert.equal((await side.counts()).events, events);
    assert.deepEqual(
      (await octocat.publish(acme, second)).body,
      said(second.version, first.version),
    );
    const back = (change = args => args) =>
      octocat.rpc('publish_report', change(publishArguments(acme, first, files)));
    for (const change of [
      args => ({ ...args, p_report: { ...args.p_report, title: 'Other' } }),
      args => ({ ...args, p_findings: args.p_findings.slice(1) }),
      args => ({
        ...args,
        p_report: {
          ...args.p_report,
          artifacts: {
            ...args.p_report.artifacts,
            md: { sha256: '1'.repeat(64), size: MD.length },
          },
        },
      }),
    ])
      refused(await back(change), 'library_invalid_report');
    const elsewhere = args => ({
      ...args,
      p_report: { ...args.p_report, origin: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd' },
    });
    assert.deepEqual((await back(elsewhere)).body, said(first.version, second.version));
    assert.equal((await side.counts()).versions, versions + 1);
    const held = await alice.ask('get_report', { p_org: acme.id, p_id: 'r-1' });
    assert.deepEqual([held.report.version, held.report.title], [first.version, first.title]);
    assert.equal(held.report.origin, HERE);
  },
);

given(
  'the same report id in two organizations, when one of them is published to, changed or deleted, then the other keeps its own, and neither lists the other’s',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const beta = await create(alice, 'Beta');
    const carol = await join(side, alice, beta, CAROL_GITHUB, 'viewer');
    await join(side, alice, beta, OCTOCAT);
    const inAcme = report('r-1', { title: 'For Acme' });
    const listed = async (actor, org) =>
      (await actor.ask('list_reports', { p_org: org.id })).items.map(item => item.title);
    await octocat.publish(acme, inAcme);
    assert.deepEqual(await listed(carol, beta), []);
    assert.equal(await carol.ask('get_report', { p_org: beta.id, p_id: 'r-1' }), null);
    assert.equal((await carol.download(fileName(acme, inAcme))).code, 'NoSuchKey');
    refused(await carol.rpc('get_report', { p_org: acme.id, p_id: 'r-1' }), 'not_member');
    // The files of one organization are no files of the other.
    refused(
      await octocat.rpc('publish_report', publishArguments(beta, inAcme, { md: MD })),
      'library_artifact_missing',
    );
    await alice.publish(beta, report('r-1', { title: 'For Beta' }));
    await octocat.ask('delete_report', { p_org: acme.id, p_id: 'r-1' });
    assert.deepEqual(await listed(octocat, acme), []);
    assert.deepEqual(await listed(octocat, beta), ['For Beta']);
  },
);

given(
  'a report that is not there, when it is asked for, then the function’s null is an answer the client reads as null on both sides',
  async side => {
    const { acme, octocat } = await acmeWith(side);
    const args = { p_org: acme.id, p_id: 'nobodys' };
    const raw = await side.fetchImpl(`${side.config.url}/rest/v1/rpc/threatlint_get_report`, {
      method: 'POST',
      headers: {
        apikey: side.config.key,
        Authorization: `Bearer ${octocat.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(args),
    });
    assert.equal(raw.status, 200);
    side.unlike(
      'the stub sends no body for a function that answers null; PostgREST sends the JSON null',
      { memory: '', postgres: 'null' },
      await raw.text(),
    );
    const client = createSupabaseClient({ ...side.config, fetchImpl: side.fetchImpl });
    assert.equal(await client.rpc('threatlint_get_report', args, { token: octocat.token }), null);
  },
);

given(
  'reports that are malformed in one place each, when they are published, then each is library_invalid_report in the project’s words and nothing is kept',
  async side => {
    const { acme, octocat } = await acmeWith(side);
    const good = report('r-1');
    await octocat.upload(fileName(acme, good));
    const before = await side.snapshot();
    const args = publishArguments(acme, good, { md: MD });
    const send = (p_report, p_findings = args.p_findings) =>
      octocat.rpc('publish_report', { ...args, p_report, p_findings });
    const { artifacts } = args.p_report;
    for (const change of [
      ...[{ id: null }, { id: '../x' }, { id: 7 }, { version: 'v1' }, { version: 'A'.repeat(24) }],
      ...[{ origin: null }, { origin: 'here' }, { formats: [] }, { formats: { md: false } }],
      ...[{ formats: { md: true, exe: true } }, { formats: { md: 'yes' } }, { agent_id: 'A b' }],
      ...[{ title: '' }, { title: 5 }, { title: 'x'.repeat(501) }, { summary: 'x'.repeat(8001) }],
      ...[{ source_kind: 'other-kind' }, { created_at: 'now' }, { created_at: -1 }],
      ...[{ created_at: 1.5 }, { created_at: 99_999_999_999_999 }, { quality: [] }, { upload: 1 }],
      ...[
        { artifacts: null },
        { artifacts: {} },
        { artifacts: { ...artifacts, pdf: artifacts.md } },
      ],
      { artifacts: { md: { ...artifacts.md, sha256: 'ABC' } } },
      { artifacts: { md: { ...artifacts.md, size: -1 } } },
      { artifacts: { md: { ...artifacts.md, size: 32 * 1024 ** 2 + 1 } } },
      { artifacts: { md: { ...artifacts.md, name: 'x' } } },
    ])
      refused(await send({ ...args.p_report, ...change }), 'library_invalid_report');
    const [finding] = args.p_findings;
    for (const change of [
      ...[{ id: '' }, { id: 'x'.repeat(65) }, { severity: 'SEVERE' }, { confidence: 'SURE' }],
      ...[{ unverified: 'yes' }, { located: 1 }, { evidence: 'here' }, { title: {} }],
      { evidence: ['x'.repeat(140_000)] },
      { evidence: JSON.parse('['.repeat(21) + ']'.repeat(21)) },
    ])
      refused(await send(args.p_report, [{ ...finding, ...change }]), 'library_invalid_report');
    refused(await send('text'), 'library_invalid_report');
    refused(await send(args.p_report, {}), 'library_invalid_report');
    refused(await send(args.p_report, [null]), 'library_invalid_report');
    refused(await send(args.p_report, Array(5001).fill({})), 'library_invalid_report');
    refused(
      await send({ ...args.p_report, artifacts: { md: { ...artifacts.md, size: 5 } } }),
      'library_artifact_missing',
    );
    refused(await send({ ...args.p_report, version: newVersion() }), 'library_artifact_missing');
    assert.deepEqual(await side.snapshot(), before);
  },
);

given(
  'a report of the octocat, when others publish to its id or delete it, then its id stays theirs, a viewer may not delete, an analyst may, and a deleted one never returns',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB);
    const carol = await join(side, alice, acme, CAROL_GITHUB, 'viewer');
    const [one, two, three] = ['r-1', 'r-2', 'r-3'].map(id => report(id));
    for (const each of [one, two, three]) await octocat.publish(acme, each);
    const place = { p_org: acme.id };
    const remove = (actor, p_id) => actor.rpc('delete_report', { ...place, p_id });
    assert.equal(await bob.ask('id_taken', { ...place, p_id: 'r-1' }), true);
    assert.equal(await octocat.ask('id_taken', { ...place, p_id: 'r-1' }), false);
    assert.equal(await bob.ask('id_taken', { ...place, p_id: 'nobodys' }), false);
    refused(
      await bob.rpc('publish_report', publishArguments(acme, report('r-1'), { md: MD })),
      'library_owner_conflict',
    );
    for (const id of ['r-1', 'nobodys', '../x']) refused(await remove(carol, id), 'forbidden');
    assert.deepEqual((await remove(octocat, 'r-1')).body, {
      ...{ id: 'r-1', version: one.version, formats: { md: true, pdf: false, docx: false } },
    });
    assert.equal((await remove(bob, 'r-2')).body.id, 'r-2');
    for (const id of ['r-1', 'nobodys']) assert.equal((await remove(alice, id)).body, null);
    // The file is still there, and is no way back.
    assert.deepEqual(
      (await octocat.rpc('publish_report', publishArguments(acme, one, { md: MD }))).body,
      { status: 'deleted', id: 'r-1' },
    );
    assert.equal(await bob.ask('id_taken', { ...place, p_id: 'r-1' }), true);
    assert.equal(await alice.ask('get_report', { ...place, p_id: 'r-1' }), null);
    // The reports are the organization's: an owner who was removed has no more say than anyone.
    await bob.publish(acme, report('r-4'));
    assert.deepEqual(await octocat.ask('my_versions', place), {
      ...{ 'r-1': 'deleted', 'r-2': 'deleted', 'r-3': three.version },
    });
    await removeMember(alice, acme, OCTOCAT);
    for (const [name, args] of Object.entries(LIBRARY_CALLS))
      refused(
        await octocat.rpc(name, { ...place, ...args, ...(args.p_id ? { p_id: 'r-3' } : {}) }),
        'not_member',
      );
    assert.equal((await alice.ask('list_reports', place)).total, 2);
    // Nor when they are added again, until they accept; a viewer deletes not even their own.
    await join(side, alice, acme, OCTOCAT, 'viewer', { accept: false });
    refused(await remove(octocat, 'r-3'), 'not_accepted');
    refused(await octocat.rpc('my_versions', place), 'not_accepted');
    await octocat.ask('accept_organization', place);
    refused(await remove(octocat, 'r-3'), 'forbidden');
    assert.equal((await octocat.ask('my_versions', place))['r-3'], three.version);
  },
);

given(
  'reports of two people, when a viewer lists, filters, counts and opens them, then every answer has the contract’s keys and only the live versions',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const carol = await join(side, alice, acme, CAROL_GITHUB, 'viewer');
    const place = { p_org: acme.id };
    const { findings } = report('x');
    const old = report('r-1', { title: 'Old words' });
    await octocat.publish(acme, old, { files: { md: MD, pdf: PDF, docx: DOCX } });
    await octocat.publish(
      acme,
      { ...old, version: newVersion(), title: 'Checkout 100%_done' },
      { files: { md: MD, pdf: PDF } },
    );
    await alice.publish(
      acme,
      report('r-2', {
        ...{ title: 'Älter', sourceKind: 'scan-import', agentId: 'appsec-threat-modeler' },
        ...{ createdAt: 1_800_000_000_000 - 200_000_000_000, sourceLabel: 'SARIF' },
        findings: [
          { ...findings[0], id: 'F-10', severity: 'CRITICAL', disposition: 'FALSE POSITIVE' },
          { ...findings[0], id: 'F-9', severity: 'CRITICAL', location: 'src/a.js:3' },
          { ...findings[0], id: 'F-9b', severity: '', confidence: '', rule: '' },
        ],
      }),
    );
    await alice.publish(acme, report('r-3', { title: 'Gone' }));
    await alice.ask('delete_report', { ...place, p_id: 'r-3' });
    const list = p => carol.ask('list_reports', { ...place, ...(p ? { p } : {}) });
    const all = await list();
    assert.equal(all.total, 2);
    assert.equal(all.items.length, 2);
    for (const [p, ids] of [
      ...[
        [{ q: '100%_D' }, ['r-1']],
        [{ q: 'old words' }, []],
        [{ q: 'äLTER' }, ['r-2']],
      ],
      ...[
        [{ source: 'scan-import' }, ['r-2']],
        [{ agent: 'appsec-threat-modeler' }, ['r-2']],
      ],
      ...[
        [{ agents: ['nobody'] }, []],
        [{ mine: true }, []],
        [{ limit: 0 }, null],
      ],
      ...[
        [{ limit: 1, offset: 1 }, null],
        [{ offset: 50 }, []],
        [{ limit: 1000 }, null],
      ],
    ]) {
      const answer = await list(p);
      if (ids)
        assert.deepEqual(
          answer.items.map(item => item.id),
          ids,
          JSON.stringify(p),
        );
    }
    assert.equal(
      (await octocat.ask('list_reports', { ...place, p: { mine: true } })).items[0].id,
      'r-1',
    );
    const found = p => carol.ask('list_findings', { ...place, ...(p ? { p } : {}) });
    assert.deepEqual(
      (await found()).items.map(item => item.finding_id),
      ['F-9', 'F-10', 'AR-001', 'AR-002', 'F-9b'],
    );
    for (const p of [
      ...[{ severity: 'CRITICAL' }, { severity: 'UNSPECIFIED' }, { disposition: 'NONE' }],
      ...[{ disposition: 'UNVERIFIED' }, { disposition: 'FALSE POSITIVE' }, { q: 'SRC/A.js' }],
      ...[{ source: 'agent-review' }, { report: 'r-2', limit: 2 }, { report: 'r-3' }],
      ...[{ mine: true }, { q: 'ar-00' }, { q: '%' }, { offset: 3, limit: 1 }],
    ])
      await found(p);
    const facets = await carol.ask('facets', place);
    assert.deepEqual(Object.keys(facets).sort(), ['findings', 'reports']);
    await octocat.ask('facets', place);
    const opened = await carol.ask('get_report', { ...place, p_id: 'r-1' });
    assert.equal(opened.report.owner_github_id, 583231);
    assert.equal(opened.report.owner_name, 'The Octocat');
    assert.deepEqual(opened.report.formats, { md: true, pdf: true, docx: false });
    assert.equal(opened.findings.length, 2);
    await carol.ask('get_report', { ...place, p_id: 'r-2' });
    assert.equal(await carol.ask('get_report', { ...place, p_id: 'r-3' }), null);
    assert.deepEqual(await carol.ask('my_versions', place), {});
  },
);

given(
  'a finding that other reports have again, when they are published, changed, put back and deleted, then found_count is the number of live reports that have it, and metric_facts tells it by one key',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const at = (id, location, fields = {}) => ({
      ...report('x').findings[0],
      ...{ id, location, evidence: [], rule: 'js.xss', ...fields },
    });
    const counts = async () =>
      Object.fromEntries(
        (await alice.ask('list_findings', place)).items.map(row => [
          row.finding_id,
          row.found_count,
        ]),
      );
    const first = report('r-1', {
      findings: [at('A-1', 'src/a.js:10'), at('A-2', 'src/a.js:20'), at('A-3', 'src/b.js:1')],
    });
    await octocat.publish(acme, first);
    assert.deepEqual(await counts(), { 'A-1': 1, 'A-2': 1, 'A-3': 1 });
    const again = report('r-2', {
      findings: [
        at('B-1', 'src/a.js:12-14:3'),
        at('B-2', 'https://shop.example.test:8443', { rule: '', title: 'Weak TLS' }),
      ],
    });
    await alice.publish(acme, again);
    const both = { 'A-1': 2, 'A-2': 1, 'A-3': 1, 'B-1': 2, 'B-2': 1 };
    assert.deepEqual(await counts(), both);
    const changed = { ...again, version: newVersion(), findings: [at('B-3', 'src/b.js:9')] };
    await alice.publish(acme, changed);
    assert.deepEqual(await counts(), { 'A-1': 1, 'A-2': 1, 'A-3': 2, 'B-3': 2 });
    const facts = await alice.ask('metric_facts', {
      ...place,
      p_reports: [first, changed].map(({ id, version }) => ({ id, version })),
    });
    const keys = facts.reports.map(row => row.findings.map(each => each.finding_key));
    assert.deepEqual(
      keys,
      [first, changed].map(each => model.knownFindingKeys(model.normalizePublishedReport(each))),
    );
    assert.equal(keys[1][0], keys[0][2]);
    // Put back to a version published before.
    await alice.publish(acme, again);
    assert.deepEqual(await counts(), both);
    await alice.ask('delete_report', { ...place, p_id: 'r-1' });
    assert.deepEqual(await counts(), { 'B-1': 1, 'B-2': 1 });
  },
);

given(
  'each quota at its edge, when a report is published, then the refusal names the quota, nothing is kept, and the same report is accepted once there is room',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    await octocat.publish(acme, report('r-1'));
    const next = report('r-2');
    await octocat.upload(fileName(acme, next));
    const send = () => octocat.rpc('publish_report', publishArguments(acme, next, { md: MD }));
    const before = await side.counts();
    for (const [change, quota] of [
      // A publish of this report takes some 60 KB of a day, and a person has a quarter of it.
      [() => side.settings({ daily_upload_bytes: 400_000 }), 'ownerDay'],
      [() => side.quotas(acme, { bytes: 500 }), 'scopeBytes'],
    ]) {
      await change();
      refused(await send(), `library_quota_exceeded:${quota}`);
      await side.settings({ daily_upload_bytes: 21_474_836_480 });
      await side.quotas(acme, {});
    }
    assert.deepEqual(await side.counts(), before);
    // A full organization still takes a smaller version of what is there, and another one's room is its own.
    // Not one of the same size: a sealed text holds the time, and is a byte longer in some seconds.
    await side.quotas(acme, { bytes: 500 });
    const smaller = report('r-1', { summary: '' });
    assert.equal((await octocat.publish(acme, smaller)).body.status, 'published');
    const beta = await create(alice, 'Beta');
    await join(side, alice, beta, OCTOCAT);
    assert.equal((await octocat.publish(beta, next)).body.status, 'published');
    await side.quotas(acme, {});
    assert.equal((await send()).body.status, 'published');
  },
);

given(
  'an organization that changes, when its members ask for its state, then it says their role, its name, whether it is suspended, the oldest version that may open it, and for its library and its members a number that grows with each change',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const bob = await join(side, alice, acme, BOB_GITHUB, 'viewer', { accept: false });
    refused(await bob.rpc('organization_state', place), 'not_accepted');
    await bob.ask('accept_organization', place);
    const first = {
      ...{ role: 'viewer', suspended: false, name: 'Acme', minimumClient: null },
      changes: { library: 0, decisions: 0, trackers: 0, settings: 0, team: 0, work: 0 },
    };
    const { changes, ...others } = await bob.ask('organization_state', place);
    first.changes.members = changes.members;
    assert.deepEqual({ ...others, changes }, first);
    const beta = await create(alice, 'Beta');
    const one = report('r-1');
    const library = async org =>
      (await alice.ask('organization_state', { p_org: org.id })).changes.library;
    for (const [act, number] of [
      [() => octocat.publish(acme, one), 1],
      [() => octocat.rpc('publish_report', publishArguments(acme, one, { md: MD })), 1],
      [() => octocat.publish(acme, report('r-1')), 2],
      [() => octocat.publish(acme, report('r-2'), { files: {} }), 2],
      [() => alice.rpc('delete_report', { ...place, p_id: 'r-1' }), 3],
      [() => alice.rpc('delete_report', { ...place, p_id: 'r-1' }), 3],
    ]) {
      await act();
      assert.equal(await library(acme), number);
    }
    assert.equal(await library(beta), 0);
    await side.suspend(acme);
    await side.settings({ minimum_client: '1.4.0' });
    assert.deepEqual(await bob.ask('organization_state', place), {
      ...{ ...first, suspended: true, minimumClient: '1.4.0' },
      changes: { ...first.changes, library: 3 },
    });
    const synced = await bob.ask('sync_me');
    assert.equal(synced.minimumClient, '1.4.0');
    assert.equal(synced.organizations[0].suspended, true);
  },
);

given(
  'an organization, when the list of its members and invitations changes in any way, then its number of members grows, and by nothing else',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const carol = await side.as(CAROL_GITHUB);
    let bob;
    const signIn = async () => {
      bob = await side.as(BOB_GITHUB);
      await bob.ask('sync_me');
    };
    const them = { ...place, p_github_id: Number(CAROL_GITHUB.githubId) };
    const add = { ...them, p_login: CAROL_GITHUB.login, p_name: CAROL_GITHUB.name };
    const invite = { ...place, p_login: BOB_GITHUB.login, p_role: 'analyst' };
    const number = async () => (await alice.ask('organization_state', place)).changes.members;
    let invitation;
    let last = await number();
    for (const [what, act, grows] of [
      ['added', () => alice.ask('add_member', { ...add, p_role: 'viewer' }), true],
      ['declined', () => carol.ask('decline_organization', place), true],
      ['added again', () => alice.ask('add_member', { ...add, p_role: 'viewer' }), true],
      ['accepted', () => carol.ask('accept_organization', place), true],
      ['accepted twice', () => carol.ask('accept_organization', place), false],
      ['opened', () => carol.ask('open_organization', place), false],
      ['published', () => octocat.publish(acme, report('r-1')), false],
      ['a role set', () => alice.ask('set_role', { ...them, p_role: 'analyst' }), true],
      ['refused', () => carol.rpc('set_role', { ...them, p_role: 'administrator' }), false],
      ['removed', () => alice.ask('remove_member', them), true],
      ['invited', async () => void (invitation = await alice.ask('invite', invite)), true],
      ['invited again', async () => void (invitation = await alice.ask('invite', invite)), true],
      [
        'revoked',
        () => alice.ask('revoke_invitation', { ...place, p_invitation: invitation.id }),
        true,
      ],
      ['invited anew', () => alice.ask('invite', invite), true],
      ['bound by the sign-in', signIn, true],
      ['signed in again', signIn, false],
      ['left', () => octocat.ask('leave_organization', place), true],
    ]) {
      await act();
      const now = await number();
      assert.equal(now > last, grows, `${what}: ${last} then ${now}`);
      last = now;
    }
  },
);

given(
  'reports of several people, sources and versions, when a viewer asks what the metrics count, then every live report is there with its facts, and no text of a finding',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const carol = await join(side, alice, acme, CAROL_GITHUB, 'viewer');
    assert.deepEqual(await carol.ask('metric_reports', place), {
      ...{ change: 0, reports: [], next: null },
    });
    const old = report('r-1');
    const [template] = old.findings;
    const current = report('r-1', {
      sourceKind: 'runtime-scan',
      findings: [
        { ...template, id: 'F-1', cwe: 'CWE-89', evidence: ['src/a.js:3'] },
        { ...template, id: 'F-2', disposition: 'FALSE POSITIVE', evidence: [] },
      ],
    });
    const other = report('r-2', { sourceKind: 'security-scan' });
    const empty = report('R-3', { findings: [] });
    const gone = report('r-4');
    for (const each of [old, current]) await octocat.publish(acme, each);
    for (const each of [other, empty, gone]) await alice.publish(acme, each);
    await alice.ask('delete_report', { ...place, p_id: 'r-4' });
    const list = await carol.ask('metric_reports', place);
    assert.deepEqual(
      [list.change, list.next, list.reports.map(row => [row.id, row.version, row.source_kind])],
      [
        6,
        null,
        [
          ['R-3', empty.version, 'agent-review'],
          ['r-1', current.version, 'runtime-scan'],
          ['r-2', other.version, 'security-scan'],
        ],
      ],
    );
    const keys = ['agent_id', 'created_at', 'id', 'label', 'source_kind', 'version', 'workspace'];
    assert.deepEqual(Object.keys(list.reports[0]).sort(), keys);
    const after = await carol.ask('metric_reports', { ...place, p_after: 'r-1' });
    assert.deepEqual(
      after.reports.map(row => row.id),
      ['r-2'],
    );
    const named = [other, old, gone, current, report('nobodys'), empty, other];
    const facts = await carol.ask('metric_facts', {
      ...place,
      p_reports: named.map(({ id, version }) => ({ id, version })),
    });
    assert.deepEqual(facts.left, []);
    assert.deepEqual(
      facts.reports.map(({ id, version, findings }) => [id, version, findings.length]),
      [
        ['r-2', other.version, other.findings.length],
        ['r-1', current.version, 2],
        ['R-3', empty.version, 0],
      ],
    );
    const [one, two] = facts.reports[1].findings;
    assert.deepEqual(Object.keys(one).sort(), [
      ...['confidence', 'cwe', 'disposition', 'finding_id', 'finding_key', 'fingerprint'],
      ...['has_evidence', 'rule', 'severity', 'title'],
    ]);
    assert.deepEqual(
      [one.finding_id, one.has_evidence, two.finding_id, two.has_evidence, two.disposition],
      ['F-1', true, 'F-2', false, 'FALSE POSITIVE'],
    );
    for (const p_reports of [
      ...[[], {}, null, 7, ['r-1'], [null], [{ id: 'r-1' }], [{ id: 1, version: old.version }]],
      Array(5001).fill({ id: 'r-1', version: old.version }),
    ])
      refused(await carol.rpc('metric_facts', { ...place, p_reports }), 'invalid');
  },
);

given(
  'files no live report uses, when their uploader asks for the stale ones, then only those written over an hour ago are named, to nobody else, also after the uploader was removed',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const [live, loose, fresh, gone] = ['r-1', 'r-2', 'r-3', 'r-4'].map(id => report(id));
    await octocat.publish(acme, live);
    await octocat.publish(acme, gone);
    for (const each of [loose, fresh]) await octocat.upload(fileName(acme, each));
    assert.deepEqual(await octocat.ask('stale_objects', place), []);
    await side.age(3_590_000);
    assert.deepEqual(await octocat.ask('stale_objects', place), []);
    await side.age(20_000);
    await octocat.upload(fileName(acme, fresh));
    await octocat.ask('delete_report', { ...place, p_id: 'r-4' });
    const stale = [fileName(acme, loose), fileName(acme, gone)];
    assert.deepEqual(await octocat.ask('stale_objects', place), stale);
    assert.deepEqual(await octocat.ask('stale_objects', { ...place, p_limit: 1 }), [stale[0]]);
    assert.deepEqual(await octocat.ask('stale_objects', { ...place, p_limit: 0 }), [stale[0]]);
    assert.deepEqual(await alice.ask('stale_objects', place), []);
    await removeMember(alice, acme, OCTOCAT);
    assert.deepEqual(await octocat.ask('stale_objects', place), stale);
    // They may remove those, and never the published one.
    const all = [...stale, fileName(acme, live)];
    assert.deepEqual((await octocat.remove(all)).body, stale);
    assert.equal((await alice.download(fileName(acme, live))).status, 200);
  },
);

given(
  'a publish of the same person that is still running, when they publish, then the call waits for it, and ends as busy when it takes too long, with nothing kept',
  async side => {
    const { acme, octocat } = await acmeWith(side);
    const next = report('r-1');
    await octocat.upload(fileName(acme, next));
    const send = () => octocat.rpc('publish_report', publishArguments(acme, next, { md: MD }));
    const before = await side.snapshot();
    const long = await side.publishing(OCTOCAT, { outlasts: true });
    refused(await send(), '55P03', 500);
    await long.end();
    assert.deepEqual(await side.snapshot(), before);
    const short = await side.publishing(OCTOCAT);
    let ended = false;
    const waiting = send().then(answer => ({ answer, ended }));
    await wait(200);
    ended = true;
    await short.end();
    const { answer, ended: afterwards } = await waiting;
    assert.deepEqual([answer.body.status, afterwards], ['published', true]);
  },
);

// ── The cases: files ─────────────────────────────────────────────────────────

given(
  'people of every standing, when they upload to an organization, then only its accepted administrators and analysts may, under ids that are theirs or nobody’s, and a refusal gives no reason',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB, 'analyst', { accept: false });
    const carol = await join(side, alice, acme, CAROL_GITHUB, 'viewer');
    const dave = await side.as(DAVE);
    const names = [report('r-1'), report('r-2')].map(each => fileName(acme, each));
    const before = await side.snapshot();
    for (const actor of [bob, carol, dave]) deniedByStorage(await actor.upload(names[0]));
    const nowhere = { id: NO_ORG };
    deniedByStorage(await octocat.upload(fileName(nowhere, report('r-1'))));
    assert.deepEqual(await side.snapshot(), before);
    assert.equal((await alice.upload(names[0])).status, 200);
    // A report's id is its owner's, also once it is deleted.
    const his = report('r-3');
    await octocat.publish(acme, his);
    deniedByStorage(await alice.upload(fileName(acme, { ...his, version: newVersion() })));
    await octocat.ask('delete_report', { p_org: acme.id, p_id: 'r-3' });
    deniedByStorage(await alice.upload(fileName(acme, { ...his, version: newVersion() })));
    await side.suspend(acme);
    deniedByStorage(await octocat.upload(names[1]));
    await side.suspend(acme, false);
    assert.equal((await octocat.upload(names[1])).status, 200);
    await removeMember(alice, acme, OCTOCAT);
    deniedByStorage(await octocat.upload(fileName(acme, report('r-4'))));
    await alice.ask('delete_organization', { p_org: acme.id });
    deniedByStorage(await alice.upload(fileName(acme, report('r-5'))));
  },
);

given(
  'names, types and sizes the bucket does not take, when a member uploads, then each is refused for that and nothing is stored',
  async side => {
    const { acme, octocat } = await acmeWith(side);
    const good = report('r-1');
    const version = `${acme.id}/r-1/${good.version}`;
    const before = await side.snapshot();
    for (const name of [
      ...[`${version}/report.exe`, `${version}/notes.md`, `${version}/x/report.md`],
      ...[`${acme.id}/r-1/v1/report.md`, `${acme.id}/r 1/${good.version}/report.md`],
      ...[`${acme.id}/-r/${good.version}/report.md`, `r-1/${good.version}/report.md`],
      ...[`${OCTOCAT.userId}/r-1/${good.version}/report.md`, `${version.toUpperCase()}/report.md`],
      `${acme.id}/${'r'.repeat(129)}/${good.version}/report.md`,
    ])
      deniedByStorage(await octocat.upload(name, MD, { type: 'text/markdown' }));
    const name = fileName(acme, good);
    const type = await octocat.upload(name, MD, { type: 'text/html' });
    assert.deepEqual([type.code, type.statusCode], ['InvalidMimeType', '415']);
    const large = await octocat.upload(name, Buffer.alloc(32 * 1024 ** 2 + 1));
    assert.deepEqual([large.code, large.statusCode], ['EntityTooLarge', '413']);
    deniedByStorage(await octocat.upload(name, MD, { metadata: { note: 'x' } }));
    assert.deepEqual(await side.snapshot(), before);
    assert.equal((await octocat.upload(name)).status, 200);
    const again = await octocat.upload(name, MD, { upsert: false });
    assert.deepEqual([again.code, again.statusCode], ['Duplicate', '409']);
    assert.equal((await octocat.upload(name, Buffer.from('# Other\n'))).status, 200);
    assert.equal((await octocat.download(name)).body, sha256(Buffer.from('# Other\n')));
  },
);

given(
  'the caps on files, by person and day, when one is reached, then uploads are refused until there is room',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const kib = Buffer.alloc(1024, 'x');
    await octocat.upload(fileName(acme, report('r-1')), kib);
    const more = actor => actor.upload(fileName(acme, report(`r-${actor.person.login}`)));
    await side.settings({ person_byte_quota: 960 });
    deniedByStorage(await more(octocat));
    assert.equal((await more(alice)).status, 200, 'another person has their own room');
    await side.settings({ person_byte_quota: 2_147_483_648 });
    // The last quarter of the day's bytes is kept for organizations whose quota the owner raised.
    await side.settings({ daily_upload_bytes: 1300 });
    deniedByStorage(await more(octocat));
    await side.quotas(acme, { bytes: 500 * 1024 ** 2 + 1 });
    assert.equal((await more(octocat)).status, 200);
    await side.settings({ daily_upload_bytes: 1000 });
    deniedByStorage(await more(alice));
    // The day is counted in whole hours, so it is up to an hour longer.
    await side.age(90_100_000);
    assert.equal((await more(alice)).status, 200);
    // By number: a thousand files that nobody published.
    await side.settings({ daily_upload_bytes: 21_474_836_480 });
    const bob = await join(side, alice, acme, BOB_GITHUB);
    const names = Array.from({ length: 999 }, (_, n) => fileName(acme, report(`b-${n}`)));
    await side.stored(BOB_GITHUB, names);
    assert.equal((await bob.upload(fileName(acme, report('b-999')))).status, 200, 'the thousandth');
    deniedByStorage(await bob.upload(fileName(acme, report('b-1000'))));
  },
);

given(
  'published and pending files, when people read, replace and remove them, then a published one is read by members and changed by nobody, and a pending one is its uploader’s alone',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const carol = await join(side, alice, acme, CAROL_GITHUB, 'viewer');
    const dave = await side.as(DAVE);
    const bob = await join(side, alice, acme, BOB_GITHUB, 'analyst', { accept: false });
    const [published, pending] = [report('r-1'), report('r-2')];
    await octocat.publish(acme, published, { files: { md: MD, pdf: PDF } });
    await octocat.upload(fileName(acme, pending));
    const [live, loose] = [published, pending].map(each => fileName(acme, each));
    for (const actor of [carol, alice, octocat])
      assert.equal((await actor.download(fileName(acme, published, 'pdf'))).body, sha256(PDF));
    for (const actor of [dave, bob]) assert.equal((await actor.download(live)).code, 'NoSuchKey');
    assert.equal((await alice.download(loose)).code, 'NoSuchKey');
    assert.equal((await octocat.download(loose)).status, 200);
    for (const actor of [octocat, alice, carol, dave]) deniedByStorage(await actor.upload(live));
    for (const actor of [alice, carol, dave])
      assert.deepEqual((await actor.remove([live, loose])).body, []);
    assert.deepEqual((await octocat.remove([live])).body, []);
    // Another publish of the person runs: nothing of theirs is replaced or removed, new names are taken.
    const running = await side.publishing(OCTOCAT, { outlasts: true });
    deniedByStorage(await octocat.upload(loose));
    assert.deepEqual((await octocat.remove([loose])).body, []);
    assert.equal((await octocat.upload(fileName(acme, report('r-3')))).status, 200);
    await running.end();
    assert.deepEqual((await octocat.remove([loose, live])).body, [loose]);
    await removeMember(alice, acme, OCTOCAT);
    assert.equal((await octocat.download(live)).code, 'NoSuchKey');
    // A deleted report's file is its uploader's again, and nobody else's.
    await alice.ask('delete_report', { p_org: acme.id, p_id: 'r-1' });
    assert.equal((await carol.download(live)).code, 'NoSuchKey');
    assert.deepEqual((await octocat.remove([live])).body, [live]);
  },
);

given(
  'an organization with reports, when it is suspended and later deleted, then suspended it is read and not written, and deleted it is gone for everyone',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const held = report('r-1');
    await octocat.publish(acme, held);
    await side.suspend(acme);
    refused(await octocat.publish(acme, report('r-2'), { files: {} }), 'suspended');
    assert.equal((await octocat.ask('list_reports', place)).total, 1);
    assert.equal((await alice.download(fileName(acme, held))).status, 200);
    const opened = await alice.ask('open_organization', place);
    assert.deepEqual([opened.name, opened.suspended], ['Acme', true]);
    await side.suspend(acme, false);
    assert.equal((await octocat.publish(acme, report('r-2'))).body.status, 'published');
    assert.equal((await alice.rpc('delete_organization', place)).status, 204);
    refused(await octocat.rpc('list_reports', place), 'not_member');
    refused(await octocat.rpc('delete_report', { ...place, p_id: 'r-1' }), 'not_member');
    assert.equal((await alice.download(fileName(acme, held))).code, 'NoSuchKey');
    side.unlike(
      'the event of a deletion counts the live reports it ended; the fake writes 0',
      { memory: 0, postgres: 2 },
      (await side.events()).find(event => event.kind === 'organization_deleted').count,
    );
    assert.deepEqual((await octocat.ask('sync_me')).organizations, []);
  },
);

// ── The cases: connections and settings ──────────────────────────────────────

given(
  'connections, when an administrator adds, changes, moves, makes default and removes them, then every member reads the same list and history, and no answer but a use holds a secret',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB, 'viewer');
    const place = { p_org: acme.id };
    const jira = { ...place, p_integration: CONNECTION };
    const save = (from, change = {}, secrets = {}) =>
      alice.ask('save_integration', {
        ...jira,
        p_revision: from,
        p_connection: { ...JIRA, ...change },
        p_secrets: secrets,
      });
    const moved = { ...JIRA.fields, project: 'OPS' };
    const answers = [
      await save(0, { isDefault: true }, { token: SEALED }),
      await save(1, { name: 'Tickets', fields: { ...JIRA.fields, username: 'bot' } }),
      await save(2, { name: 'Tickets', fields: moved, isDefault: true }),
      await save(3, { name: 'Tickets', fields: moved, enabled: false }, { token: SEALED }),
      await save(4, { name: 'Tickets', fields: moved }, { token: SEALED }),
    ];
    assert.deepEqual(
      answers.map(({ revision, isDefault, secrets }) => [
        revision,
        isDefault,
        Object.keys(secrets),
      ]),
      [
        [1, true, ['token']],
        [2, false, ['token']],
        [3, true, []],
        [4, false, ['token']],
        [5, false, ['token']],
      ],
    );
    answers.push(await alice.ask('set_default_integration', jira));
    await alice.ask('set_default_integration', jira);
    await alice.ask('save_integration', {
      ...place,
      p_integration: 'dddddddd-0000-4000-8000-00000000000d',
      p_revision: 0,
      p_connection: {
        ...{ provider: 'servicenow', name: 'records', enabled: true, isDefault: false },
        fields: { instance: 'https://acme.example', clientId: 'client' },
      },
      p_secrets: { clientSecret: SEALED },
    });
    for (const actor of [alice, octocat, bob])
      for (const [name, args] of [
        ['integrations', place],
        ['integration_history', jira],
        ['organization_settings', place],
      ])
        answers.push(await actor.ask(name, args));
    const uses = { ...jira, p_purpose: 'review' };
    assert.deepEqual((await octocat.ask('use_integration', uses)).secrets, { token: SEALED });
    await octocat.ask('use_integration', uses);
    refused(await bob.rpc('use_integration', uses), 'forbidden');
    answers.push(await alice.ask('remove_integration', jira));
    for (const name of ['remove_integration', 'set_default_integration'])
      refused(await alice.rpc(name, jira), 'not_found');
    refused(await octocat.rpc('use_integration', uses), 'not_found');
    answers.push(await bob.ask('integration_history', jira));
    answers.push(await side.events());
    assert.ok(!JSON.stringify(answers).includes(SEALED));
    assert.deepEqual((await alice.ask('organization_state', place)).changes.settings, 8);
  },
);

given(
  'secrets that people received on their computers, when some leave or become viewers, then an administrator is told which of them are still saved, until each is replaced or the person may use connections again',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const save = (id, name, from, p_secrets) =>
      alice.ask('save_integration', {
        ...{ ...place, p_integration: id, p_revision: from, p_secrets },
        p_connection: { ...JIRA, name },
      });
    const [first, second] = [CONNECTION, 'dddddddd-0000-4000-8000-00000000000d'];
    await save(first, 'beta', 0, { token: SEALED });
    await save(second, 'Alpha', 0, { token: SEALED });
    const received = async () => (await alice.ask('received_secrets', place)).people;
    for (const id of [first, second, first])
      await octocat.ask('use_integration', { ...place, p_integration: id, p_purpose: 'review' });
    assert.deepEqual(await received(), []);
    await removeMember(alice, acme, OCTOCAT);
    const [left, ...others] = await received();
    assert.deepEqual(others, []);
    assert.deepEqual([left.person.login, left.role], [OCTOCAT.login, null]);
    assert.ok(Date.parse(left.endedAt) >= Date.parse(left.secrets[0].receivedAt));
    assert.deepEqual(
      left.secrets.map(({ receivedAt: _at, ...secret }) => secret),
      [
        { integration: second, name: 'Alpha', provider: 'jira', secret: 'token' },
        { integration: first, name: 'beta', provider: 'jira', secret: 'token' },
      ],
    );
    await save(second, 'Alpha', 1, { token: SEALED });
    assert.deepEqual(
      (await received())[0].secrets.map(({ integration }) => integration),
      [first],
    );
    /** Who is listed: [role, since when, the connections]. */
    const listed = async () =>
      (await received()).map(({ role, endedAt, secrets }) => [
        ...[role, endedAt],
        secrets.map(({ integration }) => integration),
      ]);
    await join(side, alice, acme, OCTOCAT, 'viewer');
    assert.deepEqual(await listed(), [['viewer', left.endedAt, [first]]]);
    const become = p_role =>
      alice.ask('set_role', { ...place, p_github_id: Number(OCTOCAT.githubId), p_role });
    await become('analyst');
    assert.deepEqual(await listed(), []);
    await become('viewer');
    const [[role, demotedAt, connections]] = await listed();
    assert.deepEqual([role, connections], ['viewer', [first]]);
    assert.ok(Date.parse(demotedAt) > Date.parse(left.endedAt));
    await become('viewer');
    assert.deepEqual(await listed(), [['viewer', demotedAt, [first]]], 'nothing was lost again');
  },
);

given(
  'connections that changed their account, then their address, when they are read, then only the address is a new destination, and deleting the organization ends their secrets',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const place = { p_org: acme.id };
    const save = (from, fields, p_secrets = {}) =>
      alice.ask('save_integration', {
        ...{ ...place, p_integration: CONNECTION, p_revision: from, p_secrets },
        p_connection: { ...JIRA, provider: 'bitbucket', fields },
      });
    await save(0, { organization: 'acme', email: 'a@example.com' }, { token: SEALED });
    const other = await save(1, { organization: 'acme', email: 'b@example.com' });
    assert.deepEqual([other.secrets, other.destinationChangedAt], [{}, null]);
    const moved = await save(
      2,
      { organization: 'beta', email: 'b@example.com' },
      { token: SEALED },
    );
    assert.equal(moved.destinationChangedAt, moved.changedAt);
    const renamed = await save(3, { organization: 'beta' }, { token: SEALED });
    assert.equal(renamed.destinationChangedAt, moved.changedAt);
    await alice.ask('delete_organization', place);
    assert.deepEqual(
      (await side.events()).slice(-2).map(({ kind }) => kind),
      ['integration_secret_ended', 'organization_deleted'],
    );
    refused(await alice.rpc('integrations', place), 'not_member');
  },
);

given(
  'connections and settings that are not as they must be, when they are saved, then each is refused and nothing is kept',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const place = { p_org: acme.id };
    await alice.ask('save_integration', { ...place, ...DATA_CALLS.save_integration });
    const before = await side.snapshot();
    const save = (change, more = {}) =>
      alice.rpc('save_integration', {
        ...place,
        ...DATA_CALLS.save_integration,
        p_revision: 1,
        ...(change === undefined ? {} : { p_connection: change && { ...JIRA, ...change } }),
        ...more,
      });
    const fields = more => ({ fields: { ...JIRA.fields, ...more } });
    for (const [change, more] of [
      [null],
      [{ provider: 'unknown' }],
      [{ provider: 'gitlab' }],
      [{ provider: null }],
      [{ name: '' }],
      [{ name: ' Jira' }],
      [{ name: 'a\nb' }],
      [{ name: 'x'.repeat(201) }],
      [{ enabled: 'yes' }],
      [{ isDefault: null }],
      [{ kind: 'tracker' }],
      [{ fields: [] }],
      [fields({ token: 'x' })],
      [fields({ APIKey: 'x' })],
      [fields({ apikey: 'x' })],
      [fields({ accessToken: 'x' })],
      [fields({ serverUrl: 'https://other.example' })],
      [fields({ username: '' })],
      [fields({ username: 5 })],
      [fields({ username: 'ä'.repeat(4097) })],
      ...[
        'https://user:secret@acme.example',
        ' https://user:secret@acme.example',
        '\nhttps://user:secret@acme.example',
        'https:/user:secret@acme.example',
        'https:user:secret@acme.example',
        'https:\\\\user:secret@acme.example',
        'https://acme.example\\@other.example',
        'https://',
        'acme.example',
      ].map(baseUrl => [fields({ baseUrl })]),
      [fields({ username: 'https://user:secret@acme.example' })],
      // A new connection of another provider: only its address is wrong.
      ...[
        ['github-issues', { repository: 'https://user:secret@github.com/acme/app' }],
        ['azure-boards', { organization: 'https://user:secret@dev.azure.com/a', project: 'p' }],
        ['github', { organization: ' https:user:secret@github.com/acme' }],
      ].map(([provider, own]) => [
        { provider, fields: own },
        { p_integration: crypto.randomUUID(), p_revision: 0 },
      ]),
      [{}, { p_secrets: [] }],
      [{}, { p_secrets: { password: SEALED } }],
      [{}, { p_secrets: { token: 'plain' } }],
      [{}, { p_secrets: { token: null } }],
      [{}, { p_secrets: { token: SEALED.slice(0, -4).slice(0, 48) } }],
      [{}, { p_integration: null }],
      [{}, { p_revision: null }],
      [{}, { p_revision: -1 }],
    ])
      refused(await save(change, more), 'invalid');
    for (const revision of [0, 2]) {
      const answer = await save({}, { p_revision: revision });
      refused(answer, 'conflict');
      assert.match(answer.body.message, /@alice-acme changed this connection/);
    }
    refused(await save({}, { p_integration: crypto.randomUUID() }), 'not_found');
    const set = (p_name, p_value, more) =>
      alice.rpc('set_setting', { ...place, p_name, p_value, ...more });
    for (const [name, value] of [
      ['unknown', 'x'],
      [null, 'x'],
      ['report_footer', ''],
      ['report_footer', 5],
      ['report_footer', ['x']],
      ['allowed_models', 'x'],
      ['allowed_models', []],
      ['allowed_models', ['']],
      ['allowed_models', [5]],
    ])
      refused(await set(name, value), 'invalid');
    refused(await set('report_footer', 'x', { p_from: 1 }), 'conflict');
    assert.deepEqual(await side.snapshot(), before);

    const first = (await set('allowed_models', ['b', 'a', 'b'])).body;
    assert.deepEqual(first.value, ['a', 'b']);
    refused(await set('allowed_models', ['c']), 'conflict');
    const cleared = (await set('allowed_models', null, { p_from: first.id })).body;
    assert.equal(cleared.value, null);
    await set('scan_model', 'model-a', { p_from: null });
    await alice.ask('organization_settings', place);
  },
);

given(
  'each limit on connections and changes, and a suspended organization, when something is saved or used, then it is refused, and a removal is not',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const add = () =>
      alice.rpc('save_integration', {
        ...place,
        ...DATA_CALLS.save_integration,
        p_integration: crypto.randomUUID(),
      });
    const { id } = (await add()).body;
    const row = { ...place, p_integration: id };
    const everyChangeIs = async code => {
      refused(await add(), code);
      refused(await alice.rpc('set_default_integration', row), code);
      refused(await alice.rpc('set_setting', { ...place, ...DATA_CALLS.set_setting }), code);
      refused(await alice.rpc('set_organization_model', { ...row, p_from: null }), code);
    };
    await side.settings({ integrations_per_org: 1 });
    refused(await add(), 'limit');
    await side.settings({ integrations_per_org: 50, config_changes_per_org_per_day: 1 });
    await everyChangeIs('limit');
    await side.settings({ config_changes_per_org_per_day: 200, changes_per_group: 1 });
    await everyChangeIs('limit');
    await side.settings({ changes_per_group: 100_000 });
    await side.suspend(acme);
    await everyChangeIs('suspended');
    refused(await octocat.rpc('use_integration', { ...row, p_purpose: 'review' }), 'suspended');
    await octocat.ask('integrations', place);
    await alice.ask('remove_integration', row);
  },
);

// ── The cases: the organization's model ──────────────────────────────────────

/** A connection to a model service that an organization can review with, once it has its key. */
const ANTHROPIC = Object.freeze({
  ...{ provider: 'claude', name: 'Anthropic', enabled: true, isDefault: false },
  fields: { model: 'claude-model', effort: 'high' },
});
const OTHER = 'dddddddd-0000-4000-8000-00000000000d';

given(
  'connections to model services, when an administrator chooses one, another and none, then every member reads the same choice, each change is one event, and a choice from an older one is refused with who changed it',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB, 'viewer');
    const place = { p_org: acme.id };
    for (const [id, more] of [
      [CONNECTION, {}],
      [OTHER, { provider: 'foundry', fields: { resource: 'acme', model: 'm', family: 'other' } }],
    ])
      await alice.ask('save_integration', {
        ...{ ...place, p_integration: id, p_revision: 0, p_secrets: { apiKey: SEALED } },
        p_connection: { ...ANTHROPIC, ...more },
      });
    const choose = (p_integration, more) => ({ ...place, p_integration, ...more });
    const read = async () => {
      const answers = [];
      for (const actor of [alice, octocat, bob])
        answers.push(await actor.ask('organization_model', place));
      assert.deepEqual(answers[1], answers[0]);
      assert.deepEqual(answers[2], answers[0]);
      return answers[0];
    };
    assert.deepEqual(await read(), { change: 2, model: null });
    // None is chosen already.
    assert.deepEqual(await alice.ask('set_organization_model', choose(null)), await read());
    const first = await alice.ask('set_organization_model', choose(CONNECTION));
    const { id, setAt, ...chosen } = first.model;
    assert.match(setAt, TIME);
    assert.deepEqual(chosen, {
      integration: CONNECTION,
      setBy: { githubId: 1000001, login: 'alice-acme' },
    });
    assert.deepEqual([first.change, await read()], [3, first]);
    const again = choose(CONNECTION, { p_from: id });
    assert.deepEqual(await alice.ask('set_organization_model', again), first, 'nothing changed');
    const stale = async more => {
      const answer = await alice.rpc('set_organization_model', choose(OTHER, more));
      refused(answer, 'conflict');
      assert.match(answer.body.message, /@alice-acme changed the organization model/);
    };
    await stale({});
    await stale({ p_from: id + 1 });
    const second = await alice.ask('set_organization_model', choose(OTHER, { p_from: id }));
    assert.equal(second.model.integration, OTHER);
    await stale({ p_from: id });
    const none = await alice.ask(
      'set_organization_model',
      choose(null, { p_from: second.model.id }),
    );
    assert.deepEqual([none, await read()], [{ change: 5, model: null }, none]);
    await stale({ p_from: second.model.id });
    const last = await alice.ask('set_organization_model', choose(CONNECTION, { p_from: null }));
    assert.equal(last.model.integration, CONNECTION);
    assert.deepEqual(
      (await side.events())
        .filter(({ kind }) => kind.startsWith('organization_model'))
        .map(({ kind, integration_id: about }) => [kind.replace('organization_model_', ''), about]),
      [
        ['set', CONNECTION],
        ['set', OTHER],
        ['cleared', OTHER],
        ['set', CONNECTION],
      ],
    );
  },
);

given(
  'connections an organization cannot review with, when one is chosen, then it is refused and says what is missing, and nothing is kept',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const beta = await create(alice, 'Beta');
    const keyed = { p_secrets: { apiKey: SEALED } };
    /** The answer to choosing a new connection. */
    const chosen = async (connection, more, org = acme) => {
      const p_integration = crypto.randomUUID();
      const p_connection = { ...ANTHROPIC, ...connection };
      const p_org = org.id;
      await alice.ask('save_integration', {
        ...{ p_org, p_integration, p_revision: 0, p_connection, ...more },
      });
      const before = await side.snapshot();
      const answer = await alice.rpc('set_organization_model', { p_org: acme.id, p_integration });
      assert.deepEqual(await side.snapshot(), before);
      return answer;
    };
    for (const [connection, more, words] of [
      [JIRA, { p_secrets: { token: SEALED } }, 'this connection is not a model service'],
      [{ enabled: false }, keyed, 'turn this connection on first'],
      [{ fields: {} }, keyed, 'choose a model for this connection first'],
      [{ fields: { model: '  ' } }, keyed, 'choose a model for this connection first'],
      [{}, {}, 'save the API key of this connection first'],
    ]) {
      const answer = await chosen(connection, more);
      refused(answer, 'invalid');
      assert.equal(answer.body.message, `invalid: ${words}`);
    }
    refused(await chosen({}, keyed, beta), 'not_found');
    refused(
      await alice.rpc('set_organization_model', {
        ...{ p_org: acme.id, p_integration: crypto.randomUUID() },
      }),
      'not_found',
    );
  },
);

given(
  'the chosen connection, when it is saved, turned off, loses its model or its key, or is removed, then only one that can still be used stays the choice, and no other takes its place',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const revisions = new Map();
    const save = (id, change = {}, p_secrets = {}) => {
      const from = revisions.get(id) ?? 0;
      revisions.set(id, from + 1);
      return alice.ask('save_integration', {
        ...{ ...place, p_integration: id, p_revision: from, p_secrets },
        p_connection: { ...ANTHROPIC, ...change },
      });
    };
    const key = { apiKey: SEALED };
    const newest = async () => (await octocat.ask('organization_model', place)).model;
    const current = async () => (await newest())?.integration ?? null;
    const choose = async id =>
      alice.ask('set_organization_model', {
        ...{ ...place, p_integration: id, p_from: (await newest())?.id ?? null },
      });
    await save(OTHER, { name: 'Other', isDefault: true }, key);
    await save(CONNECTION, {}, key);
    await choose(CONNECTION);
    const fields = { model: 'another-model' };
    const kept = { ...fields, baseUrl: 'https://acme.example' };
    const edited = await save(CONNECTION, { name: 'Renamed', fields });
    assert.deepEqual(
      [Object.keys(edited.secrets), edited.destinationChangedAt],
      [['apiKey'], null],
    );
    assert.equal(await current(), CONNECTION);
    await save(CONNECTION, { fields: kept }, key);
    assert.equal(await current(), CONNECTION, 'moved, with its key entered again');
    await save(OTHER, { name: 'Other', enabled: false });
    assert.equal(await current(), CONNECTION, 'another connection was turned off');
    await save(OTHER, { name: 'Other', isDefault: true });

    // Turned off; without a model; at another address, which ends the key.
    for (const change of [
      { enabled: false },
      { fields: { baseUrl: kept.baseUrl } },
      { fields: { ...kept, baseUrl: 'https://other.example' } },
    ]) {
      await save(CONNECTION, { fields: kept }, key);
      await choose(CONNECTION);
      const { change: before } = await alice.ask('organization_model', place);
      await save(CONNECTION, { fields: kept, ...change });
      assert.deepEqual(await alice.ask('organization_model', place), {
        ...{ change: before + 1, model: null },
      });
    }
    await save(CONNECTION, {}, key);
    assert.equal(await current(), null, 'it does not come back by itself');
    await choose(CONNECTION);
    await side.suspend(acme);
    await alice.ask('remove_integration', { ...place, p_integration: CONNECTION });
    assert.equal(await current(), null);
    assert.deepEqual(
      (await side.events()).slice(-3).map(({ kind }) => kind),
      ['integration_secret_ended', 'integration_removed', 'organization_model_cleared'],
    );
  },
);

// ── The cases: the model in the web app, and confirmed roles ─────────────────

/** threatlint_gw_<name> with the web gateway's login, for the person: { status, body }. */
async function throughGateway(side, person, name, args) {
  const types = {
    ...{ p_github_id: 'bigint', p: 'jsonb', p_report: 'jsonb', p_findings: 'jsonb' },
    p_sizes: 'jsonb',
  };
  const listed = Object.keys(args).map((key, n) => `${key} => $${n + 2}::${types[key] ?? 'text'}`);
  const text = `SELECT public.threatlint_gw_${name}(${['p_actor => $1::bigint', ...listed].join(', ')}) AS result`;
  try {
    const values = Object.entries(args).map(([key, value]) =>
      types[key] === 'jsonb' ? JSON.stringify(value) : value,
    );
    const [{ result }] = await side.gatewayQuery({ text, values: [person.githubId, ...values] });
    return { status: 200, body: result };
  } catch (error) {
    if (!error.code) throw error;
    const { code, message, detail: details = null, hint = null } = error;
    return { status: postgrestStatus(code), body: { code, message, details, hint } };
  }
}

given(
  'an allowed model, when the web gateway asks for tickets and the service opens them, then each gives the connection once, to whom may use it, and ends with the choice',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB, 'viewer');
    const place = { p_org: acme.id };
    await alice.ask('save_integration', {
      ...{ ...place, p_integration: CONNECTION, p_revision: 0, p_secrets: { apiKey: SEALED } },
      p_connection: ANTHROPIC,
    });
    const choose = async (p_integration, p_from) =>
      (await alice.ask('set_organization_model', { ...place, p_integration, p_from })).model;
    const allow = p_choice => alice.rpc('set_web_model', { ...place, p_choice });
    const gateway = async (person, name) => {
      const answer = await throughGateway(side, person, name, place);
      const shown = answer.body.ticket ? { ...answer, body: '<ticket>' } : answer;
      side.note(`${person.login}: gw_${name}`, shown);
      return answer;
    };
    const open = async (ticket, p_purpose = 'review') =>
      side.service('svc_open_web_model', { p_ticket: ticket, p_purpose });

    refused(await allow(1), 'conflict');
    const { id: choice } = await choose(CONNECTION, null);
    refused(await gateway(OCTOCAT, 'web_model_ticket'), 'forbidden');
    refused(await allow(choice + 1), 'conflict');
    const said = await allow(choice);
    assert.deepEqual((await allow(choice)).body, said.body, 'again changes nothing');
    const { setAt, ...allowed } = said.body;
    assert.match(setAt, TIME);
    assert.deepEqual(allowed, {
      ...{ allowed: true, setBy: { githubId: 1000001, login: 'alice-acme' } },
    });
    assert.deepEqual(await bob.ask('web_model', place), said.body);
    assert.deepEqual((await gateway(BOB_GITHUB, 'web_model')).body, said.body);

    refused(await gateway(BOB_GITHUB, 'web_model_ticket'), 'forbidden');
    refused(await gateway(DAVE, 'web_model_ticket'), 'not_member');
    const ticketOf = async person => (await gateway(person, 'web_model_ticket')).body.ticket;
    const replaced = await ticketOf(OCTOCAT);
    const ticket = await ticketOf(OCTOCAT);
    refused(await open(replaced), 'forbidden');
    refused(await open(ticket, 'test'), 'invalid');
    const opened = await open(ticket);
    assert.deepEqual(opened.body.secrets, { apiKey: SEALED });
    assert.equal(opened.body.organization, acme.id);
    refused(await open(ticket), 'forbidden');
    await open(await ticketOf(OCTOCAT), 'chat');
    assert.deepEqual((await alice.ask('received_secrets', place)).people, []);

    const old = await ticketOf(OCTOCAT);
    await side.later(MINUTE);
    refused(await open(old), 'forbidden');
    const late = await ticketOf(OCTOCAT);
    refused(await gateway(OCTOCAT, 'end_web_model'), 'forbidden');
    assert.equal((await gateway(ALICE_GITHUB, 'end_web_model')).body.allowed, false);
    refused(await open(late), 'forbidden');
    await allow(choice);
    await choose(null, choice);
    refused(await open(late), 'forbidden');
    await choose(CONNECTION, null);
    assert.equal((await bob.ask('web_model', place)).allowed, false);
    await side.suspend(acme);
    refused(await allow(choice), 'suspended');
    assert.equal((await allow(null)).status, 200);
  },
);

given(
  'roles that were given through the web gateway and on the desktop, when their holders use a saved secret, then only a confirmed one gets it, and a confirmed administrator confirms the others',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    await alice.ask('save_integration', {
      ...{ ...place, p_integration: CONNECTION, p_revision: 0, p_secrets: { apiKey: SEALED } },
      p_connection: ANTHROPIC,
    });
    const gateway = async (person, name, args) => {
      const answer = await throughGateway(side, person, name, { ...place, ...args });
      return side.note(`${person.login}: gw_${name}`, answer);
    };
    const roleOf = ({ githubId: p_github_id }, p_role) => ({ p_github_id, p_role });
    const uses = async actor => {
      const answer = await actor.rpc('use_integration', {
        ...{ ...place, p_integration: CONNECTION, p_purpose: 'review' },
      });
      if (answer.status !== 200) refused(answer, 'forbidden');
      return answer.status === 200;
    };
    const waiting = async (actor = alice) =>
      (await actor.ask('unconfirmed_members', place)).people.map(({ person, role }) => [
        ...[person.login, role],
      ]);
    const confirm = (actor, person, more) =>
      actor.rpc('confirm_member', { ...place, p_github_id: Number(person.githubId), ...more });

    // Through the gateway: added, invited, and raised.
    const bob = await side.as(BOB_GITHUB);
    await gateway(ALICE_GITHUB, 'add_member', {
      ...{ ...roleOf(BOB_GITHUB, 'administrator'), p_login: BOB_GITHUB.login, p_name: 'Bob' },
    });
    await gateway(BOB_GITHUB, 'accept_organization');
    await bob.ask('sync_me');
    await gateway(ALICE_GITHUB, 'invite', { p_login: CAROL_GITHUB.login, p_role: 'analyst' });
    const carol = await side.as(CAROL_GITHUB);
    await carol.ask('sync_me');
    await carol.ask('accept_organization', place);
    assert.equal(await uses(octocat), true);
    await gateway(ALICE_GITHUB, 'set_role', roleOf(OCTOCAT, 'administrator'));
    const all = [
      ['bob-acme', 'administrator'],
      ['carol-beta', 'analyst'],
      ['octocat', 'administrator'],
    ];
    assert.deepEqual(await waiting(), all);
    assert.deepEqual(await waiting(carol), [all[1]]);
    for (const actor of [bob, carol, octocat]) assert.equal(await uses(actor), false);

    // Whom an unconfirmed administrator adds on the desktop is none either, and she confirms nobody.
    const dave = await join(side, bob, acme, DAVE);
    assert.equal(await uses(dave), false);
    for (const person of [BOB_GITHUB, DAVE]) refused(await confirm(bob, person), 'forbidden');
    refused(await bob.rpc('set_web_model', { ...place, p_choice: 1 }), 'forbidden');
    // Nor does she change where anything is sent; what changes nothing is answered.
    const row = { ...place, p_integration: CONNECTION };
    const connection = { p_connection: ANTHROPIC, p_secrets: { apiKey: SEALED } };
    const configuring = [
      ['save_integration', { ...row, ...connection, p_revision: 1 }],
      ['save_integration', { ...row, ...connection, p_revision: 0, p_integration: OTHER }],
      ['set_default_integration', row],
      ['set_setting', { ...place, ...DATA_CALLS.set_setting }],
      ['remove_integration', row],
      ['set_organization_model', row],
    ];
    const kept = await side.snapshot();
    for (const [name, args] of configuring) refused(await bob.rpc(name, args), 'forbidden');
    assert.equal(
      (await bob.ask('set_organization_model', { ...row, p_integration: null })).model,
      null,
    );
    assert.deepEqual(await side.snapshot(), kept);

    refused(await confirm(alice, BOB_GITHUB, { p_role: 'analyst' }), 'conflict');
    refused(await confirm(alice, { githubId: '999' }), 'not_found');
    await confirm(alice, BOB_GITHUB, { p_role: 'administrator' });
    await confirm(alice, BOB_GITHUB);
    assert.equal(await uses(bob), true);
    // Only the connections: PostgreSQL does not give the number of a refused setting or choice again.
    for (const [name, args] of configuring.slice(0, 3)) await bob.ask(name, args);
    await confirm(bob, CAROL_GITHUB);
    assert.equal(await uses(carol), true);
    // Back to what he was confirmed for. Raised by Alice herself, he is confirmed after that.
    await gateway(ALICE_GITHUB, 'set_role', roleOf(OCTOCAT, 'analyst'));
    assert.equal(await uses(octocat), true);
    await alice.ask('set_role', { ...place, ...roleOf(DAVE, 'viewer') });
    await alice.ask('set_role', { ...place, ...roleOf(DAVE, 'analyst') });
    assert.equal(await uses(dave), false);
    await confirm(alice, DAVE, { p_role: 'analyst' });
    assert.equal(await uses(dave), true);
    assert.deepEqual(await waiting(), []);
  },
);

given(
  'a GitHub organization, when its role is made higher through the web gateway and members join, leave and join again, then only the role that the link gives is confirmed, as a confirmed administrator gave it',
  async side => {
    const { alice, link, place } = await linkedWith(side, { role: 'analyst' });
    const [bob, octocat] = [BOB_GITHUB, OCTOCAT].map(numberOf);
    const waiting = async () =>
      (await alice.ask('unconfirmed_members', place)).people.map(({ person }) => person.githubId);
    const answered = (person, member) => record(side, link, [[person, member]]);
    const change = (name, args) =>
      throughGateway(side, ALICE_GITHUB, name, { ...place, ...args }).then(({ status }) =>
        assert.equal(status, 200),
      );
    assert.deepEqual(await waiting(), []);
    await change('set_github_role', { p_role: 'administrator' });
    await answered(BOB_GITHUB, true);
    assert.deepEqual(await waiting(), [bob]);
    // A role that was set for them is confirmed anew after each new join.
    await alice.ask('set_role', { ...place, p_github_id: octocat, p_role: 'viewer' });
    await change('set_role', { p_github_id: octocat, p_role: 'analyst' });
    await answered(OCTOCAT, false);
    await answered(OCTOCAT, true);
    assert.deepEqual(await waiting(), [bob, octocat]);
    await alice.ask('confirm_member', { ...place, p_github_id: octocat });
    assert.deepEqual(await waiting(), [bob]);
    await answered(OCTOCAT, false);
    await answered(OCTOCAT, true);
    assert.deepEqual(await waiting(), [bob, octocat]);
    // The role that the link gives, given again on the desktop.
    for (const p_role of ['viewer', 'administrator'])
      await alice.ask('set_github_role', { ...place, p_role });
    await answered(BOB_GITHUB, false);
    await answered(BOB_GITHUB, true);
    assert.deepEqual(await waiting(), [octocat]);
  },
);

given(
  'an administrator who is signed in to the web app, when they change the connections and the model there, then it is as on the desktop, everybody reads which app it was, and nobody else can',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB);
    // Raised by the project's owner, whose word confirms nobody.
    await side.quietly(acme, BOB_GITHUB, 'administrator');
    const place = { p_org: acme.id };
    const row = { ...place, p_integration: CONNECTION };
    const web = async (name, args, person = ALICE_GITHUB) => {
      const answer = await asPerson(side, person, name, { ...place, ...args });
      assert.equal(answer.status, 200, JSON.stringify(answer.body));
      return answer.body;
    };
    const saving = {
      ...{ ...row, p_revision: 0, p_connection: ANTHROPIC, p_secrets: { apiKey: SEALED } },
    };
    await web('save_integration', saving);
    await web('set_default_integration', row);
    const { model } = await web('set_organization_model', row);
    assert.equal((await web('allow_web_model', { p_choice: model.id })).allowed, true);
    refused(await asPerson(side, ALICE_GITHUB, 'save_integration', saving), 'conflict');

    const kept = await side.snapshot();
    const calls = [
      ['save_integration', { ...saving, p_revision: 1 }],
      ['remove_integration', row],
      ['set_default_integration', row],
      ['set_organization_model', { ...row, p_integration: null }],
      ['allow_web_model', { ...place, p_choice: model.id }],
      ['confirm_member', { ...place, p_github_id: numberOf(BOB_GITHUB), p_role: 'administrator' }],
    ];
    for (const [name, args] of calls) {
      for (const person of [BOB_GITHUB, OCTOCAT])
        refused(await asPerson(side, person, name, args), 'forbidden');
      refused(await asPerson(side, CAROL_GITHUB, name, args), 'not_member');
      refused(await asPerson(side, { githubId: 0 }, name, args), 'not_signed_in');
    }
    const asked = { p_actor: numberOf(BOB_GITHUB), ...place };
    refused(await side.service('svc_organization_state', asked), 'forbidden');
    const using = { p_integration: CONNECTION, p_purpose: 'test' };
    refused(await side.service('svc_use_integration', { ...asked, ...using }), 'forbidden');
    assert.deepEqual(await side.snapshot(), kept);

    const own = { ...asked, p_actor: numberOf(ALICE_GITHUB) };
    assert.equal((await side.service('svc_organization_state', own)).body.role, 'administrator');
    const { body: used } = await side.service('svc_use_integration', { ...own, ...using });
    assert.deepEqual(used.secrets, { apiKey: SEALED });
    assert.deepEqual((await alice.ask('received_secrets', place)).people, []);

    await alice.ask('save_integration', { ...saving, p_revision: 1, p_secrets: {} });
    await web('set_organization_model', { p_integration: null, p_from: model.id });
    await web('remove_integration', row);
    const { entries } = await octocat.ask('integration_history', row);
    assert.deepEqual(
      entries.map(({ kind, app }) => [kind, app]),
      [
        ['removed', 'web'],
        ['secret_ended', 'web'],
        ['organization_model_cleared', 'web'],
        ['default_cleared', null],
        ['saved', null],
        ['web_model_allowed', 'web'],
        ['organization_model_set', 'web'],
        ['default_set', 'web'],
        ['secret_set', 'web'],
        ['saved', 'web'],
      ],
    );
    const { removed } = await bob.ask('integrations', place);
    assert.deepEqual(removed, [
      {
        ...{ id: CONNECTION, provider: ANTHROPIC.provider, name: ANTHROPIC.name },
        ...{ by: { githubId: 1000001, login: 'alice-acme' }, at: entries[0].at, app: 'web' },
      },
    ]);
  },
);

given(
  'an administrator who is signed in to the web app, when they add, invite, raise and confirm people and connect a GitHub organization there, then whom the desktop would confirm is confirmed, by whom and where is told to administrators, and an unconfirmed one confirms nobody',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const web = async (name, args, person = ALICE_GITHUB) => {
      const { status, body } = await asPerson(side, person, name, { ...place, ...args });
      assert.equal(status, 200, JSON.stringify(body));
      return body;
    };
    const adding = (person, p_role) => ({
      ...{ p_github_id: numberOf(person), p_role, p_login: person.login, p_name: person.name },
    });
    const accept = async person => {
      const actor = await side.as(person);
      await actor.ask('sync_me');
      await actor.ask('accept_organization', place);
      return actor;
    };
    const told = async (actor = alice) => {
      const { people, confirmed } = await actor.ask('unconfirmed_members', place);
      const loginsOf = rows => rows?.map(({ person, app }) => [person.login, app ?? null]).sort();
      return { waiting: loginsOf(people), confirmed: loginsOf(confirmed) };
    };
    await web('add_member', adding(BOB_GITHUB, 'analyst'));
    await web('invite', { p_login: CAROL_GITHUB.login, p_role: 'analyst' });
    await accept(BOB_GITHUB);
    await accept(CAROL_GITHUB);
    const before = {
      waiting: [],
      confirmed: [
        ['bob-acme', 'web'],
        ['carol-beta', 'web'],
        ['octocat', null],
      ],
    };
    assert.deepEqual(await told(), before);
    assert.deepEqual(await told(octocat), { waiting: [], confirmed: undefined });

    // A higher role is confirmed by a step of its own, as on the desktop.
    const raised = { p_github_id: numberOf(OCTOCAT), p_role: 'administrator' };
    assert.equal(await web('set_role', raised), null);
    assert.deepEqual((await told()).waiting, [['octocat', null]]);
    await web('add_member', adding(DAVE, 'analyst'), OCTOCAT);
    await accept(DAVE);
    assert.deepEqual((await told()).waiting, [
      ['dave-acme', null],
      ['octocat', null],
    ]);
    const confirming = p_role =>
      asPerson(side, ALICE_GITHUB, 'confirm_member', { ...raised, ...place, p_role });
    refused(await confirming(null), 'invalid');
    refused(await confirming('analyst'), 'conflict');
    assert.equal((await confirming('administrator')).status, 200);
    assert.deepEqual(await told(), {
      waiting: [['dave-acme', null]],
      confirmed: [
        ['bob-acme', 'web'],
        ['carol-beta', 'web'],
        ['octocat', 'web'],
      ],
    });

    // The same is said of who joins through a GitHub organization that they connect with a ticket.
    await removeMember(alice, acme, DAVE);
    await side.gatewayQuery(
      statementOf('github_ticket', ALICE_GITHUB.githubId, { p_action: 'connect', p_org: acme.id }),
    );
    const corp = connecting(ALICE_GITHUB, acme, { p_role: 'viewer' });
    const connected = await side.service('svc_web_github_connect', corp);
    assert.equal(connected.status, 200, JSON.stringify(connected.body));
    await web('set_github_role', { p_role: 'analyst' });
    // Somebody new, whose username is not known before they sign in: whoever was removed does not come
    // back this way.
    const joining = { githubId: '1000009', login: 'erin-acme' };
    await record(side, await side.linkOf(acme), [[joining, true]]);
    assert.deepEqual(await told(), {
      waiting: [],
      confirmed: [
        [null, 'web'],
        ['bob-acme', 'web'],
        ['carol-beta', 'web'],
        ['octocat', 'web'],
      ],
    });

    // A lower role keeps the name. Whom the project's owner confirms after a change of the gateway's has none.
    await web('set_role', { ...raised, p_role: 'analyst' });
    for (const person of [BOB_GITHUB, CAROL_GITHUB, joining]) {
      const raising = { ...place, p_github_id: numberOf(person), p_role: 'administrator' };
      assert.equal((await throughGateway(side, ALICE_GITHUB, 'set_role', raising)).status, 200);
      await side.ownerConfirms(acme, person, 'administrator');
    }
    assert.deepEqual(await told(), { waiting: [], confirmed: [['octocat', 'web']] });
  },
);

// ── The cases: decisions ─────────────────────────────────────────────────────

/** What a decision is recorded about: finding `position` of the report, last decided by `from`. */
const about = (published, position = 0, from = null) => ({
  ...{ report: published.id, version: published.version },
  ...{ position, from },
});
/** The disposition of each decided finding of the organization, as '<report> <position>': text. */
const decided = answer =>
  Object.fromEntries(
    answer.reports.flatMap(({ id, findings }) =>
      findings.map(({ position, disposition }) => [`${id} ${position}`, disposition]),
    ),
  );

given(
  'a finding of a member’s report, when others decide it one after the other, then every member reads the same newest decision and its history, a decision from an older one is refused, and a closed one changes only with new evidence',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const carol = await join(side, alice, acme, CAROL_GITHUB, 'viewer');
    const place = { p_org: acme.id };
    const first = report('r-1');
    const second = report('r-2');
    for (const each of [first, second])
      assert.equal((await octocat.publish(acme, each)).status, 200);
    const record = (actor, findings, more) =>
      actor.rpc('record_decision', { ...place, p_findings: findings, p_decision: decision(more) });
    const read = actor => actor.ask('report_decisions', { ...place, p_report: 'r-1' });

    assert.deepEqual(await carol.ask('decisions', place), { change: 0, reports: [], next: null });
    assert.deepEqual((await read(carol)).decisions, []);
    assert.equal(await carol.ask('report_decisions', { ...place, p_report: 'nobodys' }), null);

    const one = await record(alice, [about(first)]);
    assert.equal(one.status, 200, JSON.stringify(one.body));
    assert.deepEqual(one.body.by, { githubId: 1000001, login: 'alice-acme' });
    const stale = await record(octocat, [about(first)]);
    refused(stale, 'conflict');
    assert.match(stale.body.message, /@alice-acme decided this after you opened it$/);
    refused(await record(carol, [about(first, 0, one.body.id)]), 'forbidden');

    // Closed on the evidence of the first decision and some of its own.
    const closing = {
      disposition: 'FALSE POSITIVE',
      safeBehavior: 'The router checks the caller.',
      evidence: [evidence({ path: 'src/router.js' }), evidence({ verified: false, quote: '' })],
      basis: [
        {
          claim: 'The router checks first.',
          evidence: [
            { decision: null, position: 0 },
            { decision: one.body.id, position: 0 },
          ],
        },
      ],
    };
    const two = await record(octocat, [about(first, 0, one.body.id)], closing);
    assert.equal(two.status, 200, JSON.stringify(two.body));
    const newest = two.body.id;
    const refutes = { decision: newest, position: 0 };
    const reopen = more => record(alice, [about(first, 0, newest)], { evidence: [evidence(more)] });
    for (const more of [
      { path: 'src/other.js' },
      { path: 'src/other.js', refutes: { decision: one.body.id, position: 0 } },
      { path: 'src/router.js', refutes, method: 'read it again' },
      { path: 'src/other.js', refutes: { decision: newest, position: 1 } },
      { path: 'src/other.js', refutes: { decision: 99, position: 0 } },
    ])
      refused(await reopen(more), 'invalid');
    const three = await reopen({ path: 'src/legacy.js', refutes });
    assert.equal(three.status, 200, JSON.stringify(three.body));
    const history = await read(carol);
    assert.deepEqual(history.findings, [
      {
        ...{ positions: [0], findingId: 'AR-001', title: history.findings[0].title },
        ...{ fingerprint: history.findings[0].fingerprint, alike: 1 },
        decisions: [one.body.id, newest, three.body.id],
      },
    ]);
    assert.deepEqual(
      history.decisions.map(each => each.disposition),
      ['TRUE POSITIVE', 'FALSE POSITIVE', 'TRUE POSITIVE'],
    );
    assert.deepEqual(await read(octocat), history);

    const {
      positions: [position],
      findingId,
      fingerprint,
    } = history.findings[0];
    const { id: decidedLast, disposition, by, at } = three.body;
    assert.deepEqual((await carol.ask('decisions', place)).reports[0].findings, [
      { position, findingId, fingerprint, decision: decidedLast, disposition, by, at },
    ]);

    // The same words in another report are another finding.
    assert.deepEqual(decided(await carol.ask('decisions', place)), { 'r-1 0': 'TRUE POSITIVE' });
    const fixed = { disposition: 'REMEDIATED' };
    const both = [about(second, 1), about(second)];
    refused(await record(alice, both, fixed), 'invalid');
    const proof = { ...fixed, evidence: [evidence({ kind: 'remediation' })] };
    assert.equal((await record(alice, both, proof)).status, 200);
    refused(await record(alice, [about(first, 1), about(second)], proof), 'conflict');
    assert.deepEqual(decided(await octocat.ask('decisions', place)), {
      'r-1 0': 'TRUE POSITIVE',
      'r-2 0': 'REMEDIATED',
      'r-2 1': 'REMEDIATED',
    });
    assert.equal((await carol.ask('organization_state', place)).changes.decisions, 4);
  },
);

given(
  'decided findings, when the report is published again, then only a finding that says exactly the same keeps its decision, wherever it stands now, and a deleted report has none',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const same = finding('AR-001');
    const old = report('r-1', {
      findings: [same, finding('AR-002'), finding('AR-003'), finding('AR-004')],
    });
    assert.equal((await octocat.publish(acme, old)).status, 200);
    const record = (published, position, from) =>
      alice.rpc('record_decision', {
        ...place,
        p_findings: [about(published, position, from)],
        p_decision: decision(),
      });
    for (const position of [0, 1, 2, 3]) assert.equal((await record(old, position)).status, 200);
    const next = report('r-1', {
      findings: [
        finding('AR-002', { severity: 'CRITICAL' }),
        finding('AR-003', { body: 'It says something else now.' }),
        same,
        same,
        finding('AR-005'),
        finding('AR-001', { body: 'It looks like the first one.' }),
      ],
    });
    assert.equal((await octocat.publish(acme, next)).status, 200);
    assert.deepEqual(decided(await octocat.ask('decisions', place)), {
      'r-1 2': 'TRUE POSITIVE',
      'r-1 3': 'TRUE POSITIVE',
    });
    const histories = async () =>
      (await octocat.ask('report_decisions', { ...place, p_report: 'r-1' })).findings.map(
        ({ positions, alike, decisions }) => [positions, alike, decisions],
      );
    assert.deepEqual(await histories(), [[[2, 3], 3, [1]]]);
    const late = await record(old, 1, 2);
    refused(late, 'conflict');
    assert.match(late.body.message, /this report was published again after you opened it$/);
    refused(await record(next, 0, 2), 'conflict');
    refused(await record(next, 9), 'not_found');
    // One that only looks the same has its own decisions; two that say the same share theirs.
    refused(await record(next, 5, 1), 'conflict');
    const { id: other } = (await record(next, 5)).body;
    const { id: newest } = (await record(next, 2, 1)).body;
    assert.deepEqual(await histories(), [
      [[2, 3], 3, [1, newest]],
      [[5], 3, [other]],
    ]);
    await octocat.ask('delete_report', { ...place, p_id: 'r-1' });
    assert.deepEqual((await octocat.ask('decisions', place)).reports, []);
    assert.equal(await octocat.ask('report_decisions', { ...place, p_report: 'r-1' }), null);
    refused(await record(next, 0), 'not_found');
  },
);

given(
  'decisions that are not as they must be, more than a limit allows, or in a suspended organization, when they are recorded, then each is refused and nothing is kept',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    const published = report('r-1');
    assert.equal((await octocat.publish(acme, published)).status, 200);
    const record = (p_decision, p_findings = [about(published)]) =>
      alice.rpc('record_decision', { ...place, p_findings, p_decision });
    const cites = (...list) => ({ basis: [{ claim: 'So it is.', evidence: list }] });
    const own = { decision: null, position: 0 };
    const before = await side.snapshot();
    for (const change of [
      ...[{ disposition: 'OPEN' }, { reason: ' ' }, { reason: 'x'.repeat(8001) }],
      ...[{ safeBehavior: null }, { disposition: 'FALSE POSITIVE' }, { evidence: {} }],
      { evidence: Array(101).fill(evidence()) },
      ...[
        ...[{ path: '' }, { path: 5 }, { line: 0 }, { line: 1.5 }, { quote: '' }, { method: ' ' }],
        ...[{ kind: '' }, { verified: 'yes' }, { verified: false }, { refutes: {} }],
        ...[{ quote: 'x'.repeat(12_001) }, { refutes: { decision: 1, position: 0 } }],
      ].map(more => ({ evidence: [evidence(more)] })),
      ...[
        { basis: [] },
        { basis: [{ claim: '', evidence: [own] }] },
        { basis: [{ claim: 'So.' }] },
      ],
      ...[cites(), cites(own, own), cites({ decision: null, position: 1 })],
      ...[cites({ decision: 1, position: 0 }), cites({ decision: null, position: '0' })],
      // Too much together, though each text may be that long.
      { evidence: Array(50).fill(evidence({ quote: 'x'.repeat(12_000) })) },
    ])
      refused(await record(decision(change)), 'invalid');
    refused(await record(null), 'invalid');
    for (const findings of [
      ...[null, {}, [], [null], [about(published), about(published)]],
      [{ ...about(published), more: 1 }],
      ...[[about(published, -1)], [about(published, 0, 'x')], Array(101).fill(about(published))],
    ])
      refused(await record(decision(), findings), 'invalid');
    refused(await record(decision(), [about(published, 0, 7)]), 'conflict');
    refused(await record(decision(), [about(report('r-9'))]), 'not_found');
    await side.suspend(acme);
    refused(await record(decision()), 'suspended');
    await octocat.ask('decisions', place);
    await side.suspend(acme, false);
    assert.deepEqual(await side.snapshot(), before);

    assert.equal((await record(decision())).status, 200);
    for (const [limit, value, most] of [
      ['decisions_per_org_per_day', 1, 5000],
      ['changes_per_group', 1, 100_000],
      // Room for one of these decisions, and not for a second.
      ['decision_bytes_per_org', 4000, 524_288_000],
      ['decision_bytes_per_person', 4000, 104_857_600],
      ['decision_bytes_per_report', 4000, 50_331_648],
      // One person's share of these is a third.
      ['decision_bytes_per_report', 12_000, 50_331_648],
      ['decisions_per_org_per_day', 3, 5000],
      ['changes_per_group', 3, 100_000],
    ]) {
      await side.settings({ [limit]: value });
      refused(await record(decision(), [about(published, 1)]), 'limit');
      await side.settings({ [limit]: most });
    }
  },
);

// ── The cases: access through a GitHub organization ──────────────────────────

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
/** The project's App, and two GitHub organizations with their installations of it. */
const APP = 424242;
const CORP = Object.freeze({ id: 9001, login: 'acme-corp', installation: 7001 });
const LABS = Object.freeze({ id: 9002, login: 'beta-labs', installation: 7002 });
const numberOf = person => Number(person.githubId);

/** GitHub proved to the Edge Function that person owns the GitHub organization; change edits the call. */
const connecting = (person, org, change = {}, github = CORP) => ({
  ...{ p_actor: numberOf(person), p_org: org.id, p_app: APP, p_role: 'administrator' },
  ...{ p_installation: github.installation, p_github_org: github.id, p_login: github.login },
  ...change,
});
const connect = (side, person, org, github = CORP, change = {}) =>
  side.service('svc_github_connect', connecting(person, org, change, github));
/**
 * GitHub's answers about people, [person, member] each, as the Edge Function records them: read `ago`
 * ms before now; installation is more of what GitHub said of the App there, or null when it is unknown.
 */
const recording = async (side, link, people, { ago = 0, app = APP, ...installation } = {}) => ({
  ...{ p_link: link, p_app: app, p_as_of: await side.time(ago) },
  p_installation: { state: 'active', login: CORP.login, ...installation },
  p_checks: people.map(([person, member]) => ({
    ...{ githubId: numberOf(person), member, login: member === null ? null : person.login },
  })),
});
const record = async (side, ...answers) => {
  const { status, body } = await side.service(
    'svc_github_record',
    await recording(side, ...answers),
  );
  assert.equal(status, 200, JSON.stringify(body));
  return body;
};
const NOTHING = Object.freeze({ joined: [], ended: [], refused: [], busy: false });

/** Alice's Acme, linked to acme-corp with this role, and the people of joined in it through GitHub. */
async function linkedWith(side, { role = 'administrator', joined = [OCTOCAT] } = {}) {
  const alice = await side.as(ALICE_GITHUB);
  await alice.ask('sync_me');
  const acme = await create(alice);
  assert.equal((await connect(side, ALICE_GITHUB, acme, CORP, { p_role: role })).status, 200);
  const link = await side.linkOf(acme);
  const said = await record(
    side,
    link,
    joined.map(person => [person, true]),
  );
  assert.equal(said.joined.length, joined.length);
  const actors = [];
  for (const person of joined) {
    const actor = await side.as(person);
    await actor.ask('sync_me');
    actors.push(actor);
  }
  return { alice, acme, link, place: { p_org: acme.id }, actors };
}
/** What a person's sync says of their organizations: [the ids listed, the ids paused, lastOrgId]. */
async function standing(actor) {
  const { organizations, paused, lastOrgId } = await actor.ask('sync_me');
  return [organizations.map(({ id }) => id), paused.map(({ id }) => id), lastOrgId];
}

given(
  'an organization without a link, when it is connected, read, changed and disconnected, then every member reads the same link, and only a lasting administrator changes it',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const place = { p_org: acme.id };
    assert.deepEqual(await alice.ask('github_link', place), { link: null, mayChange: true });
    assert.deepEqual(await octocat.ask('github_link', place), { link: null, mayChange: false });
    refused(await alice.rpc('set_github_role', { ...place, p_role: 'viewer' }), 'not_found');
    refused(await alice.rpc('unlink_github', place), 'not_found');

    for (const change of [
      ...[{ p_app: 0 }, { p_installation: null }, { p_github_org: -1 }, { p_login: null }],
      ...[{ p_login: 'acme_corp' }, { p_role: null }, { p_role: 'owner' }],
    ])
      refused(await connect(side, ALICE_GITHUB, acme, CORP, change), 'invalid');
    refused(await connect(side, ALICE_GITHUB, acme, CORP, { p_actor: 0 }), 'not_signed_in');
    refused(await connect(side, OCTOCAT, acme), 'forbidden');
    refused(await connect(side, BOB_GITHUB, acme), 'not_member');
    await side.suspend(acme);
    refused(await connect(side, ALICE_GITHUB, acme), 'suspended');
    await side.suspend(acme, false);

    const { body: linked } = await connect(side, ALICE_GITHUB, acme);
    assert.match(linked.link.linkedAt, TIME);
    assert.deepEqual(linked, {
      link: {
        githubOrganization: { id: 9001, login: 'acme-corp' },
        defaultRole: 'administrator',
        linkedBy: { githubId: 1000001, login: 'alice-acme' },
        ...{ linkedAt: linked.link.linkedAt, suspended: false, refusedSince: null },
      },
      mayChange: true,
    });
    assert.deepEqual(await octocat.ask('github_link', place), { ...linked, mayChange: false });
    refused(await alice.rpc('set_github_role', { ...place, p_role: 'owner' }), 'invalid');
    for (const p_role of ['analyst', 'analyst'])
      assert.deepEqual(await alice.ask('set_github_role', { ...place, p_role }), {
        ...linked,
        link: { ...linked.link, defaultRole: 'analyst' },
      });
    assert.deepEqual(await alice.ask('unlink_github', place), { link: null, mayChange: true });
  },
  { web: true },
);

given(
  'someone who says who they are and tries to connect, when they do so again and again, then one try in 5 seconds and 10 in an hour are let through',
  async side => {
    const { alice, acme } = await acmeWith(side);
    const place = { p_org: acme.id };
    const tries = () => alice.rpc('github_caller', place);
    for (let n = 0; n < 10; n += 1) {
      assert.deepEqual((await tries()).body, { githubId: 1000001 });
      if (!n) refused(await tries(), 'limit');
      await side.later(5000);
    }
    refused(await tries(), 'limit');
    assert.deepEqual(await alice.ask('github_caller'), { githubId: 1000001 });
    await side.later(HOUR);
    await alice.ask('github_caller', place);
    await side.later(MINUTE);
    await side.suspend(acme);
    refused(await tries(), 'suspended');
    await side.suspend(acme, false);
    await connect(side, ALICE_GITHUB, acme);
    refused(await tries(), 'conflict');
  },
);

given(
  'the web app, when it asks what a person may do in an organization, then it hears of every change at once, and one who is not in hears nothing of it',
  async side => {
    const { alice, acme, link, actors } = await linkedWith(side, { joined: [BOB_GITHUB] });
    /** As the gateway asks: for several people and organizations in one statement. */
    const accesses = async (...asked) => {
      const questions = asked.map(([{ githubId }, org = acme.id]) => ({ githubId, org }));
      const rows = await side.gatewayQuery(accessStatement(questions));
      return rows.map(({ result }) => side.note('access', result));
    };
    const access = async (...asked) => (await accesses(asked))[0];
    const named = { slug: 'acme', name: 'Acme' };
    const as = (role, suspended = false) => ({ access: 'member', role, suspended, ...named });
    assert.deepEqual(await access(ALICE_GITHUB), as('administrator'));
    assert.deepEqual(await access(BOB_GITHUB), as('administrator'));
    assert.ok(link && actors.length);
    const lost = { access: 'lost' };
    assert.deepEqual(
      await accesses([CAROL_GITHUB], [BOB_GITHUB], [ALICE_GITHUB, NO_ORG], [ALICE_GITHUB]),
      [lost, as('administrator'), lost, as('administrator')],
    );

    await join(side, alice, acme, CAROL_GITHUB, 'viewer', { accept: false });
    assert.deepEqual(await access(CAROL_GITHUB), { access: 'not_accepted', ...named });
    await side.suspend(acme);
    assert.deepEqual(await access(ALICE_GITHUB), as('administrator', true));
    await side.suspend(acme, false);
    await side.later(2 * HOUR);
    assert.deepEqual(await access(BOB_GITHUB), { access: 'paused', ...named });
    assert.deepEqual(await access(ALICE_GITHUB), as('administrator'));
    await alice.ask('delete_organization', { p_org: acme.id });
    assert.deepEqual(await access(ALICE_GITHUB), { access: 'lost' });
  },
);

given(
  'the web app’s tickets, when they are given and used, then each is for one person, one action and one use, and a new one ends the one before',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    assert.ok(alice && octocat);
    const ask = async (person, args) => {
      try {
        const [{ result }] = await side.gatewayQuery(
          statementOf('github_ticket', person.githubId, args),
        );
        return result.ticket;
      } catch (error) {
        return side.note('refused', `${error.code} ${error.message}`);
      }
    };
    const use = ticket => side.service('svc_github_ticket', { p_ticket: ticket });
    const NOT_VALID = 'forbidden: this ticket is not valid; ask for a new one';
    const isRefused = async ticket => assert.equal((await use(ticket)).body.message, NOT_VALID);

    const first = await ask(OCTOCAT, { p_action: 'check' });
    assert.match(first, /^[0-9a-f]{64}$/);
    const second = await ask(OCTOCAT, { p_action: 'check' });
    const status = await ask(OCTOCAT, { p_action: 'status' });
    await isRefused(first);
    const { body } = await use(second);
    assert.deepEqual(body, { githubId: 583231, action: 'check', organization: null });
    await isRefused(second);
    await side.later(61_000);
    await isRefused(status);
    for (const nonsense of ['', 'x', 'A'.repeat(64), null]) await isRefused(nonsense);

    for (const args of [
      { p_action: 'connect' },
      { p_action: 'check', p_org: acme.id },
      { p_action: 'remove' },
      { p_action: null },
    ])
      assert.match(await ask(ALICE_GITHUB, args), /^P0001 invalid: /);
    const toAcme = { p_action: 'connect', p_org: acme.id };
    assert.match(await ask(OCTOCAT, toAcme), /^42501 forbidden: /);
    assert.match(await ask(BOB_GITHUB, toAcme), /^42501 not_member: /);
    const forAcme = (await use(await ask(ALICE_GITHUB, toAcme))).body;
    assert.deepEqual(forAcme, { githubId: 1000001, action: 'connect', organization: acme.id });
    assert.match(await ask(ALICE_GITHUB, toAcme), /^P0001 limit: /);

    // What is connected with it gives nobody a confirmed role, also when it is raised on the desktop.
    const role = { p_role: 'analyst' };
    assert.equal((await connect(side, ALICE_GITHUB, acme, CORP, role)).status, 200);
    const link = await side.linkOf(acme);
    await record(side, link, [[BOB_GITHUB, true]]);
    await alice.ask('set_github_role', { p_org: acme.id, p_role: 'administrator' });
    await record(side, link, [[CAROL_GITHUB, true]]);
    const { people } = await alice.ask('unconfirmed_members', { p_org: acme.id });
    assert.deepEqual(people.map(({ person }) => person.githubId).sort(), [
      ...[BOB_GITHUB, CAROL_GITHUB].map(numberOf).sort(),
    ]);
  },
);

given(
  'the functions of the Edge Function, when a person calls them, or the service calls one of the desktop, then permission is denied, and other arguments are no function',
  async side => {
    const { alice, link, place } = await linkedWith(side, { joined: [] });
    const calls = {
      svc_github_candidates: { p_actor: 1000001, p_scope: 'mine' },
      svc_github_scanned: { p_actor: 1000001, p_position: null, p_done: true },
      svc_github_record: await recording(side, link, [[OCTOCAT, true]]),
    };
    for (const [name, args] of Object.entries(calls)) {
      refused(await alice.rpc(name, args), '42501', 403);
      refused(await side.service(name, { ...args, p_more: 1 }), 'PGRST202', 404);
    }
    refused(await side.service('github_link', place), '42501', 403);
    refused(await side.service('svc_github_candidates', { p_actor: 1000001 }), 'PGRST202', 404);
    for (const [change, code] of [
      [{ p_link: 'none' }, '22P02'],
      [{ p_app: 'none' }, '22P02'],
      [{ p_as_of: 'yesterday, or so' }, '22007'],
    ])
      refused(
        await side.service('svc_github_record', { ...calls.svc_github_record, ...change }),
        code,
        400,
      );
    refused(
      await side.service('svc_github_scanned', { ...calls.svc_github_scanned, p_done: 'maybe' }),
      '22P02',
      400,
    );
  },
);

given(
  'a GitHub organization that is linked, when another organization is connected to it, or a limit is reached, then it is refused, and only a new installation of the App takes it over',
  async side => {
    const { alice, acme, place, actors } = await linkedWith(side);
    const beta = await create(alice, 'Beta');
    const said = await connect(side, ALICE_GITHUB, beta);
    refused(said, 'conflict');
    assert.equal(JSON.stringify(said).includes('Acme'), false);
    refused(await connect(side, ALICE_GITHUB, beta, CORP, { p_app: 5 }), 'conflict');
    refused(await connect(side, ALICE_GITHUB, acme, LABS), 'conflict');
    for (const [limit, value, most] of [
      ['github_links_per_person', 1, 3],
      ['github_links_per_project', 1, 200],
      ['daily_new_github_links', 1, 20],
      // One person's share of this is a third.
      ['daily_new_github_links', 3, 20],
    ]) {
      await side.settings({ [limit]: value });
      const limited = await connect(side, ALICE_GITHUB, beta, LABS);
      refused(limited, 'limit');
      assert.doesNotMatch(limited.body.message, /connected 1 GitHub organizations in/);
      await side.settings({ [limit]: most });
    }

    const again = { ...CORP, installation: 7009 };
    // The link it takes over counts toward no limit but the day's.
    await side.settings({ github_links_per_person: 1, github_links_per_project: 1 });
    assert.equal((await connect(side, ALICE_GITHUB, beta, again)).status, 200);
    assert.equal((await alice.ask('github_link', place)).link, null);
    assert.deepEqual(await standing(actors[0]), [[], [], null]);
  },
);

given(
  'members of a linked GitHub organization, when GitHub answers about them, then who is one is in at once, and nobody else leaves a trace',
  async side => {
    const { alice, acme, link, place } = await linkedWith(side, { role: 'analyst', joined: [] });
    const carol = await join(side, alice, acme, CAROL_GITHUB, 'viewer');
    const dave = await join(side, alice, acme, DAVE, 'viewer', { accept: false });
    assert.deepEqual(
      await record(side, link, [
        ...[
          [OCTOCAT, true],
          [BOB_GITHUB, false],
        ],
        ...[
          [CAROL_GITHUB, false],
          [DAVE, true],
        ],
      ]),
      { ...NOTHING, joined: [583231] },
    );
    const octocat = await side.as(OCTOCAT);
    const [entry] = (await octocat.ask('sync_me')).organizations;
    assert.deepEqual(entry, {
      ...{ id: acme.id, slug: 'acme', name: 'Acme', role: 'analyst', accepted: true },
      ...{ opened: false, suspended: false, addedBy: null, addedAt: entry.addedAt },
      ...{ createdAt: acme.createdAt, via: 'github_organization', lasting: false },
    });
    const listed = async actor =>
      (await actor.ask('members', place)).members.map(each => [each.login, each.via, each.paused]);
    assert.deepEqual(await listed(alice), [
      ['alice-acme', 'creator', false],
      ['carol-beta', 'github_account', false],
      ['dave-acme', 'github_account', false],
      ['octocat', 'github_organization', false],
    ]);
    assert.deepEqual(
      (await listed(carol)).map(([, , paused]) => paused),
      [null, null, null, null],
    );
    // Joined with the link's role of that moment, and in for good neither way.
    await alice.ask('set_github_role', { ...place, p_role: 'viewer' });
    assert.equal((await octocat.ask('organization_state', place)).role, 'analyst');
    await dave.ask('decline_organization', place);
    assert.deepEqual(await record(side, link, [[DAVE, true]]), NOTHING);
    assert.deepEqual(await record(side, link, [[OCTOCAT, false]]), { ...NOTHING, ended: [583231] });
    assert.deepEqual(await standing(octocat), [[], [], null]);
  },
);

given(
  'an administrator through GitHub, when they manage the organization, then all is theirs but its deletion, its link and every way to a lasting administrator',
  async side => {
    const { alice, acme, place, actors } = await linkedWith(side, {
      joined: [OCTOCAT, BOB_GITHUB],
    });
    const [octocat, bob] = actors;
    const carol = await join(side, alice, acme, CAROL_GITHUB, 'viewer');
    const setRole = (actor, person, p_role) =>
      actor.rpc('set_role', { ...place, p_github_id: numberOf(person), p_role });
    const addDave = p_role => ({
      ...{ ...place, p_github_id: numberOf(DAVE), p_login: DAVE.login, p_name: DAVE.name, p_role },
    });
    assert.equal((await octocat.ask('github_link', place)).mayChange, false);
    for (const [name, args] of [
      ...[
        ['delete_organization', place],
        ['unlink_github', place],
        ['github_caller', place],
      ],
      ['set_github_role', { ...place, p_role: 'viewer' }],
      ['add_member', addDave('administrator')],
      ['invite', { ...place, p_login: 'dave-acme', p_role: 'administrator' }],
    ])
      refused(await octocat.rpc(name, args), 'forbidden');
    refused(await setRole(octocat, CAROL_GITHUB, 'administrator'), 'forbidden');
    refused(await setRole(octocat, ALICE_GITHUB, 'administrator'), 'forbidden');

    // Alice is the only one who counts as the last administrator.
    refused(await setRole(octocat, ALICE_GITHUB, 'analyst'), 'last_admin');
    refused(await alice.rpc('leave_organization', place), 'last_admin');
    assert.equal((await setRole(octocat, CAROL_GITHUB, 'analyst')).status, 204);
    assert.equal((await setRole(octocat, BOB_GITHUB, 'viewer')).status, 204);
    refused(await bob.rpc('invite', { ...place, p_login: 'x', p_role: 'viewer' }), 'forbidden');
    assert.equal((await setRole(octocat, BOB_GITHUB, 'administrator')).status, 204);
    const added = await octocat.ask('add_member', addDave('analyst'));
    assert.deepEqual([added.accepted, added.paused], [false, false]);
    await octocat.ask('invite', { ...place, p_login: 'someone', p_role: 'viewer' });
    // What they granted ends with them.
    await octocat.ask('leave_organization', place);
    const { members, invitations } = await alice.ask('members', place);
    assert.deepEqual(
      [members.map(({ login }) => login), invitations],
      [['alice-acme', 'bob-acme', 'carol-beta'], []],
    );
    await carol.ask('organization_state', place);
  },
);

given(
  'people whom GitHub calls members, when they were removed or have an invitation, or there is no room, then they do not join, and who comes back has the role an administrator set',
  async side => {
    const { alice, acme, link, place } = await linkedWith(side);
    const both = [[OCTOCAT, true]];
    await alice.ask('set_role', { ...place, p_github_id: 583231, p_role: 'viewer' });
    for (const said of [
      { ended: [583231], member: false },
      { joined: [583231], member: true },
    ]) {
      const { member, ...expected } = said;
      const answer = await record(side, link, [[OCTOCAT, member]]);
      assert.deepEqual(answer, { ...NOTHING, ...expected });
    }
    const [, octocat] = (await alice.ask('members', place)).members;
    assert.deepEqual([octocat.login, octocat.role], ['octocat', 'viewer']);
    await removeMember(alice, acme, OCTOCAT);
    assert.deepEqual(await record(side, link, both), NOTHING);

    await alice.ask('invite', { ...place, p_login: 'bob-acme', p_role: 'viewer' });
    const refusals = async person => (await record(side, link, [[person, true]])).refused;
    assert.deepEqual(await refusals(BOB_GITHUB), [{ githubId: 1000002, reason: 'invited' }]);
    const bob = await side.as(BOB_GITHUB);
    assert.equal((await bob.ask('sync_me')).organizations[0].accepted, false);
    await side.settings({ members_per_org: 2 });
    assert.deepEqual(await refusals(CAROL_GITHUB), [{ githubId: 1000003, reason: 'full' }]);
    await side.settings({ members_per_org: 500, daily_new_people: 1 });
    assert.deepEqual(await refusals(CAROL_GITHUB), [{ githubId: 1000003, reason: 'limit' }]);
    await side.settings({ daily_new_people: 5000 });
    assert.deepEqual(await refusals(CAROL_GITHUB), []);
  },
);

given(
  'members through GitHub, when an administrator adds or invites them, then they are lasting members at once, with the chosen role, and nobody does that for themselves',
  async side => {
    const { alice, link, place, actors } = await linkedWith(side, {
      joined: [OCTOCAT, BOB_GITHUB],
    });
    const [octocat] = actors;
    const adding = { ...place, p_github_id: 583231, p_login: 'octocat', p_name: 'x' };
    await octocat.ask('open_organization', place);
    refused(await octocat.rpc('add_member', { ...adding, p_role: 'viewer' }), 'conflict');
    await octocat.ask('invite', { ...place, p_login: 'octocat', p_role: 'viewer' });
    const own = (await (await side.as(OCTOCAT)).ask('sync_me')).organizations[0];
    assert.deepEqual([own.role, own.lasting], ['administrator', false]);

    // They have their place already.
    await side.settings({ members_per_org: 3 });
    const row = await alice.ask('add_member', { ...adding, p_role: 'administrator' });
    assert.deepEqual(
      [row.githubId, row.name, row.via, row.accepted, row.paused],
      [583231, 'The Octocat', 'github_account', true, false],
    );
    await alice.ask('invite', { ...place, p_login: 'bob-acme', p_role: 'analyst' });
    const [bound] = (await (await side.as(BOB_GITHUB)).ask('sync_me')).organizations;
    assert.deepEqual(
      [bound.role, bound.via, bound.lasting, bound.accepted, bound.opened],
      ['analyst', 'github_login', true, true, false],
    );
    assert.deepEqual(
      await record(side, link, [
        [OCTOCAT, false],
        [BOB_GITHUB, false],
      ]),
      NOTHING,
    );
    const { organizations, lastOrgId } = await octocat.ask('sync_me');
    assert.deepEqual([organizations[0].opened, lastOrgId], [true, place.p_org]);
    await alice.ask('leave_organization', place);
    await octocat.ask('unlink_github', place);
  },
);

given(
  'a member through GitHub, when GitHub’s last answer grows old, then the membership pauses, is told from one that ended, and goes on with the next answer',
  async side => {
    const { alice, acme, link, place, actors } = await linkedWith(side);
    const [octocat] = actors;
    await octocat.ask('open_organization', place);
    const [published, own] = [report('r-1'), report('r-2')];
    assert.equal((await alice.publish(acme, published)).status, 200);
    const file = fileName(acme, published);
    assert.equal((await octocat.download(file)).status, 200);
    const active = [[acme.id], [], openedLast(side, acme)];
    const paused = [[], [acme.id], null];
    const over = [[], [], null];
    await side.later(59 * MINUTE);
    assert.deepEqual(await standing(octocat), active);
    await side.later(MINUTE);
    assert.deepEqual(await standing(octocat), paused);
    for (const [name, args] of Object.entries(EVERY_CALL))
      refused(await octocat.rpc(name, { ...place, ...args }), 'not_member');
    assert.equal((await octocat.download(file)).code, 'NoSuchKey');
    deniedByStorage(await octocat.upload(fileName(acme, own)));
    const { members } = await alice.ask('members', place);
    assert.deepEqual(
      members.map(each => [each.login, each.paused]),
      [
        ['alice-acme', false],
        ['octocat', true],
      ],
    );

    // GitHub is asked and does not answer: the last yes is good for a day.
    await record(side, link, [[OCTOCAT, null]], { state: 'active' });
    assert.deepEqual(await standing(octocat), active);
    assert.equal((await octocat.download(file)).status, 200);
    await side.later(HOUR);
    assert.deepEqual(await standing(octocat), paused);
    await record(side, link, [[OCTOCAT, true]]);
    assert.deepEqual(await standing(octocat), active);
    await side.later(24 * HOUR);
    await record(side, link, [[OCTOCAT, null]]);
    assert.deepEqual(await standing(octocat), paused);
    await record(side, link, [[OCTOCAT, true]]);
    assert.deepEqual(await standing(octocat), active);

    // Busy: a no counts at once, and the next answer ends the membership.
    const held = await side.busy(acme);
    assert.deepEqual(await record(side, link, [[OCTOCAT, false]]), { ...NOTHING, busy: true });
    await held.end();
    assert.deepEqual(await standing(octocat), over);
    assert.equal((await alice.ask('members', place)).members.length, 2);
    assert.deepEqual(await record(side, link, [[OCTOCAT, false]]), { ...NOTHING, ended: [583231] });

    // A suspension does too, and an answer that was read before it does not undo it.
    const yes = [[OCTOCAT, true]];
    await record(side, link, yes);
    await side.later(2 * MINUTE);
    const heldAgain = await side.busy(acme);
    const suspended = { state: 'suspended' };
    assert.deepEqual(await record(side, link, [], suspended), { ...NOTHING, busy: true });
    // Seen suspended again later: what was read between the two does not count either.
    await side.later(2 * MINUTE);
    assert.deepEqual(await record(side, link, [], suspended), { ...NOTHING, busy: true });
    await heldAgain.end();
    assert.deepEqual(await record(side, link, yes, { ago: MINUTE }), NOTHING);
    const unsure = { state: null, login: null, refused: true };
    assert.deepEqual(await record(side, link, [[OCTOCAT, null]], unsure), NOTHING);
    assert.deepEqual(await standing(octocat), paused);
    // But a no from before it is kept, also when the App is used again.
    assert.deepEqual(await record(side, link, [[OCTOCAT, false]], { ago: MINUTE }), NOTHING);
    assert.deepEqual(await standing(octocat), over);
    assert.deepEqual(await record(side, link, [], suspended), { ...NOTHING, ended: [583231] });
  },
  { web: true },
);

given(
  'answers that are malformed, late or of another App, when they are recorded, then they are refused or change nothing, but a late one counts for who has no newer answer',
  async side => {
    const { alice, link, place } = await linkedWith(side);
    const good = await recording(side, link, [[OCTOCAT, false]]);
    const [check] = good.p_checks;
    const before = await side.snapshot();
    for (const change of [
      ...[{ p_as_of: null }, { p_as_of: await side.time(-HOUR) }, { p_installation: null }],
      ...[{ p_as_of: await side.time(11 * MINUTE) }, { p_installation: {} }, { p_checks: null }],
      ...[
        ...[{ state: 'off' }, { login: 5 }, { login: 'a_b' }, { refused: 'yes' }],
        ...[
          { state: null, login: null },
          { state: null, login: null, refused: false },
        ],
        ...[
          { state: null, refused: true },
          { state: null, login: null, refused: true },
        ],
      ].map(more => ({ p_installation: { ...good.p_installation, ...more } })),
      ...[{}, [null], [check, check], Array(51).fill(check)].map(p_checks => ({ p_checks })),
      ...[
        ...[{ githubId: '583231' }, { githubId: 0 }, { member: 'no' }, { member: undefined }],
        ...[{ login: 5 }, { login: 'a b' }, { member: true, login: null }],
      ].map(more => ({ p_checks: [{ ...check, ...more }] })),
    ])
      refused(await side.service('svc_github_record', { ...good, ...change }), 'invalid');
    refused(
      await side.service('svc_github_record', { ...good, p_link: crypto.randomUUID() }),
      'not_found',
    );
    const no = [[OCTOCAT, false]];
    assert.deepEqual(await record(side, link, no, { app: 5, state: 'gone' }), NOTHING);
    for (const state of ['active', 'suspended', 'gone'])
      assert.deepEqual(await record(side, link, no, { state, ago: 9 * MINUTE }), NOTHING);
    assert.deepEqual(await side.snapshot(), before);

    // One without the state of the installation notes only that nobody answered.
    const unknown = await recording(side, link, [[OCTOCAT, null]]);
    assert.deepEqual(
      (await side.service('svc_github_record', { ...unknown, p_installation: null })).body,
      NOTHING,
    );
    const shown = await alice.ask('github_link', place);
    const late = { ago: 9 * MINUTE, login: 'Acme-Before', refused: true };
    assert.deepEqual(await record(side, link, [[BOB_GITHUB, true]], late), {
      ...{ ...NOTHING, joined: [1000002] },
    });
    assert.deepEqual(await alice.ask('github_link', place), shown);
    await alice.ask('unlink_github', place);
    assert.deepEqual(await record(side, link, [[OCTOCAT, true]]), NOTHING);
  },
);

given(
  'the App on GitHub, when it may not read the members, is renamed, suspended, used again or uninstalled, then the link says so, and the memberships through it end with a suspension and the uninstall',
  async side => {
    const { alice, link, place, actors } = await linkedWith(side, { role: 'viewer' });
    const [octocat] = actors;
    const yes = [[OCTOCAT, true]];
    const read = async actor => {
      const { link: now } = await actor.ask('github_link', place);
      return now && [now.githubOrganization.login, now.suspended, now.refusedSince !== null];
    };
    const unsure = { state: null, login: null, refused: true };
    for (const refusal of [unsure, { refused: true }]) {
      await record(side, link, yes);
      await record(side, link, [[OCTOCAT, null]], { ...refusal, ago: MINUTE });
      await record(side, link, [[OCTOCAT, null]], { ...refusal, app: 5 });
      assert.deepEqual(await read(alice), ['acme-corp', false, false], 'late, or of another App');
      await record(side, link, [[OCTOCAT, null]], refusal);
      assert.deepEqual(await read(alice), ['acme-corp', false, true]);
      assert.deepEqual(await read(octocat), ['acme-corp', false, false], 'for administrators only');
    }
    await record(side, link, [], { login: 'Acme-Group' });
    assert.deepEqual(await read(alice), ['Acme-Group', false, true]);
    await record(side, link, yes);
    assert.deepEqual(await read(alice), ['acme-corp', false, false]);

    // GitHub refuses a suspended App too: the suspension takes the place of the refusal.
    await record(side, link, [[OCTOCAT, null]], unsure);
    const ended = { ...NOTHING, ended: [583231] };
    assert.deepEqual(await record(side, link, yes, { state: 'suspended' }), ended);
    assert.deepEqual(await record(side, link, [], { state: 'suspended' }), NOTHING);
    assert.deepEqual(await record(side, link, [[OCTOCAT, null]], unsure), NOTHING);
    assert.deepEqual(await read(alice), ['acme-corp', true, false]);
    assert.deepEqual(await record(side, link, yes), { ...NOTHING, joined: [583231] });
    assert.deepEqual(await record(side, link, [], { state: 'gone', login: null }), ended);
    assert.equal(await read(alice), null);
    assert.deepEqual(await standing(octocat), [[], [], null]);
  },
);

given(
  'a linked organization with connections and members through GitHub, when it is deleted, then its link and those memberships end, and the GitHub organization is free',
  async side => {
    const { alice, acme, place, actors } = await linkedWith(side);
    await actors[0].ask('open_organization', place);
    await actors[0].ask('invite', { ...place, p_login: 'someone', p_role: 'viewer' });
    await alice.ask('save_integration', {
      ...{ ...place, ...DATA_CALLS.save_integration, p_secrets: { token: SEALED } },
    });
    await alice.ask('delete_organization', place);
    assert.deepEqual(await standing(actors[0]), [[], [], null]);
    refused(await connect(side, ALICE_GITHUB, acme), 'not_member');
    assert.equal((await connect(side, ALICE_GITHUB, await create(alice, 'Beta'))).status, 200);
  },
);

given(
  'links and people whose answers grow old, when members and a newcomer ask whom to ask GitHub about, then each person is handed out once, and a look at all links goes on only as it is worked off',
  async side => {
    const { alice, link } = await linkedWith(side, { joined: [OCTOCAT, BOB_GITHUB] });
    const beta = await create(alice, 'Beta');
    await connect(side, ALICE_GITHUB, beta, LABS);
    const candidates = async (person, p_scope = 'mine', options) => {
      const args = { p_actor: numberOf(person), p_scope };
      const { status, body } = await side.service('svc_github_candidates', args, options);
      assert.equal(status, 200, JSON.stringify(body));
      return body;
    };
    const people = async person => (await candidates(person)).links.map(each => each.people);
    for (const [p_actor, p_scope, code] of [
      ...[
        [583231, null, 'invalid'],
        [583231, 'every', 'invalid'],
      ],
      [0, 'mine', 'not_signed_in'],
    ])
      refused(await side.service('svc_github_candidates', { p_actor, p_scope }), code);

    assert.deepEqual(await people(OCTOCAT), [], 'just answered');
    await side.later(6 * MINUTE);
    const due = await candidates(OCTOCAT);
    assert.match(due.asOf, TIME);
    assert.deepEqual(due, {
      ...{ asOf: due.asOf, throttled: false, more: false, position: null },
      links: [
        {
          ...{ id: link, appId: APP, installationId: CORP.installation, githubOrgId: CORP.id },
          people: [583231],
        },
      ],
    });
    assert.deepEqual(await people(OCTOCAT), [[]], 'claimed; the installation is due');
    await side.later(5 * MINUTE);
    const { links } = await candidates(OCTOCAT, 'all', { note: false });
    assert.deepEqual(
      links.map(each => [each.people, each.join]),
      [
        [[583231, 1000002], undefined],
        [[583231], true],
      ],
      'their own link, and one they may join',
    );
    await record(side, link, [
      [OCTOCAT, true],
      [BOB_GITHUB, true],
    ]);
    assert.deepEqual(await people(BOB_GITHUB), []);

    // Links come in the order of their ids, which differs from project to project: not noted.
    const all = () => candidates(CAROL_GITHUB, 'all', { note: false });
    const report = (p_position, p_done = true) =>
      side.service(
        'svc_github_scanned',
        { p_actor: numberOf(CAROL_GITHUB), p_position, p_done },
        { note: false },
      );
    const summary = ({ links, more, throttled }) => [
      links.map(each => [each.githubOrgId, each.people]).sort(([a], [b]) => a - b),
      more,
      throttled,
    ];
    const both = [CORP.id, LABS.id].map(id => [id, [1000003]]);
    const first = await all();
    assert.deepEqual(summary(first), [both, false, false]);
    assert.equal(first.position, first.links[1].id);
    assert.deepEqual(summary(await all()), [[], true, true], 'nobody said it was asked about');
    await side.later(15_000);
    assert.deepEqual(summary(await all()), [both, false, false]);
    assert.equal((await report(first.links[0].id)).status, 204, 'one link is left');
    assert.deepEqual(summary(await all()), [[], true, true]);
    await side.later(2000);
    const rest = await all();
    assert.deepEqual(
      rest.links.map(({ id }) => id),
      [first.position],
    );
    await report(rest.position);
    assert.deepEqual(summary(await all()), [[], false, true]);
    await report(null);
    await side.later(5 * MINUTE);
    assert.deepEqual(summary(await all()), [both, false, false]);
    await report(first.position);
    // A link made since that look began is worth a new one.
    await alice.ask('unlink_github', { p_org: beta.id });
    await connect(side, ALICE_GITHUB, beta, LABS);
    assert.deepEqual(summary(await all()), [both, false, false]);
  },
);

given(
  'the real Edge Function in front of the project, when an owner connects and people check, then who is a member of the GitHub organization is in, and who has left it is out',
  async side => {
    const alice = await side.as(ALICE_GITHUB);
    await alice.ask('sync_me');
    const acme = await create(alice);
    const octocat = await side.as(OCTOCAT);
    const bob = await side.as(BOB_GITHUB);
    const { github, ask } = await githubFunction({
      ...side.config,
      ...{ fetchImpl: side.fetchImpl, now: side.now },
    });
    const corp = github.organization({ login: 'acme-corp' });
    github.member(corp, ALICE_GITHUB, { role: 'admin' });
    github.member(corp, OCTOCAT);
    const asks = async (actor, body) =>
      side.note(`${actor.person.login}: ${body.action}`, await ask(actor.token, body));
    const connecting = {
      ...{ action: 'connect', organization: acme.id, githubOrganization: 'Acme-Corp' },
      role: 'analyst',
    };
    // The function's own refusals have a code and a message, and none of PostgREST's other keys.
    const stranger = await asks(octocat, connecting);
    assert.deepEqual(
      [stranger.status, Object.keys(stranger.body).sort()],
      [403, ['code', 'message']],
    );
    assert.match(stranger.body.message, /^not_member: /);
    const connected = await asks(alice, connecting);
    assert.equal(connected.status, 200, JSON.stringify(connected.body));
    assert.deepEqual(connected.body, await alice.ask('github_link', { p_org: acme.id }));

    const said = { joined: 0, ended: 0, refused: [], complete: true, more: false };
    const check = async (actor, scope) => (await asks(actor, { action: 'check', scope })).body;
    assert.deepEqual(await check(bob, 'all'), { ...said, throttled: false });
    assert.deepEqual(await check(octocat, 'all'), { ...said, joined: 1, throttled: false });
    assert.deepEqual(await check(octocat, 'all'), { ...said, throttled: true });
    assert.deepEqual(await standing(octocat), [[acme.id], [], null]);
    await side.later(HOUR);
    assert.deepEqual(await standing(octocat), [[], [acme.id], null]);
    assert.deepEqual(await check(octocat, 'mine'), { ...said, throttled: false });
    assert.deepEqual(await standing(octocat), [[acme.id], [], null]);
    corp.members.delete(numberOf(OCTOCAT));
    await side.later(6 * MINUTE);
    assert.deepEqual(await check(octocat, 'mine'), { ...said, ended: 1, throttled: false });
    assert.deepEqual(await standing(octocat), [[], [], null]);
  },
);

// ── The probe of organization-repository.cjs ─────────────────────────────────

given(
  'every standing a person and a report can have, when the real repository probes, then it says which, and no row, event or file is left in any table',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    await join(side, alice, acme, BOB_GITHUB, 'administrator');
    const own = report('r-1');
    const gone = report('r-2');
    const theirs = report('r-3');
    for (const each of [own, gone]) await octocat.publish(acme, each);
    await alice.publish(acme, theirs);
    await octocat.ask('delete_report', { p_org: acme.id, p_id: 'r-2' });
    const lost = [];
    const repository = createOrganizationRepository({
      client: createSupabaseClient({
        url: side.config.url,
        key: side.config.key,
        fetchImpl: side.fetchImpl,
      }),
      session: { withTokenFor: (_pin, work) => work(octocat.token) },
      onNotMember: context => lost.push(context.org),
      log: () => {},
    });
    const pin = { githubId: OCTOCAT.githubId, userId: OCTOCAT.userId };
    const context = { pin, ...pin, org: acme.id, origin: HERE, mayPublish: () => true };
    /** The probe's answer, or the code it threw; the project is as it was, whatever it said. */
    const ask = async ({
      id = 'r-new',
      version = newVersion(),
      createdAt = 1_700_000_000_000,
    } = {}) => {
      const before = await side.snapshot();
      const said = await repository
        .probe(context, { id, version, createdAt })
        .catch(error => `thrown ${error.code}`);
      assert.deepEqual(await side.snapshot(), before, `after ${said}`);
      return side.note('probe', said);
    };

    assert.equal(await ask(), 'library_artifact_missing');
    assert.equal(await ask({ id: 'r-1', version: own.version }), 'unchanged');
    assert.equal(await ask({ id: 'r-1' }), 'library_artifact_missing');
    assert.equal(await ask({ id: 'r-2' }), 'deleted');
    assert.equal(await ask({ id: 'r-2', version: gone.version }), 'deleted');
    assert.equal(await ask({ id: 'r-3' }), 'library_owner_conflict');
    assert.equal(await ask({ createdAt: 99_999_999_999_999 }), 'library_invalid_report');

    // An empty file of exactly that name: only the finding without an id stands in the way.
    const empty = report('r-4');
    assert.equal((await octocat.upload(fileName(acme, empty), Buffer.alloc(0))).status, 200);
    assert.equal(await ask(empty), 'library_invalid_report');
    const emptyOfOwn = report('r-1');
    await octocat.upload(fileName(acme, emptyOfOwn), Buffer.alloc(0));
    assert.equal(await ask(emptyOfOwn), 'library_invalid_report');

    const running = await side.publishing(OCTOCAT, { outlasts: true });
    assert.equal(await ask(), 'thrown 55P03');
    await running.end();
    const held = await side.busy(acme);
    assert.equal(await ask(), 'thrown 55P03');
    await held.end();

    await side.suspend(acme);
    assert.equal(await ask(), 'suspended');
    assert.equal(await ask({ id: 'r-1', version: own.version }), 'suspended');
    await alice.ask('set_role', { p_org: acme.id, p_github_id: 583231, p_role: 'viewer' });
    assert.equal(await ask(), 'forbidden');
    assert.deepEqual(lost, []);
    await removeMember(alice, acme, OCTOCAT);
    assert.equal(await ask(), 'not_member');
    await join(side, alice, acme, OCTOCAT, 'analyst', { accept: false });
    assert.equal(await ask(), 'not_accepted');
    await alice.ask('delete_organization', { p_org: acme.id });
    assert.equal(await ask({ id: 'r-1', version: own.version }), 'not_member');
    assert.deepEqual(lost, [acme.id, acme.id, acme.id]);
  },
);

// ── The cases: the reports in the web app ────────────────────────────────────

/** The arguments with which the web gateway publishes the report, but the organization. */
function webPublishArguments(org, published, files) {
  const { p_org: _org, p_report, ...rest } = publishArguments(org, published, files);
  return { p_report: { ...p_report, origin: ON_WEB }, ...rest };
}

/**
 * The web app's side of a person in org, as the web gateway asks for it. Each notes what was answered:
 *
 *   gw(name, args)              a function of the gateway
 *   ticket(action, args), uploadTicket(published, files, more)   a ticket for files
 *   use(ticket)                 the answer of the project's Edge Function; refusesUse(ticket, code)
 *   send(published, files)      the files of a report, to the addresses it answers
 *   publish(published, files)   the report with its files
 *   open(published)             the bytes of its files, by format
 */
async function webReports(side, person, org) {
  const ask = asking(await reportFilesService(side.fetchImpl));
  const noted = (what, value) => side.note(`${person.login}: ${what}`, value);
  const withoutToken = address => address.replace(/\?token=.+$/, '');
  const place = { p_org: org.id };
  const gw = async (name, args = {}) =>
    noted(`gw_${name}`, await throughGateway(side, person, name, { ...place, ...args }));
  const upload = ({ id, version }, files, more) => ({
    ...{ p_id: id, p_version: version, p_origin: ON_WEB },
    p_sizes: Object.fromEntries(Object.entries(files).map(([f, bytes]) => [f, bytes.length])),
    ...more,
  });
  const web = {
    gw,
    async ticket(action, args = {}) {
      const answer = await throughGateway(side, person, 'report_file_ticket', {
        ...{ ...place, p_action: action, ...args },
      });
      const { ticket } = answer.body;
      if (ticket) assert.match(ticket, /^[0-9a-f]{64}$/);
      noted(`ticket to ${action}`, ticket ? '<ticket>' : answer);
      return answer;
    },
    uploadTicket: (published, files = { md: MD }, more = {}) =>
      web.ticket('upload', upload(published, files, more)),
    async use({ body: { ticket } }) {
      const answer = await ask({ ticket });
      const { files } = answer.body;
      const shown =
        files && Object.entries(files).map(([f, address]) => [f, withoutToken(address)]);
      noted('files', shown ? { ...answer, body: Object.fromEntries(shown) } : answer);
      return answer;
    },
    /** The service answers a refusal without PostgREST's empty details and hint. */
    async refusesUse(ticket, code) {
      const { status, body } = await web.use(ticket);
      refused({ status, body: { details: null, hint: null, ...body } }, code);
    },
    async send(published, files = { md: MD }) {
      const { body } = await web.use(await web.uploadTicket(published, files));
      assert.deepEqual(Object.keys(body.files).sort(), Object.keys(files).sort());
      for (const [format, address] of Object.entries(body.files)) {
        const sent = await side.fetchImpl(address, {
          ...{ method: 'PUT', body: files[format] },
          headers: { 'Content-Type': UPLOAD_TYPES[format] },
        });
        assert.equal(sent.status, 200, await sent.text());
      }
    },
    async publish(published, files = { md: MD }) {
      await web.send(published, files);
      return gw('publish_report', webPublishArguments(org, published, files));
    },
    async open({ id, version }) {
      const { body } = await web.use(
        await web.ticket('download', { p_id: id, p_version: version }),
      );
      const read = async address =>
        Buffer.from(await (await side.fetchImpl(address, { method: 'GET' })).arrayBuffer());
      const files = Object.entries(body.files).map(async ([f, address]) => [
        f,
        await read(address),
      ]);
      return Object.fromEntries(await Promise.all(files));
    },
  };
  return web;
}

given(
  'a report that an analyst publishes in the web app, when members read, replace and delete it in both apps, then it is one report with the same answers, and only its left-over files go',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB, 'viewer');
    const [mine, his] = [
      await webReports(side, OCTOCAT, acme),
      await webReports(side, BOB_GITHUB, acme),
    ];
    const place = { p_org: acme.id };
    const files = { md: MD, pdf: PDF, docx: DOCX };
    const first = report('r-1', { findings: [finding('AR-001')] });
    const second = { ...first, version: newVersion(), title: 'Changed' };
    const names = version => Object.keys(files).map(f => fileName(acme, { ...first, version }, f));

    assert.equal((await mine.publish(first, files)).body.status, 'published');
    assert.deepEqual((await mine.uploadTicket(first)).body, { status: 'unchanged' });
    for (const [name, args] of [
      ...[['my_versions'], ['list_reports', { p: { mine: true } }], ['list_findings'], ['facets']],
      ...[
        ['get_report', { p_id: 'r-1' }],
        ['report_state', { p_id: 'r-1' }],
      ],
    ])
      for (const [web, desktop] of [
        [mine, octocat],
        [his, bob],
      ])
        assert.deepEqual(
          (await web.gw(name, args)).body,
          await desktop.ask(name, { ...place, ...args }),
        );
    const whole = (await his.gw('get_report', { p_id: 'r-1' })).body.report;
    const keys = ['id', 'version', 'title', 'has_pdf', 'has_docx', 'artifacts'];
    assert.deepEqual(
      (await his.gw('report_state', { p_id: 'r-1' })).body,
      Object.fromEntries(keys.map(key => [key, whole[key]])),
    );
    assert.deepEqual(await his.open(first), files);
    assert.equal((await bob.download(names(first.version)[1])).body, sha256(PDF));

    await mine.publish(second);
    refused(await his.ticket('download', { p_id: 'r-1', p_version: first.version }), 'not_found');
    const desktops = report('r-2');
    await octocat.publish(acme, desktops);
    const newer = { ...desktops, version: newVersion() };
    await octocat.publish(acme, newer);
    const clear = async web => (await web.use(await web.ticket('remove'))).body;
    assert.deepEqual(await clear(mine), { removed: 0 }, 'not within the hour');
    await side.age(2 * 60 * MINUTE);
    // The files of the first version came back a moment ago, for a publish that goes on.
    await mine.send(first, { md: MD });
    assert.deepEqual(await clear(await webReports(side, ALICE_GITHUB, acme)), { removed: 2 });
    assert.deepEqual((await mine.publish(first, files)).body.previous_version, second.version);
    assert.deepEqual(await his.open(first), files);
    assert.equal((await octocat.download(fileName(acme, desktops))).status, 200, 'of a desktop');

    assert.equal(
      (await alice.ask('delete_report', { ...place, p_id: 'r-1' })).version,
      first.version,
    );
    assert.deepEqual((await mine.uploadTicket(second)).body, { status: 'deleted' });
    assert.equal((await mine.gw('report_state', { p_id: 'r-1' })).body, null);
    assert.equal(await octocat.ask('report_state', { ...place, p_id: 'nobodys' }), null);
    assert.equal((await mine.gw('delete_report', { p_id: 'r-2' })).body.version, newer.version);
    assert.deepEqual((await octocat.rpc('my_versions', place)).body, {
      ...{ 'r-1': 'deleted', 'r-2': 'deleted' },
    });
  },
);

given(
  'tickets for files, when they are asked for and used, then each is good once, for a minute, for who may do that now, and never for a report of another person or another installation',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    await join(side, alice, acme, BOB_GITHUB, 'viewer');
    const [hers, mine, his] = [
      await webReports(side, ALICE_GITHUB, acme),
      await webReports(side, OCTOCAT, acme),
      await webReports(side, BOB_GITHUB, acme),
    ];
    const [web, desktop] = [report('r-1'), report('r-2', { findings: [finding('AR-001')] })];
    await mine.publish(web);
    await octocat.publish(acme, desktop);
    const [next, version] = [report('r-3'), web.version];
    const download = { p_id: 'r-1', p_version: version };

    const before = await side.snapshot();
    for (const [action, args] of [
      ...[[null], ['open'], ['remove', download], ['download'], ['download', { p_id: 'r-1' }]],
      ...[
        ['download', { ...download, p_origin: HERE }],
        ['download', { ...download, p_id: '../r' }],
      ],
      ['download', { ...download, p_version: version.toUpperCase() + 'G' }],
      ['upload', download],
    ])
      refused(await mine.ticket(action, args), 'invalid');
    for (const p_sizes of [
      ...[[], 5, {}, { pdf: 1 }, { md: '1' }, { md: 1.5 }, { md: -1 }, { md: null }],
      ...[{ md: 32 * 1024 ** 2 + 1 }, { md: 1, html: 1 }],
    ])
      refused(await mine.uploadTicket(next, {}, { p_sizes }), 'invalid');
    refused(await mine.uploadTicket(next, { md: MD }, { p_origin: 'elsewhere' }), 'invalid');
    refused(await his.uploadTicket(next), 'forbidden');
    refused(await his.ticket('remove'), 'forbidden');
    const stranger = await webReports(side, DAVE, acme);
    refused(await stranger.ticket('download', download), 'not_member');
    refused(await stranger.ticket('remove'), 'not_member');
    refused(await stranger.gw('report_state', { p_id: 'r-1' }), 'not_member');
    // Another person's report, and the same person's from their desktop, which a worker could name.
    refused(await hers.uploadTicket({ ...web, version: next.version }), 'library_owner_conflict');
    const emptied = { ...desktop, version: next.version, findings: [] };
    refused(await mine.uploadTicket(emptied), 'library_owner_conflict');
    assert.deepEqual(await side.snapshot(), before, 'a refusal changes nothing');

    // Its files are there all the same: the publish itself refuses it, and says what the desktop has.
    await side.stored({ userId: null }, [fileName(acme, emptied)]);
    const publishing = args => webPublishArguments(acme, args, { md: Buffer.from('x') });
    refused(await mine.gw('publish_report', publishing(emptied)), 'library_owner_conflict');
    assert.equal(
      (await octocat.ask('report_state', { p_org: acme.id, p_id: 'r-2' })).version,
      desktop.version,
    );
    // What a desktop app has just uploaded is not replaced either.
    await octocat.upload(fileName(acme, next));
    refused(await mine.uploadTicket(next), 'library_owner_conflict');

    const free = report('r-4');
    const [replaced, ticket, other] = [
      await mine.uploadTicket(free),
      await mine.uploadTicket(free),
      await mine.ticket('download', download),
    ];
    await mine.refusesUse(replaced, 'forbidden');
    assert.equal((await mine.use(ticket)).status, 200);
    await mine.refusesUse(ticket, 'forbidden');
    assert.equal((await mine.use(other)).status, 200, 'another action has its own');
    const old = await mine.ticket('remove');
    await side.later(MINUTE);
    await mine.refusesUse(old, 'forbidden');

    // Between the ticket and its use: published, and no member who writes any more.
    const late = await mine.uploadTicket(free);
    await side.stored({ userId: null }, [fileName(acme, free)]);
    assert.equal((await mine.gw('publish_report', publishing(free))).body.status, 'published');
    await mine.refusesUse(late, 'conflict');
    const [sending, sweeping] = [
      await mine.uploadTicket(report('r-5')),
      await mine.ticket('remove'),
    ];
    const reading = await mine.ticket('download', download);
    await alice.ask('set_role', { p_org: acme.id, p_github_id: 583231, p_role: 'viewer' });
    await mine.refusesUse(sending, 'forbidden');
    await mine.refusesUse(sweeping, 'forbidden');
    await removeMember(alice, acme, OCTOCAT);
    await mine.refusesUse(reading, 'not_member');
    const last = await hers.uploadTicket(report('r-6'));
    await side.suspend(acme);
    await hers.refusesUse(last, 'suspended');
    refused(await hers.uploadTicket(report('r-6')), 'suspended');
  },
);

given(
  'files that are sent and never published, when more are, then they use up the day of the person who sends them and nobody else’s, until the library has taken what it may, and tickets that nobody uses, or that are refused as the organization is full, cost nothing',
  async side => {
    const { alice, acme, octocat } = await acmeWith(side);
    const bob = await join(side, alice, acme, BOB_GITHUB);
    const [hers, mine] = [
      await webReports(side, ALICE_GITHUB, acme),
      await webReports(side, OCTOCAT, acme),
    ];
    const bytes = size => Buffer.alloc(size, 'a');
    await side.settings({ daily_upload_bytes: 400_000 });
    const most = { md: bytes(30_000) };
    for (let n = 0; n < 5; n += 1)
      assert.equal((await mine.uploadTicket(report('r-1'), most)).status, 200, 'not used');
    for (const id of ['r-1', 'r-2', 'r-3']) await mine.send(report(id), most);
    const files = { md: bytes(20_000), pdf: bytes(10_000) };
    refused(await mine.uploadTicket(report('r-4'), files), 'library_quota_exceeded:ownerDay');
    assert.equal((await octocat.upload(fileName(acme, report('r-5')))).status, 200, 'some is left');

    assert.equal((await hers.uploadTicket(report('r-6'), files)).status, 200);
    assert.equal((await bob.upload(fileName(acme, report('r-7')), bytes(200_000))).status, 200);
    refused(await hers.uploadTicket(report('r-6'), files), 'library_quota_exceeded:libraryDay');

    // Nor does what has no room in an organization with a limit of its own cost anything.
    await side.settings({ daily_upload_bytes: 21_474_836_480 });
    await side.quotas(acme, { bytes: 5000 });
    const full = 'library_quota_exceeded:scopeBytes';
    // The sixteenth more is for a new version of a report.
    refused(await hers.uploadTicket(report('r-9'), { md: bytes(5001) }), full);
    assert.equal((await hers.uploadTicket(report('r-9'), { md: bytes(5000) })).status, 200);
    await side.quotas(acme, {});
    const kept = report('r-8');
    await hers.publish(kept, { md: bytes(4000) });
    await side.quotas(acme, { bytes: 5000 });
    const next = { ...kept, version: newVersion() };
    refused(await hers.uploadTicket(next, files), full);
    assert.equal((await hers.uploadTicket(next, { md: bytes(4000) })).status, 200, 'no larger');
  },
);

// ── Running them ─────────────────────────────────────────────────────────────

function runOrganizationsConformance({ describe, it, sides = [MEMORY, POSTGRES] }) {
  const skip = sides.map(side => side.skip).find(Boolean) || false;
  const runs = CASES.flatMap(({ scenario, run, web }) => [
    { scenario, run, sides },
    ...(web
      ? [{ scenario: `the web app, and ${scenario}`, run, sides: sides.map(throughWeb) }]
      : []),
  ]);
  for (const { scenario, run, sides: entrances } of runs)
    describe(`Scenario: Given ${scenario}`, () => {
      const transcripts = [];
      for (const { name, skip: skipSide, start } of entrances)
        it(name, { skip: skipSide }, async t => {
          const side = await start(t);
          await run(side);
          // That count is pinned in the case of a deleted organization with reports.
          side.note(
            'events',
            (await side.events()).map(event =>
              event.kind === 'organization_deleted' ? { ...event, count: '-' } : event,
            ),
          );
          side.note('rows', await side.counts());
          transcripts.push(side.transcript);
        });
      it('every answer, event and number of rows is the same on both', { skip }, t => {
        if (transcripts.length < sides.length) return t.skip('a side has failed');
        const [one, other] = transcripts;
        const differing = one.findIndex(
          (entry, n) => JSON.stringify(entry) !== JSON.stringify(other[n]),
        );
        // The first difference alone: what follows it is often only its consequence.
        if (differing >= 0)
          assert.deepEqual(
            { step: differing, said: one[differing] },
            { step: differing, said: other[differing] },
          );
        assert.equal(one.length, other.length);
      });
    });
}

module.exports = {
  runOrganizationsConformance,
  MEMORY,
  POSTGRES,
  join,
  create,
  removeMember,
  OCTOCAT,
  ALICE_GITHUB,
};
