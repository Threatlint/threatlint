'use strict';

/**
 * The web app's way to the organizations in the team library's Supabase project, in the place of the
 * Supabase client that the shared modules (../shared-library/organizations.cjs and the others) use on a
 * person's computer. A desktop app calls the project as the signed-in person. The web app has no such
 * token: it calls PostgreSQL with the login threatlint_gateway and names the person, a GitHub account
 * number, in each call. So the number must be one that the web app verified itself (github-number.cjs).
 *
 *   createProjectLink({ config, fetchImpl, createPool, log, timings }) -> {
 *     forPerson(githubId) -> { rpc, invoke, syncPerson, access }, frozen to that person
 *     sendTo(address, bytes, { contentType }), fetchFrom(address)   a file of the project's Storage by a
 *                        signed address, as the client has them (client.cjs)
 *     close() }
 *   config is webOrganizationsConfig()'s (config.cjs)
 *
 *   rpc(name, args, { token })   a desktop function of the contract (threatlint_members): its twin for a
 *                        gateway (threatlint_gw_members) is called, with p_actor. Only those of FUNCTIONS,
 *                        and only with their arguments: a name or a value never becomes part of the SQL.
 *                        Those of CHANGES change a connection, or say who may do what. They never go to the
 *                        database login: the credential service's entrance for the web makes them, once it
 *                        has checked token by itself and taken the person from it
 *   syncPerson({ login, name, freshAt })   in the place of threatlint_sync_me
 *   access(org)          what the person may do there right now (threatlint_gw_access). It has connections
 *                        and a short time limit of its own, so slow work never delays this answer. The
 *                        questions that wait go together, in one statement, so the number of people hardly
 *                        matters. A failure is no answer: never take it for a lost access
 *   invoke('threatlint-github', json, { secrets, timeout })   the GitHub access service, through its
 *                        entrance for a web gateway: a ticket from the database says who asks. The database
 *                        keeps one ticket of a person for each action, so those calls wait for each other,
 *                        in all of the person's sessions
 *   invoke('threatlint-credentials', { action: 'open', organization, purpose })   the connection with the
 *                        organization's model and its key, in the same way through the credential service's
 *                        entrance. purpose is 'review' or 'chat'. Only the model that an administrator allowed
 *                        on the web, only for a member who may use it; nothing else can be opened from here
 *   invoke('threatlint-credentials', { action, organization, integration, provider, fields, secrets },
 *          { token })    through the same entrance, with token as for a change: 'seal' answers the typed
 *                        secrets sealed, and 'models' what a key can use, the typed one or the saved one of
 *                        that connection. The service asks for that list, never this server
 *   invoke('threatlint-report-files', { action, organization, … })   signed addresses for the files of an
 *                        organization's reports, through an entrance and with a ticket too: 'upload' with
 *                        { id, version, origin, sizes } and 'download' with { id, version } answer { files },
 *                        an address for each format; 'remove' answers { removed }, how many files that no
 *                        report uses went. An upload that has nothing to do is { status } of the database
 *
 * token is the person's own access token of the web app's sign-in (../gateway/kept-tokens.cjs). Without one
 * what needs it is refused sign_in_again, and nothing is sent; everything else does not use it. A project
 * that does not take changes from the web, or no longer, is told as sign_in_not_configured. Every
 * failure is a SupabaseError of the kinds that the client throws (client.cjs), so the modules treat both ways
 * alike. A call that finds no free connection waits for its turn (connection-line.cjs), and its time limit
 * begins then. The people take turns, so one person's many calls hold up their own alone, and what is limited for
 * everybody is limited there (KINDS). No error and no log line names a person, a value of a call, a token, the database's address or its
 * password.
 */
const {
  SupabaseError,
  createSupabaseClient,
  databaseError,
} = require('../shared-library/client.cjs');

const { ORG_ID } = require('../shared-library/organization-state.cjs');
const { createTurns } = require('../turns.cjs');
const { createConnectionLine } = require('./connection-line.cjs');

const TIMINGS = Object.freeze({
  /** How long a new connection may take. */
  connectMs: 5000,
  /** PostgreSQL gives a call up after this and undoes it. */
  statementMs: 25_000,
  /** The gateway gives it up after this: later, so that normally the database says how it ended. */
  callMs: 30_000,
  /** How long a call waits for its turn at most. */
  waitMs: 30_000,
  /** For access(): a new connection, and its statement. */
  accessMs: 3000,
  /** The same for access(): as long as a statement and then a new connection that hang. */
  accessWaitMs: 6000,
  /** A call of a service whose caller names no time limit, ticket included. */
  serviceMs: 30_000,
  /**
   * With less than this left nothing is sent: giving a query up would cost a good connection, and the
   * service would do what its caller no longer hears of.
   */
  enoughMs: 50,
});
/** Connections: the login may have 20 (deploy/supabase/README.md). */
const CONNECTIONS = Object.freeze({ work: 8, access: 2 });
/** Of the work connections, how many one person's calls use at a time, without what others wait for (isApart). */
const PER_PERSON = 2;
/**
 * The kinds of calls, as connection-line.cjs has them.
 *   search    opens every sealed text of the organization
 *   publish   records a report with all its findings
 *   sync      goes before a publish
 *   clean     removes files that no report shows. The publishes of the organization wait for it
 *   open      is asked while the gateway holds one of the few places in which reports are opened for everybody
 *             (../gateway/held-answers.cjs), once at a time for a person in each kind of place. Nothing else of
 *             theirs may hold it up, or that place would be kept from the others
 */
const KINDS = Object.freeze({
  search: { ofAll: 2, ofOne: 1, waiting: 8 },
  publish: { ofAll: 3, ofOne: 1, waiting: 100 },
  sync: { waiting: 100 },
  clean: { ofOne: 1, waiting: 100, isApart: true },
  open: { ofOne: 2, waiting: 100, isApart: true },
  other: { waiting: 100 },
});
/** How many questions of access() go in one statement: few enough for its time limit. */
const ACCESS_AT_ONCE = 500;

const ORG = Object.freeze({ p_org: 'text' });
const REPORT = Object.freeze({ p_org: 'text', p_id: 'text' });
const LIST = Object.freeze({ p_org: 'text', p: 'jsonb' });
/** The functions threatlint_gw_* that this link calls, with their arguments after p_actor. */
const FUNCTIONS = Object.freeze({
  sync_person: { p_login: 'text', p_name: 'text', p_fresh_at: 'timestamptz' },
  github_ticket: { p_action: 'text', p_org: 'text' },
  create_organization: { p_name: 'text', p_request: 'uuid' },
  accept_organization: ORG,
  decline_organization: ORG,
  open_organization: ORG,
  leave_organization: ORG,
  delete_organization: ORG,
  organization_state: ORG,
  members: ORG,
  revoke_invitation: { p_org: 'text', p_invitation: 'uuid' },
  remove_member: { p_org: 'text', p_github_id: 'bigint' },
  github_link: ORG,
  unlink_github: ORG,
  integrations: ORG,
  organization_model: ORG,
  web_model: ORG,
  end_web_model: ORG,
  web_model_ticket: ORG,
  unconfirmed_members: ORG,
  integration_history: { p_org: 'text', p_integration: 'uuid' },
  received_secrets: ORG,
  publish_report: { p_org: 'text', p_report: 'jsonb', p_findings: 'jsonb' },
  delete_report: REPORT,
  my_versions: ORG,
  list_reports: LIST,
  list_findings: LIST,
  facets: ORG,
  get_report: REPORT,
  report_state: REPORT,
  report_file_ticket: {
    ...{ p_org: 'text', p_action: 'text', p_id: 'text', p_version: 'text', p_origin: 'text' },
    p_sizes: 'jsonb',
  },
});
/** What needs the person's own sign-in: threatlint_svc_* of the project, with their arguments after p_org. */
const CHANGES = Object.freeze({
  save_integration: ['p_integration', 'p_revision', 'p_connection', 'p_secrets'],
  remove_integration: ['p_integration'],
  set_default_integration: ['p_integration'],
  set_organization_model: ['p_integration', 'p_from'],
  allow_web_model: ['p_choice'],
  add_member: ['p_github_id', 'p_login', 'p_name', 'p_role'],
  invite: ['p_login', 'p_role'],
  set_role: ['p_github_id', 'p_role'],
  confirm_member: ['p_github_id', 'p_role'],
  set_github_role: ['p_role'],
});
/** Functions of this link alone: no module asks for them by name. */
const OWN = new Set(['sync_person', 'github_ticket', 'web_model_ticket', 'report_file_ticket']);

const ACTIONS = new Set(['status', 'check', 'connect']);
const PURPOSES = new Set(['review', 'chat']);
const CREDENTIAL_ENTRANCE = 'threatlint-credentials-web';
const REPORT_FILES_ENTRANCE = 'threatlint-report-files-web';
const GITHUB_NUMBER = /^[1-9][0-9]{0,15}$/;
/** Each of PostgreSQL's has a digit, and Node's EPIPE and EPERM have none. */
const SQL_STATE = /^(?=.*[0-9])[0-9A-Z]{5}$/;
/** After these the connection is not used again: it is broken, or the server ends it. */
const CONNECTION_OVER = /^(?:08|57P)/;
const TIMED_OUT = /timeout/i;

/** The HTTP status that PostgREST gives a SQLSTATE: client.cjs goes by it. */
function statusOf(state) {
  if (state === '42501') return 403;
  if (state === 'P0001') return 400;
  if (state === '23503' || state === '23505') return 409;
  if (state === '42883' || state === '42P01') return 404;
  if (/^(?:08|53)/.test(state)) return 503;
  if (/^(?:0L|0P|28)/.test(state)) return 403;
  if (/^(?:25|2D|38|39|3B|40|54|55|56|57|58|F0|HV|P0|XX|42P17)/.test(state)) return 500;
  return 400;
}

const unavailable = (code, message) => new SupabaseError('unavailable', code, message);
const closing = () => unavailable('closed', 'The shared library is closing');
const tooMany = () => unavailable('busy', 'Too many calls of one person wait already');
const dropped = () => unavailable('dropped', 'Whoever asked has gone');
const timedOut = () => unavailable('timeout', 'The shared library database did not answer in time');

const signInAgain = () =>
  new SupabaseError('refused', 'sign_in_again', 'a sign-in of the last hours is needed');
const notSetUp = () =>
  new SupabaseError('refused', 'sign_in_not_configured', 'the web app cannot change this project');
/** The project has no such Edge Function, or a release of it that knows nothing but tickets. */
const isEntranceMissing = error =>
  ['NOT_FOUND', 'http_404'].includes(error?.code) ||
  /^this ticket is not valid\b/.test(String(error?.message));
/** What the report files service says of itself, or of a ticket that was used up or came too late. */
const NOT_OF_THE_REPORT = new Set(['unavailable', 'not_configured', 'conflict']);
/** The project has no functions for the changes (its migration 0013), or 0012 took them back. */
const areChangesOff = error =>
  error?.code === 'PGRST202' ||
  /^the connections, model and settings of an organization are changed only in the Threatlint desktop app\b/.test(
    String(error?.message),
  );

const stateOf = error => (SQL_STATE.test(String(error?.code)) ? error.code : null);

/** Why there is no connection: never the person's doing, whatever the database says. */
function notConnected(error) {
  const state = stateOf(error);
  if (!state && TIMED_OUT.test(String(error?.message))) return timedOut();
  return unavailable(state ?? 'network', 'The shared library database could not be reached');
}

/** The SupabaseError of a call that PostgreSQL refused, or that had no answer. */
function failureOf(error) {
  const state = stateOf(error);
  if (!state || CONNECTION_OVER.test(state)) return notConnected(error);
  // A project without the function's migration, as PostgREST says it.
  if (state === '42883') return databaseError(404, { code: 'PGRST202', message: '' });
  const message = String(error.message || '');
  // The login is set up wrong. As 'forbidden' the person would be told that their role is.
  if (/^forbidden: only the Threatlint web gateway\b/.test(message) || /^28/.test(state))
    return unavailable('not_the_gateway', 'The shared library database refused the web gateway');
  return databaseError(statusOf(state), { code: state, message });
}

const TICKETS = Object.freeze({ upload: 'sync', download: 'open', remove: 'clean' });
/** The kind of a call. isHeld: its caller holds a place that all people share. */
function kindOf(name, args, isHeld) {
  if (isHeld || name === 'get_report') return 'open';
  if (name === 'report_file_ticket') return TICKETS[args.p_action] ?? 'other';
  if (name === 'my_versions') return 'sync';
  if (name === 'publish_report') return 'publish';
  return args.p?.q ? 'search' : 'other';
}

/** A parameter: pg sends an array as PostgreSQL's own, so what is JSON goes as its text. */
const parameterOf = (type, value = null) =>
  type === 'jsonb' && value !== null ? JSON.stringify(value) : value;

/** { text, values } of a call: names and types from FUNCTIONS, everything else a parameter. */
function statementOf(name, actor, args) {
  const types = FUNCTIONS[name];
  const keys = Object.keys(args);
  if (!keys.every(key => Object.hasOwn(types, key)))
    throw new TypeError(`An argument of ${name} is not known`);
  const list = keys.map((key, n) => `, ${key} => $${n + 2}::${types[key]}`).join('');
  return {
    text: `SELECT public.threatlint_gw_${name}(p_actor => $1::bigint${list}) AS result`,
    values: [actor, ...keys.map(key => parameterOf(types[key], args[key]))],
  };
}

/**
 * { text, values } of access() for each { githubId, org }: a row for each, in their order. The function
 * refuses no single one of them (migration 0010), so nobody's question fails for somebody else's.
 */
const accessStatement = questions => ({
  text:
    'SELECT public.threatlint_gw_access(p_actor => q.actor, p_org => q.org) AS result ' +
    'FROM unnest($1::bigint[], $2::text[]) WITH ORDINALITY AS q(actor, org, place) ORDER BY q.place',
  values: [questions.map(({ githubId }) => githubId), questions.map(({ org }) => org)],
});

function createProjectLink({
  config,
  fetchImpl = globalThis.fetch,
  createPool = options => new (require('pg').Pool)(options),
  log = message => console.error(message),
  timings = {},
}) {
  const settings = { ...TIMINGS, ...timings };
  const service = createSupabaseClient({ url: config.url, key: config.key, fetchImpl });
  let closed = false;

  function poolFor(what, { connectMs, statementMs }) {
    const pool = createPool({
      ...config.database,
      application_name: `threatlint-web-${what}`,
      max: CONNECTIONS[what],
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: connectMs,
      // Not as options of the connection: a pooler may leave those out.
      onConnect: client =>
        client.query({
          text: `SET statement_timeout = ${Number(statementMs)}; SET TIME ZONE 'UTC'`,
          query_timeout: connectMs,
        }),
    });
    // An idle connection that breaks says so here; without a listener the process would end. While the
    // link closes, its connections end anyway.
    pool.on('error', error => {
      if (closed) return;
      log(`Shared library: an idle database connection ended (${stateOf(error) ?? 'network'}).`);
    });
    return pool;
  }
  const { connectMs, statementMs, accessMs } = settings;
  const pools = {
    work: poolFor('work', { connectMs, statementMs }),
    access: poolFor('access', { connectMs: accessMs, statementMs: accessMs }),
  };

  /** Answers entries with the rows of one statement, within ms. */
  async function send(connection, entries, { statement, ms }) {
    // Without a listener, a connection that breaks while it is in use would end the process.
    const onError = () => {};
    connection.on('error', onError);
    let isOver = false;
    try {
      if (ms < settings.enoughMs) throw timedOut();
      const { rows } = await connection.query({ ...statement, query_timeout: ms });
      // A function that answers nothing gives '' or null, by the language it is written in.
      const results = entries.map((_entry, n) => (rows[n].result === '' ? null : rows[n].result));
      for (const [n, { resolve }] of entries.entries()) resolve(results[n]);
    } catch (error) {
      const isOurs = error instanceof SupabaseError;
      const state = stateOf(error);
      isOver = !isOurs && (!state || CONNECTION_OVER.test(state));
      for (const { reject } of entries) reject(isOurs ? error : failureOf(error));
    } finally {
      connection.removeListener('error', onError);
      connection.release(isOver);
    }
  }

  /** The line in front of a pool. sending(questions) is what send() needs for them. */
  function lineFor(what, limits, sending) {
    const ask = createConnectionLine({
      ...{ connections: CONNECTIONS[what], late: timedOut, full: tooMany, dropped, ...limits },
      async connect() {
        try {
          return await pools[what].connect();
        } catch (error) {
          throw closed ? closing() : notConnected(error);
        }
      },
      async send(connection, entries) {
        if (!entries.length) return void connection.release(false);
        await send(connection, entries, sending(entries.map(({ question }) => question)));
      },
    });
    return async (question, whose) => {
      if (closed) throw closing();
      return ask(question, whose);
    };
  }
  const { waitMs, accessWaitMs } = settings;
  const askWork = lineFor(
    'work',
    { atOnce: 1, waitMs, kinds: KINDS, perPerson: PER_PERSON },
    ([{ statement, ms }]) => ({ statement, ms: ms() }),
  );
  const askAccess = lineFor(
    'access',
    { atOnce: ACCESS_AT_ONCE, waitMs: accessWaitMs },
    questions => ({ statement: accessStatement(questions), ms: accessMs }),
  );

  const call = (actor, name, args, ms = () => settings.callMs, { signal, isHeld } = {}) =>
    askWork(
      { statement: statementOf(name, actor, args), ms },
      { person: actor, kind: kindOf(name, args, isHeld), signal },
    );

  // ── The project's services ────────────────────────────────────────────────────────────────────

  /** By line: the database keeps only the last ticket of a person for one thing. */
  const inLine = createTurns();

  /**
   * One call of a service through its entrance for a web gateway: ticketOf(ms) asks the database for the
   * ticket, which goes on in json to the service called name. line says which calls wait for each other.
   * An answer without a ticket is the answer: there is nothing to ask the service for.
   */
  async function throughEntrance(
    { line, name, ticketOf, json },
    { secrets = [], timeout = settings.serviceMs } = {},
  ) {
    const end = performance.now() + timeout;
    const left = () => end - performance.now();
    let hasGivenUp = false;
    const answer = inLine(line, async () => {
      // Its caller has given up, and would not see what a late try to connect did.
      if (hasGivenUp) throw timedOut();
      const given = await ticketOf(() => Math.min(settings.callMs, left()));
      const { ticket } = given;
      if (!ticket) return given;
      if (hasGivenUp || left() < settings.enoughMs) throw timedOut();
      return service.invoke(
        name,
        { ...json, ticket },
        { secrets: [ticket, ...secrets], timeout: left() },
      );
    });
    // Its caller waits no longer than it said, also for its turn. The line goes on when the call has ended.
    let timer;
    const late = new Promise((_resolve, reject) => {
      timer = setTimeout(() => {
        hasGivenUp = true;
        reject(timedOut());
      }, timeout);
    });
    return Promise.race([answer, late]).finally(() => clearTimeout(timer));
  }

  async function askGitHubAccess(actor, json, options) {
    const { action, organization } = json;
    if (!ACTIONS.has(action)) throw new TypeError('An action of the GitHub access is required');
    const args = { p_action: action, ...(action === 'connect' ? { p_org: organization } : {}) };
    try {
      return await throughEntrance(
        {
          ...{ line: `${actor} ${action}`, name: 'threatlint-github-web', json },
          ticketOf: ms => call(actor, 'github_ticket', args, ms),
        },
        options,
      );
    } catch (error) {
      throw action === 'connect' && areChangesOff(error) ? notSetUp() : error;
    }
  }

  /**
   * What the credential service's entrance does for whoever signed in with token. Who that is, the service
   * reads from the token: the number that this link was made for is not sent.
   */
  async function askWithSignIn(token, json, { timeout = settings.serviceMs } = {}) {
    if (!token) throw signInAgain();
    const secrets = [token, ...Object.values(json.secrets ?? {})];
    try {
      return await service.invoke(
        CREDENTIAL_ENTRANCE,
        { ...json, personToken: token },
        { secrets, timeout },
      );
    } catch (error) {
      throw isEntranceMissing(error) || areChangesOff(error) ? notSetUp() : error;
    }
  }

  async function change(name, { p_org: organization, ...values }, { token } = {}) {
    if (!Object.keys(values).every(key => CHANGES[name].includes(key)))
      throw new TypeError(`An argument of ${name} is not known`);
    try {
      return await askWithSignIn(token, { action: 'change', change: name, organization, values });
    } catch (error) {
      if (error?.code === 'not_configured') throw notSetUp();
      // The service had no answer: the change may have been made all the same.
      if (error?.kind === 'refused' && error.code === 'unavailable')
        throw unavailable('not_answered', 'The shared library database did not answer');
      throw error;
    }
  }

  const askCredentials = (actor, json, options) =>
    json.action === 'seal' || json.action === 'models'
      ? askWithSignIn(options?.token, json, options)
      : openWebModel(actor, json, options);

  /** The service opens the model that the organization allows on the web, whatever else is asked for. */
  async function openWebModel(actor, { action, organization, purpose }, options) {
    if (action !== 'open' || !PURPOSES.has(purpose) || typeof organization !== 'string')
      throw new TypeError('The web gateway only opens the model of an organization');
    return throughEntrance(
      {
        ...{ line: `${actor} model ${organization}`, name: CREDENTIAL_ENTRANCE },
        json: { action, purpose },
        ticketOf: ms => call(actor, 'web_model_ticket', { p_org: organization }, ms),
      },
      options,
    );
  }

  async function askReportFiles(actor, json, options) {
    const { action, organization, id, version, origin, sizes } = json;
    const args = {
      ...{ p_org: organization, p_action: action, p_id: id, p_version: version },
      ...{ p_origin: origin, p_sizes: sizes },
    };
    try {
      return await throughEntrance(
        {
          ...{ line: `${actor} files ${action}`, name: REPORT_FILES_ENTRANCE, json: {} },
          ticketOf: ms => call(actor, 'report_file_ticket', args, ms),
        },
        options,
      );
    } catch (error) {
      // No refusal of the report or the person: the same is asked again later, and less and less often
      // (perReport() in ../shared-library/repository-rows.cjs goes by the status).
      if (isEntranceMissing(error) || NOT_OF_THE_REPORT.has(error?.code))
        throw Object.assign(
          unavailable(
            `report_files_${error.code}`,
            'The report files service of the project did not do what was asked',
          ),
          { status: 503 },
        );
      throw error;
    }
  }

  /** By the name of the service for the desktop app, which the modules use. */
  const SERVICES = {
    'threatlint-github': askGitHubAccess,
    'threatlint-credentials': askCredentials,
    'threatlint-report-files': askReportFiles,
  };

  // ── One person ────────────────────────────────────────────────────────────────────────────────

  function forPerson(githubId) {
    if (typeof githubId !== 'string' || !GITHUB_NUMBER.test(githubId))
      throw new TypeError('A verified GitHub account number is required');
    return Object.freeze({
      async rpc(name, args = {}, options = {}) {
        const [, twin] = /^threatlint_([a-z_]+)$/.exec(String(name)) || [];
        if (twin && Object.hasOwn(CHANGES, twin)) return change(twin, args, options);
        if (!twin || !Object.hasOwn(FUNCTIONS, twin) || OWN.has(twin))
          throw new TypeError('A function that the web gateway may call is required');
        return call(githubId, twin, args, undefined, options);
      },
      async invoke(name, json, options) {
        if (!Object.hasOwn(SERVICES, name))
          throw new TypeError('A service that the web gateway may ask is required');
        return SERVICES[name](githubId, json, options);
      },
      syncPerson: async ({ login = null, name = null, freshAt = null } = {}) =>
        call(githubId, 'sync_person', { p_login: login, p_name: name, p_fresh_at: freshAt }),
      async access(org) {
        // It goes with other people's questions, and one that PostgreSQL cannot read would fail them all.
        if (!ORG_ID.test(org)) throw new TypeError('An organization is required');
        return askAccess({ githubId, org });
      },
    });
  }

  /** No further call. Those that run end within their time limits; idle connections may end a moment later. */
  async function close() {
    if (closed) return;
    closed = true;
    service.close();
    await Promise.allSettled(Object.values(pools).map(pool => pool.end()));
  }

  return { forPerson, sendTo: service.sendTo, fetchFrom: service.fetchFrom, close };
}

module.exports = {
  createProjectLink,
  statementOf,
  accessStatement,
  WEB_FUNCTIONS: FUNCTIONS,
  WEB_CHANGES: CHANGES,
};
