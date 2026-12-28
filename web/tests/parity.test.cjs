'use strict';

/**
 * Feature: the desktop app and the web app are the same app. What one of them can do, the other can do, for
 * the organization that is open in both. Each app runs whole, one after the other, over one project in memory
 * with one organization and one marked record of each kind (helpers/organizations-computer.cjs,
 * helpers/web-organizations.cjs with a real Workbench as the worker). Both know the address of the
 * confirmation page. Nothing reaches the network, and no scanner or model runs.
 *
 * Functions are compared, not addresses: the worker of the web app runs the same server.js, so nearly every
 * path is there in both apps, also where nothing stands behind it, and one path can mean two things.
 *
 * - functions: each line of helpers/app-functions.cjs is asked in both apps, by an administrator, an analyst, a
 *   viewer, and the administrator of a suspended organization; classOf() says what is compared of an answer
 * - services: what each app hands to the route modules of an organization. server.js and the gateway do not name
 *   that in one object yet, so the test watches what they register
 * - mcp: the names of the tools, and whether an AI client without a browser gets in
 * - database: what a signed-in person may call in the project, and whether the web app has its twin, a kind
 *   of request that does the same once it is confirmed, or the page itself, which both apps open
 * - confirmation: each kind of request has words, a caller in the core and a part of the page. This is read
 *   in the sources; what the callers ask for is in helpers/confirmed-changes.cjs, and what the page shows of
 *   each kind in confirm-page.test.cjs
 * - guides: no sentence of docs/ sends an administrator to the desktop app alone
 * - secrets: the modules outside web/confirm/ that take a typed secret of an organization, read in the
 *   sources too (TAKES_SECRETS)
 *
 * EXCEPTIONS has the differences of today. docs/development.md says what to do when this fails.
 *
 * How often a page asks in which app it runs is counted by rule R5, in ui-kernel-architecture.test.cjs.
 *
 * Not seen here: two answers that both work with other content or limits; what happens over time, such as a
 * review that goes on after a switch; what is behind a function that the table only lists; what works only on
 * the person's own computer after the request was read, such as the browser window for a sign-in to a target,
 * which the web app's page refuses; the actions of the WebSocket; and a page that hides something, or does
 * not show yet what the routes can do.
 */
const { describe, it, mock } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

/** Each service with the module and function that take it, and where it is in what they are given. */
const SERVICES = {
  decisions: [
    'organization-decisions',
    'registerOrganizationDecisionRoutes',
    ({ organizationFor }) => organizationFor(),
  ],
  metrics: [
    'metrics',
    'registerOrganizationMetricsRoutes',
    ({ organizationFor }) => organizationFor(),
  ],
  'working-copies': ['working-copies', 'registerWorkingCopyRoutes', ({ copies }) => copies],
  connections: [
    'organization-integrations',
    'registerOrganizationIntegrationRoutes',
    ({ configuration }) => configuration,
  ],
  members: [
    'shared-members',
    'registerSharedMemberRoutes',
    ({ shared, sharedFor }) => shared ?? sharedFor,
  ],
};
// Before the apps are required below: they take the functions out of these modules when they load.
const watched = Object.entries(SERVICES).map(([name, [file, register, serviceIn]]) => {
  const { mock: seen } = mock.method(require(`../lib/routes/${file}.cjs`), register);
  return { name, serviceIn, seen };
});

const { PERMISSIONS, requiredPermission } = require('../lib/permissions.cjs');
const { SECRET_NAMES } = require('../lib/organization-data/integration-providers.cjs');
const { createRuntimeScanner } = require('../lib/runtime.cjs');
const { WEB_FUNCTIONS } = require('../lib/web-organizations/project-link.cjs');
const { APP_FUNCTIONS, TRANSPORT } = require('./helpers/app-functions.cjs');
const { PAGE } = require('./helpers/confirmed-changes.cjs');
const { codec } = require('./helpers/credential-service.cjs');
const { loadPublicScript, plain } = require('./helpers/dom.cjs');
const { computer, OCTOCAT, ALICE_GITHUB } = require('./helpers/organizations-computer.cjs');
const { registered } = require('./helpers/routes.cjs');
const { BOB_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const { startWebGateway } = require('./helpers/web-organizations.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

/** The steps to parity, each of which ends some of the exceptions. */
const STEPS = {
  1: 'the connections as a service',
  2: 'the Integrations page draws a view',
  3: 'one confirmation in both apps',
  4: "the organization's model services on the web",
  5: 'one decision to close a finding',
  6: 'capabilities from the server, equal defaults, one rule for a suspended organization',
  7: 'sources, settings, registry and parsers as services',
  8: 'one library: reports, Metrics, decisions and working copies of the organization',
  9: 'every connection of the organization on the web',
  10: 'the core, the connections and the ticket inbox without a page',
  11: 'Metrics, tuning and Sidekick jobs as services',
  12: 'an AI client signs in to the web app',
  13: 'the core decides which model runs, and the server keeps the workflows',
  14: 'adding people and connecting GitHub as requests to confirm, and switching',
  15: "the person's own computer for the web app",
  16: 'the old dialogs and the last exceptions go',
};

/**
 * The differences of today: { part, what, only, step, why }. what has the names, only the app that has them,
 * and step the one that ends them (STEPS). A function that differs only for some roles has them behind its
 * name. In a suspended organization the functions of one permission count as one.
 */
const EXCEPTIONS = [
  {
    ...{ part: 'functions', only: 'desktop', step: 16 },
    what: ['organization-models'],
    why: 'The confirmation page lists the models of a key for both apps. The dialog of the desktop app does it for a library without that page.',
  },
  {
    ...{ part: 'functions', only: 'desktop', step: 9 },
    what: [
      ...['connections', 'save-connection', 'connect-connection', 'default-connection'],
      ...['remove-connection', 'test-connection', 'activate-connection', 'connection-history'],
    ],
    why: 'Of the organization the web app has only the model services. For the rest it has a registry of its own, which knows no connection of the organization.',
  },
  {
    ...{ part: 'functions', only: 'desktop', step: 8 },
    what: [
      ...['share-reports', 'publish-reports', 'library-reports', 'library-findings'],
      ...['library-totals', 'library-report', 'download-library-report', 'delete-library-report'],
    ],
    why: 'The web app keeps the reports in a library of its own.',
  },
  {
    ...{ part: 'functions', only: 'desktop', step: 8 },
    what: [
      ...['organization-changes', 'decisions', 'report-decisions'],
      ...['working-copy-state', 'make-working-copy'],
      ...['metrics-sources', 'metrics-overview', 'metrics-query', 'metrics-export'],
      ...['metrics-trackers', 'trackers'],
    ],
    why: 'They need the reports of the organization. Metrics on the web count the own reports of the person.',
  },
  {
    ...{ part: 'functions', only: 'web', step: 8 },
    what: [
      ...['create-dashboard', 'change-dashboard', 'delete-dashboard'],
      ...['tracker-summary', 'count-tracker-findings', 'sync-tracker'],
    ],
    why: 'With an organization open the desktop app says that they are not available yet. The web app has them only because its Metrics are those of the person.',
  },
  {
    ...{ part: 'functions', only: 'web', step: 10 },
    what: ['pull-tickets', 'import-tickets', 'create-ticket', 'sync-tickets', 'close-ticket'],
    why: 'With an organization open the desktop app has no ticket inbox. That of the web app works with its own registry.',
  },
  {
    ...{ part: 'functions', only: 'desktop', step: 14 },
    what: ['connect-github'],
    why: 'The web app wants a sign-in that is minutes old first, and the desktop app a yes in its dialog.',
  },
  {
    ...{ part: 'functions', only: 'web', step: 6 },
    what: [
      ...['delete-organization', 'find-member', 'add-member', 'invite-member'],
      ...['revoke-invitation', 'change-role', 'remove-member', 'take-back-confirmation'],
      ...['change-github-role', 'disconnect-github'],
    ].map(name => `${name} (analyst, viewer)`),
    why: 'The desktop app asks for the role before it reads the form. On the web the form is read first, and the project refuses a complete one.',
  },
  {
    ...{ part: 'functions', only: 'desktop', step: 6 },
    what: ['review', 'manageSettings'].map(
      permission => `${permission} in a suspended organization`,
    ),
    why: 'On the desktop the role keeps its permissions and only starting work is refused. On the web everybody has those of a viewer.',
  },
  {
    ...{ part: 'functions', only: 'desktop', step: 15 },
    what: [
      ...['aws-sign-in', 'start-aws-sign-in', 'cancel-aws-sign-in', 'aws-profiles', 'set-up-aws'],
      ...['command-line-settings', 'import-command-line-settings'],
    ],
    why: "They need the person's own computer.",
  },
  {
    ...{ part: 'services', only: 'desktop', step: 8 },
    what: ['decisions', 'metrics', 'working-copies'],
    why: 'A worker of the web app has no library of the organization, and the gateway does not stand in for it.',
  },
  {
    ...{ part: 'services', only: 'desktop', step: 9 },
    what: ['connections'],
    why: 'The gateway has only the model services of the organization, and opens no secret.',
  },
  {
    ...{ part: 'mcp', only: 'desktop', step: 12 },
    what: ['a client without a browser'],
    why: 'The web app takes only the session cookie of a browser.',
  },
  {
    ...{ part: 'secrets', only: 'desktop', step: 16 },
    what: [
      'lib/organization-data/integrations.cjs',
      'lib/shared-library/organization-configuration.cjs',
      'public/management-connections.js',
      'public/management-models.js',
    ],
    why: 'For a library without the confirmation page the desktop app asks for them itself.',
  },
  {
    ...{ part: 'database', only: 'desktop', step: 9 },
    what: ['use_integration', 'organization_settings', 'set_setting'],
    why: 'The web app opens no saved connection but the model, and has nothing that is set for the whole organization.',
  },
  {
    ...{ part: 'database', only: 'desktop', step: 8 },
    what: [
      ...['publish_report', 'delete_report', 'my_versions', 'id_taken', 'list_reports'],
      ...['list_findings', 'facets', 'get_report', 'stale_objects', 'metric_reports'],
      ...['metric_facts', 'decisions', 'report_decisions', 'record_decision'],
    ],
    why: 'The library of the organization is not on the web.',
  },
];
/** How many names EXCEPTIONS may have. A step lowers it; a change that raises it needs a reason. */
const AT_MOST = 85;

/** Who asks. Alice is there twice: at last the owner of the library has suspended the organization. */
const STATES = {
  administrator: ALICE_GITHUB,
  analyst: OCTOCAT,
  viewer: BOB_GITHUB,
  suspended: ALICE_GITHUB,
};
/** A ServiceNow sign-in: without one, each app says in its own words where to get it. */
const SERVICENOW = {
  THREATLINT_SNOW_INSTANCE: 'https://acme.service-now.com',
  THREATLINT_SNOW_CLIENT_ID: 'synthetic-client',
  THREATLINT_SNOW_CLIENT_SECRET: 'synthetic',
};
/** The programs of the computer, which find nothing. */
const INTEGRATIONS = {
  threatlintCli: async () => ({ code: 1, stdout: '', stderr: 'synthetic: nothing there' }),
  sidekickCli: async () => ({ code: 0, stdout: '{}', stderr: '' }),
  semgrepEngineStatus: async () => ({}),
  awsLogin: { cli: async () => ({ code: 1, stdout: '', stderr: '' }) },
};
/** The scanner of the app itself: it refuses what the table sends, before it would open a browser. */
const runtimeScanner = () =>
  createRuntimeScanner({ browserFactory: () => assert.fail('no browser in a test') });

/** Alice's records in the organization, by the names that helpers/app-functions.cjs has for them. */
async function markedRecords({ project, acme, corp }) {
  const alice = async (name, args) => {
    const { status, body } = await project.call(ALICE_GITHUB, `threatlint_${name}`, {
      ...{ p_org: acme.id, ...args },
    });
    assert.equal(status, 200, JSON.stringify(body));
    return body;
  };
  const finding = 'Marked finding';
  const heading = 'Marked heading';
  const { id: report, version } = project.publish(
    ...[ALICE_GITHUB, acme],
    { findings: [{ id: 'CR-001', title: finding, severity: 'HIGH' }] },
    { md: Buffer.from(`# ${heading}\n`) },
  );
  await alice('record_decision', {
    p_findings: [{ report, version, position: 0, from: null }],
    p_decision: {
      ...{ disposition: 'TRUE POSITIVE', reason: 'Read by Alice.', safeBehavior: '' },
      evidence: [
        {
          ...{ path: 'api.js', line: 11, reference: '', quote: 'run(text)', kind: 'source' },
          ...{ verified: true, method: 'Read the source', refutes: null },
        },
      ],
      basis: [{ claim: 'It is reachable.', evidence: [{ decision: null, position: 0 }] }],
    },
  });
  const saved = async (connection, secrets) => {
    const id = crypto.randomUUID();
    await alice('save_integration', {
      ...{ p_integration: id, p_revision: 0, p_secrets: secrets },
      p_connection: { isDefault: false, fields: {}, ...connection },
    });
    return id;
  };
  const sealed = codec.seal('x', 'y');
  const connection = await saved(
    { provider: 'claude', name: 'Model', enabled: true, fields: { model: 'marked-model' } },
    { apiKey: sealed },
  );
  await alice('set_organization_model', { p_integration: connection, p_from: null });
  const source = await saved(
    { provider: 'github', name: 'Source', enabled: false },
    { token: sealed },
  );
  const { id: request } = await alice('request_confirmation', {
    ...{ p_kind: 'remove_connection', p_values: { integration: source } },
  });
  return {
    ...{ request, organization: acme.id, member: OCTOCAT.githubId, github: corp.login },
    ...{ report, totals: '"reports":1,', finding, heading, connection, source },
  };
}

/** What the page shows when there is no such route, or a worker that has nothing behind it. */
const NO_ROUTE = ['Not found', 'Unknown API route', 'Unknown report library request'];
const NOT_FOR_THE_ROLE = 'not for the role';
/** How the classes begin, from the least to the most. */
const CLASSES = [
  ...['no route', 'without the record', 'available: false', 'not available', NOT_FOR_THE_ROLE],
  ...['refused 5', 'refused 403', 'refused 404', 'refused', 'works'],
];
/**
 * The class of an answer. A refusal keeps its status and what it says, because a function with nothing behind
 * it refuses too. Both apps get the same request, so they refuse it alike. A function that has to know a
 * record is without it when the answer is 404, or when a read does not show it.
 */
function classOf({ status, body }, record) {
  const { code, error, available } = body ?? {};
  if (status === 404 && NO_ROUTE.includes(error)) return 'no route';
  if (['role_forbidden', 'forbidden'].includes(code)) return NOT_FOR_THE_ROLE;
  if (['not_available', 'not_yet_available'].includes(code)) return 'not available';
  if (available === false) return 'available: false';
  const isDone = status >= 200 && status < 300;
  const shown = typeof body === 'string' ? body : JSON.stringify(body);
  if (record !== undefined && (status === 404 || (isDone && !shown.includes(record))))
    return 'without the record';
  if (isDone) return 'works';
  return [`refused ${status}`, code ?? error].filter(Boolean).join(': ');
}
const rankOf = answer => CLASSES.findIndex(each => answer.startsWith(each));
/** Of two answers that differ, the app with more. */
const appWithMore = ({ desktop, web }) => (rankOf(desktop) > rankOf(web) ? 'desktop' : 'web');

/** The class of every function's answer in one app; send(method, path, body) asks it. */
async function answersOf(app, records, send) {
  const filled = text => text.replace(/:(\w+)/g, (all, name) => records[name] ?? all);
  const answers = {};
  for (const { name, query, parameters, body, shows, isAsked, ...addresses } of APP_FUNCTIONS) {
    if (!addresses[app] || !isAsked) {
      answers[name] = addresses[app] ? 'works' : 'no route';
      continue;
    }
    assert.ok(!shows || records[shows], `${name}: the test makes no record named ${shows}`);
    const [method, route] = addresses[app].split(' ');
    const address = route.replace(/:\w+/g, parameter => {
      const value = parameters[parameter] ?? 'x';
      return records[value] ?? value;
    });
    const sent = body && JSON.parse(filled(JSON.stringify(body)));
    const answer = await send(method, query ? `${address}?${filled(query)}` : address, sent);
    answers[name] = classOf(answer, records[shows]);
  }
  return answers;
}

/** Watches the route modules from now on; the function it answers says which services the app gave them. */
function watchServices() {
  const before = watched.map(({ seen }) => seen.callCount());
  return async () => {
    const names = [];
    for (const [at, { name, serviceIn, seen }] of watched.entries()) {
      const given = seen.calls.slice(before[at]).map(call => serviceIn(call.arguments[1]));
      if ((await Promise.all(given)).some(Boolean)) names.push(name);
    }
    return names;
  };
}

/**
 * An AI client's first request, without a sign-in. The test Workbench has no launch secret, so on the desktop
 * this says only that the endpoint asks for no browser; tests/mcp-stdio-app.test.cjs has the secret by which
 * the real app lets a client in. Step 12 gives a client its own way into the web app: send that here, or the
 * exception stays although the difference is gone.
 */
const INITIALIZE = {
  ...{ jsonrpc: '2.0', id: 1, method: 'initialize' },
  params: {
    ...{ protocolVersion: '2025-06-18', capabilities: {} },
    clientInfo: { name: 'synthetic', version: '1.0.0' },
  },
};
const MCP_HEADERS = { Accept: 'application/json, text/event-stream' };
/** What an AI client finds: the tools, and 'a client without a browser' when one gets in. */
const mcpOf = ({ workbench }, { status }) => [
  ...Object.keys(workbench.createMcpServer()._registeredTools),
  ...(status === 200 ? ['a client without a browser'] : []),
];

/** Everything about both apps: { desktop, web }, each { routes, services, mcp, answers: { [state]: … } }. */
async function askBothApps(t) {
  const servicesOfDesktop = watchServices();
  const c = await computer(t, {
    ...{ linked: true, env: { ...SERVICENOW, THREATLINT_CONFIRM_URL: PAGE } },
    ...{ integrations: INTEGRATIONS, runtime: runtimeScanner() },
  });
  const { harness, project, acme, access } = c;
  project.member(acme, BOB_GITHUB, 'viewer');
  const records = await markedRecords(c);
  const desktop = { answers: {} };
  for (const [state, person] of Object.entries(STATES)) {
    project.suspend(acme, state === 'suspended');
    await c.signIn(person);
    await c.open(acme);
    desktop.answers[state] = await answersOf('desktop', records, harness.request);
    if (state === 'administrator') desktop.services = await servicesOfDesktop();
    await c.signOut();
  }
  const client = await harness.api('/api/mcp', INITIALIZE, MCP_HEADERS);
  desktop.mcp = mcpOf(harness, client);
  desktop.routes = registered(harness.workbench.app.router.stack);
  // Its environment is the process's, and the worker needs another.
  await harness.close();

  const servicesOfWeb = watchServices();
  const token = crypto.randomBytes(32).toString('hex');
  const worker = await startWorkbench(t, {
    env: { ...SERVICENOW, THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token },
    ...{ runtimeScanner: runtimeScanner(), integrations: INTEGRATIONS },
  });
  const { port } = worker.workbench.server.address();
  const gateway = await startWebGateway(t, {
    ...{ project, access, page: PAGE, workbench: { port, token } },
  });
  const web = { answers: {} };
  for (const [state, person] of Object.entries(STATES)) {
    project.suspend(acme, state === 'suspended');
    // Past the moment for which the gateway keeps what it knows of a membership.
    gateway.advance(60_000);
    const browser = await gateway.signIn(person);
    const opened = await browser.post('/api/shared-library/organizations/open', {
      organization: acme.id,
    });
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
    web.answers[state] = await answersOf('web', records, (method, address, json) =>
      browser.get(address, { method, json, signal: AbortSignal.timeout(10_000) }),
    );
  }
  web.services = await servicesOfWeb();
  web.mcp = mcpOf(
    worker,
    await gateway.call('/api/mcp', { json: INITIALIZE, headers: MCP_HEADERS }),
  );
  web.routes = new Set(
    [gateway.web, worker.workbench].flatMap(({ app }) => [...registered(app.router.stack)]),
  );
  return { desktop, web };
}
let asked = null;
/** Both apps run once for the whole file, and are closed after the first scenario that asks. */
const bothApps = t => (asked ??= askBothApps(t));

/** What only one of two lists has. */
const inOneOnly = (desktop, web) => [
  ...desktop.filter(what => !web.includes(what)).map(what => ({ what, only: 'desktop' })),
  ...web.filter(what => !desktop.includes(what)).map(what => ({ what, only: 'web' })),
];

/** What each app lets the person of a state do. The web app has only viewers in a suspended organization. */
const ROLES = {
  desktop: { ...{ analyst: 'analyst', viewer: 'viewer' }, suspended: 'administrator' },
  web: { ...{ analyst: 'analyst', viewer: 'viewer' }, suspended: 'viewer' },
};
/**
 * The differences of one function, by its name. When the administrator's answers differ, those of another
 * state are explained by it as long as each app answers as it answers the administrator, or refuses a role
 * that may not do this. Any other state is a difference of its own.
 */
function differencesOf({ name, whose, ...addresses }, { desktop, web }) {
  const [method, route] = (addresses.desktop ?? addresses.web).split(' ');
  const permission = requiredPermission(method, route);
  const pairs = Object.keys(STATES).map(state => ({
    ...{ state, desktop: desktop.answers[state][name], web: web.answers[state][name] },
  }));
  const differs = pair => pair.desktop !== pair.web;
  const [first, ...others] = pairs;
  const isExplained = pair =>
    differs(first) &&
    ['desktop', 'web'].every(
      app =>
        pair[app] === first[app] ||
        (pair[app] === NOT_FOR_THE_ROLE && !PERMISSIONS[ROLES[app][pair.state]][permission]),
    );
  /** The desktop has the function in a suspended organization, and the web app has no role for it. */
  const isSuspendedRule = pair =>
    pair.state === 'suspended' &&
    pair.web === NOT_FOR_THE_ROLE &&
    rankOf(pair.desktop) > rankOf(NOT_FOR_THE_ROLE);
  const told = (what, pair) => ({
    ...{ what, only: appWithMore(pair) },
    seen: `${name} (${whose}), ${pair.state}: ${pair.desktop} on the desktop, ${pair.web} on the web`,
  });

  const left = others.filter(pair => differs(pair) && !isSuspendedRule(pair) && !isExplained(pair));
  return [
    ...(differs(first) ? [told(name, first)] : []),
    ...pairs
      .filter(isSuspendedRule)
      .map(pair => told(`${permission} in a suspended organization`, pair)),
    ...Object.values(Object.groupBy(left, appWithMore)).map(group =>
      told(`${name} (${group.map(({ state }) => state).join(', ')})`, group[0]),
    ),
  ];
}
const differentFunctions = apps => APP_FUNCTIONS.flatMap(each => differencesOf(each, apps));

const WEB = path.join(__dirname, '..');
const SUPABASE = path.join(WEB, '../deploy/supabase');
const MIGRATIONS = path.join(SUPABASE, 'migrations');
const PAGE_SERVICE = path.join(SUPABASE, 'functions/threatlint-credentials-page/service.mjs');
const read = (...parts) => fs.readFileSync(path.join(...parts), 'utf8');
const CONFIRM_PAGE = read(WEB, 'confirm/confirm.js');
/** These have another name on the web: the gateway says itself who asks, and proves it with a ticket. */
const TWINS = { sync_me: 'sync_person', github_caller: 'github_ticket' };
/** Of these, only a server may call each: the web gateway, or the project's own functions. */
const OF_A_SERVER = /^(?:gw|svc|gateway)_/;
const STATEMENT =
  /^\s*(create(?: or replace)?|drop|grant execute on|revoke (?:all|execute) on) function([^;]*?)(?:\b(?:to|from) ([^;()]+);|\breturns\b|;)/gm;
/**
 * The functions of the project, without threatlint_, that somebody who is signed in may call, after all the
 * migrations in their order. A function that no grant names is an error, because a new one is everybody's:
 * write the grant out, and do not build its text.
 */
function grantedToPeople() {
  const granted = new Map();
  for (const file of fs.readdirSync(MIGRATIONS).toSorted()) {
    for (const [, verb, functions, roles = ''] of read(MIGRATIONS, file).matchAll(STATEMENT))
      for (const [, name] of functions.matchAll(/public\.threatlint_(\w+)\(/g)) {
        if (OF_A_SERVER.test(name)) continue;
        if (verb.startsWith('create')) granted.set(name, granted.get(name) ?? null);
        else if (verb === 'drop') granted.delete(name);
        else if (/\bauthenticated\b/.test(roles)) granted.set(name, verb.startsWith('grant'));
      }
  }
  const names = [...granted.keys()];
  assert.deepEqual(
    names.filter(name => granted.get(name) === null),
    [],
    'the migrations do not say in a statement of their own whether a person may call these',
  );
  return names.filter(name => granted.get(name));
}

/** The body of each function of the project after all the migrations, by its name with its schema. */
function bodiesOfFunctions() {
  const DEFINITION = /^create or replace function (\w+\.\w+)\([^$]*?\bas \$\$\n([^]*?)\n\$\$;/gm;
  const bodies = new Map();
  for (const file of fs.readdirSync(MIGRATIONS).toSorted())
    for (const [, name, body] of read(MIGRATIONS, file).matchAll(DEFINITION))
      bodies.set(name, body);
  return bodies;
}
const allOf = (text, pattern) => new Set([...text.matchAll(pattern)].map(([, name]) => name));
const rulesIn = body => allOf(body, /\bthreatlint_private\.(op_\w+)\(/g);

/**
 * The functions that both apps reach over the confirmation page: those that the page and its service call,
 * and those whose every rule also runs when a request is confirmed.
 */
function reachedOnThePage(names) {
  const bodies = bodiesOfFunctions();
  const confirmed = rulesIn(bodies.get('threatlint_private.op_confirm'));
  const calledThere = new Set([
    ...allOf(CONFIRM_PAGE, /\brpc\('(\w+)'/g),
    ...allOf(read(PAGE_SERVICE), /'threatlint_(\w+)'/g),
  ]);
  return names.filter(name => {
    const body = bodies.get(`public.threatlint_${name}`);
    assert.ok(body, `the body of threatlint_${name} is not read: write it between $$ and $$;`);
    const rules = rulesIn(body);
    return calledThere.has(name) || (rules.size > 0 && rules.isSubsetOf(confirmed));
  });
}

/** The kinds of requests that the project knows: { [kind]: [the choices that the page may send] }. */
function kindsOfRequests() {
  const shapes = bodiesOfFunctions().get('threatlint_private.confirmation_kind');
  return Object.fromEntries(
    [...shapes.matchAll(/\('(\w+)', '(\{[^']*\})'::jsonb\)/g)].map(([, kind, shape]) => [
      kind,
      JSON.parse(shape).choices,
    ]),
  );
}

/** The scripts below web/<folder>, as [path from web/, text]. */
const scriptsIn = folder =>
  fs
    .readdirSync(path.join(WEB, folder), { recursive: true })
    .filter(name => /\.c?js$/.test(name))
    .map(name => [`${folder}/${name.replaceAll('\\', '/')}`, read(WEB, folder, name)]);

/**
 * How a module takes a typed secret of an organization's connection. In the core and the servers it has it
 * sealed, or sends it to the service that does. A page draws an input for each secret of a provider, or
 * reads such an input. A module that does it in another way is not seen.
 */
const TAKES_SECRETS = {
  lib: /\bcredentials\.seal\(|\baction: 'seal'/,
  public: new RegExp(
    `\\bprovider\\.secrets\\b|\\bmanagement-connection-(?:${SECRET_NAMES.join('|')})\\b`,
  ),
};

const BUILD_BOTH =
  'one app has what the other has not: build it for both (docs/development.md, "Both apps do the same")';
/** Fails for a difference that EXCEPTIONS does not have, and for one that it has and that is gone. */
function compare(part, found, advice = BUILD_BOTH) {
  const listed = EXCEPTIONS.filter(exception => exception.part === part).flatMap(({ what, only }) =>
    what.map(each => `${each}: only ${only}`),
  );
  const said = found.map(({ what, only, seen }) => ({ text: `${what}: only ${only}`, seen }));
  const unlisted = said.filter(({ text }) => !listed.includes(text));
  assert.deepEqual(
    unlisted.map(({ text, seen }) => (seen ? `${text} (${seen})` : text)),
    [],
    advice,
  );
  assert.deepEqual(
    listed.filter(each => !said.some(({ text }) => text === each)),
    [],
    'no difference any more: take it out of EXCEPTIONS and lower AT_MOST',
  );
}

describe('Feature: the desktop and the web app do the same', () => {
  it('Scenario: Given the /api routes of both apps, when compared with the table, then each route is a function or a way in, and each function has its route', async t => {
    const apps = await bothApps(t);
    for (const app of ['desktop', 'web']) {
      const listed = new Set([...APP_FUNCTIONS.map(each => each[app]), ...TRANSPORT]);
      listed.delete(null);
      const { routes } = apps[app];
      assert.deepEqual(
        {
          'without a line': [...routes].filter(route => !listed.has(route)),
          'without a route': [...listed].filter(route => !routes.has(route)),
        },
        { 'without a line': [], 'without a route': [] },
        `${app}: decide what the function is, and add its line to helpers/app-functions.cjs`,
      );
    }
    const names = APP_FUNCTIONS.map(({ name }) => name);
    assert.equal(new Set(names).size, names.length, 'a name is there twice');
  });

  it('Scenario: Given the same organization open in both apps, when an administrator, an analyst, a viewer and the administrator of a suspended one ask for every function, then only the listed ones answer differently', async t => {
    compare('functions', differentFunctions(await bothApps(t)));
  });

  it('Scenario: Given what each app gives to the route modules of an organization, when compared, then only the listed services are missing in one', async t => {
    const { desktop, web } = await bothApps(t);
    assert.deepEqual(desktop.services, Object.keys(SERVICES), 'the test sees what it looks for');
    compare('services', inOneOnly(desktop.services, web.services));
  });

  it('Scenario: Given the MCP endpoint of both apps, when an AI client comes, then it finds the same tools, and only the listed ways in are missing in one', async t => {
    const { desktop, web } = await bothApps(t);
    assert.ok(desktop.mcp.length > 1);
    compare('mcp', inOneOnly(desktop.mcp, web.mcp));
  });

  it('Scenario: Given the functions that the migrations let a signed-in person call, when compared with those of the web app, then only the listed ones have no twin and are not reached by a request to confirm', () => {
    const granted = grantedToPeople();
    assert.ok(granted.includes('members'), 'the grants are read');
    const onThePage = reachedOnThePage(granted);
    assert.ok(onThePage.includes('confirm_member'), 'the rules of a request are read');
    compare(
      'database',
      granted
        .filter(name => !Object.hasOwn(WEB_FUNCTIONS, TWINS[name] ?? name))
        .filter(name => !onThePage.includes(name))
        .map(what => ({ what, only: 'desktop' })),
    );
  });

  it('Scenario: Given the kinds of requests that the project knows, when the sources are read, then each has its words, a caller in the core and a part of the confirmation page', () => {
    const kinds = kindsOfRequests();
    const names = Object.keys(kinds).toSorted();
    assert.ok(names.includes('confirm_member'), 'the kinds are read');
    const { KINDS } = loadPublicScript('confirmation-words.js', { window: {} }).window
      .ThreatlintConfirmationWords;
    const asked = scriptsIn('lib')
      .filter(([, text]) => text.includes("/confirmations.cjs')"))
      .flatMap(([, text]) => [...allOf(text, /\bask\(\s*'(\w+)'/g)]);
    const parts = allOf(CONFIRM_PAGE, /\bPARTS\.(\w+) =/g);
    const [, ticks] = /\bconst TICKS = \{([^]*?)\n {2}\};/.exec(CONFIRM_PAGE);
    const tickNames = allOf(ticks, /^ {4}(\w+):/gm);
    assert.deepEqual(
      {
        words: plain(KINDS).toSorted(),
        callers: [...new Set(asked)].toSorted(),
        // A kind that has no part of its own is answered with ticks alone.
        parts: names.filter(
          name => parts.has(name) || kinds[name].every(choice => tickNames.has(choice)),
        ),
      },
      { words: names, callers: names, parts: names },
      'add the kind to public/confirmation-words.js, to what asks for it in lib/, and to confirm/confirm.js',
    );
  });

  it('Scenario: Given the modules of both apps, when they are read, then only the confirmation page and the listed ones take a typed secret of an organization', () => {
    const found = Object.entries(TAKES_SECRETS).flatMap(([folder, takes]) =>
      scriptsIn(folder).filter(([, text]) => takes.test(text)),
    );
    compare(
      'secrets',
      found.map(([what]) => ({ what, only: 'desktop' })),
      'a secret of an organization is typed on the confirmation page alone: ask for it in web/confirm/',
    );
  });

  it('Scenario: Given the guides, when they say that an administrator allows, chooses, changes or confirms something in the desktop app, then they also name the confirmation page, with which both apps do it', () => {
    const DOCS = path.join(WEB, '../docs');
    const SENT_AWAY =
      /\badministrators?\b[^.]*\b(?:allow|cho[ios]|chang|confirm)\w*[^.]*\b(?:in|use) the (?:Threatlint )?desktop app\b/i;
    const found = fs
      .readdirSync(DOCS)
      .filter(name => name.endsWith('.md'))
      .flatMap(name =>
        // A paragraph is one line. The address of a link is not part of what it says.
        read(DOCS, name)
          .replaceAll(/\]\([^)]*\)/g, ']')
          .split('\n')
          .filter(line => SENT_AWAY.test(line) && !line.includes('confirmation page'))
          .map(line => `${name}: ${line}`),
      );
    assert.deepEqual(found, []);
  });

  it('Scenario: Given the list of exceptions, when it is read, then each has a reason and a step that ends it, none is there twice, and there are no more than allowed', () => {
    for (const { what, step, why } of EXCEPTIONS)
      assert.ok(Object.hasOwn(STEPS, step) && why, `${what}: a step of STEPS and a reason`);
    const names = EXCEPTIONS.flatMap(({ part, what }) => what.map(each => `${part}: ${each}`));
    assert.equal(new Set(names).size, names.length, 'an exception is there twice');
    assert.equal(
      names.length,
      AT_MOST,
      'AT_MOST is the number of exceptions, and only gets smaller',
    );
  });
});
