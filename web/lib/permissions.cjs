'use strict';

/**
 * The one table of roles and permissions. The web gateway (rbac.cjs, web-server.cjs) and the desktop
 * (desktop-access.cjs) both ask it, so a person may do the same in both apps. The database decides
 * again on every write.
 *
 * A `read` route never uses a credential: what a viewer sees is what is stored. A GET that calls a
 * service live therefore needs `review`. tests/permission-routes.test.cjs lists every route of the
 * Workbench with its permission and fails for a new one.
 *
 * In a suspended organization an administrator or analyst keeps the role, and starts nothing. On the web the
 * gateway sees only the request, so WHILE_SUSPENDED names what goes on there, and everything else that
 * needs more than `read` is refused (requestRefusal). On the desktop whatever starts something asks itself.
 */
const ROLES = Object.freeze(['administrator', 'analyst', 'viewer']);
const PERMISSIONS = Object.freeze({
  administrator: Object.freeze({
    read: true,
    review: true,
    manageFindings: true,
    manageSettings: true,
    manageMembers: true,
  }),
  analyst: Object.freeze({
    read: true,
    review: true,
    manageFindings: true,
    manageSettings: false,
    manageMembers: false,
  }),
  viewer: Object.freeze({
    read: true,
    review: false,
    manageFindings: false,
    manageSettings: false,
    manageMembers: false,
  }),
});

/** GETs that ask a service with a credential: ServiceNow, a model server, source control. */
const LIVE_READS = [
  /^\/api\/scm\/connections(?:\/[^/]+\/(?:repositories|branches))?$/,
  /^\/api\/trackers\/servicenow-avit\/context-values$/,
  /^\/api\/sidekick\/owner$/,
  /^\/api\/lmstudio\/models$/,
];

/** pathname as routeOf answers it. */
const isLiveRead = pathname => LIVE_READS.some(route => route.test(pathname));

/** Writes that concern only the person: their sign-in, choice of organization, preferences, conversations. */
const PERSONAL_WRITES = [
  /^\/api\/shared-library(?:\/|$)/,
  /^\/api\/launch(?:\/|$)/,
  /^\/api\/model-preferences$/,
  /^\/api\/metrics\/preferences$/,
  /^\/api\/ui-preferences$/,
];

const SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS'];

/** Express routes accept mixed case and an optional trailing slash by default. */
const routeOf = pathname =>
  String(pathname || '')
    .toLowerCase()
    .replace(/\/+$/, '');

function requiredPermission(method, pathname) {
  const verb = String(method || '').toUpperCase();
  pathname = routeOf(pathname);
  // A personal sign-in, so that reviews can read keys; the setup is the company's.
  if (pathname === '/api/aws/login') return 'review';
  if (pathname.startsWith('/api/aws/')) return 'manageSettings';
  if (SAFE_METHODS.includes(verb)) return isLiveRead(pathname) ? 'review' : 'read';
  if (
    pathname.startsWith('/api/access/') ||
    pathname.startsWith('/api/shared-library/members/') ||
    pathname.startsWith('/api/shared-library/github-access/') ||
    pathname === '/api/shared-library/organizations/delete'
  )
    return 'manageMembers';
  // The web app's end of the organization's model there, and its changes of the organization's connections.
  if (
    pathname === '/api/shared-library/organizations/web-model/stop' ||
    /^\/api\/shared-library\/connections(?:\/|$)/.test(pathname)
  )
    return 'manageSettings';
  if (PERSONAL_WRITES.some(route => route.test(pathname))) return 'read';
  if (verb === 'DELETE' && /^\/api\/conversations\/[^/]+$/.test(pathname)) return 'read';
  // Saving, testing, deleting and importing connections, and choosing a provider's default, change the
  // organization's settings. Each route outside the first pattern is pinned by name, so a new one never
  // falls through to review. Activating a saved source (/connections/:id/activate) is not among them: a
  // member starts it in their own session, and only a derived short-lived token or the row's own token
  // leaves the gateway, never a password or private key.
  if (
    /^\/api\/management\/connections(?:\/[^/]+)?(?:\/test)?\/?$/.test(pathname) ||
    pathname === '/api/management/connections/connect' ||
    /^\/api\/management\/connections\/[^/]+\/default$/.test(pathname) ||
    /^\/api\/management\/connections\/import\/[^/]+$/.test(pathname) ||
    /^\/api\/(?:servicenow|semgrep)\/settings(?:\/|$)/.test(pathname) ||
    /^\/api\/issue-trackers\/[^/]+\/settings(?:\/|$)/.test(pathname) ||
    /^\/api\/scanners\/[^/]+\/settings(?:\/|$)/.test(pathname)
  )
    return 'manageSettings';
  // A query over stored facts. It never uses a credential or writes anything.
  if (verb === 'POST' && pathname === '/api/metrics/query') return 'read';
  if (pathname.startsWith('/api/management/findings')) return 'manageFindings';
  // Everything else starts or changes work, each analyst's own source sessions and Codex sign-in included.
  return 'review';
}

/**
 * Whether a request is answered while nobody is signed in to a Workbench that requires it
 * (desktop-access.cjs): every read of what is stored, so that the page loads under its login page,
 * and the writes that concern only the person, their sign-in among them. A company's setup link too:
 * it may come before the first sign-in, and the person confirms it in the app. Nothing here starts or
 * changes work, or uses a saved credential: a live read waits for the sign-in.
 */
function allowedSignedOut(method, pathname) {
  const verb = String(method || '').toUpperCase();
  pathname = routeOf(pathname);
  if (SAFE_METHODS.includes(verb)) return !isLiveRead(pathname);
  if (PERSONAL_WRITES.some(route => route.test(pathname))) return true;
  return verb === 'POST' && ['/api/metrics/query', '/api/aws/setup'].includes(pathname);
}

/**
 * What a member of a suspended organization may still do on the web besides reading, if their role allows it:
 * exactly what the desktop does not refuse there. A new route is refused until it is named here.
 * tests/permission-routes.test.cjs has the same decision for every route.
 */
const WHILE_SUSPENDED = [
  // Ending work.
  'POST /api/scan-import/:id/cancel',
  'POST /api/security-scanner/scans/:id/cancel',
  'POST /api/binary-scans/:id/cancel',
  'POST /api/detect-xshell/scans/:id/cancel',
  'POST /api/detect-2shell/scans/:id/cancel',
  'POST /api/runtime/scans/:id/cancel',
  'POST /api/sidekick/jobs/:id/cancel',
  // Removing.
  'DELETE /api/management/connections/:id',
  'DELETE /api/scm/connections/:id',
  'DELETE /api/session/:id/reports/:reportId',
  'DELETE /api/session/:id/files',
  'DELETE /api/library/reports/:id',
  'DELETE /api/design-inputs/:id',
  'DELETE /api/binary-scans/:id',
  'DELETE /api/sidekick/loadouts/:name',
  'DELETE /api/sidekick/runs/:id',
  'DELETE /api/issue-trackers/:id/settings',
  'DELETE /api/codex/login',
  'POST /api/sidekick/actions/purge',
  'POST /api/sidekick/owner-cache/clear',
  // The person's own settings and sign-ins.
  'POST /api/servicenow/settings',
  'POST /api/semgrep/settings',
  'POST /api/scanners/:tool/settings',
  'POST /api/codex/login',
  'POST /api/runtime/auth/browser/start',
  'POST /api/runtime/auth/browser/:id/finish',
  'GET /api/aws/login',
  'POST /api/aws/login',
  'DELETE /api/aws/login',
  'GET /api/aws/profiles',
  'POST /api/aws/setup',
  // The person's own sources, and workspaces.
  'POST /api/session/local',
  'POST /api/session/clone',
  'GET /api/scm/connections',
  'POST /api/scm/connections',
  'GET /api/scm/connections/:id/repositories',
  'GET /api/scm/connections/:id/branches',
  'POST /api/scm/checkout',
  'POST /api/scm/reconnect',
  // Asking a service with the person's own credentials.
  'GET /api/lmstudio/models',
  'POST /api/models',
  'GET /api/trackers/servicenow-avit/context-values',
  'POST /api/trackers/servicenow-avit/items',
  'POST /api/sidekick/avit/search',
  'POST /api/semgrep/false-positive/matches',
  // Records that stay in the workspace.
  'POST /api/design-inputs',
  'POST /api/sidekick/loadouts',
  'POST /api/sidekick/import',
  'POST /api/intelligence/sync',
  'POST /api/intelligence/ingestions',
  'POST /api/intelligence/composites',
  'POST /api/intelligence/composites/:id/servicenow-preview',
  'POST /api/intelligence/developer-risk-preview',
].map(route => new RegExp(`^${route.replace(/:\w+/g, '[^/]+')}$`));

/** What a viewer of the organization `name` is told: the one wording for every answer and page. */
const viewerText = name =>
  `You are a viewer in ${name}: you can look at everything, but not start or change anything. Ask an administrator of ${name} if you need to.`;

/** What an administrator or analyst of the suspended organization `name` is told, in both apps. */
const suspendedText = name =>
  `${name} is suspended by the library owner. You can read its reports, but you cannot start anything new there until that ends.`;
/** The same about its connections. */
const suspendedConnectionsText = name =>
  `${name} is suspended by the library owner. Its connections can be read and removed.`;

/** What the web gateway answers, with 403, a member whose role does not allow a request. */
const roleRefusal = role => ({
  error: `Your ${role} role cannot perform this action`,
  code: 'role_forbidden',
});

/**
 * Why the web gateway refuses a request, { status, body }, or null when it may go on.
 * current is what permissionsFor() says of the person now (rbac.cjs, gateway/membership.cjs): its
 * permissions leave out everything a suspension could stop, and suspended is { name } of the organization.
 */
function requestRefusal({ role, permissions, suspended }, method, pathname) {
  const permission = requiredPermission(method, pathname);
  if (permissions[permission]) return null;
  if (!suspended || !PERMISSIONS[role][permission]) return { status: 403, body: roleRefusal(role) };
  const route = routeOf(pathname);
  if (WHILE_SUSPENDED.some(named => named.test(`${method} ${route}`))) return null;
  const textOf = /^\/api\/management\/connections(?:\/|$)/.test(route)
    ? suspendedConnectionsText
    : suspendedText;
  return { status: 409, body: { error: textOf(suspended.name), code: 'suspended' } };
}

module.exports = {
  ROLES,
  PERMISSIONS,
  requiredPermission,
  allowedSignedOut,
  viewerText,
  suspendedText,
  suspendedConnectionsText,
  roleRefusal,
  requestRefusal,
};
