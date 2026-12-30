'use strict';

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('./lib/program-search.cjs');

const express = require('express');
const http = require('node:http');
const path = require('node:path');
const { createAuth } = require('./lib/web-auth.cjs');
const { createProfileWorkers } = require('./lib/profile-workers.cjs');
const { stateDirectory, acquireStateLock } = require('./lib/web-state.cjs');
const { auth0Configuration } = require('./lib/auth0-config.cjs');
const { createAuth0Api } = require('@auth0/auth0-express-api');
const { AuthClient } = require('@auth0/auth0-auth-js');
const { createCompanies } = require('./lib/companies.cjs');
const { createAccessControl } = require('./lib/rbac.cjs');
const { requestRefusal } = require('./lib/permissions.cjs');
const { registerGatewayManagement } = require('./lib/management-gateway.cjs');
const { createAuth0Management } = require('./lib/auth0-management.cjs');
const { createOrganizationService } = require('./lib/organization-service.cjs');
const { createMailer } = require('./lib/mailer.cjs');
const { createInvitationService, NOT_SENT } = require('./lib/invitation-service.cjs');
const { createOrganizationRecords } = require('./lib/organization-records/index.cjs');
const { createRateLimiter } = require('./lib/gateway/rate-limits.cjs');
const { createLiveSessions } = require('./lib/gateway/live-sessions.cjs');
const { registerMemberRoutes } = require('./lib/gateway/member-routes.cjs');
const { registerAccountRoutes } = require('./lib/gateway/account-routes.cjs');
const { createMembership, pausedAccess } = require('./lib/gateway/membership.cjs');
const { createOrganizationModels } = require('./lib/gateway/organization-models.cjs');
const { createOrganizationPlaces } = require('./lib/gateway/organization-place.cjs');
const { createWebConnections } = require('./lib/gateway/organization-connections.cjs');
const { createOrganizationLibrary } = require('./lib/gateway/organization-reports.cjs');
const { createLibraryScopes } = require('./lib/gateway/library-scopes.cjs');
const { createKeptTokens } = require('./lib/gateway/kept-tokens.cjs');
const { createGithubFreshness } = require('./lib/gateway/github-freshness.cjs');
const {
  registerOrganizationRoutes,
  registerOrganizationAccess,
} = require('./lib/gateway/organization-routes.cjs');
const { createGitHubLookup } = require('./lib/github-lookup.cjs');
const {
  webOrganizationsConfig,
  ORGANIZATIONS_ENV,
  DATABASE_URL_ENV,
} = require('./lib/web-organizations/config.cjs');
const { createProjectLink } = require('./lib/web-organizations/project-link.cjs');
const { createReportFiles } = require('./lib/web-organizations/report-files.cjs');
const { createGitHubNames } = require('./lib/web-organizations/github-number.cjs');
const { createModuleSets } = require('./lib/web-organizations/module-sets.cjs');
const { createUsersConfig, createSupabaseUsers } = require('./lib/supabase-users.cjs');
const { createWorkerProxy } = require('./lib/gateway/worker-proxy.cjs');
const { createUploadDeadline } = require('./lib/upload-deadline.cjs');
const { webOrigin, originAllowed } = require('./lib/gateway/origin-policy.cjs');
const { requestPath, withoutParameter } = require('./lib/gateway/request-path.cjs');
const { registerPageFiles, registerPageShell } = require('./lib/routes/page-files.cjs');
const { registerLibraryRoutes } = require('./lib/gateway/library-routes.cjs');
const { createLibrarySync } = require('./lib/data/library-sync.cjs');
const { workerFetch, workerJson } = require('./lib/gateway/worker-fetch.cjs');
const { createFileReportLibrary } = require('./lib/data/report-library-file.cjs');
const { createPgReportLibrary } = require('./lib/data/report-library-pg.cjs');
const { createDatabase, untilDatabaseReady } = require('./lib/data/database.cjs');
const {
  loadDocumentSnapshot,
  createPgDocuments,
  unsavedReport,
} = require('./lib/data/documents.cjs');
// One loopback set for the Workbench: lib/http.cjs guards the local runner with the same three hosts.
const { HttpError, LOOPBACK_HOSTS } = require('./lib/http.cjs');

// The install's web/ folder: the sign-in pages, the Workbench page and the packaged Auth0 SPA SDK are
// served from here.
const webRoot = __dirname;
/**
 * With organizations in Supabase, the refusals of the session gate that send a page load to the sign-in
 * page, which is served before the gate, so it does not lead back here.
 */
const SIGN_IN_CODES = new Set(['paused', 'access_unknown']);
/** Whether a browser loads a page. The pages' own requests take any type, and get the refusal itself. */
const isPageLoad = ({ method, path: route, headers }) =>
  method === 'GET' &&
  !route.toLowerCase().startsWith('/api/') &&
  Boolean(headers.accept?.includes('text/html'));

function createWebApp(options = {}) {
  const origin = webOrigin(
    options.origin || process.env.THREATLINT_WEB_ORIGIN || 'https://app.threatlint.dev',
  );
  const logLine = typeof options.log === 'function' ? options.log : line => console.error(line);
  const configuration = auth0Configuration(origin, options.auth0, process.env, logLine);
  // GitHub sign-ins get a Supabase Auth user (lib/supabase-users.cjs) only when
  // THREATLINT_SUPABASE_CREATE_USERS is 1. options.supabaseUsers replaces the environment's settings;
  // false is off.
  const supabaseProject =
    options.supabaseUsers === undefined
      ? createUsersConfig(process.env, logLine)
      : options.supabaseUsers || null;
  // Organizations in the team library's Supabase project (lib/web-organizations/config.cjs), or null: they
  // are Auth0's. { config } from main(); tests add the link's transports, the GitHub lookup and the clock.
  const shared = options.webOrganizations || null;
  const authShutdown = new AbortController();
  const tenantOrigin = `https://${configuration.domain}`;
  // Named, because not every browser counts the WebSocket of this host as 'self'.
  const socketOrigin = `${origin.protocol === 'https:' ? 'wss' : 'ws'}://${origin.host}`;
  const csp = `default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' ${socketOrigin} ${tenantOrigin}; frame-src ${tenantOrigin}; worker-src 'self'; img-src 'self' data:; media-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`;
  // These are official SDK transports. Test injection changes transport, never token validation.
  /** How often the tenant did not answer: the SDK says the same of that as of a token that is wrong. */
  let auth0Failures = 0;
  const sdkFetch = async (url, init = {}) => {
    try {
      const response = await (options.auth0Fetch || fetch)(url, {
        ...init,
        redirect: 'error',
        signal: AbortSignal.any([
          authShutdown.signal,
          AbortSignal.timeout(10_000),
          ...(init.signal ? [init.signal] : []),
        ]),
      });
      if (response.status === 429 || response.status >= 500) auth0Failures += 1;
      return response;
    } catch (error) {
      auth0Failures += 1;
      throw error;
    }
  };
  const auth0Router = createAuth0Api({
    domain: configuration.domain,
    clientId: configuration.clientId,
    audience: configuration.audience,
    customFetch: sdkFetch,
  });
  const auth0Client = new AuthClient({
    domain: configuration.domain,
    clientId: configuration.clientId,
    customFetch: sdkFetch,
  });
  if (process.env.THREATLINT_MAX_PROFILES)
    logLine(
      'THREATLINT_MAX_PROFILES has no effect: everybody who signs in gets a Workbench. You can remove it from the settings.',
    );
  const directory = options.directory || stateDirectory();
  const mode = options.mode || process.env.THREATLINT_PROFILE_MODE || 'docker';
  if (mode === 'process' && !LOOPBACK_HOSTS.has(origin.hostname))
    throw new Error('Process profiles are only available for trusted loopback development');
  // main() takes the state lock before it prepares the database and passes its release function here.
  if (options.stateLock !== undefined && typeof options.stateLock !== 'function')
    throw new TypeError('stateLock must be the release function acquireStateLock returned');
  if (
    options.changeSaveMs !== undefined &&
    (!Number.isSafeInteger(options.changeSaveMs) || options.changeSaveMs < 0)
  )
    throw new TypeError('changeSaveMs must be whole milliseconds');
  const release = options.stateLock || acquireStateLock(directory);
  let auth, workers, access, companies, organizations, invitations, librarySync, records;
  let link = null,
    membership = null,
    models = null,
    connections = null,
    organizationLibrary = null,
    kept = null,
    freshness = null;
  // Settles once the organization records are brought up to date at startup (never rejects).
  let recordsStartup = Promise.resolve();
  // The gateway's PostgreSQL database (web/lib/data/database.cjs), when main() or a test gives one.
  const database = options.database || null;
  // The gateway's JSON document stores: files under `directory` unless a documents adapter is given.
  const documents = options.documents;
  // How long a sign-out, a role change or a member removal waits for the database to save it.
  const changeSaveMs = options.changeSaveMs ?? 5000;
  /**
   * Resolves (to null) once every gateway record change made so far is saved: at once with files,
   * where each change is written before the request goes on. With a documents adapter that saves
   * behind the request (PostgreSQL), it waits for the save at most changeSaveMs, retrying a failed one,
   * and otherwise rejects with a 503 (code database_unavailable) whose message is inEffect, the change
   * that already applies on this gateway, followed by what that means. The save goes on in the
   * background either way, and a revocation stays in effect in memory.
   *
   * With { signOut: true } it resolves to that message instead of rejecting: a sign-out is done in the
   * browser the moment the cookie goes, and the browser must then end the identity provider's session
   * too, which it does only after a successful answer. A 503 would leave that session signed in on a
   * shared computer, a worse outcome than a sign-out a restart could undo.
   */
  async function saved(inEffect, { signOut = false } = {}) {
    if (typeof documents?.flush !== 'function') return null;
    try {
      await documents.flush({ retryForMs: changeSaveMs });
      return null;
    } catch (cause) {
      const message = `${inEffect} The database has not confirmed it yet: the gateway keeps saving it, and if the gateway restarts before it is saved, the change is undone. Check again in a few seconds.`;
      if (signOut) return message;
      throw Object.assign(new Error(message, { cause }), {
        status: 503,
        code: 'database_unavailable',
        retryAfter: 5,
      });
    }
  }
  try {
    companies = createCompanies({ companies: options.companies, directory, documents });
    if (shared) kept = createKeptTokens({ isLive: hash => auth.isLive(hash), now: options.now });
    auth = createAuth({
      directory,
      sessionTtlMs: options.sessionTtlMs,
      now: options.now,
      documents,
      onSessionEnded: kept?.ended,
    });
    if (shared) {
      if (companies.list().length)
        throw new Error(
          `This gateway still has organizations of Auth0. Set ${ORGANIZATIONS_ENV}=auth0; moving them is not possible yet.`,
        );
      const { config, createPool, fetchImpl, now } = shared;
      link = createProjectLink({ config, createPool, fetchImpl, log: logLine });
      membership = createMembership({ link, auth, issuer: `${tenantOrigin}/`, now });
      freshness = createGithubFreshness({ link, membership, now, log: logLine });
      const inOrganizations = createOrganizationPlaces({ link, membership });
      models = createOrganizationModels({
        ...{ link, places: inOrganizations, project: config.host, log: logLine },
      });
      connections = createWebConnections({ places: inOrganizations, log: logLine });
      organizationLibrary = createOrganizationLibrary({
        ...{ places: inOrganizations, reportFiles: createReportFiles({ link, log: logLine }) },
        mayPublish: user => mayPublish(user),
        log: logLine,
      });
    }
    access = createAccessControl({
      directory,
      adminSubjects: options.adminSubjects,
      issuer: `${tenantOrigin}/`,
      documents,
      membership,
    });
    const management = createAuth0Management({
      ...(options.auth0Management || {}),
      domain: configuration.domain,
      transport: options.auth0ManagementFetch || options.auth0Fetch || fetch,
      signal: authShutdown.signal,
    });
    // A new member's role is saved before Auth0 makes them a member, so a restart never loses it,
    // and an invitation is saved before its email is sent, so a restart never breaks a sent link.
    const invitationSaved = notSaved =>
      saved('').catch(error => {
        throw Object.assign(
          new Error(
            notSaved ||
              'The member was not added: the database did not confirm their role in time. Try again in a few seconds.',
            { cause: error },
          ),
          { status: 503, code: 'database_unavailable', retryAfter: 5 },
        );
      });
    // Organizations and invitations (lib/organization-records): the team library's Supabase project
    // when THREATLINT_SUPABASE_URL, _SECRET_KEY and _ENCRYPTION_KEY are set; on a loopback development
    // origin otherwise the gateway document management/invitations.json; else unavailable (503).
    // options.organizationRecords replaces the store (tests).
    records = createOrganizationRecords({
      origin: origin.origin,
      directory,
      documents,
      issuer: `${tenantOrigin}/`,
      saved: invitationSaved,
      notSaved: NOT_SENT,
      organizationOf: id => companies.forOrganization(id),
      fetchImpl: options.supabaseFetch || fetch,
      records: options.organizationRecords,
      ...(options.now ? { now: options.now } : {}),
    });
    if (!records.available && records.reason) logLine(records.reason);
    if (records.store === 'supabase' && !shared)
      // In the background: an earlier gateway's invitations move to Supabase once, every known
      // organization is saved, and values a previous key sealed are sealed again. A failure is retried
      // at the next start; creating an invitation saves its organization anyway.
      recordsStartup = (async () => {
        await records.importLegacy();
        const known = companies.list().map(company => companies.get(company.slug));
        if (known.length) await records.saveOrganizations(known);
        await records.rekey();
      })().catch(error =>
        logLine(
          `The organization records in Supabase could not be brought up to date (${error?.code || error?.name || 'error'}); the gateway tries again at its next start.`,
        ),
      );
    organizations = createOrganizationService({
      directory,
      issuer: `${tenantOrigin}/`,
      companies,
      management,
      grantCreator: (identity, company) => access.grantCreator(identity, company),
      records,
      documents,
    });
    // Invitation email (lib/mailer.cjs): null, so no invitation can be sent, until THREATLINT_MAIL_*
    // or options.mail configures it. Tests inject the provider's transport, never its checks.
    const mailer = createMailer({
      ...(options.mail || {}),
      transport: options.mailFetch || fetch,
      signal: authShutdown.signal,
    });
    invitations = createInvitationService({
      issuer: `${tenantOrigin}/`,
      origin: origin.origin,
      companies,
      management,
      mailer,
      access,
      records,
      saved: invitationSaved,
      log: logLine,
      ...(options.now ? { now: options.now } : {}),
    });
    // A worker cannot reach the gateway: it is asked, for as long as it runs, what it needs.
    const onReady = (user, worker) => void models?.serve(user, worker);
    // A test's own workers may be a function, which is given onReady.
    workers =
      (typeof options.workers === 'function' ? options.workers({ onReady }) : options.workers) ||
      createProfileWorkers({
        onReady,
        directory,
        mode,
        image: process.env.THREATLINT_PROFILE_IMAGE || 'threatlint-profile:local',
        ...(process.env.THREATLINT_PROFILE_NAMESPACE
          ? { namespace: process.env.THREATLINT_PROFILE_NAMESPACE }
          : {}),
        // An idle worker's new reports reach the shared library before it stops.
        beforeRetire: (user, worker) => librarySync?.beforeRetire(user, worker),
        // A test's gateway passes workerSealCli: false, so its process workers start no Python.
        ...(options.workerSealCli === false ? { sealCli: false } : {}),
      });
  } catch (error) {
    void link?.close();
    kept?.close();
    release();
    throw error;
  }
  // The gateway's own report library: PostgreSQL with a database, else files under the state directory. That of
  // an organization is in the team library's project where the organizations are.
  const ownLibrary =
    options.library ||
    (database
      ? createPgReportLibrary({ db: database })
      : createFileReportLibrary({ directory: path.join(directory, 'library') }));
  const library = organizationLibrary
    ? createLibraryScopes({
        ...{ own: ownLibrary, organizations: organizationLibrary, now: shared.now, log: logLine },
      })
    : ownLibrary;
  librarySync = createLibrarySync({
    library,
    workers,
    fetchJson: workerJson,
    fetchBinary: workerFetch,
    // A member removed from their company publishes nothing more: neither through Threatlint's member
    // list nor through Auth0 alone. A background sync (periodic or before retirement) has no request,
    // so mayPublish (live-sessions.cjs, created below) asks the company and membership checks a request
    // passes, and revokes the sessions of a member who lost the organization.
    canPublish: async user => {
      // It asks the project first; the role alone may be too old to say anything.
      if (shared) return mayPublish(user);
      try {
        access.permissionsFor(user);
      } catch {
        return false;
      }
      return mayPublish(user);
    },
    ...(options.librarySync || {}),
  });
  const secure = origin.protocol === 'https:';
  // The gateway's own security headers. The first middleware sets them on every reply, and the worker
  // proxy writes them over a worker's, so the gateway's value always wins.
  const securityHeaders = Object.freeze({
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': csp,
  });
  const transportSecurity = Object.freeze(
    secure ? { 'Strict-Transport-Security': 'max-age=31536000' } : {},
  );
  const app = express();
  app.disable('x-powered-by');
  const server = http.createServer(app);
  server.headersTimeout = 15_000;
  // A binary of 100 MB may take longer to arrive than the server gives every other request.
  const uploads = createUploadDeadline(server);
  // Every open connection, for close(): the HTTP server forgets one that asks for an upgrade.
  const sockets = new Set();
  server.on('connection', socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  const trustProxy = options.trustProxy ?? process.env.THREATLINT_WEB_TRUST_PROXY === '1';
  const { limit, admitSignIn } = createRateLimiter({ trustProxy });
  let closing = false;
  // live-sessions.cjs and account-routes.cjs read the flag through this function, never a copy.
  const isClosing = () => closing;
  const live = createLiveSessions({
    ...{ auth, companies, organizations, access, workers, isClosing },
    ...{ membership, freshness },
  });
  const {
    activeSession,
    verifiedSession,
    mayPublish,
    forgetMemberships,
    trackTunnel,
    liveTunnels,
    expireTunnels,
    stopSweep,
    closeTunnels,
  } = live;
  // The shared organization modules, one set for each browser session.
  let sets = null;
  if (shared) {
    // One lookup, because all questions share GitHub's allowance for this address.
    const lookup = shared.lookup || createGitHubLookup();
    sets = createModuleSets({
      ...{ link, lookup, names: createGitHubNames({ lookup }), project: shared.config.host },
      isLive: auth.isLive,
      tokenOf: kept.tokenOf,
      onAccessChanged: organizationId => live.recheck(organizationId),
      pausedText: name => pausedAccess(name).message,
      log: logLine,
      ...(shared.now ? { now: shared.now } : {}),
    });
  }
  /** The browser session of tokenHash has ended. */
  const endSet = tokenHash => {
    if (tokenHash) void sets?.end(tokenHash);
  };

  const allowed = (req, mutation) => originAllowed(origin, req, mutation);
  app.use((req, res, next) => {
    res.set(securityHeaders);
    if (closing)
      return res.status(503).json({ error: 'The Workbench is restarting. Try again shortly.' });
    res.set(transportSecurity);
    if (!allowed(req, !['GET', 'HEAD', 'OPTIONS'].includes(req.method)))
      return res.status(403).json({ error: 'Use the configured same-origin web app' });
    // From here on every reader of the path, the worker included, sees the same one.
    if (!requestPath(req.method, req.originalUrl))
      return res.status(400).json({ error: 'This address is not valid' });
    next();
  });
  app.get('/healthz', (_req, res) => {
    if (!database) return res.json({ status: 'ok' });
    // Public and unauthenticated: states only, never an error message or address.
    database.healthy().then(up => {
      const saving = documents?.status?.().failures > 0 ? 'retrying' : 'ok';
      const ok = up && saving === 'ok';
      res.status(ok ? 200 : 503).json({
        status: ok ? 'ok' : 'degraded',
        database: up ? 'ok' : 'unavailable',
        documents: saving,
      });
    });
  });
  // Worker lifecycle probes are gateway-internal and are never forwarded from browser requests.
  app.use('/internal', (_req, res) => res.status(404).json({ error: 'Not found' }));
  if (shared)
    registerOrganizationRoutes(app, {
      ...{ auth, live, membership, models, connections, kept, sets, endSet, limit, isClosing },
      ...{ project: shared.config.host, log: logLine, secure },
      ...{ auth0Router, clientId: configuration.clientId, tenantOrigin },
      auth0Failures: () => auth0Failures,
    });
  registerAccountRoutes(app, {
    webRoot,
    configuration,
    companies,
    access,
    auth,
    organizations,
    invitations,
    auth0Router,
    auth0Client,
    admitSignIn,
    limit,
    activeSession,
    verifiedSession,
    expireTunnels,
    forgetMemberships,
    isClosing,
    saved,
    tenantOrigin,
    secure,
    organizationsInSupabase: Boolean(shared),
    sessionEnded: endSet,
    ...(kept
      ? {
          sessionStarted: ({ tokenHash, expiresAt }, signIn) =>
            kept.keep(tokenHash, { ...signIn, expiresAt }),
        }
      : {}),
    supabaseUsers:
      supabaseProject &&
      createSupabaseUsers({
        ...supabaseProject,
        fetchImpl: options.supabaseFetch || fetch,
        signal: authShutdown.signal,
      }),
    ...(typeof options.log === 'function' ? { log: options.log } : {}),
  });
  app.use(async (req, res, next) => {
    try {
      const session = await verifiedSession(req);
      if (!session) {
        if (
          req.path.toLowerCase().startsWith('/api/') ||
          req.headers.accept?.includes('application/json')
        )
          return res
            .set('X-Threatlint-Auth', 'required')
            .status(401)
            .json({ error: 'Sign in to continue' });
        return res.redirect('/login');
      }
      if (req.path.toLowerCase().startsWith('/api/')) {
        const headerProfile = req.headers['x-threatlint-profile'];
        const linkProfile = req.query._profile;
        if (
          (headerProfile !== undefined && headerProfile !== session.user.id) ||
          (linkProfile !== undefined && linkProfile !== session.user.id)
        ) {
          return res.status(409).json({ error: 'Your active profile changed. Reload this page.' });
        }
        if (linkProfile !== undefined) {
          const { pathname, search } = requestPath(req.method, req.originalUrl);
          req.workbenchPath = pathname + withoutParameter(search, '_profile');
        }
        const refused = requestRefusal(access.permissionsFor(session.user), req.method, req.path);
        if (refused) return res.status(refused.status).json(refused.body);
      }
      req.threatlintSession = session;
      next();
    } catch (error) {
      next(error);
    }
  });
  if (shared) registerOrganizationAccess(app, { access, models, log: logLine });
  else
    registerMemberRoutes(app, {
      access,
      auth,
      organizations,
      invitations,
      workers,
      limit,
      expireTunnels,
      forgetMemberships,
      saved,
      // Supabase commits a revoke or decline in its RPC; only the gateway documents need the flush.
      invitationSaved: records?.store === 'supabase' ? async () => null : saved,
      tenantOrigin,
      secure,
    });
  // The credentials of connections reach only a worker whose member may start the runs that use them.
  const mayUseScm = req =>
    access.permissionsFor(req.threatlintSession.user).permissions.review === true;
  /** Fails when the person of req may not make it any more. It may have waited since the gate. */
  async function confirmChange(req) {
    if (closing) throw new HttpError('The gateway is stopping. Try again shortly.', 503);
    const session = await verifiedSession(req).catch(error => {
      // Auth0 does not answer: said as the gate says it.
      if (error.code !== 'organization_management_unavailable') throw error;
      throw Object.assign(new HttpError(error.message, error.status), { code: error.code });
    });
    if (!session) throw new HttpError('Sign in to continue', 401);
    const refused = requestRefusal(access.permissionsFor(session.user), req.method, req.path);
    if (refused?.status === 403) throw new HttpError('Your role changed. Reload this page.', 403);
    if (refused) {
      const { error, code } = refused.body;
      throw Object.assign(new HttpError(error, refused.status), { code });
    }
  }
  // Organization management routes share their own verified tenant scope, before personal-worker proxying.
  const gatewayManagement = registerGatewayManagement(app, {
    confirmChange,
    scopeDirectory: req => access.scopeDirectory(req.threatlintSession.user),
    userForRequest: req => req.threatlintSession.user,
    workers,
    integrations: options.integrations || {},
    documents,
    mayUseScm,
    confirmScm:
      shared &&
      (async req => {
        const { id, company } = req.threatlintSession.user;
        if (company) await membership.ask(id, company.organizationId);
        return mayUseScm(req);
      }),
    // A changed connection reaches every open socket of the scope at once, not at its next refresh.
    scmChanged: req => {
      let scope;
      try {
        scope = access.scopeDirectory(req.threatlintSession.user);
      } catch {
        return;
      }
      for (const socketReq of liveTunnels()) {
        const user = socketReq.threatlintSession?.user;
        try {
          if (user && access.scopeDirectory(user) === scope)
            void gatewayManagement.handScm(socketReq, { socket: true });
        } catch {
          /* A member whose scope cannot be read keeps the sweep's verdict. */
        }
      }
    },
  });
  // The company-shared report library, served by the gateway; the worker's own library is never reached.
  registerLibraryRoutes(app, {
    ...{ library, sync: librarySync, access, log: logLine },
    personOf: ({ id }) => JSON.stringify(auth.identity(id)),
    answersDirectory: path.join(directory, 'library-answers'),
    organizationsInSupabase: Boolean(shared),
  });
  // The page comes from here, never from a worker (lib/routes/page-files.cjs).
  registerPageFiles(app, { webRoot });
  registerPageShell(app, { webRoot });
  const { forward, upgrade } = createWorkerProxy({
    workers,
    access,
    verifiedSession,
    trackTunnel,
    allowed,
    origin,
    uploads,
    behindProxy: trustProxy,
    securityHeaders: { ...securityHeaders, ...transportSecurity },
    // Review and scanner sets started from the page arrive over the WebSocket, which skips the
    // management middleware: the worker is handed the organization's source-control connections first.
    beforeUpgrade: req => gatewayManagement.handScm(req, { socket: true }),
  });
  app.use(forward);
  app.use((error, req, res, _next) => {
    if (shared && SIGN_IN_CODES.has(error.code) && isPageLoad(req)) return res.redirect('/login');
    // The parser's own message can quote the body, which may hold a key.
    if (error.type === 'entity.parse.failed')
      return res.status(400).json({ error: 'The request is not valid JSON' });
    const status =
      Number.isInteger(error.status) && error.status >= 400 && error.status < 600
        ? error.status
        : 500;
    if (Number.isInteger(error.retryAfter) && error.retryAfter > 0 && error.retryAfter <= 3600)
      res.set('Retry-After', String(error.retryAfter));
    // These 5xx errors carry a message written for the person who made the request.
    const explained =
      // Workbenches that could not start (lib/profile-workers.cjs).
      [
        'profile_not_cleaned_up',
        'profile_runtime_silent',
        'profile_stopped',
        'profile_workers_closed',
      ].includes(error.code) ||
      error.code === 'organization_management_unavailable' ||
      error.code === 'organization_operation_unavailable' ||
      // The invitation email provider refused or could not be reached (lib/mailer.cjs).
      error.code === 'invitation_email_unavailable' ||
      error.code === 'invitation_capacity' ||
      // The organization records (Supabase) did not answer or are not configured.
      error.code === 'invitation_store_unavailable' ||
      // Organizations in Supabase (lib/gateway/membership.cjs, live-sessions.cjs and organization-routes.cjs).
      [
        'access_unknown',
        'paused',
        'profile_changed',
        'sign_in_again',
        'sign_in_unavailable',
      ].includes(error.code) ||
      // The gateway's records could not be saved (lib/data/documents.cjs, saved() above).
      (error.code === 'database_unavailable' && status === 503);
    res.status(status).json({
      error: explained
        ? error.message
        : status < 500
          ? status === 413
            ? 'Account request is too large'
            : error.message
          : 'Your Workbench could not start. Ask the administrator to check the profile runtime.',
      ...(explained ? { code: error.code } : {}),
    });
  });

  server.on('upgrade', upgrade);

  let closePromise;
  function close() {
    if (closePromise) return closePromise;
    // In this order and synchronously, before anything is awaited: refuse new work, abort Auth0 calls,
    // answer the workers no more, stop the sweep, then cut every open WebSocket.
    closing = true;
    authShutdown.abort();
    models?.close();
    kept?.close();
    stopSweep();
    closeTunnels();
    // Then in this order, each step even when an earlier one rejected; the lock is released last and
    // close() rejects with the first error. Unsaved gateway documents are retried until 75 s after
    // close() began (options.shutdownFlushMs), however the database behaves; what is still unsaved then
    // is reported at once (through options.log), before the database connections close, and closing
    // them waits at most 10 s more: all inside the unit's 90 s TimeoutStopSec, so the report is never
    // lost to a SIGKILL.
    const flushWindow = Number.isSafeInteger(options.shutdownFlushMs)
      ? Math.max(0, options.shutdownFlushMs)
      : 75_000;
    const flushBy = Date.now() + flushWindow;
    const report = typeof options.log === 'function' ? options.log : line => console.error(line);
    const databaseCloseMs = 10_000;
    /** Waits for closing, what it closes, at most databaseCloseMs. */
    async function inTime(closing, what) {
      let timer;
      const closed = await Promise.race([
        closing.then(() => true),
        new Promise(resolve => {
          // Not unref'd: shutdown awaits this bound, so a hung close is reported before exiting.
          timer = setTimeout(() => resolve(false), databaseCloseMs);
        }),
      ]).finally(() => clearTimeout(timer));
      if (!closed)
        report(`${what} did not close within ${databaseCloseMs / 1000} s; stopping anyway.`);
    }
    const steps = [
      () => organizations.close(),
      async () => {
        records.close();
        await recordsStartup;
      },
      () => librarySync.close(),
      () => workers.close(),
      async () => {
        if (server.listening) {
          const closed = new Promise(resolve => server.close(resolve));
          for (const socket of sockets) socket.destroy();
          await closed;
        }
      },
      () => sets?.close(),
      () => link && inTime(link.close(), 'The connections to the organizations’ project'),
      // Every gateway document write reaches the database before its connections end, or close()
      // reports which documents were not saved and rejects with error.reported set.
      async () => {
        try {
          await documents?.flush?.({ retryForMs: Math.max(0, flushBy - Date.now()) });
        } catch (error) {
          const unsaved = unsavedReport(documents, error);
          if (unsaved) report(unsaved);
          throw Object.assign(error, { reported: !!unsaved });
        }
      },
      async () => {
        if (database) await inTime(database.close(), 'The database connections');
      },
    ];
    closePromise = (async () => {
      const failures = [];
      for (const step of steps) {
        try {
          await step();
        } catch (error) {
          failures.push(error);
        }
      }
      release();
      if (failures.length) throw failures[0];
    })();
    return closePromise;
  }
  librarySync.start();
  return {
    app,
    server,
    auth,
    workers,
    access,
    organizations,
    library,
    librarySync,
    close,
    origin: origin.origin,
  };
}

/**
 * How long a start waits for a database that is not reachable yet: THREATLINT_DATABASE_WAIT_SECONDS,
 * 0 to 3600, default 300.
 */
function databaseWaitMs(value) {
  if (value === undefined || value === '') return 300_000;
  if (!/^\d{1,4}$/.test(value) || Number(value) > 3600)
    throw new Error(
      'THREATLINT_DATABASE_WAIT_SECONDS must be a whole number of seconds from 0 to 3600',
    );
  return Number(value) * 1000;
}

/**
 * Connects to the gateway database, takes the one-gateway-per-database lock, applies the schema
 * migrations and loads the gateway documents (importing JSON files under root that are new or changed
 * since their import). A database that is not reachable yet, or still locked by a gateway that just
 * stopped, is waited for with backoff for up to waitMs; any other failure ends the start at once. Each
 * attempt's pool is closed again when it fails. onSuperseded is called if this gateway later loses its
 * database lock to another gateway (database.cjs).
 */
async function prepareDatabase(url, root, { waitMs = 300_000, signal, onSuperseded } = {}) {
  try {
    return await untilDatabaseReady(
      async () => {
        const database = createDatabase({ url, onSuperseded });
        try {
          // The lock comes first, so a second gateway on this database migrates and imports nothing.
          await database.lockGateway();
          await database.migrate();
          const snapshot = await loadDocumentSnapshot(database, { root });
          return { database, documents: createPgDocuments({ db: database, root, snapshot }) };
        } catch (error) {
          await database.close().catch(() => {});
          throw error;
        }
      },
      { waitMs, signal },
    );
  } catch (error) {
    if (signal?.aborted) throw error;
    const waited =
      error.attempts > 1
        ? ` (still failing after ${error.attempts} attempts in ${Math.round(error.waitedMs / 1000)} s)`
        : '';
    throw new Error(`The PostgreSQL database could not be prepared: ${error.message}${waited}`, {
      cause: error,
    });
  }
}

/**
 * The operator message when close() failed (the process then exits with status 1); null when close()
 * already reported it (the NOT SAVED report of unsaved gateway records).
 */
function shutdownFailure(error) {
  return error?.reported ? null : `The gateway did not stop cleanly: ${error?.message || error}`;
}

/**
 * Serves web at host and port. An address that cannot be served ends the gateway. Once it listens, an
 * error is about a connection that could not be accepted, such as with too many open files, and the
 * gateway goes on for everybody else.
 */
function serve(web, { port, host }) {
  const { server } = web;
  server.on('error', error => {
    console.error(error.message);
    if (server.listening) return;
    web
      .close()
      .catch(closeError => {
        const failure = shutdownFailure(closeError);
        if (failure) console.error(failure);
      })
      .finally(() => {
        process.exitCode = 1;
      });
  });
  server.listen(port, host, () => console.log(`Threatlint web app: ${web.origin}`));
}

async function main() {
  const host = process.env.THREATLINT_WEB_HOST || '127.0.0.1';
  if (process.env.THREATLINT_PROFILE_MODE === 'process' && !LOOPBACK_HOSTS.has(host))
    throw new Error('Process mode must bind to loopback');
  const url = process.env.THREATLINT_DATABASE_URL;
  // Only this process holds the credential: no program the gateway starts (the Docker CLI) inherits it.
  delete process.env.THREATLINT_DATABASE_URL;
  // The same for the login that can act for every member of every organization.
  const organizationsConfig = webOrganizationsConfig();
  delete process.env[DATABASE_URL_ENV];
  const waitMs = url ? databaseWaitMs(process.env.THREATLINT_DATABASE_WAIT_SECONDS) : 0;
  const directory = stateDirectory();
  // The state lock comes first: nothing is imported from a directory another gateway is serving.
  const releaseState = acquireStateLock(directory);
  const starting = new AbortController();
  let web = null,
    prepared = {},
    exitCode = 0;
  // A stop (code 0) or a superseded gateway (code 1, so that systemd starts it again from a fresh
  // snapshot). A stop while the database is awaited ends the wait; the start then cleans up and exits.
  const stop = code => {
    exitCode = Math.max(exitCode, code);
    if (!web) return starting.abort();
    web.close().then(
      () => process.exit(exitCode),
      error => {
        const failure = shutdownFailure(error);
        if (failure) console.error(failure);
        process.exit(1);
      },
    );
  };
  const onSignal = () => stop(0);
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
  // database.cjs has logged why; the gateway refuses every change from then on.
  const onSuperseded = () => stop(1);
  try {
    if (url)
      prepared = await prepareDatabase(url, directory, {
        waitMs,
        signal: starting.signal,
        onSuperseded,
      });
    // A stop that came while the last attempt was still succeeding.
    starting.signal.throwIfAborted();
    web = createWebApp({
      ...{ directory, stateLock: releaseState, ...prepared },
      webOrganizations: organizationsConfig && { config: organizationsConfig },
    });
  } catch (error) {
    await prepared.database?.close().catch(() => {});
    releaseState();
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
    if (!starting.signal.aborted) throw error;
    console.error('Stopped before the gateway started.');
    process.exit(exitCode);
  }
  serve(web, { port: Number(process.env.PORT || 3000), host });
}

if (require.main === module) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
module.exports = { createWebApp, serve, webOrigin };
