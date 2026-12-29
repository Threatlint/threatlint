'use strict';

/**
 * Organizations of the team library's Supabase project in the web app: the routes that the desktop app has
 * for them, for the person of each browser session, and the only place where a session gets another
 * organization.
 *
 *   registerOrganizationRoutes(app, …)   before the account routes and the session gate:
 *     /auth/organizations, /auth/invitations   409 organizations_moved: those were Auth0's
 *     /api/shared-library/…   the status and the steps of ../routes/shared-status.cjs,
 *       shared-organizations.cjs, shared-members.cjs, shared-github-access.cjs and shared-connections.cjs.
 *       They need a session, and no membership: who is paused or suspended must still see that, and open
 *       another organization. A member whose role does not allow a step is refused before its form is read
 *       (refuseForRole() below), and the project checks the membership and the role in every call. Every
 *       other path below it is 404, so none reaches a worker. The answers about a GitHub organization also say
 *       how many places this server has. Connecting one needs the person's own fresh sign-in as well
 *       (provePerson() below). Every other step that changes a connection, or says who may do what, needs
 *       the sign-in of the last hours that kept-tokens.cjs has: else it is 403 sign_in_again, and the
 *       page sends it once more with a new one (renewSignIn() below)
 *     POST /api/shared-library/organizations/web-model/stop   { organization }: an administrator ends the
 *       use of the organization's model in the web app (organization-models.cjs)
 *   registerOrganizationAccess(app, { access, models })   after the gate: GET /api/access, 409 for all below
 *     it, and GET /api/organization-model for a person with an organization
 *
 * A step may leave another organization open than the session's own (openChange() of
 * ../web-organizations/person-session.cjs). Then the session is replaced by one of the same person with
 * that organization, or with none, and the answer brings its cookie. The project is asked first, and only
 * a member gets in. For a loss that the person did not ask for, the project is asked too: when it confirms the
 * loss, the session ends with 401 access_ended.
 * The steps of one session take turns until that is done (whileChanging() of live-sessions.cjs). A read
 * takes none: it never changes a session under a step that runs, and it acts only on what a sync found.
 */
const express = require('express');
const { PROFILE_WORKER } = require('../capabilities.cjs');
const { HttpError } = require('../http.cjs');
const { PERMISSIONS, requiredPermission, roleRefusal } = require('../permissions.cjs');
const { sessionCookie } = require('../web-auth.cjs');
const { signInClaimsAccepted } = require('../auth0-config.cjs');
const { signInAgain } = require('../shared-library/github-access.cjs');
const { registerSharedStatusRoutes } = require('../routes/shared-status.cjs');
const { registerSharedOrganizationRoutes } = require('../routes/shared-organizations.cjs');
const { registerSharedMemberRoutes } = require('../routes/shared-members.cjs');
const { registerSharedGithubAccessRoutes } = require('../routes/shared-github-access.cjs');
const { addConnectionRoutes } = require('../routes/shared-connections.cjs');
const { routeSteps } = require('../shared-library/route-step.cjs');
const { signInToChange } = require('../shared-library/organizations.cjs');
const { KEPT_SECONDS, MAX_TOKEN } = require('./kept-tokens.cjs');
const { profileChanged } = require('./live-sessions.cjs');
const { pausedAccess } = require('./membership.cjs');

const SHARED = '/api/shared-library';
/** By part of the shared modules; the reads take no turn. */
const STEPS = {
  organizations: ['create', 'accept', 'decline', 'open', 'leave', 'delete', 'notNow'],
  members: ['add', 'invite', 'revoke', 'setRole', 'confirm', 'remove'],
  githubAccess: ['connect', 'setRole', 'disconnect'],
};
const READS = { organizations: ['refresh'], members: ['list', 'find'], githubAccess: ['read'] };

/**
 * How old a sign-in may be with which somebody connects a GitHub organization, and how far ahead the
 * tenant's clock. The GitHub access service takes five minutes (deploy/supabase/functions/
 * threatlint-github-web/person-token.mjs); one of them is left for the way there.
 */
const FRESH_SECONDS = 4 * 60;
const AHEAD_SECONDS = 60;

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });

/** What somebody reads who lost the organization that their session had open. */
const accessEndedText = name => `Your access to ${name} ended. Sign in again.`;

const moved = message => (_req, res) =>
  res.status(409).json({ error: message, code: 'organizations_moved' });

function registerOrganizationRoutes(
  app,
  {
    auth,
    live,
    membership,
    models,
    connections,
    kept,
    sets,
    endSet,
    limit,
    isClosing,
    project,
    secure,
    auth0Router,
    auth0Failures,
    clientId,
    tenantOrigin,
    places,
    log,
  },
) {
  function admit(req, res, next) {
    const session = live.activeSession(req);
    if (!session)
      return res
        .set('X-Threatlint-Auth', 'required')
        .status(401)
        .json({ error: 'Sign in to continue' });
    const { id } = session.user;
    const named = [req.headers['x-threatlint-profile'], req.query._profile];
    if (named.some(profile => profile !== undefined && profile !== id)) throw profileChanged();
    // The page refreshes by itself, and that must not use up the person's own steps.
    const operation =
      req.path.toLowerCase() === '/organizations/refresh'
        ? 'organization-refresh'
        : 'organization-step';
    const reads = req.method === 'GET' || req.method === 'HEAD';
    if (!reads && !limit(req, operation, membership.numberOf(id) ?? id))
      return res
        .set('Retry-After', '900')
        .status(429)
        .json({ error: 'Too many organization requests. Try again later.', code: 'rate_limited' });
    req.threatlintSession = session;
    next();
  }

  /**
   * Refuses a member of the open organization whose role does not allow the step, before the form or a
   * sign-in is looked at, as the gate does for the routes after it. Only the role counts here: the project
   * says what a suspension allows. Whoever is no member, and a role that cannot be read, go on to the step,
   * which says what happened. What concerns only the person, such as to open or leave an organization, is
   * for every role and asks nothing.
   * The page reads the status after a refusal: when that still shows another role, a sync comes first.
   */
  async function refuseForRole(req, res, next) {
    const { id, company } = req.threatlintSession.user;
    const permission = requiredPermission(req.method, req.baseUrl + req.path);
    if (!company || permission === 'read') return next();
    const { role } = await membership.ask(id, company.organizationId).catch(() => ({}));
    if (!role || PERMISSIONS[role][permission]) return next();
    const shared = sharedFor(req);
    const shown = (await shared.status()).organization?.active?.role;
    // Not { check: true }: that asks nothing when the page has just had its check of the minute.
    if (shown && shown !== role) await shared.organizations.refresh({ now: true });
    res.status(403).json(roleRefusal(role));
  }

  /**
   * { token, claims } of the access token that a request brings, once it is verified: a sign-in of the
   * session's own person that is at most maxSeconds old. Only the claims of the verified token are looked
   * at. Else refuse() makes the refusal, which is refuse(message) for one of another account: then says
   * what to do once the right one is there.
   */
  async function signInOf(req, { maxSeconds, refuse, then }) {
    const [scheme, token, ...more] = req.headers.authorization?.split(' ') ?? [];
    const isBearer = scheme?.toLowerCase() === 'bearer' && token && !more.length;
    if (!isBearer || token.length > MAX_TOKEN) throw refuse();
    const failures = auth0Failures();
    const claims = await req.auth0.client.verifyAccessToken({ accessToken: token }).catch(() => {
      if (auth0Failures() === failures) throw refuse();
      log('Organizations: a sign-in could not be checked, as the sign-in service did not answer.');
      throw refusal(
        'Your sign-in could not be checked just now. Try again shortly.',
        503,
        'sign_in_unavailable',
      );
    });
    const age = Date.now() / 1000 - claims.iat;
    const isFreshSignIn =
      Number.isSafeInteger(claims.iat) &&
      age <= maxSeconds &&
      age >= -AHEAD_SECONDS &&
      String(claims.scope).split(' ').includes('openid') &&
      signInClaimsAccepted(claims, { issuer: `${tenantOrigin}/`, clientId });
    if (!isFreshSignIn) throw refuse();
    const own = auth.identity(req.threatlintSession.user.id);
    if (claims.iss !== own?.issuer || claims.sub !== own.subject)
      throw refuse(
        `You signed in with another GitHub account. Switch to the one you use here on github.com, then ${then}.`,
      );
    return { token, claims };
  }

  /**
   * To connect a GitHub organization the person has to be there: they send the token of a sign-in that they
   * have just made, which goes on as req.personToken. It is checked before a ticket is asked for, so a
   * wrong one uses up none of their tries.
   */
  async function provePerson(req, _res, next) {
    const { token } = await signInOf(req, {
      ...{ maxSeconds: FRESH_SECONDS, refuse: signInAgain, then: 'choose Connect again' },
    });
    req.personToken = token;
    next();
  }

  /** A request that was refused sign_in_again comes back with a new sign-in: that one is kept from now on. */
  async function renewSignIn(req, _res, next) {
    if (req.headers.authorization === undefined) return next();
    const { tokenHash, expiresAt } = req.threatlintSession;
    const signIn = await signInOf(req, {
      ...{ maxSeconds: KEPT_SECONDS, refuse: signInToChange, then: 'try again' },
    });
    kept.keep(tokenHash, { ...signIn, expiresAt });
    next();
  }

  /** Gives the session another organization, or none (null). */
  async function changeOpenOrganization(req, { user, tokenHash }, organizationId) {
    let company = null;
    if (organizationId) {
      let answer;
      try {
        answer = await membership.ask(user.id, organizationId, { fresh: true });
        if (answer.access === 'paused') throw pausedAccess('this organization');
        if (answer.access !== 'member')
          throw refusal('You are not a member of this organization.', 403, 'not_member');
      } catch (error) {
        // The session has its own organization still, and so must the modules.
        sets.reset(tokenHash);
        throw error;
      }
      company = { slug: answer.slug, name: answer.name, organizationId };
    }
    // The client has gone, and nobody would get the new cookie. The session keeps its own organization, and
    // ends at the next request if the person is not in it any more.
    if (req.res.destroyed) return sets.reset(tokenHash);
    const next = auth.replace(tokenHash, { company });
    if (!next) {
      // Signed out, expired or ended for a loss meanwhile. Nothing brings it back.
      endSet(tokenHash);
      throw profileChanged();
    }
    sets.replace(tokenHash, next.tokenHash);
    // Express links each request to its response.
    req.res.set('Set-Cookie', sessionCookie(next, { secure }));
    // Afterwards: a page whose socket closes before it has the cookie asks with the old one.
    req.res.once('finish', () => void live.expireTunnels());
  }

  /** What follows from a step for the session. Only in a turn of the session. */
  async function settle(req, session, setNow) {
    const { user, tokenHash } = session;
    // It has ended meanwhile, and the step has said so itself.
    if (!auth.isLive(tokenHash)) return;
    const change = setNow().openChange();
    if (!change) return;
    if (!change.isLost) return changeOpenOrganization(req, session, change.organization);
    const { organizationId, name } = user.company;
    const answer = await membership.ask(user.id, organizationId, { fresh: true }).catch(() => null);
    if (!answer || answer.access === 'member' || answer.access === 'paused')
      return sets.reset(tokenHash);
    live.endAccess(user, organizationId);
    endSet(auth.logout(req));
    req.res.set('X-Threatlint-Auth', 'required');
    throw refusal(accessEndedText(name), 401, 'access_ended');
  }

  /** The modules of a person without a GitHub account: they see why, and can do nothing. */
  function withoutGitHub() {
    const refuse = async () => {
      throw refusal('Sign in with GitHub to use organizations.', 409, 'github_needed');
    };
    const status = () => ({
      ...{ configured: true, project, method: 'github', state: 'signed_out' },
      ...{ schema: null, person: null, active: false },
    });
    return modulesOf(status, () => refuse);
  }

  /** { status, organizations, members, githubAccess } as the route modules take them. */
  function modulesOf(status, method) {
    const modules = { status };
    for (const [part, steps] of Object.entries(STEPS)) {
      const reads = READS[part].map(name => [name, method(part, name, false)]);
      modules[part] = Object.fromEntries([
        ...reads,
        ...steps.map(name => [name, method(part, name, true)]),
      ]);
    }
    return modules;
  }

  function sharedFor(req) {
    const session = req.threatlintSession;
    const { user, tokenHash } = session;
    const githubId = membership.numberOf(user.id);
    if (!githubId) return withoutGitHub();
    // Asked for again each time: a step may have closed the one before.
    const setNow = () =>
      sets.setFor({
        ...{ tokenHash, githubId, organization: user.company?.organizationId ?? null },
        isLive: () => !isClosing() && auth.isLive(tokenHash),
      });
    const settled = async work => {
      try {
        return await work(setNow().shared);
      } finally {
        await settle(req, session, setNow);
      }
    };
    const step = work => live.whileChanging(session, () => settled(work));
    const read = async work => {
      try {
        return await work(setNow().shared);
      } finally {
        if (!live.isChanging(tokenHash) && auth.isLive(tokenHash) && setNow().openChange())
          await live.whileChanging(session, () => settle(req, session, setNow));
      }
    };
    const modules = modulesOf(
      () => read(shared => shared.status()),
      (part, name, isStep) => {
        const run = isStep ? step : read;
        return (...args) => run(shared => shared[part][name](...args));
      },
    );
    const { githubAccess } = modules;
    const { connect } = githubAccess;
    githubAccess.connect = async options => {
      const { personToken } = req;
      if (!personToken) throw signInAgain();
      return connect({ ...options, personToken });
    };
    // A connected organization can bring more people at once than this server has room for.
    for (const [name, ask] of Object.entries(githubAccess))
      githubAccess[name] = async options => ({ ...(await ask(options)), places });
    return modules;
  }

  const underWorkspaces = moved(
    'Your organizations are under Workspaces now. Reload this page, then open Workspaces.',
  );
  app.use('/auth/organizations', underWorkspaces);
  app.use('/auth/invitations', underWorkspaces);
  app.use(SHARED, admit, refuseForRole, express.json({ limit: '8kb' }));
  // The router only attaches the client that verifies.
  app.post(`${SHARED}/github-access/connect`, auth0Router, provePerson);
  app.use(
    ['connections', 'members', 'github-access/role'].map(part => `${SHARED}/${part}`),
    ...[auth0Router, renewSignIn],
  );
  registerSharedStatusRoutes(app, { sharedFor });
  registerSharedOrganizationRoutes(app, { sharedFor, log });
  registerSharedMemberRoutes(app, { sharedFor, log });
  registerSharedGithubAccessRoutes(app, { sharedFor, log });
  // These take no turn of the session: none of them changes which organization is open.
  const serviceFor = ({ threatlintSession: { user, tokenHash } }) =>
    connections.serviceFor(user, kept.tokenOf(tokenHash));
  const connectionRoutes = express.Router();
  addConnectionRoutes(connectionRoutes, {
    step: routeSteps(serviceFor, log),
    openId: req => req.threatlintSession.user.company?.organizationId,
    shown: configuration => configuration,
  });
  app.use(SHARED, connectionRoutes);
  app.post(
    `${SHARED}/organizations/web-model/stop`,
    routeSteps(
      () => models,
      log,
    )(({ organization }, req) => models.stop(req.threatlintSession.user, organization)),
  );
  app.use(SHARED, (_req, res) => res.status(404).json({ error: 'Not found' }));
}

function registerOrganizationAccess(app, { access, models, log }) {
  app.get('/api/access', (req, res) =>
    res.json({
      ...access.access(req.threatlintSession.user),
      capabilities: PROFILE_WORKER.capabilities,
    }),
  );
  const status = routeSteps(
    () => models,
    log,
  )((_body, req) => models.status(req.threatlintSession.user));
  // In a personal workspace the worker says that there is none.
  app.get('/api/organization-model', (req, res, next) =>
    req.threatlintSession.user.company ? status(req, res) : next(),
  );
  app.use('/api/access', moved('Reload this page, then manage members in Settings > Access.'));
}

module.exports = { registerOrganizationRoutes, registerOrganizationAccess, accessEndedText };
