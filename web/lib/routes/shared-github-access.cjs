'use strict';

/**
 * The link of the open organization to a GitHub organization (lib/shared-library/github-access.cjs),
 * beside its members (lib/routes/shared-members.cjs) and behind the same loopback guard and launch
 * secret. JSON in, JSON out; no answer or log line carries a token or the project's key.
 *
 *   GET  /api/shared-library/github-access?organization=<id>   any member of it
 *   POST /api/shared-library/github-access/connect     { organization, githubOrganization, role }:
 *                                       githubOrganization is its name on GitHub, of which the caller
 *                                       has to be an owner, and role what its members get. 400
 *                                       invalid_github_organization, 400 invalid_role, 403
 *                                       not_an_owner, 409 already_connected (this organization), 409
 *                                       connected_elsewhere (that GitHub organization), 409 limit, 409
 *                                       suspended, 503 github_unavailable. On the web
 *                                       also an access token of the person's fresh sign-in in the
 *                                       Authorization header (../gateway/organization-routes.cjs): 403
 *                                       sign_in_again without one, 503 not_configured when the
 *                                       project does not take it, 503 sign_in_unavailable when it
 *                                       could not be checked
 *   POST /api/shared-library/github-access/role        { organization, role }: what who joins from now
 *                                       on gets. 400 invalid_role, 404 not_found (no link any more). On
 *                                       the web refused without a sign-in as in shared-members.cjs
 *   POST /api/shared-library/github-access/disconnect  { organization }: ends the link, and with it the
 *                                       membership of everybody who is in only through it. 404 not_found
 *
 * Each answers, read after the change:
 *
 *   { organization: { id, name }, available, link: null | { githubOrganization: { id, login },
 *     defaultRole, linkedBy: { githubId, login } | null, linkedAt, suspended, refusedSince | null },
 *     mayChange, app: null | { name, installUrl } }
 *
 * On the web each also has places, the number of people the server has room for at a time.
 *
 * What the fields mean is said in lib/shared-library/github-access.cjs. With available false the page
 * shows nothing of it. A refused call answers { error, code }, whose text can be shown as it is.
 * Refusals of every call: those of the members' calls; of every change: 403 not_lasting (only an
 * administrator who was added directly may do it), 409 github_access_off (the project has no access
 * through GitHub).
 */
const { routeSteps } = require('../shared-library/route-step.cjs');

const GITHUB_ACCESS = '/api/shared-library/github-access';

/**
 * shared: the shared library (createSharedLibrary), or null when none is configured. sharedFor(req)
 * answers it instead where each request has a person of its own.
 */
function registerSharedGithubAccessRoutes(
  app,
  { shared = null, sharedFor = () => shared, log = message => console.error(message) } = {},
) {
  const step = routeSteps(sharedFor, log);
  const route = (name, work) => app.post(`${GITHUB_ACCESS}/${name}`, step(work));
  app.get(
    GITHUB_ACCESS,
    step((body, req, shared) => shared.githubAccess.read(req.query.organization)),
  );
  route('connect', ({ organization, githubOrganization, role }, req, shared) =>
    shared.githubAccess.connect({ organization, githubOrganization, role }),
  );
  route('role', ({ organization, role }, req, shared) =>
    shared.githubAccess.setRole({ organization, role }),
  );
  route('disconnect', ({ organization }, req, shared) =>
    shared.githubAccess.disconnect(organization),
  );
}

module.exports = { registerSharedGithubAccessRoutes };
