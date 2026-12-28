'use strict';

/**
 * The team's shared report library routes (lib/shared-library/index.cjs), behind the Workbench's
 * same-origin loopback guard like every route. JSON in, JSON out; no answer carries a token or the
 * project's key, and the page never talks to the project itself.
 *
 *   POST /api/shared-library/code       { email }: emails a sign-in code
 *   POST /api/shared-library/verify     { email, code }: signs in
 *   POST /api/shared-library/sign-in    {}: starts a GitHub sign-in (state signing_in, signIn), and
 *                                       opens its one-time start link in the browser where the
 *                                       desktop can; 409 github_off when the project offers no
 *                                       GitHub sign-in
 *   POST /api/shared-library/sign-in/open      {}: opens the GitHub sign-in's start link in the
 *                                       browser again where the desktop can, while it is unused
 *                                       (a browser that launched without it); the status either way
 *   POST /api/shared-library/sign-in/cancel    {}: cancels the GitHub sign-in in progress
 *   POST /api/shared-library/sign-in/confirm   { accept: boolean }: the person's answer to
 *                                       "Continue as @login?"; true stores the sign-in, false ends
 *                                       it at the project (400 invalid_confirmation when accept is
 *                                       not a boolean, 409 nothing_to_confirm when no sign-in waits)
 *   POST /api/shared-library/welcome    {}: the welcome dialog was answered with "Continue without
 *                                       signing in" (welcome is false from then on, for this project)
 *   POST /api/shared-library/consent    { shareExisting: boolean }: whether reports saved before
 *                                       signing in are shared too; it widens only by an explicit
 *                                       answer ("Share them too" sends true) and narrows at each
 *                                       new sign-in. On a store someone else has used (restricted)
 *                                       true answers 409 earlier_reports_not_yours
 *   POST /api/shared-library/sign-out   signs out
 *   POST /api/shared-library/sync       starts a publish pass
 *   POST /api/shared-library/dismiss    hides the desktop sign-in banner
 *
 * The project's sign-in method (supabaseSignIn, lib/shared-library/config.cjs) decides which steps
 * answer: with 'email' (the default) code and verify, with 'github' sign-in, sign-in/open,
 * sign-in/cancel, sign-in/confirm and welcome. A step of the other method answers 409 { error, code: 'wrong_method' }
 * and changes nothing. The browser's own part of a GitHub sign-in, its start link and the callback,
 * is lib/routes/github-sign-in.cjs.
 *
 * Every POST that succeeds answers the status; a refused step answers { error, code } with its
 * HTTP status: consent, welcome and dismiss 500 not_saved when this computer could not save the
 * change, verify and sign-in/confirm 500 not_protected when it could not keep the sign-in safe. One refusal changes the state: verify for an account that is not a member of the
 * library answers 403 { error, code: 'not_member' } and keeps the session signed in as not_member,
 * so the page reads the status again (GET) to show the remedy and Sign out.
 *
 * The status is described in lib/routes/shared-status.cjs, which answers it to GET /api/shared-library.
 *
 * Without a configured project every POST is 409 shared_library_off.
 */
const { routeSteps, UNREACHABLE } = require('../shared-library/route-step.cjs');

/** shared: the shared library (createSharedLibrary), or null when none is configured. */
function registerSharedLibraryRoutes(
  app,
  { shared = null, log = message => console.error(message) } = {},
) {
  const step = routeSteps(() => shared, log);
  app.post(
    '/api/shared-library/code',
    step(({ email }) => shared.requestCode(email)),
  );
  app.post(
    '/api/shared-library/verify',
    step(({ email, code }) => shared.verifyCode(email, code)),
  );
  app.post(
    '/api/shared-library/consent',
    step(({ shareExisting }) => shared.consent(shareExisting)),
  );
  app.post(
    '/api/shared-library/sign-out',
    step(() => shared.signOut()),
  );
  app.post(
    '/api/shared-library/sync',
    step(() => shared.sync()),
  );
  app.post(
    '/api/shared-library/dismiss',
    step(() => shared.dismiss()),
  );
  // The start link and the redirect name the port this request reached: the Workbench's own.
  app.post(
    '/api/shared-library/sign-in',
    step((_body, req) => shared.startGitHubSignIn(req.socket.localPort)),
  );
  app.post(
    '/api/shared-library/sign-in/open',
    step(() => shared.reopenGitHubSignIn()),
  );
  app.post(
    '/api/shared-library/sign-in/cancel',
    step(() => shared.cancelGitHubSignIn()),
  );
  app.post(
    '/api/shared-library/sign-in/confirm',
    step(({ accept }) => shared.confirmGitHubSignIn(accept)),
  );
  app.post(
    '/api/shared-library/welcome',
    step(() => shared.markWelcomed()),
  );
}

// UNREACHABLE is exported for the test that keeps it equal to the session's own text.
module.exports = { registerSharedLibraryRoutes, UNREACHABLE };
