'use strict';

/**
 * GET /api/shared-library: the status of the shared library (lib/shared-library/index.cjs), from memory:
 * it never waits on the project. It carries no token and no key of the project.
 *
 * The status JSON (the contract of public/shared-library.js), with an email code:
 *
 *   { configured, configError?, project, state: off|signed_out|code_sent|signed_in|not_member,
 *     email, user: { id, name, email } | null, consent?: { needed, existing }, restricted, active,
 *     bannerDismissed, lastSync?: { at, published, unchanged, refused, failed }, notice?,
 *     unshared?, protection: safeStorage|sealed|file }   (file: a legacy session before its first load)
 *
 * and with GitHub (method is there only then; a status without one is the email code's):
 *
 *   { configured, project, method: 'github',
 *     state: signed_out|signing_in|confirming|signed_in|not_member, schema: '0001'|'0004'|null,
 *     membership?: 'none' (0004), person: { githubId, login, name } | null, welcome,
 *     signIn?: { expiresAt, opened, link, finishing? }, confirm?: { githubId, login, name, expiresAt },
 *     error?: { code, message }, user, consent?, restricted, active, bannerDismissed, lastSync?,
 *     notice?, unshared?, protection, organizations?, organization?, organizationEnded? }
 *
 * organizationEnded is true while the project, not the person, ended the last sign-in with an
 * organization open: AI tools get nothing until a sign-in or the welcome step (shared-library.cjs).
 *
 * lastSync is the last complete pass to a library without organizations; with one open,
 * organization.waiting says what it has not got yet.
 *
 * organizations is how many organizations the last sync of a 0004 project listed. organization is
 * there on a 0004 project only: the person's organizations and the open one, from memory
 * (lib/shared-library/organizations.cjs block()). Its steps are lib/routes/shared-organizations.cjs.
 *
 * signIn.link is the one-time local start link while it is unused (null once used): the page offers
 * it when no browser was opened (opened false), and offers to open it again while it stays unused. It never carries a token, the PKCE verifier or
 * challenge, the nonce, a code or the project's authorize URL.
 *
 * unshared is set while active: how many reports saved on this computer before the member chose
 * "share only new reports", or before their latest sign-in, are never published and not in the
 * team library already (Settings offers to share them too). restricted is true once someone else
 * has signed in to the library with this store (lib/shared-library/sharing-rule.cjs), or while its
 * record of who has cannot be read: reports saved before a sign-in then stay on this computer,
 * unshared and consent.existing are 0, and the consent question offers only "Share only new
 * reports".
 *
 * Without a configured project only { configured: false, state: 'off' } answers (with configError
 * when a value is set but not valid).
 */
const { handle } = require('../http.cjs');

/**
 * shared: the shared library, or null when none is configured. sharedFor(req) answers it instead where
 * each request has a person of its own. configError: why the configured values are not valid.
 */
function registerSharedStatusRoutes(
  app,
  { shared = null, sharedFor = () => shared, configError = '' } = {},
) {
  const off = {
    configured: false,
    state: 'off',
    ...(typeof configError === 'string' && configError ? { configError } : {}),
  };
  app.get(
    '/api/shared-library',
    handle(async req => {
      const theirs = await sharedFor(req);
      return theirs ? theirs.status() : off;
    }),
  );
}

module.exports = { registerSharedStatusRoutes };
