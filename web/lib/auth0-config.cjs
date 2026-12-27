'use strict';

const DEFAULTS = Object.freeze({
  domain: 'threatlint.us.auth0.com',
  clientId: 'eysUAb8yPNapU4TXqRHpIfhSX4xC4Qqy',
  audience: 'https://threatlint.dev/api',
});
const PROVIDERS = new Set(['github', 'sso']);
// Hidden for now: a deployment may list these, but no page offers them. Everything behind them stays
// (the login page's button, the client's redirect, the enterprise subjects the gateway accepts), so
// taking a provider out of this set offers it again.
const HIDDEN_PROVIDERS = new Set(['sso']);
/**
 * The public sign-in settings, which GET /auth/config answers. A provider list that names google, gitlab
 * or apple fails, because the deployment would lose a sign-in it relies on. anonymous is ignored with one
 * log line instead: without it people still sign in with an account, so an upgrade never stops there. A
 * hidden provider is left out with one log line, and fails only when no other provider is listed.
 */
function auth0Configuration(
  origin,
  options = {},
  env = process.env,
  log = line => console.error(line),
) {
  const domain = options.domain || env.AUTH0_DOMAIN || DEFAULTS.domain;
  const clientId = options.clientId || env.AUTH0_CLIENT_ID || DEFAULTS.clientId;
  const audience = options.audience || env.AUTH0_AUDIENCE || DEFAULTS.audience;
  if (
    typeof domain !== 'string' ||
    domain.length > 253 ||
    !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$/i.test(domain)
  )
    throw new Error('AUTH0_DOMAIN must be a hostname without a scheme or path');
  if (typeof clientId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(clientId))
    throw new Error('Invalid AUTH0_CLIENT_ID');
  if (
    typeof audience !== 'string' ||
    !audience ||
    audience.length > 2048 ||
    /[\x00-\x20\x7f]/.test(audience)
  )
    throw new Error('Invalid AUTH0_AUDIENCE');
  const connections = {
    github: env.AUTH0_GITHUB_CONNECTION || 'github',
  };
  for (const value of Object.values(connections))
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(value))
      throw new Error('Invalid Auth0 social connection name');
  const requestedProviders = options.enabledProviders ?? env.AUTH0_ENABLED_PROVIDERS ?? 'github';
  const listedProviders = Array.isArray(requestedProviders)
    ? [...requestedProviders]
    : typeof requestedProviders === 'string' && requestedProviders.length <= 128
      ? requestedProviders.split(',').map(value => value.trim())
      : [];
  if (listedProviders.includes('google'))
    throw new Error(
      'Google sign-in was removed: replace google with github in AUTH0_ENABLED_PROVIDERS',
    );
  if (listedProviders.includes('gitlab'))
    throw new Error('GitLab sign-in was removed: take gitlab out of AUTH0_ENABLED_PROVIDERS');
  if (listedProviders.includes('apple'))
    throw new Error('Apple sign-in was removed: take apple out of AUTH0_ENABLED_PROVIDERS');
  const configuredProviders = listedProviders.filter(value => value !== 'anonymous');
  const anonymousListed = configuredProviders.length !== listedProviders.length;
  if (anonymousListed && !configuredProviders.length)
    throw new Error(
      'Anonymous access was removed: replace anonymous with github in AUTH0_ENABLED_PROVIDERS',
    );
  if (
    !configuredProviders.length ||
    configuredProviders.some(value => !PROVIDERS.has(value)) ||
    new Set(configuredProviders).size !== configuredProviders.length
  ) {
    throw new Error('AUTH0_ENABLED_PROVIDERS must list configured providers: github, sso');
  }
  const enabledProviders = configuredProviders.filter(value => !HIDDEN_PROVIDERS.has(value));
  if (!enabledProviders.length)
    throw new Error('SSO sign-in is hidden for now: add github to AUTH0_ENABLED_PROVIDERS');
  if (anonymousListed)
    log(
      'Anonymous access was removed: anonymous in AUTH0_ENABLED_PROVIDERS is ignored. Take it out of the list.',
    );
  if (enabledProviders.length !== configuredProviders.length)
    log('SSO sign-in is hidden for now: the sign-in page does not offer sso.');
  return {
    provider: 'auth0',
    domain: domain.toLowerCase(),
    clientId,
    audience,
    redirectUri: `${origin.origin}/`,
    connections,
    enabledProviders,
  };
}

// Explicitly reject database/passwordless/anonymous and machine identities, even when enabled in the tenant.
const STRATEGIES = new Set(['github', 'waad', 'ad', 'adfs', 'samlp', 'oidc', 'oauth2']);
// Strategies whose sign-in was removed. Saved users, members and journals that carry them still load,
// and administrators can still remove them, but they never sign in or gain access again.
const RETIRED_STRATEGIES = new Set(['google-oauth2', 'apple']);
function strategyOf(subject) {
  if (typeof subject !== 'string' || subject.length > 1024 || /[\x00-\x20\x7f]/.test(subject))
    return null;
  const split = subject.indexOf('|');
  return split > 0 && split < subject.length - 1 ? subject.slice(0, split) : null;
}
/** A federated subject that may sign in and be granted access now. */
function permittedSubject(subject) {
  return STRATEGIES.has(strategyOf(subject));
}
/** A permitted subject, or one from a retired strategy that saved data may still hold. */
function recordedSubject(subject) {
  const strategy = strategyOf(subject);
  return STRATEGIES.has(strategy) || RETIRED_STRATEGIES.has(strategy);
}
/**
 * Whether SDK-verified access-token claims are an interactive federated sign-in to this tenant and
 * client: the exact issuer, the client as azp or client_id (never two different ones), a permitted
 * federated subject, no client-credentials grant or delegated actor, and an integer expiry. Pure: the
 * gateway's POST /auth/session applies it.
 */
function signInClaimsAccepted(claims, { issuer, clientId }) {
  const authorizedClient = claims.azp ?? claims.client_id;
  return !(
    claims.iss !== issuer ||
    authorizedClient !== clientId ||
    (claims.azp && claims.client_id && claims.azp !== claims.client_id) ||
    !permittedSubject(claims.sub) ||
    claims.gty === 'client-credentials' ||
    claims.act ||
    !Number.isSafeInteger(claims.exp)
  );
}

module.exports = {
  auth0Configuration,
  permittedSubject,
  recordedSubject,
  signInClaimsAccepted,
  DEFAULTS,
};
