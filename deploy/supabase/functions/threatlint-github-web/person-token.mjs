/**
 * The check of a person's own sign-in token, for the web app's entrances of the GitHub access service and
 * of the credential service (deploy/supabase/organizations-contract.md, sections 16 and 19). The web
 * gateway only says for whom it asks. To connect a GitHub organization, or to change what only an
 * administrator may, the person has to have signed in as well: their access token, which the web app's
 * Auth0 tenant gave them not long ago, comes with the request.
 *
 *   createPersonCheck({ issuer, audience, clientId, maxAgeSeconds, fetchImpl, now, timers })
 *       -> { ready, personIn(token) }
 *     issuer    the tenant's issuer, an https address that ends with a slash
 *     maxAgeSeconds   how old a token may be: five minutes, unless the entrance says otherwise
 *     ready     whether all three settings are usable
 *     personIn  resolves to the GitHub number the token was signed for, or to null when the token does not
 *               prove one; it throws when the tenant's keys could not be read
 *
 * The three settings are no secrets. The token is not kept, and nothing here logs.
 */
const ANSWER_MS = 5_000;
const FRESH_SECONDS = 5 * 60;
/** How far ahead the tenant's clock may be. */
const AHEAD_SECONDS = 60;
const KEYS_KEPT_MS = 10 * 60_000;
/** A key that is not known makes the keys be read again, but not more often than this. */
const KEYS_AGAIN_MS = 60_000;
const MAX_TOKEN = 8 * 1024;
const MAX_KEYS = 20;

const TOKEN = /^[\w-]+\.[\w-]+\.[\w-]+$/;
const SUBJECT = /^github\|([1-9]\d{0,15})$/;
const ALGORITHM = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);

const bytesOf = part =>
  Uint8Array.from(atob(part.replaceAll('-', '+').replaceAll('_', '/')), each => each.charCodeAt(0));
const objectIn = part => {
  const value = JSON.parse(new TextDecoder().decode(bytesOf(part)));
  if (!isObject(value)) throw new Error('not an object');
  return value;
};

function isIssuer(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.href === value && value === `${url.origin}/`;
  } catch {
    return false;
  }
}
const isText = value => typeof value === 'string' && /^[\x21-\x7e]{1,300}$/.test(value);

export function createPersonCheck({
  issuer = '',
  audience = '',
  clientId = '',
  maxAgeSeconds = FRESH_SECONDS,
  fetchImpl = globalThis.fetch,
  now = Date.now,
  timers = { signal: ms => AbortSignal.timeout(ms) },
}) {
  const ready = isIssuer(issuer) && isText(audience) && isText(clientId);
  let known = { keys: new Map(), readAt: -Infinity };
  let reading = null;

  /** The tenant's keys that may sign, by their id. */
  async function readKeys() {
    const response = await fetchImpl(`${issuer}.well-known/jwks.json`, {
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: timers.signal(ANSWER_MS),
    });
    const body = response.ok ? await response.json() : null;
    if (!Array.isArray(body?.keys)) throw new Error('no keys');
    const keys = new Map();
    for (const { kid, kty, use = 'sig', alg = 'RS256', n, e } of body.keys.slice(0, MAX_KEYS)) {
      if (kty !== 'RSA' || use !== 'sig' || alg !== 'RS256' || !isText(kid)) continue;
      const key = await crypto.subtle.importKey('jwk', { kty, n, e }, ALGORITHM, false, ['verify']);
      if (key.algorithm.modulusLength >= 2048) keys.set(kid, key);
    }
    known = { keys, readAt: now() };
  }
  async function keyOf(kid) {
    const age = now() - known.readAt;
    if (age > KEYS_KEPT_MS || (!known.keys.has(kid) && age > KEYS_AGAIN_MS)) {
      reading ??= readKeys().finally(() => {
        reading = null;
      });
      await reading;
    }
    return known.keys.get(kid) ?? null;
  }

  /** Whether the claims are a person's own fresh sign-in to the web app (web/lib/auth0-config.cjs). */
  function isFreshSignIn(claims) {
    const seconds = now() / 1000;
    const { iss, aud, azp, client_id: client, iat, exp, nbf = iat } = claims;
    return (
      iss === issuer &&
      [aud].flat().includes(audience) &&
      (azp ?? client) === clientId &&
      (client ?? clientId) === clientId &&
      claims.gty !== 'client-credentials' &&
      !claims.act &&
      [iat, exp, nbf].every(Number.isSafeInteger) &&
      exp > seconds &&
      nbf <= seconds + AHEAD_SECONDS &&
      iat <= seconds + AHEAD_SECONDS &&
      iat >= seconds - maxAgeSeconds
    );
  }

  async function personIn(token) {
    if (typeof token !== 'string' || token.length > MAX_TOKEN || !TOKEN.test(token)) return null;
    const [head, body, signature] = token.split('.');
    let header;
    let claims;
    let signed;
    try {
      header = objectIn(head);
      claims = objectIn(body);
      signed = bytesOf(signature);
    } catch {
      return null;
    }
    if (header.alg !== 'RS256' || header.crit !== undefined || !isText(header.kid)) return null;
    // Refused before the keys are asked for: a token that could not count needs no request.
    if (typeof claims.sub !== 'string') return null;
    const number = Number(SUBJECT.exec(claims.sub)?.[1]);
    if (!Number.isSafeInteger(number) || !isFreshSignIn(claims)) return null;
    const key = await keyOf(header.kid);
    const text = new TextEncoder().encode(`${head}.${body}`);
    return key && (await crypto.subtle.verify(ALGORITHM, key, signed, text)) ? number : null;
  }

  return Object.freeze({ ready, personIn });
}
