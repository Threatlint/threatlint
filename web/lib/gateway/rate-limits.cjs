'use strict';

const { isIP } = require('node:net');
const { ipv6Groups } = require('../pinned-https.cjs');

/**
 * The client a sign-in is counted for: the socket's address or, with trustProxy (THREATLINT_WEB_TRUST_PROXY=1),
 * the X-Real-IP a reverse proxy on this host sets. Only a loopback peer is believed, and an address that is
 * missing or unreadable leaves the socket's own. An IPv6 client counts as its /64 network, since it can take any
 * address in it.
 */
function clientAddress(req, trustProxy) {
  // An IPv4 address in its IPv6 form is the same client.
  const plain = address => String(address ?? '').replace(/^::ffff:(?=\d+\.)/i, '');
  const socket = plain(req.socket.remoteAddress);
  const named = plain(req.headers?.['x-real-ip']);
  const proxied = trustProxy && (socket === '::1' || /^127\./.test(socket)) && isIP(named);
  const address = proxied ? named : socket;
  return isIP(address) === 6 ? `${ipv6Groups(address).slice(0, 4).join(':')}/64` : address;
}

/**
 * The gateway's request budgets: 100 sign-ins per client address (clientAddress) and 100 of each authenticated operation per
 * verified profile, in 15-minute buckets. Nobody is refused because of how many others there are: every person has
 * buckets of their own. Of the sign-ins, which need no account, the 10000 latest addresses are counted.
 *
 * Each createRateLimiter() call owns its buckets; createWebApp makes one per gateway, so two gateways in
 * one process never share a budget. `now` is the clock (Date.now, read at call time, unless a test injects
 * one); the gateway passes none.
 */
function createRateLimiter({ now: clock = () => Date.now(), trustProxy = false } = {}) {
  const signIns = new Map(),
    operations = new Map();
  function limit(req, operation = 'signin', actorId) {
    const now = clock();
    const buckets = actorId ? operations : signIns;
    for (const [key, bucket] of buckets) if (bucket.expires <= now) buckets.delete(key);
    // Sign-in keeps the client-address budget. Authenticated management actions have separate,
    // verified-profile budgets, so a shared reverse proxy does not combine these operations.
    const key = actorId
      ? `${operation}:profile:${actorId}`
      : `${operation}:ip:${clientAddress(req, trustProxy)}`;
    const existing = buckets.get(key),
      bucket = existing || { count: 0, expires: now + 15 * 60_000 };
    if (bucket.count >= 100) return false;
    // One visitor can have thousands of IPv6 networks. The oldest sign-in bucket gives way, so they lock nobody out.
    if (!existing && buckets === signIns && buckets.size >= 10000)
      buckets.delete(buckets.keys().next().value);
    bucket.count++;
    buckets.set(key, bucket);
    return true;
  }
  /** Express middleware in front of the Auth0 sign-in exchange. */
  const admitSignIn = (req, res, next) => {
    if (!limit(req)) {
      res.set('Retry-After', '900');
      return res.status(429).json({ error: 'Too many sign-in attempts. Try again later.' });
    }
    next();
  };
  return { limit, admitSignIn };
}

module.exports = { createRateLimiter };
