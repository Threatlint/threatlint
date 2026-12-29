'use strict';

/**
 * The access token of each browser session's sign-in, in the memory of this process and nowhere else. It is
 * the person's own proof for a change in their organization: the project's Edge Function checks it by itself
 * (../web-organizations/project-link.cjs), so neither the gateway's database login nor a session that is
 * older changes anything. No file, log line, error, answer or request of a worker has one, and a restart
 * forgets them all.
 *
 *   createKeptTokens({ isLive, now, timers }) -> {
 *     keep(tokenHash, { token, claims, expiresAt })   for the live session with that token hash, which ends
 *           at expiresAt, in place of the one before. claims are those of the verified token
 *     tokenOf(tokenHash)       the token while it still counts for a change, else null
 *     ended(tokenHash, next)   that session has ended: its token is forgotten, or goes to the session next
 *           that goes on for it (../web-auth.cjs onSessionEnded)
 *     close() }
 *   isLive(tokenHash) says whether that session still counts.
 *
 * A token counts for KEPT_SECONDS from when it was issued, and never longer than it or its session.
 */

/** As long as the service takes one (deploy/supabase/functions/threatlint-credentials-web/). */
const KEPT_SECONDS = 8 * 60 * 60;
/** The service takes no longer token. */
const MAX_TOKEN = 8 * 1024;
const SWEEP_MS = 60_000;

function createKeptTokens({ isLive, now = Date.now, timers = { setInterval, clearInterval } }) {
  /** By token hash: { token, until }. */
  const kept = new Map();

  function tokenOf(tokenHash) {
    const entry = kept.get(tokenHash);
    return entry && entry.until > now() && isLive(tokenHash) ? entry.token : null;
  }

  // An expired session ends without a word (../web-auth.cjs), and so does a token.
  const sweeper = timers.setInterval(() => {
    for (const tokenHash of kept.keys()) if (!tokenOf(tokenHash)) kept.delete(tokenHash);
  }, SWEEP_MS);
  sweeper?.unref?.();

  return {
    tokenOf,
    keep(tokenHash, { token, claims: { iat, exp }, expiresAt }) {
      kept.delete(tokenHash);
      if (token.length > MAX_TOKEN || !isLive(tokenHash)) return;
      const until = Math.min((iat + KEPT_SECONDS) * 1000, exp * 1000, expiresAt);
      if (until > now()) kept.set(tokenHash, { token, until });
    },
    ended(tokenHash, next = null) {
      const entry = kept.get(tokenHash);
      kept.delete(tokenHash);
      if (entry && next) kept.set(next, entry);
    },
    close() {
      timers.clearInterval(sweeper);
      kept.clear();
    },
  };
}

module.exports = { createKeptTokens, KEPT_SECONDS, MAX_TOKEN };
