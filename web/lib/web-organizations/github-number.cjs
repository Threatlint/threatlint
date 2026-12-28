'use strict';

/**
 * Who a person of the web app is to the organizations: a GitHub account number, and the username that
 * account has now.
 *
 *   githubNumberOf({ issuer, subject }, ourIssuer) -> '583231' | null
 *     The number of a verified sign-in with GitHub. null for every other sign-in: such a person cannot be
 *     in an organization. The identity is the session's (web-auth.cjs identity()), and never anything
 *     that a browser, a header, an email or a username says
 *
 *   createGitHubNames({ lookup, now, limits }) -> { nameOf(githubId, wanted) }
 *     The username, asked of GitHub by number: { login, name, freshAt } or null when it is not known.
 *     freshAt is when GitHub was asked. An invitation by username counts only when it is older than that,
 *     so it is the time before the request and not of its answer
 *     wanted, as in the session's sync (shared-library/session.cjs githubAccess):
 *       'all'   the person's own Refresh: GitHub is asked, at most every againMs
 *       'mine'  GitHub is asked when its last answer is older than staleMs
 *       'none'  what is known already
 *     It never fails. Without an answer everything works but an invitation by username, which waits
 *
 * All people of a gateway share GitHub's hourly allowance for callers without credentials, by GitHub's
 * documentation 60 requests for one address, also with the administrators' Find (github-finds.cjs, which
 * has its own part). So these questions take at most perHour, those about one person at most perPerson, and those about people whose name is known
 * leave a part for the others: nobody's Refresh keeps an invitation from somebody who has just signed in. And
 * none is asked for a while after GitHub said that it is enough.
 */
const { GITHUB_ID } = require('../shared-library/github-sign-in.cjs');

const SUBJECT = /^github\|([1-9][0-9]{0,15})$/;
const HOUR = 60 * 60_000;
const LIMITS = Object.freeze({
  perHour: 30,
  /** Of perHour, for people whose name is known. */
  againPerHour: 20,
  perPerson: 5,
  staleMs: 24 * HOUR,
  /** Between two questions about one person: after no answer, or by their own Refresh. */
  againMs: 60_000,
  /** After GitHub refused to answer for now. */
  pauseMs: 15 * 60_000,
  /** How many people are remembered. */
  people: 5000,
});

function githubNumberOf(identity, ourIssuer) {
  if (!ourIssuer || identity?.issuer !== ourIssuer) return null;
  const [, number] = SUBJECT.exec(String(identity.subject)) || [];
  // The modules and the database's JSON carry it as a number.
  return number && Number.isSafeInteger(Number(number)) ? number : null;
}

function createGitHubNames({ lookup, now = Date.now, limits = {} }) {
  if (typeof lookup?.findById !== 'function') throw new TypeError('The names need the lookup');
  const { perHour, againPerHour, perPerson, staleMs, againMs, pauseMs, people } = {
    ...LIMITS,
    ...limits,
  };
  /** By number: { asked: [ms] in the last hour, at: ms of the last one, work, said: { login, name, freshAt } | null }, the last used ones last. */
  const known = new Map();
  /** When GitHub was asked in the last hour. */
  let asked = [];
  let pausedUntil = 0;

  /** Whether at is longer ago than ms. A time from the future: the clock was set back. */
  function isOld(at, ms) {
    const age = now() - at;
    return age < 0 || age >= ms;
  }

  const lately = times => times.filter(at => !isOld(at, HOUR));

  function mayAsk(entry) {
    asked = lately(asked);
    entry.asked = lately(entry.asked);
    const share = entry.said ? Math.min(againPerHour, perHour) : perHour;
    return asked.length < share && entry.asked.length < perPerson && now() >= pausedUntil;
  }

  function entryOf(githubId) {
    const entry = known.get(githubId) ?? { asked: [], at: null, work: null, said: null };
    known.delete(githubId);
    known.set(githubId, entry);
    if (known.size > people) known.delete(known.keys().next().value);
    return entry;
  }

  function isWanted({ at, said }, wanted) {
    if (wanted === 'none') return false;
    if (at === null) return true;
    if (!isOld(at, againMs)) return false;
    return wanted === 'all' || !said || isOld(Date.parse(said.freshAt), staleMs);
  }

  async function ask(githubId, entry) {
    const at = now();
    asked.push(at);
    entry.asked.push(at);
    entry.at = at;
    const { result, account } = await lookup.findById(githubId);
    if (result === 'found')
      entry.said = {
        login: account.login,
        name: account.name,
        freshAt: new Date(at).toISOString(),
      };
    else if (result === 'limited') pausedUntil = now() + pauseMs;
  }

  async function nameOf(githubId, wanted = 'mine') {
    if (typeof githubId !== 'string' || !GITHUB_ID.test(githubId))
      throw new TypeError('A GitHub account number is required');
    const entry = entryOf(githubId);
    if (!entry.work && isWanted(entry, wanted) && mayAsk(entry))
      entry.work = ask(githubId, entry)
        .catch(() => {})
        .finally(() => {
          entry.work = null;
        });
    if (wanted !== 'none') await entry.work;
    return entry.said && { ...entry.said };
  }

  return { nameOf };
}

module.exports = { githubNumberOf, createGitHubNames };
