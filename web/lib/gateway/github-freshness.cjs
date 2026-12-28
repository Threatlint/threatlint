'use strict';

/**
 * Keeps the access of people who are in an organization through GitHub alive while they use the web app.
 * Such a membership is paused an hour after GitHub last confirmed it (deploy/supabase/
 * organizations-contract.md §14). The desktop app has GitHub asked before its syncs. On the web somebody
 * may work for hours without one, so the gateway has GitHub asked itself, about the links of the
 * organizations they are in ('mine'). New organizations are found by the syncs of the modules.
 *
 *   createGithubFreshness({ link, membership, now, log, timings }) -> {
 *     look(githubId)   asks about somebody whose membership is paused, at most once in retryMs: true when
 *                      GitHub was asked just now and there was an answer, so what the project says may be
 *                      another thing now. Requests that come meanwhile share it
 *     round()          asks about everybody in use for whom it is time; one round at a time }
 *   Neither ever fails: without an answer the membership is paused in time, which the project decides.
 */
const { performance } = require('node:perf_hooks');
const { isAbsent } = require('../shared-library/github-access.cjs');

const TIMINGS = Object.freeze({
  everyMs: 20 * 60_000,
  /** After no answer, or not about everything. */
  retryMs: 60_000,
  /** After the project turned out to have no access through GitHub. */
  absentMs: 10 * 60_000,
  /** The service itself answers within 12 seconds. */
  checkMs: 13_000,
});
const AT_ONCE = 4;

function createGithubFreshness({
  link,
  membership,
  now = () => performance.now(),
  log = message => console.error(message),
  timings = {},
}) {
  const { everyMs, retryMs, absentMs, checkMs } = { ...TIMINGS, ...timings };
  /** By GitHub number: { dueAt, askedAt | null, work | null }. */
  const people = new Map();
  let absentUntil = null;
  let running = null;

  /** The first question about somebody comes at a time of their own: not all at once after a restart. */
  function personOf(githubId) {
    if (!people.has(githubId))
      people.set(githubId, {
        ...{ dueAt: now() + (Number(BigInt(githubId) % 997n) / 997) * everyMs },
        ...{ askedAt: null, work: null },
      });
    return people.get(githubId);
  }

  const isAbsentNow = () => absentUntil !== null && now() < absentUntil;

  async function question(githubId, person) {
    person.askedAt = now();
    let isWhole = false;
    try {
      const answer = await link
        .forPerson(githubId)
        .invoke('threatlint-github', { action: 'check', scope: 'mine' }, { timeout: checkMs });
      isWhole = answer?.complete === true && !answer.throttled && !answer.more;
      return true;
    } catch (error) {
      if (isAbsent(error)) absentUntil = now() + absentMs;
      else {
        const reason = [error?.kind, error?.code].filter(Boolean).join(' ') || 'error';
        log(`Organizations: GitHub was not asked about a member (${reason}).`);
      }
      return false;
    } finally {
      person.dueAt = now() + (isWhole ? everyMs : retryMs);
    }
  }

  function ask(githubId, person) {
    person.work ??= question(githubId, person).finally(() => {
      person.work = null;
    });
    return person.work;
  }

  async function look(githubId) {
    const person = personOf(githubId);
    if (person.work) return person.work;
    const isEarly = person.askedAt !== null && now() - person.askedAt < retryMs;
    return isEarly || isAbsentNow() ? false : ask(githubId, person);
  }

  async function pass() {
    const inUse = new Set(membership.inUse(everyMs));
    for (const [githubId, { work }] of people)
      if (!inUse.has(githubId) && !work) people.delete(githubId);
    const due = [...inUse].filter(githubId => now() >= personOf(githubId).dueAt);
    const next = async () => {
      while (due.length && !isAbsentNow()) {
        const githubId = due.shift();
        await ask(githubId, personOf(githubId));
      }
    };
    await Promise.all(Array.from({ length: AT_ONCE }, next));
  }

  function round() {
    running ??= pass().finally(() => {
      running = null;
    });
    return running;
  }

  return { look, round };
}

module.exports = { createGithubFreshness };
