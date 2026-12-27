'use strict';

/**
 * Which GitHub account a username belongs to, for the administrators of the web app (Find, and the check
 * of a waiting entry in ../shared-library/organization-members.cjs).
 *
 *   createGitHubFinds({ lookup, now, limits }) -> { forPerson(githubId) -> { find(login) } }
 *     find() answers as createGitHubLookup()'s, and 'limited' without asking GitHub when a budget is used up
 *
 * Everybody can create an organization and is its administrator, and all people of a gateway share GitHub's
 * hourly allowance for callers without credentials. So one person asks at most perPerson times an hour, all
 * together at most perHour, and whoever has asked firstPerPerson times leaves a part for the others. With
 * perHour of createGitHubNames() (github-number.cjs) that stays below the 60 requests of the allowance, so
 * neither takes from the other. An invitation by username needs no question.
 */
const HOUR = 60 * 60_000;
const LIMITS = Object.freeze({ perHour: 25, againPerHour: 15, firstPerPerson: 3, perPerson: 10 });

function createGitHubFinds({ lookup, now = Date.now, limits = {} }) {
  const { perHour, againPerHour, firstPerPerson, perPerson } = { ...LIMITS, ...limits };
  /** The questions of the last hour: { githubId, at }. */
  let asked = [];

  function mayAsk(githubId) {
    // A time from the future: the clock was set back.
    asked = asked.filter(({ at }) => at <= now() && now() - at < HOUR);
    const own = asked.filter(question => question.githubId === githubId).length;
    return own < perPerson && asked.length < (own < firstPerPerson ? perHour : againPerHour);
  }

  const forPerson = githubId => ({
    async find(login) {
      if (!mayAsk(githubId)) return { result: 'limited' };
      asked.push({ githubId, at: now() });
      return lookup.find(login);
    },
  });

  return { forPerson };
}

module.exports = { createGitHubFinds };
