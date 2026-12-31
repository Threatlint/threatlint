'use strict';

/**
 * Which report library a scope of the web app has, where its organizations are those of the team library's
 * Supabase project: an organization's is the one in that project, the same as on the desktop
 * (organization-reports.cjs), and a personal one is the gateway's own.
 *
 *   createLibraryScopes({ own, organizations, now, log }) -> library, with the methods of both
 *
 * A project without migration 0015 has nothing of this for the web app. Until it has, an organization's
 * reports go on in the gateway's own library: the log says so once, and the project is asked again every
 * ASK_AGAIN_MS. Once it had the library it is never the gateway's own again, whatever fails, so a report
 * does not end up in the wrong one. What the gateway's own library has of an organization stays there and is
 * not shown. What was deleted there stays deleted: a worker that still has it does not publish it again.
 */
const ASK_AGAIN_MS = 5 * 60_000;

/** Of what each method takes after the scope, the profile of the person. */
const PERSON = {
  versions: ([userId]) => userId,
  list: ([userId]) => userId,
  findings: ([userId]) => userId,
  facets: ([userId]) => userId,
  exists: ([_id, userId]) => userId,
  get: ([_id, userId]) => userId,
  artifact: ([_id, _format, userId]) => userId,
  upsert: ([owner]) => owner.id,
  remove: ([_id, { id }]) => id,
};

function createLibraryScopes({
  own,
  organizations,
  now = Date.now,
  log = message => console.error(message),
}) {
  let isThere = false;
  /** When a project that had no library was asked, or null. */
  let missedAt = null;

  async function has(scope, userId) {
    if (isThere) return true;
    if (missedAt !== null && now() - missedAt < ASK_AGAIN_MS) return false;
    const answer = await organizations.isThere(scope, userId);
    if (answer) isThere = true;
    else {
      if (missedAt === null)
        log(
          'Shared library: the project has no report library for the web app yet (migration 0015). Until it has, the reports of organizations stay in the library of this gateway, apart from those of the desktop app.',
        );
      missedAt = now();
    }
    return isThere;
  }

  const methods = Object.entries(PERSON).map(([name, personOf]) => [
    name,
    async (scope, ...args) => {
      const isShared = scope.startsWith('org:') && (await has(scope, personOf(args)));
      return (isShared ? organizations : own)[name](scope, ...args);
    },
  ]);
  const library = Object.fromEntries(methods);
  return {
    ...library,
    async versions(scope, userId) {
      const held = await library.versions(scope, userId);
      if (!scope.startsWith('org:') || !isThere) return held;
      const before = [...(await own.versions(scope, userId))];
      return new Map([...held, ...before.filter(([, version]) => version === 'deleted')]);
    },
  };
}

module.exports = { createLibraryScopes };
