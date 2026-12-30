'use strict';

/**
 * The report library of an organization of the team library's Supabase project in the web app: the library
 * itself is ../organization-data/reports.cjs, the same as on the desktop, and this is its port, which asks
 * the project with the gateway's own login for the person of a verified session.
 *
 *   createOrganizationLibrary({ places, reportFiles, mayPublish, log, waitMs }) -> library
 *     places        createOrganizationPlaces()'s (organization-place.cjs)
 *     reportFiles   createReportFiles()'s (../web-organizations/report-files.cjs)
 *     mayPublish    (user) -> Promise<boolean>, that of live-sessions.cjs. It never rejects
 *
 * library answers what the gateway's own does (../data/report-library-file.cjs), for a scope and the profile
 * of the person: versions, exists, list, findings, facets, get, artifact, upsert and remove. isThere(scope,
 * userId) says whether the project has this library at all (its migration 0015).
 *
 * - Who a person is, the gateway knows from their session: neither a page nor a worker names a GitHub number.
 *   "Yours" goes by that number, so it is the same in every app.
 * - The installation that a report comes from is the person's profile in that organization: one worker has it.
 * - mayPublish is asked before each request of a publish, and the project checks the person in every call.
 * - Of the few connections to the project (project-link.cjs) at most PUBLISHING are used by publishes that
 *   record a report, and at most OPENING by what opens many sealed texts: a search, which opens every one of
 *   the organization, and a whole report. One person has one of these at a time. The rest wait for their
 *   turn, at most waitMs.
 * - A read that fails is told in the words of the organizations (organizationFailure()). A publish fails as
 *   reports.cjs says: ../data/library-sync.cjs goes by that.
 */
const { performance } = require('node:perf_hooks');
const { createLimiter } = require('../concurrency.cjs');
const { HttpError } = require('../http.cjs');
const { createOrganizationReports } = require('../organization-data/reports.cjs');
const { SupabaseError } = require('../shared-library/client.cjs');
const { createTurns } = require('../turns.cjs');

const PUBLISHING = 3;
const OPENING = 2;
const WAIT_MS = 30_000;
/** What the person is told of an organization until the project has said its name. */
const UNNAMED = 'this organization';

const busy = () =>
  new SupabaseError('unavailable', 'busy', 'The shared library has too much to do just now');

function createOrganizationLibrary({
  places,
  reportFiles,
  mayPublish,
  log = message => console.error(message),
  waitMs = WAIT_MS,
}) {
  const reports = createOrganizationReports({ log });
  const publishes = createLimiter(PUBLISHING, Infinity);
  const openings = createLimiter(OPENING, Infinity);
  const inTurn = createTurns();

  /** work in its turn of limiter, or busy() when that has not come by until. */
  async function admitted(limiter, work, until = performance.now() + waitMs) {
    const left = Math.ceil(until - performance.now());
    if (left <= 0) throw busy();
    const signal = AbortSignal.timeout(left);
    try {
      return await limiter(work, { signal });
    } catch (error) {
      throw error?.name === 'AbortError' ? busy() : error;
    }
  }

  /** The turn of a call named name with args, for the person with that number. */
  function turnFor(number, name, args) {
    if (name === 'publish_report') return work => admitted(publishes, work);
    if (name !== 'get_report' && !args.p?.q) return work => work();
    const until = performance.now() + waitMs;
    return work => inTurn(number, () => admitted(openings, work, until));
  }

  /** The person of a profile in the organization of a scope, as a session has them. */
  const userOf = (scope, id) => ({
    id,
    company: { organizationId: scope.slice('org:'.length), name: UNNAMED },
  });

  /** The library of a scope for the person of a profile, as reports.cjs answers it, and their place there. */
  async function libraryOf(scope, userId) {
    const user = userOf(scope, userId);
    const place = await places.placeOf(user);
    const { number, id: org, name } = place;
    let isAllowed = false;
    /** sending of reports.cjs, which asks for what is known at once. */
    const checked = sending => async request => {
      isAllowed = await mayPublish(user);
      return sending(request);
    };
    const files = reportFiles.filesOf({ number, org, origin: userId });
    const library = reports.of({
      ...{ org, name, reader: number, origin: userId },
      mayPublish: () => isAllowed,
      call: (called, args, { sending } = {}) => {
        const ask = () => places.rpc(place, called, args);
        return turnFor(number, called, args)(sending ? () => checked(sending)(ask) : ask);
      },
      files: {
        ...files,
        put: (report, contents, sending) => files.put(report, contents, checked(sending)),
      },
    });
    return { library, place, files };
  }

  /** read(library, place, files), or what a person may read of its failure. */
  async function read(scope, userId, work) {
    let name = null;
    try {
      const { library, place, files } = await libraryOf(scope, userId);
      ({ name } = place);
      return await work(library, place, files);
    } catch (error) {
      if (!(error instanceof HttpError))
        log(
          `Shared library: a library request failed (${error?.kind ?? error?.name} ${error?.code ?? ''}).`,
        );
      throw places.toldOf(error, name);
    }
  }

  async function upsert(scope, { id: userId }, report, artifacts) {
    const { library, place } = await libraryOf(scope, userId);
    return reportFiles.whilePublishing(place.id, () => library.upsert(report, artifacts));
  }

  /**
   * As the gateway's own library: ownerId is the person's profile for a report of theirs. The files of somebody
   * else's go too: here a clean-up is of all files that no report shows, whoever stored them.
   */
  const remove = (scope, id, { id: userId }) =>
    read(scope, userId, async (library, _place, files) => {
      const removed = await library.remove(id);
      if (removed && !removed.ownerId) await files.clear();
      return removed && { id, ownerId: removed.ownerId && userId };
    });

  async function isThere(scope, userId) {
    const place = await places.placeOf(userOf(scope, userId));
    try {
      await places.rpc(place, 'report_state', { p_id: 'none' });
    } catch (error) {
      if (error?.code === 'PGRST202') return false;
      if (error?.kind === 'unavailable') throw places.toldOf(error, place.name);
      // Whatever it refuses, the function is there.
    }
    return true;
  }

  return {
    upsert,
    remove,
    isThere,
    versions: async (scope, userId) => (await libraryOf(scope, userId)).library.versions(),
    exists: (scope, id, userId) => read(scope, userId, library => library.exists(id)),
    list: (scope, userId, filters) => read(scope, userId, library => library.list(filters)),
    findings: (scope, userId, filters) => read(scope, userId, library => library.findings(filters)),
    facets: (scope, userId) => read(scope, userId, library => library.facets()),
    get: (scope, id, userId) => read(scope, userId, library => library.get(id)),
    artifact: (scope, id, format, userId) =>
      read(scope, userId, library => library.artifact(id, format)),
  };
}

module.exports = { createOrganizationLibrary };
