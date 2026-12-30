'use strict';

/**
 * The report library of an organization of the team library's Supabase project in the web app: the library
 * itself is ../organization-data/reports.cjs, the same as on the desktop, and this is its port, which asks
 * the project with the gateway's own login for the person of a verified session.
 *
 *   createOrganizationLibrary({ places, reportFiles, mayPublish, log }) -> library
 *     places        createOrganizationPlaces()'s (organization-place.cjs)
 *     reportFiles   createReportFiles()'s (../web-organizations/report-files.cjs)
 *     mayPublish    (user) -> Promise<boolean>, that of live-sessions.cjs. It never rejects
 *
 * library answers what the gateway's own does (../data/report-library-file.cjs), for a scope and the profile
 * of the person: versions, exists, list, findings, facets, get, artifact, upsert and remove. list and findings take
 * { signal } last: whoever has gone needs no turn any more. isThere(scope,
 * userId) says whether the project has this library at all (its migration 0015).
 *
 * - Who a person is, the gateway knows from their session: neither a page nor a worker names a GitHub number.
 *   "Yours" goes by that number, so it is the same in every app.
 * - The installation that a report comes from is the person's profile in that organization: one worker has it.
 * - mayPublish is asked before each request of a publish, and the project checks the person in every call.
 * - How many searches, publishes and other calls are asked at a time is up to the link (KINDS in
 *   ../web-organizations/project-link.cjs), where a call counts only while it is asked. Nothing here may hold
 *   something that all people share around a call: its person could make it wait.
 * - A read that fails is told in the words of the organizations (organizationFailure()). A publish fails as
 *   reports.cjs says: ../data/library-sync.cjs goes by that.
 */
const { HttpError } = require('../http.cjs');
const { createOrganizationReports } = require('../organization-data/reports.cjs');

/** What the person is told of an organization until the project has said its name. */
const UNNAMED = 'this organization';

function createOrganizationLibrary({
  places,
  reportFiles,
  mayPublish,
  log = message => console.error(message),
}) {
  const reports = createOrganizationReports({ log });

  /** The person of a profile in the organization of a scope, as a session has them. */
  const userOf = (scope, id) => ({
    id,
    company: { organizationId: scope.slice('org:'.length), name: UNNAMED },
  });

  /**
   * The library of a scope for the person of a profile, as reports.cjs answers it, and their place there. signal
   * ends what waits for its turn.
   */
  async function libraryOf(scope, userId, { signal } = {}) {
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
      call: (called, args, { sending, isHeld } = {}) => {
        const ask = () => places.rpc(place, called, args, { signal, isHeld });
        return sending ? checked(sending)(ask) : ask();
      },
      files: {
        ...files,
        put: (report, contents, sending) => files.put(report, contents, checked(sending)),
      },
    });
    return { library, place, files };
  }

  /**
   * work(library, place, files), or what a person may read of its failure. Too many calls of their own are not
   * logged, or one person could fill the log.
   */
  async function read(scope, userId, work, options) {
    let name = null;
    try {
      const { library, place, files } = await libraryOf(scope, userId, options);
      ({ name } = place);
      return await work(library, place, files);
    } catch (error) {
      const told = places.toldOf(error, name);
      if (!(error instanceof HttpError) && told.status !== 429)
        log(
          `Shared library: a library request failed (${error?.kind ?? error?.name} ${error?.code ?? ''}).`,
        );
      throw told;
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
    list: (scope, userId, filters, options) =>
      read(scope, userId, library => library.list(filters), options),
    findings: (scope, userId, filters, options) =>
      read(scope, userId, library => library.findings(filters), options),
    facets: (scope, userId) => read(scope, userId, library => library.facets()),
    get: (scope, id, userId) => read(scope, userId, library => library.get(id)),
    artifact: (scope, id, format, userId) =>
      read(scope, userId, library => library.artifact(id, format)),
  };
}

module.exports = { createOrganizationLibrary };
