'use strict';

const {
  libraryScope,
  parseReportFilters,
  parseFindingFilters,
  reportIdOf,
  formatOf,
  FORMAT_NAMES,
} = require('../data/library-model.cjs');
const { HttpError } = require('../http.cjs');
const { organizationChanged, waitingNotice } = require('../organization-data/refusals.cjs');
const { PERMISSIONS } = require('../permissions.cjs');
const { isNamed } = require('../shared-library/organizations.cjs');
const { createHeldAnswers } = require('./held-answers.cjs');

const UNAVAILABLE =
  'The report library is unavailable right now. Try again shortly; if it keeps failing, ask the administrator to check the library database.';

/**
 * Why a report that is there is not opened: its file (organization-data/reports.cjs), or too much that is on its way
 * already or no room for it (held-answers.cjs).
 */
const NOT_OPENED = new Set([
  'library_file_changed',
  'library_file_too_large',
  'library_busy',
  'disk_full',
]);

/** How many reports and files are made at a time, for organizations and for personal libraries. */
const REPORTS_AT_ONCE = 2;
const FILES_AT_ONCE = 4;
/** The most that the Markdown of an opened report may take as JSON, where a control character takes six bytes. */
const MOST_AS_JSON = 64 * 1024 * 1024;

const missing = (res, error) => res.status(404).json({ error });

/** Aborted when the connection of an answer has ended: a page drops a search when somebody types on. */
function readerOf(res) {
  const gone = new AbortController();
  res.once('close', () => gone.abort());
  return gone.signal;
}

/** Refuses a report whose Markdown is far larger as JSON than as a file. */
function requireReadable({ markdown }) {
  if (markdown.length * 6 <= MOST_AS_JSON) return;
  let size = markdown.length;
  for (let at = 0; at < markdown.length; at += 1) {
    const code = markdown.charCodeAt(at);
    if (code < 0x20) size += code >= 0x08 && code <= 0x0d && code !== 0x0b ? 1 : 5;
    else if (code === 0x22 || code === 0x5c) size += 1;
  }
  if (size > MOST_AS_JSON)
    throw Object.assign(
      new HttpError('This report is too large to be shown. Download its Markdown file.', 502),
      { code: 'library_file_too_large' },
    );
}

/**
 * Answers an error: a 4xx, or a reason of NOT_OPENED, with its own message and code, anything else as
 * library_unavailable.
 */
function failure(res, error, log) {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  // Those of the file that was to be sent.
  for (const name of ['Content-Type', 'Content-Disposition']) res.removeHeader(name);
  const status = Number.isInteger(error?.status) ? error.status : 0;
  const isNotOpened = error instanceof HttpError && NOT_OPENED.has(error.code);
  if ((status >= 400 && status < 500) || isNotOpened) {
    res.status(status).json({
      error: error.message,
      ...(typeof error.code === 'string' ? { code: error.code } : {}),
    });
    return;
  }
  log(`Report library: a request failed: ${error?.message || error}`);
  res.status(503).json({ error: UNAVAILABLE, code: 'library_unavailable' });
}

/**
 * The shared report library's browser routes, served by the gateway for every signed-in member:
 *
 *   GET    /api/library/reports            LibraryReport list (filters q, source, agent, mine; paged),
 *                                           plus unpublished: the viewer's own reports the library
 *                                           refused or could not copy ([{ id, title, reason }], <= 20),
 *                                           and a notice while more of theirs wait, as they may not
 *                                           publish now (organizationsInSupabase)
 *   GET    /api/library/findings           LibraryFinding list (q, severity, disposition, source, report, mine)
 *   GET    /api/library/facets             counts for the filters
 *   GET    /api/library/reports/:id        the reader payload (markdown, findings with bodies)
 *   GET    /api/library/reports/:id/:format   md, pdf or docx download
 *   DELETE /api/library/reports/:id        the owner, or a member who can manage findings
 *   *      /api/library/*                  404: the worker's own local library is never reached
 *
 * Registered after the gateway's session and role gate (GET needs read, DELETE review) and before the
 * worker proxy. Scope and owner come only from req.threatlintSession.user. No body is parsed. A list
 * answer first syncs the member's running worker (bounded; never starts one). A request that names a
 * report the library does not hold yet (findings?report=<id>, the reader) syncs it urgently: a report
 * that was just saved, for example by a scan import, is published before the answer when it can be.
 * A delete lets members over a quota of that library publish again. Where the organizations are those of the
 * team library's project (organizationsInSupabase), it names the one that its page shows, or none
 * (?organization=<id|none>), as on the desktop: 409 organization_changed when another one is open.
 * A reader payload and a download are a whole file, so they are made in places and sent from the disk
 * (held-answers.cjs; its files are in answersDirectory), a few at a time for a person (personOf(user): the same in
 * all of their profiles). Libraries of organizations have places of their own: they may be in a project that does
 * not answer, and personal reports go on then.
 */
function registerLibraryRoutes(
  app,
  {
    library,
    sync,
    access,
    personOf,
    answersDirectory,
    organizationsInSupabase = false,
    log = message => console.error(message),
  },
) {
  const route = work => (req, res) => {
    Promise.resolve()
      .then(() => work(req, res))
      .catch(error => failure(res, error, log));
  };
  const viewer = req => {
    const user = req.threatlintSession.user;
    return { user, scope: libraryScope(user) };
  };
  const answers = createHeldAnswers({ directory: answersDirectory, log });
  /**
   * hold(req, res, make) of held-answers.cjs, with atOnce places for organizations and as many for personal libraries.
   * What waits for somebody's own worker, or for other calls of theirs, stays out of make: a slow one would hold a
   * place that all people share.
   */
  const placesFor = atOnce => {
    const [organizations, personal] = [answers.places(atOnce), answers.places(atOnce)];
    return (req, res, make) => {
      const { user, scope } = viewer(req);
      const hold = scope.startsWith('org:') ? organizations : personal;
      return hold(personOf(user), res, make);
    };
  };
  const holdReport = placesFor(REPORTS_AT_ONCE);
  const holdFile = placesFor(FILES_AT_ONCE);
  /** Syncs the member's worker first, urgently when reportId names a report the library lacks. */
  const refreshFor = async (user, scope, reportId = '') => {
    const urgent = Boolean(reportId) && !(await library.exists(scope, reportId, user.id));
    await sync.refresh(user, { urgent });
  };
  const unpublished = user =>
    typeof sync.unpublished === 'function' ? sync.unpublished(user) : [];
  /** Why a person may not publish to the open organization now, as waitingNotice() has it, or null. */
  function reasonToWait(user) {
    if (!organizationsInSupabase || !user.company) return null;
    const { role, suspended } = access.permissionsFor(user);
    if (suspended) return 'suspended';
    return role === 'viewer' ? 'viewer' : null;
  }
  async function noticeFor(user, reason) {
    const count = reason && (await sync.waiting(user));
    const notice = waitingNotice(user.company?.name, { count, reason });
    return notice ? { notice } : {};
  }

  app.get(
    '/api/library/reports',
    route(async (req, res) => {
      const filters = parseReportFilters(req.query);
      const { user, scope } = viewer(req);
      const signal = readerOf(res);
      // Asked first: what is known of the person's role is good for seconds, and a search may take longer.
      const reason = reasonToWait(user);
      await sync.refresh(user);
      res.json({
        ...(await library.list(scope, user.id, filters, { signal })),
        unpublished: unpublished(user),
        ...(await noticeFor(user, reason)),
      });
    }),
  );
  app.get(
    '/api/library/findings',
    route(async (req, res) => {
      const filters = parseFindingFilters(req.query);
      const { user, scope } = viewer(req);
      const signal = readerOf(res);
      await refreshFor(user, scope, filters.report);
      res.json(await library.findings(scope, user.id, filters, { signal }));
    }),
  );
  app.get(
    '/api/library/facets',
    route(async (req, res) => {
      const { user, scope } = viewer(req);
      await sync.refresh(user);
      res.json(await library.facets(scope, user.id));
    }),
  );
  app.get(
    '/api/library/reports/:id',
    route(async (req, res) => {
      const id = reportIdOf(req.params.id);
      const { user, scope } = viewer(req);
      /** Sends the report, or answers true when the library has none. */
      const isMissing = async () => {
        let isGone = false;
        await holdReport(req, res, async () => {
          const report = await library.get(scope, id, user.id);
          isGone = !report;
          if (isGone) return null;
          requireReadable(report);
          res.type('json');
          return Buffer.from(JSON.stringify(report));
        });
        return isGone;
      };
      if (!(await isMissing())) return;
      // Perhaps just saved in the member's own worker and not synced yet.
      await sync.refresh(user, { urgent: true });
      if (await isMissing()) missing(res, 'Report not found in the library');
    }),
  );
  app.get(
    '/api/library/reports/:id/:format',
    route(async (req, res) => {
      const id = reportIdOf(req.params.id);
      const format = formatOf(req.params.format);
      const { user, scope } = viewer(req);
      let isMissing = false;
      await holdFile(req, res, async () => {
        const file = await library.artifact(scope, id, format, user.id);
        isMissing = !file;
        if (isMissing) return null;
        // The type is the gateway's own for the format, never a worker's; nosniff is set for every reply.
        res.attachment(file.filename);
        res.type(file.contentType);
        return file.content;
      });
      if (!isMissing) return;
      const isThere = await library.exists(scope, id, user.id);
      missing(
        res,
        isThere
          ? `This report has no ${FORMAT_NAMES[format]} version`
          : 'Report not found in the library',
      );
    }),
  );
  app.delete(
    '/api/library/reports/:id',
    route(async (req, res) => {
      const id = reportIdOf(req.params.id);
      const { user, scope } = viewer(req);
      const open = user.company?.organizationId ?? null;
      if (organizationsInSupabase && !isNamed(req.query.organization, open))
        throw organizationChanged('Nothing was deleted.');
      // What the role may do: removing goes on in a suspended organization.
      const { role } = access.permissionsFor(user);
      const removed = await library.remove(scope, id, {
        id: user.id,
        manageFindings: PERMISSIONS[role].manageFindings,
      });
      if (!removed) return res.status(404).json({ error: 'Report not found in the library' });
      // The owner's own worker copy goes too (best effort, only when that worker is running).
      if (removed.ownerId === user.id) sync.deleteLocal(user, id);
      sync.released?.(scope);
      res.json({ ok: true });
    }),
  );
  app.use('/api/library', (_req, res) =>
    res.status(404).json({ error: 'Unknown report library request' }),
  );
}

module.exports = { registerLibraryRoutes };
