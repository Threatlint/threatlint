'use strict';

/**
 * The report library of an organization: what may be published and in which order, what a refusal
 * means, and what a list, a report and a file answer. An app gives it a way to ask the project and to
 * reach the files, for one person in one organization. The desktop's is
 * shared-library/organization-repository.cjs; the web app has none yet.
 *
 *   createOrganizationReports({ maxArtifactBytes, log }) -> { of(place) }
 *
 *   maxArtifactBytes bounds each file, published or opened.
 *
 *   place = { org, name, reader, origin, mayPublish, call, files }
 *     org         the organization's id
 *     name        what it is called, for the texts (optional)
 *     reader      the person's GitHub number, as text: who "yours" is
 *     origin      this installation: a row's local reference is kept only for the one that made it
 *     mayPublish  () => boolean: whether this very place may still be published to. Only upsert asks it.
 *                 It answers at once: a promise counts as no
 *     call(name, args, { sending, quiet })   a function of the project as that person, named without
 *                 its prefix ('list_reports')
 *       sending(request)   runs request() and answers what it does: called each time the request is
 *                 ready to go out. When it throws instead, nothing is sent and the call ends with that.
 *                 Only after a refusal that proves nothing was recorded (the desktop: 'unauthorized')
 *                 may a call go out again: the files of a publish are kept or removed by its last try
 *       quiet     a refusal of this call proves nothing about the person's membership
 *     files       the files of the reports, each version's apart:
 *       put({ id, version, createdAt }, contents, sending)   stores all files of a version
 *                 ({ md, pdf, docx }, a Buffer each) and answers null, or 'unchanged' or 'deleted' when
 *                 the library says that instead. When it fails or answers 'deleted', what it stored is
 *                 removed. Every request of it goes out through sending
 *       get(id, version, format)   the bytes, or null when there is no such file (any more)
 *       clear({ id, version, formats, why })   removes these files. It never throws: what is left goes
 *                 with a later clean-up
 *
 *   of(place) -> { upsert, versions, exists, list, findings, facets, get, edition, versionOf, artifact,
 *                  remove }: list, findings, facets, get and artifact are the answers of /api/library/*
 *
 * A failure of the project or its files is a SupabaseError in every port
 * (shared-library/client.cjs says of which kind).
 *
 * A publish stores the files, then publish_report records the version with each file's sha256 and
 * size, both taken from the bytes that were stored. mayPublish is asked before each request of the two,
 * when it is ready to go out. When it says no, what was stored is removed and the error is
 * worker_aborted: library-sync.cjs ends the pass and holds nothing against the report.
 *
 * What upsert throws:
 *
 *   rejected (LibraryRejection)   this version is refused: another person's id, an invalid report, a
 *                 file the storage does not take, and the quotas (library_quota_exceeded with .quota,
 *                 tried again later; quota 'storage' is a refused upload with no other reason)
 *   perReport     this report's own failure, tried again later: a file missing at the publish, a
 *                 timeout or 5xx of its own calls, 57014
 *   worker_aborted   publishing stopped, see above
 *   anything else ends the pass, with the project's code: not_member, not_accepted, forbidden (a
 *                 viewer now), suspended, 55P03 (busy), network, …
 *
 * No text of the project reaches the page: every sentence here is the Workbench's own.
 */
const crypto = require('node:crypto');
const { HttpError } = require('../http.cjs');
const model = require('../data/library-model.cjs');
const { agentIdsMatching } = require('../agents.cjs');
const { SupabaseError } = require('../shared-library/client.cjs');
const { GITHUB_ID } = require('../shared-library/github-sign-in.cjs');
const {
  VERSION,
  objectOf,
  perReport,
  definite,
  badPublishAnswer,
  reportArgument,
  recordFrom,
  findingRecord,
  findingFrom,
  foundCountOf,
  pageOf,
  facetsFrom,
} = require('../shared-library/repository-rows.cjs');

const DEFAULT_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024;
const QUOTA_CODE = 'library_quota_exceeded';
const SHA256 = /^[0-9a-f]{64}$/;

const sha256Of = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

/** The owner of a row: their GitHub number as text, or 'unknown'. */
function ownerIdOf(row) {
  const id = row.owner_github_id;
  if (typeof id !== 'string' && !Number.isSafeInteger(id)) return 'unknown';
  return GITHUB_ID.test(String(id)) ? String(id) : 'unknown';
}

/** The organization in a sentence: "Acme", or "this organization" when its name is not known. */
const nameOf = place => model.line(place.name, 80) || 'this organization';

/** Only the library's owner can free the reports that went with an organization its creator deleted. */
const OWN_REMEDY =
  'Delete reports you no longer need. Those of organizations you created and deleted keep counting.';
const QUOTA_TEXTS = Object.freeze({
  ownerReports: () =>
    `you already keep the most reports one person may have in all organizations together. ${OWN_REMEDY}`,
  ownerBytes: () =>
    `it would take your reports past the space one person may use in all organizations together. ${OWN_REMEDY}`,
  ownerFindings: () =>
    `it would take your reports past the most findings one person may keep in all organizations together. ${OWN_REMEDY}`,
  scopeReports: name =>
    `the library of ${name} already holds the most reports it may keep. Delete reports that are no longer needed.`,
  scopeBytes: name =>
    `it would take the library of ${name} past the space it may use. Delete reports that are no longer needed.`,
  scopeFindings: name =>
    `it would take the library of ${name} past the most findings it may keep. Delete reports that are no longer needed.`,
  ownerRows: () =>
    'the library already keeps too many versions of reports for you. Ask the library owner. Threatlint tries again later.',
  scopeRows: name =>
    `the library already keeps too many versions of reports for ${name}. Ask the library owner. Threatlint tries again later.`,
  storage: name =>
    `${name}'s storage refused its files. Its space, or yours, is probably used up. Delete reports that are no longer needed; Threatlint tries again later.`,
});

function quotaRejection(place, quota) {
  const text = Object.hasOwn(QUOTA_TEXTS, quota)
    ? QUOTA_TEXTS[quota](nameOf(place))
    : `it would take the library of ${nameOf(place)}, or your reports, past a limit. Threatlint tries again later.`;
  return Object.assign(new model.LibraryRejection(`Not published: ${text}`, QUOTA_CODE), { quota });
}

const conflictRejection = place =>
  new model.LibraryRejection(
    `Not published: someone else in ${nameOf(place)} already published a report with this id.`,
    'library_owner_conflict',
  );

/** Publishing to the place has to stop: the pass ends (library-sync.cjs). */
const stopped = () =>
  Object.assign(new Error('Publishing to this organization was stopped'), {
    status: 503,
    code: 'worker_aborted',
  });

/**
 * The error of a failed put or publish call as upsert throws it (see the header). A refusal that is
 * about the person or the organization stays what it is, and so ends the pass.
 */
function publishFailure(place, error) {
  if (!(error instanceof SupabaseError)) return error;
  // Signed out, or someone else signed in: this place is gone, like any other that stopped.
  if (error.code === 'signed_out') return stopped();
  if (error.kind !== 'refused') return error;
  const name = nameOf(place);
  const [code, quota = ''] = String(error.code || '').split(':');
  if (code === 'suspended') return error;
  if (code === 'library_artifact_missing')
    return Object.assign(
      new SupabaseError(
        'refused',
        code,
        `A file of the report was not in the storage of ${name} when it was published`,
        { status: error.status, detail: error.detail },
      ),
      { perReport: true },
    );
  if (code === QUOTA_CODE) return quotaRejection(place, quota);
  if (code === 'library_owner_conflict') return conflictRejection(place);
  if (code === 'library_invalid_report')
    return new model.LibraryRejection(
      `Not published: the library of ${name} does not accept this version of the report. A report that was changed back to an earlier version must have the same files as then. It is published again with its next change.`,
      code,
    );
  if (code === 'EntityTooLarge')
    return new model.LibraryRejection(
      `Not published: a file of the report is larger than the library of ${name} accepts. The report stays on this computer.`,
      'library_artifact_too_large',
    );
  if (code === 'InvalidMimeType' || code === 'InvalidKey')
    return new model.LibraryRejection(
      `Not published: the storage of ${name} refused a file of the report (${code}).`,
      'library_artifact_refused',
    );
  if (/^2[23][0-9A-Z]{3}$/.test(code)) return model.dataRejection({ code });
  return new model.LibraryRejection(
    `Not published: the library of ${name} refused the report (${model.line(code, 60) || 'refused'}).`,
    'library_report_invalid',
  );
}

const coded = (message, status, code) => Object.assign(new HttpError(message, status), { code });

/** Runs a request of a publish while place may be published to, and marks the report's own failures. */
const whilePublishing = place => request => {
  let allowed = false;
  try {
    allowed = place.mayPublish() === true;
  } catch {
    // A place that cannot say so may not be published to.
  }
  if (!allowed) throw stopped();
  return request().catch(error => {
    throw perReport(error);
  });
};

function createOrganizationReports({
  maxArtifactBytes = DEFAULT_MAX_ARTIFACT_BYTES,
  log = message => console.error(message),
} = {}) {
  function of(place) {
    const { org, reader, files } = place;
    const call = (name, args, options) => place.call(name, { p_org: org, ...args }, options);
    /** Who asks, as recordFrom reads it. */
    const viewer = {
      id: reader,
      origin: typeof place.origin === 'string' ? place.origin.toLowerCase() : '',
    };

    // ── Publishing ───────────────────────────────────────────────────────────

    /** The answer of publish_report for a version whose files are stored; removes them when it is refused. */
    async function recordVersion(published, contents, sending) {
      const { id, version } = published;
      const formats = Object.keys(contents);
      const report = {
        ...reportArgument(published, contents, place.origin),
        agents: agentIdsMatching(published.agentId),
        artifacts: Object.fromEntries(
          formats.map(format => [
            format,
            { sha256: sha256Of(contents[format]), size: contents[format].length },
          ]),
        ),
      };
      let sent = false;
      try {
        return objectOf(
          await call(
            'publish_report',
            { p_report: report, p_findings: published.findings },
            {
              sending(request) {
                sent = false;
                return sending(() => {
                  sent = true;
                  return request();
                });
              },
            },
          ),
        );
      } catch (error) {
        if (error?.code === 'library_invalid_report')
          log(
            `Shared library: report ${id} was refused as invalid: ${model.line(error.message, 200)}`,
          );
        // Before it was sent, or after a definite refusal, nothing was recorded: the files go. After
        // an unclear failure they may be the published version's, so a later clean-up decides.
        if (!sent || definite(error))
          await files.clear({ id, version, formats, why: `report ${id}` });
        throw error;
      }
    }

    /**
     * Publishes one report version: { status: 'published' | 'unchanged' | 'deleted', id }. Throws as
     * the header says.
     */
    async function upsert(report, artifacts) {
      const published = model.normalizePublishedReport(report);
      const contents = model.normalizeArtifacts(artifacts, maxArtifactBytes);
      if (!VERSION.test(published.version))
        throw new model.LibraryRejection(
          'Not published: the report version is not one the shared library accepts',
          'library_report_invalid',
        );
      if (!contents.md.length)
        throw new model.LibraryRejection('Not published: the Markdown file of the report is empty');
      const { id, version, createdAt } = published;
      const sending = whilePublishing(place);
      let answer;
      try {
        const held = await files.put({ id, version, createdAt }, contents, sending);
        if (held === 'unchanged' || held === 'deleted') return { status: held, id };
        if (held !== null) throw badPublishAnswer();
        answer = await recordVersion(published, contents, sending);
      } catch (error) {
        throw publishFailure(place, error);
      }
      const { status, previous_version: previous } = answer;
      if (!['published', 'unchanged', 'deleted'].includes(status)) throw badPublishAnswer();
      if (status === 'deleted')
        await files.clear({
          ...{ id, version, formats: Object.keys(contents) },
          why: `deleted report ${id}`,
        });
      if (
        status === 'published' &&
        typeof previous === 'string' &&
        VERSION.test(previous) &&
        previous !== version
      )
        await files.clear({
          ...{ id, version: previous, formats: model.FORMATS },
          why: `the replaced version of report ${id}`,
        });
      return { status, id };
    }

    /** Map<report id, version | 'deleted'> of the person's own reports there. */
    async function versions(options) {
      const held = new Map();
      const answer = await call('my_versions', {}, options);
      for (const [id, version] of Object.entries(objectOf(answer)))
        if (model.REPORT_ID.test(id) && typeof version === 'string') held.set(id, version);
      return held;
    }

    // ── Reading ──────────────────────────────────────────────────────────────

    /** The live report id as the library holds it now, { row, findings }, or null. */
    async function current(id) {
      if (!model.REPORT_ID.test(String(id))) return null;
      const answer = objectOf(await call('get_report', { p_id: id }));
      const row = objectOf(answer.report);
      if (row.id !== id) return null;
      return { row, findings: Array.isArray(answer.findings) ? answer.findings : [] };
    }

    /** Whether the library holds live report id. It reads the whole report: prefer get(). */
    async function exists(id) {
      return (await current(id)) !== null;
    }

    /** { reports: LibraryReport[], total, offset, limit }: the PG library's list answer. */
    async function list(filters) {
      const { items, total } = pageOf(
        await call('list_reports', {
          p: {
            q: filters.q,
            source: filters.source,
            agent: filters.agent,
            // Every stored id of the agent, so rows published under a retired id are listed too.
            ...(filters.agent && { agents: agentIdsMatching(filters.agent) }),
            mine: filters.mine,
            limit: filters.limit,
            offset: filters.offset,
          },
        }),
      );
      return {
        reports: items
          .map(row => recordFrom(row, viewer, ownerIdOf))
          .filter(Boolean)
          .map(record => model.reportDto(record, reader)),
        total,
        offset: filters.offset,
        limit: filters.limit,
      };
    }

    /** { findings: LibraryFinding[], total, offset, limit }: the PG library's answer, with positions. */
    async function findings(filters) {
      const { items, total } = pageOf(
        await call('list_findings', {
          p: {
            q: filters.q,
            severity: filters.severity,
            disposition: filters.disposition,
            source: filters.source,
            report: filters.report,
            mine: filters.mine,
            limit: filters.limit,
            offset: filters.offset,
          },
        }),
      );
      const answers = [];
      for (const row of items) {
        const record = findingRecord(row, viewer, ownerIdOf);
        const finding = record && findingFrom(row);
        // Its position is what a decision about it names (organization-decisions.cjs).
        if (finding)
          answers.push({
            ...model.findingDto(finding, record, reader, foundCountOf(row)),
            position: finding.position,
          });
      }
      return { findings: answers, total, offset: filters.offset, limit: filters.limit };
    }

    /** The facets answer, folded from the project's grouped counts. */
    async function facets() {
      return facetsFrom(await call('facets'));
    }

    /**
     * The bytes of one file of a report row, checked against the size and sha256 it was published
     * with; null when it is not there (any more). A file that differs is never answered.
     */
    async function file(row, format) {
      const differs = () =>
        coded(
          `The file in ${nameOf(place)}'s library does not match what was published. It was not opened.`,
          502,
          'library_file_changed',
        );
      const { sha256, size } = objectOf(objectOf(row.artifacts)[format]);
      if (!VERSION.test(String(row.version)) || !SHA256.test(String(sha256))) throw differs();
      if (!Number.isSafeInteger(size) || size < 0) throw differs();
      if (size > maxArtifactBytes)
        throw coded(
          `The file in the library of ${nameOf(place)} is larger than Threatlint opens (${model.sizeText(maxArtifactBytes)}).`,
          502,
          'library_file_too_large',
        );
      const bytes = await files.get(row.id, row.version, format);
      if (!bytes) return null;
      if (bytes.length !== size || sha256Of(bytes) !== sha256) {
        log(`Shared library: the ${format} file of report ${row.id} is not the one published.`);
        throw differs();
      }
      return bytes;
    }

    /**
     * Live report id with one of its files: { row, findings, bytes }, or null without the report (or
     * without a file of that format). A report replaced while its file was downloaded has other
     * files, so it is read once more; bytes is null when the file is missing again.
     */
    async function withFile(id, format) {
      for (let attempt = 0; ; attempt++) {
        const found = await current(id);
        if (!found) return null;
        if (format !== 'md' && found.row[`has_${format}`] !== true) return null;
        const bytes = await file(found.row, format);
        if (bytes || attempt === 1) return { ...found, bytes };
      }
    }

    /**
     * { version, report } of report id: the reader payload (with its Markdown, '' when the
     * file is missing) and the version it is of; or null.
     */
    async function edition(id) {
      const found = await withFile(id, 'md');
      const record = found && recordFrom(found.row, viewer, ownerIdOf);
      if (!record) return null;
      const shaped = found.findings
        .slice(0, model.LIMITS.findings)
        .map(findingFrom)
        .filter(Boolean)
        .sort((a, b) => a.position - b.position);
      if (!found.bytes) log(`Shared library: the Markdown file of report ${id} is missing.`);
      const markdown = found.bytes ? found.bytes.toString('utf8') : '';
      return {
        version: found.row.version,
        report: model.readerDto(record, shaped, markdown, reader),
      };
    }
    const get = async id => (await edition(id))?.report ?? null;

    /** The version of live report id, or null. */
    async function versionOf(id) {
      return (await current(id))?.row.version ?? null;
    }

    /** { content, contentType, filename } of a download, or null when the report has no such file. */
    async function artifact(id, format) {
      if (!model.FORMATS.includes(format)) return null;
      const found = await withFile(id, format);
      if (!found) return null;
      if (!found.bytes)
        throw coded(
          `The report file is no longer available in the library of ${nameOf(place)}`,
          404,
          'library_file_missing',
        );
      return {
        content: found.bytes,
        contentType: model.CONTENT_TYPES[format],
        filename: model.downloadName(model.line(found.row.title, model.LIMITS.text), id, format),
      };
    }

    // ── Deleting ─────────────────────────────────────────────────────────────

    /**
     * Tombstones report id. null when the library holds no such live report; 403
     * library_delete_forbidden when the person's role does not allow it. Answers { id, ownerId }:
     * ownerId is the person's own number for their report, and null for someone else's or when the
     * project could not say. Only the files of their own report are removed here; those of others wait
     * for a clean-up of whoever stored them.
     */
    async function remove(id) {
      if (!model.REPORT_ID.test(String(id))) return null;
      let removed;
      try {
        removed = objectOf(await call('delete_report', { p_id: id }));
      } catch (error) {
        if (error instanceof SupabaseError && error.code === 'forbidden')
          throw coded(
            `Only an administrator or an analyst of ${nameOf(place)} can delete a report.`,
            403,
            'library_delete_forbidden',
          );
        throw error;
      }
      if (removed.id !== id) return null;
      let mine = false;
      try {
        mine = (await versions({ quiet: true })).has(id);
      } catch (error) {
        log(
          `Shared library: the files of deleted report ${id} are left to a later sweep (${error?.code || 'error'}).`,
        );
      }
      const version = String(removed.version || '');
      if (mine && VERSION.test(version))
        await files.clear({ id, version, formats: model.FORMATS, why: `deleted report ${id}` });
      return { id, ownerId: mine ? reader : null };
    }

    return {
      upsert,
      versions: () => versions(),
      exists,
      list,
      findings,
      facets,
      get,
      edition,
      versionOf,
      artifact,
      remove,
    };
  }

  return { of };
}

module.exports = { createOrganizationReports };
