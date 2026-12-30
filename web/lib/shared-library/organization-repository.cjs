'use strict';

/**
 * The desktop's way to the report library of one organization (migration 0004): the library itself is
 * organization-data/reports.cjs, and this is its port, which asks the project and its Storage with the
 * signed-in person's own session.
 *
 * The caller says who and where in every call. A context is frozen for the whole of one read or one
 * publishing pass:
 *
 *   { pin, org, githubId, userId, origin, mayPublish, name }
 *
 *   pin         session.pin(): the sign-in the call is for; a later sign-in never answers it
 *   org         the organization's id: p_org of every call and the first part of every object name
 *   githubId    the person's GitHub number, as text: who "yours" is
 *   userId      their Supabase user id (Storage knows an uploader by it; it is in no name here)
 *   origin      this installation: a row's local reference is kept only for the one that made it
 *   mayPublish  () => boolean: whether this very target may still publish. Only upsert asks it
 *   name        the organization's name, for the texts (optional)
 *
 * The repository never asks which organization is open, so a switch cannot redirect a call.
 *
 * Files are Storage objects <org>/<report id>/<version>/report.<md|pdf|docx>, each sent on its own.
 *
 * A refused upload gives no reason (Storage answers AccessDenied for every one), and a suspended
 * organization is refused there before a publish could say so. probe() asks: it calls
 * threatlint_publish_report with something that function never records. Its checks come in this order:
 * membership, role, suspension, the report's shape, the id's owner, "deleted", "unchanged", then the
 * files. The probe declares a Markdown file of 0 bytes, which no uploaded one is (upsert refuses an
 * empty Markdown file), so it ends at the files. Should such an object exist all the same, the probe's
 * one finding has no id, which the function refuses when it reads the findings, before it answers;
 * a refusal undoes the whole call. So no row and no event is ever left.
 *
 * onNotMember(context) is called for each call of a context that the project refuses with not_member
 * or not_accepted, and never waited for; the error is thrown all the same. It is not called for a quiet
 * call (reports.cjs), nor for sweep, which takes a pin and an organization the person may have left:
 * its answer proves no membership.
 */
const model = require('../data/library-model.cjs');
const { NOT_A_MEMBER } = require('../organization-data/refusals.cjs');
const { createOrganizationReports } = require('../organization-data/reports.cjs');
const { SupabaseError } = require('./client.cjs');
const { GITHUB_ID } = require('./github-sign-in.cjs');
const { ORG_ID } = require('./organization-state.cjs');
const {
  VERSION,
  UUID,
  UPLOAD_TYPES,
  objectOf,
  perReport,
  badPublishAnswer,
} = require('./repository-rows.cjs');

const PUBLISH = 'threatlint_publish_report';
const OBJECT =
  /^(org_[A-Za-z0-9]{1,128})\/[A-Za-z0-9][A-Za-z0-9_-]{0,127}\/[0-9a-f]{24}\/report\.(?:md|pdf|docx)$/;
const STALE_BATCH = 1000;
/** The refusals a probe answers with; it throws every other failure. */
const PROBE_REFUSALS = new Set([
  'not_member',
  'not_accepted',
  'forbidden',
  'suspended',
  'library_owner_conflict',
  'library_artifact_missing',
  'library_invalid_report',
]);

/** A file that Storage refuses again, and the probe finds no reason: a quota, as the project names them. */
const STORAGE_FULL = 'library_quota_exceeded:storage';

/** The object name of one file of a report version. */
function organizationObjectName(org, id, version, format) {
  return `${org}/${id}/${version}/report.${format}`;
}

const isRefusedUpload = error => error instanceof SupabaseError && error.kind === 'forbidden';

/** Sends a request as it is, when nothing has to be asked first. */
const atOnce = request => request();

/**
 * client is createSupabaseClient's and session createSharedSession's (only withTokenFor is used).
 * maxArtifactBytes bounds each file, sent or opened. onNotMember and the contexts are in the header.
 */
function createOrganizationRepository({
  client,
  session,
  maxArtifactBytes,
  onNotMember = () => {},
  log = message => console.error(message),
} = {}) {
  if (typeof client?.rpc !== 'function' || typeof client.upload !== 'function')
    throw new TypeError('The organization library needs a Supabase client');
  if (typeof session?.withTokenFor !== 'function')
    throw new TypeError('The organization library needs the person’s session');
  if (typeof onNotMember !== 'function') throw new TypeError('onNotMember is a function');

  const reports = createOrganizationReports({ maxArtifactBytes, log });

  function checkPlace(pin, org) {
    if (!pin) throw new TypeError('An organization library call needs the sign-in it is for');
    if (typeof org !== 'string' || !ORG_ID.test(org))
      throw new TypeError('An organization library call needs its organization');
  }

  function checkContext(context) {
    checkPlace(context?.pin, context?.org);
    const { pin, githubId, userId } = context;
    if (typeof githubId !== 'string' || !GITHUB_ID.test(githubId) || pin.githubId !== githubId)
      throw new TypeError('An organization library call needs the person who is signed in');
    if (userId !== undefined && pin.userId !== userId)
      throw new TypeError('An organization library call needs the person who is signed in');
  }

  function checkOrigin(context) {
    if (typeof context.origin !== 'string' || !UUID.test(context.origin))
      throw new TypeError('Publishing needs this installation’s id');
  }

  /** work(token) for the context's own sign-in; a refusal of the membership is told unless quiet. */
  async function asked(context, work, { quiet = false } = {}) {
    try {
      return await session.withTokenFor(context.pin, work);
    } catch (error) {
      if (!quiet && error instanceof SupabaseError && NOT_A_MEMBER.has(error.code))
        try {
          onNotMember(context);
        } catch (failure) {
          log(`Shared library: a lost access could not be told (${failure?.code || 'error'}).`);
        }
      throw error;
    }
  }

  /** Removes object names, best effort (logged); tries once more after a failure. */
  async function removeQuietly(pin, names, why) {
    if (!names.length) return;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        await session.withTokenFor(pin, token => client.removeObjects(names, { token }));
        return;
      } catch (error) {
        if (attempt === 1)
          log(
            `Shared library: ${names.length} file(s) of ${why} could not be removed yet (${error?.code || error?.kind || 'error'}); a later sweep removes them.`,
          );
      }
    }
  }

  /**
   * One probe: { said, error }. said is 'unchanged', 'deleted' or one of PROBE_REFUSALS (error is
   * then the refusal); any other failure is thrown.
   */
  async function askProbe(context, { id, version, createdAt }, sending) {
    let answer;
    try {
      answer = objectOf(
        await asked(context, token =>
          sending(() =>
            client.rpc(
              PUBLISH,
              {
                p_org: context.org,
                p_report: {
                  id,
                  version,
                  origin: context.origin,
                  formats: { md: true },
                  agent_id: 'threatlint-probe',
                  title: 'Threatlint probe',
                  created_at: createdAt,
                  artifacts: { md: { sha256: '0'.repeat(64), size: 0 } },
                },
                // One finding without an id: see the header. It is what makes a record impossible.
                p_findings: [{}],
              },
              { token },
            ),
          ),
        ),
      );
    } catch (error) {
      const refused =
        error instanceof SupabaseError && ['forbidden', 'refused'].includes(error.kind);
      if (refused && PROBE_REFUSALS.has(error.code)) return { said: error.code, error };
      throw error;
    }
    if (answer.status === 'unchanged' || answer.status === 'deleted')
      return { said: answer.status, error: null };
    throw badPublishAnswer();
  }

  /**
   * Asks the project why it refuses this report: 'not_member', 'not_accepted', 'forbidden', 'suspended',
   * 'library_owner_conflict', 'unchanged', 'deleted', 'library_artifact_missing' (none of these), or
   * 'library_invalid_report' (none of the first four; the id or time given is not a report's).
   * Records nothing. Throws what is no answer: 55P03, a network error, …
   */
  async function probe(context, { id, version, createdAt } = {}) {
    checkContext(context);
    checkOrigin(context);
    if (typeof id !== 'string' || !model.REPORT_ID.test(id) || !VERSION.test(String(version)))
      throw new TypeError('A probe needs a report id and version');
    if (!Number.isSafeInteger(createdAt) || createdAt < 0)
      throw new TypeError('A probe needs the time of a report');
    const sending = request =>
      request().catch(error => {
        throw perReport(error);
      });
    return (await askProbe(context, { id, version, createdAt }, sending)).said;
  }

  /**
   * Uploads one file. Refused without a reason, it asks the probe and answers 'unchanged' or
   * 'deleted' when the library says so, tries once more when the probe found nothing (it has waited
   * for a publish of this person that was in the way), and throws the reason otherwise. Answers null
   * once the file is stored.
   */
  async function store(context, report, format, bytes, sending) {
    const name = organizationObjectName(context.org, report.id, report.version, format);
    const contentType = UPLOAD_TYPES[format];
    const send = () =>
      asked(context, token => sending(() => client.upload(name, bytes, { token, contentType })));
    try {
      await send();
      return null;
    } catch (error) {
      if (!isRefusedUpload(error)) throw error;
    }
    const { said, error: reason } = await askProbe(context, report, sending);
    if (said === 'unchanged' || said === 'deleted') return said;
    if (said !== 'library_artifact_missing' && said !== 'library_invalid_report') throw reason;
    try {
      await send();
      return null;
    } catch (error) {
      if (!isRefusedUpload(error)) throw error;
      throw new SupabaseError('refused', STORAGE_FULL, 'The storage refused the files');
    }
  }

  /** The files of the reports, as reports.cjs asks for them. */
  function filesOf(context) {
    const { pin, org } = context;
    const clear = ({ id, version, formats, why }) =>
      removeQuietly(
        pin,
        formats.map(format => organizationObjectName(org, id, version, format)),
        why,
      );
    return {
      clear,
      async put(report, contents, sending) {
        const { id, version } = report;
        const formats = [];
        try {
          for (const [format, bytes] of Object.entries(contents)) {
            const status = await store(context, report, format, bytes, sending);
            if (status === 'deleted')
              await clear({ id, version, formats, why: `deleted report ${id}` });
            if (status) return status;
            formats.push(format);
          }
          return null;
        } catch (error) {
          await clear({ id, version, formats, why: `report ${id}` });
          throw error;
        }
      },
      async get(id, version, format) {
        const name = organizationObjectName(org, id, version, format);
        try {
          return await asked(context, token => client.download(name, { token }));
        } catch (error) {
          if (error instanceof SupabaseError && error.kind === 'not_found') return null;
          throw error;
        }
      },
    };
  }

  /** The library of a context, as reports.cjs answers it. */
  function reportsOf(context) {
    checkContext(context);
    return reports.of({
      org: context.org,
      name: context.name,
      reader: context.githubId,
      origin: context.origin,
      mayPublish: context.mayPublish,
      call: (name, args, { sending = atOnce, quiet } = {}) =>
        asked(context, token => sending(() => client.rpc(`threatlint_${name}`, args, { token })), {
          quiet,
        }),
      files: filesOf(context),
    });
  }
  const ask =
    name =>
    async (context, ...args) =>
      reportsOf(context)[name](...args);

  /** Publishes one report version, as reports.cjs says. */
  async function upsert(context, report, artifacts) {
    const library = reportsOf(context);
    checkOrigin(context);
    if (typeof context.mayPublish !== 'function')
      throw new TypeError('Publishing needs to know whether it may go on');
    return library.upsert(report, artifacts);
  }

  /**
   * Removes the files the person left under org that no published report uses (the project lists them
   * an hour after they were written). Answers { listed, removed }: how many the project listed, at
   * most 1000 a call, and how many of those names were asked to go. listed is 0 for an organization
   * where they have none, whoever they are.
   */
  async function sweep(pin, org) {
    checkPlace(pin, org);
    const args = { p_org: org, p_limit: STALE_BATCH };
    const answer = await session.withTokenFor(pin, token =>
      client.rpc('threatlint_stale_objects', args, { token }),
    );
    if (!Array.isArray(answer))
      throw new SupabaseError(
        'unavailable',
        'bad_answer',
        'The shared library answered a clean-up with something unexpected',
      );
    const names = answer.filter(name => typeof name === 'string' && OBJECT.exec(name)?.[1] === org);
    if (names.length)
      await session.withTokenFor(pin, token => client.removeObjects(names, { token }));
    return { listed: answer.length, removed: names.length };
  }

  return {
    kind: 'organization',
    upsert,
    probe,
    versions: ask('versions'),
    exists: ask('exists'),
    list: ask('list'),
    findings: ask('findings'),
    facets: ask('facets'),
    get: ask('get'),
    edition: ask('edition'),
    versionOf: ask('versionOf'),
    artifact: ask('artifact'),
    remove: ask('remove'),
    sweep,
  };
}

module.exports = { createOrganizationRepository, organizationObjectName };
