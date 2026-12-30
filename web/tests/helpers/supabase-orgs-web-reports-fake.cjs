'use strict';

/**
 * The reports of an organization in the web app, of a project with migration 0015, in memory: a part of
 * helpers/supabase-orgs-library-fake.cjs, whose reports and objects it uses. No test reaches a real project.
 *
 * It copies deploy/supabase/migrations/0015_threatlint_web_reports.sql: each function below names the SQL
 * function it follows and keeps the order of its checks, its codes, texts and answer keys. Change the two
 * together; helpers/organizations-conformance.cjs runs both. The gateway's functions that are twins of the
 * desktop's are those of the library, asked without a Supabase user.
 *
 * project.webReports = false makes it a project without 0015: its functions are PGRST202.
 */
const crypto = require('node:crypto');

/** The desktop function of 0015: its named arguments and types; '?' marks one with a default. */
const WEB_REPORT_FUNCTIONS = Object.freeze({
  threatlint_report_state: { p_org: 'text', p_id: 'text' },
});
const PERSON = Object.freeze({ p_actor: 'bigint', p_org: 'text' });
/** The gateway's. */
const WEB_REPORT_GATEWAY_FUNCTIONS = Object.freeze({
  threatlint_gw_publish_report: { ...PERSON, p_report: 'jsonb', p_findings: 'jsonb' },
  threatlint_gw_delete_report: { ...PERSON, p_id: 'text' },
  threatlint_gw_my_versions: PERSON,
  threatlint_gw_list_reports: { ...PERSON, p: 'jsonb?' },
  threatlint_gw_list_findings: { ...PERSON, p: 'jsonb?' },
  threatlint_gw_facets: PERSON,
  threatlint_gw_get_report: { ...PERSON, p_id: 'text' },
  threatlint_gw_report_state: { ...PERSON, p_id: 'text' },
  threatlint_gw_report_file_ticket: {
    ...{ ...PERSON, p_action: 'text', p_id: 'text?', p_version: 'text?', p_origin: 'text?' },
    p_sizes: 'jsonb?',
  },
});
/** That of the Edge Function threatlint-report-files-web, for service_role alone. */
const WEB_REPORT_SERVICE_FUNCTIONS = Object.freeze({
  threatlint_svc_report_files: { p_ticket: 'text' },
});

const MINUTE = 60_000_000;
const MAX_FILE_BYTES = 32 * 1024 ** 2;
const FORMATS = ['md', 'pdf', 'docx'];
const WRITERS = ['administrator', 'analyst'];
const ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const VERSION = /^[0-9a-f]{24}$/;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/** The operations of 0015; tools are the operations and helpers of the library fake. */
function organizationWebReports(project, tools) {
  const { deny, refuse, lockTimeout, memberRole, reportOf, isDeleted, currentOf, dayRoom } = tools;
  const { isPublishing, addToDay, publishReport, staleObjects, objects } = tools;
  const { liveIn, versionBytes, listedReport } = tools;
  /** report_file_tickets, by person and action. */
  const tickets = new Map();
  Object.assign(project, { webReports: true, reportFileTickets: tickets });

  /** op_report_state */
  function reportState({ actor }, { p_org: orgId, p_id: id }) {
    memberRole(actor, orgId);
    const row = reportOf(orgId, id);
    if (!row || isDeleted(row)) return null;
    const { version, title, has_pdf, has_docx, artifacts } = listedReport(row);
    return { id, version, title, has_pdf, has_docx, artifacts };
  }

  /** require_own_origin: held is the row of a version */
  function requireOwnOrigin(id, held, origin) {
    if (held.origin !== origin)
      refuse(
        'library_owner_conflict',
        `Report ${id} was published from another installation; it was not replaced`,
      );
  }
  /** op_publish_web_report. Its refusal undoes the publish, so it is asked first here, when that would go on. */
  function publishWebReport(context, args) {
    return publishReport(context, args, (id, held) =>
      requireOwnOrigin(id, held, args.p_report.origin),
    );
  }

  /** file_names */
  const fileNames = (orgId, id, version, formats) =>
    Object.fromEntries(
      formats.map(format => [format, `${orgId}/${id}/${version}/report.${format}`]),
    );

  /** file_upload_state */
  function uploadState(actor, { org_id: orgId, report_id: id, version, origin }) {
    if (!WRITERS.includes(memberRole(actor, orgId, { lock: true })))
      deny('forbidden', 'a viewer cannot publish to this organization');
    if (project.organizations.get(orgId).suspended_at !== null)
      refuse('suspended', 'this organization is suspended: nothing can be published to it');
    const row = reportOf(orgId, id);
    if (row) {
      if (row.owner_github_id !== actor)
        refuse(
          'library_owner_conflict',
          `Report ${id} belongs to another member of this organization; it was not replaced`,
        );
      if (isDeleted(row)) return 'deleted';
      if (row.version === version) return 'unchanged';
      requireOwnOrigin(id, currentOf(row), origin);
    }
    const names = Object.values(fileNames(orgId, id, version, FORMATS));
    if (names.some(name => (objects.get(name)?.owner ?? null) !== null))
      refuse(
        'library_owner_conflict',
        `The files of report ${id} were uploaded by a desktop app; they were not replaced`,
      );
    return null;
  }

  /** published_file_names */
  function publishedFileNames(actor, { org_id: orgId, report_id: id, version }) {
    memberRole(actor, orgId);
    const row = reportOf(orgId, id);
    if (!row || isDeleted(row) || row.version !== version)
      refuse('not_found', 'the library does not have this version of the report any more');
    return fileNames(
      orgId,
      id,
      version,
      currentOf(row).files.map(file => file.format),
    );
  }

  /** require_file_remover */
  function requireFileRemover(actor, { org_id: orgId }) {
    if (!WRITERS.includes(memberRole(actor, orgId, { lock: true })))
      deny(
        'forbidden',
        'only an administrator or an analyst of this organization can remove files',
      );
  }

  /** The bytes of p_sizes, checked. */
  function bytesOf(sizes) {
    if (typeof sizes !== 'object' || Array.isArray(sizes))
      refuse('invalid', 'the sizes are not an object');
    const isSize = value => Number.isInteger(value) && value >= 0 && value <= MAX_FILE_BYTES;
    if (
      !Object.hasOwn(sizes, 'md') ||
      !Object.keys(sizes).every(format => FORMATS.includes(format) && isSize(sizes[format]))
    )
      refuse(
        'invalid',
        'the sizes are the bytes of the Markdown, PDF and Word files, at most 32 MiB each',
      );
    return Object.values(sizes).reduce((sum, size) => sum + size, 0);
  }

  /** op_report_file_ticket */
  function ticketFor({ actor, now }, args) {
    const { p_org: orgId, p_action: action } = args;
    const { p_id: id = null, p_version: version = null } = args;
    const { p_origin: origin = null, p_sizes: sizes = null } = args;
    const given = (...values) => values.filter(value => value !== null).length;
    if (
      !['upload', 'download', 'remove'].includes(action) ||
      given(id, version) !== (action === 'remove' ? 0 : 2) ||
      given(origin, sizes) !== (action === 'upload' ? 2 : 0) ||
      (id !== null && !ID.test(id)) ||
      (version !== null && !VERSION.test(version)) ||
      (origin !== null && !UUID.test(origin))
    )
      refuse(
        'invalid',
        'a ticket is to upload a version of a report, to download one, or to remove files',
      );
    const row = {
      ...{ github_id: actor, action, org_id: orgId, report_id: id, version, origin },
      formats: sizes === null ? null : FORMATS.filter(format => Object.hasOwn(sizes, format)),
      bytes: action === 'upload' ? bytesOf(sizes) : null,
      ...{ ticket: crypto.randomBytes(32).toString('hex'), issued_at: now, used_at: null },
    };
    if (action === 'upload') {
      if (isPublishing(actor)) lockTimeout();
      const status = uploadState(actor, row);
      if (status) return { status };
      const room = dayRoom(actor, orgId);
      const over = quota =>
        refuse(`library_quota_exceeded:${quota}`, `Not uploaded: the ${quota} quota is used up.`);
      if (room.person < row.bytes) over('ownerDay');
      if (room.project < row.bytes) over('libraryDay');
      const quota = project.organizations.get(orgId).byte_quota;
      const kept = each => (each ? versionBytes(currentOf(each)) : 0);
      const others = liveIn(orgId).filter(each => each.id !== id);
      const total = others.reduce((sum, each) => sum + kept(each), row.bytes);
      const before = kept(reportOf(orgId, id));
      const extra = before && row.bytes - before <= 65_536 ? Math.floor(quota / 16) : 0;
      if (quota !== null && row.bytes > before && total > quota + extra) over('scopeBytes');
    } else if (action === 'download') publishedFileNames(actor, row);
    else requireFileRemover(actor, row);
    tickets.set(`${actor} ${action}`, row);
    return { ticket: row.ticket };
  }

  /** What a used ticket answers beside its action. */
  const USES = {
    upload(row) {
      if (uploadState(row.github_id, row))
        refuse(
          'conflict',
          'this report was published or deleted in the meantime; ask for a new ticket',
        );
      addToDay(row.github_id, row.bytes);
      return { files: fileNames(row.org_id, row.report_id, row.version, row.formats) };
    },
    download: row => ({ files: publishedFileNames(row.github_id, row) }),
    remove(row) {
      requireFileRemover(row.github_id, row);
      return { names: staleObjects({ account: {} }, { p_org: row.org_id }) };
    },
  };
  /** op_use_report_file_ticket. A refusal undoes the use. */
  function use({ now }, { p_ticket: ticket }) {
    const row = [...tickets.values()].find(
      each => each.ticket === ticket && each.used_at === null && each.issued_at > now - MINUTE,
    );
    if (!row) deny('forbidden', 'this ticket is not valid; ask for a new one');
    const answer = { action: row.action, ...USES[row.action](row) };
    row.used_at = now;
    return answer;
  }

  return {
    threatlint_report_state: reportState,
    threatlint_gw_publish_report: publishWebReport,
    threatlint_gw_report_file_ticket: ticketFor,
    threatlint_svc_report_files: use,
  };
}

module.exports = {
  organizationWebReports,
  ...{ WEB_REPORT_FUNCTIONS, WEB_REPORT_GATEWAY_FUNCTIONS, WEB_REPORT_SERVICE_FUNCTIONS },
};
