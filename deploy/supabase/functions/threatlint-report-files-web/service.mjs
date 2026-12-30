/**
 * The files of an organization's reports for the web app (deploy/supabase/organizations-contract.md): the
 * web gateway keeps no key of the project, so it gets an address for each file here and sends or fetches the
 * bytes itself.
 *
 *   createReportFilesService({ projectUrl, secretKeys, serviceRoleKey, fetchImpl }) -> handle(request)
 *     secretKeys, serviceRoleKey   the project's secret key (../threatlint-github/service-headers.mjs)
 *
 * POST, JSON in and out:
 *
 *   { ticket }
 *       -> { files: { md, pdf, docx } } for a ticket to upload or to download: the signed address of each
 *       file of the version, as far as it has one. An upload may replace a file, and Storage takes it for two
 *       hours. A download is good for 60 seconds, and a file that is not in Storage has no address
 *       -> { removed } for a ticket to remove files: how many went, of at most 1000
 *
 * The ticket is one that threatlint_gw_report_file_ticket gave the web gateway: for one person, one action
 * and one organization, good once and for 60 seconds. What it is for and which files it reaches is what the
 * database answers for it (threatlint_svc_report_files). Nothing else of the request is read, so no caller
 * names a file.
 *
 * An address opens its file for whoever has it, so no error and no log line holds one, nor a ticket or a key.
 */
import {
  Refusal,
  answering,
  askDatabase,
  readBody,
  refuse,
} from '../threatlint-credentials/service.mjs';
import { serviceHeaders } from '../threatlint-github/service-headers.mjs';

const BUCKET = 'threatlint-reports';
const TICKET = /^[0-9a-f]{64}$/;
const DOWNLOAD_SECONDS = 60;
const ANSWER_MS = 20_000;

export function createReportFilesService({
  projectUrl,
  secretKeys = '',
  serviceRoleKey = '',
  fetchImpl = globalThis.fetch,
}) {
  function requireHeaders() {
    try {
      return serviceHeaders(secretKeys, serviceRoleKey);
    } catch {
      throw refuse('not_configured', 'the report files service has no key of the project', 503);
    }
  }

  /** What Storage answers with 200. A name needs no encoding: the database answers plain ones only. */
  async function askStorage(headers, method, path, body = {}) {
    let status = 'no answer';
    try {
      const response = await fetchImpl(`${projectUrl}/storage/v1/object/${path}`, {
        method,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...headers },
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(ANSWER_MS),
      });
      status = response.status;
      if (response.ok) return await response.json();
    } catch {
      // Said below.
    }
    throw refuse('unavailable', `the storage of the project failed (${status})`, 503);
  }

  /** The whole address of a signed one, which has to be of this file in this project. */
  function addressOf(signed, path) {
    const address = `${projectUrl}/storage/v1/object/${path}?token=`;
    const whole = `${projectUrl}/storage/v1${signed}`;
    if (!whole.startsWith(address) || new URL(whole).href !== whole)
      throw refuse('unavailable', 'the storage of the project answered another file', 503);
    return whole;
  }

  async function uploads(headers, files) {
    const signed = await Promise.all(
      Object.entries(files).map(async ([format, name]) => {
        const path = `upload/sign/${BUCKET}/${name}`;
        const { url } = await askStorage({ ...headers, 'x-upsert': 'true' }, 'POST', path);
        return [format, addressOf(url, path)];
      }),
    );
    return { files: Object.fromEntries(signed) };
  }

  async function downloads(headers, files) {
    const rows = await askStorage(headers, 'POST', `sign/${BUCKET}`, {
      expiresIn: DOWNLOAD_SECONDS,
      paths: Object.values(files),
    });
    const signed = Object.entries(files).map(([format, name]) => {
      const address = rows.find(row => row.path === name)?.signedURL;
      return address ? [[format, addressOf(address, `sign/${BUCKET}/${name}`)]] : [];
    });
    return { files: Object.fromEntries(signed.flat()) };
  }

  async function remove(headers, names) {
    if (!names.length) return { removed: 0 };
    return { removed: (await askStorage(headers, 'DELETE', BUCKET, { prefixes: names })).length };
  }

  return answering(async request => {
    const { ticket } = await readBody(request);
    // The database's own words for a ticket it does not take.
    if (typeof ticket !== 'string' || !TICKET.test(ticket))
      throw new Refusal(403, {
        code: '42501',
        message: 'forbidden: this ticket is not valid; ask for a new one',
      });
    const headers = requireHeaders();
    const { action, files, names } = await askDatabase(
      { projectUrl, fetchImpl },
      headers,
      'threatlint_svc_report_files',
      { p_ticket: ticket },
    );
    if (action === 'remove') return remove(headers, names);
    return action === 'upload' ? uploads(headers, files) : downloads(headers, files);
  }, 'report files service');
}
