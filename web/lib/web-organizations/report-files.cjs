'use strict';

/**
 * The files of an organization's reports, for the web app. It has no key of the project's Storage: for each
 * version the project gives it signed addresses (project-link.cjs invoke('threatlint-report-files')), and
 * the gateway itself sends or fetches the bytes there. No address leaves this module but to the link.
 *
 *   createReportFiles({ link, log }) -> {
 *     filesOf({ number, org, origin }) -> { put, get, clear }   the files as ../organization-data/reports.cjs
 *         asks for them, for the person with that GitHub number. origin is this installation
 *     whilePublishing(org, work) }   runs work, which publishes a report of org
 *
 * put() asks once for all files of a version, with the sizes of the bytes that it is going to send. Once it has
 * the addresses, they count against what the person may publish in a day, also when the publish fails. So a
 * failure from then on is the report's own (perReport), whatever it is: it is not tried with every pass.
 *
 * Nobody here can name a file to remove: clear() has the project remove those of the organization that are
 * over an hour old and that no published report uses. It only starts that, and it never fails. A file
 * that is younger goes with a later clean-up; until then the project shows it to nobody.
 *
 * Such a file may be one that is about to be published after a slow upload. So a clean-up of an organization
 * waits until nobody publishes there, and whoever wants to publish waits until it is done: REMOVE_MS at most,
 * which is longer than the service itself waits for the database and then for Storage (20 seconds each). Then
 * everybody who waited publishes first, before a clean-up that was asked for meanwhile.
 */
const { UPLOAD_TYPES } = require('../shared-library/repository-rows.cjs');
const { SupabaseError } = require('../shared-library/client.cjs');

const SERVICE = 'threatlint-report-files';
const REMOVE_MS = 45_000;

function createReportFiles({ link, log = message => console.error(message) }) {
  /** By organization, while something goes on there: { publishing, waiting, wantedBy, cleaning }. */
  const organizations = new Map();
  const stateOf = org =>
    organizations.get(org) ?? { publishing: 0, waiting: 0, wantedBy: null, cleaning: null };

  /** Starts the clean-up that somebody wants, unless it has to wait. Called whenever the state changed. */
  function goOn(org, state) {
    organizations.set(org, state);
    if (state.publishing || state.waiting || state.cleaning) return;
    if (!state.wantedBy) return void organizations.delete(org);
    const person = link.forPerson(state.wantedBy);
    state.wantedBy = null;
    state.cleaning = person
      .invoke(SERVICE, { action: 'remove', organization: org }, { timeout: REMOVE_MS })
      .catch(error =>
        log(
          `Shared library: unused report files were not removed yet (${error?.code || 'error'}); a later clean-up does it.`,
        ),
      )
      .then(() => {
        state.cleaning = null;
        goOn(org, state);
      });
  }

  async function whilePublishing(org, work) {
    const state = stateOf(org);
    if (state.cleaning) {
      state.waiting += 1;
      await state.cleaning;
      state.waiting -= 1;
    }
    state.publishing += 1;
    organizations.set(org, state);
    try {
      return await work();
    } finally {
      state.publishing -= 1;
      goOn(org, state);
    }
  }

  function filesOf({ number, org, origin }) {
    const ask = (action, json) =>
      link.forPerson(number).invoke(SERVICE, { action, organization: org, ...json });

    async function clear() {
      const state = stateOf(org);
      state.wantedBy = number;
      goOn(org, state);
    }

    async function put({ id, version }, contents, sending) {
      const entries = Object.entries(contents);
      const sizes = Object.fromEntries(entries.map(([format, bytes]) => [format, bytes.length]));
      const { status, files } = await sending(() => ask('upload', { id, version, origin, sizes }));
      if (status) return status;
      try {
        for (const [format, bytes] of entries)
          await sending(() =>
            link.sendTo(files?.[format], bytes, { contentType: UPLOAD_TYPES[format] }),
          );
        return null;
      } catch (error) {
        await clear();
        if (error instanceof SupabaseError) error.perReport = true;
        throw error;
      }
    }

    async function get(id, version, format) {
      try {
        const { files } = await ask('download', { id, version });
        return files?.[format] ? await link.fetchFrom(files[format]) : null;
      } catch (error) {
        // The version is not what the library shows any more, or the file went since.
        const isGone = error?.code === 'not_found' || error?.kind === 'not_found';
        if (error instanceof SupabaseError && isGone && error.code !== 'PGRST202') return null;
        throw error;
      }
    }

    return { put, get, clear };
  }

  return { filesOf, whilePublishing };
}

module.exports = { createReportFiles };
