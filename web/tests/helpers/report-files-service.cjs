'use strict';

/**
 * The report files service of a project (deploy/supabase/functions/threatlint-report-files-web), run in
 * Node as Supabase runs it.
 *
 *   PATH                                   where a project has it
 *   reportFilesService(fetchImpl, options)   resolves to its handler: a Request in, a Response out.
 *                                          fetchImpl is how it reaches the database and Storage
 *   asking(handle)                         ask(body, init) -> { status, body }, its answer to a request
 */
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { PROJECT_URL } = require('./supabase-auth-stub.cjs');
const { SECRET_KEY } = require('./supabase-orgs-github-fake.cjs');

const PATH = '/functions/v1/threatlint-report-files-web';
const FILE = path.join(
  __dirname,
  '../../../deploy/supabase/functions/threatlint-report-files-web/service.mjs',
);

async function reportFilesService(fetchImpl, options = {}) {
  const { createReportFilesService } = await import(pathToFileURL(FILE).href);
  return createReportFilesService({
    ...{ projectUrl: PROJECT_URL, fetchImpl },
    ...{ secretKeys: JSON.stringify({ default: SECRET_KEY }), ...options },
  });
}

const asking =
  handle =>
  async (body, init = {}) => {
    const response = await handle(
      new Request(`${PROJECT_URL}${PATH}`, {
        ...{ method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body) },
        ...init,
      }),
    );
    return { status: response.status, body: await response.json() };
  };

module.exports = { PATH, reportFilesService, asking };
