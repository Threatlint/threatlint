'use strict';

/**
 * The credential service of a project (deploy/supabase/functions/threatlint-credentials) and its entrances
 * for the web app (threatlint-credentials-web) and the confirmation page (threatlint-credentials-page), run in Node as Supabase runs them, with a key made for
 * this test run.
 *
 *   KEY                            its key, in base64
 *   codec                          the records codec with the same key: it opens what the service seals
 *                                  and seals what the service opens
 *   credentialService(fetchImpl, options)   resolves to its handler: a Request in, a Response out.
 *                                  fetchImpl is how it reaches the database
 *   webCredentialService(fetchImpl, options)   the same for the web app's entrance, which has the
 *                                  project's secret key too
 *   pageCredentialService(fetchImpl, options)  the same for the confirmation page's entrance;
 *                                  options.pageOrigin is where the page is
 */
const crypto = require('node:crypto');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { createRecordCodec } = require('../../lib/organization-records/codec.cjs');
const { PROJECT_URL } = require('./supabase-auth-stub.cjs');
const { SECRET_KEY } = require('./supabase-orgs-github-fake.cjs');

const DIRECTORY = path.join(__dirname, '../../../deploy/supabase/functions/threatlint-credentials');
const serviceIn = directory => import(pathToFileURL(path.join(directory, 'service.mjs')).href);
const secret = crypto.randomBytes(32);
const KEY = secret.toString('base64');
const codec = createRecordCodec({ key: secret });

async function credentialService(fetchImpl, options = {}) {
  const { createCredentialService } = await serviceIn(DIRECTORY);
  return createCredentialService({ projectUrl: PROJECT_URL, key: KEY, fetchImpl, ...options });
}
async function webCredentialService(fetchImpl, options = {}) {
  const { createWebCredentialService } = await serviceIn(`${DIRECTORY}-web`);
  return createWebCredentialService({
    ...{ projectUrl: PROJECT_URL, key: KEY, fetchImpl },
    ...{ secretKeys: JSON.stringify({ default: SECRET_KEY }), ...options },
  });
}
async function pageCredentialService(fetchImpl, options = {}) {
  const { createPageCredentialService } = await serviceIn(`${DIRECTORY}-page`);
  return createPageCredentialService({ projectUrl: PROJECT_URL, key: KEY, fetchImpl, ...options });
}

/** A project without the service: what Supabase answers for a function that is not there. */
const noService = async () => async () =>
  Response.json(
    { code: 'NOT_FOUND', message: 'Requested function was not found' },
    { status: 404 },
  );

module.exports = {
  ...{ DIRECTORY, KEY, codec, credentialService, webCredentialService, pageCredentialService },
  noService,
};
