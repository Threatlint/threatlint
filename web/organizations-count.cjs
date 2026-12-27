'use strict';

/**
 * Prints how many organizations the web gateway has and how much each is used (docs/web-app.md, "Count
 * the organizations"). It reads the gateway's own environment (THREATLINT_WEB_STATE_DIR,
 * THREATLINT_DATABASE_URL, THREATLINT_COMPANIES_FILE) and changes nothing.
 *
 *   node web/organizations-count.cjs [--names]
 */
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('./lib/program-search.cjs');

const { stateDirectory } = require('./lib/web-state.cjs');
const {
  countOrganizations,
  countInDatabase,
  describeCount,
  fileSource,
} = require('./lib/data/organization-count.cjs');

const USAGE = 'Usage: node web/organizations-count.cjs [--names]';

async function main(args) {
  if (args.some(argument => argument !== '--names') || args.length > 1) {
    console.error(USAGE);
    return 2;
  }
  const directory = stateDirectory();
  const options = { directory, companiesFile: process.env.THREATLINT_COMPANIES_FILE };
  const url = process.env.THREATLINT_DATABASE_URL;
  const result = url
    ? await countInDatabase(url, options)
    : await countOrganizations(fileSource(directory), options);
  console.log(describeCount(result, { names: args.includes('--names') }).join('\n'));
  if (!url)
    console.log(
      'If the gateway uses PostgreSQL, run this with its THREATLINT_DATABASE_URL: the files are old copies then.',
    );
  return 0;
}

main(process.argv.slice(2)).then(
  code => {
    process.exitCode = code;
  },
  error => {
    // A refused connection to a host with two addresses has a code and no message.
    const reason = error.message || error.code || 'the database did not answer';
    console.error(`The organizations could not be counted: ${reason}`);
    process.exitCode = 1;
  },
);
