'use strict';

/**
 * Writes what each secret of an organization's connections is bound to for the credential service,
 * which cannot load the Workbench's modules:
 * deploy/supabase/functions/threatlint-credentials/bindings.mjs. Its entrance for the web app gets the
 * lists of models from here too: deploy/supabase/functions/threatlint-credentials-web/models.mjs. Run it
 * after a change of lib/organization-data/integration-providers.cjs or lib/model-lists.cjs;
 * tests/credential-service.test.cjs fails until then.
 *
 *   node scripts/credential-bindings.cjs
 */
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');
const fs = require('node:fs');
const path = require('node:path');
const {
  ORGANIZATION_PROVIDERS,
  boundFields,
  databaseKind,
} = require('../lib/organization-data/integration-providers.cjs');
const { ADDRESSES } = require('../lib/model-catalog.cjs');
const { bedrockModelFamily } = require('../lib/model-providers.cjs');

const FUNCTIONS = path.join(__dirname, '../../deploy/supabase/functions');
const FILE = path.join(FUNCTIONS, 'threatlint-credentials/bindings.mjs');
const MODELS_FILE = path.join(FUNCTIONS, 'threatlint-credentials-web/models.mjs');
const MODELS_SOURCE = path.join(__dirname, '../lib/model-lists.cjs');

function bindingsModule() {
  const rows = ORGANIZATION_PROVIDERS.map(provider => {
    const secrets = Object.fromEntries(
      provider.secrets.map(({ name }) => [name, boundFields(provider.id, name)]),
    );
    return `  ${JSON.stringify(provider.id)}: ${JSON.stringify({ kind: databaseKind(provider), secrets })},`;
  });
  return [
    '// Made by web/scripts/credential-bindings.cjs from integration-providers.cjs. Do not edit it.',
    '// For each provider: its kind, and the fields each of its secrets is bound to, in their order.',
    'export const BINDINGS = Object.freeze({',
    ...rows,
    '});',
    '',
  ].join('\n');
}

/** lib/model-lists.cjs as a module, with the two things that the Workbench passes in. */
function modelsModule() {
  const source = fs.readFileSync(MODELS_SOURCE, 'utf8').replaceAll('\r\n', '\n');
  return [
    '// Made by web/scripts/credential-bindings.cjs from web/lib/model-lists.cjs. Do not edit it.',
    source.replace("'use strict';\n\n", '').replace('module.exports =', 'export'),
    '/** Where each service is, and bedrockModelFamily of web/lib/model-providers.cjs. */',
    `export const ADDRESSES = Object.freeze(${JSON.stringify(ADDRESSES)});`,
    `export const bedrockModelFamily = ${bedrockModelFamily};`,
    '',
  ].join('\n');
}

if (require.main === module) {
  fs.writeFileSync(FILE, bindingsModule());
  fs.writeFileSync(MODELS_FILE, modelsModule());
}

module.exports = { FILE, MODELS_FILE, bindingsModule, modelsModule };
