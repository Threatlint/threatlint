'use strict';

/**
 * Writes what each secret of an organization's connections is bound to for the credential service,
 * which cannot load the Workbench's modules:
 * deploy/supabase/functions/threatlint-credentials/bindings.mjs. The confirmation page gets its table
 * of the providers from here too, web/confirm/fields.js, and its function the lists of models:
 * deploy/supabase/functions/threatlint-credentials-page/models.mjs. Run it after a change of
 * lib/organization-data/integration-providers.cjs or lib/model-lists.cjs; tests/credential-service.test.cjs
 * and tests/confirm-page.test.cjs fail until then.
 *
 *   node scripts/credential-bindings.cjs
 */
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');
const fs = require('node:fs');
const path = require('node:path');
const {
  ORGANIZATION_PROVIDERS,
  addressFields,
  boundFields,
  databaseKind,
} = require('../lib/organization-data/integration-providers.cjs');
const { ADDRESSES } = require('../lib/model-catalog.cjs');
const { bedrockModelFamily } = require('../lib/model-providers.cjs');

const FUNCTIONS = path.join(__dirname, '../../deploy/supabase/functions');
const FILE = path.join(FUNCTIONS, 'threatlint-credentials/bindings.mjs');
const MODELS_FILE = path.join(FUNCTIONS, 'threatlint-credentials-page/models.mjs');
const MODELS_SOURCE = path.join(__dirname, '../lib/model-lists.cjs');
/** The same for the confirmation page, which is a static site. */
const FIELDS_FILE = path.join(__dirname, '../confirm/fields.js');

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

/** The label of a field in a sentence: "(optional)" is for a form. */
const spoken = label => label.replace(/ \(optional\)$/, '');
/** What an address looks like as it is saved, where the app's form has no example of that. */
const EXAMPLES = Object.freeze({
  organization: 'your-organization',
  project: 'your-project',
  repositoryUrl: 'https://github.example.com/owner/repository',
  'jira.project': 'SEC',
  'github-app.baseUrl': 'https://github.example.com/api/v3',
});
/**
 * How the app writes a server's address, besides the plain form: 'github' saves the address of the API
 * for that of the site (github-endpoints.cjs), 'base' leaves the address of the API out (scanners.cjs).
 */
const FORMS = Object.freeze({
  ...{ 'github-app': 'github', 'github-enterprise-cloud': 'github' },
  ...{ 'github-enterprise-server': 'github', defectdojo: 'base', sonarqube: 'base' },
});
/** Addresses that the app writes in small letters. */
const LOWER_CASE = new Set(['resource']);

/** What the confirmation page knows of each provider: how its fields and secrets are called and used. */
function fieldsScript() {
  const rows = ORGANIZATION_PROVIDERS.map(({ id, label, kind, fields, secrets }) => {
    const addresses = addressFields(id);
    const service = {
      ...{ label, kind },
      fields: fields.map(field => {
        const row = { name: field.name, label: spoken(field.label) };
        if (field.options) row.options = field.options;
        if (!addresses.includes(field.name)) return row;
        row.isAddress = true;
        if (field.type === 'url') row.isUrl = true;
        if (FORMS[id] && field.name === 'baseUrl') row.form = FORMS[id];
        if (LOWER_CASE.has(field.name)) row.isLowerCase = true;
        row.example = EXAMPLES[`${id}.${field.name}`] ?? field.placeholder ?? EXAMPLES[field.name];
        return row;
      }),
      secrets: secrets.map(({ name, label: called, format, showWhen }) => ({
        ...{ name, label: called, format, showWhen },
        bound: boundFields(id, name),
      })),
    };
    return `  ${JSON.stringify(id)}: ${JSON.stringify(service)},`;
  });
  return [
    '// Made by web/scripts/credential-bindings.cjs from integration-providers.cjs. Do not edit it.',
    '// For each provider: its name, its fields, and its secrets with the fields each is bound to.',
    '// prettier-ignore',
    'window.ThreatlintConfirmFields = Object.freeze({',
    ...rows,
    '});',
    '',
  ].join('\n');
}

if (require.main === module) {
  fs.writeFileSync(FILE, bindingsModule());
  fs.writeFileSync(MODELS_FILE, modelsModule());
  fs.writeFileSync(FIELDS_FILE, fieldsScript());
}

module.exports = { FILE, MODELS_FILE, FIELDS_FILE, bindingsModule, modelsModule, fieldsScript };
