'use strict';

/**
 * The changes of an organization's connections that an administrator makes, as one table of requests, and an
 * organization to make them in. The project is the one in memory of supabase-orgs-fake.cjs.
 *
 *   withModels(here)   here, of an app with Acme open: { project, acme }. Alice administers it too. It gets
 *                      two model services with a key, and the first is its model. Answers here with alice
 *                      (a call of the project as her), save(name, model), chosen and other (the ids of the
 *                      two) and choice (the id of the choice of the model)
 *   CHANGES            [what, request(the answer of withModels())]: [method, route, body], where route is
 *                      below the address of the connections
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { codec } = require('./credential-service.cjs');
const { ALICE_GITHUB } = require('./supabase-auth-stub.cjs');

const MODEL = Object.freeze({
  ...{ provider: 'claude', kind: 'model', name: 'Anthropic key', enabled: true, isDefault: false },
  ...{ model: 'claude-opus-5-6' },
});
const MOVED = 'https://models.example.com';

/** Alice saved two model services with a key, and chose the first. */
async function withModels(here) {
  const { project, acme } = here;
  const alice = async (name, args) => {
    const sent = { p_org: acme.id, ...args };
    const { status, body } = await project.call(ALICE_GITHUB, `threatlint_${name}`, sent);
    assert.equal(status, 200, JSON.stringify(body));
    return body;
  };
  const save = async (name, model = MODEL.model) => {
    const id = crypto.randomUUID();
    await alice('save_integration', {
      ...{ p_integration: id, p_revision: 0, p_secrets: { apiKey: codec.seal('x', 'y') } },
      p_connection: {
        ...{ provider: 'claude', name, enabled: true, isDefault: false },
        fields: { model },
      },
    });
    return id;
  };
  const chosen = await save(MODEL.name);
  const other = await save('Other');
  const { model } = await alice('set_organization_model', { p_integration: chosen, p_from: null });
  return { ...here, alice, save, chosen, other, choice: model.id };
}

/** Each kind of change, and its request. */
const CHANGES = Object.freeze([
  ['a new connection is saved', () => ['POST', '/connect', { ...MODEL, name: 'New' }]],
  [
    'the organization’s model gets another address, and its key for that',
    ({ chosen }) => [
      ...['POST', '/connect'],
      { ...MODEL, id: chosen, revision: 1, baseUrl: MOVED, apiKey: 'test-typed-key' },
    ],
  ],
  [
    'a new connection is saved, and its model chosen',
    ({ choice }) => [
      ...['POST', '/connect'],
      {
        ...{ ...MODEL, name: 'New', apiKey: 'test-typed-key' },
        ...{ useForOrganization: true, organizationModelFrom: choice },
      },
    ],
  ],
  ['a connection is removed', ({ other }) => ['DELETE', `/${other}`]],
  ['a connection becomes the default', ({ other }) => ['POST', `/${other}/default`, {}]],
  [
    'another model is chosen',
    ({ other, choice }) => ['POST', '/organization-model', { integration: other, from: choice }],
  ],
  [
    'no model is chosen',
    ({ choice }) => ['POST', '/organization-model', { integration: null, from: choice }],
  ],
  [
    'the model is allowed on the web',
    ({ choice }) => ['POST', '/web-model', { allowed: true, from: choice }],
  ],
]);

module.exports = { withModels, CHANGES };
