'use strict';

/**
 * What both apps do when a change of an organization's connections is confirmed on the confirmation page:
 * one table of requests, run by organization-integrations-routes.test.cjs through the desktop app and by
 * gateway-organization-connections.test.cjs through the web gateway. The project is the one in memory of
 * supabase-orgs-fake.cjs, whose requests and answers are supabase-orgs-confirmations-fake.cjs's.
 *
 *   describeConfirmedChanges(app, { start, changesItself })
 *     start(t, { page })   a member's app with Acme open, where the octocat administers and Alice does too:
 *                          { project, acme, logs, send(method, route, body) }. route is below BASE of the
 *                          connections, or whole when it begins with /api; the answer is { status, body }
 *     changesItself        whether the app makes a change itself where there is no page
 *
 * PAGE is the address of the page there.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { describe, it } = require('node:test');
const { codec } = require('./credential-service.cjs');
const { ALICE_GITHUB, OCTOCAT } = require('./supabase-auth-stub.cjs');

const PAGE = 'https://confirm.example.com/';
const CONFIRMATIONS = '/api/shared-library/confirmations';
const MARKER = 'marker-secret-5d13';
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

/** Each kind of change: its request, and the kind and the values that the project keeps for it. */
const CHANGES = Object.freeze([
  [
    'a new connection is saved',
    () => ['POST', '/connect', { ...MODEL, name: 'New' }],
    ({ choice }) => [
      'save_connection',
      {
        ...{ revision: '0', provider: 'claude', name: 'New', enabled: 'true', isDefault: 'false' },
        ...{ 'field.model': MODEL.model, choice: String(choice) },
      },
    ],
  ],
  [
    'the organization’s model gets another address, without its key',
    ({ chosen }) => ['POST', '/connect', { ...MODEL, id: chosen, revision: 1, baseUrl: MOVED }],
    ({ chosen, choice }) => [
      'save_connection',
      {
        ...{ integration: chosen, revision: '1', provider: 'claude', name: MODEL.name },
        ...{ enabled: 'true', isDefault: 'false' },
        ...{ 'field.baseUrl': MOVED, 'field.model': MODEL.model, choice: String(choice) },
      },
    ],
  ],
  [
    'a connection is saved for the organization without a model or key',
    ({ choice }) => [
      ...['POST', '/connect'],
      {
        ...{ ...MODEL, model: '', name: 'New' },
        ...{ useForOrganization: true, organizationModelFrom: choice },
      },
    ],
    ({ choice }) => [
      'save_connection',
      {
        ...{ revision: '0', provider: 'claude', name: 'New', enabled: 'true', isDefault: 'false' },
        choice: String(choice),
      },
    ],
  ],
  [
    'a connection is removed',
    ({ other }) => ['DELETE', `/${other}`],
    ({ other }) => ['remove_connection', { integration: other, revision: '1' }],
  ],
  [
    'a connection becomes the default',
    ({ other }) => ['POST', `/${other}/default`, {}],
    ({ other }) => ['default_connection', { integration: other, revision: '1' }],
  ],
  [
    'another model is chosen',
    ({ other, choice }) => ['POST', '/organization-model', { integration: other, from: choice }],
    ({ other, choice }) => [
      ...['choose_model', { integration: other, revision: '1', choice: String(choice) }],
    ],
  ],
  [
    'no model is chosen',
    ({ choice }) => ['POST', '/organization-model', { integration: null, from: choice }],
    ({ choice }) => ['choose_model', { choice: String(choice) }],
  ],
  [
    'the model is allowed on the web',
    ({ choice }) => ['POST', '/web-model', { allowed: true, from: choice }],
    ({ choice }) => ['allow_web_model', { revision: '1', choice: String(choice) }],
  ],
]);

function describeConfirmedChanges(app, { start, changesItself }) {
  const started = async (t, options = { page: PAGE }) => withModels(await start(t, options));
  const read = async here => {
    const { status, body } = await here.send('GET', '');
    assert.equal(status, 200, JSON.stringify(body));
    return body;
  };
  const requestsOf = ({ project }) => [...project.confirmationRequests.values()];

  describe(`Feature: a change of the organization’s connections is confirmed on the page, asked from ${app}`, () => {
    it('Scenario: Given the page, when each kind of change is asked for, then the answer is the link of a request that says exactly that, and nothing has changed', async t => {
      const here = await started(t);
      const before = await read(here);
      assert.deepEqual(
        [before.organization.confirmsOnPage, before.organization.confirmationPage],
        [true, PAGE],
      );
      for (const [what, requestOf, keptOf] of CHANGES) {
        const { status, body } = await here.send(...requestOf(here));
        assert.equal(status, 200, `${what}: ${JSON.stringify(body)}`);
        assert.deepEqual(Object.keys(body), ['confirmation'], what);
        const { id, link, ...rest } = body.confirmation;
        const kept = requestsOf(here).at(-1);
        const [kind, values] = keptOf(here);
        assert.deepEqual([id, link], [kept.id, `${PAGE}#${kept.id}`], what);
        assert.deepEqual([rest.kind, rest.state], [kind, 'waiting'], what);
        const { integration = kept.values.integration } = values;
        assert.deepEqual(
          [kept.asked_by, kept.kind, { ...kept.values }],
          [OCTOCAT.githubId, kind, integration ? { ...values, integration } : values],
          what,
        );
      }
      assert.equal(requestsOf(here).length, CHANGES.length);
      assert.deepEqual(await read(here), before);
    });

    it('Scenario: Given a request, when it is confirmed on the page or taken back, then its state says so, and only the confirmed change is made', async t => {
      const here = await started(t);
      const { project, acme, other, chosen } = here;
      const query = `?organization=${acme.id}`;
      const stateOf = id => here.send('GET', `${CONFIRMATIONS}/${id}${query}`);
      const ask = async id => (await here.send('DELETE', `/${id}`)).body.confirmation;
      const [removed, kept] = [await ask(other), await ask(chosen)];
      assert.deepEqual((await stateOf(removed.id)).body, removed);
      const confirmed = await project.call(OCTOCAT, 'threatlint_confirm', {
        p_request: removed.id,
      });
      assert.equal(confirmed.status, 200, JSON.stringify(confirmed.body));
      const declined = await here.send('POST', `${CONFIRMATIONS}/${kept.id}/decline${query}`, {});
      assert.equal(declined.status, 200, JSON.stringify(declined.body));
      assert.deepEqual(
        [(await stateOf(removed.id)).body.state, (await stateOf(kept.id)).body.state],
        ['confirmed', 'declined'],
      );
      assert.deepEqual(
        (await read(here)).connections.map(({ id }) => id),
        [chosen],
      );
    });

    it('Scenario: Given somebody else’s request, one that is not there, or another organization, when its state is asked for, then it is refused', async t => {
      const here = await started(t);
      const { alice, acme, other } = here;
      const theirs = await alice('request_confirmation', {
        ...{ p_kind: 'remove_connection', p_values: { integration: other } },
      });
      for (const [id, organization, status, code] of [
        [theirs.id, acme.id, 404, 'not_found'],
        [crypto.randomUUID(), acme.id, 404, 'not_found'],
        ['x', acme.id, 404, 'not_found'],
        [theirs.id, 'org_other', 409, 'organization_changed'],
      ])
        for (const [method, step] of [
          ['GET', ''],
          ['POST', '/decline'],
        ]) {
          const route = `${CONFIRMATIONS}/${id}${step}?organization=${organization}`;
          const { status: got, body } = await here.send(method, route, step ? {} : undefined);
          assert.deepEqual([got, body.code], [status, code], `${route}: ${body.error}`);
        }
    });

    it('Scenario: Given a typed key, an older state of the page, or a form that fits nothing, when it is sent, then it is refused, nothing is asked for, and the key is nowhere', async t => {
      const here = await started(t);
      const { chosen, choice, logs, project } = here;
      const changed = [409, 'changed_meanwhile'];
      for (const [[method, route, body], status, code, text] of [
        [
          ['POST', '/connect', { ...MODEL, apiKey: MARKER }],
          ...[400, undefined, /^Enter the API key on the confirmation page\.$/],
        ],
        [
          ['POST', '/connect', { ...MODEL, id: chosen, revision: 7 }],
          ...[...changed, new RegExp(`^@${ALICE_GITHUB.login} changed this`)],
        ],
        [
          ['POST', '/connect', { ...MODEL, name: 'Models.example.com key', baseUrl: MOVED }],
          ...[400, undefined, /^Leave models\.example\.com out of the name\./],
        ],
        [
          ['POST', '/connect', { ...MODEL, model: 'claude opus' }],
          ...[400, undefined, /^A model ID that is entered here .* leave the model empty here/],
        ],
        [
          ['POST', '/connect', { ...MODEL, model: 'models.example.com/opus', baseUrl: MOVED }],
          ...[400, undefined, /^Leave models\.example\.com out of the Model\./],
        ],
        [
          [
            ...['POST', '/connect'],
            {
              ...{
                provider: 'github-enterprise-cloud',
                kind: 'scm',
                name: 'GitHub at acme.ghe.com',
              },
              ...{ enabled: true, isDefault: false, baseUrl: 'https://acme.ghe.com' },
            },
          ],
          // Its API is at api.acme.ghe.com. The web app has the model services alone.
          ...[
            400,
            undefined,
            changesItself ? /^Leave acme\.ghe\.com out of the name\./ : /^Choose a/,
          ],
        ],
        [
          ['POST', '/organization-model', { integration: null, from: choice + 1 }],
          ...[...changed, /changed the organization model/],
        ],
        [
          ['POST', '/web-model', { allowed: true, from: choice + 1 }],
          ...[...changed, /changed the organization model/],
        ],
        [
          ['POST', '/connect', { ...MODEL, enabled: false, useForOrganization: true }],
          ...[400, undefined, /^Turn the connection on/],
        ],
      ]) {
        const answer = await here.send(method, route, body);
        assert.deepEqual([answer.status, answer.body.code], [status, code], answer.body.error);
        assert.match(answer.body.error, text);
        assert.equal(JSON.stringify(answer.body).includes(MARKER), false);
      }
      assert.equal(requestsOf(here).length, 0);
      const said = JSON.stringify([logs, project.stub.calls]);
      assert.equal(said.includes(MARKER), false, 'the key was logged or sent on');
    });

    it('Scenario: Given saved models whose IDs no request may bring, when their connection is turned off or gets the address that the ID names, then the request is there', async t => {
      const here = await started(t);
      for (const [model, change] of [
        ['claude opus [eu]~\u00e9', { enabled: false }],
        ['models.example.com/opus', { baseUrl: MOVED }],
      ]) {
        const id = await here.save('Gateway', model);
        const form = { ...MODEL, name: 'Gateway', model, id, revision: 1, ...change };
        const { status, body } = await here.send('POST', '/connect', form);
        assert.deepEqual([status, body.confirmation?.state], [200, 'waiting'], body.error);
      }
    });

    it('Scenario: Given an administrator whom nobody confirmed, or an analyst, when a change is asked for, then it is refused with the reason and nothing is kept', async t => {
      const here = await started(t);
      const { project, acme, other } = here;
      project.confirmedRoles.splice(0);
      const { status, body } = await here.send('DELETE', `/${other}`);
      assert.deepEqual([status, body.code], [403, 'not_confirmed']);
      assert.match(body.error, /^Your access to Acme has to be confirmed first\. Another admin/);
      project.member(acme, OCTOCAT, 'analyst');
      assert.equal((await here.send('DELETE', `/${other}`)).status, 403);
      assert.equal(requestsOf(here).length, 0);
    });

    for (const [what, options, prepare] of [
      ['no page', { page: null }, () => {}],
      [
        'a library without the requests',
        { page: PAGE },
        ({ project }) => (project.confirmationRequests = null),
      ],
    ])
      it(`Scenario: Given ${what}, when the connections are read and changed, then the first answer says so, and the app ${changesItself ? 'changes them itself' : 'refuses every change but the end of the model on the web'}`, async t => {
        const here = await started(t, options);
        prepare(here);
        const { alice, other, choice } = here;
        await alice('set_web_model', { p_choice: choice });
        const before = await read(here);
        assert.equal('confirmsOnPage' in before.organization, false);
        assert.equal(before.webModel.allowed, true);
        const ended = await here.send('POST', '/web-model', { allowed: false });
        assert.equal(ended.status, 200, JSON.stringify(ended.body));
        assert.equal(ended.body.webModel.allowed, false);
        const { status, body } = await here.send('DELETE', `/${other}`);
        if (changesItself) {
          assert.equal(status, 200, JSON.stringify(body));
          assert.equal(body.connections.length, 1);
          return;
        }
        assert.deepEqual([status, body.code], [409, 'no_confirmation_page']);
        assert.match(body.error, /^Connections can be changed here when the library's owner has/);
        assert.equal((await read(here)).connections.length, 2);
      });
  });
}

module.exports = { describeConfirmedChanges, withModels, PAGE };
