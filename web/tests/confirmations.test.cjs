'use strict';

/**
 * Feature: a request for the confirmation page, as both apps make and follow one
 * (web/lib/organization-data/confirmations.cjs), with a project that is one function in memory. No
 * Express, server or route. What the callers put in a request, through each app, is in
 * helpers/confirmed-changes.cjs; what the project keeps and refuses in the conformance suites.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { createConfirmations } = require('../lib/organization-data/confirmations.cjs');
const { SupabaseError } = require('../lib/shared-library/client.cjs');

const PAGE = 'https://confirm.example.com/';
const ORG = 'org_a';
const ID = '6f1c1f0e-3b1a-4d7e-9a51-0c2b7c1f4e11';
const ROW = Object.freeze({ id: ID, kind: 'remove_connection', state: 'waiting', until: 'later' });
const missing = () => new SupabaseError('not_found', 'PGRST202', '');
const refused = code => new SupabaseError('refused', code, '');

/** The service over a project that gives answer(name, args), or throws it when it is an error. */
function asked(answer, { page = PAGE } = {}) {
  const calls = [];
  const place = {
    async call(name, args) {
      calls.push([name, args]);
      const given = answer(name, args);
      if (given instanceof Error) throw given;
      return given;
    },
  };
  const access = { run: async (org, _step, work) => (assert.equal(org, ORG), work(place)) };
  return { confirmations: createConfirmations({ access, page }), calls };
}

describe('Feature: whether a change can be confirmed on the page', () => {
  for (const [what, options, answer, expected] of [
    ['no page', { page: null }, () => assert.fail('the project was asked'), false],
    ['a project without the functions', {}, missing, false],
    ['a project that has them', {}, () => refused('not_found'), true],
  ])
    it(`Scenario: Given ${what}, when it is asked, then the answer is ${expected}`, async () => {
      assert.equal(await asked(answer, options).confirmations.ready(ORG), expected);
    });

  it('Scenario: Given a project that fails, when it is asked, then the failure is told, and an update is seen at the next question', async () => {
    const answers = [new SupabaseError('unavailable', 'http_503', ''), missing()];
    const { confirmations } = asked(() => answers.shift() ?? refused('not_found'));
    await assert.rejects(confirmations.ready(ORG), { code: 'http_503' });
    assert.deepEqual(
      [await confirmations.ready(ORG), await confirmations.ready(ORG)],
      [...[false, true]],
    );
  });
});

describe('Feature: a request is made and followed', () => {
  it('Scenario: Given values of any type, when a request is made, then the project gets texts without what is not said, and the link has the id alone', async () => {
    const { confirmations, calls } = asked(() => ({ ...ROW, extra: 'x' }));
    const values = { integration: ID, revision: 0, enabled: false, name: undefined };
    assert.deepEqual(await confirmations.ask(ORG, 'save_connection', values), {
      ...ROW,
      link: `${PAGE}#${ID}`,
    });
    const texts = { integration: ID, revision: '0', enabled: 'false' };
    assert.deepEqual(calls, [
      ['request_confirmation', { p_kind: 'save_connection', p_values: texts }],
    ]);
  });

  it('Scenario: Given a request, when it is read or taken back, then the project is asked for that one', async () => {
    const { confirmations, calls } = asked(name => ({
      ...ROW,
      state: name === 'decline_confirmation' ? 'declined' : 'confirmed',
    }));
    assert.equal((await confirmations.state(ORG, ID.toUpperCase())).state, 'confirmed');
    assert.equal((await confirmations.decline(ORG, ID)).state, 'declined');
    assert.deepEqual(calls, [
      ['confirmation_state', { p_request: ID }],
      ['decline_confirmation', { p_request: ID }],
    ]);
  });

  it('Scenario: Given an id that is none, or no page, when a request is read, then it is refused and the project is not asked', async () => {
    const never = () => assert.fail('the project was asked');
    for (const id of [undefined, '', 'x', `${ID}\n`, [ID], { id: ID }])
      await assert.rejects(asked(never).confirmations.state(ORG, id), {
        ...{ status: 404, code: 'not_found' },
      });
    const { confirmations } = asked(never, { page: null });
    for (const step of [
      () => confirmations.ask(ORG, 'allow_web_model', {}),
      () => confirmations.state(ORG, ID),
      () => confirmations.decline(ORG, ID),
    ])
      await assert.rejects(step, { status: 409, code: 'no_confirmation_page' });
  });

  for (const [what, answer, status, code] of [
    ['somebody else’s request', () => refused('not_found'), 404, 'not_found'],
    ['a project without the functions', missing, 409, 'library_outdated'],
    ['values that the project refuses', () => refused('invalid'), 400, 'invalid'],
    ['an answer without an id', () => ({ ...ROW, id: '//evil.example' }), 503, 'bad_answer'],
    ['an answer of an unknown state', () => ({ ...ROW, state: 'done' }), 503, 'bad_answer'],
    ['no answer', () => null, 503, 'bad_answer'],
  ])
    it(`Scenario: Given ${what}, when a request is read, then it is refused as ${code}`, async () => {
      await assert.rejects(asked(answer).confirmations.state(ORG, ID), { status, code });
    });
});
