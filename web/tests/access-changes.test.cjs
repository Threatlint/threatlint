'use strict';

/**
 * Feature: whoever built the organization modules learns that a step may have changed who may do what
 * (lib/shared-library/access-changes.cjs). That the steps themselves tell it is in the scenarios of
 * the members, the organizations and the access through GitHub.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { HttpError } = require('../lib/http.cjs');
const { SupabaseError } = require('../lib/shared-library/client.cjs');
const { createAccessChanges } = require('../lib/shared-library/access-changes.cjs');

const ORG = 'org_acme';

/** What one step answered, and in which order that and the notice came. */
async function step({ send, after = async () => 'answer', onAccessChanged }) {
  const seen = [];
  const logs = [];
  const changes = createAccessChanges({
    onAccessChanged:
      onAccessChanged ??
      (async org => {
        await new Promise(resolve => setImmediate(resolve));
        seen.push(org);
      }),
    log: message => logs.push(message),
  });
  const change = changes.step(ORG);
  const work = async () => {
    if (send) await change.make(send);
    return after();
  };
  const outcome = await change.told(work()).then(
    answer => ({ answer }),
    error => ({ error }),
  );
  seen.push('answered');
  return { seen, logs, ...outcome };
}

describe('Feature: a changed access is told before the step answers', () => {
  const failing = error => () => Promise.reject(error);
  const supabase = (kind, code) => new SupabaseError(kind, code, 'said by the project');

  for (const [what, options] of [
    ['was made', { send: async () => null }],
    [
      'was made, but a later part of the step failed',
      { send: async () => null, after: failing(new Error('list')) },
    ],
    ['had no answer', { send: failing(supabase('unavailable', 'timeout')) }],
    [
      'was answered after the sign-in had ended',
      { send: failing(supabase('unavailable', 'signed_out')) },
    ],
    ['failed in a way nobody expected', { send: failing(new Error('surprise')) }],
  ])
    it(`Scenario: Given a change that ${what}, when the step ends, then it is told first, and the outcome stays`, async () => {
      const { seen, answer, error } = await step(options);
      assert.deepEqual(seen, [ORG, 'answered']);
      if (options.after) assert.equal(error.message, 'list');
      else if (!error) assert.equal(answer, 'answer');
    });

  for (const [what, send] of [
    ['was never sent', null],
    ['was refused here before it was sent', failing(new HttpError('Find them first.', 409))],
    ['the project forbade', failing(supabase('forbidden', 'forbidden'))],
    ['the project refused', failing(supabase('refused', 'last_admin'))],
    ['came too often', failing(supabase('rate_limited', ''))],
    ['had no valid sign-in', failing(supabase('unauthorized', ''))],
    ['waited too long for another one', failing(supabase('unavailable', '55P03'))],
    ['PostgreSQL gave up', failing(supabase('unavailable', '57014'))],
  ])
    it(`Scenario: Given a change that ${what}, when the step ends, then nothing is told`, async () => {
      assert.deepEqual((await step({ send })).seen, ['answered']);
    });

  it('Scenario: Given a listener that fails, when the change was made, then the step succeeds and the log names no organization', async () => {
    for (const onAccessChanged of [
      failing(new Error(`no session for ${ORG}`)),
      () => {
        throw new TypeError(ORG);
      },
    ]) {
      const { answer, logs } = await step({ send: async () => null, onAccessChanged });
      assert.equal(answer, 'answer');
      assert.equal(logs.length, 1);
      assert.equal(logs[0].includes(ORG), false);
    }
  });

  it('Scenario: Given nobody listens, when a step ends, then its own promise is the answer', () => {
    const answer = Promise.resolve('answer');
    assert.equal(createAccessChanges({}).step(ORG).told(answer), answer);
  });
});
