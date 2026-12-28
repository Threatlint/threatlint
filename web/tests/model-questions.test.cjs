'use strict';

/**
 * Feature: a profile worker of the web app asks the gateway for the organization's model
 * (lib/model-questions.cjs). The questions alone, and then a whole Workbench as a worker, with this file as
 * its gateway over the two private routes (lib/routes/organization-model.cjs). What the real gateway
 * answers, and to whom, is gateway-organization-models.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { createModelQuestions, createWorkerModel } = require('../lib/model-questions.cjs');
const { collectRun } = require('./helpers/socket-run.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

const MARKER = 'marker-key-7be2';
const ANTHROPIC = 'https://api.anthropic.com';
const SETTINGS = Object.freeze({
  ...{ provider: 'claude', model: 'claude-of-acme', key: MARKER, baseUrl: ANTHROPIC },
  ...{ bearer: false, effort: '' },
});
const REVIEW = Object.freeze({ kind: 'settings', purpose: 'review' });
const refusalOf = work =>
  work.then(
    () => assert.fail('it was answered'),
    ({ status, code, message }) => [status, code, message],
  );
const questionsIn = (t, timings) => {
  const questions = createModelQuestions({ timings });
  t.after(() => questions.close());
  return questions;
};

describe('Feature: the questions of a worker', () => {
  it('Scenario: Given questions asked before and while the gateway waits, when it fetches them, then it gets each once, the oldest first, and each answer goes to its own', async t => {
    const questions = questionsIn(t);
    const asked = ['review', 'chat'].map(purpose => questions.ask({ kind: 'settings', purpose }));
    const first = await questions.next();
    const second = await questions.next();
    assert.deepEqual([first.purpose, second.purpose], ['review', 'chat']);
    const held = questions.next();
    const third = questions.ask({ kind: 'chosen', purpose: 'review' });
    const { id, ...question } = await held;
    assert.deepEqual(question, { kind: 'chosen', purpose: 'review' });
    for (const [n, which] of [
      [2, second.id],
      [1, first.id],
      [3, id],
    ])
      assert.equal(questions.answer(which, { value: { n } }), true);
    assert.deepEqual(await Promise.all([...asked, third]), [{ n: 1 }, { n: 2 }, { n: 3 }]);
    for (const over of [first.id, crypto.randomUUID(), undefined])
      assert.equal(questions.answer(over, { value: { n: 9 } }), false);
  });

  it('Scenario: Given a held request, when a newer one comes, its caller goes, its time is over or the worker closes, then it ends without a question, and none is lost', async t => {
    const questions = questionsIn(t, { holdMs: 20 });
    const gone = new AbortController();
    const older = questions.next();
    const newer = questions.next(gone.signal);
    assert.equal(await older, null);
    gone.abort();
    assert.equal(await newer, null);
    assert.equal(await questions.next(gone.signal), null);
    assert.equal(await questions.next(), null, 'its time is over');
    const asked = questions.ask(REVIEW);
    const { id } = await questions.next();
    questions.answer(id, { value: { n: 1 } });
    assert.deepEqual(await asked, { n: 1 });
    const last = questions.next();
    const open = refusalOf(questions.ask(REVIEW));
    await last;
    const held = questions.next();
    questions.close();
    assert.equal(await held, null);
    assert.equal((await open)[1], 'organization_model_unavailable');
    assert.equal((await refusalOf(questions.ask(REVIEW)))[0], 503);
    assert.equal(await questions.next(), null);
  });

  it('Scenario: Given a gateway that never comes, or comes and does not answer, when the time is over, then there is no organization, or it is unavailable, and a late answer is nobody’s', async t => {
    const silent = questionsIn(t, { silentMs: 10 });
    assert.deepEqual((await refusalOf(silent.ask(REVIEW))).slice(0, 2), [409, 'no_organization']);
    const slow = questionsIn(t, { silentMs: 10, answerMs: 40 });
    const asked = refusalOf(slow.ask(REVIEW));
    const { id } = await slow.next();
    assert.deepEqual((await asked).slice(0, 2), [503, 'organization_model_unavailable']);
    assert.equal(slow.answer(id, { value: SETTINGS }), false);
    const unfetched = refusalOf(slow.ask(REVIEW));
    await unfetched;
    assert.equal(await Promise.race([slow.next(), Promise.resolve('held')]), 'held');
  });

  it('Scenario: Given a refusal, when it is whole it is told as it is, and one that is not is unavailable', async t => {
    const questions = questionsIn(t);
    const refusal = { message: 'Acme is suspended.', status: 409, code: 'suspended' };
    const unavailable = [503, 'organization_model_unavailable'];
    for (const [answer, expected] of [
      [{ refusal }, [409, 'suspended', refusal.message]],
      [{ refusal, value: SETTINGS }, [409, 'suspended', refusal.message]],
      [{ refusal: { ...refusal, code: 'Not a code' } }, [409, undefined, refusal.message]],
      [{ refusal: { ...refusal, status: 200 } }, unavailable],
      [{ refusal: { ...refusal, message: 'x'.repeat(1001) } }, unavailable],
      [{ refusal: { ...refusal, message: ' ' } }, unavailable],
      [{ value: 'text' }, unavailable],
      [undefined, unavailable],
    ]) {
      const asked = refusalOf(questions.ask(REVIEW));
      questions.answer((await questions.next()).id, answer);
      assert.deepEqual((await asked).slice(0, expected.length), expected);
    }
  });

  it('Scenario: Given settings, when a worker takes them, then only an address that an administrator typed for Claude is pinned, and settings that miss something are not used', async t => {
    const questions = questionsIn(t);
    const model = createWorkerModel(questions);
    const settingsOf = async value => {
      const asked = model.settings();
      asked.catch(() => {});
      questions.answer((await questions.next()).id, { value });
      return asked;
    };
    for (const [change, pinned] of [
      [{}, false],
      [{ baseUrl: 'https://models.acme.example' }, true],
      [{ baseUrl: undefined }, true],
      [{ provider: 'openai', baseUrl: 'https://api.openai.com/v1' }, false],
    ])
      assert.equal((await settingsOf({ ...SETTINGS, ...change })).pinned, pinned);
    for (const change of [{ key: '' }, { key: undefined }, { model: 7 }, { provider: null }])
      assert.equal((await refusalOf(settingsOf({ ...SETTINGS, ...change })))[0], 503);
  });
});

describe('Feature: a whole Workbench as a worker', () => {
  const [QUESTION, ANSWER] = ['question', 'answer'].map(
    name => `/internal/organization-model/${name}`,
  );
  const filesUnder = directory =>
    fs
      .readdirSync(directory, { withFileTypes: true, recursive: true })
      .filter(entry => entry.isFile())
      .map(entry => path.join(entry.parentPath, entry.name));

  /** A worker with an open repository. gateway(answerFor) answers its questions from then on. */
  async function worker(t) {
    const token = crypto.randomBytes(32).toString('hex');
    const headers = { 'x-threatlint-worker': token };
    const calls = [];
    const harness = await startWorkbench(t, {
      env: { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token },
      runProvider: async args => {
        calls.push({ ...args, environment: JSON.stringify(process.env) });
        return '# Code review\n\nNothing found.\n';
      },
    });
    const ask = (route, json, more = headers) =>
      harness.request(json === undefined ? 'GET' : 'POST', route, json, more);
    const repoPath = path.join(harness.root, 'repository');
    fs.mkdirSync(repoPath);
    fs.writeFileSync(path.join(repoPath, 'api.js'), 'run(text)\n');
    const opened = await ask('/api/session/local', { repoPath });
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
    const { sessionId } = opened.body;
    const seen = [];
    let isOver = false;
    t.after(() => (isOver = true));
    const gateway = async answerFor => {
      while (!isOver) {
        const { body } = await ask(QUESTION).catch(() => ({ body: {} }));
        if (!body?.question) return;
        const { id, ...question } = body.question;
        seen.push(question);
        await ask(ANSWER, { id, ...answerFor(question) });
      }
    };
    let socket;
    const run = async message => {
      socket ??= await harness.connect({ headers });
      return collectRun(socket, { sessionId, ...message });
    };
    return { ...{ harness, ask, calls, seen, gateway, run } };
  }
  const review = {
    ...{ action: 'run_pipeline', agentIds: ['appsec-code-reviewer'], provider: 'organization' },
    // What a page may still send with it: none of it is used.
    ...{ organization: 'org_other', apiKey: 'own-key', model: 'own' },
  };
  const answers = ({ kind }) => ({
    value: kind === 'chosen' ? { provider: 'claude', model: SETTINGS.model } : SETTINGS,
  });

  it('Scenario: Given a gateway that answers, when a review and a conversation run with the organization model, then they get its key and model alone, and the key is in no event, file or environment', async t => {
    const { harness, calls, seen, gateway, run } = await worker(t);
    void gateway(answers);
    const events = await run(review);
    events.push(
      ...(await run({ action: 'chat', question: 'Why?', provider: 'organization', model: 'own' })),
    );
    assert.deepEqual(
      calls.map(({ provider, key, model }) => [provider, key, model]),
      Array(calls.length).fill(['claude', MARKER, SETTINGS.model]),
      JSON.stringify(events),
    );
    const purposes = seen.filter(({ kind }) => kind === 'settings').map(({ purpose }) => purpose);
    assert.deepEqual([...new Set(purposes)], ['review', 'chat']);
    assert.ok(seen.every(question => Object.keys(question).join() === 'kind,purpose'));
    assert.equal(JSON.stringify(events).includes(MARKER), false);
    assert.equal(
      calls.some(({ environment }) => environment.includes(MARKER)),
      false,
    );
    const kept = filesUnder(harness.root).filter(file => fs.readFileSync(file).includes(MARKER));
    assert.deepEqual(kept, []);
  });

  it('Scenario: Given a gateway that refuses, when a review is started, then the page reads why, and no model is asked', async t => {
    const { calls, gateway, run } = await worker(t);
    const message = 'Acme does not allow its model on the web yet.';
    void gateway(() => ({ refusal: { message, status: 403, code: 'web_model_not_allowed' } }));
    assert.ok(JSON.stringify(await run(review)).includes(message));
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given a held question, when the worker is asked whether it is busy, then it is not; and only the gateway reaches the two routes', async t => {
    const { ask } = await worker(t);
    const held = ask(QUESTION);
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.deepEqual((await ask('/internal/activity')).body, { busy: false, working: false });
    for (const headers of [{}, { 'x-threatlint-worker': 'forged' }]) {
      assert.equal((await ask(QUESTION, undefined, headers)).status, 403);
      assert.equal((await ask(ANSWER, { id: 'x', value: {} }, headers)).status, 403);
    }
    assert.equal((await ask(ANSWER, { id: crypto.randomUUID(), value: {} })).status, 404);
    const newer = ask(QUESTION);
    assert.deepEqual((await held).body, { question: null });
    newer.catch(() => {});
  });

  it('Scenario: Given a Workbench that is no worker, when the two routes are asked for, then there are none', async t => {
    const harness = await startWorkbench(t, { env: { THREATLINT_PROFILE_WORKER: undefined } });
    assert.equal((await harness.api(QUESTION)).status, 404);
    assert.equal((await harness.api(ANSWER, { id: 'x', value: {} })).status, 404);
  });
});
