'use strict';

/**
 * How a profile worker of the web gateway gets the model of the person's organization. A worker has no way
 * to the organizations, nor to the gateway: it keeps a question, and the gateway comes for it over the
 * worker's private transport (lib/gateway/organization-models.cjs), and brings the answer.
 *
 *   createModelQuestions({ timings }) -> { ask({ kind, purpose }), next(signal), answer(id, answer), close() }
 *     ask()      kind is 'chosen' or 'settings', purpose 'review' or 'chat'. The answer's value, or an
 *                HttpError: the gateway's refusal, or 503 when no answer came in time. A gateway without
 *                shared organizations never comes, and then there is no organization
 *     next()     the oldest question that nobody has fetched: { id, kind, purpose }, or null after a while,
 *                when signal ends, and when a newer call takes its place
 *     answer()   { value } or { refusal: { message, status, code } }. false for a question that is not open:
 *                each is answered once
 *     close()    no further question; the open ones are refused
 *   createWorkerModel(questions)   what createOrganizationModel() (organization-model.cjs) answers, for a
 *                worker. A question says nothing about whom it is for: the gateway knows whose worker this
 *                is, and nothing in here can choose another person or organization. So `work` does not
 *                count, and fromGateway says so to requireOrganization()
 *
 * An answer with the organization's key goes to the run that asked and is kept nowhere else: in no file, log
 * line or environment variable, and no route answers it.
 */
const crypto = require('node:crypto');
const { HttpError } = require('./http.cjs');
const { ANTHROPIC_API } = require('./model-catalog.cjs');
const { noOrganization } = require('./organization-model.cjs');

const TIMINGS = Object.freeze({
  /** How long a run waits for its answer. */
  answerMs: 60_000,
  /** How long the gateway's request is held while there is no question. */
  holdMs: 20_000,
  /** A gateway that did not come for this long after the first question never does. */
  silentMs: 5000,
});
const CODE = /^[a-z][a-z0-9_]{0,63}$/;
const MAX_TEXT = 1000;

const unanswered = () =>
  Object.assign(
    new HttpError(
      'The organization model could not be asked for just now. Try again shortly, or choose your own model in Settings.',
      503,
    ),
    { code: 'organization_model_unavailable' },
  );

/** The gateway's refusal as the error of the run that asked. */
function refusalFrom({ message, status, code } = {}) {
  const isWhole =
    typeof message === 'string' &&
    message.trim() &&
    message.length <= MAX_TEXT &&
    Number.isInteger(status) &&
    status >= 400 &&
    status < 600;
  if (!isWhole) return unanswered();
  return Object.assign(new HttpError(message, status), CODE.test(code) ? { code } : {});
}

function createModelQuestions({ timings = {} } = {}) {
  const { answerMs, holdMs, silentMs } = { ...TIMINGS, ...timings };
  /** By id: how each question that has no answer yet ends. */
  const open = new Map();
  /** The questions that the gateway has not fetched. */
  let waiting = [];
  /** Ends the gateway's held request with a question or null. */
  let held = null;
  let hasCome = false;
  let closed = false;

  function ask({ kind, purpose }) {
    if (closed) return Promise.reject(unanswered());
    const question = { id: crypto.randomUUID(), kind, purpose };
    return new Promise((resolve, reject) => {
      const end = (error, value) => {
        clearTimeout(late);
        clearTimeout(silent);
        open.delete(question.id);
        waiting = waiting.filter(each => each !== question);
        if (error) reject(error);
        else resolve(value);
      };
      const late = setTimeout(() => end(unanswered()), answerMs);
      const silent = setTimeout(() => !hasCome && end(noOrganization()), silentMs);
      open.set(question.id, end);
      if (held) held(question);
      else waiting.push(question);
    });
  }

  function next(signal) {
    hasCome = true;
    held?.(null);
    if (closed || signal?.aborted) return Promise.resolve(null);
    if (waiting.length) return Promise.resolve(waiting.shift());
    return new Promise(resolve => {
      const end = question => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', none);
        held = null;
        resolve(question);
      };
      const none = () => end(null);
      const timer = setTimeout(none, holdMs);
      signal?.addEventListener('abort', none, { once: true });
      held = end;
    });
  }

  function answer(id, { value, refusal } = {}) {
    const end = open.get(id);
    if (!end) return false;
    if (refusal || !value || typeof value !== 'object') end(refusalFrom(refusal ?? {}));
    else end(null, value);
    return true;
  }

  function close() {
    closed = true;
    held?.(null);
    for (const end of open.values()) end(unanswered());
  }

  return { ask, next, answer, close };
}

const isText = value => typeof value === 'string' && value !== '';

function createWorkerModel(questions) {
  return Object.freeze({
    fromGateway: true,
    /** The gateway answers GET /api/organization-model itself while an organization is open. */
    status: async () => ({ organization: null, model: null, problem: null, supported: false }),
    async chosen() {
      const { provider, model } = await questions.ask({ kind: 'chosen', purpose: 'review' });
      if (!isText(provider) || !isText(model)) throw unanswered();
      return { provider, model };
    },
    async settings({ purpose = 'review' } = {}) {
      const settings = await questions.ask({ kind: 'settings', purpose });
      if (![settings.provider, settings.model, settings.key].every(isText)) throw unanswered();
      // An administrator typed the address of a gateway for Claude: this server reaches it as it does
      // a model server that a person typed, never its own network.
      const pinned = settings.provider === 'claude' && settings.baseUrl !== ANTHROPIC_API;
      return { ...settings, pinned };
    },
    organizationChanged() {},
  });
}

module.exports = { createModelQuestions, createWorkerModel };
