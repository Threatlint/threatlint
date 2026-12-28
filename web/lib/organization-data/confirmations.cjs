'use strict';

/**
 * The confirmation page (deploy/supabase/organizations-contract.md §19), for whichever app asks: what
 * needs a person whom no server can stand in for is asked for here, and confirmed there. An app keeps a
 * request at the project and opens its link. The person signs in on the page itself, sees what the
 * project says it is, and confirms it or not. Nothing here confirms anything, and nothing here takes or
 * answers a secret.
 *
 *   createConfirmations({ access, page }) -> { ready(org), ask(org, kind, values), state(org, id),
 *                                              decline(org, id) }
 *     access   how this app asks the project for a person (connection-service.cjs)
 *     page     the address of the page (shared-library/config.cjs), or null for none
 *   confirmationsOf(place, page) -> the same four without org, and shown(), for a caller that asks the
 *     project already: place is what access.run() gives, of which only call() is used
 *
 *   ready()    whether there is a page and the project can keep requests (migration 0013). It asks the
 *              project each time, so one that is updated later needs no restart
 *   ask()      keeps a request of a kind of the project's confirmation_kind(). values are its texts, by
 *              name; one that is undefined is left out. The project refuses a secret among them. A
 *              refusal about what the request names is the caller's to tell
 *   state()    how a request of this person stands, decline() takes it back while it waits
 *   shown()    what a list says of the page: { confirmsOnPage: true, confirmationPage }, or nothing
 *
 * ask(), state() and decline() answer { id, kind, state, until, link }: state is 'waiting', 'confirmed',
 * 'declined' or 'expired', until the time a waiting one counts, and link the page with the id of the
 * request behind the #, and nothing else: what is confirmed is never in it.
 */
const { HttpError } = require('../http.cjs');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** The id of no request: gen_random_uuid() never makes it. */
const NO_REQUEST = '00000000-0000-0000-0000-000000000000';
const STATES = new Set(['waiting', 'confirmed', 'declined', 'expired']);

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });
const isRefused = (error, code) => error?.kind === 'refused' && error.code === code;
const gone = () =>
  refusal('This request is no longer there. Start again from the page.', 404, 'not_found');

/** Whether the project does not know the function that was called: it has no, or an older, migration. */
const isFunctionMissing = error => error?.code === 'PGRST202';

/** The HttpError for a refusal that is about the request, or error. */
function toldAs(error) {
  if (isFunctionMissing(error))
    return refusal(
      'This library cannot keep a request for the confirmation page yet. The library owner has to update it.',
      409,
      'library_outdated',
    );
  if (isRefused(error, 'invalid'))
    return refusal(
      'The team library did not accept this request. Nothing was changed. Load the page again, then try again.',
      400,
      'invalid',
    );
  return error;
}

function confirmationsOf(place, page) {
  const told = error => Promise.reject(toldAs(error));

  function answerOf(row) {
    const { id, kind, state, until } = row ?? {};
    // A link is only ever made of an id.
    if (!UUID.test(id) || !STATES.has(state))
      throw refusal('The team library gave no usable answer. Try again.', 503, 'bad_answer');
    return { id, kind, state, until, link: `${page}#${id}` };
  }

  function requirePage() {
    if (!page) throw refusal('This app has no confirmation page.', 409, 'no_confirmation_page');
  }
  /** One of the two calls about a request that there is. */
  const about = called => async id => {
    requirePage();
    if (typeof id !== 'string' || !UUID.test(id)) throw gone();
    const row = await place
      .call(called, { p_request: id.toLowerCase() })
      .catch(error => (isRefused(error, 'not_found') ? Promise.reject(gone()) : told(error)));
    return answerOf(row);
  };

  async function ready() {
    if (!page) return false;
    try {
      await place.call('confirmation_state', { p_request: NO_REQUEST });
      return true;
    } catch (error) {
      if (isFunctionMissing(error)) return false;
      if (isRefused(error, 'not_found')) return true;
      throw error;
    }
  }

  return {
    ready,
    async ask(kind, values) {
      requirePage();
      const texts = Object.entries(values).filter(([, value]) => value !== undefined);
      const args = {
        p_kind: kind,
        p_values: Object.fromEntries(texts.map(([name, value]) => [name, String(value)])),
      };
      return answerOf(await place.call('request_confirmation', args).catch(told));
    },
    state: about('confirmation_state'),
    decline: about('decline_confirmation'),
    shown: async () => ((await ready()) ? { confirmsOnPage: true, confirmationPage: page } : {}),
  };
}

function createConfirmations({ access, page }) {
  const step =
    name =>
    (org, ...args) =>
      access.run(org, name, place => confirmationsOf(place, page)[name](...args));
  return {
    ready: step('ready'),
    ask: step('ask'),
    state: step('state'),
    decline: step('decline'),
  };
}

module.exports = { createConfirmations, confirmationsOf };
