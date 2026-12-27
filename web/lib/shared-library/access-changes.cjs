'use strict';

/**
 * Telling whoever built the organization modules that a step may have changed who may do what in an
 * organization: a member's role, a removal, a leave, a deletion, the link to a GitHub organization. A
 * server has more sessions than the one that made the change, and ends or changes those of the others.
 * On a person's computer nobody listens.
 *
 *   createAccessChanges({ onAccessChanged, log }) -> { step(org) }
 *     onAccessChanged(org) gets the organization's id, not a person: one change can end the places of
 *     others too. The step answers once what it returns has ended. Its failure is only logged, because
 *     the change was made
 *   step(org) -> { make(work), told(promise) }
 *     make()   runs work, the one call that changes something, and answers or throws as it does
 *     told()   the outcome of promise, after onAccessChanged() when make() may have changed something:
 *              also when no answer came, as the project may have done it all the same
 */
const { HttpError } = require('../http.cjs');

/** The project, or the service before it, said no. */
const REFUSED = new Set(['forbidden', 'refused', 'rate_limited', 'unauthorized']);
/** PostgreSQL gave the call up (a lock wait, the statement timeout) and undid all of it. */
const ROLLED_BACK = new Set(['55P03', '57014']);

/** Whether what failed so was certainly not done. */
const isNotDone = error =>
  error instanceof HttpError || REFUSED.has(error?.kind) || ROLLED_BACK.has(error?.code);

function createAccessChanges({ onAccessChanged = null, log = message => console.error(message) }) {
  function step(org) {
    let mayBeDone = false;
    async function make(work) {
      try {
        const answer = await work();
        mayBeDone = true;
        return answer;
      } catch (error) {
        if (!isNotDone(error)) mayBeDone = true;
        throw error;
      }
    }
    async function tell() {
      if (!mayBeDone) return;
      try {
        await onAccessChanged(org);
      } catch (error) {
        log(
          `Shared library: what follows a changed access failed (${error?.code || error?.name}).`,
        );
      }
    }
    // finally() waits for tell(), and keeps the outcome.
    return { make, told: promise => (onAccessChanged ? promise.finally(tell) : promise) };
  }
  return { step };
}

module.exports = { createAccessChanges, ROLLED_BACK };
