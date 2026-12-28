'use strict';

/**
 * What the team library's route modules share (lib/routes/shared-library.cjs,
 * lib/routes/shared-organizations.cjs and others): how a step answers. It is here because a route module
 * requires no other one, unless it mounts it (tests/architecture.test.cjs).
 *
 * A refused step answers { error, code } with its HTTP status: 409 shared_library_off when no team
 * library is configured, the step's own HttpError as it is, and 503 library_unavailable for anything
 * else, whose kind and code are logged and nothing more.
 */
const { handle, HttpError } = require('../http.cjs');

const OFF = 'No team library is configured for this Workbench.';
const UNREACHABLE =
  'The shared library could not be reached. Check your connection and try again shortly.';

function refusal(message, status, code) {
  return Object.assign(new HttpError(message, status), { code });
}

/** The answer for a failed step: a Workbench HttpError as it is, anything else 503 (logged). */
function answerable(error, log) {
  if (
    error instanceof HttpError &&
    Number.isInteger(error.status) &&
    error.status >= 400 &&
    error.status < 600
  )
    return error;
  log(
    `Shared library: a request failed (${[error?.kind, error?.code].filter(Boolean).join(' ') || error?.name || 'error'}).`,
  );
  return refusal(UNREACHABLE, 503, 'library_unavailable');
}

const bodyOf = req =>
  req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};

/**
 * step(work) is a route handler that answers what work(body, req, shared) does, as the header says.
 * sharedFor(req) answers what the steps of this request work with, or null when there is none: on a
 * person's computer the same for every request, on a server that of the person who sent it.
 */
function routeSteps(sharedFor, log) {
  return work =>
    handle(async req => {
      try {
        const shared = await sharedFor(req);
        if (!shared) throw refusal(OFF, 409, 'shared_library_off');
        return await work(bodyOf(req), req, shared);
      } catch (error) {
        throw answerable(error, log);
      }
    });
}

module.exports = { routeSteps, answerable, OFF, UNREACHABLE };
