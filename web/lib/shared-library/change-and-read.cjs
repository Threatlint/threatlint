'use strict';

/**
 * A change in an organization of the project, and what is read after it: the same for every way to ask
 * the project (organization-turns.cjs asks with the person's own session).
 *
 *   changeAndRead({ make, read, shown, afterChange, sayFailed }) -> read()'s answer after the change
 *     make()         sends the change
 *     read()         what the caller answers. When the project's answer was lost, that is the answer
 *                    only if shown(read()) finds that the change was made all the same; when the change
 *                    was made and cannot be read again, 503 list_not_read, so nobody takes it for one
 *                    that failed
 *     afterChange()  optional: what has to happen between the change and the answer
 *     sayFailed(doing, error)   logs it
 *   A read that says the access is over has changeMade: true on its error.
 *
 *   listNotRead()      that 503
 *   raisedCode(error)  the code of a refusal that the project's functions raised, or ''
 *   ACCESS_OVER        the codes that end the membership or the sign-in, as far as one call can tell
 */
const { HttpError } = require('../http.cjs');
const { SupabaseError } = require('./client.cjs');
const { ROLLED_BACK } = require('./access-changes.cjs');

const ACCESS_OVER = new Set(['not_member', 'not_accepted']);

const listNotRead = () =>
  Object.assign(
    new HttpError(
      'The change was made, but the list could not be read again. Load the list again shortly.',
      503,
    ),
    { code: 'list_not_read' },
  );

const isSignedOut = error => error instanceof SupabaseError && error.code === 'signed_out';

const raisedCode = error =>
  error?.kind === 'forbidden' || error?.kind === 'refused' ? error.code : '';

/** Whether the project may have done what was asked although no answer says so. */
const unclear = error =>
  error instanceof SupabaseError &&
  error.kind === 'unavailable' &&
  !isSignedOut(error) &&
  !ROLLED_BACK.has(error.code);

async function changeAndRead({ make, read, shown, afterChange, sayFailed }) {
  try {
    await make();
  } catch (error) {
    if (!unclear(error)) throw error;
    const answer = await read().catch(() => null);
    if (!answer || !shown(answer)) throw error;
    if (afterChange) await afterChange();
    return answer;
  }
  if (afterChange) await afterChange();
  try {
    return await read();
  } catch (error) {
    const code = raisedCode(error);
    if (ACCESS_OVER.has(code)) throw Object.assign(error, { changeMade: true });
    if (code === 'not_signed_in' || isSignedOut(error)) throw error;
    sayFailed('reading the list after a change', error);
    throw listNotRead();
  }
}

module.exports = { ACCESS_OVER, changeAndRead, listNotRead, raisedCode };
