'use strict';

/**
 * The one queue of a sign-in: every sync and every organization step of a person runs in it, one after
 * another. The desktop's session (session.cjs, whose header has the rules for the work in it) and the web
 * app's (../web-organizations/person-session.cjs) both have one.
 *
 *   createSignInQueue({ isCurrent, signedOut, syncNow }) -> exclusive(who, work)
 *     isCurrent(who)          whether that sign-in still is the current one
 *     signedOut()             the error for one that is not
 *     syncNow(who, options)   a sync inside the queue
 *
 *   exclusive() runs work({ sync }) after everything queued before it for this sign-in, and answers what
 *   it does. The error of signedOut(), without running it, when the sign-in is replaced or gone before
 *   its turn. work must not await any other sync, nor exclusive(). A new sign-in has a queue of its own.
 */
function createSignInQueue({ isCurrent, signedOut, syncNow }) {
  /** tail settles with the last work of the sign-in epoch. */
  let queue = { epoch: 0, tail: Promise.resolve() };

  return function exclusive(who, work) {
    if (!isCurrent(who)) return Promise.reject(signedOut());
    if (queue.epoch !== who.epoch) queue = { epoch: who.epoch, tail: Promise.resolve() };
    const running = queue.tail.then(() => {
      if (!isCurrent(who)) throw signedOut();
      return work({ sync: options => syncNow(who, options) });
    });
    // The tail never rejects: a failed piece of work must not stop the ones after it.
    queue.tail = running.then(
      () => undefined,
      () => undefined,
    );
    return running;
  };
}

module.exports = { createSignInQueue };
