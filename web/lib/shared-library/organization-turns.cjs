'use strict';

/**
 * One call of the page for the open organization of a 0004 project, in the session's queue: what the
 * members (organization-members.cjs) and the configuration (organization-configuration.cjs) share.
 *
 *   createOrganizationTurns({ session, client, organizations, what, onAccessChanged, log })
 *     what names the callers in log lines ('members'). onAccessChanged is for callers whose changes
 *     say who may do what (access-changes.cjs): it is told of each one
 *   -> { requirePerson(), run(who, org, { step, login }, work), sayFailed(what, error), settle(), close() }
 *
 *   requirePerson()   the sign-in a call is for, or the refusal every organization step has in common
 *   run()             runs work(turn) while org is the open organization, else 409
 *                     organization_changed; so nothing is switched under it. turn is
 *     { who, org, open, call(function, args), sync(), change({ send, read, shown, own }) }
 *     sync()    never fails. It does not look at GitHub first (session.cjs githubAccess 'none')
 *     change()  sends a change and answers read() after it, as change-and-read.cjs says. own: the
 *               change is of the caller's own role, so a sync brings the status along
 *   Refusals are HttpErrors by organizationFailure() (organizations.cjs), whose step and login they
 *   are given. A refusal of the role syncs, so the status read next is right; one of the membership is
 *   only told as lost access once organizations.lostAccess() has confirmed it. When the membership is
 *   paused it is 409 paused (organizations.cjs), else 503, which says so when the access was confirmed,
 *   or list_not_read when it was the read after a change that was refused.
 *   settle()          resolves once the calls that run now have ended; never rejects
 *   close()           no further call. One already running goes on: settle() waits for it
 *
 * Log lines carry no username, number or token. Never call run() from inside session.exclusive(): it
 * waits for that queue.
 */
const { HttpError } = require('../http.cjs');
const { SupabaseError } = require('./client.cjs');
const { TEXTS, UNAVAILABLE } = require('./session.cjs');
const { confirmedAgain, organizationFailure } = require('./organizations.cjs');
const { createAccessChanges } = require('./access-changes.cjs');
const { ACCESS_OVER, changeAndRead, listNotRead, raisedCode } = require('./change-and-read.cjs');

function refusal(message, status, code) {
  return Object.assign(new HttpError(message, status), { code });
}

const signedOut = () => new SupabaseError('unavailable', 'signed_out', 'Not signed in');
const reasonOf = error => [error?.kind, error?.code].filter(Boolean).join(' ') || 'error';

function createOrganizationTurns({
  session,
  client,
  organizations,
  what,
  onAccessChanged = null,
  log = message => console.error(message),
}) {
  const changes = createAccessChanges({ onAccessChanged, log });
  const running = new Set();
  let closed = false;

  const sayFailed = (doing, error) =>
    log(`Shared library: ${doing} for ${what} failed (${reasonOf(error)}).`);

  function track(work) {
    running.add(work);
    const done = () => running.delete(work);
    work.then(done, done);
    return work;
  }

  async function requirePerson() {
    if (session.method !== 'github')
      throw refusal(TEXTS.wrong_method(session.method), 409, 'wrong_method');
    await session.load();
    if (closed) throw refusal(UNAVAILABLE, 503, 'library_unavailable');
    const who = session.pin();
    if (!who) throw refusal('Sign in to the shared library first.', 409, 'not_signed_in');
    if (session.schema() !== '0004')
      throw refusal('This team library has no organizations.', 409, 'no_organizations');
    return who;
  }

  function run(who, org, { step, login = null }, work) {
    let name = null;
    const changed = changes.step(org);
    const queued = session.exclusive(who, async ({ sync }) => {
      const open = organizations.active();
      if (open?.id !== org)
        throw refusal(
          'Another organization is open now. Load the page again.',
          409,
          'organization_changed',
        );
      name = open.name;
      const turn = {
        who,
        org,
        open,
        call: (method, args = {}) =>
          session.withTokenFor(who, token =>
            client.rpc(method, { p_org: org, ...args }, { token }),
          ),
        sync: () =>
          sync({ githubAccess: 'none' }).catch(error => sayFailed(`the sync after ${step}`, error)),
        change: ({ send, read, shown, own = false }) =>
          changeAndRead({
            make: () => changed.make(send),
            read,
            shown,
            afterChange: own ? turn.sync : undefined,
            sayFailed,
          }),
      };
      try {
        const answer = await work(turn);
        if (!session.isCurrent(who)) throw signedOut();
        return answer;
      } catch (error) {
        const code = raisedCode(error);
        // The record here says otherwise, or the project ends the sign-in: a sync settles both.
        if (code === 'not_signed_in' || (code === 'forbidden' && open.role === 'administrator'))
          await turn.sync();
        if (!session.isCurrent(who)) throw signedOut();
        throw error;
      }
    });
    const answered = queued.catch(async error => {
      const failure = organizationFailure(await confirmed(who, org, error), {
        step,
        name,
        login,
      });
      if (failure.code === 'library_unavailable') sayFailed(step, error);
      throw failure;
    });
    return track(changed.told(answered));
  }

  /** error, or what it is when it speaks of a lost access that the project does not confirm. */
  async function confirmed(who, org, error) {
    if (!ACCESS_OVER.has(raisedCode(error))) return error;
    // Outside the queue: it waits for its own turn there.
    const said = await organizations.lostAccess(org, who);
    if (said === 'lost') return error;
    if (!session.isCurrent(who)) return signedOut();
    if (said === 'kept') return error.changeMade ? listNotRead() : confirmedAgain();
    return (
      organizations.pausedRefusal(org) ??
      (error.changeMade ? listNotRead() : null) ??
      new SupabaseError('unavailable', 'not_confirmed', 'The project could not confirm it')
    );
  }

  return {
    requirePerson,
    run,
    sayFailed,
    settle: () => Promise.allSettled([...running]).then(() => undefined),
    close: () => {
      closed = true;
    },
  };
}

module.exports = { createOrganizationTurns, refusal, signedOut };
