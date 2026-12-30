'use strict';

const { HttpError } = require('../http.cjs');
const { createTurns } = require('../turns.cjs');
const { pausedAccess } = require('./membership.cjs');

/** The refusal of a request that was made in another profile than the session has now. */
const profileChanged = () =>
  Object.assign(new HttpError('Your active profile changed. Reload this page.', 409), {
    code: 'profile_changed',
  });

/**
 * Session liveness for the hosted gateway: the signed-in session with its current company, the
 * organization membership check cached for 5 s (also asked before a background library sync publishes
 * for a member), and the WebSocket tunnels that a 1 s sweep closes once their session or review
 * permission is gone. Revoking a session and closing its sockets is one responsibility, so both live here.
 * Work goes on without a socket (review sets, imports, jobs), so once a minute every running worker is
 * checked too. It is stopped when its person is no member of the company any more, and when they may only
 * view now and work still runs in it; a viewer's worker that only answers reads is left alone. A change
 * made on this gateway stops it at once (member-routes.cjs), but one made elsewhere, in Auth0 say, is
 * only seen here.
 *
 * With membership (membership.cjs) and freshness (github-freshness.cjs) the organizations are those of the
 * team library's Supabase project, and neither companies nor organizations is asked:
 *
 *   answer          session, requests    sockets             publishing   running worker
 *   member          stays                stay; closed for    yes, but     goes on; a viewer's working one
 *                                        a viewer            no viewer    is stopped
 *   suspended       stays, nothing       closed              no           ended once; a later one goes on
 *                   starts
 *   not accepted,   ends                 closed              no           stopped
 *   lost
 *   paused          stays, 409           closed              no           goes on, at most an hour
 *   none            stays, 503           closed when the     no           goes on, at most an hour
 *                                        last one is too old
 *
 * Nothing is published either for somebody who is signed in nowhere any more. A live session in another of
 * their organizations, or in none, is enough: who switches is still there. What waits goes once they are back.
 *
 * In a suspended organization a viewer is a viewer. The worker of an administrator or analyst is ended as soon
 * as anything here hears of the suspension, whatever it does: that stops the work in it, and with its memory go
 * the sign-ins to sources and the tracker rows it was handed. One that starts later holds none, as every
 * hand-over and start asks the same answers, so it is left alone for as long as the suspension goes on.
 *
 *   whileChanging(session, work)   a step that may change the session's own organization. The steps of one
 *       session take turns. Until it has ended the session is not ended for a loss: the step may be the
 *       person's own leave, and it says itself what comes next (organization-routes.cjs)
 *   isChanging(tokenHash)          whether such a step runs or waits
 *   endAccess(user, organizationId)   ends the person's sessions in the organization, but for those
 *   recheck(organizationId)        something changed there: whoever has an open socket, a running worker or
 *       a step is asked about at once, and what they lost is closed and stopped. It waits for the stops at
 *       most stopWaitMs. It never waits for a step or for the end of a module set, as a step waits for it
 *
 * isClosing is a function that reads the gateway's closing flag at call time. now is the clock (Date.now,
 * read at call time, unless a test injects one), sweepMs the tunnel sweep period (1000 ms)
 * and workCheckMs the worker check's (a minute); the gateway passes none of them.
 */
function createLiveSessions({
  auth,
  companies,
  organizations,
  access,
  workers,
  isClosing,
  now = () => Date.now(),
  sweepMs = 1000,
  workCheckMs = 60_000,
  membership = null,
  freshness = null,
  stopWaitMs = 5000,
}) {
  const tunnels = new Set();
  const membershipChecks = new Map();

  function activeSession(req) {
    const session = auth.authenticate(req);
    if (!session?.user.company) return session;
    if (membership) {
      const { user } = session;
      return { ...session, user: { ...user, company: membership.companyOf(user) } };
    }
    const company = companies.forOrganization(session.user.company.organizationId);
    return company ? { ...session, user: { ...session.user, company } } : null;
  }
  /** Whether identity is a member of organizationId, cached for 5 s (fresh asks Management again). */
  async function confirmedMember(identity, organizationId, fresh) {
    const key = JSON.stringify([identity?.issuer, identity?.subject, organizationId]);
    let check = membershipChecks.get(key);
    if (fresh || !check || check.expires <= now()) {
      if (!check?.pending) {
        for (const [entry, value] of membershipChecks)
          if (!value.pending && value.expires <= now()) membershipChecks.delete(entry);
        check = { expires: 0 };
        check.pending = organizations
          .member(identity, organizationId)
          .then(member => {
            check.member = member;
            check.expires = now() + 5000;
            return member;
          })
          .finally(() => {
            delete check.pending;
          });
        membershipChecks.set(key, check);
      }
    }
    return check.pending ? await check.pending : check.member;
  }

  // ── Organizations in Supabase ─────────────────────────────────────────────────────────────────

  const hasEnded = ({ access: answer }) => answer === 'lost' || answer === 'not_accepted';
  const takeTurn = createTurns();
  /** By token hash, the sessions with a step that runs or waits: { user, steps }. */
  const changing = new Map();
  const isChanging = tokenHash => changing.has(tokenHash);

  async function whileChanging({ tokenHash, user }, work) {
    const entry = changing.get(tokenHash) ?? { user, steps: 0 };
    entry.steps += 1;
    changing.set(tokenHash, entry);
    try {
      return await takeTurn(tokenHash, () => {
        // The step before it replaced the session, or it ended meanwhile.
        if (!auth.isLive(tokenHash)) throw profileChanged();
        return work();
      });
    } finally {
      entry.steps -= 1;
      if (!entry.steps) changing.delete(tokenHash);
    }
  }

  function endAccess(user, organizationId) {
    const identity = auth.identity(user.id);
    if (identity) auth.revoke({ ...identity, organizationId, except: new Set(changing.keys()) });
  }

  /** For checks without a request: a session store that cannot be written must not keep the rest going. */
  function tryEndAccess(user, organizationId) {
    try {
      endAccess(user, organizationId);
    } catch {
      /* The sessions stay, and every request and check refuses them again. */
    }
  }

  /** By person, the questions after a look at GitHub that run. */
  const looks = new Map();
  /** Has GitHub asked about a paused person, then the project once for all who wait. null: not asked. */
  function askAgain({ id }, organizationId) {
    if (!looks.has(id)) {
      const run = async () =>
        (await freshness.look(membership.numberOf(id)))
          ? membership.ask(id, organizationId, { fresh: true })
          : null;
      looks.set(
        id,
        run().finally(() => looks.delete(id)),
      );
    }
    return looks.get(id);
  }

  /** By profile, the end of its worker for the suspension that goes on: a promise. */
  const endings = new Map();
  /** What the project says of the person. When it is the first word of a suspension, their worker ends. */
  async function ask({ id, company }, organizationId, options) {
    const answer = await membership.ask(id, organizationId, options);
    // recheck() also asks about people who act in another organization or in none: that worker is not of this one.
    if (company?.organizationId === organizationId) hear(id, answer);
    return answer;
  }
  function hear(id, answer) {
    if (answer.access === 'paused') return;
    if (answer.access !== 'member' || !answer.suspended) return void endings.delete(id);
    if (answer.role === 'viewer' || endings.has(id) || isClosing()) return;
    // A worker that could not be stopped is tried again at the next answer.
    const again = () => workers.runningIds().includes(id) && endings.delete(id);
    endings.set(
      id,
      workers.stopProfile(id).then(isStopped => isStopped || again(), again),
    );
  }

  async function verifiedMember(req, { user, tokenHash }, fresh) {
    const { organizationId, name } = user.company;
    let answer = await ask(user, organizationId, { fresh });
    if (answer.access === 'paused') {
      answer = (await askAgain(user, organizationId)) ?? answer;
      hear(user.id, answer);
    }
    if (isClosing()) return null;
    // Read again: it may have ended meanwhile, and the answer has the organization's present name.
    if (answer.access === 'member') return activeSession(req);
    if (answer.access === 'paused') throw pausedAccess(name);
    const isStep = isChanging(tokenHash);
    endAccess(user, organizationId);
    if (isStep) throw profileChanged();
    return null;
  }

  async function mayPublishNow(user) {
    const { organizationId } = user.company;
    const answer = await ask(user, organizationId);
    if (isClosing()) return false;
    if (hasEnded(answer)) tryEndAccess(user, organizationId);
    const { access: standing, role, suspended } = answer;
    const isWriter = standing === 'member' && role !== 'viewer' && !suspended;
    return isWriter && auth.isSignedIn(user.id);
  }

  async function lostByNow(user) {
    const { organizationId } = user.company;
    const answer = await ask(user, organizationId).catch(() => null);
    if (answer && hasEnded(answer)) {
      tryEndAccess(user, organizationId);
      return 'membership';
    }
    if (answer?.access === 'member') return answer.role === 'viewer' ? 'review' : null;
    return membership.isOverdue(user.id, organizationId) ? 'membership' : null;
  }

  /** One socket, on its own: a slow answer about one organization holds up no other. */
  async function checkTunnel(tunnel) {
    const user = activeSession(tunnel.req)?.user;
    if (!user?.company) return;
    const { organizationId } = user.company;
    try {
      const answer = await ask(user, organizationId);
      if (hasEnded(answer)) tryEndAccess(user, organizationId);
    } catch {
      return; // The next sweep closes it once the last answer is too old.
    }
    if (tunnels.has(tunnel) && !mayReview(tunnel)) closeAndUntrack(tunnel);
  }

  async function recheck(organizationId) {
    membership.changed(organizationId);
    const isThere = user => user?.company?.organizationId === organizationId;
    const sockets = [...tunnels].filter(({ req }) => isThere(activeSession(req)?.user));
    const running = workers.runningIds().flatMap(id => {
      const lease = workers.leaseIfReady(id);
      lease?.release();
      return isThere(lease?.user) ? [lease.user] : [];
    });
    const people = [
      ...sockets.map(({ req }) => activeSession(req).user),
      ...running,
      // Whatever they have open: another browser of theirs may have this one.
      ...[...changing.values()].map(({ user }) => user),
    ];
    await Promise.all(
      [...new Map(people.map(user => [user.id, user])).values()].map(async user => {
        const answer = await ask(user, organizationId).catch(() => null);
        if (answer && hasEnded(answer)) tryEndAccess(user, organizationId);
      }),
    );
    for (const tunnel of sockets)
      if (tunnels.has(tunnel) && !mayReview(tunnel)) closeAndUntrack(tunnel);
    let timer;
    const late = new Promise(resolve => {
      timer = setTimeout(resolve, stopWaitMs);
    });
    const stops = running.flatMap(({ id }) => [endings.get(id), stopIfLost(id)]);
    await Promise.race([Promise.all(stops), late]);
    clearTimeout(timer);
  }

  // ── Every session ─────────────────────────────────────────────────────────────────────────────

  async function verifiedSession(req, { fresh = false } = {}) {
    if (isClosing()) return null;
    const session = activeSession(req);
    if (membership && session?.user.company) return verifiedMember(req, session, fresh);
    if (!session?.user.company || !organizations.available) return session;
    const identity = auth.identity(session.user.id),
      organizationId = session.user.company.organizationId;
    const member = await confirmedMember(identity, organizationId, fresh);
    if (isClosing()) return null;
    if (!member) {
      auth.revoke({ ...identity, organizationId });
      return null;
    }
    // A concurrent administrator removal may have revoked the cookie while the API call was in flight.
    return activeSession(req);
  }
  /**
   * Whether a background library sync (periodic or before retirement), which has no request, may still
   * publish user's reports. user is the profile the worker was last acquired for. A company member
   * passes the checks a request passes: the company is still registered and, with Auth0 organizations,
   * the same cached membership check. A lost membership revokes the member's sessions, as on a request.
   * A personal profile publishes only into its own scope. Never rejects: an unknown answer is false.
   */
  async function mayPublish(user) {
    try {
      if (isClosing() || typeof user?.id !== 'string') return false;
      if (!user.company) return true;
      if (membership) return await mayPublishNow(user);
      const organizationId = user.company.organizationId;
      if (!companies.forOrganization(organizationId)) return false;
      if (!organizations.available) return true;
      const identity = auth.identity(user.id);
      if (!identity) return false;
      const member = await confirmedMember(identity, organizationId, false);
      if (isClosing()) return false;
      if (!member) auth.revoke({ ...identity, organizationId });
      return member === true;
    } catch {
      return false;
    }
  }

  /**
   * What user, whom a worker runs for, has lost in their company: 'membership', 'review' (they may
   * only view), or null. An answer that cannot be had now counts as nothing lost: it never stops
   * anybody's work.
   */
  async function lostBy(user) {
    if (!user.company) return null;
    if (membership) return lostByNow(user);
    const { organizationId } = user.company;
    if (!companies.forOrganization(organizationId)) return 'membership';
    try {
      if (access.permissionsFor(user).permissions.review !== true) return 'review';
    } catch (error) {
      // 403 is a removed member; anything else is a role store that cannot be read.
      return error?.status === 403 ? 'membership' : null;
    }
    const identity = organizations.available && auth.identity(user.id);
    if (!identity) return null;
    return (await confirmedMember(identity, organizationId, false)) === false ? 'membership' : null;
  }
  async function stopIfLost(id) {
    const lease = workers.leaseIfReady(id);
    if (!lease) return;
    try {
      const lost = await lostBy(lease.user);
      const stops = lost === 'membership' || (lost === 'review' && (await workers.isWorking(id)));
      if (stops && !isClosing()) await workers.stopProfile(id);
    } catch {
      /* unknown: asked again at the next check */
    } finally {
      lease.release();
    }
  }
  let checkingWork = false;
  /** Stops every running worker whose person lost the company, or the right to the work in it. */
  async function stopLostWork() {
    if (checkingWork || isClosing()) return;
    checkingWork = true;
    try {
      if (membership) await Promise.all(workers.runningIds().map(stopIfLost));
      else for (const id of workers.runningIds()) await stopIfLost(id);
    } finally {
      checkingWork = false;
    }
    // GitHub may be slow, and the next check does not wait for it.
    if (freshness && !isClosing()) void freshness.round();
  }
  const workCheck = setInterval(() => stopLostWork().catch(() => {}), workCheckMs);
  workCheck.unref();

  let sweepingTunnels = false;
  /** Destroys one tunnel's socket and upstream and stops tracking it (the sweep). */
  function closeAndUntrack(tunnel) {
    tunnel.socket.destroy();
    tunnel.upstream?.destroy();
    tunnels.delete(tunnel);
  }
  /** Whether the tunnel's session may still review, by what is known at once. */
  function mayReview(tunnel) {
    try {
      const session = activeSession(tunnel.req);
      return !!session && access.permissionsFor(session.user).permissions.review;
    } catch {
      /* A broken role store cannot leave an existing socket authorized. */
      return false;
    }
  }
  async function expireTunnels() {
    // Local revocation/demotion must close sockets immediately, even during a slow tenant lookup.
    for (const tunnel of tunnels) if (!mayReview(tunnel)) closeAndUntrack(tunnel);
    if (membership) return void (await Promise.all([...tunnels].map(checkTunnel)));
    if (sweepingTunnels) return;
    sweepingTunnels = true;
    try {
      await Promise.all(
        [...tunnels].map(async tunnel => {
          let permitted = false;
          try {
            const session = await verifiedSession(tunnel.req);
            permitted = !!session && access.permissionsFor(session.user).permissions.review;
          } catch {}
          if (!permitted) closeAndUntrack(tunnel);
        }),
      );
    } finally {
      sweepingTunnels = false;
    }
  }
  const sweep = setInterval(expireTunnels, sweepMs);
  sweep.unref();
  /** The next verification of every identity asks Management again (after a membership change). */
  const forgetMemberships = () => membershipChecks.clear();
  /** Tracks a WebSocket tunnel for the sweep; the returned function stops tracking it. */
  function trackTunnel(tunnel) {
    tunnels.add(tunnel);
    return () => {
      tunnels.delete(tunnel);
    };
  }
  /** The tracked tunnels' upgrade requests, each with its session once admitted (a snapshot). */
  const liveTunnels = () => [...tunnels].map(tunnel => tunnel.req);
  /** Stops the periodic checks (gateway shutdown). */
  const stopSweep = () => {
    clearInterval(sweep);
    clearInterval(workCheck);
  };
  /**
   * Destroys every tracked socket and upstream at once, without verification (gateway shutdown). Unlike
   * closeAndUntrack it untracks none: each tunnel stays tracked until its owner's untrack runs.
   */
  function closeTunnels() {
    for (const tunnel of tunnels) {
      tunnel.socket.destroy();
      tunnel.upstream?.destroy();
    }
  }
  return {
    activeSession,
    verifiedSession,
    mayPublish,
    whileChanging,
    isChanging,
    endAccess,
    recheck,
    forgetMemberships,
    trackTunnel,
    liveTunnels,
    expireTunnels,
    stopLostWork,
    stopSweep,
    closeTunnels,
  };
}

module.exports = { createLiveSessions, profileChanged };
