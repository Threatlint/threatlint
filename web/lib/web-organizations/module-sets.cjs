'use strict';

/**
 * The shared organization modules for the people of the web app: one set for each browser session, as the
 * desktop app has one for its computer. A set works for one GitHub account number and one browser session
 * from its first use to its end, and nothing in a request can change that.
 *
 *   createModuleSets({ link, names, lookup, project, tokenOf, onAccessChanged, pausedText, now, timers, log,
 *                      limits }) -> {
 *     setFor({ tokenHash, githubId, organization, isLive }) -> set
 *     end(tokenHash)     the browser session has ended: its set is closed, and what it knew is forgotten
 *     replace(tokenHash, next)   another browser session goes on for this one: what the person chose goes with it
 *     reset(tokenHash)   the set forgets which organization a step opened: the browser session did not change
 *     close() }
 *   link is createProjectLink()'s, names createGitHubNames()', lookup createGitHubLookup()'s.
 *   tokenHash, githubId, organization and isLive() come from the verified browser session.
 *   tokenOf(tokenHash) is the token of that session's sign-in while it counts for a change, else null
 *   (../gateway/kept-tokens.cjs)
 *   onAccessChanged(organization, tokenHash) is told of each change that may have ended somebody's access
 *   (../shared-library/access-changes.cjs), and in which session it was made
 *   pausedText(name) is the gateway's sentence for an organization that is paused
 *
 * set.shared is what the route modules take (sharedFor): status(), organizations, members, githubAccess, as
 * ../shared-library/index.cjs has them. Its status has the person and the organizations; what is about one
 * computer (publishing, consent, how the sign-in is kept) is not in it. set.openChange() says after a
 * step that another organization is open now (person-session.cjs).
 *
 * Bounds: a set without work that nobody used for idleMs is closed. What the person chose ("Not now", what
 * they are leaving) is kept for the browser session's next set. There are at most `sets`: the one that was
 * not used for longest goes first, and when all of them work it is 503.
 */
const { HttpError } = require('../http.cjs');
const { UNAVAILABLE } = require('../shared-library/session.cjs');
const { createOrganizations } = require('../shared-library/organizations.cjs');
const { createOrganizationMembers } = require('../shared-library/organization-members.cjs');
const {
  createGithubAccess,
  createGithubAccessCheck,
} = require('../shared-library/github-access.cjs');
const { createGitHubFinds } = require('./github-finds.cjs');
const { createPersonSession } = require('./person-session.cjs');

const LIMITS = Object.freeze({
  sets: 1000,
  idleMs: 10 * 60_000,
  sweepMs: 60_000,
  /** How long close() waits for the work of a set. */
  settleMs: 5000,
});

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });

function createModuleSets({
  link,
  names,
  lookup,
  project,
  tokenOf = () => null,
  onAccessChanged = async () => {},
  pausedText,
  now = Date.now,
  timers = { setTimeout, clearTimeout, setInterval, clearInterval },
  log = message => console.error(message),
  limits = {},
}) {
  const settings = { ...LIMITS, ...limits };
  const finds = createGitHubFinds({ lookup, now });
  /** By token hash, the last used ones last. */
  const sets = new Map();
  /** The records of browser sessions whose set was closed because nobody used it. */
  const kept = new Map();
  let closed = false;

  function build({ tokenHash, githubId, organization, isLive }) {
    const client = link.forPerson(githubId);
    const session = createPersonSession({
      ...{ client, names, project, githubId, organization, isLive, log },
      token: () => tokenOf(tokenHash),
      record: kept.get(tokenHash) ?? null,
    });
    kept.delete(tokenHash);
    const common = { session, client, now, log };
    const told = { ...common, onAccessChanged: org => onAccessChanged(org, tokenHash) };
    // The check first: it hears of a sync before the organizations do (../shared-library/index.cjs).
    const check = createGithubAccessCheck(common);
    const organizations = createOrganizations({ ...told, access: check, pausedText, timers });
    const members = createOrganizationMembers({
      ...{ ...told, organizations, lookup: finds.forPerson(githubId) },
    });
    const githubAccess = createGithubAccess({ ...told, organizations, check });
    const parts = [organizations, members, githubAccess];
    let running = 0;

    /** work as a step of this set, which is not closed while it runs. */
    const counted =
      work =>
      async (...args) => {
        // Before the modules say that they are closed: the person can do something about this one.
        if (!isLive()) throw refusal('Signed out: sign in again.', 409, 'not_signed_in');
        running++;
        try {
          return await work(...args);
        } finally {
          running--;
          set.usedAt = now();
        }
      };

    function status() {
      const who = session.pin();
      const known = session.known();
      const block = organizations.block();
      return {
        configured: true,
        project,
        method: 'github',
        state: who ? 'signed_in' : 'signed_out',
        schema: who ? '0004' : null,
        person: who ? { githubId, login: known?.login ?? null, name: known?.name ?? null } : null,
        active: Boolean(block?.active),
        ...(known ? { organizations: known.organizations } : {}),
        // Nothing waits: the web app keeps reports on the server.
        ...(block ? { organization: { ...block, waiting: [] } } : {}),
      };
    }

    const step = work =>
      counted(async (...args) => {
        await work(...args);
        return status();
      });
    /**
     * A call that needs to know what the person may do. Without an answer of the project the modules would
     * say that another organization is open.
     */
    const answered = work =>
      counted(async (...args) => {
        await session.load();
        if (session.pin() && !session.hasAnswer())
          throw refusal(UNAVAILABLE, 503, 'library_unavailable');
        return work(...args);
      });

    const shared = Object.freeze({
      status,
      organizations: Object.freeze({
        refresh: step(options => organizations.refresh(options)),
        create: step(options => organizations.create(options)),
        accept: step(org => organizations.accept(org)),
        decline: step(org => organizations.decline(org)),
        open: step(org => organizations.open(org)),
        leave: step(org => organizations.leave(org)),
        delete: answered(async options => {
          await organizations.deleteOrganization(options);
          return status();
        }),
        notNow: step(() => organizations.notNow()),
      }),
      members: Object.freeze(
        Object.fromEntries(
          ['list', 'find', 'add', 'invite', 'revoke', 'setRole', 'confirm', 'remove'].map(name => [
            name,
            answered(options => members[name](options)),
          ]),
        ),
      ),
      githubAccess: Object.freeze(
        Object.fromEntries(
          ['read', 'connect', 'setRole', 'disconnect'].map(name => [
            name,
            answered(options => githubAccess[name](options)),
          ]),
        ),
      ),
    });

    const set = {
      shared,
      openChange: session.openChange,
      githubId,
      organization,
      usedAt: now(),
      isWorking: () => running > 0,
      keptRecord: session.keptRecord,
      async close() {
        for (const part of parts) part.close();
        let timer;
        const late = new Promise(resolve => {
          timer = timers.setTimeout(resolve, settings.settleMs);
        });
        await Promise.race([Promise.all(parts.map(part => part.settle())), late]);
        timers.clearTimeout(timer);
        session.close();
      },
    };
    // The status shows 'checking' until it has an answer.
    counted(session.load)().catch(() => {});
    return set;
  }

  /** Closes the set of tokenHash, and remembers its record when keep says so. */
  function drop(tokenHash, { keep }) {
    const set = sets.get(tokenHash);
    if (!set) return null;
    sets.delete(tokenHash);
    if (keep) {
      kept.set(tokenHash, set.keptRecord());
      if (kept.size > settings.sets) kept.delete(kept.keys().next().value);
    }
    return set.close();
  }

  function sweep() {
    for (const [tokenHash, set] of sets) {
      const age = now() - set.usedAt;
      if (!set.isWorking() && (age < 0 || age > settings.idleMs))
        void drop(tokenHash, { keep: true });
    }
  }
  const sweeper = timers.setInterval(sweep, settings.sweepMs);
  sweeper?.unref?.();

  /** Makes room for one more set. */
  function makeRoom() {
    if (sets.size < settings.sets) return;
    for (const [tokenHash, set] of sets)
      if (!set.isWorking()) return void drop(tokenHash, { keep: true });
    throw refusal('Too many people are here just now. Try again shortly.', 503, 'busy');
  }

  /** At once, without waiting: two first requests of a browser session get the same set. */
  function setFor({ tokenHash, githubId, organization = null, isLive }) {
    if (closed) throw refusal(UNAVAILABLE, 503, 'library_unavailable');
    if (typeof tokenHash !== 'string' || !tokenHash)
      throw new TypeError('A verified browser session is required');
    let set = sets.get(tokenHash);
    if (set && (set.githubId !== githubId || set.organization !== organization))
      throw new Error('A browser session never changes its person or its organization');
    if (!set) {
      makeRoom();
      set = build({ tokenHash, githubId, organization, isLive });
    }
    set.usedAt = now();
    sets.delete(tokenHash);
    sets.set(tokenHash, set);
    return set;
  }

  async function end(tokenHash) {
    await drop(tokenHash, { keep: false });
    kept.delete(tokenHash);
  }

  function replace(tokenHash, next) {
    // Not awaited: the step that calls this is one of the set's own.
    void drop(tokenHash, { keep: true });
    const record = kept.get(tokenHash);
    kept.delete(tokenHash);
    if (record) kept.set(next, record);
  }

  const reset = tokenHash => void drop(tokenHash, { keep: true });

  async function close() {
    if (closed) return;
    closed = true;
    timers.clearInterval(sweeper);
    kept.clear();
    await Promise.all([...sets.keys()].map(tokenHash => drop(tokenHash, { keep: false })));
  }

  return { setFor, end, replace, reset, close };
}

module.exports = { createModuleSets };
