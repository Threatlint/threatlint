'use strict';

/**
 * One browser session of the web app as the shared organization modules need it: what
 * ../shared-library/session.cjs is on a person's computer. Who the person is, was settled when the web app
 * signed them in: a GitHub account number, fixed for the life of this object.
 *
 *   createPersonSession({ client, names, project, githubId, organization, record, isLive, token, log })
 *     client         the person's (project-link.cjs forPerson())
 *     names          createGitHubNames()'s (github-number.cjs)
 *     project        the project's host
 *     organization   the id of the organization that the browser session has open, or null
 *     record         keptRecord() of the last object for this browser session, or null
 *     isLive()       whether the browser session still counts: not signed out, replaced, revoked or expired
 *     token()        the access token of the person's sign-in while it counts for a change, else null
 *                    (../gateway/kept-tokens.cjs). It is asked for with each call, and never kept here
 *
 * - pin() and isCurrent() ask isLive() each time, and everything that waited asks again afterwards. So the
 *   work and the late answers of a session that has ended do nothing.
 * - The record of the person's organizations is in memory. Which one is open is the browser session's to
 *   say, because the person's worker and reports go by it: a new object always starts with that one, and
 *   never with the project's lastOrgId, which is the desktop app's.
 * - A step of the modules (open, create, accept, leave, "Not now") or a sync may change what is open here.
 *   openChange() says so afterwards: null, or { organization: id | null, isLost } with isLost for a loss
 *   that the person did not ask for. The gateway then replaces or ends the browser session
 *   (../gateway/organization-routes.cjs).
 *   Wait until the step has ended: it fails when its session goes before.
 * - load() runs the first sync, once. Without a record the person has just signed in, so that one looks at
 *   GitHub in full, as after a sign-in on a computer. hasAnswer() says whether the project ever answered one: before that
 *   nobody knows what the person may do.
 */
const { SupabaseError } = require('../shared-library/client.cjs');
const { createSignInQueue } = require('../shared-library/sign-in-queue.cjs');
const { emptyRecord, recordFrom } = require('../shared-library/organization-state.cjs');

const signedOut = () =>
  new SupabaseError('unavailable', 'signed_out', 'Not signed in to the shared library');
const reasonOf = error =>
  [error?.kind, error?.code].filter(Boolean).join(' ') || error?.name || 'error';

function createPersonSession({
  client,
  names,
  project,
  githubId,
  organization = null,
  record: before = null,
  isLive,
  token = () => null,
  log = message => console.error(message),
}) {
  /** The only sign-in there is here: another one gets an object of its own. */
  const person = Object.freeze({ userId: githubId, githubId, epoch: 1 });
  const listeners = { change: new Set(), synced: new Set(), person: new Set() };
  let record = recordFrom({ ...(before ?? emptyRecord()), active: organization });
  let accessCheck = null;
  let closed = false;
  let loading = null;
  /** What the last sync said of the person: { login, name, organizations: how many }, or null. */
  let known = null;

  const pin = () => (!closed && isLive() ? person : null);
  const isCurrent = who => Boolean(who) && who === pin();

  function requireCurrent(who) {
    if (!isCurrent(who)) throw signedOut();
  }

  function tell(kind, ...args) {
    for (const listener of [...listeners[kind]]) {
      try {
        listener(...args);
      } catch (error) {
        log(`Shared library: a listener of a web session failed (${reasonOf(error)}).`);
      }
    }
  }

  function subscribe(kind, listener) {
    if (typeof listener !== 'function') throw new TypeError('A listener is required');
    listeners[kind].add(listener);
    return () => listeners[kind].delete(listener);
  }

  /** The client names the person itself, and uses the token only for what needs it (project-link.cjs). */
  async function withTokenFor(who, work) {
    requireCurrent(who);
    try {
      return await work(token());
    } finally {
      // Also for a refusal, which then is not this session's any more.
      requireCurrent(who);
    }
  }

  const organizationRecord = who => (isCurrent(who) ? structuredClone(record) : null);

  function updateOrganizationRecord(who, change) {
    requireCurrent(who);
    record = recordFrom(change(organizationRecord(who))) ?? emptyRecord();
    tell('change');
    return organizationRecord(who);
  }

  // ── Syncs ─────────────────────────────────────────────────────────────────────────────────────

  async function lookAtAccess(who, githubAccess) {
    try {
      await accessCheck?.(who, githubAccess);
    } catch (error) {
      log(`Shared library: the work before a sync failed (${reasonOf(error)}).`);
    }
  }

  /** One sync inside the queue; its outcome goes to the onSynced listeners. Throws when it failed. */
  async function syncNow(who, { githubAccess = 'mine' } = {}) {
    // Both ask GitHub, for different things.
    const [name] = await Promise.all([
      names.nameOf(githubId, githubAccess),
      lookAtAccess(who, githubAccess),
    ]);
    let answer;
    try {
      answer = await withTokenFor(who, () => client.syncPerson(name ?? {}));
      if (String(answer?.person?.githubId) !== githubId)
        throw new SupabaseError('unavailable', 'bad_answer', 'The project named another person');
    } catch (error) {
      requireCurrent(who);
      tell('synced', { error }, who);
      tell('change');
      throw error;
    }
    const { login, name: called } = answer.person;
    known = {
      login: typeof login === 'string' ? login : null,
      name: typeof called === 'string' ? called : null,
      organizations: Array.isArray(answer.organizations) ? answer.organizations.length : 0,
    };
    tell('synced', { answer }, who);
    tell('change');
    return answer;
  }

  const exclusive = createSignInQueue({ isCurrent, signedOut, syncNow });

  /** A sync after everything queued; null when the session has ended. */
  async function syncMe(options) {
    const who = pin();
    if (!who) return null;
    try {
      return await exclusive(who, turn => turn.sync(options));
    } catch (error) {
      if (!isCurrent(who)) return null;
      throw error;
    }
  }

  /** Never fails: the modules say 'offline' then, and the page asks again. */
  function load() {
    loading ??= syncMe({ githubAccess: before ? 'mine' : 'all' }).then(
      () => undefined,
      error => log(`Shared library: the first sync of a session failed (${reasonOf(error)}).`),
    );
    return loading;
  }

  function openChange() {
    if (record.active === organization) return null;
    return {
      organization: record.active,
      isLost: record.active === null && record.lost !== null && record.lost.id === organization,
    };
  }

  return {
    method: 'github',
    load,
    pin,
    isCurrent,
    exclusive,
    withTokenFor,
    syncMe: () => syncMe(),
    organizationRecord,
    updateOrganizationRecord,
    schema: () => (pin() ? '0004' : null),
    status: () => ({ project }),
    onChange: listener => subscribe('change', listener),
    onSynced: listener => subscribe('synced', listener),
    onPerson: listener => subscribe('person', listener),
    /** work(pin, githubAccess) is awaited before each sync, inside the queue. */
    beforeSync(work) {
      if (typeof work !== 'function') throw new TypeError('The work before a sync is a function');
      accessCheck = work;
    },
    known: () => (pin() ? known : null),
    hasAnswer: () => known !== null,
    openChange,
    keptRecord: () => structuredClone(record),
    close() {
      closed = true;
      tell('person');
      for (const told of Object.values(listeners)) told.clear();
    },
  };
}

module.exports = { createPersonSession };
