'use strict';

/**
 * What the people of the web app may do in the organizations of the team library's Supabase project right
 * now. The project alone decides. The gateway asks it, and remembers an answer for a few seconds: one for
 * each person and organization, so two browsers of one person never disagree about a role.
 *
 *   createMembership({ link, auth, issuer, now, limits }) -> {
 *     ask(userId, organizationId, { fresh })   the answer, below. An answer younger than askAgainMs is
 *         given again, unless fresh. Rejects only with unknownAccess()
 *     permissionsFor(user)   { role, permissions } for rbac.cjs, at once. An administrator or analyst of a
 *         suspended organization has the permissions of a viewer, so whatever nobody thought of stays
 *         closed, with explanation, and suspended: { name } for requestRefusal() (permissions.cjs),
 *         which is for the gateway alone. It throws unknownAccess() without an answer that still counts,
 *         pausedAccess(), or 403
 *     companyOf(user)        the user's organization, with the name and address it has now
 *     isOverdue(userId, organizationId)   no answer that the person is a member for graceMs
 *     changed(organizationId)             something changed there: each person is asked about again, and
 *         what was asked before says nothing any more
 *     inUse(ms)              the GitHub account numbers of the people who were asked about within ms
 *     numberOf(userId)       a person's GitHub account number, or null for another sign-in }
 *   link is createProjectLink()'s, auth createAuth()'s, issuer the Auth0 tenant's.
 *
 * An answer: { access: 'member', role, suspended, slug, name }, or { access } alone with
 *   'not_accepted'   they are invited, or were removed and added again, and have not accepted
 *   'paused'         GitHub did not confirm for a while that they are still in the GitHub organization
 *   'lost'           they are no member, or the organization is gone
 * No answer is none of these: whatever fails is unknownAccess(), a 503. It never ends anybody's access, and
 * never gives it.
 *
 * The age of an answer is that of its question, so a slow one gives nobody more time. It counts for
 * countsMs. That is long enough for a second question when the first one hangs: asked again after
 * askAgainMs, given up after 3 seconds (project-link.cjs). An answer never takes the place of one to a later
 * question. After changed() the answers from before still count for those who may not wait, until they are
 * too old, but the next ask() asks.
 */
const { performance } = require('node:perf_hooks');
const { HttpError } = require('../http.cjs');
const { PERMISSIONS, ROLES, suspendedText } = require('../permissions.cjs');
const { validSlug } = require('../companies.cjs');
const { ORG_ID } = require('../shared-library/organization-state.cjs');
const { githubNumberOf } = require('../web-organizations/github-number.cjs');

const LIMITS = Object.freeze({
  askAgainMs: 3000,
  countsMs: 9000,
  graceMs: 60 * 60_000,
  /** How many answers are remembered: the ones that nobody asked for longest go first. */
  entries: 10_000,
});
/** As a session keeps it (companies.cjs). The project's names may be longer in UTF-16. */
const NAME_UNITS = 120;
const OUTSIDE = new Set(['not_accepted', 'paused', 'lost']);
const LOST = Object.freeze({ access: 'lost' });

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });

const unknownAccess = () =>
  Object.assign(
    refusal(
      'Your access to this organization cannot be checked just now. Try again shortly.',
      503,
      'access_unknown',
    ),
    { retryAfter: 5 },
  );

const pausedAccess = name =>
  refusal(
    `GitHub could not confirm that you are still a member of ${name}. Until it does, you cannot use it here. Try again shortly.`,
    409,
    'paused',
  );

function nameOf(value) {
  if (typeof value !== 'string') return null;
  let name = value.replace(/[\x00-\x1f\x7f]/g, '').trim();
  if (name.length > NAME_UNITS)
    name = name
      .slice(0, NAME_UNITS)
      .replace(/[\uD800-\uDBFF]$/, '')
      .trim();
  return name || null;
}

/** The project's answer, or null for one of another form. */
function answerOf(value) {
  if (OUTSIDE.has(value?.access)) return Object.freeze({ access: value.access });
  const { access, role, suspended, slug } = value ?? {};
  const name = nameOf(value?.name);
  const valid =
    access === 'member' &&
    ROLES.includes(role) &&
    typeof suspended === 'boolean' &&
    validSlug(slug) &&
    name;
  return valid ? Object.freeze({ access, role, suspended, slug, name }) : null;
}

function createMembership({ link, auth, issuer, now = () => performance.now(), limits = {} }) {
  const { askAgainMs, countsMs, graceMs, entries: most } = { ...LIMITS, ...limits };
  /**
   * By person and organization, the last asked ones last: { githubId, organizationId, answer, at (of its
   * question), applied (that question's number), staleAt (questions up to this number do not count),
   * pending: { serial, work } | null, member (the last such answer), memberAt, since, askedAt }.
   */
  const entries = new Map();
  /** Questions are numbered, so that comparing them does not depend on a clock. */
  let asked = 0;

  const numberOf = userId => githubNumberOf(auth.identity(userId), issuer);
  const keyOf = (githubId, organizationId) => `${githubId} ${organizationId}`;
  function known(userId, organizationId) {
    const githubId = numberOf(userId);
    return githubId ? entries.get(keyOf(githubId, organizationId)) : undefined;
  }

  function entryOf(githubId, organizationId) {
    const key = keyOf(githubId, organizationId);
    const entry = entries.get(key) ?? {
      ...{ githubId, organizationId, answer: null, at: 0, applied: 0, staleAt: 0, pending: null },
      ...{ member: null, memberAt: null, since: now() },
    };
    entry.askedAt = now();
    entries.delete(key);
    entries.set(key, entry);
    if (entries.size > most)
      for (const [old, { pending }] of entries)
        if (!pending && old !== key) {
          entries.delete(old);
          break;
        }
    return entry;
  }

  /** One question to the project. Its answer, or the newer one that there is by then. */
  function question(entry) {
    const serial = ++asked;
    const at = now();
    const mine = { serial, work: null };
    async function run() {
      let answer;
      try {
        answer = answerOf(await link.forPerson(entry.githubId).access(entry.organizationId));
      } catch {
        // Also a refusal of the database: it is about the gateway, not about the person.
        answer = null;
      }
      if (entry.pending === mine) entry.pending = null;
      if (serial <= entry.staleAt) return answerFor(entry);
      if (!answer) throw unknownAccess();
      if (serial > entry.applied) {
        Object.assign(entry, { answer, at, applied: serial });
        if (answer.access === 'member') Object.assign(entry, { member: answer, memberAt: at });
      }
      return entry.answer;
    }
    entry.pending = mine;
    mine.work = run();
    return mine.work;
  }

  function answerFor(entry) {
    const { answer, applied, staleAt, at, pending } = entry;
    if (answer && applied > staleAt && now() - at < askAgainMs) return answer;
    return pending && pending.serial > staleAt ? pending.work : question(entry);
  }

  async function ask(userId, organizationId, { fresh = false } = {}) {
    // The project calls a missing organization a lost one, and that would hide a mistake of ours.
    if (typeof organizationId !== 'string' || !ORG_ID.test(organizationId))
      throw new TypeError('An organization is required');
    const githubId = numberOf(userId);
    if (!githubId) return LOST;
    const entry = entryOf(githubId, organizationId);
    return fresh ? question(entry) : answerFor(entry);
  }

  function permissionsFor(user) {
    const { organizationId, name } = user.company;
    const entry = known(user.id, organizationId);
    const answer = numberOf(user.id) ? entry?.answer : LOST;
    if (!answer || (answer !== LOST && now() - entry.at > countsMs)) throw unknownAccess();
    if (answer.access === 'paused') throw pausedAccess(name);
    if (answer.access !== 'member')
      throw new HttpError('Your access to this organization ended.', 403);
    const { role, suspended } = answer;
    if (!suspended || role === 'viewer') return { role, permissions: PERMISSIONS[role] };
    return {
      ...{ role, permissions: PERMISSIONS.viewer, explanation: suspendedText(answer.name) },
      suspended: { name: answer.name },
    };
  }

  function companyOf(user) {
    const { slug, name } = known(user.id, user.company.organizationId)?.member ?? user.company;
    return { ...user.company, slug, name };
  }

  function isOverdue(userId, organizationId) {
    const entry = known(userId, organizationId);
    return Boolean(entry) && now() - (entry.memberAt ?? entry.since) > graceMs;
  }

  function changed(organizationId) {
    for (const entry of entries.values())
      if (entry.organizationId === organizationId) entry.staleAt = asked;
  }

  function inUse(ms) {
    const people = new Set();
    for (const { githubId, askedAt } of entries.values())
      if (now() - askedAt <= ms) people.add(githubId);
    return [...people];
  }

  return { ask, permissionsFor, companyOf, isOverdue, changed, inUse, numberOf };
}

module.exports = { createMembership, unknownAccess, pausedAccess };
