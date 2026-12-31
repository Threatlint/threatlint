'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { companyMetadata } = require('./companies.cjs');
const { documentsOption } = require('./data/documents.cjs');
const COOKIE_NAME = 'threatlint_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
/** How long a sign-out with a replaced cookie ends the session that took its place. */
const SUCCESSOR_MS = 60_000;
/** How long a browser can still learn which organization its session was ended for. */
const LOSS_MS = 10 * 60_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const HEX_32 = /^[0-9a-f]{64}$/;
const HUMAN_SUBJECT = /^(?:github|waad|ad|adfs|samlp|oidc|oauth2)\|[^\x00-\x1f\x7f]+$/;
// Google and Apple sign-in were removed. Saved users of either still load and can be revoked, but never
// hold a session.
const RETIRED_SUBJECT = /^(?:google-oauth2|apple)\|[^\x00-\x1f\x7f]+$/;
// Anonymous workspaces were removed. The gateway itself vouched for them, under an issuer no Auth0 tenant
// can have. Saved ones still load and are never deleted, but no session opens them again.
const ANONYMOUS_ISSUER = 'https://anonymous.threatlint.invalid/';
const ANONYMOUS_SUBJECT =
  /^anonymous\|[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function anonymousIdentity(user) {
  return (
    user?.issuer === ANONYMOUS_ISSUER &&
    typeof user.subject === 'string' &&
    ANONYMOUS_SUBJECT.test(user.subject)
  );
}
function failure() {
  return Object.assign(new Error('A verified federated identity is required'), { status: 401 });
}
function validIssuer(value) {
  if (typeof value !== 'string' || value.length > 2048 || /[\s\x00-\x1f\x7f]/.test(value))
    return false;
  try {
    const url = new URL(value);
    return (
      url.protocol === 'https:' &&
      !!url.hostname &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash
    );
  } catch {
    return false;
  }
}
function validSubject(value, { recorded = false } = {}) {
  return (
    typeof value === 'string' &&
    value.length <= 1024 &&
    (HUMAN_SUBJECT.test(value) || (recorded && RETIRED_SUBJECT.test(value))) &&
    !value.toLowerCase().endsWith('@clients')
  );
}
function emailValue(value) {
  if (value === undefined || value === '') return '';
  if (typeof value !== 'string') throw failure();
  const email = value.trim().toLowerCase();
  if (
    email.length > 254 ||
    !/^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\.[^\s@\x00-\x1f\x7f]+$/.test(email)
  )
    throw failure();
  return email;
}
function displayValue(value) {
  if (value === undefined) return undefined;
  if (typeof value !== 'string') throw failure();
  return value
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .trim()
    .replace(/\s+/g, ' ')
    .slice(0, 80);
}
function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    ...(user.company ? { company: { ...user.company } } : {}),
  };
}
function tokenHash(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function requestToken(req) {
  const cookie = req?.headers?.cookie;
  if (typeof cookie !== 'string' || cookie.length > 16384) return null;
  const values = cookie
    .split(';')
    .map(part => part.trim())
    .filter(part => part.startsWith(`${COOKIE_NAME}=`));
  if (values.length !== 1) return null;
  const token = values[0].slice(COOKIE_NAME.length + 1);
  return TOKEN.test(token) ? token : null;
}

function cookieAttributes(secure) {
  return `Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
}
function sessionCookie(result, { secure = true } = {}) {
  if (!TOKEN.test(result?.token) || !Number.isFinite(result?.expiresAt))
    throw new TypeError('A valid session is required');
  return `${COOKIE_NAME}=${result.token}; ${cookieAttributes(secure)}; Expires=${new Date(result.expiresAt).toUTCString()}`;
}
function clearCookie({ secure = true } = {}) {
  return `${COOKIE_NAME}=; ${cookieAttributes(secure)}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`;
}

function validateState(value) {
  if (
    !value ||
    ![2, 3].includes(value.version) ||
    !Array.isArray(value.users) ||
    !Array.isArray(value.sessions)
  )
    throw new Error('Invalid identity store');
  const ids = new Set(),
    identities = new Set(),
    hashes = new Set();
  for (const user of value.users) {
    const company = user?.company === undefined ? undefined : companyMetadata(user.company);
    const identity = JSON.stringify([user?.issuer, user?.subject, company?.organizationId || null]);
    if (
      !user ||
      !UUID.test(user.id) ||
      !(
        (anonymousIdentity(user) && !company) ||
        (validIssuer(user.issuer) &&
          user.issuer !== ANONYMOUS_ISSUER &&
          validSubject(user.subject, { recorded: true }))
      ) ||
      emailValue(user.email) !== user.email ||
      typeof user.displayName !== 'string' ||
      !user.displayName ||
      user.displayName.length > 80 ||
      /[\x00-\x1f\x7f]/.test(user.displayName) ||
      (value.version === 2 && company) ||
      (company && company.name !== user.company.name) ||
      Object.keys(user).some(
        key => !['id', 'issuer', 'subject', 'email', 'displayName', 'company'].includes(key),
      ) ||
      ids.has(user.id) ||
      identities.has(identity)
    )
      throw new Error('Invalid identity store');
    ids.add(user.id);
    identities.add(identity);
  }
  for (const session of value.sessions) {
    if (
      !session ||
      !HEX_32.test(session.tokenHash) ||
      !ids.has(session.userId) ||
      !Number.isSafeInteger(session.expiresAt) ||
      hashes.has(session.tokenHash)
    )
      throw new Error('Invalid identity store');
    hashes.add(session.tokenHash);
  }
  // Version 2 users and sessions remain personal; upgrading never changes a profile UUID or directory.
  return { ...value, version: 3 };
}

/**
 * One gateway owns this identity store. establish() accepts only identity metadata already verified by
 * the gateway's OIDC SDK; it does not verify a JWT and must never be exposed as a client-facing API.
 * Identities are keyed by the exact issuer, subject and organization ID, never by email or company slug.
 * The gateway validates company membership from a verified JWT before passing registry metadata here.
 * A company slug or org_id received directly from a client grants no access. Legacy accounts.json is ignored.
 * identities.json is read and written through `documents` (the file adapter unless one is given).
 *
 * For organizations in Supabase (gateway/organization-routes.cjs):
 *   isLive(tokenHash)                 whether that session would still be accepted
 *   isSignedIn(userId)                whether the person of that profile has a live session, in whichever
 *                                     organization
 *   replace(tokenHash, { company })   ends a live session and starts one of the same person with another
 *                                     organization, or none, in one write. null when it is not live. The new
 *                                     one never lives longer, and the caller has checked the membership.
 *                                     For a minute, logout() with the replaced cookie ends the new one: the
 *                                     browser may not have it yet. The old cookie gives no access
 *   revoke({ …, except })             leaves the sessions whose token hashes are in the set except. For ten
 *                                     minutes it is known which organization all of them were in, those too
 *   accessEnded(req)                  that organization's name, for the request's own session once it has
 *                                     ended, or null. replace() forgets it: the person left by themselves
 *   forgetLoss(tokenHash)             the same for a browser that signs out: the next person there reads nothing
 *   onSessionEnded(tokenHash, next)   is told of each session that ended before its time, once that is saved,
 *                                     and of the one that replace() put in its place, or null
 */
function createAuth({
  directory,
  sessionTtlMs = SESSION_TTL_MS,
  now = Date.now,
  documents: documentsAdapter,
  onSessionEnded = () => {},
} = {}) {
  if (typeof directory !== 'string' || !directory)
    throw new TypeError('An identity storage directory is required');
  if (
    !Number.isSafeInteger(sessionTtlMs) ||
    sessionTtlMs < 1000 ||
    sessionTtlMs > 30 * 24 * 60 * 60 * 1000
  )
    throw new TypeError('Invalid session lifetime');
  const documents = documentsOption(documentsAdapter);
  const file = path.join(directory, 'identities.json');
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  let state = { version: 3, users: [], sessions: [] };
  try {
    const saved = documents.read(file);
    if (saved !== null) state = validateState(JSON.parse(saved));
  } catch {
    throw new Error('The identity store could not be read; original data was preserved');
  }

  /** Saves next. In it the session `by`, if any, has the place of `replaced`. */
  function persist(next, { replaced = null, by = null } = {}) {
    documents.write(file, `${JSON.stringify(next, null, 2)}\n`);
    const before = state.sessions;
    state = next;
    const left = new Set(next.sessions.map(session => session.tokenHash));
    for (const { tokenHash: hash } of before)
      if (!left.has(hash)) onSessionEnded(hash, hash === replaced ? by : null);
  }
  /** By token hash, the sessions replaced in the last minute: { next, userId, until }. */
  const successors = new Map();
  /** By token hash, the sessions of people who lost their organization: { name, until }. */
  const losses = new Map();
  const forgetLoss = hash => void losses.delete(hash);
  /** A new session for user. The one with replacedHash, if any, ends in the same write. */
  function issue(user, identityExpiry, nextUsers, replacedHash = null) {
    const current = now();
    const token = crypto.randomBytes(32).toString('base64url');
    const hash = tokenHash(token);
    const expiresAt = Math.min(identityExpiry, current + sessionTtlMs);
    const sessions = state.sessions.filter(
      item => item.expiresAt > current && item.tokenHash !== replacedHash,
    );
    // Bound active sessions per profile. Establishing a session retires the oldest excess sessions.
    const own = sessions.filter(item => item.userId === user.id);
    const retired = new Set(own.slice(0, Math.max(0, own.length - 19)).map(item => item.tokenHash));
    persist(
      {
        version: 3,
        users: nextUsers,
        sessions: [
          ...sessions.filter(item => !retired.has(item.tokenHash)),
          { tokenHash: hash, userId: user.id, expiresAt },
        ],
      },
      { replaced: replacedHash, by: hash },
    );
    return { user: publicUser(user), token, tokenHash: hash, expiresAt };
  }
  const userOf = ({ issuer, subject }, organizationId) =>
    state.users.find(
      item =>
        item.issuer === issuer &&
        item.subject === subject &&
        (item.company?.organizationId || null) === (organizationId || null),
    );
  /** The saved users with user in them, as a new one or in the place of the one with its ID. */
  const usersWith = user =>
    state.users.some(item => item.id === user.id)
      ? state.users.map(item => (item.id === user.id ? user : item))
      : [...state.users, user];
  function establish(input) {
    if (
      !input ||
      typeof input !== 'object' ||
      Array.isArray(input) ||
      !validIssuer(input.issuer) ||
      input.issuer === ANONYMOUS_ISSUER ||
      !validSubject(input.subject) ||
      !Number.isSafeInteger(input.expiresAt) ||
      input.expiresAt <= now()
    )
      throw failure();
    let company;
    try {
      company = input.company === undefined ? undefined : companyMetadata(input.company);
    } catch {
      throw failure();
    }
    const existing = userOf(input, company?.organizationId);
    const email = input.email === undefined ? existing?.email || '' : emailValue(input.email);
    const displayName =
      displayValue(input.displayName) || existing?.displayName || email || 'Threatlint user';
    const user = {
      id: existing?.id || crypto.randomUUID(),
      issuer: input.issuer,
      subject: input.subject,
      displayName: displayName.slice(0, 80),
      email,
      ...(company ? { company } : {}),
    };
    return issue(user, input.expiresAt, usersWith(user));
  }
  /** The live session with that token hash and its saved user, or null. */
  function sessionOf(hash) {
    const session = state.sessions.find(item => item.tokenHash === hash);
    if (!session || session.expiresAt <= now()) return null;
    const user = state.users.find(item => item.id === session.userId);
    // A session saved before its sign-in provider, or anonymous access, was removed ends here.
    return user && validSubject(user.subject) ? { session, user } : null;
  }
  function authenticate(req) {
    const token = requestToken(req);
    if (!token) return null;
    const hash = tokenHash(token);
    const live = sessionOf(hash);
    if (!live) return null;
    return { user: publicUser(live.user), tokenHash: hash, expiresAt: live.session.expiresAt };
  }
  const isLive = hash => sessionOf(hash) !== null;
  function isSignedIn(userId) {
    const person = identity(userId);
    if (!person) return false;
    const theirs = state.users.filter(
      ({ issuer, subject }) => issuer === person.issuer && subject === person.subject,
    );
    const profiles = new Set(theirs.map(({ id }) => id));
    return state.sessions.some(
      ({ userId: id, tokenHash: hash }) => profiles.has(id) && isLive(hash),
    );
  }
  function replace(hash, { company = null } = {}) {
    const live = sessionOf(hash);
    if (!live) return null;
    const { issuer, subject } = live.user;
    const metadata = company ? companyMetadata(company) : null;
    // Each sign-in renews the personal user, and with these organizations no other.
    const { displayName, email } = userOf(live.user, null) || live.user;
    const user = {
      id: userOf(live.user, metadata?.organizationId)?.id || crypto.randomUUID(),
      ...{ issuer, subject, displayName, email },
      ...(metadata ? { company: metadata } : {}),
    };
    const issued = issue(user, live.session.expiresAt, usersWith(user), hash);
    const next = issued.tokenHash;
    for (const [old, { until }] of successors) if (until <= now()) successors.delete(old);
    successors.set(hash, { next, userId: live.user.id, until: now() + SUCCESSOR_MS });
    forgetLoss(hash);
    return issued;
  }
  function successorOf(hash) {
    const successor = successors.get(hash);
    return successor && successor.until > now() ? successor : null;
  }
  /** The session that goes on for the one with that token hash: usually itself. */
  function latestOf(hash) {
    const successor = successorOf(hash);
    return successor ? latestOf(successor.next) : hash;
  }
  /** The user ID that the request's session had when it was replaced, or null: only for a sign-out. */
  function replacedProfile(req) {
    const token = requestToken(req);
    return (token && successorOf(tokenHash(token))?.userId) || null;
  }
  /** Ends the request's session and answers its token hash, or null without a well-formed cookie. */
  function logout(req) {
    const token = requestToken(req);
    if (!token) return null;
    const hash = latestOf(tokenHash(token));
    const sessions = state.sessions.filter(
      item => item.tokenHash !== hash && item.expiresAt > now(),
    );
    if (sessions.length !== state.sessions.length) persist({ ...state, sessions });
    return hash;
  }
  function identity(userId) {
    const user = state.users.find(item => item.id === userId);
    return user ? { issuer: user.issuer, subject: user.subject } : null;
  }
  function profile({ issuer, subject, organizationId }) {
    const user = userOf({ issuer, subject }, organizationId);
    return user ? publicUser(user) : null;
  }
  function accessEnded(req) {
    const token = requestToken(req);
    const hash = token && tokenHash(token);
    const loss = hash && losses.get(hash);
    return loss && loss.until > now() && !isLive(hash) ? loss.name : null;
  }
  function revoke({ issuer, subject, organizationId, except = new Set() }) {
    if (
      !validIssuer(issuer) ||
      !validSubject(subject, { recorded: true }) ||
      !/^org_[A-Za-z0-9]{1,128}$/.test(organizationId || '')
    )
      throw failure();
    const names = new Map(
      state.users
        .filter(
          user =>
            user.issuer === issuer &&
            user.subject === subject &&
            user.company?.organizationId === organizationId,
        )
        .map(user => [user.id, user.company.name]),
    );
    for (const [old, { until }] of losses) if (until <= now()) losses.delete(old);
    // Never by `except`, which has the sessions of other people too.
    for (const { userId, tokenHash: hash } of state.sessions)
      if (names.has(userId)) losses.set(hash, { name: names.get(userId), until: now() + LOSS_MS });
    const sessions = state.sessions.filter(
      session => !names.has(session.userId) || except.has(session.tokenHash),
    );
    if (sessions.length !== state.sessions.length) persist({ ...state, sessions });
  }
  return {
    ...{ establish, authenticate, isLive, isSignedIn, replace, replacedProfile },
    ...{ logout, identity, profile, revoke, accessEnded, forgetLoss },
  };
}

module.exports = { createAuth, sessionCookie, clearCookie, COOKIE_NAME };
