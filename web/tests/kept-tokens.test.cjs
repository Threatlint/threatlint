'use strict';

/**
 * Feature: the access token of a browser session's sign-in, in the memory of the web gateway
 * (lib/gateway/kept-tokens.cjs), over the real session store (lib/web-auth.cjs): how long it counts, and
 * that it ends with its session however that ends. What it is used for, and that nothing else ever has it, is
 * gateway-organization-connections.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createKeptTokens, KEPT_SECONDS, MAX_TOKEN } = require('../lib/gateway/kept-tokens.cjs');
const { createAuth } = require('../lib/web-auth.cjs');

const HOUR = 3_600_000;
const PERSON = Object.freeze({ issuer: 'https://tenant.auth0.test/', subject: 'github|1000001' });
const [ACME, BETA] = ['Acme', 'Beta'].map(name => ({
  ...{ slug: name.toLowerCase(), name, organizationId: `org_${name}` },
}));
const newToken = () => crypto.randomBytes(24).toString('base64url');
const requestOf = ({ token }) => ({ headers: { cookie: `threatlint_session=${token}` } });

/**
 * A store of sessions with the tokens of their sign-ins, and a clock. signIn(claims) is a session of the
 * person in Acme with a token that is kept: { session, token }. sweep() is the timer.
 */
function start(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-kept-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  let time = Date.now();
  let sweep;
  const timers = {
    setInterval(work) {
      sweep = work;
      return { unref() {} };
    },
    clearInterval: () => (sweep = null),
  };
  const now = () => time;
  const kept = createKeptTokens({ isLive: hash => auth.isLive(hash), now, timers });
  const auth = createAuth({ directory, now, onSessionEnded: kept.ended });
  function signIn(claims = {}) {
    const at = Math.floor(time / 1000);
    const session = auth.establish({ ...PERSON, company: ACME, expiresAt: time + 24 * HOUR });
    const token = newToken();
    kept.keep(session.tokenHash, {
      ...{ token, claims: { iat: at, exp: at + 86_400, ...claims } },
      expiresAt: session.expiresAt,
    });
    return { session, token };
  }
  return {
    ...{ auth, kept, directory, signIn },
    advance: ms => (time += ms),
    sweep: () => sweep(),
    isSwept: () => sweep === null,
  };
}

describe('Feature: the kept token of a sign-in', () => {
  it('Scenario: Given a sign-in, when time goes on, then its token counts for eight hours from when it was issued', t => {
    const { kept, signIn, advance } = start(t);
    const { session, token } = signIn();
    assert.equal(KEPT_SECONDS, 8 * 3600);
    advance(8 * HOUR - 1000);
    assert.equal(kept.tokenOf(session.tokenHash), token);
    advance(1000);
    assert.equal(kept.tokenOf(session.tokenHash), null);
  });

  it('Scenario: Given a token or a session that ends sooner, when it has, then the token counts no more', t => {
    const { auth, kept, signIn, advance } = start(t);
    const at = Math.floor(Date.now() / 1000);
    const { session } = signIn({ exp: at + 3600 });
    const short = auth.establish({ ...PERSON, expiresAt: Date.now() + HOUR });
    kept.keep(short.tokenHash, {
      ...{ token: newToken(), claims: { iat: at, exp: at + 86_400 }, expiresAt: short.expiresAt },
    });
    const both = [session, short];
    assert.ok(both.every(({ tokenHash }) => kept.tokenOf(tokenHash)));
    advance(HOUR + 1000);
    assert.ok(both.every(({ tokenHash }) => kept.tokenOf(tokenHash) === null));
  });

  it('Scenario: Given a token that is too old, too long or says no time, or a session that is over, when it is to be kept, then it is not, and the one before is forgotten', t => {
    const { auth, kept, signIn } = start(t);
    const at = Math.floor(Date.now() / 1000);
    const { session } = signIn();
    const claims = { iat: at, exp: at + 86_400 };
    for (const [what, more] of [
      ['too old', { claims: { ...claims, iat: at - KEPT_SECONDS } }],
      ['no time', { claims: { exp: at + 86_400 } }],
      ['expired', { claims: { ...claims, exp: at - 1 } }],
      ['too long', { token: 'x'.repeat(MAX_TOKEN + 1) }],
    ]) {
      const good = { token: newToken(), claims, expiresAt: session.expiresAt };
      kept.keep(session.tokenHash, good);
      assert.equal(kept.tokenOf(session.tokenHash), good.token);
      kept.keep(session.tokenHash, { ...good, ...more });
      assert.equal(kept.tokenOf(session.tokenHash), null, what);
    }
    auth.logout(requestOf(session));
    kept.keep(session.tokenHash, { token: newToken(), claims, expiresAt: session.expiresAt });
    assert.equal(kept.tokenOf(session.tokenHash), null, 'a session that is over');
  });

  for (const [what, end] of [
    ['signs out', ({ auth, session }) => auth.logout(requestOf(session))],
    ['is revoked', ({ auth }) => auth.revoke({ ...PERSON, organizationId: ACME.organizationId })],
    [
      'signs in more often than a person has sessions',
      ({ signIn }) => Array.from({ length: 20 }, () => signIn()),
    ],
  ])
    it(`Scenario: Given a person who ${what}, when their session has ended, then its token is forgotten at once`, t => {
      const context = start(t);
      const { session, token } = context.signIn();
      assert.equal(context.kept.tokenOf(session.tokenHash), token);
      end({ ...context, session });
      assert.equal(context.auth.isLive(session.tokenHash), false);
      assert.equal(context.kept.tokenOf(session.tokenHash), null);
      // Had it still been there, it would go to the next session.
      const { session: other } = context.signIn({ iat: 0 });
      context.kept.ended(session.tokenHash, other.tokenHash);
      assert.equal(context.kept.tokenOf(other.tokenHash), null);
    });

  it('Scenario: Given a session that is replaced, when another organization is opened, then the token goes on with the new one alone, for no longer', t => {
    const { auth, kept, signIn, advance } = start(t);
    const { session, token } = signIn();
    advance(5 * HOUR);
    const next = auth.replace(session.tokenHash, { company: BETA });
    assert.deepEqual(
      [session, next].map(({ tokenHash }) => kept.tokenOf(tokenHash)),
      [null, token],
    );
    advance(3 * HOUR);
    assert.equal(kept.tokenOf(next.tokenHash), null);
  });

  it('Scenario: Given a kept token, when the gateway starts again, then the session goes on without it, and no file ever had it', t => {
    const { kept, directory, signIn, isSwept } = start(t);
    const { session, token } = signIn();
    for (const file of fs.readdirSync(directory, { recursive: true }).map(String)) {
      const place = path.join(directory, file);
      if (fs.statSync(place).isFile())
        assert.equal(fs.readFileSync(place, 'utf8').includes(token), false, file);
    }
    kept.close();
    assert.equal(kept.tokenOf(session.tokenHash), null);
    assert.ok(isSwept(), 'the timer has ended');
    const again = createAuth({ directory });
    assert.equal(again.isLive(session.tokenHash), true);
  });

  it('Scenario: Given tokens that are over, when a minute has passed, then they are out of the memory', t => {
    const { kept, signIn, advance, sweep } = start(t);
    const { session: old } = signIn();
    advance(8 * HOUR);
    const { session, token } = signIn();
    sweep();
    advance(-1);
    assert.equal(kept.tokenOf(old.tokenHash), null, 'it does not come back with the clock');
    assert.equal(kept.tokenOf(session.tokenHash), token);
  });
});
