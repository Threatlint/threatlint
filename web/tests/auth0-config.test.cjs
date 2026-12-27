'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  auth0Configuration,
  permittedSubject,
  recordedSubject,
} = require('../lib/auth0-config.cjs');
const origin = new URL('https://app.threatlint.dev');
const SSO_HIDDEN = 'SSO sign-in is hidden for now: the sign-in page does not offer sso.';

test('public Auth0 configuration defaults to advertising GitHub only', () => {
  const config = auth0Configuration(origin, {}, {});
  assert.deepEqual(config.enabledProviders, ['github']);
  assert.deepEqual(config.connections, { github: 'github' });
  assert.equal(config.redirectUri, 'https://app.threatlint.dev/');
});

test('a listed sso is accepted but hidden, with one log line; alone it fails startup', () => {
  const lines = [];
  const config = auth0Configuration(
    origin,
    {},
    {
      AUTH0_ENABLED_PROVIDERS: 'github, sso',
      AUTH0_GITHUB_CONNECTION: 'github-production',
    },
    line => lines.push(line),
  );
  assert.deepEqual(config.enabledProviders, ['github']);
  assert.deepEqual(lines, [SSO_HIDDEN]);
  assert.equal(config.connections.github, 'github-production');
  assert.throws(
    () => auth0Configuration(origin, { enabledProviders: ['sso'] }, {}),
    /SSO sign-in is hidden for now: add github to AUTH0_ENABLED_PROVIDERS/,
  );
});

test('unknown, empty and duplicate provider lists fail startup instead of advertising broken choices', () => {
  for (const value of [
    '',
    ' ',
    'github,',
    ',github',
    'github,github',
    'github,password',
    'GitHub',
    'x'.repeat(129),
  ]) {
    assert.throws(
      () => auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: value }),
      /AUTH0_ENABLED_PROVIDERS/,
    );
  }
  for (const enabledProviders of [[], ['github', 'github'], ['invalid'], 7, false]) {
    assert.throws(
      () => auth0Configuration(origin, { enabledProviders }, {}),
      /AUTH0_ENABLED_PROVIDERS/,
    );
  }
});

test('a provider list that still names Google, GitLab or Apple fails startup and says what to change', () => {
  for (const value of ['google', 'google,github', 'sso, google']) {
    assert.throws(
      () => auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: value }),
      /Google sign-in was removed: replace google with github in AUTH0_ENABLED_PROVIDERS/,
    );
  }
  for (const value of ['gitlab', 'github,gitlab,sso,anonymous'])
    assert.throws(
      () => auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: value }),
      /GitLab sign-in was removed: take gitlab out of AUTH0_ENABLED_PROVIDERS/,
    );
  for (const value of ['apple', 'github,apple,sso'])
    assert.throws(
      () => auth0Configuration(origin, {}, { AUTH0_ENABLED_PROVIDERS: value }),
      /Apple sign-in was removed: take apple out of AUTH0_ENABLED_PROVIDERS/,
    );
  assert.throws(
    () => auth0Configuration(origin, { enabledProviders: ['google'] }, {}),
    /Google sign-in was removed/,
  );
  assert.throws(
    () => auth0Configuration(origin, { enabledProviders: ['gitlab'] }, {}),
    /GitLab sign-in was removed/,
  );
});

test('a provider list that still names anonymous starts without it and says so once; alone it fails startup', () => {
  const start = (options, value) => {
    const lines = [];
    const config = auth0Configuration(origin, options, { AUTH0_ENABLED_PROVIDERS: value }, line =>
      lines.push(line),
    );
    return { config, lines };
  };
  for (const [options, value] of [
    [{}, 'github,sso,anonymous'],
    [{}, 'anonymous, github,anonymous,sso'],
    [{ enabledProviders: ['github', 'sso', 'anonymous'] }, undefined],
  ]) {
    const { config, lines } = start(options, value);
    assert.deepEqual(config.enabledProviders, ['github']);
    assert.doesNotMatch(JSON.stringify(config), /anonymous/);
    assert.deepEqual(lines, [
      'Anonymous access was removed: anonymous in AUTH0_ENABLED_PROVIDERS is ignored. Take it out of the list.',
      SSO_HIDDEN,
    ]);
  }
  assert.deepEqual(start({}, 'github').lines, []);
  for (const [options, value] of [
    [{}, 'anonymous'],
    [{ enabledProviders: ['anonymous'] }, undefined],
  ])
    assert.throws(
      () => start(options, value),
      /Anonymous access was removed: replace anonymous with github in AUTH0_ENABLED_PROVIDERS/,
    );
  assert.throws(() => start({}, 'github,anonymous,password'), /must list configured providers/);
});

test('Google and Apple subjects never sign in but saved ones stay readable; GitHub and custom social subjects sign in', () => {
  for (const subject of ['github|1', 'oauth2|example|12345', 'samlp|acme|1'])
    assert.equal(permittedSubject(subject), true, subject);
  for (const subject of ['google-oauth2|alice', 'apple|alice']) {
    assert.equal(permittedSubject(subject), false, subject);
    assert.equal(recordedSubject(subject), true, subject);
  }
  assert.equal(recordedSubject('github|1'), true);
  for (const subject of ['auth0|local', 'google-oauth2|', 'google-oauth2|a b', 'gitlab|1', ''])
    assert.equal(recordedSubject(subject), false, subject);
});
