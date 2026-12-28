'use strict';

/**
 * Feature: what the web app needs to use the organizations of the team library's Supabase project
 * (lib/web-organizations/config.cjs), and who a signed-in person is to them (github-number.cjs).
 */
const crypto = require('node:crypto');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { webOrganizationsConfig } = require('../lib/web-organizations/config.cjs');
const { createGitHubFinds } = require('../lib/web-organizations/github-finds.cjs');
const { createGitHubNames, githubNumberOf } = require('../lib/web-organizations/github-number.cjs');

const PASSWORD = crypto.randomBytes(16).toString('hex');
const HOST = 'aws-0-eu-central-1.pooler.supabase.com';
const LOGIN = 'threatlint_gateway.abcdefghijklmnopqrst';
const urlOf = ({ login = LOGIN, password = PASSWORD, host = `${HOST}:5432`, rest } = {}) =>
  `postgresql://${login}:${password}@${host}/${rest ?? 'postgres?sslmode=verify-full'}`;
const envOf = (database = urlOf()) => ({
  THREATLINT_WEB_ORGANIZATIONS: 'supabase',
  THREATLINT_SUPABASE_URL: 'https://abcdefghijklmnopqrst.supabase.co',
  THREATLINT_SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_AAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB',
  THREATLINT_ORGANIZATIONS_DATABASE_URL: database,
});

describe('Feature: the settings', () => {
  it('Scenario: Given no choice, or auth0, when they are read, then the web app keeps its own organizations, whatever else is set', () => {
    for (const where of [undefined, '', 'auth0'])
      assert.equal(
        webOrganizationsConfig({ ...envOf('nonsense'), THREATLINT_WEB_ORGANIZATIONS: where }),
        null,
      );
    assert.throws(
      () => webOrganizationsConfig({ THREATLINT_WEB_ORGANIZATIONS: 'both' }),
      /must be auth0 or supabase/,
    );
  });

  it('Scenario: Given supabase and all settings, when they are read, then the database is one login with a checked certificate', t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-certificate-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const file = path.join(directory, 'ca.crt');
    fs.writeFileSync(file, '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n');
    const rest = `postgres?sslmode=verify-full&sslrootcert=${encodeURIComponent(file)}`;
    const env = envOf(urlOf({ rest, password: 'a%2Fb' }));
    const { host, confirmUrl, database } = webOrganizationsConfig(env);
    assert.deepEqual([host, confirmUrl], ['abcdefghijklmnopqrst.supabase.co', null]);
    const page = 'https://confirm.example.com/';
    const withPage = webOrganizationsConfig({ ...env, THREATLINT_CONFIRM_URL: page });
    assert.equal(withPage.confirmUrl, page);
    assert.deepEqual(database, {
      ...{ host: HOST, port: 5432, user: LOGIN, password: 'a/b', database: 'postgres' },
      ssl: { rejectUnauthorized: true, ca: fs.readFileSync(file, 'utf8') },
    });
    fs.writeFileSync(file, 'not a certificate');
    assert.throws(() => webOrganizationsConfig(envOf(urlOf({ rest }))), /no certificate/);
    fs.rmSync(file);
    assert.throws(() => webOrganizationsConfig(envOf(urlOf({ rest }))), /cannot be read/);
  });

  it('Scenario: Given a database on this computer, when no certificate is asked for, then it is used without one', () => {
    for (const [host, named] of [
      ['127.0.0.1:55432', '127.0.0.1'],
      ['localhost', 'localhost'],
      ['[::1]:5432', '::1'],
    ]) {
      const { database } = webOrganizationsConfig(envOf(urlOf({ host, rest: 'postgres' })));
      assert.deepEqual([database.host, database.ssl], [named, false]);
    }
  });

  for (const [what, url, said] of [
    ['is missing', '', /needs THREATLINT_ORGANIZATIONS_DATABASE_URL/],
    ['is no URL', `postgresql://${PASSWORD}`, /must name a host and a database/],
    ['is of another kind', `https://${LOGIN}:${PASSWORD}@${HOST}/postgres`, /postgresql:/],
    ['names no database', urlOf({ rest: '?sslmode=verify-full' }), /a host and a database/],
    ['is of an administrator', urlOf({ login: 'postgres' }), /sign in as threatlint_gateway/],
    ['is of a like name', urlOf({ login: 'threatlint_gateway2' }), /sign in as threatlint_gateway/],
    ['has no password', urlOf({ password: '' }), /password of threatlint_gateway/],
    ['is the transaction pooler', urlOf({ host: `${HOST}:6543` }), /session pooler/],
    ['has no certificate check', urlOf({ rest: 'postgres' }), /verify-full/],
    ['checks the certificate only', urlOf({ rest: 'postgres?sslmode=verify-ca' }), /verify-full/],
    ['checks nothing', urlOf({ rest: 'postgres?sslmode=no-verify' }), /verify-full/],
    [
      'says two things about it',
      urlOf({ rest: 'postgres?sslmode=verify-full&sslmode=disable' }),
      /more than once/,
    ],
    [
      'names another host in an option',
      urlOf({ rest: 'postgres?sslmode=verify-full&host=evil.example' }),
      /no option but/,
    ],
    [
      'has a relative certificate',
      urlOf({ rest: 'postgres?sslmode=verify-full&sslrootcert=ca.crt' }),
      /absolute path/,
    ],
    [
      'asks for no check here either',
      urlOf({ host: 'localhost', rest: 'postgres?sslmode=require' }),
      /verify-full/,
    ],
  ])
    it(`Scenario: Given a database URL that ${what}, when it is read, then the web app says so and never the password`, () => {
      assert.throws(
        () => webOrganizationsConfig(envOf(url)),
        error => {
          assert.match(error.message, said);
          assert.equal(error.message.includes(PASSWORD), false);
          return true;
        },
      );
    });

  it('Scenario: Given the project’s secret key on this server, when the settings are read, then the web app does not start and says which setting to remove, not its value; its own organizations do not mind', () => {
    const THREATLINT_SUPABASE_SECRET_KEY = crypto.randomBytes(16).toString('hex');
    const env = { ...envOf(), THREATLINT_SUPABASE_SECRET_KEY };
    assert.throws(
      () => webOrganizationsConfig(env),
      ({ message }) =>
        /Remove it.*settings of this server/.test(message) &&
        message.includes('THREATLINT_SUPABASE_SECRET_KEY') &&
        !message.includes(THREATLINT_SUPABASE_SECRET_KEY),
    );
    assert.equal(webOrganizationsConfig({ ...env, THREATLINT_WEB_ORGANIZATIONS: 'auth0' }), null);
    assert.ok(webOrganizationsConfig({ ...env, THREATLINT_SUPABASE_SECRET_KEY: ' ' }));
  });

  it('Scenario: Given supabase without its project, or with a secret key, when they are read, then it is refused', () => {
    const { THREATLINT_SUPABASE_URL: url, ...noUrl } = envOf();
    assert.ok(url);
    assert.throws(() => webOrganizationsConfig(noUrl), /URL/);
    const key = 'sb_secret_example';
    assert.throws(
      () => webOrganizationsConfig({ ...envOf(), THREATLINT_SUPABASE_PUBLISHABLE_KEY: key }),
      error => /secret key/.test(error.message) && !error.message.includes(key),
    );
  });
});

/**
 * The database takes a Supabase sign-in as the desktop app. Supabase sends one to the project's Site URL,
 * whoever began it, so the owner may never be told to set the web app there.
 */
describe('Feature: the owner keeps Supabase sign-ins away from the web app’s server', () => {
  const read = file => fs.readFileSync(path.join(__dirname, '../..', file), 'utf8');
  const readme = read('deploy/supabase/README.md');
  const partOf = heading => {
    const [, part] = readme.split(`\n### ${heading}\n`);
    assert.ok(part, heading);
    return part.split(/\n##+ /)[0];
  };

  it('Scenario: Given the README, when the owner sets the Site URL, then it is the project’s own address, there are no Redirect URLs, and both are checked against the web app’s address', () => {
    const steps = partOf('The Site URL');
    assert.match(steps, /Site URL:\*\* the project's own address, `https:\/\/<ref>\.supabase\.co`/);
    assert.match(steps, /\*\*Redirect URLs:\*\* none/);
    const [, challenge] = steps.match(/code_challenge=([\w-]+)'/);
    assert.ok(challenge.length >= 43, 'Supabase refuses a shorter one');
    assert.match(steps, /&redirect_to=https:\/\/<host of the web app>\//);
    assert.match(steps, /select created_at, referrer from auth\.flow_state/);
    assert.doesNotMatch(readme, /Site URL your web app/);
  });

  for (const heading of [
    "The organization's model in the web app (migration 0011)",
    'Connect the web gateway',
    'Move to the permanent project',
    'Turn it on',
  ])
    it(`Scenario: Given the README’s part “${heading}”, when it is followed, then it leads to the one place that says how`, () => {
      assert.match(partOf(heading), /\]\(#the-site-url\)/);
    });

  for (const [file, promise] of [
    ['deploy/supabase/organizations-contract.md', /they open no key that is not allowed/],
    ['docs/web-app.md', /no other saved key/],
    ['docs/web-app.md', /cannot allow it by itself/],
    ['docs/shared-library.md', /and no other of the organization/],
    ['docs/shared-library.md', /nobody who breaks into its server can open your keys/],
  ])
    it(`Scenario: Given ${file}, when it promises ${promise}, then it names the condition there`, () => {
      const lines = read(file).split('\n');
      const at = lines.findIndex(line => promise.test(line));
      assert.ok(at >= 0, 'the promise');
      assert.match(
        lines.slice(Math.max(0, at - 2), at + 1).join('\n'),
        /README\.md#the-site-url\)/,
      );
    });
});

describe('Feature: who a person is to the organizations', () => {
  const issuer = 'https://tenant.example/';

  it('Scenario: Given a verified sign-in, when its number is asked for, then only one with GitHub at our tenant has one', () => {
    assert.equal(githubNumberOf({ issuer, subject: 'github|583231' }, issuer), '583231');
    for (const identity of [
      null,
      { issuer: 'https://other.example/', subject: 'github|583231' },
      { issuer, subject: 'google-oauth2|583231' },
      { issuer, subject: 'samlp|acme|583231' },
      { issuer, subject: 'github|0583231' },
      { issuer, subject: 'github|583231 ' },
      { issuer, subject: 'github|583231\n' },
      { issuer, subject: 'github|octocat' },
      { issuer, subject: 'github|' },
      // JSON would change its last digits, and so the person.
      { issuer, subject: 'github|9007199254740993' },
      { issuer, subject: ['github|583231'].concat('x') },
    ])
      assert.equal(githubNumberOf(identity, issuer), null, JSON.stringify(identity));
    assert.equal(githubNumberOf({ subject: 'github|583231' }, undefined), null);
  });

  /** Names over a GitHub that gives result; asked lists the numbers it was asked for. */
  function namesOver(limits) {
    const github = { asked: [], result: 'found', gate: null };
    let time = Date.parse('2026-12-27T12:00:00Z');
    const lookup = {
      async findById(githubId) {
        github.asked.push(githubId);
        await github.gate;
        time += 1000;
        const account = { githubId, login: `user-${githubId}`, name: null };
        return github.result === 'found' ? { result: 'found', account } : { result: github.result };
      },
    };
    const names = createGitHubNames({ lookup, now: () => time, limits });
    return { github, names, advance: ms => (time += ms) };
  }
  const MINUTE = 60_000;
  const DAY = 24 * 60 * MINUTE;

  it('Scenario: Given a person, when their name is needed again, then GitHub is asked once a day, or when they press Refresh, and the time is that of the question', async () => {
    const { github, names, advance } = namesOver();
    assert.equal(await names.nameOf('1', 'none'), null);
    const first = await names.nameOf('1');
    assert.deepEqual(first, { login: 'user-1', name: null, freshAt: '2026-12-27T12:00:00.000Z' });
    advance(DAY - MINUTE);
    assert.deepEqual(await names.nameOf('1'), first);
    assert.equal(github.asked.length, 1);
    assert.notEqual((await names.nameOf('1', 'all')).freshAt, first.freshAt);
    await names.nameOf('1', 'all');
    assert.equal(github.asked.length, 2, 'not twice in a minute');
    advance(DAY + MINUTE);
    await names.nameOf('1', 'none');
    assert.equal(github.asked.length, 2);
    await names.nameOf('1');
    assert.equal(github.asked.length, 3);
  });

  it('Scenario: Given two questions at once, when GitHub is slow, then it is asked once', async () => {
    const { github, names } = namesOver();
    const answers = await Promise.all([names.nameOf('1'), names.nameOf('1', 'all')]);
    assert.equal(github.asked.length, 1);
    assert.deepEqual(answers[0], answers[1]);
  });

  it('Scenario: Given many people, or one who presses Refresh all the time, when the hour’s share is used up, then nobody is asked about until it is given back, and what is known stays', async () => {
    const { github, names, advance } = namesOver({ perHour: 6, perPerson: 3 });
    for (let n = 0; n < 5; n++) {
      assert.ok(await names.nameOf('1', 'all'));
      advance(2 * MINUTE);
    }
    assert.equal(github.asked.length, 3, 'one person');
    for (const githubId of ['2', '3', '4']) assert.ok(await names.nameOf(githubId));
    assert.equal(await names.nameOf('5'), null);
    assert.equal((await names.nameOf('1', 'all')).login, 'user-1');
    assert.equal(github.asked.length, 6);
    advance(61 * MINUTE);
    assert.ok(await names.nameOf('5'));
  });

  it('Scenario: Given six people who press Refresh all the time, when somebody new signs in, then GitHub is still asked about them', async () => {
    const { github, names, advance } = namesOver();
    for (let n = 0; n < 5; n++) {
      for (const githubId of ['1', '2', '3', '4', '5', '6']) await names.nameOf(githubId, 'all');
      advance(MINUTE);
    }
    assert.equal(github.asked.length, 20);
    assert.ok(await names.nameOf('7'));
  });

  it('Scenario: Given administrators who press Find all the time, when the hour’s share is used up, then they are limited without asking GitHub, others still find, and the usernames keep their part', async () => {
    let time = 0;
    const asked = [];
    const lookup = { find: async login => (asked.push(login), { result: 'unknown' }) };
    const finds = createGitHubFinds({ lookup, now: () => time });
    /** The answers person gets when they press Find times times. */
    async function press(person, times) {
      const { find } = finds.forPerson(person);
      const answers = [];
      for (let n = 0; n < times; n++) answers.push((await find(`${person}-${n}`)).result);
      return answers.filter(result => result === 'unknown').length;
    }
    assert.equal(await press('1', 40), 10, 'one person');
    assert.equal(await press('2', 40), 5, 'who has asked already leaves a part');
    assert.deepEqual([await press('3', 40), await press('4', 2)], [3, 2]);
    for (const person of ['5', '6', '7', '8']) await press(person, 40);
    assert.equal(asked.length, 25);
    assert.equal(await press('9', 1), 0);
    time += 60 * MINUTE;
    assert.equal(await press('1', 1), 1);
  });

  it('Scenario: Given GitHub that refuses or does not know the account, when a name is asked for, then it is unknown and never a failure, and a refusal gives GitHub a rest', async () => {
    const { github, names, advance } = namesOver();
    for (const result of ['unknown', 'not_a_person', 'unreachable', 'limited']) {
      github.result = result;
      assert.equal(await names.nameOf(String(github.asked.length + 1)), null, result);
    }
    github.result = 'found';
    assert.equal(await names.nameOf('9'), null, 'resting');
    advance(16 * MINUTE);
    assert.ok(await names.nameOf('9'));
    github.gate = Promise.reject(new Error('broken'));
    assert.equal(await names.nameOf('10'), null);
  });
});
