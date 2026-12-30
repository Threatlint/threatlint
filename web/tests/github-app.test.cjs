'use strict';
/** GitHub App source: RS256 JWT, installation-token cache, settings routes, and Sources → GitHub. No real IDs, keys, or HTTP. */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.THREATLINT_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-home-'));
for (const name of [
  'THREATLINT_GITHUB_APP_ID',
  'THREATLINT_GITHUB_APP_INSTALLATION_ID',
  'THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE',
  'THREATLINT_GITHUB_API_URL',
])
  delete process.env[name];
const {
  createGitHubApp,
  appJwt,
  configPath,
  installationFor,
  installationAccountFor,
  clearInstallationTokens,
} = require('../lib/github-app.cjs');
const { MANAGED, NOT_LOGINS } = require('./helpers/github-logins.cjs');
const { createSourceService } = require('../lib/source-service.cjs');
const { temporaryDirectory, withEnvironment } = require('./helpers/fs-env.cjs');
const { noOrganization } = require('./helpers/saved-token-routes.cjs');
const { createWorkbench } = require('../server.js');

const APP_ID = '1000001',
  INSTALLATION_ID = '2000002';
const TOKEN = `ghs_${'T'.repeat(36)}`;
const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-app-key-'));
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KEY_FILE = path.join(keyDir, 'throwaway-app.pem');
const PEM = privateKey.export({ type: 'pkcs1', format: 'pem' });
fs.writeFileSync(KEY_FILE, PEM, { mode: 0o600 });
const CONFIG = {
  appId: APP_ID,
  installationId: INSTALLATION_ID,
  privateKeyFile: KEY_FILE,
  apiUrl: 'https://api.github.com',
};
const decode = part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));

function fakeGitHub({
  expiresAt = '2099-01-01T00:00:00Z',
  tokens = [TOKEN],
  account = 'example-org',
} = {}) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith(`/app/installations/${INSTALLATION_ID}`))
      return { ok: true, status: 200, json: async () => ({ account: { login: account } }) };
    if (url.endsWith('/access_tokens'))
      return {
        ok: true,
        status: 201,
        json: async () => ({
          token: tokens.length > 1 ? tokens.shift() : tokens[0],
          expires_at: expiresAt,
        }),
      };
    if (url.includes('/installation/repositories'))
      return {
        ok: true,
        status: 200,
        json: async () => ({ total_count: 3, repositories: [{ owner: { login: 'example-org' } }] }),
      };
    return { ok: false, status: 404, json: async () => ({}) };
  };
  return { fetch, calls };
}

describe('GitHub App JWT and tokens', () => {
  it('signs using a session-only Parameter Store PEM without persisting or returning it', async () => {
    process.env.THREATLINT_GITHUB_APP_PRIVATE_KEY = PEM;
    try {
      const [header, payload, signature] = appJwt({
        ...CONFIG,
        privateKeyFile: '',
        privateKeyEnvironment: true,
      }).split('.');
      assert.ok(
        crypto.verify(
          'RSA-SHA256',
          Buffer.from(`${header}.${payload}`),
          publicKey,
          Buffer.from(signature, 'base64url'),
        ),
      );
      const app = createGitHubApp({ fetch: fakeGitHub().fetch });
      assert.equal(
        (
          await app.installationToken({
            ...CONFIG,
            privateKeyFile: '',
            privateKeyEnvironment: true,
          })
        ).token,
        TOKEN,
      );
      assert.equal(JSON.stringify(app.publicStatus()).includes(PEM), false);
    } finally {
      delete process.env.THREATLINT_GITHUB_APP_PRIVATE_KEY;
    }
  });
  it('signs an RS256 JWT with iat backdated 60 s, exp within 10 minutes, and iss = App ID', () => {
    const now = 1_700_000_000_000;
    const [header, payload, signature] = appJwt(CONFIG, now).split('.');
    assert.deepEqual(decode(header), { alg: 'RS256', typ: 'JWT' });
    const claims = decode(payload);
    assert.equal(claims.iss, APP_ID);
    assert.equal(claims.iat, now / 1000 - 60);
    assert.ok(claims.exp > now / 1000 && claims.exp <= now / 1000 + 600);
    assert.ok(
      crypto.verify(
        'RSA-SHA256',
        Buffer.from(`${header}.${payload}`),
        publicKey,
        Buffer.from(signature, 'base64url'),
      ),
    );
  });

  it('exchanges the JWT for an installation token, caches it, and refreshes five minutes before expiry', async () => {
    const expires = Date.parse('2030-01-01T01:00:00Z');
    const github = fakeGitHub({
      expiresAt: '2030-01-01T01:00:00Z',
      tokens: [`ghs_first${'a'.repeat(30)}`, `ghs_second${'b'.repeat(30)}`],
    });
    let clock = expires - 3_600_000;
    const app = createGitHubApp({ fetch: github.fetch, now: () => clock });
    const first = (await app.installationToken(CONFIG)).token;
    clock = expires - 301_000;
    assert.equal((await app.installationToken(CONFIG)).token, first);
    assert.equal(github.calls.length, 1);
    assert.equal(
      github.calls[0].url,
      `https://api.github.com/app/installations/${INSTALLATION_ID}/access_tokens`,
    );
    assert.equal(github.calls[0].init.method, 'POST');
    assert.equal(github.calls[0].init.redirect, 'error', 'redirects are refused');
    assert.match(github.calls[0].init.headers.Authorization, /^Bearer ey/);
    clock = expires - 299_000;
    assert.notEqual((await app.installationToken(CONFIG)).token, first);
    assert.equal(github.calls.length, 2);
  });

  it('refuses a non-HTTPS API URL and reports rejected credentials without values', async () => {
    const app = createGitHubApp({
      fetch: async () => ({ ok: false, status: 401, json: async () => ({}) }),
    });
    await assert.rejects(
      app.installationToken({ ...CONFIG, apiUrl: 'http://api.github.com' }),
      /HTTPS API URL/,
    );
    await assert.rejects(
      app.installationToken(CONFIG),
      error =>
        /HTTP 401/.test(error.message) &&
        !error.message.includes(APP_ID) &&
        !error.message.includes(KEY_FILE),
    );
  });
});

describe('Feature: GitHub App API URLs follow the GitHub host rule and custom hosts are pinned', () => {
  const ENDPOINTS = JSON.parse(
    fs.readFileSync(
      path.join(__dirname, '..', '..', 'tests', 'fixtures', 'github-endpoints.json'),
      'utf8',
    ),
  );
  const ROW = { appId: APP_ID, installationId: INSTALLATION_ID, baseUrl: '', privateKey: PEM };

  it('Scenario: Given every refused API URL of the shared fixture, when a token is minted, then it is refused before any request', async () => {
    const github = fakeGitHub();
    const app = createGitHubApp({ fetch: github.fetch });
    // Saved values are trimmed and a blank one means github.com, so those cases do not apply here.
    const refused = ENDPOINTS.cases.filter(
      item => item.expected === null && item.input && item.input === item.input.trim(),
    );
    for (const { input } of refused)
      await assert.rejects(
        app.installationToken({ ...CONFIG, apiUrl: input }),
        /Configure a valid GitHub HTTPS API URL/,
        input,
      );
    assert.deepEqual(github.calls, []);
  });

  it('Scenario: Given a saved connection whose PEM is a string, when its token is minted twice and then cleared, then it signs without a key file, caches, and mints again', async () => {
    const github = fakeGitHub({ tokens: [`ghs_one${'a'.repeat(30)}`, `ghs_two${'b'.repeat(30)}`] });
    const first = await installationFor(ROW, { fetchImpl: github.fetch });
    assert.equal(first.token, `ghs_one${'a'.repeat(30)}`);
    assert.equal((await installationFor(ROW, { fetchImpl: github.fetch })).token, first.token);
    assert.equal(github.calls.length, 1);
    const [, payload, signature] = github.calls[0].init.headers.Authorization.slice(7).split('.');
    const [header] = github.calls[0].init.headers.Authorization.slice(7).split('.');
    assert.equal(decode(payload).iss, APP_ID);
    assert.ok(
      crypto.verify(
        'RSA-SHA256',
        Buffer.from(`${header}.${payload}`),
        publicKey,
        Buffer.from(signature, 'base64url'),
      ),
    );
    clearInstallationTokens(ROW);
    assert.equal(
      (await installationFor(ROW, { fetchImpl: github.fetch })).token,
      `ghs_two${'b'.repeat(30)}`,
    );
    await assert.rejects(
      installationFor({ ...ROW, privateKey: '' }, { fetchImpl: github.fetch }),
      /private key/,
    );
  });

  for (const [login, expected] of [
    ['second-org', 'second-org'],
    [MANAGED, MANAGED],
    ...NOT_LOGINS.map(login => [login, '']),
    ['https://evil.example/', ''],
  ])
    it(`Scenario: Given an installation on account ${JSON.stringify(login)}, when its account is asked twice and then cleared, then ${JSON.stringify(expected)} is answered from one request per mint`, async () => {
      const github = fakeGitHub({ account: login });
      const row = { ...ROW, installationId: INSTALLATION_ID };
      assert.equal(await installationAccountFor(row, { fetchImpl: github.fetch }), expected);
      assert.equal(await installationAccountFor(row, { fetchImpl: github.fetch }), expected);
      assert.equal(github.calls.length, 1);
      assert.match(github.calls[0].init.headers.Authorization, /^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
      clearInstallationTokens(row);
      await installationAccountFor(row, { fetchImpl: github.fetch });
      assert.equal(github.calls.length, 2);
    });

  for (const [address, allowPrivate, outcome] of [
    ['140.82.112.4', false, 'allowed'],
    ['10.0.0.5', true, 'allowed'],
    ['10.0.0.5', false, 'private'],
    ['127.0.0.1', true, 'refused'],
    ['169.254.169.254', true, 'refused'],
  ])
    it(`Scenario: Given a GitHub Enterprise Server App resolving to ${address} with private networks ${allowPrivate ? 'allowed' : 'refused'}, when a token is minted, then it is ${outcome}`, async () => {
      const github = fakeGitHub();
      const lookups = [];
      const lookup = async host => {
        lookups.push({ host, fetched: github.calls.length });
        return [{ address, family: 4 }];
      };
      const app = createGitHubApp({ fetch: github.fetch, lookup, allowPrivate });
      const minting = app.installationToken({
        ...CONFIG,
        apiUrl: 'https://github.example.com/api/v3',
      });
      if (outcome === 'allowed') {
        assert.equal((await minting).token, TOKEN);
        assert.equal(
          github.calls[0].url.startsWith('https://github.example.com/api/v3/app/'),
          true,
        );
      } else {
        await assert.rejects(minting, error =>
          outcome === 'private'
            ? error.status === 400 && /private network/.test(error.message)
            : error.status === 502,
        );
        assert.deepEqual(github.calls, []);
      }
      assert.deepEqual(lookups, [{ host: 'github.example.com', fetched: 0 }]);
    });

  it('Scenario: Given a github.com or GHE.com App, when a token is minted, then no name is looked up', async () => {
    for (const apiUrl of ['https://api.github.com', 'https://api.sample.ghe.com']) {
      const github = fakeGitHub();
      const lookup = async () => assert.fail('looked up a fixed GitHub host');
      await createGitHubApp({ fetch: github.fetch, lookup }).installationToken({
        ...CONFIG,
        apiUrl,
      });
      assert.equal(new URL(github.calls[0].url).origin, apiUrl);
    }
  });
});

describe('Workbench Sources with the GitHub App the CLI saved', () => {
  let checkoutAttempts = 0,
    rejectedCheckouts = 0;
  const checkoutDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-checkout-fixture-'));
  let wb, base;
  const github = fakeGitHub();
  const connected = [];
  before(async () => {
    // `threatlint github login` saved the App: only the key path is in the file.
    fs.mkdirSync(path.dirname(configPath()), { recursive: true });
    fs.writeFileSync(configPath(), JSON.stringify(CONFIG), { mode: 0o600 });
    const threatlintCli = async args => ({ code: 1, stdout: '', stderr: `unexpected ${args[0]}` });
    const scm = {
      list: () =>
        connected
          .filter(item => !item.closed)
          .map(({ id }) => ({
            id,
            provider: 'github',
            account: 'example-org',
            label: 'GitHub · example-org',
            host: 'github.com',
          })),
      connect: async input => {
        const item = { ...input, id: `00000000-0000-4000-8000-00000000000${connected.length}` };
        connected.push(item);
        return { id: item.id };
      },
      refreshCredential: async (id, { token }) => {
        const item = connected.find(entry => entry.id === id && !entry.closed);
        assert.ok(item);
        item.token = token;
        item.renewed = (item.renewed || 0) + 1;
        return { id };
      },
      checkout: async () => {
        checkoutAttempts++;
        if (rejectedCheckouts-- > 0)
          throw Object.assign(new Error('Synthetic revoked installation token'), {
            code: 'SCM_AUTHORIZATION_FAILED',
          });
        return { repoPath: checkoutDirectory };
      },
      disconnect: id => {
        const item = connected.find(entry => entry.id === id);
        if (item) item.closed = true;
        return !!item;
      },
    };
    wb = createWorkbench({
      storageDir: fs.mkdtempSync(path.join(os.tmpdir(), 'tl-')),
      integrations: { threatlintCli, fetchImpl: github.fetch },
      sourceManagers: scm,
    });
    await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${wb.server.address().port}`;
  });
  after(() => wb.close());
  const call = async (method, route, body) => {
    const response = await fetch(`${base}${route}`, {
      method,
      headers: { 'Content-Type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { status: response.status, text: await response.text() };
  };
  const assertNoSecrets = text => {
    for (const secret of [
      TOKEN,
      KEY_FILE,
      APP_ID,
      INSTALLATION_ID,
      'PRIVATE KEY',
      PEM.split('\n')[1],
    ])
      assert.ok(!text.includes(secret), `response leaks ${secret.slice(0, 12)}`);
    assert.ok(!/eyJ[\w-]+\.[\w-]+\.[\w-]+/.test(text), 'no JWT in a response');
  };

  it('connects Sources → GitHub with an installation token that never reaches the browser', async () => {
    const first = await call('GET', '/api/scm/connections');
    const second = await call('GET', '/api/scm/connections');
    assert.equal(
      connected.filter(item => !item.closed).length,
      1,
      'connected once while the token is fresh',
    );
    assert.equal(connected[0].provider, 'github');
    assert.equal(connected[0].tokenType, 'installation');
    assert.equal(connected[0].token, TOKEN);
    const [item] = JSON.parse(second.text);
    assert.equal(item.label, 'GitHub App · example-org');
    assertNoSecrets(first.text + second.text);
  });

  it('blocks an issuer that returns expired App credentials before checkout without losing the selected session', async t => {
    const previous = connected.find(item => !item.closed).id;
    t.mock.method(Date, 'now', () => Date.parse('2099-01-01T00:00:01Z'));
    const result = await call('POST', '/api/scm/checkout', {
      connectionId: previous,
      repositoryId: 'not-fetched',
      branch: 'main',
    });
    // The synthetic token issuer still returns an expired token: it must never reach checkout.
    assert.equal(result.status, 503, result.text);
    assert.equal(JSON.parse(result.text).code, 'SCM_SAVED_CREDENTIAL_UNAVAILABLE');
    assertNoSecrets(result.text);
  });

  it('automatically refreshes a revoked token and retries the same checkout only once without reselection', async () => {
    const previous = connected.find(item => !item.closed).id;
    rejectedCheckouts = 1;
    const result = await call('POST', '/api/scm/checkout', {
      connectionId: previous,
      repositoryId: 'selected-repository',
      branch: 'main',
    });
    assert.equal(result.status, 201, result.text);
    assert.equal(checkoutAttempts, 2);
    assert.equal(connected.find(item => !item.closed).id, previous);
    assertNoSecrets(result.text);
    rejectedCheckouts = 2;
    const denied = await call('POST', '/api/scm/checkout', {
      connectionId: previous,
      repositoryId: 'selected-repository',
      branch: 'main',
    });
    assert.equal(denied.status, 400, denied.text);
    assert.equal(checkoutAttempts, 4, 'a denied retry must not loop');
  });

  it('explicit reconnect mints a new token while retaining the session and saved App configuration', async () => {
    const before = github.calls.filter(item => item.url.endsWith('/access_tokens')).length;
    const previous = connected.find(item => !item.closed).id;
    const result = await call('POST', '/api/scm/reconnect', { provider: 'github' });
    assert.equal(result.status, 200, result.text);
    const app = JSON.parse(result.text).find(item => item.source === 'GitHub App');
    assert.equal(app.connected, true);
    assert.equal(app.id, previous);
    assert.equal(
      github.calls.filter(item => item.url.endsWith('/access_tokens')).length,
      before + 1,
    );
    assert.ok(fs.existsSync(configPath()), 'reconnect keeps the saved App');
    assertNoSecrets(result.text);
    assert.equal(
      (await call('POST', '/api/scm/reconnect', { provider: 'azure-devops' })).status,
      400,
    );
  });

  for (const { apiUrl, provider, asked, ask } of [
    {
      apiUrl: 'https://api.example.ghe.com',
      provider: 'github-enterprise-cloud',
      asked: 'listed',
      ask: () => call('GET', '/api/scm/connections'),
    },
    {
      apiUrl: CONFIG.apiUrl,
      provider: 'github',
      asked: 'reconnected',
      ask: () => call('POST', '/api/scm/reconnect', { provider: 'github' }),
    },
  ])
    it(`Scenario: Given a session of the App, when the CLI saves the App of ${new URL(apiUrl).host} and sources are ${asked}, then the old session ends without a new token and that host gets its own`, async () => {
      const old = connected.find(item => !item.closed);
      const renewed = old.renewed;
      fs.writeFileSync(configPath(), JSON.stringify({ ...CONFIG, apiUrl }), { mode: 0o600 });
      const result = await ask();
      assert.equal(result.status, 200, result.text);
      const [live, ...more] = connected.filter(item => !item.closed);
      assert.deepEqual([old.closed, old.renewed, more], [true, renewed, []]);
      assert.deepEqual(
        [live.provider, live.baseUrl],
        [provider, provider === 'github' ? undefined : apiUrl],
      );
      assertNoSecrets(result.text);
    });

  it('Scenario: Given the CLI removed its App, when sources are listed, then the App connection is closed and the Workbench has no settings route for it', async () => {
    fs.rmSync(configPath());
    const listed = await call('GET', '/api/scm/connections');
    assert.equal(listed.status, 200, listed.text);
    assert.equal(connected.filter(item => !item.closed).length, 0);
    assert.ok(fs.existsSync(KEY_FILE), 'the key file is left in place');
    for (const method of ['GET', 'POST', 'DELETE'])
      assert.equal((await call(method, '/api/github/settings')).status, 404);
  });
});

/** A row of Integrations that connects itself when sources are listed. */
const AZURE_ROW = {
  id: 'azure-row',
  kind: 'scm',
  provider: 'azure-devops',
  enabled: true,
  organization: 'contoso',
  token: 'test-azure-token',
};

describe('Feature: the App the CLI saved connects once at a time, and never for an open organization', () => {
  /**
   * A source service whose second connection waits for release(), because the CLI saved another App. gitlab(baseUrl)
   * is `threatlint gitlab login`; asked are the arguments of each CLI call, activated the rows of Integrations.
   */
  async function changedApp(t) {
    withEnvironment(t, { THREATLINT_HOME: temporaryDirectory(t, 'threatlint-home-') });
    const saved = apiUrl => fs.writeFileSync(configPath(), JSON.stringify({ ...CONFIG, apiUrl }));
    const commands = [];
    const activated = [];
    let gitlab = [];
    let live = [];
    let made = 0;
    let organization = null;
    const rows = [];
    const waiting = Promise.withResolvers();
    const started = Promise.withResolvers();
    const scm = {
      list: () => live,
      connect: async ({ provider, baseUrl }) => {
        const id = `session-${++made}`;
        if (made === 2) {
          started.resolve();
          await waiting.promise;
        }
        const account = provider === 'gitlab' ? new URL(baseUrl).host : 'example-org';
        live.push({ id, provider, account });
        return { id };
      },
      disconnect: id => {
        live = live.filter(item => item.id !== id);
      },
      repositories: async id => ({ id }),
    };
    const sources = createSourceService({
      ...noOrganization(scm),
      store: { scope: () => organization },
      scm,
      activateSavedSource: async ({ connectionId }) => activated.push(connectionId),
      ownSources: () => !organization,
      openOrganization: () => organization,
      integrations: {
        managedSources: () => rows,
        threatlintCli: async args => {
          commands.push(args.join(' '));
          await new Promise(resolve => setTimeout(resolve, 5));
          if (args[1] === 'token') return { code: 0, stdout: 'test-gitlab-token' };
          return {
            code: 0,
            stdout: JSON.stringify({ targets: args[0] === 'gitlab' ? gitlab : [] }),
          };
        },
        githubApp: {
          installationToken: async () => ({ token: TOKEN, expiresAt: Date.now() + 3_600_000 }),
        },
      },
    });
    saved(CONFIG.apiUrl);
    await sources.list();
    commands.length = 0;
    rows.push(AZURE_ROW);
    saved('https://api.example.ghe.com');
    const asked = sources.repositories('session-1');
    await started.promise;
    return {
      sources,
      asked,
      commands,
      activated,
      live: () => live.map(item => item.id),
      release: waiting.resolve,
      gitlab: baseUrl => {
        gitlab = [{ provider: 'gitlab', baseUrl }];
      },
      open: () => {
        organization = 'org-1';
        sources.dropUnused();
      },
    };
  }

  it('Scenario: Given another App is connecting, when an organization is opened first, then the call is refused and no connection of the person stays', async t => {
    const { asked, live, release, open } = await changedApp(t);
    open();
    release();
    await assert.rejects(asked, { code: 'SCM_SAVED_CREDENTIAL_UNAVAILABLE' });
    assert.deepEqual(live(), []);
  });

  it('Scenario: Given another App is connecting, when sources are listed meanwhile, then both use that one connection and the listed one can be used', async t => {
    const { sources, asked, live, release } = await changedApp(t);
    const listing = sources.list();
    // Time for a second connection of its own, which there must not be.
    await new Promise(resolve => setTimeout(resolve, 20));
    release();
    await assert.rejects(asked, { code: 'SCM_CREDENTIALS_REFRESHED' });
    assert.deepEqual(
      (await listing).map(item => item.id),
      ['session-2'],
    );
    assert.deepEqual(live(), ['session-2']);
    assert.deepEqual(await sources.repositories('session-2'), { id: 'session-2' });
  });

  it('Scenario: Given sources are listed while another App is connecting, when an organization is opened first, then nothing else the person saved is read or connected', async t => {
    const { sources, asked, commands, activated, live, release, open } = await changedApp(t);
    const listing = sources.list();
    open();
    release();
    await assert.rejects(asked, { code: 'SCM_SAVED_CREDENTIAL_UNAVAILABLE' });
    assert.deepEqual([await listing, live(), activated, commands], [[], [], [], []]);
  });

  it('Scenario: Given a reconnect waits for another App, when sources are listed meanwhile, then a new GitLab login is connected once', async t => {
    const { sources, asked, commands, release, gitlab } = await changedApp(t);
    gitlab('https://gitlab.example.test');
    const reconnecting = sources.reconnect({ provider: 'github' });
    const listing = sources.list();
    release();
    await assert.rejects(asked, { code: 'SCM_CREDENTIALS_REFRESHED' });
    await listing;
    const accounts = (await reconnecting).map(item => item.provider);
    assert.equal(accounts.filter(provider => provider === 'gitlab').length, 1);
    assert.equal(commands.filter(command => command.startsWith('gitlab token')).length, 1);
  });
});
