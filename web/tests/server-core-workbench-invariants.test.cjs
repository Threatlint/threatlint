'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const childProcess = require('node:child_process');
const { once } = require('node:events');
const express = require('express');
const { startWorkbench, offlineIntegrations } = require('./helpers/workbench.cjs');
const { createManagementStore } = require('../lib/integration-management.cjs');
const { SCM_CREDENTIALS_ENV } = require('../lib/scm-handoff.cjs');
const { registerPageFiles, registerPageShell } = require('../lib/routes/page-files.cjs');
const { unhandledRejectionsDuring, barrier } = require('./helpers/concurrent-probes.cjs');
const { localRequest, takeWorkerToken, handle, activeRequestCount } = require('../lib/http.cjs');
const { withEnvironment } = require('./helpers/fs-env.cjs');

const SERVER_ENTRY = require.resolve('../server.js');
const SYSTEM_ENV = require.resolve('../lib/system-env.cjs');

// Declared first on purpose: the default Workbench is built once per process, when server.js is
// first required, and that happens inside this scenario's startWorkbench.
describe('Feature: tests never write Workbench state to the default storage location', () => {
  it(
    'Scenario: Given node --test, when server.js builds its default Workbench, then no default ' +
      'storage directory is created',
    async t => {
      assert.equal(require.cache[SERVER_ENTRY], undefined, 'server.js must load in this test');
      withEnvironment(t, { NODE_TEST_CONTEXT: process.env.NODE_TEST_CONTEXT || 'child-v8' });
      const harness = await startWorkbench(t);
      assert.ok(require.cache[SERVER_ENTRY]);
      // The harness points THREATLINT_STATE_DIR here; only an ignored NODE_TEST_CONTEXT creates it.
      assert.equal(fs.existsSync(path.join(harness.root, 'default-state')), false);
    },
  );
});

describe('Feature: the runner accepts only same-origin loopback requests', () => {
  const server = { address: () => ({ port: 4321 }) };
  const request = headers => ({ headers });
  const host = '127.0.0.1:4321';
  const cases = [
    ['127.0.0.1 with the listening port', { host: '127.0.0.1:4321' }, true],
    ['localhost with the listening port', { host: 'localhost:4321' }, true],
    ['bracketed IPv6 loopback', { host: '[::1]:4321' }, true],
    ['a non-loopback host name', { host: 'evil.example:4321' }, false],
    ['a private address', { host: '192.168.1.5:4321' }, false],
    ['another port', { host: '127.0.0.1:9999' }, false],
    ['no port while the server has one', { host: '127.0.0.1' }, false],
    ['a malformed Host', { host: 'exa mple:4321' }, false],
    ['no Host', {}, false],
    ['Sec-Fetch-Site cross-site', { host, 'sec-fetch-site': 'cross-site' }, false],
    ['Sec-Fetch-Site same-site', { host, 'sec-fetch-site': 'same-site' }, true],
    ['Sec-Fetch-Site none', { host, 'sec-fetch-site': 'none' }, true],
    ['a matching Origin', { host, origin: 'http://127.0.0.1:4321' }, true],
    // Only host:port is compared, never the scheme.
    ['an https Origin on the same host', { host, origin: 'https://127.0.0.1:4321' }, true],
    ['an Origin with another loopback name', { host, origin: 'http://localhost:4321' }, false],
    ['an Origin on another port', { host, origin: 'http://127.0.0.1:1' }, false],
    ['the opaque Origin null', { host, origin: 'null' }, false],
  ];
  for (const [name, headers, expected] of cases) {
    const outcome = expected ? 'accepts' : 'refuses';
    it(`Scenario: Given ${name}, when the guard runs, then it ${outcome}`, t => {
      withEnvironment(t, { THREATLINT_PROFILE_WORKER: undefined });
      assert.equal(localRequest(request(headers), server), expected);
    });
  }

  it(
    'Scenario: Given a server that is not listening yet, when any loopback port is named, then ' +
      'the port check is skipped',
    t => {
      withEnvironment(t, { THREATLINT_PROFILE_WORKER: undefined });
      const idle = { address: () => null };
      assert.equal(localRequest(request({ host: '127.0.0.1:1' }), idle), true);
      assert.equal(localRequest(request({ host: 'evil.example:1' }), idle), false);
    },
  );

  it(
    'Scenario: Given a profile worker, when requests carry no, a forged or the launch token, ' +
      'then only the launch token passes',
    t => {
      withEnvironment(t, {
        THREATLINT_PROFILE_WORKER: '1',
        THREATLINT_WORKER_TOKEN: 'launch-token',
      });
      assert.equal(localRequest(request({ host }), server), false);
      assert.equal(localRequest(request({ host, 'x-threatlint-worker': 'forged' }), server), false);
      const accepted = request({ host, 'x-threatlint-worker': 'launch-token' });
      assert.equal(localRequest(accepted, server), true);
      const foreign = 'evil.example:4321';
      const wrongHost = request({ host: foreign, 'x-threatlint-worker': 'launch-token' });
      assert.equal(localRequest(wrongHost, server), false);
    },
  );

  it('Scenario: Given a profile worker that took its token, when it starts a program, then the token is in no environment, and requests still need it', t => {
    withEnvironment(t, {
      THREATLINT_PROFILE_WORKER: '1',
      THREATLINT_WORKER_TOKEN: 'launch-token',
    });
    t.after(() => takeWorkerToken({}));
    takeWorkerToken();
    assert.equal('THREATLINT_WORKER_TOKEN' in process.env, false);
    for (const [token, isAccepted] of [
      ['launch-token', true],
      ['forged', false],
      ['', false],
    ])
      assert.equal(
        localRequest(request({ host, 'x-threatlint-worker': token }), server),
        isAccepted,
      );
  });

  it(
    'Scenario: Given a profile worker launched without a token, when a request sends an empty ' +
      'token header, then it is refused',
    t => {
      withEnvironment(t, { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: undefined });
      const empty = request({ host, 'x-threatlint-worker': '' });
      assert.equal(localRequest(empty, server), false);
    },
  );
});

function rawUpgrade(base, headers) {
  const { port } = new URL(base);
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: '/',
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'),
        'Sec-WebSocket-Version': '13',
        ...headers,
      },
    });
    req.once('upgrade', (response, socket) => {
      socket.destroy();
      resolve(response.statusCode);
    });
    req.once('response', response => {
      response.resume();
      resolve(response.statusCode);
    });
    req.once('error', reject);
    req.end();
  });
}

describe('Feature: WebSocket upgrades pass the same loopback guard', () => {
  it(
    'Scenario: Given a running Workbench, when upgrades name a foreign Host, a cross-site fetch ' +
      'or the own origin, then only the own origin is switched',
    async t => {
      const harness = await startWorkbench(t, { env: { THREATLINT_PROFILE_WORKER: undefined } });
      const { host, port } = new URL(harness.base);
      const foreign = { Host: `evil.example:${port}` };
      assert.equal(await rawUpgrade(harness.base, foreign), 403);
      const crossSite = { Host: host, 'Sec-Fetch-Site': 'cross-site' };
      assert.equal(await rawUpgrade(harness.base, crossSite), 403);
      assert.equal(await rawUpgrade(harness.base, { Host: host, Origin: harness.base }), 101);
    },
  );
});

describe('Feature: the worker busy signal counts every handler in the process', () => {
  function response() {
    return {
      headersSent: false,
      statusCode: 0,
      body: undefined,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(value) {
        this.body = value;
        this.headersSent = true;
        return this;
      },
      end() {
        this.headersSent = true;
        return this;
      },
    };
  }

  it(
    'Scenario: Given two handlers from separate routes in flight, when they settle or throw, ' +
      'then one module-wide count rises and returns to its start',
    async () => {
      const start = activeRequestCount();
      let finishFirst;
      let failSecond;
      const first = handle(
        () =>
          new Promise(resolve => {
            finishFirst = resolve;
          }),
      );
      const second = handle(
        () =>
          new Promise((_resolve, reject) => {
            failSecond = reject;
          }),
      );
      const firstResponse = response();
      const secondResponse = response();
      const running = [first({}, firstResponse), second({}, secondResponse)];
      assert.equal(activeRequestCount(), start + 2);
      finishFirst({ ok: true });
      failSecond(Object.assign(new Error('Refused'), { status: 409, code: 'conflict' }));
      await Promise.all(running);
      assert.equal(activeRequestCount(), start);
      assert.equal(firstResponse.statusCode, 200);
      assert.deepEqual(secondResponse.body, { error: 'Refused', code: 'conflict' });
      assert.equal(secondResponse.statusCode, 409);
    },
  );
});

/** Source managers that never reach a provider; `connects` records every connection attempt. */
function offlineSourceManagers() {
  const connects = [];
  const managers = {
    list: () => [],
    connect: async input => {
      connects.push(input);
      throw new Error('offline source manager');
    },
    disconnect: () => false,
    repositories: async () => {
      throw new Error('offline source manager');
    },
  };
  return { managers, connects };
}

describe('Feature: worker-only /internal routes stay hidden outside profile workers', () => {
  const routes = [
    ['GET', '/internal/management/report/00000000-0000-4000-8000-000000000000'],
    ['POST', '/internal/management/source'],
    ['POST', '/internal/management/trackers'],
    ['POST', '/internal/management/scm'],
    ['GET', '/internal/management/servicenow/source'],
    ['POST', '/internal/management/servicenow/page'],
    [
      'GET',
      '/internal/management/binary-scan/00000000-0000-4000-8000-000000000000/finding/0123456789abcdef01234567',
    ],
    ['GET', '/internal/activity'],
    ['GET', '/internal/library/manifest'],
    ['GET', '/internal/library/report/00000000-0000-4000-8000-000000000000'],
    ['GET', '/internal/library/report/00000000-0000-4000-8000-000000000000/md'],
    ['DELETE', '/internal/library/report/00000000-0000-4000-8000-000000000000'],
  ];
  /** No route has these, in a worker either: they must not answer the page. */
  const UNKNOWN = [
    ['GET', '/internal'],
    ['GET', '/internal/'],
    ['GET', '/internal/unknown'],
    ['DELETE', '/internal/activity'],
  ];
  const source = { provider: 'github', token: 'synthetic' };

  it(
    'Scenario: Given a desktop Workbench, when each private worker route is called in any case of ' +
      'letters, then it answers 404 Not found and no source connection is attempted',
    async t => {
      // A guard regression must fail here offline, never reach a source provider.
      const offline = offlineSourceManagers();
      const harness = await startWorkbench(t, {
        sourceManagers: offline.managers,
        env: { THREATLINT_PROFILE_WORKER: undefined },
      });
      for (const [method, route] of [...routes, ...UNKNOWN])
        for (const address of [route, route.toUpperCase()]) {
          const payload = method === 'POST' ? source : undefined;
          const result = await harness.request(method, address, payload);
          assert.equal(result.status, 404, address);
          assert.deepEqual(result.body, { error: 'Not found' }, address);
        }
      assert.deepEqual(offline.connects, []);
    },
  );

  it(
    'Scenario: Given a profile worker, when a private route is called without and with the ' +
      'launch token, then it is refused and then reaches the route itself',
    async t => {
      const token = crypto.randomBytes(16).toString('hex');
      const offline = offlineSourceManagers();
      const harness = await startWorkbench(t, {
        sourceManagers: offline.managers,
        env: { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token },
      });
      const route = routes[0][1];
      const refused = await harness.request('GET', route);
      assert.equal(refused.status, 403);
      const headers = { 'x-threatlint-worker': token };
      const reached = await harness.request('GET', route, undefined, headers);
      assert.equal(reached.status, 404);
      assert.deepEqual(reached.body, { error: 'Report not found' });
      for (const [method, unknown] of UNKNOWN) {
        assert.equal((await harness.request(method, unknown)).status, 403, unknown);
        const missing = await harness.request(method, unknown, undefined, headers);
        assert.equal(missing.status, 404, unknown);
        assert.deepEqual(missing.body, { error: 'Not found' }, unknown);
      }
      assert.equal((await harness.request('POST', routes[1][1], source)).status, 403);
      assert.deepEqual(offline.connects, []);
      const activated = await harness.request('POST', routes[1][1], source, headers);
      assert.equal(activated.status, 502);
      assert.deepEqual(activated.body, {
        error: 'Source connection could not be activated. Check its credentials and permissions.',
      });
      assert.deepEqual(offline.connects, [{ ...source, organization: undefined }]);
    },
  );

  it(
    'Scenario: Given a profile worker, when the private source route receives further fields ' +
      'beside provider, token and organization, then the source manager is asked to connect with ' +
      'exactly those three',
    async t => {
      const token = crypto.randomBytes(16).toString('hex');
      const offline = offlineSourceManagers();
      const harness = await startWorkbench(t, {
        sourceManagers: offline.managers,
        env: { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token },
      });
      const body = {
        ...source,
        organization: 'acme',
        baseUrl: 'https://git.corp.example',
        apiBase: 'https://git.corp.example/api',
        email: 'dev@example.test',
        kind: 'installation',
      };
      const activated = await harness.request('POST', routes[1][1], body, {
        'x-threatlint-worker': token,
      });
      assert.equal(activated.status, 502);
      assert.deepEqual(offline.connects, [{ ...source, organization: 'acme' }]);
    },
  );
});

describe('Feature: Workbench body-size limits depend on parser order', () => {
  it(
    'Scenario: Given a 7.5 MB JSON body, when it is posted to an ordinary route and to MCP, ' +
      'then only the ordinary route refuses it with the 7 MB message',
    async t => {
      const harness = await startWorkbench(t, { env: { THREATLINT_PROFILE_WORKER: undefined } });
      const body = { pad: 'x'.repeat(7.5 * 1024 * 1024) };
      const ordinary = await harness.request('POST', '/api/session/local', body);
      assert.equal(ordinary.status, 413);
      assert.deepEqual(ordinary.body, { error: 'Request exceeds the 7 MB limit' });
      const mcp = await harness.request('POST', '/api/mcp', body);
      // The parser let the body through: the MCP transport itself answers, here about Accept.
      assert.equal(mcp.status, 406);
      assert.equal(mcp.body.jsonrpc, '2.0');
      assert.equal(mcp.body.error.code, -32000);
      assert.match(mcp.body.error.message, /^Not Acceptable/);
    },
  );

  it(
    'Scenario: Given a JSON body just over 36 MiB, when it is posted to MCP, then MCP refuses ' +
      'it as too large with its own message',
    async t => {
      const harness = await startWorkbench(t, { env: { THREATLINT_PROFILE_WORKER: undefined } });
      const body = { pad: 'x'.repeat(36 * 1024 * 1024 + 1024) };
      const mcp = await harness.request('POST', '/api/mcp', body);
      assert.equal(mcp.status, 413);
      assert.deepEqual(mcp.body, { error: 'MCP request exceeds the 36 MiB limit' });
    },
  );
});

describe('Feature: Workbench files are served from installs under dot directories', () => {
  it(
    'Scenario: Given an install below a dot directory, when vendor files and the app shell are requested, ' +
      'then each is served, and the shell is not read again for a request',
    async t => {
      const install = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-install-'));
      t.after(() => fs.rmSync(install, { recursive: true, force: true }));
      const webRoot = path.join(install, '.local/web');
      const files = [
        ['/vendor/marked.js', 'text/javascript', 'node_modules/marked/lib/marked.umd.js'],
        ['/vendor/purify.js', 'text/javascript', 'node_modules/dompurify/dist/purify.min.js'],
        [
          '/vendor/swagger-ui.js',
          'text/javascript',
          'node_modules/swagger-ui-dist/swagger-ui-bundle.js',
        ],
        ['/vendor/swagger-ui.css', 'text/css', 'node_modules/swagger-ui-dist/swagger-ui.css'],
        ['/workspace/deep/link', 'text/html', 'public/index.html'],
      ];
      for (const [, , file] of files) {
        fs.mkdirSync(path.dirname(path.join(webRoot, file)), { recursive: true });
        fs.writeFileSync(path.join(webRoot, file), file);
      }
      const app = express();
      registerPageFiles(app, { webRoot });
      registerPageShell(app, { webRoot });
      fs.rmSync(path.join(webRoot, 'public/index.html'));
      const server = app.listen(0, '127.0.0.1');
      t.after(() => server.close());
      await once(server, 'listening');
      for (const [route, type, file] of files) {
        const response = await fetch(`http://127.0.0.1:${server.address().port}${route}`);
        assert.equal(await response.text(), file, route);
        assert.equal(response.headers.get('content-type'), `${type}; charset=utf-8`, route);
        assert.equal(response.headers.get('cache-control'), 'public, max-age=0', route);
      }
    },
  );
});

describe('Feature: tests never spawn a login shell to extend PATH', () => {
  function loadSystemEnv(t, spawnSync) {
    const cached = require.cache[SYSTEM_ENV];
    const original = childProcess.spawnSync;
    delete require.cache[SYSTEM_ENV];
    childProcess.spawnSync = spawnSync;
    try {
      return require(SYSTEM_ENV);
    } finally {
      childProcess.spawnSync = original;
      if (cached) require.cache[SYSTEM_ENV] = cached;
      else delete require.cache[SYSTEM_ENV];
    }
  }

  function privateHome(t) {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-core-path-'));
    const original = os.homedir;
    os.homedir = () => home;
    t.after(() => {
      os.homedir = original;
      fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
    });
  }

  it(
    'Scenario: Given NODE_TEST_CONTEXT on a POSIX platform, when PATH is extended, then no ' +
      'login-shell probe runs, while without it the probe would run',
    t => {
      privateHome(t);
      const probes = [];
      const spawnSync = (command, args) => {
        probes.push({ command, args });
        return { stdout: '__PATH__/probe/bin__END__' };
      };
      withEnvironment(t, { NODE_TEST_CONTEXT: 'child-v8' });
      const underTest = { PATH: '/existing/bin', SHELL: '/bin/sh' };
      loadSystemEnv(t, spawnSync).extendPath(underTest, 'linux');
      assert.deepEqual(probes, []);
      assert.ok(underTest.PATH.split(path.delimiter).includes('/existing/bin'));
      assert.equal(underTest.PATH.includes('/probe/bin'), false);
      const outsideTests = { PATH: '/existing/bin', SHELL: '/bin/sh' };
      const extendPath = loadSystemEnv(t, spawnSync).extendPath;
      delete process.env.NODE_TEST_CONTEXT;
      try {
        extendPath(outsideTests, 'linux');
      } finally {
        process.env.NODE_TEST_CONTEXT = 'child-v8';
      }
      assert.equal(probes.length, 1);
      assert.equal(probes[0].command, '/bin/sh');
      assert.ok(outsideTests.PATH.split(path.delimiter).includes('/probe/bin'));
    },
  );

  /** Runs work as a Workbench started outside node --test would: NODE_TEST_CONTEXT unset. */
  function outsideTestContext(work) {
    const context = process.env.NODE_TEST_CONTEXT;
    delete process.env.NODE_TEST_CONTEXT;
    try {
      return work();
    } finally {
      if (context === undefined) delete process.env.NODE_TEST_CONTEXT;
      else process.env.NODE_TEST_CONTEXT = context;
    }
  }

  function recordingShell(stdout) {
    const probes = [];
    const spawnSync = (command, args, options) => {
      probes.push({ command, args, timeout: options?.timeout });
      return { stdout };
    };
    return { probes, spawnSync };
  }

  // Fixtures use the host's delimiter, because extendPath splits with path.delimiter, not the platform's.
  const joined = (...entries) => entries.join(path.delimiter);
  const existingExtras = (systemEnv, env, platform) =>
    systemEnv.extraDirectories(env, platform).filter(dir => fs.existsSync(dir));

  it(
    'Scenario: Given a linux start outside tests, when PATH is extended, then the login-shell ' +
      'entries come first, then the inherited ones, then the extra directories that exist, deduplicated',
    t => {
      privateHome(t);
      const shell = recordingShell(`motd\n__PATH__${joined('/login/bin', '/shared/bin')}__END__\n`);
      const systemEnv = loadSystemEnv(t, shell.spawnSync);
      const env = {
        PATH: joined('/shared/bin', '/existing/bin', '/existing/bin'),
        SHELL: '/bin/sh',
      };
      const returned = outsideTestContext(() => systemEnv.extendPath(env, 'linux'));
      const expected = [
        ...new Set([
          '/login/bin',
          '/shared/bin',
          '/existing/bin',
          ...existingExtras(systemEnv, env, 'linux'),
        ]),
      ].join(path.delimiter);
      assert.equal(env.PATH, expected);
      assert.equal(returned, expected);
      assert.deepEqual(shell.probes, [
        {
          command: '/bin/sh',
          args: ['-ilc', 'printf "__PATH__%s__END__" "$PATH"'],
          timeout: 5000,
        },
      ]);
    },
  );

  it(
    'Scenario: Given PATH was already extended once, when extendPath runs again, then no probe ' +
      'runs and the passed environment keeps its PATH',
    t => {
      privateHome(t);
      const shell = recordingShell('__PATH__/login/bin__END__');
      const systemEnv = loadSystemEnv(t, shell.spawnSync);
      outsideTestContext(() =>
        systemEnv.extendPath({ PATH: '/first/bin', SHELL: '/bin/sh' }, 'linux'),
      );
      const later = { PATH: joined('/later/bin', '/other/bin'), SHELL: '/bin/zsh' };
      const returned = outsideTestContext(() => systemEnv.extendPath(later, 'linux'));
      assert.equal(shell.probes.length, 1);
      assert.equal(returned, joined('/later/bin', '/other/bin'));
      assert.equal(later.PATH, joined('/later/bin', '/other/bin'));
    },
  );

  it('Scenario: Given win32 outside tests, when PATH is extended, then no login-shell probe runs', t => {
    privateHome(t);
    const shell = recordingShell('__PATH__/login/bin__END__');
    const systemEnv = loadSystemEnv(t, shell.spawnSync);
    const env = { PATH: joined('win-a', 'win-b'), SHELL: '/bin/sh' };
    outsideTestContext(() => systemEnv.extendPath(env, 'win32'));
    assert.deepEqual(shell.probes, []);
    // Neither entry is absolute, so PATH is the System32 folder (web/lib/program-search.cjs).
    assert.equal(env.PATH, require('../lib/program-search.cjs').windowsSystemFolder());
  });

  it(
    'Scenario: Given the login shell prints after the PATH (for example from .zlogout), when ' +
      'PATH is extended, then only what lies between the markers becomes part of PATH',
    t => {
      privateHome(t);
      const shell = recordingShell(
        `__PATH__${joined('/login/bin', '/last/bin')}__END__\nGoodbye from zlogout`,
      );
      const systemEnv = loadSystemEnv(t, shell.spawnSync);
      const env = { PATH: '/existing/bin', SHELL: '/bin/zsh' };
      outsideTestContext(() => systemEnv.extendPath(env, 'linux'));
      const entries = env.PATH.split(path.delimiter);
      assert.deepEqual(entries.slice(0, 3), ['/login/bin', '/last/bin', '/existing/bin']);
      assert.equal(env.PATH.includes('Goodbye'), false);
    },
  );

  /** PATH after extendPath on linux outside tests, when the login shell prints stdout. */
  function extendedWith(t, stdout) {
    privateHome(t);
    const shell = recordingShell(stdout);
    const systemEnv = loadSystemEnv(t, shell.spawnSync);
    const env = { PATH: '/existing/bin', SHELL: '/bin/zsh' };
    outsideTestContext(() => systemEnv.extendPath(env, 'linux'));
    return {
      entries: env.PATH.split(path.delimiter),
      inheritedOnly: [
        ...new Set(['/existing/bin', ...existingExtras(systemEnv, env, 'linux')]),
      ].join(path.delimiter),
      path: env.PATH,
    };
  }

  it(
    'Scenario: Given the login shell prints no start marker, when PATH is extended, then no ' +
      'login-shell entry is added and PATH keeps the inherited entries and the extra directories',
    t => {
      const extended = extendedWith(t, `motd\n${joined('/login/bin', '/last/bin')}\n`);
      assert.equal(extended.path, extended.inheritedOnly);
    },
  );

  it(
    'Scenario: Given the login shell prints the start marker but no end marker, when PATH is ' +
      'extended, then the answer is ignored as one with no start marker is',
    t => {
      const extended = extendedWith(
        t,
        `__PATH__${joined('/login/bin', '/last/bin')}\nGoodbye from zlogout`,
      );
      assert.equal(extended.path, extended.inheritedOnly);
    },
  );

  it(
    'Scenario: Given the login shell prints an empty PATH between the markers, when PATH is ' +
      'extended, then no login-shell entry is added',
    t => {
      const extended = extendedWith(t, 'motd\n__PATH____END__\n');
      assert.equal(extended.path, extended.inheritedOnly);
    },
  );

  for (const [where, stdout] of [
    [
      'before the start marker',
      `Last login: today\nmotd\n__PATH__${joined('/login/bin', '/last/bin')}__END__`,
    ],
    [
      'after the end marker',
      `__PATH__${joined('/login/bin', '/last/bin')}__END__\nGoodbye\n__END__`,
    ],
  ])
    it(`Scenario: Given the login shell prints ${where}, when PATH is extended, then only the entries between the markers come first`, t => {
      const extended = extendedWith(t, stdout);
      assert.deepEqual(extended.entries.slice(0, 3), ['/login/bin', '/last/bin', '/existing/bin']);
      assert.equal(/motd|login:|Goodbye|__/.test(extended.path), false);
    });

  it(
    'Scenario: Given loginShell false on linux outside tests, when PATH is extended, then no ' +
      'probe runs and PATH keeps the inherited entries, then the extra directories that exist',
    t => {
      privateHome(t);
      const shell = recordingShell('__PATH__/login/bin__END__');
      const systemEnv = loadSystemEnv(t, shell.spawnSync);
      const env = {
        PATH: joined('/existing/bin', '/other/bin', '/existing/bin'),
        SHELL: '/bin/sh',
      };
      const returned = outsideTestContext(() =>
        systemEnv.extendPath(env, 'linux', { loginShell: false }),
      );
      const expected = [
        ...new Set(['/existing/bin', '/other/bin', ...existingExtras(systemEnv, env, 'linux')]),
      ].join(path.delimiter);
      assert.deepEqual(shell.probes, []);
      assert.equal(env.PATH, expected);
      assert.equal(returned, expected);
    },
  );

  it(
    'Scenario: Given PATH was extended with loginShell false, when the Workbench extends it ' +
      'with the default options, then no probe runs and the passed environment keeps its PATH',
    t => {
      privateHome(t);
      const shell = recordingShell('__PATH__/login/bin__END__');
      const systemEnv = loadSystemEnv(t, shell.spawnSync);
      outsideTestContext(() => {
        systemEnv.extendPath({ PATH: '/first/bin', SHELL: '/bin/sh' }, 'linux', {
          loginShell: false,
        });
        const later = { PATH: '/later/bin', SHELL: '/bin/sh' };
        assert.equal(systemEnv.extendPath(later, 'linux'), '/later/bin');
        assert.equal(later.PATH, '/later/bin');
      });
      assert.deepEqual(shell.probes, []);
    },
  );

  it(
    'Scenario: Given win32 outside tests, when PATH is extended with loginShell true or false, ' +
      'then no probe runs',
    t => {
      privateHome(t);
      for (const loginShell of [true, false]) {
        const shell = recordingShell('__PATH__/login/bin__END__');
        const systemEnv = loadSystemEnv(t, shell.spawnSync);
        const env = { PATH: joined('win-a', 'win-b'), SHELL: '/bin/sh' };
        outsideTestContext(() => systemEnv.extendPath(env, 'win32', { loginShell }));
        assert.deepEqual(shell.probes, [], `loginShell ${loginShell}`);
      }
    },
  );
});

describe('Feature: /api/config reports credentials and Semgrep from injected probes', () => {
  const KEYS = [
    'desktop',
    'persistent',
    'build',
    'providers',
    'modelPolicy',
    'semgrep',
    'semgrepAgents',
    'agentAliases',
    'servicenow',
  ];

  it(
    'Scenario: Given the credential and Semgrep probes each wait for the other, when ' +
      '/api/config is requested, then both run at the same time and the body reports both',
    async t => {
      const together = barrier(2);
      t.after(together.release);
      const providers = { claude: 'ANTHROPIC_API_KEY', codex: null };
      const { api } = await startWorkbench(t, {
        integrations: {
          credentialSources: () => together.arrive(providers),
          semgrepVersion: () => together.arrive('1.2.3'),
        },
      });
      const response = await api('/api/config');
      assert.equal(response.status, 200, JSON.stringify(response.body));
      assert.deepEqual(Object.keys(response.body), KEYS);
      assert.deepEqual(response.body.providers, providers);
      assert.equal(response.body.semgrep, '1.2.3');
    },
  );

  it(
    'Scenario: Given credentialSources rejects later and semgrepVersion throws synchronously, ' +
      'when /api/config is requested, then it answers 400 and nothing is left unhandled',
    async t => {
      const { api } = await startWorkbench(t, {
        integrations: {
          credentialSources: async () => {
            await new Promise(resolve => setImmediate(resolve));
            throw new Error('credential probe failed');
          },
          semgrepVersion: () => {
            throw new Error('semgrep probe failed');
          },
        },
      });
      let response;
      const unhandled = await unhandledRejectionsDuring(async () => {
        response = await api('/api/config');
        await new Promise(resolve => setTimeout(resolve, 20));
      });
      assert.equal(response.status, 400);
      assert.equal(typeof response.body.error, 'string');
      assert.deepEqual(unhandled, []);
    },
  );

  it(
    'Scenario: Given injected credential and Semgrep probes, when /api/config is requested ' +
      'twice, then each probe runs once per request and the body keys keep their order',
    async t => {
      const calls = { credentialSources: 0, semgrepVersion: 0 };
      const providers = { claude: null, 'claude-code': 'claude auth status', codex: null };
      const { api } = await startWorkbench(t, {
        integrations: {
          credentialSources: async () => {
            calls.credentialSources += 1;
            return providers;
          },
          semgrepVersion: async () => {
            calls.semgrepVersion += 1;
            return '1.2.3';
          },
        },
      });
      const first = await api('/api/config');
      assert.equal(first.status, 200);
      assert.deepEqual(Object.keys(first.body), KEYS);
      assert.deepEqual(first.body.providers, providers);
      assert.equal(first.body.semgrep, '1.2.3');
      assert.deepEqual(calls, { credentialSources: 1, semgrepVersion: 1 });
      await api('/api/config');
      assert.deepEqual(calls, { credentialSources: 2, semgrepVersion: 2 });
    },
  );

  it(
    'Scenario: Given credentialSources rejects, when /api/config is requested, then it answers ' +
      '400 with that error, semgrepVersion has run once and its result is discarded, and nothing is ' +
      'left unhandled',
    async t => {
      let semgrepCalls = 0;
      const { api } = await startWorkbench(t, {
        integrations: {
          credentialSources: async () => {
            throw new Error('credential probe failed');
          },
          semgrepVersion: async () => {
            semgrepCalls += 1;
            return '1.2.3';
          },
        },
      });
      let response;
      const unhandled = await unhandledRejectionsDuring(async () => {
        response = await api('/api/config');
      });
      assert.equal(response.status, 400);
      assert.deepEqual(response.body, { error: 'credential probe failed' });
      assert.equal(semgrepCalls, 1);
      assert.deepEqual(unhandled, []);
    },
  );

  it(
    'Scenario: Given semgrepVersion throws synchronously, when /api/config is requested, then ' +
      'it answers 400 with that error and nothing is left unhandled',
    async t => {
      let credentialCalls = 0;
      const { api } = await startWorkbench(t, {
        integrations: {
          credentialSources: async () => {
            credentialCalls += 1;
            return {};
          },
          semgrepVersion: () => {
            throw new Error('semgrep probe failed');
          },
        },
      });
      let response;
      const unhandled = await unhandledRejectionsDuring(async () => {
        response = await api('/api/config');
      });
      assert.equal(response.status, 400);
      assert.deepEqual(response.body, { error: 'semgrep probe failed' });
      assert.equal(credentialCalls, 1);
      assert.deepEqual(unhandled, []);
    },
  );
});

describe('Feature: the saved connections of this computer are opened by the first question', () => {
  it('Scenario: Given an older key that opening retires, when a Workbench is made and listens, then the key is untouched until somebody asks for the connections', async t => {
    const { root } = await startWorkbench(t);
    const storageDir = path.join(root, 'older');
    const key = path.join(storageDir, 'integration-management.key');
    fs.mkdirSync(storageDir);
    fs.writeFileSync(key, crypto.randomBytes(32));
    const workbench = require('../server.js').createWorkbench({
      storageDir,
      integrations: offlineIntegrations(),
    });
    try {
      workbench.server.listen(0, '127.0.0.1');
      await once(workbench.server, 'listening');
      assert.equal(fs.existsSync(key), true);
      const { port } = workbench.server.address();
      await fetch(`http://127.0.0.1:${port}/api/management/connections`);
      assert.equal(fs.existsSync(key), false);
    } finally {
      await workbench.close();
    }
  });

  it('Scenario: Given a registry that cannot be read, when runs, tickets, sources and the settings ask for it, then each refuses or shows nothing saved, and all use it once it can be read again, with what is saved from then on', async t => {
    const offline = offlineSourceManagers();
    const handed = [];
    const { api, storage } = await startWorkbench(t, {
      sourceManagers: offline.managers,
      env: { THREATLINT_PROFILE_WORKER: undefined },
      integrations: {
        fetchImpl: async () => Response.json({ key: 'SEC-7', fields: { summary: 'Injection' } }),
        threatlintCli: async () => ({ code: 1, stdout: '', stderr: '' }),
        sidekickCli: async (_args, _input, _onLine, { env }) => {
          handed.push(JSON.parse(env[SCM_CREDENTIALS_ENV]).connections.map(row => row.token));
          return { code: 0, json: { organizations: [] } };
        },
      },
    });
    const store = createManagementStore(storage);
    store.upsert({
      ...{ provider: 'jira', kind: 'tracker', name: 'Jira', token: 'fixture-jira-token' },
      ...{ baseUrl: 'https://team.atlassian.net', username: 'analyst@example.test' },
      ...{ project: 'SEC', issueType: 'Task' },
    });
    store.upsert({
      ...{ provider: 'azure-devops', kind: 'scm', name: 'Azure', token: 'fixture-scm-token' },
      organization: 'contoso',
    });
    store.save();
    const file = path.join(storage, 'integration-management.json');
    const saved = fs.readFileSync(file);
    /** What each that reads the registry answers: a run, the names for Sidekick, tickets, sources, settings. */
    const answers = async () => {
      const run = await api('/api/sidekick/branches', { repository: 'api', project: 'Shop' });
      const names = await api('/api/sidekick/orgs');
      const triage = await api('/api/issue-trackers/jira/triage', { references: 'SEC-7' });
      const sources = await api('/api/scm/connections');
      const settings = await api('/api/management/connections');
      return [
        [run.status, run.body.error],
        [names.status, names.body.error ?? names.body.organizations],
        [triage.status, triage.body.error],
        [sources.status, sources.body.map(source => source.account)],
        [settings.status, settings.body.error ?? settings.body.connections.length],
      ];
    };

    fs.writeFileSync(file, '{');
    const unreadable = 'Integration settings could not be read; existing data was preserved';
    assert.deepEqual(await answers(), [
      [400, unreadable],
      [400, unreadable],
      [400, unreadable],
      [200, []],
      [500, 'Integration management could not complete. Check server configuration.'],
    ]);
    assert.deepEqual([handed, offline.connects], [[], []]);
    assert.equal(fs.readFileSync(file, 'utf8'), '{');

    fs.writeFileSync(file, saved);
    assert.deepEqual(await answers(), [
      [200, undefined],
      [200, ['contoso']],
      [201, undefined],
      [200, ['contoso']],
      [200, 2],
    ]);
    assert.deepEqual(handed, [['fixture-scm-token'], []]);

    const later = { provider: 'github', kind: 'scm', name: 'GitHub', token: 'fixture-later-token' };
    assert.equal((await api('/api/management/connections', later)).status, 200);
    await api('/api/sidekick/branches', { repository: 'api', project: 'Shop' });
    assert.deepEqual(handed.at(-1), ['fixture-scm-token', 'fixture-later-token']);
  });
});
