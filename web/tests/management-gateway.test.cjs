'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const net = require('node:net');
const { createWebApp } = require('../web-server.cjs');
const { workerCall } = require('../lib/management-gateway.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const { parseReport } = require('../lib/reports.cjs');
const { loadPatched } = require('./helpers/patched-module.cjs');

const REPORT = 'e69b97c0-d8ed-4447-9a6f-6bdf61620718';
const REVIEW = 'a1b97c0d-d8ed-4447-9a6f-6bdf61620718';
const COMPANY = { slug: 'acme', name: 'Acme', auth0OrganizationId: 'org_Acme123' };

async function fixture(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-management-gateway-'));
  const seen = [];
  const waiting = [];
  /** What the start of a member's worker, its answers and those of the providers wait for. */
  const gate = { start: null, worker: null, provider: null };
  /** Resolves with the next body the worker receives at url. */
  const nextAt = url => new Promise(resolve => waiting.push({ url, resolve }));
  const worker = http.createServer((req, res) => {
    assert.equal(req.headers['x-threatlint-worker'], 'private-worker-transport');
    assert.equal(req.headers.cookie, undefined);
    let body = '';
    req.on('data', chunk => {
      body += chunk;
    });
    req.on('end', async () => {
      seen.push({ url: req.url, body: body ? JSON.parse(body) : null });
      await gate.worker;
      for (const waiter of waiting.splice(0))
        if (waiter.url === req.url) waiter.resolve(seen.at(-1).body);
        else waiting.push(waiter);
      res.setHeader('Content-Type', 'application/json');
      if (req.url === `/internal/management/report/${REPORT}`)
        return res.end(
          JSON.stringify({
            report: { id: REPORT, label: 'Threat model', agentId: 'appsec-threat-modeler' },
            parsed: parseReport(
              '# Threat Model\n\n## [TM-001] Unsafe query\n**Severity**: HIGH\n**Confidence**: CONFIRMED\n**Evidence**: src/query.js:12\n**Proposed fix**: Bind the value.\n',
              'appsec-threat-modeler',
            ),
          }),
        );
      if (req.url === `/internal/management/report/${REVIEW}`)
        return res.end(
          JSON.stringify({
            report: { id: REVIEW, label: 'Finding review', agentId: 'appsec-findings-reviewer' },
            parsed: parseReport(
              '# Finding Review\n\n## [FR-001] Unsafe query\n**Disposition**: FALSE POSITIVE\n**Severity**: LOW\n**Original finding**: https://github.com/acme/app/issues/7\n**Evidence**: src/query.js:12 binds the value\n**Verified Safe Behavior**: The value is bound by the driver.\n',
              'appsec-findings-reviewer',
            ),
          }),
        );
      if (req.url === '/internal/management/source')
        return res.end(
          JSON.stringify({ id: 'active-source', provider: 'github', account: 'acme' }),
        );
      if (req.url === '/internal/management/servicenow/source')
        return res.end(JSON.stringify({ available: true, instance: 'https://qa.service-now.com' }));
      if (req.url === '/internal/management/servicenow/page')
        return res.end(
          JSON.stringify({
            items: [
              {
                id: 'a'.repeat(32),
                number: 'AVIT0000001',
                title: 'A profile AVIT',
                state: 'Open',
                url:
                  'https://qa.service-now.com/nav_to.do?uri=sn_vul_app_vulnerable_item.do%3Fsys_id%3D' +
                  'a'.repeat(32),
              },
            ],
            nextOffset: null,
          }),
        );
      res.writeHead(404);
      res.end('{}');
    });
  });
  // A worker WebSocket stays open until the test ends, as the page's does.
  const sockets = [];
  worker.on('upgrade', (_req, socket) => {
    sockets.push(socket);
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n',
    );
  });
  await new Promise(resolve => worker.listen(0, '127.0.0.1', resolve));
  let released = 0;
  const acquired = [];
  const workers = {
    acquire: async user => {
      acquired.push(user.id);
      await gate.start;
      return {
        worker: {
          port: worker.address().port,
          workerPort: worker.address().port,
          token: 'private-worker-transport',
        },
        release: () => {
          released++;
        },
        user,
      };
    },
    stopProfile: async () => false,
    close: async () => {},
  };
  const reserve = net.createServer();
  await new Promise(resolve => reserve.listen(0, '127.0.0.1', resolve));
  const port = reserve.address().port;
  await new Promise(resolve => reserve.close(resolve));
  const origin = `http://127.0.0.1:${port}`,
    provider = createAuth0Fixture();
  const upstream = [];
  const web = createWebApp({
    directory,
    origin,
    mode: 'process',
    companies: [COMPANY, { slug: 'beta', name: 'Beta', auth0OrganizationId: 'org_Beta456' }],
    workers,
    auth0: provider.configuration,
    auth0Fetch: provider.fetch,
    integrations: {
      fetchImpl: async (url, options = {}) => {
        upstream.push({ url: String(url), options });
        await gate.provider;
        if (url.includes('/issues?'))
          return Response.json([{ number: 7, title: 'Unsafe query', state: 'open' }]);
        return Response.json({
          number: 7,
          title: 'Unsafe query',
          state: 'open',
          html_url: 'https://github.com/acme/app/issues/7',
        });
      },
    },
  });
  await new Promise(resolve => web.server.listen(port, '127.0.0.1', resolve));
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await web.close();
    worker.closeAllConnections();
    await new Promise(resolve => worker.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });
  async function call(route, { method = 'GET', cookie, json, headers = {} } = {}) {
    const response = await fetch(origin + route, {
      method,
      headers: {
        Origin: origin,
        ...(cookie ? { Cookie: cookie } : {}),
        ...(json === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...headers,
      },
      ...(json === undefined ? {} : { body: JSON.stringify(json) }),
    });
    return {
      status: response.status,
      body: await response.json(),
      cookie: response.headers.get('set-cookie')?.split(';')[0],
    };
  }
  async function signIn(subject, organizationId = COMPANY.auth0OrganizationId, role = 'analyst') {
    return call('/auth/session', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${provider.issue({
          subject: `oauth2|example|${subject}`,
          claims: { org_id: organizationId, 'https://threatlint.dev/roles': [role] },
        })}`,
      },
      json: {},
    });
  }
  /** Opens the page's WebSocket for a signed-in cookie; resolves with the open client socket. */
  function openSocket(cookie) {
    return new Promise((resolve, reject) => {
      const request = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/',
        headers: {
          Cookie: cookie,
          Origin: origin,
          Connection: 'Upgrade',
          Upgrade: 'websocket',
          'Sec-WebSocket-Key': Buffer.from('fixture-ws-key16').toString('base64'),
          'Sec-WebSocket-Version': '13',
        },
      });
      request.once('upgrade', (_response, socket) => {
        t.after(() => socket.destroy());
        resolve(socket);
      });
      request.once('response', response => reject(new Error(`upgrade ${response.statusCode}`)));
      request.once('error', reject);
      request.end();
    });
  }
  return {
    web,
    call,
    signIn,
    seen,
    gate,
    nextAt,
    openSocket,
    upstream,
    workers,
    acquired,
    released: () => released,
  };
}

it('shares named connections and finding records within a verified organization, keeping other companies separate', async t => {
  const f = await fixture(t);
  const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
  const analyst = await f.signIn('analyst');
  const outsider = await f.signIn('outsider', 'org_Beta456', 'administrator');
  const settings = {
    name: 'Application issues',
    kind: 'tracker',
    provider: 'github-issues',
    repository: 'acme/app',
    token: 'fixture-token-only',
  };
  const saved = await f.call('/api/management/connections', {
    method: 'POST',
    cookie: admin.cookie,
    json: settings,
  });
  assert.ok(saved.status < 300, JSON.stringify(saved.body));
  const list = await f.call('/api/management/connections', { cookie: analyst.cookie });
  assert.equal(list.body.connections.length, 1);
  assert.equal(JSON.stringify(list.body).includes(settings.token), false);
  const connectionId = list.body.connections[0].id;
  assert.equal(
    (await f.call('/api/management/connections', { cookie: outsider.cookie })).body.connections
      .length,
    0,
  );
  assert.equal(
    (
      await f.call('/api/management/connections', {
        method: 'POST',
        cookie: analyst.cookie,
        json: settings,
      })
    ).status,
    403,
  );
  const created = await f.call('/api/management/findings/create', {
    method: 'POST',
    cookie: analyst.cookie,
    json: { connectionId, reportId: REPORT, findingId: 'TM-001' },
  });
  assert.ok(created.status < 300, JSON.stringify(created.body));
  const findings = await f.call('/api/management/findings', { cookie: admin.cookie });
  assert.equal(findings.body.findings.length, 1);
  assert.equal(
    (await f.call('/api/management/findings', { cookie: outsider.cookie })).body.findings.length,
    0,
  );
  assert.equal(f.seen[0].url, `/internal/management/report/${REPORT}`);
  assert.equal(f.released(), 1);
  assert.equal(f.upstream[0].options.headers.Authorization, `Bearer ${settings.token}`);
});

it('checks profile pinning before shared routes and activates source credentials only in the requesting runtime', async t => {
  const f = await fixture(t);
  const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
  const analyst = await f.signIn('analyst');
  const saved = await f.call('/api/management/connections', {
    method: 'POST',
    cookie: admin.cookie,
    json: {
      name: 'Engineering source',
      kind: 'scm',
      provider: 'github',
      organization: 'acme',
      token: 'fixture-source-token',
    },
  });
  assert.ok(saved.status < 300);
  const list = await f.call('/api/management/connections', { cookie: admin.cookie });
  const id = list.body.connections[0].id;
  assert.equal(
    (
      await f.call('/api/management/connections', {
        cookie: admin.cookie,
        headers: { 'X-Threatlint-Profile': analyst.body.user.id },
      })
    ).status,
    409,
  );
  const activated = await f.call(`/api/management/connections/${id}/activate`, {
    method: 'POST',
    cookie: analyst.cookie,
    json: {},
  });
  assert.ok(activated.status < 300, JSON.stringify(activated.body));
  assert.deepEqual(f.seen[0].body, {
    connectionId: id,
    provider: 'github',
    token: 'fixture-source-token',
    organization: 'acme',
  });
  assert.equal(JSON.stringify(activated.body).includes('fixture-source-token'), false);
  const viewer = await f.signIn('viewer', COMPANY.auth0OrganizationId, 'viewer');
  assert.equal(
    (
      await f.call(`/api/management/connections/${id}/activate`, {
        method: 'POST',
        cookie: viewer.cookie,
        json: {},
      })
    ).status,
    403,
  );
});

it('releases the runtime lease on a private report miss', async t => {
  const f = await fixture(t),
    admin = await f.signIn('admin');
  await assert.rejects(
    workerCall(f.workers, admin.body.user, '/internal/management/report/missing'),
    { status: 404 },
  );
  assert.equal(f.released(), 1);
});

it('Scenario: Given a worker that answers with an upgrade, when the gateway calls it, then the call fails and the lease is released', async t => {
  const worker = net.createServer(socket => {
    socket.on('error', () => {});
    socket.once('data', () =>
      socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n'),
    );
  });
  await new Promise(resolve => worker.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => worker.close(resolve)));
  let released = 0;
  const lease = {
    worker: { port: worker.address().port, workerPort: 3000, token: 'private-worker-transport' },
    release: () => released++,
  };
  const call = workerCall({ acquire: async () => lease }, { id: 'one' }, '/internal/management/x');
  await assert.rejects(call, { status: 502, message: 'Your profile could not be reached' });
  assert.equal(released, 1);
});

it('Scenario: Given a worker whose answer comes byte by byte, when 30 s are over, then the call fails and the lease is released', async t => {
  // A real one, made before the clock is the test's own.
  const late = new Promise((_resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('The call still waits')), 5000);
    t.after(() => clearTimeout(timer));
  });
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const worker = net.createServer(socket => {
    socket.on('error', () => {});
    socket.once('data', () => {
      socket.write('HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{');
      t.mock.timers.tick(20_000);
      socket.write(' ', () => t.mock.timers.tick(10_000));
    });
  });
  await new Promise(resolve => worker.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => worker.close(resolve)));
  let released = 0;
  const lease = {
    worker: { port: worker.address().port, workerPort: 3000, token: 'private-worker-transport' },
    release: () => released++,
  };
  const call = workerCall({ acquire: async () => lease }, { id: 'one' }, '/internal/management/x');
  await assert.rejects(Promise.race([call, late]), {
    status: 504,
    message: 'Your profile did not respond in time',
  });
  assert.equal(released, 1);
});

it('Scenario: Given an organization tracker connection on the gateway, when a member opens Metrics or triages tickets, then the member worker is handed the chosen tracker row first, that of a viewer only its name, other companies get none, and no browser sees the token', async t => {
  const f = await fixture(t);
  const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
  const analyst = await f.signIn('analyst');
  const outsider = await f.signIn('outsider', 'org_Beta456', 'administrator');
  const jira = {
    name: 'Security Jira',
    kind: 'tracker',
    provider: 'jira',
    baseUrl: 'https://acme.atlassian.net',
    username: 'security@example.test',
    project: 'SEC',
    issueType: 'Task',
    triageQuery: 'project = SEC AND labels = security',
    token: 'fixture-gateway-jira-token',
    isDefault: true,
  };
  const saved = await f.call('/api/management/connections', {
    method: 'POST',
    cookie: admin.cookie,
    json: jira,
  });
  assert.ok(saved.status < 300, JSON.stringify(saved.body));
  // A management route reads the registry itself: nothing is handed to a worker.
  await f.call('/api/management/connections', { cookie: analyst.cookie });
  assert.deepEqual(f.seen, []);
  const metrics = await f.call('/api/trackers', { cookie: analyst.cookie });
  assert.doesNotMatch(JSON.stringify(metrics.body), /fixture-gateway-jira-token/);
  assert.deepEqual(
    f.seen.map(entry => entry.url),
    ['/internal/management/trackers', '/api/trackers'],
  );
  const choices = [
    { id: saved.body.connection.id, provider: 'jira', name: 'Security Jira', isDefault: true },
  ];
  assert.deepEqual(f.seen[0].body, {
    connections: [
      {
        id: saved.body.connection.id,
        provider: 'jira',
        token: 'fixture-gateway-jira-token',
        baseUrl: 'https://acme.atlassian.net',
        username: 'security@example.test',
        project: 'SEC',
        triageQuery: 'project = SEC AND labels = security',
        kind: 'tracker',
        enabled: true,
        isDefault: true,
      },
    ],
    choices,
  });
  const viewer = await f.signIn('viewer', COMPANY.auth0OrganizationId, 'viewer');
  for (const route of [
    '/api/trackers',
    '/api/metrics/trackers',
    '/api/metrics/sources',
    '/api/issue-trackers/jira/settings?connection=' + saved.body.connection.id,
  ]) {
    f.seen.length = 0;
    await f.call(route, { cookie: viewer.cookie });
    assert.deepEqual(
      f.seen.map(({ url }) => url),
      ['/internal/management/trackers', route],
    );
    assert.deepEqual(f.seen[0].body, { connections: [], choices }, route);
  }
  f.seen.length = 0;
  await f.call('/api/issue-trackers/jira/triage', {
    method: 'POST',
    cookie: outsider.cookie,
    json: { references: 'SEC-7' },
  });
  assert.deepEqual(f.seen[0], {
    url: '/internal/management/trackers',
    body: { connections: [], choices: [] },
  });
  assert.equal(f.seen[1].url, '/api/issue-trackers/jira/triage');
  assert.deepEqual(f.seen[1].body, { references: 'SEC-7' });
});

const SOURCE = Object.freeze({
  name: 'Engineering source',
  kind: 'scm',
  provider: 'github',
  organization: 'acme',
});

describe('Feature: The member worker is handed the organization source-control connections for CLI runs', () => {
  it(
    'Scenario: Given a saved source connection, when a member starts Sidekick work or polls it, then ' +
      'only the start hands the worker the resolved row, without a password or private key',
    async t => {
      const f = await fixture(t);
      const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
      const analyst = await f.signIn('analyst');
      const saved = await f.call('/api/management/connections', {
        method: 'POST',
        cookie: admin.cookie,
        json: {
          name: 'Engineering source',
          kind: 'scm',
          provider: 'github',
          organization: 'acme',
          token: 'fixture-source-token',
        },
      });
      assert.ok(saved.status < 300, JSON.stringify(saved.body));
      await f.call('/api/sidekick/jobs', { method: 'POST', cookie: analyst.cookie, json: {} });
      assert.deepEqual(f.seen[0], {
        url: '/internal/management/scm',
        body: {
          connections: [
            {
              id: saved.body.connection.id,
              provider: 'github',
              apiBase: 'https://api.github.com',
              organization: 'acme',
              kind: 'pat',
              token: 'fixture-source-token',
            },
          ],
        },
      });
      assert.equal(f.seen[1].url, '/api/sidekick/jobs');
      f.seen.length = 0;
      await f.call('/api/sidekick/jobs/fixture-job', { cookie: analyst.cookie });
      assert.deepEqual(
        f.seen.map(entry => entry.url),
        ['/api/sidekick/jobs/fixture-job'],
      );
    },
  );

  it(
    'Scenario: Given a saved source connection and a viewer, when the viewer reads Sidekick, then the ' +
      'worker is handed an empty list and no organization credential',
    async t => {
      const f = await fixture(t);
      const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
      const viewer = await f.signIn('viewer', COMPANY.auth0OrganizationId, 'viewer');
      await f.call('/api/management/connections', {
        method: 'POST',
        cookie: admin.cookie,
        json: { ...SOURCE, token: 'fixture-source-token' },
      });
      f.seen.length = 0;
      await f.call('/api/sidekick/loadouts', {
        cookie: viewer.cookie,
      });
      assert.deepEqual(f.seen[0], { url: '/internal/management/scm', body: { connections: [] } });
      assert.equal(JSON.stringify(f.seen).includes('fixture-source-token'), false);
    },
  );

  it(
    'Scenario: Given a member with an open WebSocket, when an administrator deletes the source ' +
      'connection, then the open socket’s worker is handed the list without it at once',
    async t => {
      const f = await fixture(t);
      const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
      const analyst = await f.signIn('analyst');
      const saved = await f.call('/api/management/connections', {
        method: 'POST',
        cookie: admin.cookie,
        json: { ...SOURCE, token: 'fixture-source-token' },
      });
      const handed = f.nextAt('/internal/management/scm');
      await f.openSocket(analyst.cookie);
      assert.equal((await handed).connections.length, 1);
      const rehanded = f.nextAt('/internal/management/scm');
      const deleted = await f.call(`/api/management/connections/${saved.body.connection.id}`, {
        method: 'DELETE',
        cookie: admin.cookie,
      });
      assert.equal(deleted.status, 200, JSON.stringify(deleted.body));
      assert.deepEqual(await rehanded, { connections: [] });
    },
  );
});

it('pulls shared issues only for authorized members and pins profile selectors before any provider or worker read', async t => {
  const f = await fixture(t),
    admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator'),
    analyst = await f.signIn('analyst');
  const viewer = await f.signIn('viewer', COMPANY.auth0OrganizationId, 'viewer'),
    outsider = await f.signIn('outsider', 'org_Beta456', 'administrator');
  const id = (
    await f.call('/api/management/connections', {
      method: 'POST',
      cookie: admin.cookie,
      json: {
        name: 'Issues',
        kind: 'tracker',
        provider: 'github-issues',
        repository: 'acme/app',
        token: 'fixture-private-token',
      },
    })
  ).body.connection.id;
  const input = { sources: [{ connectionId: id }] };
  assert.equal(
    (
      await f.call('/api/management/findings/pull', {
        method: 'POST',
        cookie: viewer.cookie,
        json: input,
      })
    ).status,
    403,
  );
  assert.equal(f.upstream.length, 0);
  assert.equal(
    (
      await f.call('/api/management/findings/pull', {
        method: 'POST',
        cookie: analyst.cookie,
        json: input,
        headers: { 'X-Threatlint-Profile': admin.body.user.id },
      })
    ).status,
    409,
  );
  assert.equal(f.upstream.length, 0);
  const other = await f.call('/api/management/findings/pull', {
    method: 'POST',
    cookie: outsider.cookie,
    json: input,
  });
  assert.match(other.body.sources[0].error, /not found/);
  assert.equal(f.upstream.length, 0);
  const result = await f.call('/api/management/findings/pull', {
    method: 'POST',
    cookie: analyst.cookie,
    json: input,
  });
  assert.equal(result.status, 200);
  assert.equal(result.body.findings.length, 1);
  assert.equal(f.upstream.length, 1);
  assert.equal(f.upstream[0].options.method, 'GET');
  assert.equal(JSON.stringify(result.body).includes('fixture-private-token'), false);
  assert.equal(
    (await f.call('/api/management/findings', { cookie: admin.cookie })).body.findings.length,
    1,
  );
  assert.equal(
    (await f.call('/api/management/findings', { cookie: outsider.cookie })).body.findings.length,
    0,
  );
  const before = f.seen.length;
  assert.equal(
    (
      await f.call('/api/management/issue-sources', {
        cookie: analyst.cookie,
        headers: { 'X-Threatlint-Profile': admin.body.user.id },
      })
    ).status,
    409,
  );
  assert.equal(f.seen.length, before);
});

it('discovers and pulls ServiceNow only through the requesting member’s leased private worker', async t => {
  const f = await fixture(t),
    analyst = await f.signIn('analyst');
  const sources = await f.call('/api/management/issue-sources', { cookie: analyst.cookie });
  assert.equal(sources.body.sources[0].id, 'servicenow-avit');
  assert.equal(sources.body.sources[0].available, true);
  assert.equal(JSON.stringify(sources.body).includes('private-worker-transport'), false);
  const result = await f.call('/api/management/findings/pull', {
    method: 'POST',
    cookie: analyst.cookie,
    json: { sources: [{ connectionId: 'servicenow-avit', filters: { state: '1' } }] },
  });
  assert.equal(result.body.findings[0].externalId, 'AVIT0000001');
  assert.deepEqual(f.acquired, [analyst.body.user.id, analyst.body.user.id, analyst.body.user.id]);
  assert.equal(f.released(), 3);
  assert.deepEqual(f.seen.at(-1), {
    url: '/internal/management/servicenow/page',
    body: { instance: 'https://qa.service-now.com', filters: { state: '1' }, offset: 0 },
  });
  assert.equal(f.upstream.length, 0);
  assert.equal(
    (await f.call('/internal/management/servicenow/source', { cookie: analyst.cookie })).status,
    404,
  );
});

describe('Feature: what the gateway hands to a member runtime', () => {
  const GATEWAY = path.join(__dirname, '..', 'lib', 'management-gateway.cjs');
  const ROUTES = path.join(__dirname, '..', 'lib', 'routes', 'management.cjs');
  const HANDOFF = path.join(__dirname, '..', 'lib', 'scm-handoff.cjs');

  /** The gateway's part alone over one worker, whose requests are in bodies. */
  async function mounted(t, options = {}, workers = {}) {
    const bodies = [];
    const worker = http.createServer((req, res) => {
      let body = '';
      req.on('data', chunk => {
        body += chunk;
      });
      req.on('end', () => {
        bodies.push({ url: req.url, body: JSON.parse(body) });
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ id: 'active-source', provider: 'gitlab', account: 'acme' }));
      });
    });
    await new Promise(resolve => worker.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise(resolve => worker.close(resolve)));
    const port = worker.address().port;
    const lease = () => ({
      worker: { port, workerPort: port, token: 'private-worker-transport' },
      release: () => {},
    });
    // The route table is replaced by one that hands back the options the gateway gives it.
    const { registerGatewayManagement } = loadPatched(GATEWAY, [], {
      requires: {
        [ROUTES]: {
          registerManagementRoutes: (_app, given) => ({
            ...given,
            storeFor: async () => ({ state: { connections: [] } }),
          }),
        },
        [HANDOFF]: { resolveHandoff: async () => ({ connections: ['minted'] }) },
      },
    });
    const management = registerGatewayManagement(
      { use: () => {} },
      {
        scopeDirectory: () => os.tmpdir(),
        userForRequest: () => ({ id: 'member-1' }),
        workers: { acquire: async () => lease(), leaseIfReady: () => lease(), ...workers },
        ...options,
      },
    );
    return { management, bodies };
  }

  for (const [what, confirmScm, connections] of [
    ['is not asked', null, ['minted']],
    ['says yes', async () => true, ['minted']],
    ['says no', async () => false, []],
    ['does not answer', async () => Promise.reject(new Error('gone')), []],
  ])
    it(`Scenario: Given minted connections, when the project ${what} about the member, then ${connections.length ? 'they are' : 'an empty list is'} handed over`, async t => {
      const { management, bodies } = await mounted(t, { confirmScm });
      await management.handScm({});
      assert.deepEqual(bodies, [{ url: '/internal/management/scm', body: { connections } }]);
    });

  it('Scenario: Given a member whose worker does not run, when connections change under an open socket, then none is started for it, but a request starts one', async t => {
    let started = 0;
    const none = {
      leaseIfReady: () => null,
      acquire: async () => {
        started += 1;
        throw new Error('no more than this');
      },
    };
    const { management } = await mounted(t, { confirmScm: async () => true }, none);
    await management.handScm({}, { socket: true });
    assert.equal(started, 0);
    await management.handScm({});
    assert.equal(started, 1);
    const plain = await mounted(t, {}, none);
    await plain.management.handScm({}, { socket: true });
    assert.equal(started, 2, 'without the project it is as before');
  });

  it(
    'Scenario: Given an activation input with further fields, when the gateway activates it, ' +
      'then the worker receives only the activation fields, never a password or private key',
    async t => {
      const { management: options, bodies } = await mounted(t);
      const extra = {
        baseUrl: 'https://git.corp.example',
        apiBase: 'https://git.corp.example/api',
        kind: 'scm',
        name: 'Engineering source',
        password: 'fixture-entra-password',
        privateKey: 'fixture-app-private-key',
      };
      await options.activateSource(
        {},
        {
          connectionId: 'row-1',
          provider: 'gitlab',
          token: 'fixture-source-token',
          organization: 'acme',
          ...extra,
        },
      );
      await options.activateSource(
        {},
        {
          connectionId: 'row-2',
          provider: 'azure-devops',
          token: 'fixture-minted-token',
          tokenType: 'bearer',
          expiresAt: 1_900_000_000_000,
          organization: 'acme',
          ...extra,
        },
      );
      assert.deepEqual(bodies, [
        {
          url: '/internal/management/source',
          body: {
            connectionId: 'row-1',
            provider: 'gitlab',
            token: 'fixture-source-token',
            organization: 'acme',
            baseUrl: 'https://git.corp.example',
          },
        },
        {
          url: '/internal/management/source',
          body: {
            connectionId: 'row-2',
            provider: 'azure-devops',
            token: 'fixture-minted-token',
            tokenType: 'bearer',
            expiresAt: 1_900_000_000_000,
            organization: 'acme',
            baseUrl: 'https://git.corp.example',
          },
        },
      ]);
      assert.doesNotMatch(JSON.stringify(bodies), /fixture-entra-password|fixture-app-private-key/);
    },
  );
});

describe('Feature: a change that waited is asked about again', () => {
  const ROUTE = '/api/management';
  const REFUSED = { error: 'Your role changed. Reload this page.' };
  const tracker = name => ({
    ...{ name, kind: 'tracker', provider: 'github-issues', repository: `acme/${name}` },
    token: 'fixture-token-only',
  });
  /** What holds the change up, the change, and the part of its answer that says so when it goes on. */
  const ROWS = [
    ['another change', 'connections', () => tracker('late')],
    ['another change', 'connections/CONNECTION/default', () => ({})],
    ['another change', 'connections/CONNECTION/activate', () => ({})],
    ['the start of their worker', 'connections/CONNECTION/activate', () => ({})],
    ['the provider', 'connections/connect', () => tracker('late')],
    ['the provider', 'findings/import', id => ({ connectionId: id, ids: ['7'] })],
    ['the provider', 'findings/sync', () => ({})],
    [
      'the provider',
      'findings/FINDING/close',
      () => ({ confirm: true, reportId: REVIEW, findingId: 'FR-001' }),
    ],
    ['the provider', 'findings/pull', id => ({ sources: [{ connectionId: id }] }), 'sources'],
    [
      'their worker',
      'findings/create',
      id => ({ connectionId: id, reportId: REPORT, findingId: 'TM-001' }),
    ],
  ];
  /** By holder: the gate, and where it shows that the change has got there. */
  const GATES = {
    'another change': ['provider', 'upstream'],
    'the provider': ['provider', 'upstream'],
    'their worker': ['worker', 'seen'],
    'the start of their worker': ['start', 'acquired'],
  };
  for (const [holder, change, json, part] of ROWS)
    it(`Scenario: Given an administrator whose ${change} waits for ${holder}, when they may only view from then on, then nothing is changed`, async t => {
      const f = await fixture(t);
      const [admin, other] = [
        await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator'),
        await f.signIn('other', COMPANY.auth0OrganizationId, 'administrator'),
      ];
      const post = ({ cookie }, route, body = {}) =>
        f.call(route, { method: 'POST', cookie, json: body });
      const [gate, place] = GATES[holder];
      const source = change.endsWith('activate')
        ? { ...SOURCE, token: 'fixture-token-only' }
        : null;
      const { connection } = (await post(admin, `${ROUTE}/connections`, source ?? tracker('app')))
        .body;
      const { id } = connection;
      const seven = { connectionId: id, ids: ['7'] };
      if (!source) assert.equal((await post(admin, `${ROUTE}/findings/import`, seven)).status, 200);
      const state = async () => [
        (await f.call(`${ROUTE}/connections`, admin)).body.connections,
        (await f.call(`${ROUTE}/findings`, admin)).body.findings,
      ];
      const before = await state();
      const route = change.replace('CONNECTION', id).replace('FINDING', before[1][0]?.id);
      f[place].length = 0;

      let release;
      f.gate[gate] = new Promise(resolve => (release = resolve));
      const arrived = async () => {
        while (!f[place].length) await new Promise(setImmediate);
      };
      const isQueued = holder === 'another change';
      const first = isQueued && post(admin, `${ROUTE}/connections/${id}/test`);
      if (isQueued) await arrived();
      const waiting = post(other, `${ROUTE}/${route}`, json(id));
      if (!isQueued) await arrived();
      assert.equal((await f.call(`${ROUTE}/connections`, other)).status, 200);
      const demoted = await post(admin, '/api/access/members', {
        ...{ userId: other.body.user.id, role: 'viewer' },
      });
      assert.equal(demoted.status, 200, JSON.stringify(demoted.body));
      release();
      await first;
      const { status, body } = await waiting;
      if (part) {
        assert.equal(status, 200);
        assert.deepEqual(
          body[part].map(({ error }) => error),
          [REFUSED.error],
        );
        assert.deepEqual(body.findings, []);
      } else assert.deepEqual([status, body], [403, REFUSED]);
      assert.deepEqual(await state(), before);
      assert.deepEqual(
        f.seen.filter(({ url }) => url === '/internal/management/source'),
        [],
      );
      assert.equal(
        f.upstream.some(({ options }) => options.method === 'POST'),
        false,
      );
    });
});

describe('Feature: a worker that starts is handed only what its member may still use', () => {
  it('Scenario: Given source connections that were allowed and minted, when the member may not review any more once their worker runs, then an empty list is handed over', async t => {
    const f = await fixture(t);
    const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
    const other = await f.signIn('other');
    const post = ({ cookie }, route, json) => f.call(route, { method: 'POST', cookie, json });
    const source = { ...SOURCE, token: 'fixture-token-only' };
    assert.equal((await post(admin, '/api/management/connections', source)).status, 200);
    f.acquired.length = 0;
    let release;
    f.gate.start = new Promise(resolve => (release = resolve));
    const job = post(other, '/api/sidekick/jobs', {});
    while (!f.acquired.length) await new Promise(setImmediate);
    const role = { userId: other.body.user.id, role: 'viewer' };
    assert.equal((await post(admin, '/api/access/members', role)).status, 200);
    release();
    assert.equal((await job).status, 403);
    assert.deepEqual(f.seen, [{ url: '/internal/management/scm', body: { connections: [] } }]);
  });

  it('Scenario: Given an administrator whose worker starts for a triage, when they may only view from then on, then it is handed empty lists', async t => {
    const f = await fixture(t);
    const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
    const other = await f.signIn('other', COMPANY.auth0OrganizationId, 'administrator');
    const post = ({ cookie }, route, json) => f.call(route, { method: 'POST', cookie, json });
    const saved = await post(admin, '/api/management/connections', {
      ...{ name: 'Issues', kind: 'tracker', provider: 'github-issues', repository: 'acme/app' },
      token: 'fixture-token-only',
    });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    f.acquired.length = 0;
    let release;
    f.gate.start = new Promise(resolve => (release = resolve));
    const triage = post(other, '/api/issue-trackers/github-issues/triage', { references: '7' });
    while (!f.acquired.length) await new Promise(setImmediate);
    const role = { userId: other.body.user.id, role: 'viewer' };
    assert.equal((await post(admin, '/api/access/members', role)).status, 200);
    release();
    assert.equal((await triage).status, 403);
    assert.deepEqual(f.seen, [
      { url: '/internal/management/trackers', body: { connections: [], choices: [] } },
    ]);
  });
});

describe('Feature: Connect on the gateway tests a shared connection before the organization saves it', () => {
  it(
    'Scenario: Given an administrator, an analyst and a Parameter Store reference, when each asks ' +
      'the gateway to Connect, then only the administrator saves, after the probe, and the ' +
      'reference is refused because the gateway has no AWS session',
    async t => {
      const f = await fixture(t);
      const admin = await f.signIn('admin', COMPANY.auth0OrganizationId, 'administrator');
      const analyst = await f.signIn('analyst');
      const settings = {
        name: 'Application issues',
        kind: 'tracker',
        provider: 'github-issues',
        repository: 'acme/app',
      };
      const refused = await f.call('/api/management/connections/connect', {
        method: 'POST',
        cookie: analyst.cookie,
        json: { ...settings, token: 'fixture-token-only' },
      });
      assert.equal(refused.status, 403);
      const hosted = await f.call('/api/management/connections/connect', {
        method: 'POST',
        cookie: admin.cookie,
        json: { ...settings, tokenParameter: { parameter: '/acme/github-token' } },
      });
      assert.equal(hosted.status, 400);
      assert.equal(
        hosted.body.error,
        'AWS Parameter Store is available in the desktop app. Enter the secret instead.',
      );
      assert.equal(f.upstream.length, 0);
      const connected = await f.call('/api/management/connections/connect', {
        method: 'POST',
        cookie: admin.cookie,
        json: { ...settings, token: 'fixture-token-only' },
      });
      assert.equal(connected.status, 200, JSON.stringify(connected.body));
      assert.equal(f.upstream.length, 1);
      assert.equal(new URL(f.upstream[0].url).origin, 'https://api.github.com');
      assert.equal(f.upstream[0].options.redirect, 'error');
      assert.equal(JSON.stringify(connected.body).includes('fixture-token-only'), false);
      const list = await f.call('/api/management/connections', { cookie: analyst.cookie });
      assert.equal(list.body.connections.length, 1);
    },
  );
});
