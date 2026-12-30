'use strict';

/**
 * Specification of the gateway's worker proxy (web/lib/gateway/worker-proxy.cjs) over fakes: the refusals
 * that happen before a worker is leased, what is passed on to one, the second session check after the lease,
 * and that nothing is left of what has ended. The full proxy paths
 * over real loopback sockets are pinned by gateway-boundary-pins and server-core-gateway-invariants.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const http = require('node:http');
const { Duplex, PassThrough } = require('node:stream');
const { pausedAccess, unknownAccess } = require('../lib/gateway/membership.cjs');
const { createWorkerProxy, relayedHeaders } = require('../lib/gateway/worker-proxy.cjs');
const { PERMISSIONS, suspendedText } = require('../lib/permissions.cjs');

const ORIGIN = new URL('http://127.0.0.1:4100');

function deps(overrides = {}) {
  const calls = { acquired: 0, released: 0, tracked: 0 };
  const base = {
    workers: {
      acquire: async () => {
        calls.acquired++;
        return {
          worker: { port: 1, workerPort: 3000, token: 't' },
          release: () => calls.released++,
        };
      },
    },
    access: { permissionsFor: () => ({ role: 'analyst', permissions: { review: true } }) },
    verifiedSession: async () => ({ user: { id: 'u1' } }),
    trackTunnel: () => {
      calls.tracked++;
      return () => {};
    },
    allowed: () => true,
    origin: ORIGIN,
    securityHeaders: { 'Content-Security-Policy': "default-src 'self'" },
  };
  return { calls, deps: { ...base, ...overrides } };
}

/** A client's connection. It stays open after end(), as one whose client does not close its side. */
class Connection extends EventEmitter {
  destroyed = false;
  isRead = false;
  written = '';
  resume() {
    this.isRead = true;
  }
  end(text) {
    this.written += text;
    this.writableEnded = true;
  }
  destroy() {
    this.destroyed = true;
    this.emit('close');
  }
}
const socket = () => new Connection();

function response() {
  const res = { destroyed: false, headers: {}, once() {} };
  res.set = (name, value) => {
    res.headers[name] = value;
    return res;
  };
  res.status = code => {
    res.statusCode = code;
    return res;
  };
  res.json = body => {
    res.body = body;
    return res;
  };
  return res;
}

/** A request of a signed-in person, as the gate hands it on. */
const request = (originalUrl, { method = 'GET', headers = {} } = {}) => ({
  method,
  originalUrl,
  headers,
  socket: socket(),
  threatlintSession: { user: { id: 'u1' } },
  pipe() {},
});

/** The requests to a worker while the test runs, as their emitters. No request leaves. */
function workerRequests(t) {
  const made = [];
  t.mock.method(http, 'request', () => {
    const sent = Object.assign(new EventEmitter(), {
      destroyed: false,
      end() {},
      // As in Node, one that is destroyed before its answer says so.
      destroy() {
        if (this.destroyed) return;
        this.destroyed = true;
        this.emit('error', new Error('socket hang up'));
      },
    });
    made.push(sent);
    return sent;
  });
  return made;
}

/** An upgrade of the page, whose origin is right. */
const upgradeRequest = () => ({ url: '/', headers: { origin: ORIGIN.origin } });

/** The paths that are asked of a worker while the test runs. No request leaves. */
function requestsSent(t) {
  const sent = [];
  t.mock.method(http, 'request', options => {
    sent.push(options.path);
    return { on() {}, end() {} };
  });
  return sent;
}

const refusal = status => `HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`;

describe('Feature: the worker proxy refuses upgrades before any lease', () => {
  it('Scenario: Given an upgrade the origin guard refuses when it arrives then the socket gets 403 and nothing is verified or leased', async () => {
    let verified = 0;
    const { calls, deps: options } = deps({
      allowed: () => false,
      verifiedSession: async () => {
        verified++;
        return null;
      },
    });
    const target = socket();
    const req = { url: '/', headers: { origin: ORIGIN.origin } };
    await createWorkerProxy(options).upgrade(req, target, Buffer.alloc(0));
    assert.equal(target.written, refusal('403 Forbidden'));
    assert.equal(verified, 0);
    assert.equal(calls.acquired, 0);
    assert.equal(calls.tracked, 0);
  });

  it('Scenario: Given an allowed upgrade without a session, or whose session lookup throws, when it arrives then it gets 401, 409 for a paused membership, or 503, and nothing is leased', async () => {
    for (const [verifiedSession, status] of [
      [async () => null, '401 Unauthorized'],
      [
        async () => {
          throw new Error('organization lookup failed');
        },
        '503 Service Unavailable',
      ],
      [async () => Promise.reject(pausedAccess('Acme')), '409 Conflict'],
      [async () => Promise.reject(unknownAccess()), '503 Service Unavailable'],
    ]) {
      const { calls, deps: options } = deps({ verifiedSession });
      const target = socket();
      const req = { url: '/', headers: { origin: ORIGIN.origin } };
      await createWorkerProxy(options).upgrade(req, target, Buffer.alloc(0));
      assert.equal(target.written, refusal(status));
      assert.equal(calls.acquired, 0);
    }
  });
});

describe('Feature: the worker proxy passes on only what the page asks of a worker', () => {
  const forwarded = async (t, route, destination) => {
    const sent = requestsSent(t);
    const { calls, deps: options } = deps({
      access: { permissionsFor: () => ({ role: 'viewer', permissions: { read: true } }) },
    });
    const res = response();
    const headers = destination === undefined ? {} : { 'sec-fetch-dest': destination };
    const req = request(route, { headers });
    await createWorkerProxy(options).forward(req, res, error => assert.fail(error));
    return { calls, res, sent };
  };

  for (const [asked, destination] of [
    ['fetch', 'empty'],
    ['a link to a download', 'document'],
    ['a browser that does not say what for', undefined],
  ])
    it(`Scenario: Given a request to the API from ${asked}, when it is forwarded, then the worker gets it`, async t => {
      const { calls, sent } = await forwarded(t, '/api/reports?x=1', destination);
      assert.deepEqual([calls.acquired, sent], [1, ['/api/reports?x=1']]);
    });

  for (const [name, route, destination] of [
    ...['script', 'style', 'iframe', 'image', 'worker', 'serviceworker', 'object', ''].map(to => [
      `the API as "${to}"`,
      '/api/reports',
      to,
    ]),
    ['a script of the page', '/app.js'],
    ['the page', '/'],
    ['the API without a route', '/api'],
    ['the internal routes', '/internal/activity'],
    ['the internal routes in capitals', '/Internal'],
    ['an unclear address', '/api/x/../../internal/activity'],
  ])
    it(`Scenario: Given a request for ${name}, when it is forwarded, then it gets 404 and no worker is leased`, async t => {
      const { calls, res, sent } = await forwarded(t, route, destination);
      assert.deepEqual([res.statusCode, res.body], [404, { error: 'Not found' }]);
      assert.deepEqual([calls.acquired, sent], [0, []]);
    });
});

describe('Feature: the worker proxy checks the session again after the lease', () => {
  it('Scenario: Given a request whose session is gone once the worker is leased when it is forwarded then it gets 401 "Sign in to continue" and the lease is released', async () => {
    // The gate's session is on req.threatlintSession; the only verification here is the one after the lease.
    const { calls, deps: options } = deps({ verifiedSession: async () => null });
    const res = response();
    const req = request('/api/x');
    await createWorkerProxy(options).forward(req, res, error => assert.fail(error));
    assert.equal(res.statusCode, 401);
    assert.deepEqual(res.body, { error: 'Sign in to continue' });
    assert.equal(res.headers['X-Threatlint-Auth'], 'required');
    assert.equal(calls.acquired, 1);
    assert.equal(calls.released, 1);
  });

  it('Scenario: Given an upgrade whose session is gone once the worker is leased when acquire returns then the socket gets 401, the lease is released once and no request reaches the worker', async t => {
    // The first verification admits the upgrade; the second, after workers.acquire, finds no session.
    let verified = 0;
    const { calls, deps: options } = deps({
      verifiedSession: async () => (++verified === 1 ? { user: { id: 'u1' } } : null),
    });
    const requests = [];
    const request = http.request;
    http.request = (...args) => {
      requests.push(args);
      return { on() {}, end() {} };
    };
    t.after(() => {
      http.request = request;
    });
    const target = socket();
    const req = { url: '/', headers: { origin: ORIGIN.origin } };
    await createWorkerProxy(options).upgrade(req, target, Buffer.alloc(0));
    assert.equal(target.written, refusal('401 Unauthorized'));
    assert.equal(verified, 2);
    assert.equal(calls.acquired, 1);
    assert.equal(calls.released, 1);
    assert.deepEqual(requests, []);
  });

  it('Scenario: Given beforeUpgrade when an upgrade is admitted after the lease, or its session is gone, then it runs once with the second session before the worker is reached, or never', async t => {
    const order = [];
    const request = http.request;
    http.request = () => {
      order.push('worker');
      return { on() {}, end() {} };
    };
    t.after(() => {
      http.request = request;
    });
    for (const [second, expected] of [
      [{ user: { id: 'u1', fresh: true } }, ['handed u1 true', 'worker']],
      [null, []],
    ]) {
      order.length = 0;
      let verified = 0;
      const { deps: options } = deps({
        verifiedSession: async () => (++verified === 1 ? { user: { id: 'u1' } } : second),
        beforeUpgrade: async req => {
          order.push(`handed ${req.threatlintSession.user.id} ${req.threatlintSession.user.fresh}`);
        },
      });
      const req = { url: '/', headers: { origin: ORIGIN.origin } };
      await createWorkerProxy(options).upgrade(req, socket(), Buffer.alloc(0));
      assert.deepEqual(order, expected);
    }
  });

  it('Scenario: Given an admitted upgrade with beforeUpgrade when its socket stays open then the hand-off runs again every refresh period, and never once the socket closes', async t => {
    t.mock.timers.enable({ apis: ['setInterval'] });
    workerRequests(t);
    let handed = 0;
    const { deps: options } = deps({
      beforeUpgrade: async () => {
        handed++;
      },
      handoffRefreshMs: 1000,
    });
    const target = socket();
    await createWorkerProxy(options).upgrade(
      { url: '/', headers: { origin: ORIGIN.origin } },
      target,
      Buffer.alloc(0),
    );
    assert.equal(handed, 1);
    t.mock.timers.tick(2000);
    assert.equal(handed, 3);
    target.destroy();
    t.mock.timers.tick(5000);
    assert.equal(handed, 3);
  });

  it('Scenario: Given a request whose forwarded address is not the one the routes read, when it is forwarded, then the role is asked about the forwarded one', async t => {
    const sent = requestsSent(t);
    const { calls, deps: options } = deps({
      access: { permissionsFor: () => ({ role: 'viewer', permissions: { read: true } }) },
    });
    const res = response();
    const req = {
      ...request('/api/shared-library/x', { method: 'POST' }),
      workbenchPath: '/api/runtime/scans',
    };
    await createWorkerProxy(options).forward(req, res, error => assert.fail(error));
    assert.equal(res.statusCode, 403);
    assert.deepEqual([calls.acquired, calls.released, sent], [1, 1, []]);
  });

  const CHANGED = { error: 'Your role changed. Reload this page.', code: 'role_forbidden' };
  const inSuspended = role => ({
    ...{ role, permissions: PERMISSIONS.viewer, suspended: { name: 'Acme' } },
  });
  for (const [what, current, [method, route], refused] of [
    [
      ...['a suspension', inSuspended('analyst'), ['POST', '/api/scan-import']],
      { status: 409, body: { error: suspendedText('Acme'), code: 'suspended' } },
    ],
    ['a suspension', inSuspended('analyst'), ['POST', '/api/scan-import/x/cancel'], null],
    [
      ...['a suspension', inSuspended('analyst'), ['POST', '/api/semgrep/settings']],
      { status: 403, body: CHANGED },
    ],
    [
      ...['a role of a viewer', { role: 'viewer', permissions: PERMISSIONS.viewer }],
      ...[['POST', '/api/scan-import/x/cancel'], { status: 403, body: CHANGED }],
    ],
  ])
    it(`Scenario: Given ${method} ${route} that the gate let through, when ${what} comes while the worker is leased, then it is ${refused ? `refused with ${refused.status}` : 'sent on'}`, async t => {
      const sent = requestsSent(t);
      const { calls, deps: options } = deps({ access: { permissionsFor: () => current } });
      const res = response();
      const req = request(route, { method });
      await createWorkerProxy(options).forward(req, res, error => assert.fail(error));
      assert.deepEqual(sent, refused ? [] : [route]);
      assert.deepEqual([res.statusCode, res.body], [refused?.status, refused?.body]);
      assert.deepEqual([calls.acquired, calls.released], [1, refused ? 1 : 0]);
    });

  for (const during of ['the lease', 'the second look at the session'])
    it(`Scenario: Given a request whose client leaves during ${during}, when it is forwarded, then the lease is released, nothing is answered and no request reaches the worker`, async t => {
      const sent = requestsSent(t);
      const res = response();
      const req = request('/api/x');
      const { calls, deps: options } = deps({
        verifiedSession: async () => {
          req.socket.destroy();
          return { user: { id: 'u1' } };
        },
      });
      if (during === 'the lease') req.socket.destroy();
      await createWorkerProxy(options).forward(req, res, error => assert.fail(error));
      assert.deepEqual([res.statusCode, calls.released, sent], [undefined, 1, []]);
    });

  it('Scenario: Given an upgrade whose client leaves while its session is looked up, when the session is known, then no tunnel is tracked and no worker is leased', async () => {
    const target = socket();
    const { calls, deps: options } = deps({
      verifiedSession: async () => {
        target.destroyed = true;
        return { user: { id: 'u1' } };
      },
    });
    const req = { url: '/', headers: { origin: ORIGIN.origin } };
    await createWorkerProxy(options).upgrade(req, target, Buffer.alloc(0));
    assert.deepEqual([calls.tracked, calls.acquired, target.written], [0, 0, '']);
  });

  it('Scenario: Given workers.acquire that fails when a request is forwarded then the error goes to next and no lease is released', async () => {
    const failure = new Error('no capacity');
    const { calls, deps: options } = deps({
      workers: {
        acquire: async () => {
          throw failure;
        },
      },
    });
    let passed;
    await createWorkerProxy(options).forward(request('/api/x'), response(), error => {
      passed = error;
    });
    assert.equal(passed, failure);
    assert.equal(calls.released, 0);
  });
});

describe('Feature: what has ended keeps no connection, no request to the worker and no lease', () => {
  it('Scenario: Given an upgrade that is refused, when its client goes on sending and does not close, then what it sends is read and the connection ends after 5 s', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const { deps: options } = deps({ allowed: () => false });
    const target = socket();
    await createWorkerProxy(options).upgrade(upgradeRequest(), target, Buffer.alloc(0));
    assert.deepEqual([target.isRead, target.destroyed], [true, false]);
    t.mock.timers.tick(5000);
    assert.equal(target.destroyed, true);
  });

  for (const [what, ends, answer] of [
    ['whose worker answers without a 101', ({ sent }) => sent.emit('response'), '502 Bad Gateway'],
    [
      'whose worker does not answer in time',
      ({ t }) => t.mock.timers.tick(1000),
      '502 Bad Gateway',
    ],
    ['whose client leaves before the 101', ({ target }) => target.destroy(), null],
  ])
    it(`Scenario: Given an upgrade ${what}, when that happens, then the request to the worker ends and the lease is released`, async t => {
      t.mock.timers.enable({ apis: ['setTimeout'] });
      const made = workerRequests(t);
      const { calls, deps: options } = deps({ handshakeMs: 1000 });
      const target = socket();
      await createWorkerProxy(options).upgrade(upgradeRequest(), target, Buffer.alloc(0));
      const [sent] = made;
      assert.deepEqual([sent.destroyed, calls.released], [false, 0]);
      ends({ t, sent, target });
      // The real lease is idempotent.
      assert.deepEqual([sent.destroyed, calls.released > 0], [true, true]);
      assert.equal(target.written, answer ? refusal(answer) : '');
    });

  it('Scenario: Given an upgrade that the worker accepted, when the time for the handshake is over, then the WebSocket stays open', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const made = workerRequests(t);
    const { calls, deps: options } = deps({ handshakeMs: 1000 });
    const [target, upstream] = [new PassThrough(), new PassThrough()];
    await createWorkerProxy(options).upgrade(upgradeRequest(), target, Buffer.alloc(0));
    made[0].emit('upgrade', { headers: {} }, upstream, Buffer.alloc(0));
    t.mock.timers.tick(1000);
    assert.deepEqual([target.destroyed, upstream.destroyed, calls.released], [false, false, 0]);
    target.destroy();
  });

  it('Scenario: Given an open WebSocket whose worker does not close, when its browser does, then both sides end after 5 s and the lease is released', async t => {
    const made = workerRequests(t);
    const { calls, deps: options } = deps();
    // Two connections that stay open after the other side has ended, as the server's do.
    const [target, upstream] = [0, 1].map(
      () => new Duplex({ read() {}, write: (_chunk, _encoding, done) => done() }),
    );
    await createWorkerProxy(options).upgrade(upgradeRequest(), target, Buffer.alloc(0));
    t.mock.timers.enable({ apis: ['setTimeout'] });
    made[0].emit('upgrade', { headers: {} }, upstream, Buffer.alloc(0));
    target.push(null);
    const settled = () => new Promise(resolve => setImmediate(resolve));
    await settled();
    t.mock.timers.tick(4999);
    await settled();
    assert.deepEqual([target.destroyed, calls.released], [false, 0]);
    t.mock.timers.tick(1);
    await settled();
    assert.deepEqual([target.destroyed, upstream.destroyed, calls.released], [true, true, 1]);
  });

  it('Scenario: Given a profile with 32 WebSockets, when it opens one more, then that one gets 429, another profile still gets one, and so does the first once one has closed', async t => {
    workerRequests(t);
    let id = 'u1';
    const { calls, deps: options } = deps({ verifiedSession: async () => ({ user: { id } }) });
    const { upgrade } = createWorkerProxy(options);
    const open = async () => {
      const target = socket();
      await upgrade(upgradeRequest(), target, Buffer.alloc(0));
      return target;
    };
    const first = await open();
    for (let count = 1; count < 32; count++) assert.equal((await open()).written, '');
    assert.equal((await open()).written, refusal('429 Too Many Requests'));
    assert.equal(calls.acquired, 32);
    id = 'u2';
    assert.equal((await open()).written, '');
    id = 'u1';
    first.destroy();
    assert.equal((await open()).written, '');
    assert.equal((await open()).written, refusal('429 Too Many Requests'));
  });

  it('Scenario: Given a request that waits behind another answer on its connection, when that connection closes, then its request to the worker ends, the lease is released and no listener is left', async t => {
    const made = workerRequests(t);
    const { calls, deps: options } = deps({
      access: { permissionsFor: () => ({ role: 'viewer', permissions: { read: true } }) },
    });
    const req = request('/api/x');
    // response() tells nothing of the connection, as the answer of a request that waits.
    await createWorkerProxy(options).forward(req, response(), error => assert.fail(error));
    assert.equal(calls.released, 0);
    req.socket.destroy();
    assert.deepEqual([made[0].destroyed, calls.released > 0], [true, true]);
    assert.equal(req.socket.listenerCount('close'), 0);
  });

  it('Scenario: Given requests one after another on a kept connection, when each is answered, then none leaves a listener on it', async t => {
    workerRequests(t);
    const { calls, deps: options } = deps({
      access: { permissionsFor: () => ({ role: 'viewer', permissions: { read: true } }) },
    });
    const { forward } = createWorkerProxy(options);
    const connection = socket();
    for (let count = 1; count <= 3; count++) {
      const res = Object.assign(new EventEmitter(), response(), {
        once: EventEmitter.prototype.once,
      });
      await forward({ ...request('/api/x'), socket: connection }, res, error => assert.fail(error));
      res.emit('finish');
      assert.deepEqual([calls.released >= count, connection.listenerCount('close')], [true, 0]);
    }
  });
});

describe('Feature: the headers the worker proxy relays from a worker reply', () => {
  const policy = "default-src 'none'; sandbox allow-downloads; frame-ancestors 'none'";
  const gateway = Object.freeze({
    'Content-Security-Policy': "default-src 'self'",
    'Cache-Control': 'no-store',
    'X-Frame-Options': 'DENY',
    'Strict-Transport-Security': 'max-age=31536000',
  });
  /** What a download or an answer of the API says about its content. */
  const content = {
    'accept-ranges': 'bytes',
    'content-disposition': 'attachment; filename="report.pdf"',
    'content-length': '4',
    'content-range': 'bytes 0-3/9',
    'content-type': 'application/pdf',
    etag: 'W/"9-1"',
    'last-modified': 'Mon, 28 Dec 2026 00:00:00 GMT',
  };

  it("Scenario: Given a worker reply that sets the gateway's security headers when it is relayed then the gateway's values win, the policy is the one of a worker's reply and what describes the content is kept", () => {
    const relayed = relayedHeaders(
      {
        'cache-control': 'public, max-age=60',
        'x-frame-options': 'ALLOWALL',
        'strict-transport-security': 'max-age=0',
        'content-security-policy': 'default-src *',
        ...content,
      },
      gateway,
    );
    assert.deepEqual(relayed, {
      ...content,
      'cache-control': 'no-store',
      'x-frame-options': 'DENY',
      'strict-transport-security': 'max-age=31536000',
      'content-security-policy': policy,
    });
  });

  it('Scenario: Given a reply whose names are mixed-case when it is relayed then the names are compared case-insensitively and no second spelling survives', () => {
    const relayed = relayedHeaders(
      {
        'X-Frame-Options': 'ALLOWALL',
        'Set-Cookie': 'a=1',
        'Content-Security-Policy-Report-Only': 'x',
      },
      gateway,
    );
    assert.deepEqual(Object.keys(relayed).sort(), [
      'cache-control',
      'content-security-policy',
      'strict-transport-security',
      'x-frame-options',
    ]);
    assert.equal(relayed['x-frame-options'], 'DENY');
  });

  it('Scenario: Given a worker reply with headers that tell the browser or a proxy to do something, in any spelling, when it is relayed then none is passed on, also without a value of the gateway', () => {
    for (const name of [
      'Set-Cookie',
      'sEt-CoOkIe2',
      'CLEAR-SITE-DATA',
      'Location',
      'refresh',
      'Content-Security-Policy-Report-Only',
      'Strict-Transport-Security',
      // A proxy removes the fields that Connection names, the gateway's policy among them.
      'Connection',
      'Keep-Alive',
      'Transfer-Encoding',
      'Trailer',
      'Upgrade',
      'X-Accel-Redirect',
      'NEL',
      'Report-To',
      'Alt-Svc',
      'Access-Control-Allow-Origin',
      'WWW-Authenticate',
      'X-Threatlint-Auth',
      'X-Unknown',
    ])
      assert.deepEqual(
        relayedHeaders(
          { [name]: 'x', 'content-type': 'text/plain' },
          { 'X-Frame-Options': 'DENY' },
        ),
        {
          'content-type': 'text/plain',
          'x-frame-options': 'DENY',
          'content-security-policy': policy,
        },
        name,
      );
  });
});

describe('Feature: the worker proxy gives only the upload of a binary longer to arrive', () => {
  /** What is admitted to the upload deadline when `req` is forwarded with the given session. */
  async function admitted(t, req, overrides = {}) {
    const allowed = [];
    t.mock.method(http, 'request', () => ({ on() {}, end() {}, flushHeaders() {} }));
    const res = response();
    const { deps: options } = deps({
      access: { permissionsFor: () => ({ role: 'analyst', permissions: PERMISSIONS.analyst }) },
      // With the answer: a refusal of the worker while the upload arrives ends the longer time.
      uploads: { allow: (given, answer) => allowed.push([given, answer === res]) },
      ...overrides,
    });
    await createWorkerProxy(options).forward(req, res, () => {});
    return allowed;
  }
  const body = { 'content-type': 'application/octet-stream', 'content-length': '104857600' };

  for (const [what, route, given, count] of [
    ['the upload of a binary', '/api/binary-scans?filename=fw.bin', { method: 'POST' }, 1],
    ['another upload', '/api/scan-import', { method: 'POST' }, 0],
    ['the list of analyses', '/api/binary-scans', { method: 'GET' }, 0],
    ['the cancelling of an analysis', '/api/binary-scans/1/cancel', { method: 'POST' }, 0],
  ])
    it(`Scenario: Given ${what} with a body, when it is piped to the worker, then it is given the longer time ${count ? 'once' : 'never'}`, async t => {
      const req = request(route, { ...given, headers: body });
      assert.deepEqual(await admitted(t, req), count ? [[req, true]] : []);
    });

  for (const [what, overrides] of [
    ['whose session is gone once the worker is leased', { verifiedSession: async () => null }],
    [
      'of a role that may not start an analysis',
      { access: { permissionsFor: () => ({ role: 'viewer', permissions: { read: true } }) } },
    ],
  ])
    it(`Scenario: Given the upload of a binary ${what}, when it is refused, then it is never given the longer time`, async t => {
      const req = request('/api/binary-scans', { method: 'POST', headers: body });
      assert.deepEqual(await admitted(t, req, overrides), []);
    });

  // A proxy keeps the body of a request in a file unless its block for binaries is installed, which
  // also sets this header (deploy/nginx/threatlint-web.conf).
  const STREAMED = { 'x-threatlint-unbuffered': '1' };
  for (const [what, behindProxy, route, headers, status] of [
    [
      'a binary that the proxy says it passes on as it arrives',
      true,
      '/api/binary-scans',
      STREAMED,
      null,
    ],
    [
      'a binary of which the proxy says nothing',
      true,
      '/api/binary-scans?filename=fw.bin',
      {},
      503,
    ],
    [
      'a binary with another value of the header',
      true,
      '/api/binary-scans/',
      { 'x-threatlint-unbuffered': '0' },
      503,
    ],
    ['a binary sent to a gateway without a proxy', false, '/api/binary-scans', {}, null],
    ['another upload of which the proxy says nothing', true, '/api/scan-import', {}, null],
  ])
    it(`Scenario: Given a gateway ${behindProxy ? 'behind a proxy' : 'that is reached directly'}, when ${what} arrives, then it is ${status ? 'refused with 503 before a worker is asked or a byte is passed on' : 'passed on to the worker'}`, async t => {
      const piped = [];
      const res = response();
      t.mock.method(http, 'request', () => ({ on() {}, end() {}, flushHeaders() {} }));
      const { calls, deps: options } = deps({
        access: { permissionsFor: () => ({ role: 'analyst', permissions: PERMISSIONS.analyst }) },
        behindProxy,
      });
      const req = request(route, { method: 'POST', headers: { ...body, ...headers } });
      req.pipe = to => piped.push(to);
      await createWorkerProxy(options).forward(req, res, () => {});
      assert.deepEqual(
        [res.statusCode ?? null, res.body?.code, piped.length, calls.acquired],
        status ? [503, 'upload_not_streamed', 0, 0] : [null, undefined, 1, 1],
      );
    });
});

describe('Feature: what cannot be sent ends one request only', () => {
  it('Scenario: Given a request with a body whose header Node refuses to write, when it is forwarded, then the error goes to next and the lease is released', async t => {
    const refused = new Error('refused by Node');
    t.mock.method(http, 'request', () => ({
      on() {},
      flushHeaders() {
        throw refused;
      },
    }));
    const { calls, deps: options } = deps({
      access: { permissionsFor: () => ({ role: 'viewer', permissions: { read: true } }) },
    });
    let passed;
    const req = request('/api/x', { headers: { 'content-length': '2' } });
    await createWorkerProxy(options).forward(req, response(), error => {
      passed = error;
    });
    assert.deepEqual([passed, calls.released], [refused, 1]);
  });

  it('Scenario: Given an answer with a header that Node refuses to write, when it is relayed, then the connection is closed and nothing is thrown', async t => {
    let answered;
    t.mock.method(http, 'request', (_options, listener) => {
      answered = listener;
      return { on() {}, end() {}, destroy() {} };
    });
    const { deps: options } = deps({
      access: { permissionsFor: () => ({ role: 'viewer', permissions: { read: true } }) },
    });
    const res = new http.ServerResponse({ method: 'GET' });
    await createWorkerProxy(options).forward(request('/api/x'), res, error => assert.fail(error));
    answered({ statusCode: 200, headers: { 'content-type': '\u0100' } });
    assert.deepEqual([res.destroyed, res.headersSent], [true, false]);
  });
});
