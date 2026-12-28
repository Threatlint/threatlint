'use strict';

const http = require('node:http');
const { requiredPermission } = require('../rbac.cjs');
const { requestPath } = require('./request-path.cjs');

/**
 * The only worker 101 headers the browser receives: the WebSocket handshake. A worker's Set-Cookie,
 * Clear-Site-Data, HSTS, CSP, Location or any other header never reaches the browser on an upgrade.
 */
const HANDSHAKE_HEADERS = Object.freeze([
  'upgrade',
  'connection',
  'sec-websocket-accept',
  'sec-websocket-protocol',
  'sec-websocket-extensions',
]);
/**
 * Client headers a worker never receives: a proxy credential and Proxy-Connection, and headers a server
 * may trust for the caller's address or for the request's URL. Hop-by-hop and framing headers (Connection,
 * Upgrade, Sec-WebSocket-*, Content-Length, Transfer-Encoding, TE, Keep-Alive, Expect, Trailer) still pass.
 */
const DROPPED_CLIENT_HEADERS = Object.freeze([
  'proxy-authorization',
  'proxy-connection',
  'x-real-ip',
  'x-client-ip',
  'true-client-ip',
  'cf-connecting-ip',
  'x-original-url',
  'x-rewrite-url',
  'x-original-host',
]);
/**
 * Worker reply headers the browser never receives over HTTP: cookies (Set-Cookie and the obsolete
 * Set-Cookie2), Clear-Site-Data, which would delete the gateway's session cookie, a report-only policy, and
 * Location and Refresh, which would lead the browser to another address.
 */
const DROPPED_REPLY_HEADERS = Object.freeze([
  'set-cookie',
  'set-cookie2',
  'clear-site-data',
  'content-security-policy-report-only',
  'location',
  'refresh',
]);
/**
 * What the browser says a request is for (Sec-Fetch-Dest) when the page asks a worker: fetch, or a link to
 * a download. Everything else that the page loads is its own file (lib/routes/page-files.cjs), so nothing
 * of a worker is loaded as a script, a style, a frame or a picture. An older browser sends no such header.
 */
const PAGE_REQUESTS = Object.freeze(['empty', 'document']);
/** The answers that make a browser send its request again, elsewhere. 304 is none of them. */
const REDIRECTS = Object.freeze([301, 302, 303, 307, 308]);
/**
 * The policy of every worker reply, in place of the page's: opened as a page it runs no script and is not
 * of this origin. A download needs its own permission in a sandbox.
 */
const REPLY_POLICY = "default-src 'none'; sandbox allow-downloads; frame-ancestors 'none'";

/**
 * A worker's HTTP reply headers as the gateway relays them: names in lower case, without
 * DROPPED_REPLY_HEADERS, and with the gateway's own securityHeaders over the worker's (compared
 * case-insensitively), but for the policy, which is REPLY_POLICY. A name the gateway sets no value for is
 * relayed as the worker sent it.
 */
function relayedHeaders(reply, securityHeaders) {
  const owned = new Set(Object.keys(securityHeaders).map(name => name.toLowerCase()));
  const headers = {};
  for (const [name, value] of Object.entries(reply)) {
    const key = name.toLowerCase();
    if (!DROPPED_REPLY_HEADERS.includes(key) && !owned.has(key)) headers[key] = value;
  }
  for (const [name, value] of Object.entries(securityHeaders)) headers[name.toLowerCase()] = value;
  headers['content-security-policy'] = REPLY_POLICY;
  return headers;
}

/** Whether a worker may see a request at this address: only the page's own requests to the API. */
function isForWorker(target, req) {
  const destination = req.headers['sec-fetch-dest'];
  return (
    Boolean(target?.pathname.toLowerCase().startsWith('/api/')) &&
    (destination === undefined || PAGE_REQUESTS.includes(destination))
  );
}

/**
 * The gateway's two proxies to a signed-in profile's worker: forward (HTTP, the last middleware before
 * the error handler) and upgrade (the server's WebSocket upgrade listener). Both lease the worker and
 * check the session and role again after the lease, forward against the path it sends. forward answers 404
 * to what is not for a worker (isForWorker), before any lease, and 502 in place of a worker's redirect.
 * workerHeaders strips Cookie, Authorization,
 * Forwarded/X-Forwarded-*, the client's X-Threatlint-* headers and DROPPED_CLIENT_HEADERS, adds the
 * worker's own token as X-Threatlint-Worker, and rewrites Host (and Origin, when the client sent one)
 * to the worker's loopback address. Every other client header, hop-by-hop headers included, passes
 * through to the worker (pinned in web/tests/gateway-boundary-pins.test.cjs).
 * A WebSocket is tracked for the tunnel sweep before the worker is leased, and its 101 reply carries
 * only the worker's HANDSHAKE_HEADERS.
 * An HTTP reply is relayed through relayedHeaders. allowed(req) is the gateway's origin guard, origin
 * its own URL, and securityHeaders the headers its first middleware sets ({ name: value }).
 * beforeUpgrade(req), when given, runs once an upgrade is admitted after the lease, with
 * req.threatlintSession set, before the worker is reached: a WebSocket bypasses the express middleware,
 * so this is where the gateway hands the worker what the runs started over it need (management.handScm).
 * It must never throw. While the socket stays open it runs again every handoffRefreshMs (5 minutes), so runs
 * started over a long-lived socket get freshly minted tokens and no connection removed since.
 */
function createWorkerProxy({
  workers,
  access,
  verifiedSession,
  trackTunnel,
  allowed,
  origin,
  securityHeaders,
  beforeUpgrade,
  handoffRefreshMs = 5 * 60_000,
}) {
  function workerHeaders(req, worker) {
    const headers = {
      ...req.headers,
      host: `127.0.0.1:${worker.workerPort}`,
      'x-threatlint-worker': worker.token,
    };
    delete headers.cookie;
    delete headers.authorization;
    for (const key of DROPPED_CLIENT_HEADERS) delete headers[key];
    for (const key of Object.keys(headers))
      if (/^(forwarded|x-forwarded-|x-threatlint-(?!worker$))/.test(key)) delete headers[key];
    if (headers.origin) headers.origin = `http://127.0.0.1:${worker.workerPort}`;
    return headers;
  }
  const forward = async (req, res, next) => {
    const session = req.threatlintSession;
    // The role is asked about the very path the worker is sent, whatever the routes before read.
    const target = requestPath(req.method, req.workbenchPath || req.originalUrl);
    if (!isForWorker(target, req)) return res.status(404).json({ error: 'Not found' });
    let lease;
    try {
      lease = await workers.acquire(session.user);
      const { worker } = lease;
      if (req.aborted || res.destroyed) {
        lease.release();
        return;
      }
      const currentSession = await verifiedSession(req);
      if (!currentSession) {
        lease.release();
        return res
          .set('X-Threatlint-Auth', 'required')
          .status(401)
          .json({ error: 'Sign in to continue' });
      }
      if (
        !access.permissionsFor(currentSession.user).permissions[
          requiredPermission(req.method, target.pathname)
        ]
      ) {
        lease.release();
        return res
          .status(403)
          .json({ error: 'Your role changed. Reload this page.', code: 'role_forbidden' });
      }
      const unavailable = () =>
        res.status(502).json({ error: 'Your Workbench is unavailable. Try again.' });
      const upstream = http.request(
        {
          hostname: '127.0.0.1',
          port: worker.port,
          method: req.method,
          path: target.pathname + target.search,
          headers: workerHeaders(req, worker),
        },
        response => {
          if (REDIRECTS.includes(response.statusCode)) {
            response.resume();
            return unavailable();
          }
          res.writeHead(response.statusCode, relayedHeaders(response.headers, securityHeaders));
          response.pipe(res);
        },
      );
      const releaseLease = () => {
        upstream.destroy();
        lease.release();
      };
      upstream.on('error', () => {
        lease.release();
        if (!res.headersSent) unavailable();
        else res.destroy();
      });
      req.once('aborted', releaseLease);
      res.once('close', releaseLease);
      res.once('finish', releaseLease);
      req.pipe(upstream);
    } catch (error) {
      lease?.release();
      next(error);
    }
  };
  const upgrade = async (req, socket, head) => {
    const reject = status => {
      if (!socket.destroyed) socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`);
    };
    if (!allowed(req) || req.headers.origin !== origin.origin) return reject('403 Forbidden');
    let session;
    try {
      session = await verifiedSession(req);
    } catch (error) {
      return reject(error?.status === 409 ? '409 Conflict' : '503 Service Unavailable');
    }
    if (!session) return reject('401 Unauthorized');
    try {
      if (!access.permissionsFor(session.user).permissions.review) return reject('403 Forbidden');
    } catch {
      return reject('403 Forbidden');
    }
    const target = requestPath(req.method, req.url);
    if (!target) return reject('400 Bad Request');
    const query = new URLSearchParams(target.search);
    if (target.pathname !== '/' || [...query.keys()].some(key => key !== 'profile'))
      return reject('404 Not Found');
    if (query.has('profile') && query.get('profile') !== session.user.id)
      return reject('403 Forbidden');
    const tunnel = { req, socket, upstream: null, release: null };
    // Tracked before workers.acquire, so the sweep can close a revoked member's socket during a slow start.
    const untrack = trackTunnel(tunnel);
    socket.once('close', () => {
      tunnel.upstream?.destroy();
      tunnel.release?.();
      untrack();
    });
    try {
      const lease = await workers.acquire(session.user);
      tunnel.release = lease.release;
      const { worker } = lease;
      const currentSession = await verifiedSession(req);
      if (socket.destroyed || !currentSession) {
        lease.release();
        return reject('401 Unauthorized');
      }
      if (!access.permissionsFor(currentSession.user).permissions.review) {
        lease.release();
        return reject('403 Forbidden');
      }
      if (beforeUpgrade) {
        req.threatlintSession = currentSession;
        await beforeUpgrade(req);
        if (socket.destroyed) return lease.release();
        const refresh = setInterval(() => void beforeUpgrade(req), handoffRefreshMs);
        refresh.unref?.();
        socket.once('close', () => clearInterval(refresh));
      }
      const request = http.request({
        hostname: '127.0.0.1',
        port: worker.port,
        path: '/',
        headers: workerHeaders(req, worker),
      });
      request.on('upgrade', (response, upstream, upstreamHead) => {
        tunnel.upstream = upstream;
        if (socket.destroyed) {
          lease.release();
          return upstream.destroy();
        }
        const headers = Object.entries(response.headers)
          .filter(([key]) => HANDSHAKE_HEADERS.includes(key.toLowerCase()))
          .flatMap(([key, value]) =>
            (Array.isArray(value) ? value : [value]).map(item => `${key}: ${item}`),
          );
        socket.write(`HTTP/1.1 101 Switching Protocols\r\n${headers.join('\r\n')}\r\n\r\n`);
        if (upstreamHead.length) socket.write(upstreamHead);
        if (head.length) upstream.write(head);
        upstream.on('error', () => socket.destroy());
        socket.on('error', () => upstream.destroy());
        upstream.once('close', () => socket.destroy());
        socket.pipe(upstream);
        upstream.pipe(socket);
      });
      request.on('response', response => {
        response.resume();
        lease.release();
        reject('502 Bad Gateway');
      });
      request.on('error', () => {
        lease.release();
        reject('502 Bad Gateway');
      });
      request.end();
    } catch {
      tunnel.release?.();
      reject('503 Service Unavailable');
    }
  };
  return { forward, upgrade };
}

module.exports = { createWorkerProxy, relayedHeaders };
