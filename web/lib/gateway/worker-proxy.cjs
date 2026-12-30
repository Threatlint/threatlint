'use strict';

const http = require('node:http');
const { pipeline } = require('node:stream');
const { requestRefusal } = require('../permissions.cjs');
const { requestPath } = require('./request-path.cjs');
const { isSlowUpload } = require('../upload-deadline.cjs');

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
 * The only headers of a client's request that a worker receives: what the body is and how long, what the
 * API reads (MCP), and the part or version of a download that is asked for. Every other one stays here:
 * credentials, what a server may trust for the caller's address or the request's URL, and what is between
 * the client and the gateway alone, such as Connection, Expect, TE or a Trailer, which Node refuses to
 * send. Node writes the connection's own.
 */
const REQUEST_HEADERS = Object.freeze([
  'accept',
  'content-length',
  'content-type',
  'if-modified-since',
  'if-none-match',
  'if-range',
  'mcp-protocol-version',
  'mcp-session-id',
  'range',
  'transfer-encoding',
]);
/** The same for a WebSocket upgrade: its handshake. */
const UPGRADE_HEADERS = Object.freeze([
  'connection',
  'upgrade',
  'sec-websocket-extensions',
  'sec-websocket-key',
  'sec-websocket-protocol',
  'sec-websocket-version',
]);
/**
 * The only headers of a worker's HTTP reply that the browser receives: what its content is, for the page's
 * requests and for a download. Every other one could tell the browser or a proxy to do something, such as
 * Set-Cookie, Clear-Site-Data, Location, X-Accel-Redirect, or Connection, which can name the gateway's own
 * headers for a proxy to remove. Node writes the framing itself.
 */
const REPLY_HEADERS = Object.freeze([
  'accept-ranges',
  'content-disposition',
  'content-length',
  'content-range',
  'content-type',
  'etag',
  'last-modified',
]);
/**
 * What the browser says a request is for (Sec-Fetch-Dest) when the page asks a worker: fetch, or a link to
 * a download. Everything else that the page loads is its own file (lib/routes/page-files.cjs), so nothing
 * of a worker is loaded as a script, a style, a frame or a picture. An older browser sends no such header.
 */
const PAGE_REQUESTS = Object.freeze(['empty', 'document']);
/** The answers that make a browser send its request again, elsewhere. 304 is none of them. */
const REDIRECTS = Object.freeze([301, 302, 303, 307, 308]);
/** Whether a worker's status is one the browser may get: Node's client also accepts 000 and 999. */
const isRelayed = status => status >= 200 && status < 600 && !REDIRECTS.includes(status);
/**
 * The policy of every worker reply, in place of the page's: opened as a page it runs no script and is not
 * of this origin. A download needs its own permission in a sandbox.
 */
const REPLY_POLICY = "default-src 'none'; sandbox allow-downloads; frame-ancestors 'none'";
/** The WebSockets that one profile may have at a time, waiting ones included: enough for many tabs. */
const MAX_SOCKETS = 32;
/** How long a WebSocket that one side has ended may stay open, so that the last words still arrive. */
const CLOSING_MS = 5000;

const closeSoon = socket => setTimeout(() => socket.destroy(), CLOSING_MS).unref();

/**
 * A worker's HTTP reply headers as the gateway relays them: names in lower case, only REPLY_HEADERS, and
 * with the gateway's own securityHeaders, but for the policy, which is REPLY_POLICY.
 */
function relayedHeaders(reply, securityHeaders) {
  const headers = {};
  for (const [name, value] of Object.entries(reply)) {
    const key = name.toLowerCase();
    if (REPLY_HEADERS.includes(key)) headers[key] = value;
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
 * to what is not for a worker (isForWorker), before any lease, and 502 in place of a worker's redirect,
 * upgrade or odd status (isRelayed). An answer that the worker breaks off is broken off for the browser too.
 * Whatever a worker or a client sends, nothing here may throw outside a promise or emit an unhandled error:
 * that would end the gateway for everybody.
 * A worker receives REQUEST_HEADERS or UPGRADE_HEADERS of the client's, its own token as
 * X-Threatlint-Worker, and as Host (and Origin, when the client sent one) its own loopback address.
 * A WebSocket is tracked for the tunnel sweep before the worker is leased, and its 101 reply carries
 * only the worker's HANDSHAKE_HEADERS.
 * An HTTP reply is relayed through relayedHeaders. allowed(req) is the gateway's origin guard, origin
 * its own URL, and securityHeaders the headers its first middleware sets ({ name: value }).
 * beforeUpgrade(req), when given, runs once an upgrade is admitted after the lease, with
 * req.threatlintSession set, before the worker is reached: a WebSocket bypasses the express middleware,
 * so this is where the gateway hands the worker what the runs started over it need (management.handScm).
 * It must never throw. While the socket stays open it runs again every handoffRefreshMs (5 minutes), so runs
 * started over a long-lived socket get freshly minted tokens and no connection removed since.
 * A profile has at most MAX_SOCKETS WebSockets. One that is refused, or whose worker does not answer with
 * a 101 within handshakeMs, ends with its request to the worker and its lease. An HTTP request has no such
 * limit, as a report may take long: it ends with its client's connection.
 * The body of a request is piped to the worker as it arrives and is never held here, whatever its size.
 * uploads, when given, is the server's upload deadline (lib/upload-deadline.cjs): a large upload that is
 * about to be piped, after every check above, gets its longer time to arrive, and loses it again when
 * the worker answers before it has all arrived, as it does to refuse one.
 * behindProxy says that a reverse proxy on this host passes every request on (THREATLINT_WEB_TRUST_PROXY=1).
 * Such a proxy keeps the body of a request in a file unless it is set not to, and nothing here could see
 * that. So the proxy says it: the block of deploy/nginx/threatlint-web.conf that passes a binary on as it
 * arrives also sets STREAMED, and a large upload without it is refused before a worker is asked.
 */
const STREAMED = 'x-threatlint-unbuffered';
const NOT_STREAMED = {
  error:
    'This server is not set up for binary uploads yet. Ask its operator to install the nginx block for binary uploads.',
  code: 'upload_not_streamed',
};
function createWorkerProxy({
  workers,
  access,
  verifiedSession,
  trackTunnel,
  allowed,
  origin,
  securityHeaders,
  uploads,
  behindProxy = false,
  beforeUpgrade,
  handoffRefreshMs = 5 * 60_000,
  handshakeMs = 30_000,
}) {
  /** By profile ID, how many WebSockets it has. */
  const socketCounts = new Map();
  function workerHeaders(req, worker, passed) {
    const host = `127.0.0.1:${worker.workerPort}`;
    return {
      ...Object.fromEntries(Object.entries(req.headers).filter(([name]) => passed.includes(name))),
      ...{ host, 'x-threatlint-worker': worker.token },
      ...(req.headers.origin ? { origin: `http://${host}` } : {}),
    };
  }
  const forward = async (req, res, next) => {
    const session = req.threatlintSession;
    // The role is asked about the very path the worker is sent, whatever the routes before read.
    const target = requestPath(req.method, req.workbenchPath || req.originalUrl);
    if (!isForWorker(target, req)) return res.status(404).json({ error: 'Not found' });
    if (behindProxy && isSlowUpload(req.method, target.pathname) && req.headers[STREAMED] !== '1')
      return res.status(503).json(NOT_STREAMED);
    let lease;
    try {
      lease = await workers.acquire(session.user);
      const { worker } = lease;
      const currentSession = await verifiedSession(req);
      // The client has left meanwhile, and nothing would tell of it any more.
      if (req.socket.destroyed) return lease.release();
      if (!currentSession) {
        lease.release();
        return res
          .set('X-Threatlint-Auth', 'required')
          .status(401)
          .json({ error: 'Sign in to continue' });
      }
      const current = access.permissionsFor(currentSession.user);
      const refused = requestRefusal(current, req.method, target.pathname);
      if (refused) {
        lease.release();
        const changed = { error: 'Your role changed. Reload this page.', code: 'role_forbidden' };
        return res.status(refused.status).json(refused.status === 403 ? changed : refused.body);
      }
      const unavailable = () =>
        res.status(502).json({ error: 'Your Workbench is unavailable. Try again.' });
      const headers = workerHeaders(req, worker, REQUEST_HEADERS);
      const upstream = http.request(
        {
          hostname: '127.0.0.1',
          port: worker.port,
          method: req.method,
          path: target.pathname + target.search,
          headers,
        },
        response => {
          if (!isRelayed(response.statusCode)) {
            response.resume();
            return unavailable();
          }
          try {
            res.writeHead(response.statusCode, relayedHeaders(response.headers, securityHeaders));
          } catch {
            return res.destroy();
          }
          // Closes both when either ends early; the lease is released when res closes.
          pipeline(response, res, () => {});
        },
      );
      upstream.on('upgrade', (_response, socket) => {
        socket.destroy();
        unavailable();
      });
      const releaseLease = () => {
        req.socket.off('close', releaseLease);
        upstream.destroy();
        lease.release();
      };
      upstream.on('error', () => {
        lease.release();
        if (!res.headersSent) unavailable();
        else res.destroy();
      });
      // res knows nothing of its connection while it waits behind another answer on it.
      // Any number of requests can wait there, each with its listener.
      req.socket.setMaxListeners(0).once('close', releaseLease);
      res.once('close', releaseLease);
      res.once('finish', releaseLease);
      // Node writes the header here, inside the try. pipe() alone would have it written in a later tick,
      // where a header that Node refuses is an error that nobody catches.
      if ('content-length' in headers || 'transfer-encoding' in headers) {
        if (isSlowUpload(req.method, target.pathname)) uploads?.allow(req, res);
        upstream.flushHeaders();
        req.pipe(upstream);
      } else upstream.end();
    } catch (error) {
      lease?.release();
      next(error);
    }
  };
  const upgrade = async (req, socket, head) => {
    // Node listens no more after the upgrade. What the error means follows from the close after it.
    socket.on('error', () => {});
    const reject = status => {
      if (socket.destroyed || socket.writableEnded) return;
      // Unread, what the client still sends would keep the connection open after both sides ended it.
      socket.resume();
      socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`);
      closeSoon(socket);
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
    // Its client has left while the session was looked up: its close is over, and nothing would untrack it.
    if (socket.destroyed) return;
    const { id } = session.user;
    const others = socketCounts.get(id) ?? 0;
    if (others >= MAX_SOCKETS) return reject('429 Too Many Requests');
    socketCounts.set(id, others + 1);
    const tunnel = { req, socket, upstream: null, release: null };
    // Tracked before workers.acquire, so the sweep can close a revoked member's socket during a slow start.
    const untrack = trackTunnel(tunnel);
    socket.once('close', () => {
      tunnel.upstream?.destroy();
      tunnel.release?.();
      untrack();
      const left = socketCounts.get(id) - 1;
      if (left) socketCounts.set(id, left);
      else socketCounts.delete(id);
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
        headers: workerHeaders(req, worker, UPGRADE_HEADERS),
      });
      // Until the 101 it is what ends when the client leaves.
      tunnel.upstream = request;
      const fail = () => {
        clearTimeout(limit);
        request.destroy();
        lease.release();
        reject('502 Bad Gateway');
      };
      const limit = setTimeout(fail, handshakeMs);
      limit.unref();
      request.on('upgrade', (response, upstream, upstreamHead) => {
        clearTimeout(limit);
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
        upstream.once('close', () => socket.destroy());
        // The worker closes its side too when the browser does. One that does not keeps nothing open.
        socket.once('end', () => closeSoon(socket));
        socket.pipe(upstream);
        upstream.pipe(socket);
      });
      request.on('response', fail);
      request.on('error', fail);
      request.end();
    } catch {
      tunnel.release?.();
      reject('503 Service Unavailable');
    }
  };
  return { forward, upgrade };
}

module.exports = { createWorkerProxy, relayedHeaders };
