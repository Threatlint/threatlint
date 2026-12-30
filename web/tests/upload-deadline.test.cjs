'use strict';

/**
 * The longer time one large upload gets to arrive (web/lib/upload-deadline.cjs), over a real server on
 * loopback whose time limits are a fraction of a second, and that both the Workbench and the gateway
 * set it up for the upload of a binary and for nothing else.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { createUploadDeadline, isSlowUpload, UPLOAD_MS } = require('../lib/upload-deadline.cjs');

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
/** Node's own limit for a whole request, here; it looks at its connections every 20 ms. */
const REQUEST_MS = 120;
const BODY = 'x'.repeat(64);

/**
 * A server that gives a request REQUEST_MS to arrive and admits POST /slow for `ms`. It answers 200
 * with the number of bytes that arrived. It admits POST /refused-<n> the same way and answers it 429
 * after n milliseconds, without reading it, as a server does that refuses an upload after all.
 * send(path, afterMs) sends a request whose body comes in two halves, afterMs apart, and resolves with
 * all that the server answered before the connection ended. It asks for the connection to be closed
 * after the answer, unless `kept`: a browser and a proxy keep theirs for the next request.
 */
async function slowServer(t, ms) {
  const server = http.createServer({ connectionsCheckingInterval: 20 }, (req, res) => {
    const refusedAfter = /^\/refused-(\d+)$/.exec(req.url)?.[1];
    if (refusedAfter) {
      uploads.allow(req, res);
      // The wait is in the address; no more than a second of it is taken.
      return void setTimeout(() => res.writeHead(429).end(), Math.min(Number(refusedAfter), 1000));
    }
    if (req.url === '/slow') uploads.allow(req, res);
    let bytes = 0;
    req.on('data', chunk => (bytes += chunk.length));
    req.on('end', () => res.end(String(bytes)));
  });
  server.headersTimeout = REQUEST_MS;
  server.requestTimeout = REQUEST_MS;
  const uploads = createUploadDeadline(server, { ms });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const { port } = server.address();
  const send = (address, afterMs, { kept = false } = {}) =>
    new Promise((resolve, reject) => {
      let answer = '';
      const socket = net.connect(port, '127.0.0.1', async () => {
        socket.write(
          `POST ${address} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${kept ? '' : 'Connection: close\r\n'}` +
            `Content-Length: ${BODY.length}\r\n\r\n${BODY.slice(0, 32)}`,
        );
        await pause(afterMs);
        if (!socket.destroyed) socket.write(BODY.slice(32));
      });
      socket.on('data', chunk => (answer += chunk));
      socket.on('error', reject);
      socket.on('close', () => resolve(answer));
    });
  return { send, port };
}

describe('Feature: only an admitted upload gets longer to arrive than every other request', () => {
  for (const [what, address, ms, outcome, answered] of [
    [
      'an admitted upload within its own time',
      '/slow',
      5000,
      'is answered 200 with all its bytes',
      /^HTTP\/1\.1 200 OK[^]*\r\n\r\n64$/,
    ],
    [
      'a request that was not admitted',
      '/other',
      5000,
      'is answered 408',
      /^HTTP\/1\.1 408 Request Timeout\r\n/,
    ],
    ['an admitted upload past its own time', '/slow', 150, 'loses its connection', /^$/],
  ])
    it(`Scenario: Given ${what}, when its body takes longer than the server gives a request, then it ${outcome}`, async t => {
      const { send } = await slowServer(t, ms);
      assert.match(await send(address, REQUEST_MS * 3), answered);
    });

  // The second half of the body would come after REQUEST_MS * 6: the connection must be gone before.
  for (const [when, after, answered] of [
    [
      'at once',
      0,
      // Node's own limit holds again, and Node says so as it does to every other request.
      /^HTTP\/1\.1 429 [^]*\r\n\r\nHTTP\/1\.1 408 Request Timeout\r\n/,
    ],
    [
      'after the time the server gives every request',
      REQUEST_MS * 2,
      /^HTTP\/1\.1 429 [^]*\r\n\r\n$/,
    ],
  ])
    it(`Scenario: Given an admitted upload that is refused ${when} while it still arrives, when its sender sends nothing more, then the longer time is over with the answer and the connection ends`, async t => {
      const { send } = await slowServer(t, 5000);
      const began = Date.now();
      assert.match(await send(`/refused-${after}`, REQUEST_MS * 6, { kept: true }), answered);
      assert.ok(Date.now() - began < REQUEST_MS * 5, `${Date.now() - began} ms`);
    });

  it('Scenario: Given a request that is no HTTP, when it arrives, then it is answered 400 as Node answers it and the connection ends', async t => {
    const { port } = await slowServer(t, 5000);
    const answer = await new Promise((resolve, reject) => {
      let got = '';
      const socket = net.connect(port, '127.0.0.1', () => socket.write('no http\r\n\r\n'));
      socket.on('data', chunk => (got += chunk));
      socket.on('error', reject);
      socket.on('close', () => resolve(got));
    });
    assert.equal(answer, 'HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
  });

  for (const [method, address, slow] of [
    ['POST', '/api/binary-scans', true],
    ['POST', '/API/Binary-Scans/', true],
    ['GET', '/api/binary-scans', false],
    ['POST', '/api/binary-scans/00000000-0000-4000-8000-000000000001/cancel', false],
    ['POST', '/api/scan-import', false],
    ['POST', undefined, false],
  ])
    it(`Scenario: Given ${method} ${address}, when it is asked whether it is a large upload, then the answer is ${slow}`, () => {
      assert.equal(isSlowUpload(method, address), slow);
    });

  it('Scenario: Given the Workbench and the gateway, when each makes its server, then each sets the upload time up once, the Workbench admits on the upload route alone and the gateway where it pipes a body, and the time is half an hour', () => {
    const read = file => fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
    const count = (text, pattern) => (text.match(pattern) || []).length;
    for (const file of ['server.js', 'web-server.cjs'])
      assert.equal(count(read(file), /createUploadDeadline\(server\)/g), 1, file);
    assert.match(read('server.js'), /binaryScanBodyParsers\(app, \{ binaryScans, uploads \}\)/);
    // Each with its answer, so that a refusal while the upload arrives ends the longer time.
    assert.equal(count(read('lib/routes/binary-scan.cjs'), /uploads\?\.allow\(req, res\)/g), 1);
    assert.equal(count(read('lib/routes/binary-scan.cjs'), /\.allow\(/g), 1);
    assert.match(
      read('lib/gateway/worker-proxy.cjs'),
      /if \(isSlowUpload\(req\.method, target\.pathname\)\) uploads\?\.allow\(req, res\);\s+upstream\.flushHeaders\(\);\s+req\.pipe\(upstream\);/,
    );
    // Neither server changes the limit of every request to make room for one upload.
    for (const file of ['server.js', 'web-server.cjs'])
      assert.doesNotMatch(read(file), /requestTimeout|server\.timeout\b|setTimeout\(0\)/, file);
    assert.equal(UPLOAD_MS, 30 * 60_000);
  });
});
