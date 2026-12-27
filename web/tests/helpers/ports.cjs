'use strict';

/**
 * Loopback ports for tests that start a gateway or need a port nothing listens on. Shared by the
 * gateway, library, sign-in and web-app tests.
 */
const net = require('node:net');

/**
 * A loopback port that refuses connections until the test t ends: the client side of an open
 * connection, so the port is in use and nothing listens on it. A port that was only closed again went
 * back to the system, which could give it to the next server, even the gateway under test (a 403
 * instead of a 502). A server that must listen uses boundPort().
 */
async function closedPort(t) {
  const server = net.createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const accepted = new Promise(resolve => server.once('connection', resolve));
  // No localAddress: Node would bind it with SO_REUSEADDR, and Linux could then share the port.
  const client = net.connect(server.address().port, '127.0.0.1');
  await new Promise((resolve, reject) => client.once('connect', resolve).once('error', reject));
  const peer = await accepted;
  t.after(async () => {
    client.destroy();
    peer.destroy();
    await new Promise(resolve => server.close(resolve));
  });
  return client.localPort;
}

/**
 * A loopback port that stays bound until a server serves it: holder listens on port 0, and
 * serveOn(server) hands holder's listening handle to server (server.listen(handle)). Reserving a
 * port, closing it and listening again later let a test file running in parallel take it first
 * (EADDRINUSE under load). close() releases the port when it was never handed over.
 */
async function boundPort() {
  const holder = net.createServer();
  await new Promise(resolve => holder.listen(0, '127.0.0.1', resolve));
  let handedOver = false;
  return {
    port: holder.address().port,
    serveOn: server =>
      new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(holder, () => {
          server.off('error', reject);
          handedOver = true;
          resolve();
        });
      }),
    close: () =>
      handedOver ? Promise.resolve() : new Promise(resolve => holder.close(() => resolve())),
  };
}

module.exports = { closedPort, boundPort };
