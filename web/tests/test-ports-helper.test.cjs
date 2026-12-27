'use strict';

/** The loopback ports that gateway tests share (helpers/ports.cjs). Nothing leaves the machine. */
const assert = require('node:assert/strict');
const net = require('node:net');
const { describe, it } = require('node:test');
const { closedPort } = require('./helpers/ports.cjs');

describe('Feature: a closed port stays closed for the whole test', () => {
  it('Scenario: Given a closed port, when something connects to it or a server asks for it, then both are refused', async t => {
    const port = await closedPort(t);
    const refused = await new Promise(resolve => {
      const socket = net.connect(port, '127.0.0.1');
      socket.once('error', resolve);
      socket.once('connect', () => resolve(socket.destroy()));
    });
    assert.equal(refused?.code, 'ECONNREFUSED');
    // Windows and macOS give the port to a server that names it; the gateway tests ask for any free port.
    if (process.platform !== 'linux') return;
    const taken = await new Promise(resolve => {
      const server = net.createServer();
      server.once('error', resolve);
      server.listen(port, '127.0.0.1', () => server.close(() => resolve()));
    });
    assert.equal(taken?.code, 'EADDRINUSE');
  });
});
