'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const { describe, it } = require('node:test');
const { once } = require('node:events');
const WebSocket = require('ws');
const { attachSocket } = require('../lib/socket.cjs');

/** A Workbench's WebSocket server alone, which pings every 20 ms, and how often a page stopped following. */
async function start(t) {
  const left = [];
  const sets = { detach: follow => left.push(follow) };
  const server = http.createServer();
  const wss = attachSocket(server, {
    avitRuns: sets,
    scannerRuns: { detach() {} },
    access: { refusal: () => null },
    pingMs: 20,
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    for (const client of wss.clients) client.terminate();
    server.close();
  });
  const open = async options => {
    const host = `127.0.0.1:${server.address().port}`;
    const page = new WebSocket(`ws://${host}`, { origin: `http://${host}`, ...options });
    page.on('error', () => {});
    t.after(() => page.terminate());
    await once(page, 'open');
    return page;
  };
  return { left, open };
}

describe('Feature: the connection of a page that vanished ends', () => {
  it('Scenario: Given one page that answers pings and one that does not, when some pings have passed, then only the silent one is disconnected and stops following', async t => {
    const { left, open } = await start(t);
    const page = await open();
    let pings = 0;
    const answered = new Promise(resolve => {
      page.on('ping', () => ++pings === 8 && resolve());
    });
    const silent = await open({ autoPong: false });
    await Promise.all([once(silent, 'close'), answered]);
    assert.equal(page.readyState, WebSocket.OPEN);
    assert.equal(left.length, 1);
  });
});
