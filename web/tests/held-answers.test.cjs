'use strict';

/**
 * Feature: a whole report or file is made in one of a few places and sent from the disk
 * (lib/gateway/held-answers.cjs), so that however slowly somebody reads, nobody else waits for it and it takes
 * no memory. A real server on a local socket, which holds back when nobody reads.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const { createHeldAnswers } = require('../lib/gateway/held-answers.cjs');
const { heapUsed, MiB } = require('./helpers/library-heap.cjs');
const { until, quiet } = require('./helpers/organization-library.cjs');

const LARGE = 4 * MiB;
const SMALL = 1000;
const SIZES = new Map([SMALL, LARGE].map(bytes => [String(bytes), bytes]));

/**
 * A server with atOnce places that answers /<person>/<bytes>, SMALL or LARGE, and:
 *
 *   made              whose answers were made, in order
 *   ask(path, more)   { status, headers, body() } of an answer that nobody reads until body(), and leave()
 *   answers           what makes the body of a path instead, by path
 *   files()           the names in the folder of the module
 */
async function setup(t, { atOnce = 1, ...options } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-held-answers-'));
  const directory = path.join(root, 'answers');
  const made = [];
  const logs = [];
  const answers = new Map();
  const all = createHeldAnswers({ directory, log: line => logs.push(line), ...options });
  const hold = all.places(atOnce);
  const app = express();
  app.get('/:person/:bytes', (req, res) => {
    const { person, bytes } = req.params;
    hold(person, res, async () => {
      made.push(person);
      const make = answers.get(req.path);
      if (typeof make === 'function') return make(res);
      return Buffer.alloc(SIZES.get(bytes), person[0]);
    }).catch(error => {
      if (!res.headersSent) res.status(error.status ?? 500).end(`${error.code}: ${error.message}`);
    });
  });
  const server = http.createServer(app);
  const name = `threatlint-${crypto.randomUUID()}`;
  const socketPath =
    process.platform === 'win32' ? `\\\\.\\pipe\\${name}` : path.join(root, 'server.sock');
  await new Promise(resolve => server.listen(socketPath, resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(root, { recursive: true, force: true });
  });
  const send = (asked, { method = 'GET' } = {}) => {
    const request = http.request({ socketPath, path: asked, method, agent: false });
    const answer = new Promise((resolve, reject) => {
      request.on('error', reject);
      request.on('response', response => {
        const body = async () => Buffer.concat(await response.toArray());
        resolve({ status: response.statusCode, headers: response.headers, response, body });
      });
      request.end();
    });
    answer.catch(() => {});
    return { answer, leave: () => request.destroy() };
  };
  const ask = async (...request) => {
    const { answer, leave } = send(...request);
    return { ...(await answer), leave };
  };
  const files = () => (fs.existsSync(directory) ? fs.readdirSync(directory) : []);
  return { ...{ all, app, made, logs, answers, send, ask, files, socketPath, server, directory } };
}

/** That asked is refused with the code and text, as it says itself. */
async function refused(asked, code, text, status = 503) {
  const answer = await asked;
  const [said, ...message] = String(await answer.body()).split(': ');
  assert.deepEqual([answer.status, said], [status, code]);
  assert.match(message.join(': '), text);
}

describe('Feature: a whole report or file is made in a place and sent from the disk', () => {
  it('Scenario: Given many people who do not read what they asked for, when somebody else asks for a small and a large one, then both come whole at once, and no file has a name', async t => {
    const { ask, files } = await setup(t);
    const slow = await Promise.all(
      Array.from({ length: 12 }, (_, n) => ask(`/reader-${n}/${LARGE}`)),
    );
    assert.deepEqual(new Set(slow.map(({ status }) => status)), new Set([200]));
    for (const bytes of [SMALL, LARGE]) {
      const { headers, body } = await ask(`/alice/${bytes}`);
      assert.equal(headers['content-length'], String(bytes));
      assert.ok((await body()).equals(Buffer.alloc(bytes, 'a')));
    }
    assert.deepEqual(files(), []);
    // Who reads late still gets everything.
    assert.equal((await slow[0].body()).length, LARGE);
  });

  it('Scenario: Given one person who reads nothing of three answers, when they ask for more, then these wait, one too many is refused at once, who left is not worked on, and somebody else has their own', async t => {
    const { ask, send, made } = await setup(t, { atOnce: 4 });
    const open = await Promise.all([1, 2, 3].map(() => ask(`/alice/${LARGE}`)));
    const waiting = Array.from({ length: 8 }, () => send(`/alice/${SMALL}`));
    await quiet();
    await refused(ask(`/alice/${SMALL}`), 'library_busy', /^Several of your reports/);
    assert.equal(made.length, 3);
    assert.equal((await ask(`/bob/${LARGE}`)).status, 200);
    for (const { leave } of waiting.slice(1)) leave();
    await quiet();
    await open[0].body();
    assert.equal((await waiting[0].answer).status, 200);
    await quiet();
    assert.equal(made.filter(person => person === 'alice').length, 4);
  });

  it('Scenario: Given an answer that is being made and does not end, when others wait too long, then they are told to try again and nothing is made for them, another kind goes on for the same person too, and it goes on once the first failed', async t => {
    const { all, app, ask, send, made, answers, logs } = await setup(t, { waitMs: 100 });
    let fail;
    answers.set('/alice/1', () => new Promise((_resolve, reject) => (fail = reject)));
    const failing = send('/alice/1');
    await until(() => fail, 'the first');
    const other = all.places(1);
    app.get('/other', (_req, res) => other('alice', res, async () => Buffer.from('there')));
    for (const person of ['alice', 'bob'])
      await refused(ask(`/${person}/${SMALL}`), 'library_busy', /^Many reports/);
    assert.deepEqual([logs.length, /faster than they can be opened/.test(logs[0])], [1, true]);
    assert.equal(String(await (await ask('/other')).body()), 'there');
    fail(new Error('not there'));
    assert.equal((await failing.answer).status, 500);
    assert.equal((await ask(`/bob/${SMALL}`)).status, 200);
    assert.deepEqual(made, ['alice', 'bob']);
  });

  it('Scenario: Given one person who asks a thousand times and leaves while their answers are unread, when the memory is looked at, then nothing of these requests is kept', async t => {
    const { ask, all, made } = await setup(t);
    const hold = all.places(1);
    const open = await Promise.all([1, 2, 3].map(() => ask(`/alice/${LARGE}`)));
    const once = async () => {
      const listeners = [];
      const waiting = Array.from({ length: 8 }, () => {
        const socket = Object.assign(new EventEmitter(), { destroyed: false });
        listeners.push(socket);
        const kept = Array(4096).fill(0);
        return hold('alice', { req: { socket }, kept }, async () => kept);
      });
      for (const socket of listeners) {
        socket.destroyed = true;
        socket.emit('close');
        assert.equal(socket.listenerCount('close'), 0);
      }
      await Promise.all(waiting);
    };
    await once();
    const before = heapUsed();
    for (let n = 0; n < 125; n += 1) await once();
    const kept = heapUsed() - before;
    assert.ok(kept < 4 * MiB, `${Math.round(kept / 1024)} KiB of some 32 MiB are kept`);
    assert.equal(made.length, 3);
    for (const { leave } of open) leave();
  });

  it('Scenario: Given readers who take nothing, or too little for too long, when their time is over, then the answer is given up and its room on the disk is free again', async t => {
    for (const limits of [{ stalledMs: 100 }, { totalMs: 100 }]) {
      const { ask } = await setup(t, { diskBytes: LARGE, ...limits });
      const { response } = await ask(`/alice/${LARGE}`);
      const trickle = setInterval(() => response.read(1), 20);
      await refused(ask(`/bob/${LARGE}`), 'library_busy', /^Many reports/);
      assert.equal((await ask(`/bob/${SMALL}`)).status, 200, 'a small one takes none');
      await until(async () => {
        const { status, leave } = await ask(`/bob/${LARGE}`);
        leave();
        return status === 200;
      }, 'the room of the first');
      clearInterval(trickle);
      await assert.rejects(async () => response.resume().toArray(), /aborted/);
    }
  });

  it('Scenario: Given a request for the headers alone, one that is answered already, and files of an earlier run, when they are asked for, then the first has the length, the second its own answer, and the files are gone', async t => {
    const { ask, answers, directory, files } = await setup(t);
    fs.mkdirSync(directory);
    fs.writeFileSync(path.join(directory, 'left-over'), 'a report');
    const { status, headers, body } = await ask(`/alice/${LARGE}`, { method: 'HEAD' });
    assert.deepEqual([status, headers['content-length']], [200, String(LARGE)]);
    assert.equal((await body()).length, 0);
    answers.set('/alice/1', res => {
      res.status(404).end('nothing there');
      return null;
    });
    const missing = await ask('/alice/1');
    assert.deepEqual([missing.status, String(await missing.body())], [404, 'nothing there']);
    assert.equal((await (await ask(`/alice/${LARGE}`)).body()).length, LARGE);
    assert.deepEqual(files(), []);
  });

  it('Scenario: Given a disk that clones have filled up to what they leave, when reports are asked for, then all open, and when the disk is almost full, then a small one still does and a large one is refused with the reason', async t => {
    const GiB = 1024 * MiB;
    let free = 1.9 * GiB;
    const statfs = async () => ({ bsize: 1, blocks: 100 * GiB, bavail: free });
    const { ask, logs } = await setup(t, { statfs });
    assert.equal((await ask(`/alice/${LARGE}`)).status, 200);
    free = 0.9 * GiB;
    assert.equal((await ask(`/bob/${SMALL}`)).status, 200);
    for (let n = 0; n < 2; n += 1)
      await refused(ask(`/bob/${LARGE}`), 'disk_full', /^The disk of this server/, 507);
    assert.match(logs.join('\n'), /^[^\n]*disk of this server is almost full[^\n]*$/);
  });

  it('Scenario: Given a folder that somebody removes while the server runs, when a large report is asked for again, then it opens', async t => {
    const { ask, directory } = await setup(t);
    for (let n = 0; n < 2; n += 1) {
      assert.equal((await (await ask(`/alice/${LARGE}`)).body()).length, LARGE);
      fs.rmSync(directory, { recursive: true });
    }
  });

  it('Scenario: Given a second request on a connection whose first is not answered, when the connection closes, then its place is free', async t => {
    const { app, ask, made, socketPath } = await setup(t);
    let isAsked = false;
    app.get('/never', () => (isAsked = true));
    const client = net.connect(socketPath);
    client.on('error', () => {});
    const paths = ['/never', ...[1, 2, 3].map(() => `/alice/${LARGE}`)];
    client.write(paths.map(each => `GET ${each} HTTP/1.1\r\nHost: a\r\n\r\n`).join(''));
    await until(() => isAsked && made.length === 3, 'all of them');
    client.destroy();
    const { status, body } = await ask(`/alice/${LARGE}`);
    assert.deepEqual([status, (await body()).length], [200, LARGE]);
  });
});
