'use strict';

/**
 * Binary analysis in the Workbench: the service that holds an upload in memory while the Threatlint
 * CLI analyses it, and its routes. The CLI is always a stand-in here: no Python starts. The
 * permission of each route is pinned with every other route in permission-routes.test.cjs.
 */
const { after, before, beforeEach, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const v8 = require('node:v8');
const vm = require('node:vm');
const express = require('express');
const { createBinaryScans, MAX_BINARY, EXPORTS } = require('../lib/binary-scan.cjs');
const {
  registerBinaryScanRoutes,
  binaryScanBodyParsers,
} = require('../lib/routes/binary-scan.cjs');
const { createWorkScope, ACCESS_ENDED } = require('../lib/work-scope.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { until } = require('./helpers/wait.cjs');

const SHA256 = 'ab'.repeat(32);
const FINDING_ID = 'c0ffee'.repeat(4);
const FILE_NAME = `threatlint-binary-${SHA256.slice(0, 12)}`;
/** The first bytes of an ELF file: enough for an upload that no stand-in parses. */
const elf = (size = 64) =>
  Buffer.concat([Buffer.from('\u007fELF\u0002\u0001\u0001'), Buffer.alloc(size, 7)]);
const base64 = value => Buffer.from(value).toString('base64');
const PDF = Buffer.from('%PDF-1.4\nsynthetic\n');

function envelope(overrides = {}) {
  return {
    schemaVersion: 1,
    kind: 'binary-scan',
    status: 'completed',
    observedAt: '2026-12-29T10:00:00Z',
    subject: {
      name: 'named-by-the-analysis',
      sha256: SHA256,
      bytes: 71,
      format: 'elf',
      architecture: 'x86_64',
      bits: 64,
      kind: 'executable',
    },
    hardening: [
      { id: 'TL-BIN-ELF-NX', check: 'Non-executable stack', state: 'fail', detail: '', path: 'fw' },
    ],
    components: [{ name: 'zlib', version: '1.2.11', path: 'fw', evidence: 'deflate 1.2.11' }],
    findings: [
      {
        id: FINDING_ID,
        ruleId: 'TL-BIN-ELF-NX',
        title: 'The stack is executable',
        severity: 'HIGH',
        path: 'fw',
        snippet: 'PT_GNU_STACK flags RWE',
      },
    ],
    coverage: { status: 'complete', limitations: [] },
    summary: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0, UNKNOWN: 0 },
    engine: { id: 'threatlint-binary', version: '0.0.0' },
    ...overrides,
  };
}
const answered = (stdout, more = {}) => ({ code: 0, stdout, stderr: '', ...more });
/** What `binary-scan export` prints for a format, with `changes` for a hostile one. */
const exported = (format, changes = {}) =>
  JSON.stringify({
    contentType: EXPORTS[format].contentType,
    filename: `${FILE_NAME}.${EXPORTS[format].extension}`,
    encoding: 'base64',
    body: format === 'pdf' ? base64(PDF) : base64('{"kind":"binary-scan"}\n'),
    ...changes,
  });

/**
 * A service over a stand-in CLI that records every call. scan and download say what the CLI answers
 * (a value, or a function of the call that may return a promise).
 */
function fixture({ scan = () => answered(JSON.stringify(envelope())), download, ...options } = {}) {
  const calls = [];
  const cli = async (args, given) => {
    calls.push({ args, ...given, ...asGiven(given) });
    const answer = args[1] === 'scan' ? scan : download || (() => answered(exported(args[3])));
    return typeof answer === 'function' ? answer({ args, ...given }) : answer;
  };
  const scans = createBinaryScans({ integrations: { binaryScanCli: cli }, ...options });
  return { scans, calls };
}
/** bytes: a copy of an upload as the CLI was given it. The upload itself is zeros once its analysis ended. */
const asGiven = ({ input } = {}) => (Buffer.isBuffer(input) ? { bytes: Buffer.from(input) } : {});
const zeros = bytes => bytes.every(byte => byte === 0);
const ended = (scans, id) => until(() => scans.get(id).status !== 'running', 'the analysis to end');
const start = (scans, filename = 'fw.bin', content = elf()) =>
  scans.start({ filename, content }).id;
async function finished(scans, ...given) {
  const id = start(scans, ...given);
  await ended(scans, id);
  return id;
}
/** A CLI call that waits until it is let go, or until its signal stops it. */
function held() {
  const waiting = [];
  const cli = ({ signal }) =>
    new Promise((resolve, reject) => {
      const stopped = () =>
        reject(Object.assign(new Error('Run cancelled'), { name: 'AbortError' }));
      if (signal.aborted) return stopped();
      signal.addEventListener('abort', stopped, { once: true });
      waiting.push(() => resolve(answered(JSON.stringify(envelope()))));
    });
  return { cli, waiting, release: () => waiting.splice(0).forEach(go => go()) };
}
const refused = (work, status, message) =>
  assert.throws(work, error => {
    assert.equal(error.status, status, error.message);
    if (message) assert.match(error.message, message);
    return true;
  });
const refusedLater = (promise, status, message) =>
  assert.rejects(promise, error => {
    assert.equal(error.status, status, error.message);
    if (message) assert.match(error.message, message);
    return true;
  });

const BUSY = /^A binary is already being analysed\. Wait for it to finish\.$/;

describe('Feature: an uploaded binary is analysed in memory and released', () => {
  it('Scenario: Given one binary, when it is analysed, then the CLI gets the very bytes of the upload on stdin and its name as an argument, the bytes are never made text or written to disk, and the record holds the result and none of them', async t => {
    const writes = [];
    for (const name of ['writeFileSync', 'appendFileSync', 'mkdtempSync', 'openSync', 'mkdirSync'])
      t.mock.method(fs, name, () => writes.push(name));
    for (const name of ['writeFile', 'appendFile', 'mkdtemp', 'open', 'mkdir'])
      t.mock.method(fs.promises, name, async () => writes.push(name));
    t.mock.method(fs, 'createWriteStream', () => writes.push('createWriteStream'));
    const { scans, calls } = fixture();
    const content = elf(4096);
    const sent = Buffer.from(content);
    // Every time a Buffer as large as the upload is made text, in whatever encoding (base64 is one).
    const madeText = [];
    const toString = Buffer.prototype.toString;
    const watched = t.mock.method(Buffer.prototype, 'toString', function (...given) {
      if (this.length >= content.length) madeText.push(given[0] ?? 'utf8');
      return toString.apply(this, given);
    });
    const upload = { filename: '../up/fw <1>\u202e.bin', content };
    const { id } = scans.start(upload);

    assert.equal(upload.content, undefined, 'the upload became the service’s own');
    const running = scans.get(id);
    assert.deepEqual(
      { ...running, startedAt: 0 },
      {
        id,
        status: 'running',
        startedAt: 0,
        subject: { name: 'fw _1__.bin', bytes: content.length },
      },
    );
    assert.equal(scans.isBusy, true);
    await ended(scans, id);
    await until(() => !scans.isBusy, 'the service to be idle');

    watched.mock.restore();
    const [call] = calls;
    assert.deepEqual(call.args, ['binary-scan', 'scan', '--stdin', '--name', 'fw _1__.bin']);
    assert.equal(call.input, content, 'the Buffer of the upload itself, not a copy of it');
    assert.equal(call.bytes.equals(sent), true, 'with its bytes as they were uploaded');
    assert.deepEqual(madeText, []);
    assert.deepEqual([call.timeoutMs, call.maxOutput], [5 * 60_000, 20 * 1024 * 1024]);
    const scan = scans.get(id);
    assert.equal(scan.status, 'completed');
    assert.deepEqual(scan.upload, { destroyed: true, at: scan.endedAt });
    assert.equal(scan.result.findings[0].id, FINDING_ID);
    // The name the analysis answers, which has reduced what it knows as a secret in the label it was
    // given: the label of this Workbench is not put back over it.
    assert.equal(scan.subject.name, 'named-by-the-analysis');
    assert.equal(scan.result.subject.name, 'named-by-the-analysis');
    assert.equal(scan.subject.sha256, SHA256);
    assert.equal(scan.summary.HIGH, 1);
    const kept = JSON.stringify(scan);
    assert.equal(kept.includes(sent.toString('base64')), false);
    assert.equal(kept.includes(sent.toString('latin1').slice(0, 4)), false);
    const [listed] = scans.list();
    assert.deepEqual(Object.keys(listed).toSorted(), [
      ...['endedAt', 'id', 'startedAt', 'status', 'subject', 'summary', 'upload'],
    ]);
    assert.deepEqual(writes, []);
    const source = fs.readFileSync(path.join(__dirname, '../lib/binary-scan.cjs'), 'utf8');
    assert.doesNotMatch(source, /require\('(?:node:)?(?:fs|fs\/promises|os|child_process)'\)/);
  });

  for (const [name, argument] of [
    ['-rf.bin', '_rf.bin'],
    ['--name', '__name'],
    ['C:\\up\\-x', '_x'],
    ['', 'binary'],
    ['\u00e9 (1).so', '_ (1).so'],
    // A name can carry a token, as the name of a download does.
    ['fw-ghp_test0123456789abcdefghij.bin', 'fw-_redacted_ 28 chars_ base64url_.bin'],
    // Joined here, so that no scanner reads this test value as a key kept in the source.
    [['build-AKIA', 'TESTEXAMPLE00000.so'].join(''), 'build-_redacted_ 20 chars_ alphanumeric_.so'],
  ])
    it(`Scenario: Given a binary named ${JSON.stringify(name)}, when it is analysed, then the name the CLI gets cannot be read as one of its options and holds no secret value, and it is the name of the analysis from its start`, async () => {
      const hold = held();
      const { scans, calls } = fixture({ scan: hold.cli });
      const id = start(scans, name);
      await until(() => hold.waiting.length === 1, 'the analysis to start');
      assert.deepEqual(calls[0].args.slice(-2), ['--name', argument]);
      assert.equal(scans.get(id).subject.name, argument);
      hold.release();
      await ended(scans, id);
    });

  const TOO_LONG = () => Promise.reject(new Error('The Python workflow exceeded its time limit'));
  for (const [how, status, { answer, waits = false, act = () => {} } = {}] of [
    ['completes', 'completed'],
    [
      'is partial',
      'partial',
      { answer: answered(JSON.stringify(envelope({ status: 'partial' }))) },
    ],
    ['fails', 'failed', { answer: answered('', { code: 1 }) }],
    ['takes too long', 'failed', { answer: TOO_LONG }],
    ['is cancelled', 'cancelled', { act: (scans, id) => scans.cancel(id) }],
    [
      'is cancelled while it waits for its turn',
      'cancelled',
      {
        waits: true,
        act: (scans, id) => scans.cancel(id),
      },
    ],
    ['is stopped by the Workbench closing', 'cancelled', { act: scans => scans.close() }],
    [
      'waits for its turn while the Workbench closes',
      'cancelled',
      {
        waits: true,
        act: scans => scans.close(),
      },
    ],
  ])
    it(`Scenario: Given an analysis that ${how}, when memory is collected, then the uploaded bytes are overwritten with zeros and nothing refers to them any more: no record, no function and no waiting line`, async () => {
      const hold = held();
      const { scans, calls } = fixture({ scan: answer || hold.cli });
      if (waits) {
        start(scans);
        await until(() => hold.waiting.length === 1, 'the analysis before it to start');
      }
      // The memory of the upload, which the test keeps to look at; `bytes` is the upload itself.
      const memory = new Uint8Array(elf(4096));
      let bytes;
      const id = (() => {
        const content = Buffer.from(memory.buffer);
        bytes = new WeakRef(content);
        return scans.start({ filename: 'fw.bin', content }).id;
      })();
      if (!answer && !waits) await until(() => hold.waiting.length === 1, 'the CLI to start');
      assert.equal(zeros(memory), false, 'held while the analysis waits and runs');
      await act(scans, id);
      if (!waits) hold.release();
      await ended(scans, id);
      assert.deepEqual([scans.get(id).status, scans.get(id).upload.destroyed], [status, true]);
      assert.equal(zeros(memory), true, 'overwritten with zeros, not only let go');
      // What this test's stand-in recorded of its calls is the test's own.
      calls.length = 0;
      v8.setFlagsFromString('--expose-gc');
      const collect = vm.runInNewContext('gc');
      await until(() => {
        collect();
        return bytes.deref() === undefined;
      }, 'the uploaded bytes to be collected');
      await scans.close();
    });

  it('Scenario: Given a binary that is one part of a form, when its analysis ends, then the whole form it arrived in is overwritten with zeros, and a refused one stays as it was', async () => {
    const { scans, calls } = fixture();
    const form = () => {
      const whole = Buffer.concat([
        Buffer.from('--boundary\r\n\r\n'),
        elf(),
        Buffer.from('\r\n--'),
      ]);
      return { filename: 'fw.bin', whole, content: whole.subarray(14, 14 + elf().length) };
    };
    const upload = form();
    const { whole } = upload;
    const id = scans.start(upload).id;
    assert.deepEqual([upload.content, upload.whole], [undefined, undefined]);
    await ended(scans, id);
    assert.deepEqual([calls[0].bytes.equals(elf()), zeros(whole)], [true, true]);

    await scans.close();
    const late = form();
    refused(() => scans.start(late), 503);
    assert.equal(zeros(late.whole), false, 'what is refused stays its caller’s');
  });

  for (const [what, upload, status, message] of [
    ['no bytes', { filename: 'fw.bin', content: 'f0VMRg==' }, 400, /bytes in content/],
    ['an empty file', { filename: 'fw.bin', content: Buffer.alloc(0) }, 400, /is empty/],
    [
      'a file over the limit',
      { filename: 'fw.bin', content: Buffer.alloc(9) },
      413,
      /100 MB limit/,
    ],
  ])
    it(`Scenario: Given an upload with ${what}, when it is started, then it is refused and no analysis is recorded`, () => {
      const { scans, calls } = fixture({ limits: { maxBytes: 8 } });
      refused(() => scans.start(upload), status, message);
      assert.deepEqual([scans.list(), calls], [[], []]);
      assert.equal(MAX_BINARY, 100 * 1024 * 1024);
    });

  it('Scenario: Given one binary being analysed and one waiting, when a third is started, then it is refused with 429 and the others run one at a time', async () => {
    const hold = held();
    const { scans, calls } = fixture({ scan: hold.cli });
    const ids = [start(scans), start(scans)];
    await until(() => calls.length === 1, 'the first analysis');
    refused(() => start(scans), 429, BUSY);
    assert.equal(scans.list().length, 2);
    for (let count = 1; count <= 2; count += 1) {
      await until(() => hold.waiting.length === 1, `analysis ${count}`);
      assert.equal(calls.length, count, 'one at a time');
      hold.release();
    }
    for (const id of ids) await ended(scans, id);
    assert.deepEqual(
      ids.map(id => scans.get(id).status),
      Array(2).fill('completed'),
    );
  });

  it('Scenario: Given uploads that are still arriving, when they hold every place, then one more is refused with 429 before it is read, a place that is given back is free once, and a closing service gives none', async () => {
    const hold = held();
    const { scans } = fixture({ scan: hold.cli });
    const places = [scans.reserve(), scans.reserve()];
    refused(() => scans.reserve(), 429, BUSY);
    refused(() => start(scans), 429, BUSY);
    assert.deepEqual(scans.list(), []);
    // Given back twice, it frees one place: the analysis of its upload takes it.
    places[0]();
    places[0]();
    const id = start(scans);
    refused(() => scans.reserve(), 429, BUSY);
    places[1]();
    scans.reserve()();
    await until(() => hold.waiting.length === 1, 'the analysis to start');
    hold.release();
    await ended(scans, id);
    await scans.close();
    refused(() => scans.reserve(), 503);
  });

  it('Scenario: Given a running and a waiting analysis, when both are cancelled, then each ends cancelled with its upload released, and the waiting one never reaches the CLI', async () => {
    const hold = held();
    const { scans, calls } = fixture({ scan: hold.cli });
    const [running, waiting] = [start(scans), start(scans)];
    await until(() => hold.waiting.length === 1, 'the first analysis');
    refused(() => scans.remove(running), 409, /^Cancel the analysis before you remove it$/);
    assert.deepEqual(scans.cancel(waiting), { ok: true });
    assert.deepEqual(scans.cancel(running), { ok: true });
    for (const id of [running, waiting]) {
      await ended(scans, id);
      const scan = scans.get(id);
      assert.deepEqual(
        [scan.status, scan.error, scan.upload.destroyed, 'result' in scan],
        ['cancelled', 'The analysis was cancelled.', true, false],
      );
    }
    assert.equal(calls.length, 1);
    assert.deepEqual(scans.cancel(running), { ok: true }, 'no effect on an ended analysis');
  });

  it('Scenario: Given ended analyses, when one is removed or more than are kept have run, then the removed and the oldest are gone', async () => {
    const { scans } = fixture({ limits: { kept: 2 } });
    const first = await finished(scans);
    const second = await finished(scans);
    assert.deepEqual(scans.remove(second), { ok: true });
    refused(() => scans.get(second), 404, /^Binary analysis not found$/);
    const [third, fourth] = [await finished(scans), await finished(scans)];
    assert.deepEqual(
      scans.list().map(scan => scan.id),
      [fourth, third],
    );
    refused(() => scans.get(first), 404);
  });

  it('Scenario: Given results that together are larger than what is kept, when another analysis ends, then the older ones are pushed out and the newest stays', async () => {
    const { scans } = fixture({ limits: { keptBytes: 1 } });
    await finished(scans);
    const newest = await finished(scans);
    assert.deepEqual(
      scans.list().map(scan => scan.id),
      [newest],
    );
  });

  it('Scenario: Given an analysis of one organization, when another scope is open, then it is not listed and every use of it answers 404; and when access to its organization ends, it is stopped', async () => {
    const acme = { project: 'p', githubId: 1, org: 'acme' };
    let open = acme;
    let accessEnded = false;
    const work = createWorkScope({
      current: () => open,
      start: () => open,
      endsWork: () => accessEnded,
    });
    const hold = held();
    let answer = () => answered(JSON.stringify(envelope()));
    const { scans } = fixture({ work, scan: call => answer(call) });
    const id = await finished(scans);
    assert.equal('organization' in scans.get(id), false);
    open = null;
    assert.deepEqual(scans.list(), []);
    for (const use of ['get', 'cancel', 'remove', 'finding'])
      refused(() => scans[use](id, FINDING_ID), 404, /^Binary analysis not found$/);
    await refusedLater(scans.export(id, 'json'), 404);
    open = acme;
    assert.equal(scans.finding(id, FINDING_ID).subject.sha256, SHA256);

    answer = hold.cli;
    const running = start(scans);
    await until(() => hold.waiting.length === 1, 'the analysis to start');
    accessEnded = true;
    work.stopEnded();
    await ended(scans, running);
    assert.deepEqual(
      [scans.get(running).status, scans.get(running).error],
      ['cancelled', ACCESS_ENDED],
    );
  });

  const FAILED = 'The binary could not be analysed. No result is claimed.';
  const INVALID =
    'The binary analysis returned a result that could not be read. No result is claimed.';
  const STDERR_OF_THE_BINARY = 'Traceback: test-secret-bytes-of-the-binary';
  for (const [what, scan, error, limits] of [
    [
      'its own error',
      answered('', {
        code: 1,
        stderr:
          '{"error": "This file is not\\u0000 an ELF,\\u202e PE, Mach-O or ZIP-based binary."}\n',
      }),
      'This file is not  an ELF,  PE, Mach-O or ZIP-based binary.',
    ],
    [
      'a warning and then its own error',
      answered('', {
        code: 1,
        stderr: `${STDERR_OF_THE_BINARY}\n{"error": "The binary is empty."}\n`,
      }),
      'The binary is empty.',
    ],
    ['other text on stderr', answered('', { code: 1, stderr: STDERR_OF_THE_BINARY }), FAILED],
    ['text that is no JSON', answered('<html>'), INVALID],
    [
      'a result of another kind',
      answered(JSON.stringify(envelope({ kind: 'code-scan' }))),
      INVALID,
    ],
    ['a list', answered('[]'), INVALID],
    ['an unknown status', answered(JSON.stringify(envelope({ status: 'running' }))), INVALID],
    [
      'more findings than the limit',
      answered(JSON.stringify(envelope({ findings: Array(2).fill({ id: FINDING_ID }) }))),
      INVALID,
      { maxFindings: 1 },
    ],
    [
      'a finding whose id is no fingerprint',
      answered(JSON.stringify(envelope({ findings: [{ id: '__proto__' }] }))),
      INVALID,
    ],
    [
      'a subject without a SHA-256',
      answered(JSON.stringify(envelope({ subject: { name: 'x', sha256: '../..' } }))),
      INVALID,
    ],
    [
      'more output than the limit',
      answered(JSON.stringify(envelope())),
      'The binary analysis returned too much output. No result is claimed.',
      { maxOutput: 64 },
    ],
    [
      'no answer within the time limit',
      () => Promise.reject(new Error('The Python workflow exceeded its time limit')),
      'The binary analysis took too long and was stopped. No result is claimed.',
    ],
    [
      'a start failure that names a folder',
      () => Promise.reject(new Error('Python could not start (C:\\Users\\x\\python.exe).')),
      FAILED,
    ],
  ])
    it(`Scenario: Given a CLI that answers with ${what}, when the analysis ends, then it has failed with a plain sentence, no result, and its upload released`, async () => {
      const { scans } = fixture({ scan, limits });
      const id = await finished(scans);
      const { status, error: said, upload, result } = scans.get(id);
      assert.deepEqual(
        [status, said, upload.destroyed, result],
        ['failed', error, true, undefined],
      );
      refused(() => scans.finding(id, FINDING_ID), 409, /^This analysis has no results$/);
      await refusedLater(scans.export(id, 'json'), 409);
    });

  it('Scenario: Given a CLI that prints more than the limit while it runs, when the limit is passed, then the CLI is stopped', async () => {
    let signal;
    const { scans } = fixture({
      limits: { maxOutput: 8 },
      scan: call =>
        new Promise((_resolve, reject) => {
          ({ signal } = call);
          signal.addEventListener('abort', () => reject(new Error('stopped')));
          call.onStdout('x'.repeat(9));
        }),
    });
    const id = await finished(scans);
    assert.equal(signal.aborted, true);
    assert.match(scans.get(id).error, /too much output/);
  });

  it('Scenario: Given a result with a summary that is no count, when it is kept, then the summary holds counts only', async () => {
    const summary = { HIGH: '<b>', LOW: -1, MEDIUM: 2, extra: 'x' };
    const { scans } = fixture({ scan: answered(JSON.stringify(envelope({ summary }))) });
    const id = await finished(scans);
    assert.deepEqual(scans.get(id).summary, {
      ...{ CRITICAL: 0, HIGH: 0, MEDIUM: 2 },
      ...{ LOW: 0, INFO: 0, UNKNOWN: 0 },
    });
  });

  it('Scenario: Given a finished analysis, when one of its findings is asked for, then it is answered with the file name and SHA-256, and an unknown finding answers 404', async () => {
    const { scans } = fixture();
    const id = await finished(scans);
    const found = scans.finding(id, FINDING_ID);
    assert.deepEqual(found.subject, { name: 'named-by-the-analysis', sha256: SHA256 });
    assert.equal(found.finding.title, 'The stack is executable');
    found.finding.title = 'changed';
    assert.equal(scans.finding(id, FINDING_ID).finding.title, 'The stack is executable');
    for (const unknown of ['0'.repeat(24), 'x', '', undefined, { id: FINDING_ID }])
      refused(() => scans.finding(id, unknown), 404, /^Finding not found$/);
  });

  it('Scenario: Given a service that closes, when an analysis runs, then it is stopped, and nothing new starts', async () => {
    const hold = held();
    const { scans } = fixture({ scan: hold.cli });
    const id = start(scans);
    await until(() => hold.waiting.length === 1, 'the analysis to start');
    await scans.close();
    assert.equal(scans.get(id).status, 'cancelled');
    assert.equal(scans.isBusy, false);
    refused(() => start(scans), 503);
  });
});

describe('Feature: the results of a binary analysis are downloaded when asked for and kept nowhere', () => {
  for (const format of Object.keys(EXPORTS))
    it(`Scenario: Given a finished analysis, when its ${format} download is made, then the CLI gets the result and the answer has the fixed type and file name`, async () => {
      const { scans, calls } = fixture();
      const id = await finished(scans, 'evil"\r\nX-Injected: 1.bin');
      const file = await scans.export(id, format);
      const call = calls.at(-1);
      assert.deepEqual(call.args, ['binary-scan', 'export', '--format', format]);
      assert.deepEqual(JSON.parse(call.input), { result: scans.get(id).result });
      assert.deepEqual(
        { ...file, body: file.body.toString('latin1').slice(0, 5) },
        {
          contentType: EXPORTS[format].contentType,
          filename: `${FILE_NAME}.${EXPORTS[format].extension}`,
          body: format === 'pdf' ? '%PDF-' : '{"kin',
        },
      );
      assert.equal(JSON.stringify(scans.get(id)).includes(file.body.toString('base64')), false);
    });

  for (const [what, format, download] of [
    ['another content type', 'json', answered(exported('json', { contentType: 'text/html' }))],
    ['a file name of its own', 'pdf', answered(exported('pdf', { filename: 'evil"\r\nX: y.pdf' }))],
    ['a PDF that is none', 'pdf', answered(exported('pdf', { body: base64('<html>') }))],
    [
      'a JSON download that is none',
      'sarif',
      answered(exported('sarif', { body: base64('<html>') })),
    ],
    ['a body that is no base64', 'json', answered(exported('json', { body: '%%%' }))],
    ['an empty body', 'json', answered(exported('json', { body: '' }))],
    ['another encoding', 'json', answered(exported('json', { encoding: 'utf8' }))],
    ['text that is no JSON', 'json', answered('%PDF-')],
    ['an error exit', 'pdf', answered('', { code: 1, stderr: 'Traceback' })],
    ['a failure to start', 'pdf', () => Promise.reject(new Error('spawn C:\\x ENOENT'))],
  ])
    it(`Scenario: Given a CLI that answers a download with ${what}, when it is asked for, then it is refused with a fixed sentence`, async () => {
      const { scans } = fixture({ download });
      const id = await finished(scans);
      await assert.rejects(scans.export(id, format), error => {
        assert.ok(error.status >= 500, error.message);
        assert.equal(error.message, 'The download could not be made. Try again.');
        return true;
      });
    });

  it('Scenario: Given a download that is being made, when the one who asked for it leaves, then its CLI is stopped and its place is free', async () => {
    const hold = held();
    const { scans } = fixture({ download: hold.cli });
    const id = await finished(scans);
    const left = new AbortController();
    const asked = scans.export(id, 'json', { signal: left.signal });
    await until(() => hold.waiting.length === 1, 'the download to start');
    left.abort();
    await refusedLater(asked, 503);
    assert.equal(scans.isBusy, false);
    const gone = new AbortController();
    gone.abort();
    await refusedLater(scans.export(id, 'json', { signal: gone.signal }), 503);
    assert.equal(hold.waiting.length, 1, 'a download nobody waits for never reaches the CLI');
  });

  it('Scenario: Given as many downloads as may wait, when another analysis ends, then its report is written all the same: downloads are never in its way', async () => {
    const hold = held();
    const saved = [];
    const { scans } = fixture({
      download: call =>
        call.args[3] === 'markdown'
          ? answered(
              exported('json', {
                contentType: 'text/markdown',
                filename: `${FILE_NAME}.md`,
                body: base64('# Binary analysis: fw.bin\n'),
              }),
            )
          : hold.cli(call),
      limits: { exportsWaiting: 1 },
      filing: {
        save: async ({ id }) => saved.push(id) && { reportId: id, shared: false },
        post: () => ({ findings: 1 }),
      },
    });
    const first = await finished(scans);
    const waiting = [scans.export(first, 'json'), scans.export(first, 'pdf')];
    await until(() => hold.waiting.length === 1, 'the first download to start');
    await refusedLater(scans.export(first, 'sarif'), 429, /^Too many downloads/);

    const second = await finished(scans);
    assert.deepEqual(
      [scans.get(second).saved?.reportId, scans.get(second).saveError, saved],
      [second, undefined, [first, second]],
    );
    await scans.close();
    await Promise.allSettled(waiting);
  });

  it('Scenario: Given an analysis, when a download of an unknown format or of a running analysis is asked for, then it is refused and the CLI is not asked', async () => {
    const hold = held();
    const { scans, calls } = fixture({ scan: hold.cli });
    const id = start(scans);
    await until(() => hold.waiting.length === 1, 'the analysis to start');
    await refusedLater(scans.export(id, 'json'), 409, /^Wait for the analysis to finish/);
    hold.release();
    await ended(scans, id);
    for (const format of ['html', 'constructor', '', undefined])
      await refusedLater(scans.export(id, format), 400, /^Choose json, sarif or pdf/);
    assert.equal(calls.length, 1);
  });
});

/** POST of headers alone, with a stated size and no body: what the server answers to them. */
function stated(base, headers, route = '/api/binary-scans') {
  return new Promise((resolve, reject) => {
    const request = http.request(`${base}${route}`, { method: 'POST', headers }, response => {
      let text = '';
      response.on('data', chunk => (text += chunk));
      response.on('end', () => {
        request.destroy();
        resolve({ status: response.statusCode, body: JSON.parse(text) });
      });
    });
    request.on('error', reject);
    request.flushHeaders();
  });
}
const OCTETS = { 'Content-Type': 'application/octet-stream' };
const multipart = (parts, boundary = 'threatlintboundary') => ({
  body: Buffer.concat([
    ...parts.flatMap(([disposition, content]) => [
      Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; ${disposition}\r\n\r\n`),
      Buffer.from(content),
      Buffer.from('\r\n'),
    ]),
    Buffer.from(`--${boundary}--\r\n`),
  ]),
  headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}` },
});
const fileOf = content => ['name="file"; filename="fw.bin"', content];

describe('Feature: the binary analysis routes of the Workbench', () => {
  // One Workbench for the suite: `cli.scan` says what its CLI answers to the next analysis.
  const calls = [];
  const complete = () => answered(JSON.stringify(envelope()));
  const made = ({ args }) => answered(exported(args[3]));
  const cli = { scan: complete, download: made };
  let harness;
  before(async () => {
    harness = await startWorkbench(null, {
      integrations: {
        binaryScanCli: async (args, given) => {
          calls.push({ args, ...given, ...asGiven(given) });
          return (args[1] === 'scan' ? cli.scan : cli.download)({ args, ...given });
        },
      },
    });
  });
  after(() => harness?.close());
  beforeEach(() => {
    calls.length = 0;
    Object.assign(cli, { scan: complete, download: made });
  });
  /** Polls the Workbench until the analysis has ended, and answers it. */
  async function endedScan(id) {
    for (let tries = 0; tries < 1000; tries += 1) {
      const { body } = await harness.api(`/api/binary-scans/${id}`);
      if (body.status !== 'running') return body;
      await new Promise(resolve => setTimeout(resolve, 5));
    }
    throw new Error('Timed out waiting for the analysis to end');
  }
  /** One upload: {status, body}. `sent` is {body, headers}; the name travels in the address. */
  async function upload(sent = { body: elf(), headers: OCTETS }, filename = 'fw.bin') {
    const response = await fetch(
      `${harness.base}/api/binary-scans?filename=${encodeURIComponent(filename)}`,
      { method: 'POST', ...sent },
    );
    return { status: response.status, body: await response.json() };
  }

  it('Scenario: Given a binary sent as the body of the request and one sent as multipart, when each is uploaded, then each answers 202 with an id, the CLI gets the same bytes with the name that was given, they are zeros once the analysis has ended, and the analysis is listed without its result', async () => {
    const content = elf();
    const sent = [
      await upload({ body: content, headers: OCTETS }, 'from the address.bin'),
      await upload(multipart([fileOf(content)]), 'not this one.bin'),
    ];
    assert.deepEqual(
      sent.map(answer => answer.status),
      [202, 202],
    );
    const ids = sent.map(answer => answer.body.id);
    for (const id of ids) {
      const scan = await endedScan(id);
      assert.deepEqual(
        [scan.status, scan.upload.destroyed, scan.result.findings.length],
        ['completed', true, 1],
      );
    }
    assert.deepEqual(
      calls
        // The Workbench also asks for the report of each analysis (binary-scan-filing.test.cjs).
        .filter(call => call.args[1] === 'scan')
        .map(call => [call.args.at(-1), call.bytes?.equals(content), zeros(call.input)]),
      [
        ['from the address.bin', true, true],
        ['fw.bin', true, true],
      ],
    );
    const { body: list } = await harness.api('/api/binary-scans');
    assert.deepEqual(
      list.slice(0, 2).map(scan => [scan.id, 'result' in scan]),
      ids.toReversed().map(id => [id, false]),
    );
  });

  const HOW =
    /^Send the binary as the request body with Content-Type application\/octet-stream and its name in \?filename=, or as multipart\/form-data with one file part$/;
  const TOO_LARGE = /^The binary exceeds the 100 MB limit$/;
  for (const [what, send, status, error] of [
    [
      'a binary stated to be over 100 MB',
      base => stated(base, { ...OCTETS, 'Content-Length': MAX_BINARY + 1 }),
      413,
      TOO_LARGE,
    ],
    [
      'a form stated to be larger than a binary of 100 MB and its fields',
      base =>
        stated(base, {
          ...multipart([]).headers,
          'Content-Length': MAX_BINARY + 8 * 64 * 1024 + 1,
        }),
      413,
      TOO_LARGE,
    ],
    [
      'the binary base64-encoded in JSON',
      () => harness.api('/api/binary-scans', { filename: 'fw.bin', content: base64(elf()) }),
      415,
      HOW,
    ],
    ['no content type', base => stated(base, { 'Content-Length': 71 }), 415, HOW],
    [
      'a body whose size is not stated',
      base => stated(base, { ...OCTETS, 'Transfer-Encoding': 'chunked' }),
      411,
      /^Send the size of the binary in Content-Length$/,
    ],
    [
      'a compressed body',
      base => stated(base, { ...OCTETS, 'Content-Length': 71, 'Content-Encoding': 'gzip' }),
      415,
      HOW,
    ],
    [
      'a body of no bytes',
      base => stated(base, { ...OCTETS, 'Content-Length': 0 }),
      400,
      /^The binary is empty$/,
    ],
    ['a form whose file has no bytes', () => upload(multipart([fileOf('')])), 400, /is empty$/],
    ['a form without a file', () => upload(multipart([['name="note"', 'x']])), 400, HOW],
  ])
    it(`Scenario: Given ${what}, when it is uploaded, then it is refused with ${status}, nothing reaches the CLI and its place is free again`, async () => {
      const listed = (await harness.api('/api/binary-scans')).body.length;
      const response = await send(harness.base);
      assert.equal(response.status, status, JSON.stringify(response.body));
      assert.match(response.body.error, error);
      assert.deepEqual(calls, []);
      assert.equal((await harness.api('/api/binary-scans')).body.length, listed);
      const { binaryScans } = harness.workbench;
      await until(() => {
        try {
          const places = [binaryScans.reserve(), binaryScans.reserve()];
          places.forEach(free => free());
          return true;
        } catch {
          return false;
        }
      }, 'both places to be free');
    });

  it('Scenario: Given one binary being analysed and one waiting, when a third upload begins, then it is refused with 429 before any of its bytes are sent', async () => {
    const hold = held();
    cli.scan = hold.cli;
    const ids = [(await upload()).body.id, (await upload()).body.id];
    const third = await stated(harness.base, { ...OCTETS, 'Content-Length': MAX_BINARY });
    assert.deepEqual([third.status, BUSY.test(third.body.error)], [429, true]);
    for (const id of ids) {
      await until(() => hold.waiting.length === 1, 'the next analysis');
      hold.release();
      assert.equal((await endedScan(id)).status, 'completed');
    }
  });

  it('Scenario: Given an upload whose sender leaves after some of its bytes, when the connection closes, then no analysis is recorded, what arrived of it is overwritten with zeros, and its place is free again', async t => {
    const listed = (await harness.api('/api/binary-scans')).body.length;
    const { binaryScans } = harness.workbench;
    // The memory an upload of this size is read into: no other part of the test asks for one of 4097 bytes.
    const read = [];
    const allocUnsafe = Buffer.allocUnsafe;
    t.mock.method(Buffer, 'allocUnsafe', size => {
      const made = allocUnsafe(size);
      if (size === 4097) read.push(made);
      return made;
    });
    await new Promise((resolve, reject) => {
      const request = http.request(`${harness.base}/api/binary-scans`, {
        method: 'POST',
        headers: { ...OCTETS, 'Content-Length': 4097 },
      });
      request.on('error', () => resolve());
      request.write(elf(), async error => {
        if (error) return reject(error);
        await until(() => read[0]?.[1] === 0x45, 'the first bytes to arrive');
        request.destroy();
      });
    });
    await until(() => zeros(read[0]), 'what arrived to be overwritten');
    assert.equal(read.length, 1);
    await until(() => {
      try {
        const places = [binaryScans.reserve(), binaryScans.reserve()];
        places.forEach(free => free());
        return true;
      } catch {
        return false;
      }
    }, 'the place of the upload that was left');
    assert.deepEqual(calls, []);
    assert.equal((await harness.api('/api/binary-scans')).body.length, listed);
  });

  for (const format of Object.keys(EXPORTS))
    it(`Scenario: Given a finished analysis, when its ${format} download is asked for, then it is an attachment with the fixed name and type that is not stored or sniffed`, async () => {
      const { body } = await upload(undefined, 'evil"\r\nX-Injected: 1.bin');
      await endedScan(body.id);
      const response = await fetch(
        `${harness.base}/api/binary-scans/${body.id}/export?format=${format}`,
      );
      const bytes = Buffer.from(await response.arrayBuffer());
      assert.deepEqual(
        [
          response.status,
          response.headers.get('content-type'),
          response.headers.get('content-disposition'),
          response.headers.get('x-content-type-options'),
          response.headers.get('cache-control'),
          response.headers.get('x-injected'),
        ],
        [
          200,
          EXPORTS[format].contentType,
          `attachment; filename=${FILE_NAME}.${EXPORTS[format].extension}`,
          'nosniff',
          'no-store',
          null,
        ],
      );
      assert.equal(bytes.subarray(0, 5).toString('latin1'), format === 'pdf' ? '%PDF-' : '{"kin');
    });

  it('Scenario: Given a download that is being made, when the browser that asked for it goes away, then its CLI is stopped', async () => {
    const { body } = await upload();
    await endedScan(body.id);
    const hold = held();
    let signal;
    cli.download = given => {
      ({ signal } = given);
      return hold.cli(given);
    };
    const left = new AbortController();
    const asked = fetch(`${harness.base}/api/binary-scans/${body.id}/export?format=pdf`, {
      signal: left.signal,
    });
    await until(() => hold.waiting.length === 1, 'the download to start');
    left.abort();
    await assert.rejects(asked);
    await until(() => signal.aborted, 'the CLI of the download to be stopped');
  });

  it('Scenario: Given a running analysis, when it is cancelled and then removed, then it ends cancelled, and afterwards it is unknown to every route', async () => {
    const hold = held();
    cli.scan = hold.cli;
    const { body } = await upload();
    const route = `/api/binary-scans/${body.id}`;
    await until(() => hold.waiting.length === 1, 'the analysis to start');
    assert.equal((await harness.request('DELETE', route)).status, 409);
    assert.equal((await harness.api(`${route}/export?format=json`)).status, 409);
    assert.deepEqual((await harness.api(`${route}/cancel`, {})).body, { ok: true });
    assert.equal((await endedScan(body.id)).status, 'cancelled');
    assert.deepEqual((await harness.request('DELETE', route)).body, { ok: true });
    for (const [method, address, payload] of [
      ['GET', route],
      ['GET', `${route}/export?format=json`],
      ['POST', `${route}/cancel`, {}],
      ['DELETE', route],
    ])
      assert.equal((await harness.request(method, address, payload)).status, 404, address);
  });
});

describe('Feature: what an upload names travels in its address or its form, never in a header of its own', () => {
  /** The two routes of an upload over a service that records what it is started with. */
  async function recording(t, { mayStart = () => {}, refuses = null } = {}) {
    const started = [];
    const allowed = [];
    /** What was asked before the body was read, in its order; the memory each upload arrived in. */
    const asked = [];
    const arrived = [];
    const app = express();
    const binaryScans = {
      mayStart(named) {
        asked.push(['mayStart', named]);
        mayStart(named);
      },
      reserve() {
        asked.push(['reserve']);
        return () => {};
      },
      start({ whole, ...upload }, options) {
        arrived.push({ whole, of: whole === upload.content ? 'itself' : whole.length });
        if (refuses) throw refuses;
        started.push({ ...upload, content: upload.content.toString('latin1'), ...options });
        return { id: 'made-up' };
      },
    };
    const uploads = { allow: (req, res) => allowed.push([req.url, typeof res?.once]) };
    binaryScanBodyParsers(app, { binaryScans, uploads });
    registerBinaryScanRoutes(app, { binaryScans });
    const server = app.listen(0, '127.0.0.1');
    await new Promise(resolve => server.once('listening', resolve));
    t.after(() => new Promise(resolve => server.close(resolve)));
    const base = `http://127.0.0.1:${server.address().port}`;
    const send = (query, sent) =>
      fetch(`${base}/api/binary-scans${query}`, { method: 'POST', ...sent });
    return { started, allowed, asked, arrived, send, base };
  }
  const bytes = { body: Buffer.from('\u007fELF'), headers: OCTETS };

  for (const [what, query, sent, expected] of [
    [
      'the body with a name and an organization in the address',
      '?filename=a%20b.so&organization=acme',
      bytes,
      { filename: 'a b.so', named: 'acme' },
    ],
    ['the body with nothing named', '', bytes, { filename: '', named: null }],
    [
      'the body with a name and an organization given twice',
      '?filename=a&filename=b&organization=x&organization=y',
      bytes,
      { filename: '', named: null },
    ],
    [
      'a form with an organization field',
      '?filename=ignored&organization=address',
      multipart([fileOf('\u007fELF'), ['name="organization"', 'field']]),
      { filename: 'fw.bin', named: 'field' },
    ],
    [
      'a form with the organization in the address',
      '?organization=address',
      multipart([fileOf('\u007fELF')]),
      { filename: 'fw.bin', named: 'address' },
    ],
  ])
    it(`Scenario: Given ${what}, when it is uploaded, then the analysis starts with that name, for that organization, and with the bytes of the file alone`, async t => {
      const { started, allowed, arrived, send } = await recording(t);
      const response = await send(query, sent);
      assert.deepEqual([response.status, await response.json()], [202, { id: 'made-up' }]);
      assert.deepEqual(started, [{ content: '\u007fELF', ...expected }]);
      // With its answer: the time ends with a refusal that comes while the upload still arrives.
      assert.deepEqual(
        allowed.map(([, once]) => once),
        ['function'],
        'given the time of a large upload once',
      );
      // The analysis also gets the memory the request was read into, to overwrite all of it.
      assert.deepEqual(
        arrived.map(({ of }) => of),
        [sent === bytes ? 'itself' : sent.body.length],
      );
    });

  const MAY_NOT = Object.assign(new Error('This organization is suspended.'), { status: 409 });
  const SIZE = { ...OCTETS, 'Content-Length': MAX_BINARY };
  for (const [what, headers, query, options, status, asked] of [
    ['whose size is not stated', { ...OCTETS, 'Transfer-Encoding': 'chunked' }, '', {}, 411, []],
    ['that is compressed', { ...SIZE, 'Content-Encoding': 'gzip' }, '', {}, 415, []],
    ['over the limit', { ...OCTETS, 'Content-Length': MAX_BINARY + 1 }, '', {}, 413, []],
    ['of no bytes', { ...OCTETS, 'Content-Length': 0 }, '', {}, 400, []],
    [
      'for an organization the person may not start an analysis in',
      SIZE,
      '?organization=acme',
      {
        mayStart() {
          throw MAY_NOT;
        },
      },
      409,
      [['mayStart', 'acme']],
    ],
  ])
    it(`Scenario: Given an upload ${what}, when its headers arrive, then it is refused with ${status} before a place is taken for it, before it gets the time of a large upload and before one byte of it is read`, async t => {
      const { allowed, asked: before, arrived, base } = await recording(t, options);
      const response = await stated(base, headers, `/api/binary-scans${query}`);
      assert.deepEqual([response.status, before, allowed, arrived], [status, asked, [], []]);
    });

  // Of a size that nothing else in a test asks memory for.
  const odd = elf(4090);
  for (const [what, sent] of [
    ['the body of a request', { body: odd, headers: OCTETS }],
    ['a form', multipart([fileOf(odd)])],
    ['a form that cannot be read', { ...multipart([]), body: odd }],
  ])
    it(`Scenario: Given a binary sent as ${what}, when no analysis takes it over, then the memory it arrived in is overwritten with zeros before the refusal is answered`, async t => {
      const whole = [];
      const allocUnsafe = Buffer.allocUnsafe;
      t.mock.method(Buffer, 'allocUnsafe', size => {
        const made = allocUnsafe(size);
        if (size === sent.body.length) whole.push(made);
        return made;
      });
      const { started, send } = await recording(t, { refuses: MAY_NOT });
      const response = await send('', sent);
      assert.ok([400, 409].includes(response.status), String(response.status));
      assert.deepEqual([started, whole.length >= 1, whole.every(zeros)], [[], true, true]);
    });
});
