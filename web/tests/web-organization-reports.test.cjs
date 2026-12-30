'use strict';

/**
 * Feature: what the web app takes care of when many people use the reports of organizations at once, which
 * no single request shows: a clean-up of files never runs beside a publish of the same organization
 * (lib/web-organizations/report-files.cjs), publishes, searches and opened reports leave connections to the
 * project for everybody else (lib/gateway/organization-reports.cjs), and files that nobody takes do not fill
 * the memory (lib/gateway/held-answers.cjs). The project is made by hand. The way through the
 * whole gateway is gateway-organization-reports.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const http = require('node:http');
const net = require('node:net');
const { Writable } = require('node:stream');
const { createOrganizationLibrary } = require('../lib/gateway/organization-reports.cjs');
const { createHeldAnswers } = require('../lib/gateway/held-answers.cjs');
const { createReportFiles } = require('../lib/web-organizations/report-files.cjs');
const { SupabaseError } = require('../lib/shared-library/client.cjs');
const { organizationFailure } = require('../lib/shared-library/organizations.cjs');
const {
  publishedReport,
  files,
  reportId,
  NO_REPORT_FILTERS,
} = require('./helpers/library-conformance.cjs');
const { until, quiet } = require('./helpers/organization-library.cjs');

const [ACME, BETA] = ['org_acme', 'org_beta'];
const [ALICE, BOB] = ['1000001', '1000002'];
const ORIGIN = '99999999-9999-4999-8999-999999999999';
const VERSION = { id: 'r-1', version: 'a'.repeat(24) };

/** What is asked, in order, each open until it is answered: answer(name) ends the oldest of that name. */
function questions() {
  const [asked, open] = [[], []];
  const ask = name =>
    new Promise((resolve, reject) => {
      asked.push(name);
      open.push({ name, resolve, reject });
    });
  const take = name => {
    const at = open.findIndex(question => question.name === name);
    assert.ok(at >= 0, `${name} was not asked: ${asked}`);
    return open.splice(at, 1)[0];
  };
  return {
    ...{ asked, ask },
    answer: (name, value) => take(name).resolve(value),
    fail: (name, error) => take(name).reject(error),
    waiting: name => open.filter(question => question.name === name).length,
  };
}

describe('Feature: the files of an organization’s reports in the web app', () => {
  /** The files over a link that asks. */
  function over() {
    const { ask, ...rest } = questions();
    const logs = [];
    const link = {
      forPerson: number => ({
        invoke: (_service, { action, organization }) => ask(`${action} ${organization} ${number}`),
      }),
      sendTo: address => ask(`send ${address}`),
      fetchFrom: address => ask(`fetch ${address}`),
    };
    const reportFiles = createReportFiles({ link, log: line => logs.push(line) });
    const of = (org, number = ALICE) => reportFiles.filesOf({ number, org, origin: ORIGIN });
    return { ...rest, ...reportFiles, of, logs };
  }
  const atOnce = request => request();

  it('Scenario: Given a publish in Acme, when files are to be cleared there, then that waits for its end, happens once for all who asked, and the next publish waits for it, but none in Beta', async () => {
    const here = over();
    let end;
    const first = here.whilePublishing(ACME, () => new Promise(resolve => (end = resolve)));
    await until(() => end, 'the first publish');
    await Promise.all([here.of(ACME).clear(), here.of(ACME, BOB).clear()]);
    assert.deepEqual(here.asked, []);
    end('published');
    assert.equal(await first, 'published');
    assert.deepEqual(here.asked, [`remove ${ACME} ${BOB}`]);

    const next = here.whilePublishing(ACME, async () => here.waiting(`remove ${ACME} ${BOB}`));
    assert.equal(await here.whilePublishing(BETA, async () => 'there'), 'there');
    await here.of(ACME).clear();
    here.fail(`remove ${ACME} ${BOB}`, new SupabaseError('unavailable', 'timeout', 'secret'));
    await until(() => here.asked.length === 2, 'the clean-up that was asked for meanwhile');
    here.answer(`remove ${ACME} ${ALICE}`, { removed: 1 });
    assert.equal(await next, 0, 'no clean-up runs while it publishes');
    assert.equal(here.logs.length, 1);
    assert.match(here.logs[0], /timeout/);
    assert.doesNotMatch(here.logs[0], /secret/);
  });

  it('Scenario: Given a version with two files, when the second does not arrive, then the publish fails with its reason, as this report’s own, and what was sent is cleared', async () => {
    const here = over();
    const contents = files();
    const sent = here.of(ACME).put(VERSION, contents, atOnce);
    here.answer(`upload ${ACME} ${ALICE}`, { files: { md: 'a', pdf: 'b' } });
    await until(() => here.waiting('send a'), 'the first file');
    here.answer('send a');
    await until(() => here.waiting('send b'), 'the second file');
    const lost = new SupabaseError('unavailable', 'network', '');
    here.fail('send b', lost);
    await assert.rejects(sent, error => error === lost && error.perReport);
    assert.deepEqual(here.asked.slice(3), [`remove ${ACME} ${ALICE}`]);
  });

  for (const [what, error, isMissing] of [
    ['is not the current one any more', new SupabaseError('refused', 'not_found', ''), true],
    ['cannot be asked for in this project', new SupabaseError('not_found', 'PGRST202', ''), false],
    ['cannot be read now', new SupabaseError('unavailable', 'timeout', ''), false],
  ])
    it(`Scenario: Given a version that ${what}, when its file is opened, then it is ${isMissing ? 'missing' : 'a failure, and not a missing file'}`, async () => {
      const here = over();
      const opened = here.of(ACME).get(VERSION.id, VERSION.version, 'md');
      here.fail(`download ${ACME} ${ALICE}`, error);
      if (isMissing) assert.equal(await opened, null);
      else await assert.rejects(opened, found => found === error);
    });
});

describe('Feature: many people in the libraries of organizations at once', () => {
  /** The library over a project whose calls wait: people are profiles, each with their own number. */
  function over(options) {
    const { ask, ...rest } = questions();
    const places = {
      placeOf: async ({ id, company }) => ({
        number: id,
        id: company.organizationId,
        name: 'Acme',
      }),
      rpc: (_place, name, { p, p_id: id } = {}) =>
        ask([name, p?.q ?? id].filter(Boolean).join(' ')),
      toldOf: (error, name) => organizationFailure(error, { name }),
    };
    const reportFiles = {
      filesOf: () => ({ put: async () => null, clear: async () => {}, get: async () => null }),
      whilePublishing: (_org, work) => work(),
    };
    const library = createOrganizationLibrary({
      ...{ places, reportFiles, mayPublish: async () => true, log() {}, ...options },
    });
    return { ...rest, library };
  }
  const SCOPE = `org:${ACME}`;
  const people = count => Array.from({ length: count }, () => crypto.randomUUID());
  const search = q => ({ ...NO_REPORT_FILTERS, q });
  const NONE = { total: 0, items: [] };

  it('Scenario: Given ten people who publish at once, when the project takes its time, then three reports are on their way, somebody else reads meanwhile, and all ten arrive', async () => {
    const { library, waiting, answer, asked } = over();
    const publishing = people(10).map(id => {
      const made = publishedReport({ id: reportId(), version: 'b'.repeat(24) });
      return library.upsert(SCOPE, { id }, made, files());
    });
    await until(() => waiting('publish_report') === 3, 'three publishes');
    const reading = library.list(SCOPE, people(1)[0], NO_REPORT_FILTERS);
    await until(() => waiting('list_reports'), 'the read');
    assert.equal(waiting('publish_report'), 3);
    answer('list_reports', NONE);
    assert.equal((await reading).total, 0);
    for (let n = 1; n <= 10; n += 1) {
      await until(() => waiting('publish_report'), `publish ${n}`);
      assert.ok(waiting('publish_report') <= 3);
      answer('publish_report', { status: 'published' });
    }
    assert.deepEqual(
      (await Promise.all(publishing)).map(({ status }) => status),
      Array(10).fill('published'),
    );
    assert.equal(asked.filter(name => name === 'publish_report').length, 10);
  });

  it('Scenario: Given searches and whole reports for three people, one of them with two, when they come at once, then two people’s are opened at a time and one of each person, a list goes on, and who waits too long is told to try again', async () => {
    const { library, waiting, answer } = over({ waitMs: 150 });
    const [alice, bob, carol] = people(3);
    const opening = [
      library.list(SCOPE, alice, search('a1')),
      library.get(SCOPE, 'a2', alice),
      library.get(SCOPE, 'b1', bob),
      library.artifact(SCOPE, 'c1', 'md', carol),
    ].map(asked => asked.catch(error => error));
    await until(() => waiting('list_reports a1') && waiting('get_report b1'), 'two of them');
    const listing = library.list(SCOPE, alice, NO_REPORT_FILTERS);
    await until(() => waiting('list_reports'), 'the list');
    answer('list_reports', NONE);
    assert.equal((await listing).total, 0);
    await quiet(200);
    assert.deepEqual([waiting('get_report a2'), waiting('get_report c1')], [0, 0]);
    answer('list_reports a1', NONE);
    answer('get_report b1', null);
    const [first, second, third, fourth] = await Promise.all(opening);
    assert.deepEqual([first.total, third], [0, null]);
    assert.deepEqual([second.status, fourth.status], [503, 503]);

    const again = library.list(SCOPE, carol, search('c1'));
    await until(() => waiting('list_reports c1'), 'the next try');
    answer('list_reports c1', NONE);
    assert.equal((await again).total, 0);
  });
});

describe('Feature: answers that hold a file until it is taken', () => {
  const MIB = 1024 * 1024;

  /** An answer whose reader takes nothing until take(), with a connection that hangUp() or the gateway closes. */
  function answers() {
    let taken;
    const res = new Writable({ write: (_chunk, _encoding, done) => (taken = done) });
    const socket = Object.assign(new EventEmitter(), { destroyed: false });
    socket.destroy = () => {
      socket.destroyed = true;
      res.destroy();
      socket.emit('close');
    };
    res.on('error', () => {});
    return Object.assign(res, {
      ...{ req: { socket }, take: () => taken(), hangUp: socket.destroy },
      isCut: () => socket.destroyed,
    });
  }

  /** ask(key, size) for an answer of that many MiB in the places of options, and made: whose were made. */
  function asking(options) {
    const hold = createHeldAnswers(options);
    const made = [];
    const ask = (key, size = 2) => {
      const res = answers();
      const ended = hold(key, res, async () => {
        made.push(key);
        res.end(Buffer.alloc(size * MIB));
      });
      return Object.assign(res, { ended });
    };
    return { ask, made, hold };
  }

  it('Scenario: Given files that nobody takes, when more are asked for than may be held, then the oldest is cut off once it had its time, one of a person is made at a time, and nothing is made for who has gone', async () => {
    const { ask, made } = asking({ atOnce: 1, bytes: 4 * MIB, fairMs: 100 });
    const [first, second, other, gone, last] = ['alice', 'alice', 'bob', 'carol', 'dave'].map(key =>
      ask(key),
    );
    gone.hangUp();
    await until(() => made.length === 3, 'three files');
    assert.deepEqual(made, ['alice', 'bob', 'dave'], 'the second of alice waits for her first');
    assert.deepEqual([first.isCut(), other.isCut(), last.isCut()], [false, false, false]);
    await until(first.isCut, 'the end of the oldest');
    await first.ended;
    other.take();
    await until(() => made.length === 4, 'the second of alice');
    await quiet(120);
    assert.deepEqual([second.isCut(), last.isCut()], [false, false], 'these two fit');
    for (const res of [second, last]) res.take();
    await Promise.all([second, last, other, gone].map(({ ended }) => ended));
  });

  it('Scenario: Given people who take nothing of as many files as may be held, when somebody opens a small report, then it is made at once', async () => {
    const { ask, made } = asking({ atOnce: 1, bytes: 4 * MIB });
    const slow = ['alice', 'bob'].map(key => ask(key));
    await until(() => made.length === 2, 'two files');
    const small = ask('carol', 0.5);
    await until(() => made.length === 3, 'the small report');
    const next = ask('dave', 0.5);
    await until(() => made.length === 4, 'another one, while nobody has taken the first');
    for (const res of [...slow, small, next]) res.take();
    await Promise.all([...slow, small, next].map(({ ended }) => ended));
  });

  it('Scenario: Given an answer that is not made, when others wait too long, then they are told to try again, and the place is free once it failed', async () => {
    const { ask, made, hold } = asking({ atOnce: 1, waitMs: 60 });
    let fail;
    const failing = hold('alice', answers(), () => new Promise((_, reject) => (fail = reject)));
    const refused = { status: 503, message: /just now/ };
    await Promise.all(['alice', 'bob'].map(key => assert.rejects(ask(key).ended, refused)));
    fail(new Error('not there'));
    await assert.rejects(failing, /not there/);
    const next = ask('carol');
    await until(() => made.length, 'the next');
    assert.deepEqual(made, ['carol'], 'nothing for who was told to try again');
    next.take();
    await next.ended;
  });

  it('Scenario: Given an answer that takes longer than any may, when its time is over, then it is cut off', async () => {
    const { ask } = asking({ totalMs: 60 });
    const slow = ask('alice', 0.5);
    await slow.ended;
    assert.ok(slow.isCut());
  });

  it('Scenario: Given a second request on a connection whose first is not answered, when the connection closes, then the person’s next request has its turn', async t => {
    const hold = createHeldAnswers();
    const seen = [];
    const server = http.createServer((req, res) => {
      seen.push(req.url);
      if (req.url !== '/never') void hold('alice', res, async () => res.end('a file'));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    const { port } = server.address();
    const client = net.connect(port, '127.0.0.1');
    client.on('error', () => {});
    client.write(['/never', '/file'].map(url => `GET ${url} HTTP/1.1\r\nHost: a\r\n\r\n`).join(''));
    await until(() => seen.length === 2, 'both requests');
    client.destroy();
    const answer = await fetch(`http://127.0.0.1:${port}/file`, {
      signal: AbortSignal.timeout(5000),
    });
    assert.equal(await answer.text(), 'a file');
  });
});
