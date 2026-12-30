'use strict';

/**
 * Feature: what the web app takes care of when many people use the reports of organizations at once, which
 * no single request shows: a clean-up of files never runs beside a publish of the same organization
 * (lib/web-organizations/report-files.cjs), and publishes, searches and opened reports leave connections to the
 * project for everybody else (lib/gateway/organization-reports.cjs). The project is made by hand. The way through
 * the whole gateway is gateway-organization-reports.test.cjs, and files that nobody takes are in
 * held-answers.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createOrganizationLibrary } = require('../lib/gateway/organization-reports.cjs');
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

  it('Scenario: Given searches of three people, one of them with two, when they come at once, then two people’s run at a time and one of each person, their lists, reports and files wait for none of them, and who waits too long is told to try again', async () => {
    const { library, waiting, answer } = over({ waitMs: 150 });
    const [alice, bob, carol] = people(3);
    const searching = [
      ...[
        [alice, 'a1'],
        [alice, 'a2'],
        [bob, 'b1'],
        [carol, 'c1'],
      ].map(([person, q]) => library.list(SCOPE, person, search(q)).catch(error => error)),
    ];
    await until(() => waiting('list_reports a1') && waiting('list_reports b1'), 'two of them');
    const reading = [
      library.list(SCOPE, alice, NO_REPORT_FILTERS),
      library.get(SCOPE, 'r1', alice),
      library.artifact(SCOPE, 'r2', 'md', alice),
    ];
    const asked = ['list_reports', 'get_report r1', 'report_state r2'];
    await until(() => asked.every(waiting), 'what is no search');
    for (const name of asked) answer(name, name === 'list_reports' ? NONE : null);
    const [listed, ...opened] = await Promise.all(reading);
    assert.deepEqual([listed.total, ...opened], [0, null, null]);
    await quiet(200);
    assert.deepEqual([waiting('list_reports a2'), waiting('list_reports c1')], [0, 0]);
    for (const q of ['a1', 'b1']) answer(`list_reports ${q}`, NONE);
    const [first, second, third, fourth] = await Promise.all(searching);
    assert.deepEqual([first.total, third.total], [0, 0]);
    assert.deepEqual([second.status, fourth.status], [503, 503]);

    const again = library.list(SCOPE, carol, search('c1'));
    await until(() => waiting('list_reports c1'), 'the next try');
    answer('list_reports c1', NONE);
    assert.equal((await again).total, 0);
  });

  it('Scenario: Given one person with nine searches that go on, when they search once more, then that is refused at once and nothing is logged for it, somebody else searches, and theirs all end', async () => {
    const logs = [];
    const { library, waiting, answer } = over({ log: line => logs.push(line) });
    const [alice, bob] = people(2);
    const names = Array.from({ length: 9 }, (_, n) => `a${n}`);
    const theirs = names.map(q => library.list(SCOPE, alice, search(q)));
    await until(() => waiting('list_reports a0'), 'the first');
    const refused = await library.list(SCOPE, alice, search('more')).catch(error => error);
    assert.deepEqual([refused.status, logs], [503, []]);
    const other = library.list(SCOPE, bob, search('b1'));
    await until(() => waiting('list_reports b1'), 'the search of somebody else');
    answer('list_reports b1', NONE);
    for (const q of names) {
      await until(() => waiting(`list_reports ${q}`), q);
      answer(`list_reports ${q}`, NONE);
    }
    const totals = (await Promise.all([other, ...theirs])).map(({ total }) => total);
    assert.deepEqual(new Set(totals), new Set([0]));
  });
});
