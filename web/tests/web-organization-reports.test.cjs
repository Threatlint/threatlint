'use strict';

/**
 * Feature: what the web app takes care of when many people use the reports of organizations at once, which
 * no single request shows: a clean-up of files never runs beside a publish of the same organization
 * (lib/web-organizations/report-files.cjs), and the library says what the line in front of the project has to know
 * (lib/gateway/organization-reports.cjs). That line itself is in web-organizations-link.test.cjs. The project is
 * made by hand. The way through
 * the whole gateway is gateway-organization-reports.test.cjs, and files that nobody takes are in
 * held-answers.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createOrganizationPlaces } = require('../lib/gateway/organization-place.cjs');
const { createOrganizationLibrary } = require('../lib/gateway/organization-reports.cjs');
const { createReportFiles } = require('../lib/web-organizations/report-files.cjs');
const { SupabaseError } = require('../lib/shared-library/client.cjs');
const { files, NO_REPORT_FILTERS } = require('./helpers/library-conformance.cjs');
const { until } = require('./helpers/organization-library.cjs');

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

    let endNext;
    const next = here.whilePublishing(ACME, () => new Promise(resolve => (endNext = resolve)));
    assert.equal(await here.whilePublishing(BETA, async () => 'there'), 'there');
    await here.of(ACME).clear();
    here.fail(`remove ${ACME} ${BOB}`, new SupabaseError('unavailable', 'timeout', 'secret'));
    await until(() => endNext, 'the publish that waited, before the next clean-up');
    assert.equal(here.asked.length, 1);
    endNext('after it');
    assert.equal(await next, 'after it');
    await until(() => here.asked.length === 2, 'the clean-up that was asked for meanwhile');
    here.answer(`remove ${ACME} ${ALICE}`, { removed: 1 });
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

describe('Feature: what the library of an organization asks the project for', () => {
  /** The library over a project that answers with answer(name, options). */
  function over(answer) {
    const [asked, logs] = [[], []];
    const { toldOf } = createOrganizationPlaces({ link: null, membership: null });
    const places = {
      ...{ toldOf, placeOf: async () => ({ number: ALICE, id: ACME, name: 'Acme' }) },
      async rpc(_place, name, _args, options) {
        asked.push([name, options.isHeld ?? false, options.signal ?? null]);
        return answer(name);
      },
    };
    const reportFiles = { filesOf: () => ({ get: async () => null }) };
    const library = createOrganizationLibrary({
      ...{ places, reportFiles, mayPublish: async () => true, log: line => logs.push(line) },
    });
    return { asked, logs, library };
  }
  const SCOPE = `org:${ACME}`;
  const PROFILE = crypto.randomUUID();

  it('Scenario: Given a file that is opened and a page that asks whether a report is there, when the project is asked, then only the first says that a place is held', async () => {
    const { asked, library } = over(() => null);
    assert.equal(await library.artifact(SCOPE, 'r-1', 'md', PROFILE), null);
    assert.equal(await library.exists(SCOPE, 'r-1', PROFILE), false);
    assert.deepEqual(asked, [
      ['report_state', true, null],
      ['report_state', false, null],
    ]);
  });

  it('Scenario: Given lists whose reader may go, when they are asked for, then the project’s line knows when', async () => {
    const { asked, library } = over(() => ({ total: 0, items: [] }));
    const { signal } = new AbortController();
    await library.list(SCOPE, PROFILE, NO_REPORT_FILTERS, { signal });
    assert.deepEqual(asked, [['list_reports', false, signal]]);
  });

  for (const [code, status, lines] of [
    ['busy', 429, 0],
    ['dropped', 429, 0],
    ['timeout', 503, 1],
  ])
    it(`Scenario: Given a call that ends with ${code}, when a person lists reports, then they get ${status}, and the log has ${lines} lines`, async () => {
      const { logs, library } = over(() => {
        throw new SupabaseError('unavailable', code, '');
      });
      const error = await library.list(SCOPE, PROFILE, NO_REPORT_FILTERS).catch(cause => cause);
      assert.deepEqual([error.status, logs.length], [status, lines]);
    });
});
