'use strict';

/**
 * Feature: the report library of an organization in the web app, through HTTP: the real gateway, its link,
 * the report files service and the project of helpers/supabase-orgs-library-fake.cjs, with a library worker
 * (helpers/library-worker.cjs) for whoever has reports. What the project itself refuses is in
 * helpers/organizations-conformance.cjs, and what the library makes of it in
 * shared-library-organization-repository.test.cjs; this is about the gateway: whose reports go where, when
 * they go, and what a page is told.
 *
 * The first scenario runs on PostgreSQL with the real migrations too, when there is a database.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { OCTOCAT, ALICE_GITHUB } = require('./helpers/supabase-auth-stub.cjs');
const { BOB_GITHUB, CAROL_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const { startOrganizationsLibrary, callName } = require('./helpers/supabase-orgs-library-fake.cjs');
const { supabaseProject, gatewayPools, SKIP } = require('./helpers/supabase-pg.cjs');
const { publishedReport, files, reportId } = require('./helpers/library-conformance.cjs');
const { readmeStatements } = require('./helpers/owner-readme.cjs');
const { startLibraryWorker } = require('./helpers/library-worker.cjs');
const { until, quiet } = require('./helpers/organization-library.cjs');
const { startWebGateway } = require('./helpers/web-organizations.cjs');

const MINUTE = 60_000;
const LIBRARY = '/api/library/reports';
const OPEN = '/api/shared-library/organizations/open';
const newVersion = () => crypto.randomBytes(12).toString('hex');
const report = (fields = {}) =>
  publishedReport({ id: reportId(), version: newVersion(), ...fields });

/** Acme and Beta, made by the project's own functions. Alice administers both. */
const SIDES = Object.freeze({
  async memory(t) {
    const project = await startOrganizationsLibrary(t);
    const [acme, beta] = ['Acme', 'Beta'].map(name => project.organization({ name }));
    return { project, acme, beta, member: (...given) => project.member(...given) };
  },
  async PostgreSQL(t) {
    const people = [ALICE_GITHUB, BOB_GITHUB, CAROL_GITHUB, OCTOCAT];
    const migrations = ['0001', '0002', '0003', '0004'];
    const project = await supabaseProject(t, { migrations, people });
    const { db } = project;
    // The database is dropped before the test's own hooks run.
    const inside = { after: work => db.beforeDrop.push(work), mock: t.mock };
    for (const person of people) await ask(project, person, 'sync_me');
    const [acme, beta] = await Promise.all(
      ['Acme', 'Beta'].map(name =>
        ask(project, ALICE_GITHUB, 'create_organization', {
          ...{ p_name: name, p_request: crypto.randomUUID() },
        }),
      ),
    );
    const member = async (org, person, role) => {
      await ask(project, ALICE_GITHUB, 'add_member', {
        ...{ p_org: org.id, p_github_id: Number(person.githubId), p_role: role },
        ...{ p_login: person.login, p_name: person.name },
      });
      await ask(project, person, 'accept_organization', { p_org: org.id });
    };
    const shared = { stub: { ...project }, createPool: gatewayPools(db) };
    return { t: inside, project: { ...project, ...shared }, acme, beta, member };
  },
});

/** What the desktop app of person asks the project itself. */
async function ask(project, person, name, args = {}) {
  const { url, key, fetchImpl } = project.stub ?? project;
  const answer = await fetchImpl(`${url}/rest/v1/rpc/threatlint_${name}`, {
    method: 'POST',
    headers: {
      ...{ apikey: key, Authorization: `Bearer ${await project.signIn(person)}` },
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(args),
  });
  const said = await answer.json();
  assert.equal(answer.status, 200, `${name}: ${JSON.stringify(said)}`);
  return said;
}

/**
 * Bob is an analyst of Acme and Carol a viewer.
 *
 *   enter(person, organization)   a browser with it open, or with none
 *   withWorker(browser)           starts a worker for its profile, and answers it; start() does so again
 */
async function acme(test, side = SIDES.memory) {
  const { t = test, member, ...place } = await side(test);
  await member(place.acme, BOB_GITHUB, 'analyst');
  await member(place.acme, CAROL_GITHUB, 'viewer');
  const library = new Map();
  const gateway = await startWebGateway(t, {
    project: place.project,
    workbench: ({ id }) => library.get(id)?.worker,
  });
  async function enter(person, organization = place.acme) {
    const browser = await gateway.signIn(person);
    if (organization) {
      const opened = await browser.post(OPEN, { organization: organization.id });
      assert.equal(opened.status, 200, JSON.stringify(opened.body));
    }
    return browser;
  }
  async function withWorker(browser) {
    const { id } = (await browser.get('/auth/session')).body.user;
    library.set(id, await startLibraryWorker(t));
    const start = async () => {
      await browser.get('/api/trackers');
      assert.ok(gateway.workers.running.has(id));
    };
    await start();
    return { ...library.get(id), start };
  }
  return { ...gateway, ...place, member, enter, withWorker };
}

/** The titles that a browser sees, and whether each is its person's. */
async function seen(browser) {
  const { status, body } = await browser.get(LIBRARY);
  assert.equal(status, 200, JSON.stringify(body));
  return body.reports.map(({ title, mine }) => [title, mine]);
}
const remove = (browser, { id }, organization) =>
  browser.get(`${LIBRARY}/${id}?organization=${organization?.id ?? 'none'}`, {
    method: 'DELETE',
  });

describe('Feature: an organization has one report library in the web app and on the desktop', () => {
  for (const [name, side] of Object.entries(SIDES))
    it(
      `Scenario: Given a report that Bob's worker has, when he looks at the reports, then Acme has it in both apps, with its files, a viewer cannot delete it, Beta does not see it, and once Alice deletes it, it is gone (${name})`,
      { skip: name === 'PostgreSQL' && SKIP },
      async t => {
        const { project, enter, withWorker, logs, ...orgs } = await acme(t, side);
        const [alice, bob, carol] = await Promise.all(
          [ALICE_GITHUB, BOB_GITHUB, CAROL_GITHUB].map(person => enter(person)),
        );
        const worker = await withWorker(bob);
        const [made, contents] = [report({ title: 'Checkout' }), files({ docx: true })];
        worker.publish(made, contents);

        assert.deepEqual(await seen(bob), [['Checkout', true]]);
        assert.deepEqual(await seen(carol), [['Checkout', false]]);
        assert.deepEqual(await seen(await enter(ALICE_GITHUB, orgs.beta)), []);
        for (const [format, bytes] of Object.entries(contents)) {
          const { status, headers } = await carol.get(`${LIBRARY}/${made.id}/${format}`);
          assert.equal(status, 200, format);
          assert.equal(headers.get('content-length'), String(bytes.length), format);
        }
        const opened = await carol.get(`${LIBRARY}/${made.id}`);
        assert.equal(opened.body.markdown, String(contents.md));
        const onDesktop = () => ask(project, ALICE_GITHUB, 'list_reports', { p_org: orgs.acme.id });
        const listed = await onDesktop();
        assert.deepEqual(
          listed.items.map(({ title, owner_github_id: owner }) => [title, String(owner)]),
          [['Checkout', BOB_GITHUB.githubId]],
        );

        assert.equal((await remove(carol, made, orgs.acme)).status, 403);
        assert.equal((await remove(alice, made, orgs.acme)).status, 200);
        assert.equal((await onDesktop()).total, 0);
        assert.deepEqual(await seen(bob), [], 'his worker still has it, and it stays deleted');
        assert.equal((await carol.get(`${LIBRARY}/${made.id}/md`)).status, 404);
        if (project.db) {
          // What the README has the owner run when the web server goes back to an older release.
          const [statement] = readmeStatements('where to_timestamp(r.deleted_at', {
            '<time, such as 2027-01-31 18:00+00>': '2026-01-01 00:00+00',
          });
          const { rows } = await project.db.query(statement);
          assert.deepEqual(
            rows.map(({ slug, title, owner }) => [slug, title, owner]),
            [['acme', 'Checkout', BOB_GITHUB.login.toLowerCase()]],
          );
        }
        assert.equal(/token=|ticket/i.test(logs.join('\n')), false, logs.join('\n'));
      },
    );

  it('Scenario: Given a report that Bob published from his computer, when the web app shows it, then it is his there too, and a worker that names its id does not replace it', async t => {
    const { project, enter, withWorker, acme: org } = await acme(t);
    const made = report({ title: 'From the desktop' });
    project.publish(BOB_GITHUB, org, made, files());
    const bob = await enter(BOB_GITHUB);
    assert.deepEqual(await seen(bob), [['From the desktop', true]]);
    const worker = await withWorker(bob);
    worker.publish({ ...made, title: 'From the web', version: newVersion() }, files());
    const { body } = await bob.get(LIBRARY);
    assert.deepEqual(
      body.reports.map(({ title }) => title),
      ['From the desktop'],
    );
    assert.equal(
      body.unpublished[0].reason,
      'Not updated: a report with this id was already published by someone else in Acme, or from another installation of yours.',
    );
    assert.equal(project.report(org, made.id).version, made.version);
  });
});

describe('Feature: when a report of a worker goes to its organization', () => {
  it('Scenario: Given a person whose reports go to Acme, when they are made a viewer, or Acme is suspended, then a new one waits and the list says why, and nobody else is told', async t => {
    const { project, acme: org, enter, withWorker, advance } = await acme(t);
    const [bob, carol] = [await enter(BOB_GITHUB), await enter(CAROL_GITHUB)];
    const worker = await withWorker(bob);
    const [first, second] = [report(), report()];
    worker.publish(first, files());
    const noticeOf = async browser => {
      advance(MINUTE);
      const { status, body } = await browser.get(LIBRARY);
      assert.deepEqual([status, body.reports.length], [200, 1], JSON.stringify(body));
      return body.notice;
    };
    assert.equal(await noticeOf(bob), undefined);
    project.member(org, BOB_GITHUB, 'viewer');
    assert.equal(await noticeOf(bob), undefined, 'nothing waits');
    worker.publish(second, files());
    const waits = '1 report waits to be delivered to Acme: ';
    assert.equal(await noticeOf(bob), `${waits}you are a viewer there now.`);
    assert.equal(await noticeOf(carol), undefined);

    project.member(org, BOB_GITHUB, 'analyst');
    project.suspend(org);
    advance(MINUTE);
    await bob.get(LIBRARY);
    await worker.start();
    assert.equal(await noticeOf(bob), `${waits}Acme is suspended.`);
    assert.equal(project.report(org, second.id), null);
  });

  it('Scenario: Given a project whose report files service was deleted, when a person with a report comes again and again, then they are told, and it is tried less and less often', async t => {
    const { reportFiles, enter, withWorker, callsOf } = await acme(t);
    reportFiles.isMissing = true;
    const bob = await enter(BOB_GITHUB);
    (await withWorker(bob)).publish(report({ title: 'New' }), files());
    for (let n = 0; n < 5; n += 1) assert.deepEqual(await seen(bob), []);
    const [{ title, reason }] = (await bob.get(LIBRARY)).body.unpublished;
    assert.equal(title, 'New');
    assert.match(reason, /^Not published yet: the report files service .* tries again later\.$/);
    assert.equal(callsOf(callName('threatlint_report_file_ticket')).length, 2);
  });

  it('Scenario: Given a published file that was changed in the storage, when a member opens it, then they are told that, and not to try again', async t => {
    const { project, acme: org, enter } = await acme(t);
    const made = report();
    project.publish(ALICE_GITHUB, org, made, files());
    const object = project.objects.get(`${org.id}/${made.id}/${made.version}/report.md`);
    object.bytes = Buffer.from('another text');
    const { status, body } = await (await enter(CAROL_GITHUB)).get(`${LIBRARY}/${made.id}/md`);
    assert.deepEqual([status, body.code], [502, 'library_file_changed']);
    assert.match(body.error, /in Acme's library does not match what was published/);
  });

  it('Scenario: Given a report whose text would be far larger on the page than its file, when a member opens it, then they are told to download it, and one of the same size with plain text opens', async t => {
    const { project, acme: org, enter } = await acme(t);
    const carol = await enter(CAROL_GITHUB);
    const open = async character => {
      const made = report();
      const markdown = character.repeat(12 * 1024 * 1024);
      project.publish(ALICE_GITHUB, org, made, files({ markdown }));
      const [{ status, body }, file] = [
        await carol.get(`${LIBRARY}/${made.id}`),
        await carol.get(`${LIBRARY}/${made.id}/md`),
      ];
      return [status, body.code, file.status];
    };
    assert.deepEqual(await open('\u0001'), [502, 'library_file_too_large', 200]);
    assert.deepEqual(await open('a'), [200, undefined, 200]);
  });

  it('Scenario: Given a report whose first file is on its way, when its person is made a viewer, then the rest is not sent and nothing is recorded, and it goes once they may again', async t => {
    const { project, stub, acme: org, enter, withWorker, advance, callsOf } = await acme(t);
    const bob = await enter(BOB_GITHUB);
    const worker = await withWorker(bob);
    const made = report();
    worker.publish(made, files());
    const held = stub.hold('storage:upload');
    const publishing = bob.get(LIBRARY);
    await until(() => callsOf('storage:upload').length, 'the first file');
    project.member(org, BOB_GITHUB, 'viewer');
    advance(MINUTE);
    held.release();
    await publishing;
    assert.equal(callsOf('storage:upload').length, 1);
    assert.equal(project.report(org, made.id), null);

    project.member(org, BOB_GITHUB, 'analyst');
    advance(MINUTE);
    await worker.start();
    assert.equal((await seen(bob)).length, 1);
  });

  it('Scenario: Given a project whose report files service fails, when reports are published, listed and opened, then the lists go on, a file is unavailable for now, and the report goes later', async t => {
    const { project, stub, acme: org, enter, withWorker } = await acme(t);
    const [there, made] = [report({ title: 'There' }), report({ title: 'New' })];
    project.publish(ALICE_GITHUB, org, there, files());
    const bob = await enter(BOB_GITHUB);
    const worker = await withWorker(bob);
    worker.publish(made, files());
    stub.failures['storage:sign'] = () => ({ status: 500, body: { message: 'down' } });
    assert.deepEqual(await seen(bob), [['There', false]]);
    const file = await bob.get(`${LIBRARY}/${there.id}/md`);
    assert.equal(file.status, 503, JSON.stringify(file.body));
    delete stub.failures['storage:sign'];
    assert.equal((await seen(bob)).length, 2);
  });
});

describe('Feature: which library a page has', () => {
  it('Scenario: Given a project whose storage does not answer, when every member opens a report and a file of Acme, then a personal report still opens at once', async t => {
    const { project, stub, acme: org, enter, withWorker, callsOf } = await acme(t);
    const [there, mine] = [report(), report({ title: 'Mine' })];
    project.publish(ALICE_GITHUB, org, there, files());
    const alone = await enter(BOB_GITHUB, null);
    (await withWorker(alone)).publish(mine, files());
    assert.deepEqual(await seen(alone), [['Mine', true]]);
    const members = await Promise.all(
      [ALICE_GITHUB, BOB_GITHUB, CAROL_GITHUB].map(id => enter(id)),
    );
    const held = stub.hold('storage:sign');
    const paths = [`${LIBRARY}/${there.id}`, `${LIBRARY}/${there.id}/md`];
    const opening = members.flatMap(member => paths.map(path => member.get(path)));
    await until(() => callsOf('storage:sign').length >= 2, 'the first two members');
    await quiet(100);
    const { status } = await alone.get(`${LIBRARY}/${mine.id}`, {
      signal: AbortSignal.timeout(5000),
    });
    assert.equal(status, 200);
    held.release();
    assert.deepEqual(
      (await Promise.all(opening)).map(answer => answer.status),
      Array(6).fill(200),
    );
  });

  it('Scenario: Given a person who opens files in two of their organizations, when the storage does not answer, then one of these is made at a time', async t => {
    const { project, stub, acme: org, beta, member, enter, callsOf } = await acme(t);
    await member(beta, BOB_GITHUB, 'analyst');
    const places = [org, beta].map(each => ({ each, made: report() }));
    for (const { each, made } of places) project.publish(ALICE_GITHUB, each, made, files());
    const held = stub.hold('storage:sign');
    const opening = [];
    for (const { each, made } of places)
      opening.push((await enter(BOB_GITHUB, each)).get(`${LIBRARY}/${made.id}/md`));
    const ids = new Set(places.map(({ made }) => made.id));
    const read = () =>
      callsOf(callName('threatlint_report_state')).filter(({ body }) => ids.has(body.p_id)).length;
    await until(() => callsOf('storage:sign').length, 'the first');
    await quiet(100);
    assert.equal(read(), 1);
    held.release();
    const statuses = (await Promise.all(opening)).map(({ status }) => status);
    assert.deepEqual([statuses, read()], [[200, 200], 2]);
  });

  it('Scenario: Given two people whose workers do not answer, when they ask for reports that nobody has, then another report opens at once, and they are told in the end', async t => {
    const { project, acme: org, beta, enter, withWorker } = await acme(t);
    const made = report();
    project.publish(ALICE_GITHUB, beta, made, files());
    project.member(org, CAROL_GITHUB, 'analyst');
    const alice = await enter(ALICE_GITHUB, beta);
    const waiting = [];
    const asking = [];
    for (const person of [BOB_GITHUB, CAROL_GITHUB]) {
      const browser = await enter(person, org);
      const worker = await withWorker(browser);
      worker.override('GET /internal/library/manifest', (_req, res) => waiting.push(res));
      asking.push(browser.get(`${LIBRARY}/${reportId()}`));
    }
    await until(() => waiting.length === 2, 'both workers');
    assert.equal((await alice.get(`${LIBRARY}/${made.id}`)).status, 200);
    assert.ok(waiting.every(res => !res.writableEnded));
    for (const res of waiting) res.writeHead(500).end();
    const statuses = (await Promise.all(asking)).map(({ status }) => status);
    assert.deepEqual(statuses, [404, 404]);
  });

  it('Scenario: Given a report of Bob, when Alice deletes it in the web app, then its files are cleaned up too', async t => {
    const { project, acme: org, enter, callsOf } = await acme(t);
    const made = report();
    project.publish(BOB_GITHUB, org, made, files());
    assert.equal((await remove(await enter(ALICE_GITHUB), made, org)).status, 200);
    const tickets = () => callsOf(callName('threatlint_report_file_ticket'));
    await until(() => tickets().length, 'the clean-up');
    assert.equal(tickets()[0].body.p_action, 'remove');
  });

  it('Scenario: Given a delete that names another organization, none, or nothing, when Acme is open, then nothing is deleted and the page is told to load again', async t => {
    const { project, acme: org, beta, enter } = await acme(t);
    const made = report();
    project.publish(ALICE_GITHUB, org, made, files());
    const alice = await enter(ALICE_GITHUB);
    const unnamed = await alice.get(`${LIBRARY}/${made.id}`, { method: 'DELETE' });
    for (const { status, body } of [
      await remove(alice, made, beta),
      await remove(alice, made, null),
      unnamed,
    ])
      assert.deepEqual(
        [status, body.code, body.error],
        [
          ...[409, 'organization_changed'],
          'The open organization has changed. Nothing was deleted. Load the page again.',
        ],
      );
    assert.equal(project.report(org, made.id).version, made.version);
  });

  it('Scenario: Given nobody’s organization open, when a worker has a report, then it is in the person’s own library of the gateway, and the project hears nothing of it', async t => {
    const { project, enter, withWorker } = await acme(t);
    const bob = await enter(BOB_GITHUB, null);
    const worker = await withWorker(bob);
    const made = report({ title: 'Mine' });
    worker.publish(made, files());
    assert.deepEqual(await seen(bob), [['Mine', true]]);
    assert.equal(project.reports.size, 0);
    assert.deepEqual(await seen(await enter(BOB_GITHUB)), []);
    assert.equal((await remove(bob, made)).status, 200);
  });

  it('Scenario: Given a project without migration 0015, when members use the reports, then they go on in the gateway’s library, the log says so once, and with 0015 the reports go to the project and never back, but none that was deleted', async t => {
    const { project, stub, acme: org, enter, withWorker, advance, logs } = await acme(t);
    project.webReports = false;
    const [bob, carol] = [await enter(BOB_GITHUB), await enter(CAROL_GITHUB)];
    const worker = await withWorker(bob);
    const [made, deleted] = [report({ title: 'Checkout' }), report({ title: 'Deleted' })];
    for (const each of [made, deleted]) worker.publish(each, files());
    assert.equal((await seen(bob)).length, 2);
    assert.equal((await remove(await enter(ALICE_GITHUB), deleted, org)).status, 200);
    const inBoth = async () => {
      assert.deepEqual(await seen(bob), [['Checkout', true]]);
      assert.deepEqual(await seen(carol), [['Checkout', false]]);
    };
    await inBoth();
    assert.equal((await carol.get(`${LIBRARY}/${made.id}/md`)).status, 200);
    assert.equal(project.reports.size, 0);
    assert.equal(logs.filter(line => /migration 0015/.test(line)).length, 1);

    project.webReports = true;
    advance(5 * MINUTE);
    await inBoth();
    assert.equal(project.report(org, made.id).version, made.version);
    assert.equal(project.report(org, deleted.id), null);

    stub.failures[callName('threatlint_list_reports')] = () => ({ status: 503, body: {} });
    const { status, body } = await bob.get(LIBRARY);
    assert.deepEqual([status, body.reports], [503, undefined]);
  });
});
