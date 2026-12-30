'use strict';

/**
 * Feature: the report files service of a project (deploy/supabase/functions/threatlint-report-files-web)
 * turns a ticket into the addresses of a report's files, or removes left-over ones, and tells nobody more
 * than that. Who gets a ticket, and what the service answers when all goes well, are cases of
 * helpers/organizations-conformance.cjs; here is what goes wrong between the service, the database and
 * Storage. It runs in Node; nothing leaves the machine.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { reportFilesService, asking } = require('./helpers/report-files-service.cjs');
const { PROJECT_URL } = require('./helpers/supabase-auth-stub.cjs');
const { SECRET_KEY } = require('./helpers/supabase-orgs-github-fake.cjs');

const TICKET = 'b7'.repeat(32);
const NAME = 'org/r-1/0123456789abcdef01234567/report.md';
const RPC = '/rest/v1/rpc/threatlint_svc_report_files';
const SIGNED = `/object/upload/sign/threatlint-reports/${NAME}?token=t0ken`;
const TICKET_REFUSED = Object.freeze({
  status: 403,
  body: { code: '42501', message: 'forbidden: this ticket is not valid; ask for a new one' },
});
const UPLOAD = Object.freeze({ action: 'upload', files: { md: NAME } });
const DOWNLOAD = Object.freeze({ action: 'download', files: { md: NAME } });

/**
 * The service over a database that answers `used` and a Storage that answers what storage(url, init)
 * returns: { ask, asked: the requests it made, logged }.
 */
async function service(t, { used = UPLOAD, storage = () => Response.json({}), options } = {}) {
  const [asked, logged] = [[], []];
  t.mock.method(console, 'error', (...parts) => logged.push(parts.join(' ')));
  const handle = await reportFilesService(async (url, init) => {
    asked.push({ path: String(url).slice(PROJECT_URL.length), init });
    if (String(url) === `${PROJECT_URL}${RPC}`)
      return used instanceof Response ? used : Response.json(used);
    return storage(String(url), init);
  }, options);
  return { ask: asking(handle), asked, logged };
}

describe('Feature: the report files service', () => {
  it('Scenario: Given a body without the form of a ticket, a page’s request or another method, when it is asked, then it refuses before it asks the project', async t => {
    const { ask, asked } = await service(t);
    for (const ticket of [undefined, null, 5, '', 'b7', TICKET.toUpperCase(), `${TICKET}\n`])
      assert.deepEqual(await ask({ ticket }), TICKET_REFUSED);
    for (const [body, init] of [
      ['{', {}],
      [{ ticket: TICKET }, { headers: { Origin: 'https://example.com' } }],
      [null, { method: 'GET', body: undefined }],
    ])
      assert.ok((await ask(body, init)).status >= 400);
    assert.deepEqual(asked, []);
  });

  it('Scenario: Given a project whose key the service does not have, when it is asked, then it says so and the ticket is not used up', async t => {
    const { ask, asked } = await service(t, { options: { secretKeys: '' } });
    const { status, body } = await ask({ ticket: TICKET });
    assert.equal(status, 503);
    assert.match(body.message, /^not_configured: /);
    assert.deepEqual(asked, []);
  });

  it('Scenario: Given a ticket that the database refuses, when it is used, then its words are the answer and Storage is not asked', async t => {
    const { status, body } = TICKET_REFUSED;
    const { ask, asked } = await service(t, { used: Response.json(body, { status }) });
    assert.deepEqual(await ask({ ticket: TICKET }), TICKET_REFUSED);
    assert.deepEqual(
      asked.map(({ path }) => path),
      [RPC],
    );
  });

  for (const [what, used, storage] of [
    ['fails', UPLOAD, () => Response.json({ message: NAME }, { status: 500 })],
    ['does not answer', DOWNLOAD, () => Promise.reject(new TypeError(`fetch failed ${NAME}`))],
    ['answers no JSON', UPLOAD, () => new Response('<html>')],
    [
      'answers the address of another file',
      UPLOAD,
      () => Response.json({ url: SIGNED.replace('r-1', 'r-2') }),
    ],
    [
      'answers an address that leads to another file',
      DOWNLOAD,
      () =>
        Response.json([
          { path: NAME, signedURL: `/object/sign/threatlint-reports/${NAME}/../x?token=t` },
        ]),
    ],
    [
      'fails to remove',
      { action: 'remove', names: [NAME] },
      () => Response.json({}, { status: 503 }),
    ],
  ])
    it(`Scenario: Given a Storage that ${what}, when a ticket is used, then the service is unavailable, and neither its answer nor the log holds a file, a ticket or the key`, async t => {
      const { ask, logged } = await service(t, { used, storage });
      const { status, body } = await ask({ ticket: TICKET });
      assert.equal(status, 503, JSON.stringify(body));
      assert.match(body.message, /^unavailable: /);
      const said = JSON.stringify([body, logged]);
      for (const secret of [NAME, TICKET, SECRET_KEY]) assert.equal(said.includes(secret), false);
    });

  it('Scenario: Given tickets of each action, when they are used, then Storage is asked once for exactly the files of the database’s answer, with the key and never the ticket', async t => {
    const answers = {
      upload: () => Response.json({ url: SIGNED }),
      download: () => Response.json([{ path: NAME, signedURL: null, error: 'not found' }]),
      remove: () => Response.json([{ name: NAME }]),
    };
    const whole = `${PROJECT_URL}/storage/v1${SIGNED}`;
    for (const [used, method, path, sent, answer] of [
      [UPLOAD, 'POST', `upload/sign/threatlint-reports/${NAME}`, {}, { files: { md: whole } }],
      [
        ...[DOWNLOAD, 'POST', 'sign/threatlint-reports', { expiresIn: 60, paths: [NAME] }],
        { files: {} },
      ],
      [
        ...[{ action: 'remove', names: [NAME] }, 'DELETE', 'threatlint-reports'],
        ...[{ prefixes: [NAME] }, { removed: 1 }],
      ],
    ]) {
      const { ask, asked } = await service(t, { used, storage: answers[used.action] });
      assert.deepEqual(await ask({ ticket: TICKET }), { status: 200, body: answer });
      const [, { path: asks, init }, ...more] = asked;
      assert.deepEqual([asks, more], [`/storage/v1/object/${path}`, []]);
      assert.deepEqual([init.method, JSON.parse(init.body)], [method, sent]);
      const headers = new Headers(init.headers);
      assert.equal(headers.get('apikey'), SECRET_KEY);
      assert.equal(headers.get('x-upsert'), used === UPLOAD ? 'true' : null);
      assert.equal(JSON.stringify([asks, init]).includes(TICKET), false);
    }
    const { ask, asked } = await service(t, { used: { action: 'remove', names: [] } });
    assert.deepEqual((await ask({ ticket: TICKET })).body, { removed: 0 });
    assert.equal(asked.length, 1, 'nothing to remove');
  });
});
