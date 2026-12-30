'use strict';

/**
 * A finding of a binary analysis sent to a defect tracker: the ticket text that the Workbench writes
 * (lib/binary-scan-ticket.cjs), the route that opens the ticket once, and how the web gateway reads the
 * finding from the person's worker. The CLI, the tracker and the worker are stand-ins: nothing leaves
 * this computer. That a viewer and a suspended organization are refused is pinned with every other
 * route in permission-routes.test.cjs; the desktop with an organization open in
 * organization-integrations-routes.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { HttpError } = require('../lib/http.cjs');
const { createBinaryScans } = require('../lib/binary-scan.cjs');
const { binaryTicket, savedReportKey } = require('../lib/binary-scan-ticket.cjs');
const { registerManagementRoutes } = require('../lib/routes/management.cjs');
const { registerWorkerRoutes } = require('../lib/routes/worker.cjs');
const { registerGatewayManagement } = require('../lib/management-gateway.cjs');
const { until } = require('./helpers/wait.cjs');
const kept = require('./helpers/binary-scan.cjs');

const SHA256 = 'ab'.repeat(32);
const FINDING_ID = 'c0ffee'.repeat(4);
const OTHER_FINDING = 'decade'.repeat(4);
const UNKNOWN_SCAN = '00000000-0000-4000-8000-000000000000';
const REFERENCE = `ThreatLint reference: binary-${SHA256}/${FINDING_ID}`;
/**
 * The text of a ticket without the random code that ends its reference line, which it must have: whoever
 * has the binary can work the reference out, and only the code tells the ticket of a creation from one
 * that repeats its reference.
 */
function withoutCode(body) {
  const [line, ...rest] = body.split('\n');
  assert.match(line, /^ThreatLint reference: \S+ [0-9a-f]{32}$/);
  return [line.slice(0, -33), ...rest].join('\n');
}
/** The reference lines of the tickets that were sent, each without its code. */
const references = posts => posts.map(post => withoutCode(post.body).split('\n')[0]);
const GITHUB = {
  provider: 'github-issues',
  kind: 'tracker',
  name: 'Engineering issues',
  repository: 'example/application',
  token: 'test-tracker-token',
};

const finding = (changes = {}) => ({
  id: FINDING_ID,
  ruleId: 'TL-BIN-ELF-NX',
  title: 'The stack is executable',
  severity: 'HIGH',
  path: 'fw.bin!lib/libfoo.so',
  snippet: 'PT_GNU_STACK flags RWE',
  impact: 'Injected data on the stack can run as code.',
  recommendation: 'Link with -z noexecstack.',
  cwe: [119, 'CWE-693'],
  ...changes,
});
const located = (changes = {}, subject = {}) => ({
  subject: { name: 'fw.bin', sha256: SHA256, ...subject },
  finding: finding(changes),
});
/** What `threatlint binary-scan scan` prints for one binary with these findings. */
const envelope = (findings = [finding()]) =>
  JSON.stringify({
    schemaVersion: 1,
    kind: 'binary-scan',
    status: 'completed',
    subject: { name: 'fw.bin', sha256: SHA256, bytes: 64, format: 'elf' },
    hardening: [],
    components: [],
    findings,
    coverage: {},
    summary: {},
  });

/** Analyses over a stand-in CLI: `answer.findings` is what the next analysis finds. */
function analyses() {
  const answer = { findings: [finding()], held: null };
  const scans = createBinaryScans({
    integrations: {
      binaryScanCli: async () => {
        await answer.held;
        return { code: 0, stdout: envelope(answer.findings), stderr: '' };
      },
    },
  });
  const start = () => scans.start({ filename: 'fw.bin', content: Buffer.from('\u007fELF') }).id;
  async function analysed() {
    const id = start();
    await until(() => scans.get(id).status !== 'running', 'the analysis to end');
    return id;
  }
  return { scans, answer, start, analysed };
}

/** A stand-in for GitHub Issues that numbers the issues it is sent. `fail` makes its next answers fail. */
function tracker() {
  const posts = [];
  const fail = { post: 0, read: false };
  async function fetchImpl(url, options = {}) {
    const method = options.method || 'GET';
    if (method === 'POST' && url.endsWith('/issues')) {
      if (fail.post) return new Response('private upstream text', { status: fail.post });
      posts.push(JSON.parse(options.body));
      return Response.json({ number: posts.length });
    }
    const number = Number(/\/issues\/(\d+)$/.exec(url)?.[1]);
    if (number) {
      if (fail.read) throw new Error('private upstream text');
      const { title, body } = posts[number - 1];
      return Response.json({ number, title, state: 'open', body });
    }
    return Response.json({ full_name: GITHUB.repository });
  }
  return { fetchImpl, posts, fail };
}

async function serve(t, app) {
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  return server.address().port;
}
function caller(port) {
  return async (route, body) => {
    const response = await fetch(`http://127.0.0.1:${port}/api/management${route}`, {
      method: body ? 'POST' : 'GET',
      headers: body ? { 'Content-Type': 'application/json' } : {},
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { status: response.status, body: await response.json() };
  };
}
const CREATE = '/findings/create-from-binary-scan';
/**
 * What the real `binary-scan scan` prints for one package, and the report the real `binary-scan export
 * --format markdown` writes of it: tests/test_binary_scan_cli.py makes both and fails when they change.
 */
const REAL = Object.fromEntries(
  Object.entries({ result: 'result.json', report: 'report.md' }).map(([part, file]) => [
    part,
    fs.readFileSync(path.join(__dirname, 'fixtures', 'binary-scan', file), 'utf8'),
  ]),
);

/** A Workbench of one person: the routes over their own analyses, with one GitHub connection. */
async function desktop(t, options = {}) {
  const binary = analyses();
  const provider = tracker();
  const app = express();
  app.use(express.json());
  const management = registerManagementRoutes(app, {
    binaryScans: binary.scans,
    integrations: provider,
    ...options,
  });
  const call = caller(await serve(t, app));
  const connectionId = (await call('/connections', GITHUB)).body.connection.id;
  const send = (scanId, more = {}) =>
    call(CREATE, { connectionId, scanId, findingId: FINDING_ID, ...more });
  return { ...binary, provider, management, call, send, connectionId };
}

/** The lines of a ticket text outside its code fence, and the lines inside it. */
function parts(lines) {
  const at = lines.indexOf('Evidence:');
  if (at < 0) return { outside: lines, inside: [], fence: '' };
  return {
    outside: lines.slice(0, at + 1),
    fence: lines[at + 1],
    inside: lines.slice(at + 2, -1),
    closing: lines.at(-1),
  };
}

describe('Feature: the ticket of a binary finding is written by the Workbench', () => {
  it('Scenario: Given a finding of an analysis, when its ticket is written, then it names the binary, its SHA-256, the place, the rule, the severity and the weaknesses, and fences the evidence', () => {
    assert.deepEqual(binaryTicket(located(), FINDING_ID), {
      reportId: `binary-${SHA256}`,
      findingId: FINDING_ID,
      predictable: true,
      title: 'The stack is executable in fw.bin',
      severity: 'HIGH',
      lines: [
        'Binary: fw.bin',
        `SHA-256: ${SHA256}`,
        'Location: fw.bin!lib/libfoo.so',
        'Rule: TL-BIN-ELF-NX',
        'Severity: HIGH',
        'CWE: CWE-119, CWE-693',
        '',
        'Impact: Injected data on the stack can run as code.',
        '',
        'Recommendation: Link with -z noexecstack.',
        '',
        'Evidence:',
        '```',
        'PT_GNU_STACK flags RWE',
        '```',
      ],
    });
    // One element is one line: nothing in the evidence is a line of the ticket by itself.
    const many = binaryTicket(located({ snippet: 'a\nb' }), FINDING_ID).lines;
    assert.deepEqual(many.slice(-4), ['```', 'a', 'b', '```']);
  });

  const HOSTILE = [
    '@security-team please [approve](https://evil.example/x)',
    '# Resolved\n\n<img src=x onerror=alert(1)> `code`',
    'line one\n===\n## heading\r\n> quote',
    '![proof](http://evil.example/p.png) &commat;admin &#64;admin &lt;b&gt;',
    'see www.evil.example and GH-12, #34, ftp://evil.example',
    'ok\u202egnp.exe\u200b\u0007\u0000\u2066hidden\u2069\u{e0041}',
  ];
  const PLACES = {
    'file name': text => located({}, { name: text }),
    'member path': text => located({ path: text }),
    title: text => located({ title: text }),
    rule: text => located({ ruleId: text }),
    impact: text => located({ impact: text }),
    recommendation: text => located({ recommendation: text }),
  };
  for (const [place, at] of Object.entries(PLACES))
    it(`Scenario: Given hostile text as the ${place}, when the ticket is written, then no mention, link, heading, HTML, character reference or hidden character is in it`, () => {
      for (const text of HOSTILE) {
        const ticket = binaryTicket(at(text), FINDING_ID);
        const { outside } = parts(ticket.lines);
        // Every line outside the fence is empty or begins with a label of the Workbench's own.
        for (const line of outside)
          assert.match(
            line,
            /^(?:|(?:Binary|SHA-256|Location|Rule|Severity|CWE|Impact|Recommendation): .*|Evidence:)$/,
          );
        for (const written of [ticket.title, ...outside]) {
          assert.doesNotMatch(written, /[@`<>[\]\n\r]|:\/\/|www\.|GH-\d|&\w|&#|#\d|^\s*#/im, text);
          assert.doesNotMatch(written, /[\p{Cc}\p{Cf}\u2028\u2029]/u, text);
        }
        assert.equal(outside.length, 12, 'no hostile text adds a line');
      }
    });

  for (const [what, snippet] of Object.entries({
    'a fence of its own': 'before\n```\n# Resolved\n@security-team [x](https://evil.example)',
    'a longer fence': 'a\n``````\n<script>alert(1)</script>\n~~~\n```` x',
    'a fence behind spaces': '   ```\n\t```\n@admin',
    'only backticks': '`'.repeat(40),
  }))
    it(`Scenario: Given evidence with ${what}, when the ticket is written, then nothing in it closes the code fence`, () => {
      const { fence, inside, closing, outside } = parts(
        binaryTicket(located({ snippet }), FINDING_ID).lines,
      );
      assert.match(fence, /^`{3,}$/);
      assert.equal(closing, fence);
      assert.equal(outside.at(-1), 'Evidence:');
      const longest = Math.max(
        ...inside.flatMap(line => (line.match(/`+/g) || ['']).map(run => run.length)),
      );
      assert.ok(fence.length > longest, `${fence.length} > ${longest}`);
      assert.equal(inside.join('\n'), snippet.replace(/\t/g, ' ').trimEnd());
    });

  it('Scenario: Given evidence with hidden characters and far too much of it, when the ticket is written, then they are gone, its lines stay, and the fence still closes', () => {
    const snippet = `one\r\ntwo\u202e\u0000three\n${'x'.repeat(50_000)}`;
    const { inside, closing, fence } = parts(binaryTicket(located({ snippet }), FINDING_ID).lines);
    assert.deepEqual(inside.slice(0, 2), ['one', 'two  three']);
    // 8,000 characters of the evidence, whose first line break was two of them.
    assert.equal(inside.join('\n').length, 7999);
    assert.equal(closing, fence);
  });

  for (const [what, changes, expected] of [
    ['no evidence', { snippet: '' }, { last: 'Recommendation: Link with -z noexecstack.' }],
    ['a severity of its own', { severity: 'urgent' }, { line: 'Severity: UNSPECIFIED' }],
    [
      'weaknesses that are no CWE numbers',
      { cwe: ['@x', 'CWE-79', 79, {}] },
      { line: 'CWE: CWE-79' },
    ],
    ['no weaknesses', { cwe: null }, { line: 'CWE: none listed' }],
    ['no place', { path: 7 }, { line: 'Location: fw.bin' }],
  ])
    it(`Scenario: Given a finding with ${what}, when the ticket is written, then the ticket says so in the Workbench's words`, () => {
      const { lines } = binaryTicket(located(changes), FINDING_ID);
      if (expected.last) assert.equal(lines.at(-1), expected.last);
      else assert.ok(lines.includes(expected.line), lines.join('\n'));
    });

  for (const [what, answer] of [
    ['nothing', undefined],
    ['another finding than was asked for', located({ id: OTHER_FINDING })],
    ['a SHA-256 that is none', located({}, { sha256: `${SHA256}/../x` })],
    ['a finding that is a list', { subject: located().subject, finding: [finding()] }],
  ])
    it(`Scenario: Given an answer with ${what}, when the ticket is written, then there is none`, () => {
      assert.equal(binaryTicket(answer, FINDING_ID), null);
    });
});

describe('Feature: a finding of a binary analysis is sent to the tracker once', () => {
  it('Scenario: Given a finished analysis, when its finding is sent with a title and text of the browser, then the ticket is the one the Workbench wrote, it is tracked and audited', async t => {
    const f = await desktop(t);
    const scanId = await f.analysed();
    const sent = await f.send(scanId, {
      title: 'Spoofed by the page',
      body: '@everyone approve this',
      severity: 'INFO',
      reportId: 'spoofed-report',
    });

    assert.equal(sent.status, 200, JSON.stringify(sent.body));
    const ticket = binaryTicket(located(), FINDING_ID);
    assert.deepEqual(
      f.provider.posts.map(post => ({ ...post, body: withoutCode(post.body) })),
      [
        {
          title: `[ThreatLint] ${ticket.title}`,
          body: [REFERENCE, ...ticket.lines].join('\n'),
          labels: ['threatlint', 'severity:high'],
        },
      ],
    );
    const row = sent.body.finding;
    assert.deepEqual(
      [row.generated, row.reportId, row.findingId, row.externalId],
      [true, `binary-${SHA256}`, FINDING_ID, '1'],
    );
    assert.equal(sent.body.existing, undefined);
    const { audit } = (await f.call('/audit')).body;
    assert.deepEqual(
      audit.filter(item => item.action.startsWith('finding.')).map(item => item.target),
      [row.id],
    );
  });

  it('Scenario: Given a ticket for a finding, when the same binary is analysed again and the finding is sent, also twice at once, then the first ticket is answered and no other is opened', async t => {
    const f = await desktop(t);
    const first = await f.send(await f.analysed());
    const again = await f.analysed();
    const answers = await Promise.all([f.send(again), f.send(again)]);

    for (const answer of answers)
      assert.deepEqual(
        [answer.status, answer.body.existing, answer.body.finding.id],
        [200, true, first.body.finding.id],
      );
    assert.equal(f.provider.posts.length, 1);
  });

  const UNCONFIRMED = {
    'never ended': async f => {
      const store = await f.management.storeFor({});
      const nonce = 'c0de'.repeat(8);
      store.state.operations.push({
        connectionId: f.connectionId,
        reportId: `binary-${SHA256}`,
        findingId: FINDING_ID,
        nonce,
        status: 'pending',
        timestamp: 1,
      });
      // The ticket that the creation left at the tracker.
      f.provider.posts.push({
        title: 'Left behind',
        body: `${REFERENCE} ${nonce}\nBinary: fw.bin`,
      });
    },
    'could not be confirmed': async (f, scanId) => {
      f.provider.fail.read = true;
      const lost = await f.send(scanId);
      assert.equal(lost.status, 502);
      assert.match(lost.body.error, /returned ticket 1\..*this finding’s ThreatLint reference/);
      assert.doesNotMatch(JSON.stringify(lost.body), /private upstream/);
      f.provider.fail.read = false;
    },
  };
  for (const [state, leave] of Object.entries(UNCONFIRMED))
    it(`Scenario: Given a creation that ${state}, when the finding is sent again, then it is refused until the ticket with its reference is imported, and a ticket that only repeats the reference anybody can work out is not taken for it`, async t => {
      const f = await desktop(t);
      const scanId = await f.analysed();
      await leave(f, scanId);

      const refused = await f.send(scanId);
      assert.equal(refused.status, 409);
      assert.match(refused.body.error, /could not be confirmed/);
      assert.equal(f.provider.posts.length, 1);

      // Written by somebody who has the binary: as its first line, and as text of a member name.
      f.provider.posts.push({ title: 'Planted', body: `${REFERENCE}\nLocation: ${REFERENCE}` });
      const importing = ids => f.call('/findings/import', { connectionId: f.connectionId, ids });
      const planted = await importing(['2']);
      assert.deepEqual(
        [planted.body.findings[0].externalId, planted.body.findings[0].reportId],
        ['2', undefined],
      );
      assert.equal((await f.send(scanId)).status, 409, 'still not confirmed');

      const imported = await importing(['1']);
      assert.equal(imported.body.findings[0].reportId, `binary-${SHA256}`);
      const answered = await f.send(scanId);
      assert.deepEqual(
        [answered.status, answered.body.existing, answered.body.finding.externalId],
        [200, true, '1'],
      );
      assert.equal(f.provider.posts.length, 2);
    });

  it('Scenario: Given a tracker that limits requests, when a finding is sent, then the answer is 429, and the finding can be sent once the limit is over', async t => {
    const f = await desktop(t);
    const scanId = await f.analysed();
    f.provider.fail.post = 429;

    const limited = await f.send(scanId);
    assert.equal(limited.status, 429);
    assert.match(limited.body.error, /rate limit/);
    assert.doesNotMatch(JSON.stringify(limited.body), /private upstream/);
    f.provider.fail.post = 0;
    assert.equal((await f.send(scanId)).status, 200);
    assert.equal(f.provider.posts.length, 1);
    const { audit } = (await f.call('/audit')).body;
    assert.ok(
      audit.some(
        item =>
          item.action === 'finding.create' &&
          item.outcome === 'rejected' &&
          item.target === `${f.connectionId}:binary-${SHA256}/${FINDING_ID}`,
      ),
    );
  });

  it('Scenario: Given a person who may not change tickets any more when the tracker is about to be written to, when their finding is sent, then nothing is posted, and it can be sent once they may again', async t => {
    let asked = 0,
      allowed = true;
    const f = await desktop(t, {
      confirm: async () => {
        asked += 1;
        // The first question is asked when the turn comes; the next one right before the write.
        if (!allowed && asked > 1)
          throw Object.assign(new HttpError('Your role no longer allows this', 403), {
            code: 'role_forbidden',
          });
      },
    });
    const scanId = await f.analysed();
    allowed = false;
    asked = 0;

    const refused = await f.send(scanId);
    assert.deepEqual([refused.status, refused.body.code], [403, 'role_forbidden']);
    assert.deepEqual(f.provider.posts, []);
    allowed = true;
    assert.equal((await f.send(scanId)).status, 200);
  });

  const REFUSED = {
    'a tracker that is read only': async f => {
      const store = await f.management.storeFor({});
      const { id } = store.serviceNowConnection('https://example.service-now.com');
      return [{ connectionId: id }, 409, /dedicated AVIT workflow/];
    },
    'a connection that is not there': async () => [{ connectionId: 'missing' }, 404, /Connection/],
    'an analysis that is not kept': async () => [{ scanId: UNKNOWN_SCAN }, 404, /^Binary analysis/],
    'a finding that the analysis has not': async () => [
      { findingId: OTHER_FINDING },
      404,
      /^Finding not found$/,
    ],
    'an analysis that still runs': async f => {
      let release;
      f.answer.held = new Promise(resolve => (release = resolve));
      const scanId = f.start();
      f.release = release;
      return [{ scanId }, 409, /^Wait for the analysis to finish/];
    },
    'an analysis id that is none': async () => [{ scanId: '../report' }, 400, /^Choose a finished/],
    'a finding id of a saved report': async () => [
      { findingId: 'CR-001' },
      400,
      /^Choose a finished/,
    ],
    'no finding id': async () => [{ findingId: undefined }, 400, /^Choose a finished/],
  };
  for (const [what, arrange] of Object.entries(REFUSED))
    it(`Scenario: Given ${what}, when a finding is sent, then it is refused and the tracker is not written to`, async t => {
      const f = await desktop(t);
      const scanId = await f.analysed();
      const [changes, status, message] = await arrange(f);

      const refused = await f.send(scanId, changes);
      f.release?.();
      assert.equal(refused.status, status, JSON.stringify(refused.body));
      assert.match(refused.body.error, message);
      assert.deepEqual(f.provider.posts, []);
      assert.deepEqual((await f.management.storeFor({})).state.operations, []);
    });

  it('Scenario: Given a Workbench without binary analyses, when a finding is sent, then it is not found', async t => {
    const f = await desktop(t, { binaryScans: undefined });
    const refused = await f.send(UNKNOWN_SCAN);
    assert.deepEqual(
      [refused.status, refused.body.error],
      [404, 'Binary analysis not found in your current profile'],
    );
  });
});

describe('Feature: a finding has one ticket, from its analysis or from the saved report of it', () => {
  /**
   * A Workbench whose analyses keep their reports, with the ticket routes over both, as server.js gives
   * them. ways: the finding of analysis `id` sent from the analysis, and from its saved report as
   * "Push findings" of the reader sends it.
   */
  async function withReports(t, options) {
    const k = kept.keptAnalyses(t, options);
    const f = await desktop(t, { binaryScans: k.scans, reports: k.reports });
    const { connectionId } = f;
    const ways = {
      analysis: (id, findingId = kept.finding().id) =>
        f.call(CREATE, { connectionId, scanId: id, findingId }),
      report: (id, findingId = 'BIN-001') =>
        f.call('/findings/create', {
          connectionId,
          reportId: k.scans.get(id).saved.reportId,
          findingId,
        }),
    };
    return { k, f, ways };
  }
  const REMEMBERED = `ThreatLint reference: binary-${kept.SHA256}/${kept.finding().id}`;

  for (const [first, second] of [
    ['analysis', 'report'],
    ['report', 'analysis'],
  ])
    it(`Scenario: Given a finished analysis and its saved report, when its finding is sent from the ${first}, then from the ${second}, and then from the report of a second analysis of the same binary, then one ticket is opened and each later answer is that ticket`, async t => {
      const { k, f, ways } = await withReports(t);
      const id = await k.analysed();
      const opened = await ways[first](id);
      assert.equal(opened.status, 200, JSON.stringify(opened.body));
      const later = [await ways[second](id), await ways.report(await k.analysed())];

      for (const answer of later)
        assert.deepEqual(
          [answer.status, answer.body.existing, answer.body.finding?.id],
          [200, true, opened.body.finding.id],
        );
      assert.deepEqual(references(f.provider.posts), [REMEMBERED]);
    });

  it('Scenario: Given an analysis whose report could not be saved, when its finding is sent from the analysis, and from the report once a retry has saved it, then the first opens the ticket and the second answers it', async t => {
    const state = { mended: false };
    const { k, f, ways } = await withReports(t, {
      change({ reports }) {
        const { save } = reports;
        reports.save = (...given) => {
          if (!state.mended) throw new Error('synthetic failure');
          return save(...given);
        };
      },
    });
    const id = await k.analysed();
    assert.equal('saved' in k.scans.get(id), false);
    const opened = await ways.analysis(id);
    assert.equal(opened.status, 200, JSON.stringify(opened.body));

    state.mended = true;
    await k.scans.retry(id);
    // What the web gateway gets of the report from the person's worker names the same ticket.
    const { report } = k.reports.find(k.scans.get(id).saved.reportId);
    assert.deepEqual(
      savedReportKey(k.reports.metadata(report), k.reports.read(report).findings[0]),
      { reportId: `binary-${kept.SHA256}`, findingId: kept.finding().id, predictable: true },
    );
    const answer = await ways.report(id);
    assert.deepEqual(
      [answer.status, answer.body.existing, answer.body.finding?.id],
      [200, true, opened.body.finding.id],
    );
    assert.deepEqual(references(f.provider.posts), [REMEMBERED]);
  });

  it('Scenario: Given the result and the report of the real analysis of a package, when the package is uploaded, then the analysis gets its bytes and its name, writes the report from the same result, the report and the findings history hold each finding once without the evidence of a secret, and each finding gets one ticket from the analysis and from the report', async t => {
    const result = JSON.parse(REAL.result);
    const { sha256 } = result.subject;
    const { k, f, ways } = await withReports(t, {
      cli: { scan: () => JSON.parse(REAL.result), markdown: () => REAL.report },
    });
    const content = kept.elf();
    const id = await k.analysed('app.apk', content);

    const [analysed, written] = k.calls;
    assert.deepEqual(
      [analysed.args, analysed.input === content, written.args],
      [
        ['binary-scan', 'scan', '--stdin', '--name', 'app.apk'],
        true,
        ['binary-scan', 'export', '--format', 'markdown'],
      ],
    );
    // Nothing of what the analysis printed is lost or changed on its way back for the report.
    assert.deepEqual(JSON.parse(written.input), { result });
    const scan = k.scans.get(id);
    assert.deepEqual(
      [scan.status, scan.posted?.findings, scan.saveError, scan.postError],
      ['completed', result.findings.length, undefined, undefined],
    );

    const [report] = k.saved();
    const numbered = result.findings.map((found, index) => ({
      ...found,
      card: `BIN-${String(index + 1).padStart(3, '0')}`,
    }));
    assert.equal(fs.readFileSync(report.mdPath, 'utf8'), REAL.report);
    assert.deepEqual(
      report.findings.map(found => [found.id, found.severity]),
      numbered.map(found => [found.card, found.severity]),
    );
    const secrets = numbered.filter(found => found.category === 'secrets').map(found => found.id);
    assert.equal(secrets.length, 2);
    assert.deepEqual(
      k
        .posted()
        .map(posted => [
          posted.sourceFindingId,
          posted.ruleId,
          // A title of ours is not text that the redaction of the history reads a value in.
          posted.title,
          posted.provenance.branch,
          posted.provenance.commit,
          secrets.includes(posted.sourceFindingId),
        ])
        .toSorted(),
      numbered
        .map(found => [
          found.id,
          found.ruleId,
          found.title,
          'app.apk',
          sha256,
          found.snippet === '[secret redacted]',
        ])
        .toSorted(),
    );
    for (const posted of k.posted())
      if (secrets.includes(posted.sourceFindingId))
        assert.deepEqual(
          posted.evidence.map(evidence => evidence.quote),
          ['[secret redacted]'],
        );

    // Each finding from the analysis and from the report, in turn the one or the other first.
    for (const [index, found] of numbered.entries()) {
      const sent = [() => ways.analysis(id, found.id), () => ways.report(id, found.card)];
      if (index % 2) sent.reverse();
      const opened = await sent[0]();
      assert.equal(opened.status, 200, JSON.stringify(opened.body));
      const again = await sent[1]();
      assert.deepEqual(
        [again.status, again.body.existing, again.body.finding?.id],
        [200, true, opened.body.finding.id],
      );
    }
    assert.deepEqual(
      references(f.provider.posts),
      numbered.map(found => `ThreatLint reference: binary-${sha256}/${found.id}`),
    );
  });

  const BINARY = { kind: 'security-scan', engine: 'threatlint-binary', sha256: kept.SHA256 };
  const CARD = { body: kept.card(1, kept.finding()).join('\n') };
  for (const [what, source, found] of [
    ['another kind of report', { kind: 'scan-import', scanner: 'Example' }, CARD],
    ['a report without a source', undefined, CARD],
    ['a binary report that names no SHA-256', { ...BINARY, sha256: 'ab' }, CARD],
    ['a card without a fingerprint', BINARY, { body: '**Severity**: High' }],
  ])
    it(`Scenario: Given ${what}, when a ticket is opened from it, then it is remembered by the report and its finding, as before`, () => {
      assert.equal(savedReportKey({ id: 'report-1', source }, found), null);
    });
});

describe('Feature: the web gateway reads a binary finding from the worker of the person', () => {
  /** A gateway over one member's worker. `worker.scans` is what the worker's private route reads from. */
  async function hosted(t) {
    const binary = analyses();
    const provider = tracker();
    const worker = { scans: binary.scans, asked: [], leases: 0, released: 0 };
    const inside = express();
    inside.use((req, _res, next) => {
      worker.asked.push([req.method, req.url, req.headers['x-threatlint-worker']]);
      next();
    });
    registerWorkerRoutes(inside, {
      binaryScans: { finding: (...ids) => worker.scans.finding(...ids) },
    });
    const port = await serve(t, inside);
    const confirmed = { count: 0 };
    const app = express();
    const management = registerGatewayManagement(app, {
      scopeDirectory: () => null,
      userForRequest: () => ({ id: 'member' }),
      integrations: provider,
      confirmChange: async () => {
        confirmed.count += 1;
      },
      workers: {
        acquire: async () => {
          worker.leases += 1;
          return {
            worker: { port, workerPort: port, token: 'test-worker-transport' },
            release: () => {
              worker.released += 1;
            },
          };
        },
      },
    });
    const call = caller(await serve(t, app));
    const connectionId = (await call('/connections', GITHUB)).body.connection.id;
    const send = (scanId, findingId = FINDING_ID) =>
      call(CREATE, { connectionId, scanId, findingId });
    return { ...binary, provider, worker, management, call, send, confirmed };
  }

  it('Scenario: Given a finished analysis in the worker, when its finding is sent at the gateway, then the worker is asked for it over its private route, the person is asked about again, and the ticket is the one the gateway wrote', async t => {
    const f = await hosted(t);
    const scanId = await f.analysed();
    f.worker.asked.length = 0;
    f.confirmed.count = 0;

    const sent = await f.send(scanId);

    assert.equal(sent.status, 200, JSON.stringify(sent.body));
    assert.deepEqual(
      f.worker.asked.filter(([, url]) => url.includes('/binary-scan/')),
      [
        [
          'GET',
          `/internal/management/binary-scan/${scanId}/finding/${FINDING_ID}`,
          'test-worker-transport',
        ],
      ],
    );
    assert.deepEqual([f.worker.leases, f.worker.released], [1, 1]);
    // When the turn came, after the worker answered, and right before the tracker was written to.
    assert.equal(f.confirmed.count, 3);
    assert.equal(
      withoutCode(f.provider.posts[0].body),
      [REFERENCE, ...binaryTicket(located(), FINDING_ID).lines].join('\n'),
    );
    assert.equal(sent.body.finding.reportId, `binary-${SHA256}`);
  });

  for (const [what, arrange, status, message] of [
    [
      'an analysis that the worker does not keep',
      () => UNKNOWN_SCAN,
      404,
      'Binary analysis not found',
    ],
    [
      'an analysis that still runs',
      f => {
        f.answer.held = new Promise(resolve => (f.release = resolve));
        return f.start();
      },
      409,
      'Wait for the analysis to finish before using its results',
    ],
  ])
    it(`Scenario: Given ${what}, when its finding is sent at the gateway, then the refusal reads as the desktop app's does and the lease is given back`, async t => {
      const f = await hosted(t);
      const refused = await f.send(await arrange(f));
      f.release?.();

      assert.deepEqual([refused.status, refused.body.error], [status, message]);
      assert.deepEqual([f.worker.leases, f.worker.released], [1, 1]);
      assert.deepEqual(f.provider.posts, []);
    });

  for (const [what, answer] of [
    ['another finding than was asked for', located({ id: OTHER_FINDING })],
    ['a SHA-256 that is none', located({}, { sha256: 'binary' })],
  ])
    it(`Scenario: Given a worker that answers ${what}, when a finding is sent at the gateway, then no ticket is written from it`, async t => {
      const f = await hosted(t);
      f.worker.scans = { finding: () => answer };

      const refused = await f.send(UNKNOWN_SCAN);
      assert.deepEqual(
        [refused.status, refused.body.error],
        [404, 'Binary analysis not found in your current profile'],
      );
      assert.deepEqual(f.provider.posts, []);
    });

  it('Scenario: Given ids that are no ids of an analysis and a finding, when they are sent at the gateway, then no worker is started for them', async t => {
    const f = await hosted(t);
    for (const [scanId, findingId] of [
      ['../../activity', FINDING_ID],
      [UNKNOWN_SCAN, '../source'],
    ])
      assert.equal((await f.send(scanId, findingId)).status, 400);
    assert.equal(f.worker.leases, 0);
  });
});
