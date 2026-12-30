'use strict';

/**
 * Feature: the Scan a binary page takes one binary, refuses a file it will not upload before anything
 * is sent, sends it as the body of one request without reading it, follows the analysis, says when
 * the binary was destroyed and where the report and the findings went, offers Retry when saving or
 * posting failed, shows a result as text only, offers the downloads through the profile's addresses,
 * and sends chosen findings to a defect tracker only after a confirm step, or recommends connecting
 * one.
 *
 * The real web/public/binary-scan.js runs against the fake DOM (helpers/dom.cjs) with a recording
 * fetch and timers the test fires; nothing reaches the network and no binary exists: a file is a
 * name and a size, and the page has nothing to read one with.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  createDocument,
  descendants,
  idsFromIndexHtml,
  loadPublicScript,
  loadWithKernel,
  plain,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { MAX_BINARY } = require('../lib/binary-scan.cjs');
const { PERMISSIONS } = require('../lib/permissions.cjs');
const { connectionsNotUsed } = require('../lib/routes/organization-integrations.cjs');

const IDS = idsFromIndexHtml();
const SCAN = '11111111-2222-4333-8444-555555555555';
const OTHER = '99999999-2222-4333-8444-555555555555';
const SCANS = '/api/binary-scans';
const ONE = `${SCANS}/${SCAN}`;
const CONNECTIONS = '/api/management/connections';
const CREATE = '/api/management/findings/create-from-binary-scan';
const RECOMMENDATION =
  'Connect your defect tracker. We strongly recommend it: findings from every scan then land in one place, with owners, status and history, and reporting takes one click instead of a file hand-off.';
const RETRY = `${ONE}/retry`;
const MEMORY =
  'Threatlint keeps the binary in memory only while it is analysed and never stores it. The report and the findings are saved automatically.';
// The upload route's sentence for a binary above its limit (lib/routes/binary-scan.cjs).
const TOO_LARGE = `The binary exceeds the ${MAX_BINARY / 1024 / 1024} MB limit`;
const FILED = 'Posted to Findings; the report is in the Report library.';
const NOT_SAVED = 'The report could not be saved. Try again.';
const NOT_POSTED = 'The findings could not be added to the findings history. Try again.';
const STOPPED = 'Stopped: you may not work in this organization any more.';
const SAVED = { saved: { reportId: 'report-1', at: 3, shared: false } };
/** What the Workbench says of a report it saved for an organization, named when it knows the name. */
const sharedWith = organization => ({
  saved: { reportId: 'report-1', at: 3, shared: true, ...(organization && { organization }) },
});
const POSTED = { posted: { findings: 5, at: 3 } };
const HOSTILE = '<img src=x onerror=alert(1)><script>alert(2)</script>';
const MEGABYTE = 1024 * 1024;

const id = letter => letter.repeat(24);
const finding = (letter, severity, extra = {}) => ({
  id: id(letter),
  title: `Finding ${letter}`,
  severity,
  category: 'binary',
  ruleId: `TL-BIN-${letter.toUpperCase()}`,
  path: 'app.bin',
  confidence: 'PATTERN_MATCH',
  snippet: 'evidence',
  impact: 'Impact.',
  recommendation: 'Recommendation.',
  cwe: ['CWE-119'],
  ...extra,
});
const FINDINGS = [
  finding('e', 'INFO'),
  finding('a', 'CRITICAL'),
  finding('d', 'LOW'),
  finding('c', 'MEDIUM'),
  finding('b', 'HIGH'),
];
const envelope = (extra = {}) => ({
  schemaVersion: 1,
  kind: 'binary-scan',
  status: 'completed',
  observedAt: '2026-12-29T10:00:00Z',
  subject: {
    name: 'app.bin',
    sha256: 'ab'.repeat(32),
    bytes: 2048,
    format: 'elf',
    architecture: 'x86_64',
    bits: 64,
    kind: 'executable',
  },
  hardening: [
    {
      id: 'TL-BIN-ELF-NX',
      check: 'Non-executable stack',
      state: 'fail',
      detail: 'RWE',
      path: 'app.bin',
    },
    {
      id: 'TL-BIN-ELF-PIE',
      check: 'Position independent',
      state: 'pass',
      detail: '',
      path: 'app.bin',
    },
  ],
  components: [{ name: 'zlib', version: '1.2.11', path: 'app.bin', evidence: 'deflate 1.2.11' }],
  findings: FINDINGS,
  coverage: {
    status: 'partial',
    members: { listed: 3, analysed: 2, skipped: 1 },
    limitations: ['One packed section could not be read.'],
  },
  summary: { CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 1, INFO: 1, UNKNOWN: 0 },
  ...extra,
});
const ended = (extra = {}) => ({
  id: SCAN,
  status: 'completed',
  startedAt: 1,
  endedAt: 2,
  subject: envelope().subject,
  summary: envelope().summary,
  upload: { destroyed: true, at: 2 },
  result: envelope(),
  ...extra,
});
const RUNNING = {
  id: SCAN,
  status: 'running',
  startedAt: 1,
  subject: { name: 'app.bin', bytes: 2048 },
};
const file = (name = 'app.bin', size = 2048) => ({ name, size });

const tracker = (connectionId, extra = {}) => ({
  id: connectionId,
  name: `${connectionId} board`,
  kind: 'tracker',
  provider: 'jira',
  enabled: true,
  isDefault: false,
  ...extra,
});
const PROVIDERS = [
  { id: 'jira', label: 'Jira Cloud' },
  { id: 'servicenow-avit', label: 'ServiceNow AVR', pullOnly: true },
];
const connections = rows => response({ connections: rows, providers: PROVIDERS });

/**
 * A Scan a binary page whose requests are answered from `table` ("METHOD path" or path → a reply or
 * a function of the request; the query of an address is not part of its path). A JSON body is
 * recorded parsed, and any other body as the object the page gave. `profile` is merged into
 * window.ThreatlintProfile. Timers never fire by themselves: tick() runs the ones set so far.
 */
function binaryPage(table = {}, { profile = {} } = {}) {
  const document = createDocument({ ids: IDS });
  const requests = [];
  const events = [];
  let timers = [];
  const fetch = async (url, init = {}) => {
    const method = init.method || 'GET';
    const [path, query] = String(url).split('?');
    const request = {
      url: path,
      method,
      body: typeof init.body === 'string' ? JSON.parse(init.body) : init.body,
      ...(query === undefined ? {} : { query }),
      ...(init.headers ? { headers: plain(init.headers) } : {}),
    };
    requests.push(request);
    const reply =
      table[`${method} ${path}`] ??
      table[path] ??
      (path === SCANS ? response([]) : path === CONNECTIONS ? connections([]) : null);
    if (!reply) throw new Error(`No answer for ${method} ${url}`);
    return typeof reply === 'function' ? reply(request) : reply;
  };
  const window = {
    ThreatlintProfile: {
      ready: Promise.resolve(),
      fetch,
      url: url => `${url}&_profile=p1`,
      permissions: PERMISSIONS.administrator,
      startsFor: () => ({ organization: 'none' }),
      noTickets: () => '',
      ...profile,
    },
  };
  const context = loadWithKernel('poller-pager.js', {
    document,
    window,
    fetch() {
      throw new Error('The transport without a profile must not be used');
    },
    URL,
    CustomEvent: DetailEvent,
    URLSearchParams,
    queueMicrotask,
    setTimeout: (callback, delay) => timers.push({ callback, delay }),
    clearTimeout() {},
  });
  loadPublicScript('management-tickets.js', context);
  loadPublicScript('role-controls.js', context);
  loadWithKernel('binary-scan.js', context);
  for (const name of ['settings-open', 'toast', 'open-report'])
    document.addEventListener(`threatlint:${name}`, event =>
      events.push({ name, detail: plain(event.detail) }),
    );
  const node = name => document.getElementById(name);
  const page = {
    document,
    requests,
    events,
    node,
    text: name => node(name).textContent,
    sent: (method, url) =>
      requests.filter(request => request.method === method && request.url === url),
    delays: () => timers.map(timer => timer.delay),
    async tick() {
      const due = timers;
      timers = [];
      for (const timer of due) timer.callback();
      await settle(4);
    },
    async openView() {
      document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'binary' } }));
      await settle(4);
    },
    async choose(chosen) {
      node('binary-file').files = [chosen];
      node('binary-file').dispatchEvent(new Event('change'));
      await settle();
    },
    async drop(...files) {
      const event = Object.assign(new Event('drop', { cancelable: true }), {
        dataTransfer: { files },
      });
      node('binary-drop').dispatchEvent(event);
      await settle();
      return event;
    },
    async start() {
      node('binary-scan-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(6);
    },
    /** A page that shows the finished scan `scan`, after the view was opened. */
    async showing(scan = ended()) {
      table[ONE] ??= response(scan);
      table[`POST ${SCANS}`] ??= response({ id: SCAN });
      await page.openView();
      await page.choose(file());
      await page.start();
      return page;
    },
    rows: () => node('binary-findings').children.filter(child => child.tagName === 'ARTICLE'),
    row: letter => page.rows().find(article => article.dataset.findingId === id(letter)),
    tick_: letter => page.row(letter).querySelector('input'),
    result: letter => page.row(letter).querySelector('.binary-sent'),
  };
  return page;
}

describe('Feature: Scan a binary is the fourth tab of Review code', () => {
  it('Scenario: Given the Review code pages, when their tab row is built, then each has the four tabs with its own lit, and Scan a binary opens the binary view', async () => {
    // Without the triage form, which the same script builds next and this feature does not use.
    const document = createDocument({ ids: IDS.filter(entry => entry.id !== 'unified-triage') });
    const opened = [];
    document.addEventListener('threatlint:navigate', event => opened.push(event.detail.view));
    loadPublicScript('unified-workflows.js', {
      document,
      window: { ThreatlintProfile: { ready: Promise.resolve() } },
      CustomEvent: DetailEvent,
    });
    await settle(2);
    const TABS = ['Specialist review', 'Run scanners', 'Scan a binary', 'Connect source'];
    for (const [index, view] of ['workbench', 'security', 'binary', 'sources'].entries()) {
      const tabs = document.getElementById(`view-${view}`).children[0].children;
      assert.deepEqual(
        tabs.map(tab => tab.textContent),
        TABS,
        view,
      );
      assert.deepEqual(
        tabs.map(tab => tab.classList.contains('primary')),
        TABS.map((_tab, at) => at === index),
        view,
      );
    }
    document.getElementById('view-workbench').children[0].children[2].click();
    assert.deepEqual(opened, ['binary']);
  });
});

describe('Feature: one binary is chosen or dropped, and a file that cannot be uploaded is refused first', () => {
  for (const [how, size, shown] of [
    ['choose', 3 * MEGABYTE, '3.0 MB'],
    ['drop', MAX_BINARY, '100.0 MB'],
  ]) {
    it(`Scenario: Given the page, when a binary of ${shown} is given by ${how}, then its name and size are shown and the analysis can start`, async () => {
      const page = binaryPage();
      assert.equal(page.node('binary-scan-start').disabled, true);
      await page[how](file('firmware.elf', size));
      assert.equal(page.text('binary-file-name'), `firmware.elf · ${shown}`);
      assert.equal(page.node('binary-scan-start').disabled, false);
      assert.equal(page.node('binary-file-clear').hidden, false);
      assert.equal(page.text('binary-error'), '');
      assert.deepEqual(page.requests, []);
    });
  }

  for (const [name, files, refusal] of [
    ['one byte above the limit of the upload route', [file('big.bin', MAX_BINARY + 1)], TOO_LARGE],
    ['empty', [file('empty.bin', 0)], 'empty.bin is empty. Choose the binary again.'],
    ['two files', [file('a.bin'), file('b.bin')], 'Drop one binary at a time.'],
  ]) {
    it(`Scenario: Given a drop that is ${name}, when it is dropped and Start is pressed, then the page says why and nothing is uploaded`, async () => {
      const page = binaryPage();
      const event = await page.drop(...files);
      assert.equal(event.defaultPrevented, true);
      assert.equal(page.text('binary-error'), refusal);
      assert.equal(page.node('binary-scan-start').disabled, true);
      await page.start();
      assert.deepEqual(page.requests, []);
    });
  }

  it('Scenario: Given the page, when it is read, then it says that the binary is never stored and that the report and the findings are saved by themselves, names the limit, and any file type can be picked', () => {
    const html = publicSource('index.html').replace(/\s+/g, ' ');
    assert.ok(html.includes(MEMORY));
    assert.ok(html.includes(`up to ${MAX_BINARY / MEGABYTE} MB</span`));
    assert.match(html, /<input type="file" id="binary-file" aria-label="Binary file" hidden \/>/);
  });
});

describe('Feature: an analysis is started, followed and cancelled', () => {
  it('Scenario: Given a chosen binary, when Start is pressed, then the file itself is the body of one request, with its name and the organization the page shows in the address, the page keeps no file, and the scan is polled until it ends', async () => {
    let polls = 0;
    const page = binaryPage({
      [`POST ${SCANS}`]: response({ id: SCAN }, { status: 202 }),
      [ONE]: () => response(++polls < 3 ? RUNNING : ended()),
    });
    const chosen = file('my app & more.bin');
    await page.choose(chosen);
    await page.start();
    const [upload, ...more] = page.sent('POST', SCANS);
    assert.deepEqual(more, []);
    // The object the person chose, not a copy of its bytes: the browser streams it.
    assert.equal(upload.body, chosen);
    assert.deepEqual(upload.headers, { 'Content-Type': 'application/octet-stream' });
    assert.deepEqual(
      [...new URLSearchParams(upload.query)],
      [
        ['filename', 'my app & more.bin'],
        ['organization', 'none'],
      ],
    );
    // Nothing in the page can read a file into a string, base64 or a buffer.
    assert.doesNotMatch(
      publicSource('binary-scan.js'),
      /FileReader|readAs|arrayBuffer|btoa|\.text\(\)|\.stream\(\)|FormData/,
    );
    assert.equal(page.text('binary-file-name'), 'No file selected');
    assert.equal(page.text('binary-status'), 'Analysing the binary in memory…');
    assert.equal(page.node('binary-scan-start').disabled, true);
    assert.equal(page.node('binary-scan-cancel').hidden, false);
    assert.equal(page.node('binary-result').hidden, true);
    assert.deepEqual(page.delays(), [750]);
    await page.tick();
    assert.equal(polls, 2);
    await page.tick();
    assert.equal(polls, 3);
    assert.deepEqual(page.delays(), []);
    assert.equal(
      page.text('binary-status'),
      'Analysis finished · 5 findings · partial coverage. The binary was destroyed.',
    );
    assert.equal(page.node('binary-scan-cancel').hidden, true);
    assert.equal(page.node('binary-result').hidden, false);
    // The list of scans still in memory is read again once the scan ended.
    assert.equal(page.sent('GET', SCANS).length, 1);
  });

  it('Scenario: Given a running analysis, when Cancel is pressed, then the server is asked once and the page waits for the scan to end before it says so, without a result', async () => {
    let answer = RUNNING;
    const page = binaryPage({
      [`POST ${SCANS}`]: response({ id: SCAN }),
      [ONE]: () => response(answer),
      [`POST ${ONE}/cancel`]: response({ ok: true }),
    });
    await page.choose(file());
    await page.start();
    page.node('binary-scan-cancel').click();
    page.node('binary-scan-cancel').click();
    await settle(4);
    assert.equal(page.sent('POST', `${ONE}/cancel`).length, 1);
    assert.equal(page.node('binary-scan-cancel').disabled, true);
    assert.match(page.text('binary-status'), /^Cancellation requested\./);
    answer = ended({
      status: 'cancelled',
      error: 'The analysis was cancelled.',
      result: undefined,
    });
    await page.tick();
    assert.equal(
      page.text('binary-status'),
      'The analysis was cancelled. No clean result is claimed. The binary was destroyed.',
    );
    assert.equal(page.node('binary-result').hidden, true);
    assert.equal(page.node('binary-export').hidden, true);
    assert.equal(page.node('binary-scan-cancel').hidden, true);
  });

  for (const [name, scan, sentence] of [
    [
      'failed and destroyed',
      ended({
        status: 'failed',
        error: 'This file is not an ELF, PE, Mach-O or ZIP-based binary.',
        result: undefined,
      }),
      'This file is not an ELF, PE, Mach-O or ZIP-based binary. No clean result is claimed. The binary was destroyed.',
    ],
    [
      'failed, with no word that the binary is gone',
      ended({ status: 'failed', error: undefined, result: undefined, upload: undefined }),
      'The analysis failed. No clean result is claimed.',
    ],
    [
      'partial and destroyed',
      ended({ status: 'partial', result: envelope({ status: 'partial', findings: [] }) }),
      'Analysis finished · 0 findings · partial coverage. The binary was destroyed.',
    ],
  ]) {
    it(`Scenario: Given an analysis that ended ${name}, when it is shown, then the status line says exactly that`, async () => {
      const page = await binaryPage().showing(scan);
      assert.equal(page.text('binary-status'), sentence);
      assert.equal(page.node('binary-result').hidden, scan.result === undefined);
    });
  }

  const BUSY = { error: 'The server is busy.' };
  for (const [name, answer, followed] of [
    ['a rate limit', () => response(BUSY, { status: 429 }), true],
    ['a gateway error', () => response(BUSY, { status: 502 }), true],
    ['a server that is not ready', () => response(BUSY, { status: 503 }), true],
    [
      'no answer at all',
      () => {
        throw new Error(BUSY.error);
      },
      true,
    ],
    ['a scan that is not there', () => response(BUSY, { status: 404 }), false],
    ['a role that may not read it', () => response(BUSY, { status: 403 }), false],
  ]) {
    it(`Scenario: Given a running analysis, when one poll is answered with ${name}, then the page ${followed ? 'asks again later, keeps Cancel and shows the result once the scan ends' : 'stops following and says why'}`, async () => {
      const answers = [() => response(RUNNING), answer];
      const page = binaryPage({
        [`POST ${SCANS}`]: response({ id: SCAN }),
        [ONE]: () => (answers.shift() || (() => response(ended())))(),
      });
      await page.choose(file());
      await page.start();
      await page.tick();
      assert.deepEqual(page.delays(), followed ? [2250] : []);
      assert.equal(page.node('binary-scan-cancel').hidden, !followed);
      assert.equal(
        page.text('binary-status'),
        followed ? 'Analysing the binary in memory…' : `Could not read the scan: ${BUSY.error}`,
      );
      await page.tick();
      assert.equal(page.node('binary-result').hidden, !followed);
    });
  }

  it('Scenario: Given a running analysis, when every poll is answered with a server error, then the page asks five more times and then stops following and says why', async () => {
    const page = binaryPage({
      [`POST ${SCANS}`]: response({ id: SCAN }),
      [ONE]: response(BUSY, { status: 503 }),
    });
    await page.choose(file());
    await page.start();
    for (let asked = 0; asked < 5; asked += 1) await page.tick();
    assert.equal(page.sent('GET', ONE).length, 6);
    assert.deepEqual(page.delays(), []);
    assert.equal(page.text('binary-status'), `Could not read the scan: ${BUSY.error}`);
    assert.equal(page.node('binary-scan-cancel').hidden, true);
  });

  for (const [name, refusal, sentence] of [
    [
      'the server refuses in its words',
      response(
        { error: 'A binary is already being analysed. Wait for it to finish.' },
        { status: 429 },
      ),
      'A binary is already being analysed. Wait for it to finish.',
    ],
    // A proxy in front of the Workbench answers a body that is too large without JSON.
    ['is answered 413 without a sentence', response('', { status: 413 }), TOO_LARGE],
  ]) {
    it(`Scenario: Given an upload that ${name}, when Start is pressed, then the sentence is shown, nothing is polled and the binary can be sent again`, async () => {
      const page = binaryPage({ [`POST ${SCANS}`]: refusal });
      await page.choose(file());
      await page.start();
      assert.equal(page.text('binary-status'), sentence);
      assert.equal(page.requests.length, 1);
      assert.equal(page.node('binary-scan-start').disabled, false);
    });
  }
});

describe('Feature: the page says where the report and the findings went, and offers Retry only after a failure', () => {
  const ACME = { organization: { id: 'org-1', name: 'Acme' } };
  const shows = page => ({
    note: page.text('binary-saved-note'),
    open: !page.node('binary-saved-open').hidden,
    retry: !page.node('binary-saved-retry').hidden,
  });

  for (const [name, profile, filing, expected] of [
    [
      'saved for an organization the Workbench names, while another is open in the page, and posted',
      ACME,
      { ...sharedWith('Globex'), ...POSTED },
      {
        note: 'Saved to Reports and shared with Globex. 5 findings posted.',
        open: true,
        retry: false,
      },
    ],
    [
      'saved for an organization the Workbench does not name, with one finding',
      {},
      { ...sharedWith(), posted: { findings: 1, at: 3 } },
      {
        note: 'Saved to Reports and shared with your organization. 1 finding posted.',
        open: true,
        retry: false,
      },
    ],
    [
      'saved for an organization under a name that is no text',
      {},
      { ...sharedWith({ toString: () => 'Acme' }), ...POSTED },
      {
        note: 'Saved to Reports and shared with your organization. 5 findings posted.',
        open: true,
        retry: false,
      },
    ],
    // What is open in the page says nothing of the report: only the Workbench's word of it does.
    ...[
      ['on the desktop', ACME, SAVED],
      ['of the web app', { webOrganization: ACME.organization }, SAVED],
      [
        'and a word of sharing that is not true',
        ACME,
        { saved: { ...sharedWith('Acme').saved, shared: 'true' } },
      ],
      ['by a Workbench that says nothing of sharing', ACME, { saved: { reportId: 'report-1' } }],
    ].map(([where, open, saved]) => [
      `saved as a person's own work and posted, with an organization open ${where}`,
      open,
      { ...saved, ...POSTED },
      { note: FILED, open: true, retry: false },
    ]),
    [
      'saved for an organization but not posted',
      {},
      { ...sharedWith('Acme'), postError: NOT_POSTED },
      { note: `Saved to Reports and shared with Acme. ${NOT_POSTED}`, open: true, retry: true },
    ],
    [
      'saved but not posted, as a person\u2019s own work with an organization open',
      ACME,
      { ...SAVED, postError: NOT_POSTED },
      { note: `The report is in the Report library. ${NOT_POSTED}`, open: true, retry: true },
    ],
    [
      'posted but not saved',
      ACME,
      { saveError: NOT_SAVED, ...POSTED },
      { note: `${NOT_SAVED} 5 findings posted.`, open: false, retry: true },
    ],
    [
      'neither saved nor posted, for two reasons',
      ACME,
      { saveError: NOT_SAVED, postError: NOT_POSTED },
      { note: `${NOT_SAVED} ${NOT_POSTED}`, open: false, retry: true },
    ],
    [
      'neither saved nor posted, for one reason',
      ACME,
      { saveError: STOPPED, postError: STOPPED },
      { note: STOPPED, open: false, retry: true },
    ],
    [
      'saved under an id and with sentences that are no text',
      ACME,
      { saved: { reportId: { toString: () => 'report-1' } }, postError: { message: 'no' } },
      { note: '', open: false, retry: false },
    ],
    ['kept by a Workbench that files nothing', ACME, {}, { note: '', open: false, retry: false }],
  ]) {
    it(`Scenario: Given a finished analysis that was ${name}, when it is shown, then the line under the status says exactly that`, async () => {
      const page = await binaryPage({}, { profile }).showing(ended(filing));
      assert.deepEqual(shows(page), expected);
      assert.equal(
        page.text('binary-status'),
        'Analysis finished · 5 findings · partial coverage. The binary was destroyed.',
      );
    });
  }

  it('Scenario: Given an analysis that failed, when it is shown, then nothing is said of a report, and nothing can be opened or tried again', async () => {
    const page = await binaryPage().showing(
      ended({ status: 'failed', result: undefined, saveError: NOT_SAVED }),
    );
    assert.deepEqual(shows(page), { note: '', open: false, retry: false });
  });

  it('Scenario: Given a saved report, when Open the report is pressed, then the Findings reader is asked for that report by its id, and the organization and the sentences are text on the page', async () => {
    const page = await binaryPage().showing(ended({ ...sharedWith(HOSTILE), postError: HOSTILE }));
    assert.equal(
      page.text('binary-saved-note'),
      `Saved to Reports and shared with ${HOSTILE}. ${HOSTILE}`,
    );
    assert.deepEqual(descendants(page.node('binary-saved-note')), []);
    page.node('binary-saved-open').click();
    assert.deepEqual(page.events, [{ name: 'open-report', detail: { reportId: 'report-1' } }]);
  });

  it('Scenario: Given a report that was not saved, when Retry is pressed twice, then the Workbench is asked once for the organization the page shows, and its answer replaces what the line says', async () => {
    let answer;
    const page = await binaryPage({
      [`POST ${RETRY}`]: () => new Promise(resolve => (answer = resolve)),
    }).showing(ended({ saveError: NOT_SAVED, postError: NOT_POSTED }));
    const retry = page.node('binary-saved-retry');
    retry.click();
    retry.click();
    await settle(4);
    assert.deepEqual(page.sent('POST', RETRY), [
      {
        url: RETRY,
        method: 'POST',
        body: { organization: 'none' },
        headers: { 'Content-Type': 'application/json' },
      },
    ]);
    assert.equal(retry.disabled, true);
    assert.equal(page.text('binary-saved-note'), `${NOT_SAVED} ${NOT_POSTED} Trying again…`);
    // The answer is the record without its result: the result on the page stays.
    const { result: _result, ...record } = ended({ ...SAVED, postError: NOT_POSTED });
    answer(response(record));
    await settle(4);
    assert.equal(
      page.text('binary-saved-note'),
      `The report is in the Report library. ${NOT_POSTED}`,
    );
    assert.equal(page.node('binary-saved-open').hidden, false);
    assert.deepEqual([retry.hidden, retry.disabled], [false, false]);
    assert.equal(page.node('binary-result').hidden, false);
    assert.equal(page.rows().length, 5);
  });

  it('Scenario: Given a retry the Workbench refuses, when Retry is pressed, then its sentence follows what the line said, Retry stays, and a retry that succeeds then takes both away', async () => {
    let reply = response({ error: 'Binary analysis not found' }, { status: 404 });
    const page = await binaryPage({ [`POST ${RETRY}`]: () => reply }).showing(
      ended({ saveError: NOT_SAVED, ...POSTED }),
    );
    const retry = page.node('binary-saved-retry');
    retry.click();
    await settle(4);
    assert.equal(
      page.text('binary-saved-note'),
      `${NOT_SAVED} 5 findings posted. Binary analysis not found`,
    );
    assert.deepEqual([retry.hidden, retry.disabled], [false, false]);
    reply = response({ id: SCAN, status: 'completed', ...SAVED, ...POSTED });
    retry.click();
    await settle(4);
    assert.equal(page.text('binary-saved-note'), FILED);
    assert.equal(retry.hidden, true);
  });
});

describe('Feature: a result is shown as text, filtered by severity and offered as downloads', () => {
  it('Scenario: Given a result whose every string is markup, when it is shown, then each is text and no element is made from it', async () => {
    const hostile = envelope({
      subject: { ...envelope().subject, name: HOSTILE },
      hardening: [{ check: HOSTILE, state: HOSTILE, detail: HOSTILE, path: HOSTILE }],
      components: [{ name: HOSTILE, version: HOSTILE, path: HOSTILE, evidence: HOSTILE }],
      findings: [
        finding('a', 'HIGH', {
          title: HOSTILE,
          path: HOSTILE,
          ruleId: HOSTILE,
          snippet: HOSTILE,
          impact: HOSTILE,
          recommendation: HOSTILE,
          cwe: [HOSTILE],
        }),
        finding('b', HOSTILE, { id: HOSTILE }),
      ],
      coverage: { status: HOSTILE, limitations: [HOSTILE] },
    });
    const page = await binaryPage({
      [SCANS]: response([{ ...ended(), subject: { name: HOSTILE }, status: HOSTILE }]),
    }).showing(ended({ result: hostile }));
    const made = new Set();
    for (const name of [
      'binary-subject',
      'binary-summary',
      'binary-hardening',
      'binary-components',
      'binary-findings',
      'binary-coverage',
      'binary-history',
      'binary-status',
    ]) {
      const root = page.node(name);
      assert.ok(root.textContent.includes(HOSTILE) || name === 'binary-summary', name);
      for (const element of descendants(root)) made.add(element.tagName);
    }
    assert.deepEqual(
      [...made].filter(tag => ['IMG', 'SCRIPT', 'A', 'IFRAME'].includes(tag)),
      [],
    );
    assert.equal(page.row('a').querySelector('h3').textContent, HOSTILE);
    assert.equal(page.row('a').querySelector('code').textContent, HOSTILE);
    // A finding whose id is not one the server makes cannot be ticked, so it is never sent.
    const unknown = page.rows().find(article => !article.dataset.findingId);
    assert.equal(unknown.querySelector('input'), null);
    assert.equal(unknown.dataset.severity, 'UNKNOWN');
    assert.equal(page.node('binary-hardening').children[0].dataset.state, 'unknown');
  });

  it('Scenario: Given a result, when it is shown, then the facts, the counts, both tables and the limitations are there, highest severity first', async () => {
    const page = await binaryPage().showing();
    assert.deepEqual(
      page.node('binary-subject').children.map(child => child.textContent),
      [
        'File',
        'app.bin',
        'SHA-256',
        'ab'.repeat(32),
        'Size',
        '2 KB (2048 bytes)',
        'Format',
        'elf · x86_64 · 64-bit · executable',
        'Scanned at',
        new Date('2026-12-29T10:00:00Z').toLocaleString(),
      ],
    );
    assert.deepEqual(
      page.node('binary-summary').children.map(child => child.textContent),
      ['Critical1', 'High1', 'Medium1', 'Low1', 'Info1'],
    );
    assert.deepEqual(
      page
        .node('binary-hardening')
        .children.map(line => [line.dataset.state, ...line.children.map(cell => cell.textContent)]),
      [
        ['fail', 'Non-executable stack', 'Fail', 'RWE', 'app.bin'],
        ['pass', 'Position independent', 'Pass', '', 'app.bin'],
      ],
    );
    assert.deepEqual(
      page.node('binary-components').children[0].children.map(cell => cell.textContent),
      ['zlib', '1.2.11', 'app.bin', 'deflate 1.2.11'],
    );
    assert.deepEqual(
      page.rows().map(article => article.dataset.severity),
      ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'],
    );
    assert.deepEqual(
      page.node('binary-coverage').children.map(child => child.textContent),
      [
        'Coverage: partial · 2 of 3 files inside it analysed, 1 skipped',
        'One packed section could not be read.',
      ],
    );
  });

  it('Scenario: Given a result, when a severity is chosen and then all again, then only its findings are shown and every tick is kept', async () => {
    const page = await binaryPage().showing();
    const shown = () =>
      page
        .rows()
        .filter(article => !article.hidden)
        .map(article => article.dataset.severity);
    const filter = page.node('binary-severity-filter');
    const ticks = () => page.rows().map(article => article.querySelector('input').checked);
    const before = ticks();
    filter.value = 'HIGH';
    filter.dispatchEvent(new Event('change'));
    assert.deepEqual(shown(), ['HIGH']);
    assert.equal(page.text('binary-findings-count'), '1 of 5 findings shown');
    assert.deepEqual(ticks(), before);
    filter.value = '';
    filter.dispatchEvent(new Event('change'));
    assert.equal(shown().length, 5);
    assert.equal(page.text('binary-findings-count'), '5 of 5 findings shown');
  });

  it('Scenario: Given a finished scan, when it is shown, then each download is a link to its export through the profile’s address, and the page says that it is made now and not stored', async () => {
    const page = binaryPage();
    assert.equal(page.node('binary-export').hidden, true);
    await page.showing();
    assert.equal(page.node('binary-export').hidden, false);
    assert.deepEqual(
      ['pdf', 'sarif', 'json'].map(format => page.node(`binary-export-${format}`).href),
      ['pdf', 'sarif', 'json'].map(format => `${ONE}/export?format=${format}&_profile=p1`),
    );
    const html = publicSource('index.html').replace(/\s+/g, ' ');
    for (const words of [
      'Download PDF',
      'Download SARIF',
      'Download JSON',
      'Generated now and not stored. Available until you remove the scan or the Workbench stops.',
    ])
      assert.ok(html.includes(words), words);
  });
});

describe('Feature: scans still in memory are listed, opened and removed', () => {
  it('Scenario: Given two ended scans in memory, when the shown one is removed, then the server deletes it, the list is read again and its result leaves the page', async () => {
    // A scan that failed has no result, so nothing was counted in it.
    let listed = [
      ended(),
      ended({ id: OTHER, status: 'failed', result: undefined, summary: undefined }),
    ];
    const page = await binaryPage({
      [SCANS]: () => response(listed.map(({ result: _result, ...scan }) => scan)),
      [`DELETE ${ONE}`]: () => {
        listed = listed.slice(1);
        return response({ ok: true });
      },
    }).showing();
    const history = () =>
      page
        .node('binary-history')
        .children.map(line => line.children.map(child => child.textContent));
    assert.equal(history().length, 2);
    assert.match(history()[0][0], / · app\.bin · completed · 5 findings$/);
    assert.match(history()[1][0], / · app\.bin · failed$/);
    const removal = page.node('binary-history').children[0].children[1];
    assert.equal(removal.textContent, 'Remove');
    assert.equal(removal.dataset.needs, 'review');
    removal.click();
    await settle(6);
    assert.equal(page.sent('DELETE', ONE).length, 1);
    assert.equal(history().length, 1);
    assert.equal(page.node('binary-result').hidden, true);
    assert.equal(page.node('binary-export').hidden, true);
    assert.equal(page.text('binary-status'), 'No binary has been analysed yet.');
    assert.deepEqual(page.events.at(-1), {
      name: 'toast',
      detail: { message: 'The scan was removed. The saved report and the posted findings stay.' },
    });
    // The page says so before Remove is pressed, too.
    assert.ok(
      publicSource('index.html')
        .replace(/\s+/g, ' ')
        .includes(
          'Removing a scan takes it off this list. The saved report and the posted findings stay.',
        ),
    );
  });

  it('Scenario: Given a scan that still runs when the page is opened again, when the view is shown, then it is followed and cannot be removed', async () => {
    const page = binaryPage({ [SCANS]: response([RUNNING]), [ONE]: response(RUNNING) });
    await page.openView();
    assert.equal(page.text('binary-status'), 'Analysing the binary in memory…');
    assert.equal(page.node('binary-scan-cancel').hidden, false);
    assert.equal(page.node('binary-history').children[0].children.length, 1);
    assert.deepEqual(page.delays(), [750]);
  });
});

describe('Feature: the tracker row has three states', () => {
  it('Scenario: Given connections of which one tracker can take a ticket, when the view opens, then only that one is offered and nothing recommends connecting one', async () => {
    const page = binaryPage({
      [CONNECTIONS]: connections([
        tracker('jira-1', { isDefault: true }),
        tracker('jira-off', { enabled: false }),
        tracker('snow-1', { provider: 'servicenow-avit' }),
        tracker('snow-2', { pullOnly: true }),
        tracker('scm-1', { kind: 'scm', provider: 'github' }),
      ]),
    });
    await page.openView();
    const select = page.node('binary-tracker-select');
    assert.deepEqual(
      select.children.map(option => [option.value, option.textContent]),
      [['jira-1', 'jira-1 board · Jira Cloud']],
    );
    assert.equal(select.value, 'jira-1');
    assert.equal(page.node('binary-send-row').hidden, false);
    assert.equal(page.node('binary-tracker-connect').hidden, true);
    assert.equal(page.text('binary-tracker-note'), '');
    assert.equal(page.node('binary-send').disabled, true);
    assert.equal(page.text('binary-send-count'), 'Analyse a binary first.');
  });

  it('Scenario: Given no tracker that can take a ticket, when the view opens, then the page strongly recommends connecting one, and its button opens Settings at Integrations', async () => {
    const page = binaryPage({
      [CONNECTIONS]: connections([tracker('snow-1', { pullOnly: true })]),
    });
    await page.openView();
    assert.equal(page.text('binary-tracker-note'), RECOMMENDATION);
    assert.ok(page.node('binary-tracker-note').classList.contains('binary-recommendation'));
    assert.equal(page.node('binary-send-row').hidden, true);
    const connect = page.node('binary-tracker-connect');
    assert.equal(connect.hidden, false);
    connect.click();
    assert.deepEqual(page.events, [{ name: 'settings-open', detail: { section: 'integrations' } }]);
    const html = publicSource('index.html').replace(/\s+/g, ' ');
    assert.match(
      html,
      /id="binary-tracker-connect" data-needs="manageSettings" hidden > Connect a defect tracker </,
    );
  });

  it('Scenario: Given an organization is open on the desktop, when the view opens, then the page says in the server’s words why no tracker can be used, asks for no connections and recommends nothing', async () => {
    const sentence = connectionsNotUsed({ name: 'Acme' }).message;
    const page = binaryPage({}, { profile: { noTickets: () => sentence } });
    await page.openView();
    assert.equal(page.text('binary-tracker-note'), sentence);
    assert.equal(
      page.node('binary-tracker-note').classList.contains('binary-recommendation'),
      false,
    );
    assert.equal(page.node('binary-tracker-connect').hidden, true);
    assert.equal(page.node('binary-send-row').hidden, true);
    assert.deepEqual(page.sent('GET', CONNECTIONS), []);
  });
});

describe('Feature: chosen findings are sent to the tracker one by one, after a confirm step', () => {
  const withTracker = (table = {}, options) =>
    binaryPage(
      { [CONNECTIONS]: connections([tracker('jira-1'), tracker('jira-2')]), ...table },
      options,
    ).showing();

  it('Scenario: Given a result, when it is shown, then Critical, High and Medium are ticked and Low and Info are not', async () => {
    const page = await withTracker();
    assert.deepEqual(
      page
        .rows()
        .map(article => [article.dataset.severity, article.querySelector('input').checked]),
      [
        ['CRITICAL', true],
        ['HIGH', true],
        ['MEDIUM', true],
        ['LOW', false],
        ['INFO', false],
      ],
    );
    assert.equal(page.text('binary-send-count'), '3 findings selected.');
    assert.equal(page.node('binary-send').disabled, false);
  });

  it('Scenario: Given ticked findings, when Send is pressed, then nothing is sent until the step that names the tracker and the count is confirmed, and Back sends nothing', async () => {
    const created = letter => ({
      finding: {
        externalId: `SEC-${letter}`,
        url: `https://tracker.example.test/browse/SEC-${letter}`,
      },
    });
    const page = await withTracker({
      [`POST ${CREATE}`]: request =>
        request.body.findingId === id('b')
          ? response({ ...created('b'), existing: true })
          : request.body.findingId === id('c')
            ? response({ finding: { externalId: 'SEC-c', url: 'javascript:alert(1)' } })
            : response(created('a')),
    });
    page.node('binary-tracker-select').value = 'jira-2';
    page.node('binary-tracker-select').dispatchEvent(new Event('change'));
    assert.equal(page.node('binary-send-confirm-row').hidden, true);
    page.node('binary-send').click();
    assert.equal(page.node('binary-send-confirm-row').hidden, false);
    assert.equal(
      page.text('binary-send-question'),
      'Send 3 findings to jira-2 board · Jira Cloud? Each finding becomes its own ticket. A finding already sent to this tracker keeps its ticket.',
    );
    assert.equal(page.text('binary-send-confirm'), 'Send 3 findings');
    page.node('binary-send-back').click();
    await settle(4);
    assert.equal(page.node('binary-send-confirm-row').hidden, true);
    assert.deepEqual(page.sent('POST', CREATE), []);

    page.node('binary-send').click();
    page.node('binary-send-confirm').click();
    await settle(12);
    // One request per finding, naming ids only: the server reads the finding from the scan it holds.
    assert.deepEqual(
      page.sent('POST', CREATE).map(request => request.body),
      ['a', 'b', 'c'].map(letter => ({
        connectionId: 'jira-2',
        scanId: SCAN,
        findingId: id(letter),
      })),
    );
    assert.equal(page.result('a').textContent, 'Sent as SEC-a.');
    const link = page.result('a').querySelector('a');
    assert.equal(link.href, 'https://tracker.example.test/browse/SEC-a');
    assert.equal(link.rel, 'noopener noreferrer');
    assert.equal(page.result('b').textContent, 'Already sent as SEC-b.');
    // An address that is not https is shown as the ticket's name only.
    assert.equal(page.result('c').textContent, 'Sent as SEC-c.');
    assert.equal(page.result('c').querySelector('a'), null);
    assert.equal(page.text('binary-send-status'), '2 sent · 1 already sent · 0 failed.');
    assert.deepEqual(
      ['a', 'b', 'c'].map(letter => page.tick_(letter).checked),
      [false, false, false],
    );
    assert.equal(page.node('binary-send').disabled, true);
    assert.equal(page.events.at(-1).name, 'toast');
  });

  for (const [status, advice] of [
    [401, 'Check the tracker token and your role'],
    [403, 'Check the tracker token and your role'],
    [429, 'Wait for the rate limit to reset'],
  ]) {
    it(`Scenario: Given a tracker that answers ${status} for the first finding, when three are sent, then sending stops there and the others are not sent`, async () => {
      const page = await withTracker({
        [`POST ${CREATE}`]: response({ error: 'Refused.' }, { status }),
      });
      page.node('binary-send').click();
      page.node('binary-send-confirm').click();
      await settle(12);
      assert.equal(page.sent('POST', CREATE).length, 1);
      assert.deepEqual(
        ['a', 'b', 'c'].map(letter => page.result(letter).textContent),
        ['Not sent: Refused.', 'Not sent.', 'Not sent.'],
      );
      assert.equal(
        page.text('binary-send-status'),
        `0 sent · 0 already sent · 1 failed. Sending stopped: Refused. ${advice}, then send the remaining findings again.`,
      );
      // What was not sent stays ticked, so the same press sends it again.
      assert.deepEqual(
        ['a', 'b', 'c'].map(letter => page.tick_(letter).checked),
        [true, true, true],
      );
    });
  }

  it('Scenario: Given a tracker that fails one finding with another error, when three are sent, then the others are still sent', async () => {
    const page = await withTracker({
      [`POST ${CREATE}`]: request =>
        request.body.findingId === id('a')
          ? response({ error: 'The tracker did not answer.' }, { status: 502 })
          : response({ finding: { externalId: 'SEC-1' } }),
    });
    page.node('binary-send').click();
    page.node('binary-send-confirm').click();
    await settle(12);
    assert.equal(page.sent('POST', CREATE).length, 3);
    assert.equal(page.result('a').textContent, 'Not sent: The tracker did not answer.');
    assert.equal(page.text('binary-send-status'), '2 sent · 0 already sent · 1 failed.');
  });
});

describe('Feature: a viewer is offered no start, no send and no removal', () => {
  it('Scenario: Given a viewer, when the page shows a scan another person’s role started, then its start, retry, send and remove controls carry the permission they need, the page lacks it, and pressing them asks the server for nothing', async () => {
    const page = binaryPage(
      {
        [SCANS]: response([ended()]),
        [ONE]: response(ended({ saveError: NOT_SAVED })),
        [CONNECTIONS]: connections([tracker('jira-1')]),
      },
      { profile: { permissions: PERMISSIONS.viewer } },
    );
    await page.openView();
    page.node('binary-history').children[0].children[0].click();
    await settle(6);
    assert.equal(page.node('binary-result').hidden, false);
    for (const missing of ['without-review', 'without-manageFindings', 'without-manageSettings'])
      assert.ok(page.document.body.classList.contains(missing), missing);
    assert.equal(page.node('binary-scan-start').dataset.needs, 'review');
    assert.equal(page.node('binary-choose').dataset.needs, 'review');
    assert.equal(page.node('binary-history').children[0].children[1].dataset.needs, 'review');
    assert.equal(page.tick_('a').dataset.needs, 'manageFindings');
    const html = publicSource('index.html');
    assert.match(html, /<div id="binary-send-row" data-needs="manageFindings" hidden>/);
    assert.match(html.replace(/\s+/g, ' '), /id="binary-saved-retry" data-needs="review" hidden >/);
    assert.equal(page.node('binary-saved-retry').hidden, false);
    // The style sheet hides what carries data-needs while the page lacks that permission.
    assert.match(
      publicSource('styles.css').replace(/\s+/g, ' '),
      /\.without-review \[data-needs="review"\], \.without-manageFindings \[data-needs="manageFindings"\], \.without-manageSettings \[data-needs="manageSettings"\] \{ display: none !important; \}/,
    );
    const before = page.requests.length;
    await page.choose(file());
    await page.start();
    page.node('binary-history').children[0].children[1].click();
    page.node('binary-saved-retry').click();
    page.node('binary-send').click();
    page.node('binary-send-confirm').click();
    await settle(8);
    assert.equal(page.node('binary-send-confirm-row').hidden, true);
    assert.deepEqual(page.requests.slice(before), []);
  });
});
