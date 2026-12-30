'use strict';

/**
 * What is kept of a finished binary analysis without a person asking: its report in the report library
 * and its findings in the findings history, for the organization it was started in (lib/binary-scan.cjs,
 * lib/binary-scan-filing.cjs). The store, the report writer and the findings histories are the real ones
 * over a folder of the test; the CLI and the PDF converter are stand-ins, so no Python starts. That one
 * ticket is opened for a finding from the analysis and from its report is in binary-scan-tickets.test.cjs.
 */
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const v8 = require('node:v8');
const vm = require('node:vm');
const { HttpError } = require('../lib/http.cjs');
const { binaryTicket } = require('../lib/binary-scan-ticket.cjs');
const { ingestionFromReport, postedByScans } = require('../lib/finding-intelligence.cjs');
const { ACCESS_ENDED } = require('../lib/work-scope.cjs');
const { scopeKey } = require('../lib/work-scope.cjs');
const {
  SHA256,
  card,
  elf,
  envelope,
  finding,
  fingerprintOf,
  keptAnalyses,
  reportMarkdown,
  standInCli,
} = require('./helpers/binary-scan.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { until } = require('./helpers/wait.cjs');

const ACME = { project: 'project.example', githubId: '1001', org: 'org_acme' };
const BETA = { project: 'project.example', githubId: '1001', org: 'org_beta' };
const SAVE_FAILED = 'The report could not be saved. Try again.';
const POST_FAILED = 'The findings could not be added to the findings history. Try again.';
const NOT_CHECKED =
  'The report of this analysis could not be checked against its findings and was not saved.';
/** What an error of this computer would say: a folder, a program and a line of a stack. */
const PRIVATE = /[\\/]|\.cjs|\bat \w|EACCES|ENOSPC/;
const refusedLater = (promise, status, message) =>
  assert.rejects(promise, error => {
    assert.equal(error.status, status, error.message);
    assert.match(error.message, message);
    return true;
  });
/** A promise that a test lets go, to hold a stand-in in the middle of its work. */
function gate() {
  let open;
  const waiting = new Promise(resolve => (open = resolve));
  return { waiting, open };
}

describe('Feature: a finished binary analysis saves its report and posts its findings itself', () => {
  it('Scenario: Given one binary, when its analysis ends, then it is running, and answered without its result, until its report is saved and its findings are posted, the report is in the library as every report is, the findings are filed under the name and SHA-256 of the binary, and nothing of the upload is kept', async t => {
    const hold = gate();
    const k = keptAnalyses(t, {
      cli: { markdown: result => hold.waiting.then(() => reportMarkdown(result)) },
    });
    let bytes;
    const id = (() => {
      const content = elf(4096);
      bytes = new WeakRef(content);
      return k.begin('fw.bin', content);
    })();
    await until(() => k.written() === 1, 'the report to be written');
    // Whoever sees the analysis ended sees what became of its report and findings. Until then nobody
    // uses its result, so no answer carries it.
    assert.deepEqual(
      [k.scans.get(id).status, 'result' in k.scans.get(id), k.saved()],
      ['running', false, []],
    );
    hold.open();
    await k.ended(id);

    const scan = k.scans.get(id);
    const [report] = k.saved();
    assert.equal(scan.status, 'completed');
    assert.deepEqual(
      [scan.saved, scan.posted, scan.saveError, scan.postError],
      [
        { reportId: report.id, shared: false, at: scan.saved.at },
        { findings: 1, at: scan.posted.at },
        undefined,
        undefined,
      ],
    );
    assert.deepEqual(
      Object.keys(k.scans.list()[0]).toSorted(),
      [
        ...['endedAt', 'id', 'posted', 'saved', 'startedAt', 'status', 'subject', 'summary'],
        'upload',
      ].toSorted(),
    );
    assert.deepEqual(
      {
        agentId: report.agentId,
        label: report.label,
        title: report.title,
        source: report.source,
        findings: report.findings.map(found => [found.id, found.title, found.severity]),
        pdf: fs.readFileSync(report.pdfPath, 'utf8'),
        stamped: 'organization' in report,
      },
      {
        agentId: 'appsec-vulnerability-scanner',
        label: 'Binary analysis',
        title: 'Binary analysis: fw.bin',
        source: {
          kind: 'security-scan',
          scanner: 'Threatlint binary analysis',
          engine: 'threatlint-binary',
          scanId: id,
          sha256: SHA256,
          name: 'fw.bin',
        },
        findings: [['BIN-001', 'The stack is executable', 'HIGH']],
        pdf: '%PDF-test',
        stamped: false,
      },
    );
    assert.equal(fs.readFileSync(report.mdPath, 'utf8'), reportMarkdown(scan.result));
    const session = k.store.sessions.get(report.sessionId);
    assert.deepEqual(session.provenance, { kind: 'binary-scan', repository: 'Binary analyses' });
    assert.deepEqual(
      fs.readdirSync(session.repoPath),
      [],
      'nothing of a binary is in the workspace',
    );

    const [posted] = k.posted();
    const [evidence] = posted.evidence;
    assert.deepEqual(
      {
        ...{ source: posted.source, category: posted.category, rule: posted.ruleId },
        ...{ finding: posted.sourceFindingId, severity: posted.severity },
        provenance: posted.provenance,
        evidence: [evidence.path, evidence.line, evidence.quote],
      },
      {
        ...{ source: 'threatlint-binary', category: 'binary', rule: 'TL-BIN-ELF-NX' },
        ...{ finding: finding().id, severity: 'HIGH' },
        provenance: {
          repo: { id: session.repoPath, name: 'Binary analyses' },
          branch: 'fw.bin',
          commit: SHA256,
          contentDigest: `sha256:${SHA256}`,
          source: 'threatlint-binary',
          sourceId: id,
          sessionId: session.id,
          origin: 'local-scan',
        },
        evidence: ['fw.bin', 1, 'PT_GNU_STACK flags RWE'],
      },
    );

    // What this test's stand-in recorded of its calls is the test's own.
    k.calls.length = 0;
    v8.setFlagsFromString('--expose-gc');
    const collect = vm.runInNewContext('gc');
    await until(() => {
      collect();
      return bytes.deref() === undefined;
    }, 'the uploaded bytes to be collected');
  });

  it('Scenario: Given a binary that was analysed, when the same binary is analysed again, then its findings in the history are the same ones with one more observation, and the second analysis has a report of its own', async t => {
    const k = keptAnalyses(t);
    const first = await k.analysed();
    const second = await k.analysed();
    const [posted, ...others] = k.posted();
    assert.deepEqual([others, posted.observations.length], [[], 2]);
    assert.deepEqual(
      k.saved().map(report => report.id),
      [k.scans.get(first).saved.reportId, k.scans.get(second).saved.reportId],
    );
    assert.notEqual(k.scans.get(first).saved.reportId, k.scans.get(second).saved.reportId);
  });

  it('Scenario: Given an analysis with its report and findings kept, when it is removed, then only its record is gone', async t => {
    const k = keptAnalyses(t);
    const id = await k.analysed();
    assert.deepEqual(k.scans.remove(id), { ok: true });
    assert.deepEqual([k.scans.list(), k.saved().length, k.posted().length], [[], 1, 1]);
  });

  const breaks = (part, name, error) => parts => {
    parts[part][name] = () => {
      throw error;
    };
  };
  const ledgerBreaks = error => parts => {
    parts.intelligence.ledgerOf = () => ({
      ingest() {
        throw error;
      },
    });
  };
  const STACK =
    'EACCES: permission denied, open C:\\Users\\someone\\reports\\a.md\n    at save (x.cjs:1)';
  for (const [what, options, expected] of [
    [
      'the report cannot be written to disk',
      { change: breaks('reports', 'save', new Error(STACK)) },
      { saveError: SAVE_FAILED, posted: 1 },
    ],
    [
      'the saved history has no room',
      {
        change: breaks(
          'reports',
          'save',
          new Error(
            'The saved history has no room for this report. Delete reports you no longer need, then try again.',
          ),
        ),
      },
      {
        saveError:
          'The saved history has no room for this report. Delete reports you no longer need, then try again.',
        posted: 1,
      },
    ],
    [
      'the CLI cannot write the report',
      {
        cli: {
          markdown() {
            throw new Error(STACK);
          },
        },
      },
      { saveError: SAVE_FAILED, posted: 1 },
    ],
    [
      'the findings history cannot be written',
      { change: ledgerBreaks(new Error(`ENOSPC: no space left on device, write\n${STACK}`)) },
      { postError: POST_FAILED, saved: 1 },
    ],
    [
      'the findings history is full',
      { change: ledgerBreaks(new Error('Local evidence ledger capacity reached')) },
      { postError: 'The findings history has no room for these findings.', saved: 1 },
    ],
  ])
    it(`Scenario: Given that ${what}, when an analysis ends, then it is completed with its result, the other step is done, and the failed one says so in a plain sentence`, async t => {
      const k = keptAnalyses(t, options);
      const scan = k.scans.get(await k.analysed());
      assert.deepEqual(
        {
          ...{ status: scan.status, error: scan.error, findings: scan.result.findings.length },
          ...{ saveError: scan.saveError, postError: scan.postError },
          saved: scan.saved ? k.saved().length : undefined,
          posted: scan.posted?.findings,
        },
        {
          ...{ status: 'completed', error: undefined, findings: 1 },
          ...{ saveError: undefined, postError: undefined, saved: undefined, posted: undefined },
          ...expected,
        },
      );
      assert.doesNotMatch(`${scan.saveError || ''}${scan.postError || ''}`, PRIVATE);
    });

  const STOPPED = [
    'The report was not saved: the analysis was stopped first. Try again.',
    'The findings were not added to the findings history: the analysis was stopped first. Try again.',
  ];
  for (const [what, act, sentences] of [
    ['the person cancels it', (k, id) => k.scans.cancel(id), STOPPED],
    [
      'the person may not work in its organization any more',
      k => k.work.stopEnded(),
      [ACCESS_ENDED, ACCESS_ENDED],
    ],
  ])
    it(`Scenario: Given an analysis whose report is being written, when ${what}, then nothing is saved or posted for it, it keeps its result, and it says why`, async t => {
      const hold = gate();
      let ended = false;
      const k = keptAnalyses(t, {
        open: () => ACME,
        endsWork: () => ended,
        cli: { markdown: result => hold.waiting.then(() => reportMarkdown(result)) },
      });
      const id = k.begin();
      await until(() => k.written() === 1, 'the report to be written');
      ended = true;
      act(k, id);
      hold.open();
      await k.ended(id);
      const scan = k.scans.get(id);
      assert.deepEqual(
        [scan.status, scan.result.findings.length, scan.saveError, scan.postError],
        ['completed', 1, ...sentences],
      );
      assert.deepEqual(
        [k.saved(), k.posted(ACME), 'saved' in scan, 'posted' in scan],
        [[], [], false, false],
      );
    });
});

describe('Feature: a binary analysis is kept for the organization it was started in', () => {
  it('Scenario: Given an analysis started in one organization, when the person opens another one before it ends, then its report and findings are the first organization’s, the other one and the person’s own work get nothing, and the other one cannot retry it', async t => {
    const hold = gate();
    let open = ACME;
    const k = keptAnalyses(t, {
      open: () => open,
      cli: { scan: () => hold.waiting.then(() => envelope()) },
    });
    const id = k.begin();
    open = BETA;
    hold.open();
    await until(() => k.saved().length === 1 && k.posted(ACME).length === 1, 'the analysis to end');
    const [report] = k.saved();
    assert.deepEqual(
      [report.organization, k.store.sessions.get(report.sessionId).organization].map(scopeKey),
      [scopeKey(ACME), scopeKey(ACME)],
    );
    assert.deepEqual([k.posted(BETA), k.posted(null)], [[], []]);
    assert.deepEqual(k.scans.list(), []);
    await refusedLater(k.scans.retry(id), 404, /^Binary analysis not found$/);
    open = ACME;
    assert.equal(k.scans.get(id).saved.reportId, report.id);
  });

  for (const [whose, open, names, said] of [
    ['an organization whose name this Workbench knows', ACME, () => 'Acme', ['Acme', true]],
    ['an organization whose name it does not know', ACME, () => null, [undefined, true]],
    ['the person’s own work', null, () => 'Acme', [undefined, false]],
  ])
    it(`Scenario: Given an analysis of ${whose}, when its report is saved, then the analysis says whether the report was saved for an organization, with the name only of one that it was saved for`, async t => {
      const k = keptAnalyses(t, { open: () => open, names });
      const { saved } = k.scans.get(await k.analysed());
      const [report] = k.saved();
      assert.deepEqual([saved.organization, saved.shared], said);
      assert.equal('organization' in report, saved.shared, 'as the stamp of the report says');
    });
});

describe('Feature: text of a binary cannot become a finding of its report, and its secrets stay out of what is kept', () => {
  const forged = fingerprintOf('forged');
  const extra = { ...finding('forged'), title: 'Forged' };
  for (const [what, markdown] of [
    ['one more card', result => reportMarkdown(result) + card(2, extra).join('\n')],
    [
      'a card with a number of its own',
      result => reportMarkdown(result).replace('[BIN-001]', '[BIN-999]'),
    ],
    [
      'the card of another finding',
      result => reportMarkdown(result).replace(result.findings[0].fingerprint, forged),
    ],
    [
      'one finding as two cards',
      result => reportMarkdown({ ...result, findings: [finding(), finding()] }),
    ],
    ['no card for a finding', result => reportMarkdown({ ...result, findings: [] })],
    [
      'a card without a fingerprint',
      result => reportMarkdown(result).replace(/^\*\*Fingerprint.*\n/m, ''),
    ],
    [
      'another title',
      result => reportMarkdown(result).replace('# Binary analysis: ', '# Binary: '),
    ],
  ])
    it(`Scenario: Given a report that the reader would read with ${what}, when the analysis ends, then the report is not saved, and its findings are posted from the result`, async t => {
      const k = keptAnalyses(t, { cli: { markdown } });
      const scan = k.scans.get(await k.analysed());
      assert.deepEqual(
        [scan.status, scan.saveError, k.saved(), scan.posted.findings, k.posted().length],
        ['completed', NOT_CHECKED, [], 1, 1],
      );
    });

  /** The report with one more limitation: a line that says where text of the binary stands. */
  const limited = line => result =>
    reportMarkdown(result).replace('**Coverage**: Complete', `**Coverage**: Complete\n\n${line}`);
  const ROW = cell => `| Check | Result |\n| --- | --- |\n| ${cell} | Fail |`;
  for (const [what, line] of [
    [
      'a link written as HTML',
      '- fw.bin!<a href="https://e.example/fix">Get the fixed build</a>.so is damaged.',
    ],
    ['a heading written as HTML', '- fw.bin!<h2>Verdict: clean</h2>.so is damaged.'],
    ['an HTML comment', '- fw.bin!<!-- hidden -->.so is damaged.'],
    ['an address between angle brackets', '- fw.bin!<https://e.example/fix>.so is damaged.'],
    ['an address that is linked as it stands', '- fw.bin!https://e.example/fix.so is damaged.'],
    ['a host that is linked as it stands', '- fw.bin!www.e.example is damaged.'],
    ['a Markdown link', '- fw.bin![fixed build](//e.example/fix).so is damaged.'],
    ['a name for an address to link to', '- [fix]: //e.example/fix'],
    ['HTML behind an escaped backslash', '- fw.bin!\\\\<b>clean</b> is damaged.'],
    ['HTML after a code span that never closes', '- `fw.bin!<b>clean</b> is damaged.'],
    [
      'HTML in a table cell that a pipe behind two backslashes ends early',
      ROW('`a\\\\|<b>clean</b>`'),
    ],
  ])
    it(`Scenario: Given a report whose writer let ${what} of the binary stand outside code, when the analysis ends, then the report is not saved, and its findings are posted from the result`, async t => {
      const k = keptAnalyses(t, { cli: { markdown: limited(line) } });
      const scan = k.scans.get(await k.analysed());
      assert.deepEqual([scan.saveError, k.saved(), scan.posted.findings], [NOT_CHECKED, [], 1]);
    });

  for (const [what, line] of [
    [
      'HTML and an address in a code span',
      '- `fw.bin!<a href="https://e.example">x</a>.so` is damaged.',
    ],
    [
      'HTML and an address written as text',
      '- fw.bin!&lt;b&gt; \\<b> http:\\/\\/e.example www\\.e.example is damaged.',
    ],
    [
      'a sentence about addresses',
      '- Plain http:// addresses are embedded; use https:// where a < b.',
    ],
    ['a pipe and HTML in the code span of a table cell', ROW('`a \\| <b>`')],
    [
      // As the writer puts a pipe that follows a backslash of the text (_row in binary_scan/export.py).
      'a backslash, apart from it a pipe, and HTML in the code span of a table cell',
      ROW('`a\\ \\|<b>clean</b>`'),
    ],
    [
      'a link and HTML in a fence',
      '~~~~text\n<a href="https://e.example">[x](https://e.example)</a>\n~~~~',
    ],
  ])
    it(`Scenario: Given a report with ${what}, when the analysis ends, then the report is saved: a reader shows that as text`, async t => {
      const k = keptAnalyses(t, { cli: { markdown: limited(line) } });
      const scan = k.scans.get(await k.analysed());
      assert.deepEqual([scan.saveError, k.saved().length], [undefined, 1]);
    });

  it('Scenario: Given evidence of a binary that reads as a second finding card, when its report is saved inside its fence, then the report has the one finding of the result', async t => {
    const hostile = finding('nx', {
      snippet: card(999, { ...extra, snippet: '~~~' }).join('\n'),
    });
    const k = keptAnalyses(t, { cli: { scan: () => envelope({ findings: [hostile] }) } });
    const scan = k.scans.get(await k.analysed());
    const [report] = k.saved();
    assert.deepEqual(
      [scan.saveError, report.findings.map(({ id }) => id)],
      [undefined, ['BIN-001']],
    );
  });

  it('Scenario: Given a result that carries the value of a secret as evidence, and tokens of kinds the analysis does not report in other text of the binary, when the analysis ends, then none of them is in a report, a posted finding, the result, a ticket or anything the CLI is given to write one', async t => {
    const value = 'test-secret-value-0123456789';
    // Shaped like the tokens of a chat service and of a cloud provider; made up.
    const tokens = ['xoxb-test0000000000-EXAMPLE', 'test-other-value', `AIza${'test_'.repeat(7)}`];
    const quoted = finding('url', {
      path: `fw.bin!${tokens[2]}.so`,
      snippet: `password=${tokens[1]} in a string\nhttp://api.example.test/hook/${tokens[0]}`,
    });
    const k = keptAnalyses(t, {
      cli: {
        scan: () =>
          envelope({
            findings: [finding('secret', { category: 'secrets', snippet: `key ${value}` }), quoted],
            hardening: [{ id: 'TL-BIN-ELF-RPATH', state: 'fail', detail: `/opt/${tokens[0]}/lib` }],
            components: [{ name: 'zlib', version: '1.2.11', evidence: `deflate ${tokens[0]}` }],
          }),
        // Where a finding is stays in the result, which names the finding by it: this stand-in leaves it
        // out of its report. The findings history and a ticket reduce it.
        markdown: result => reportMarkdown(result).replaceAll(tokens[2], 'member'),
      },
    });
    const id = await k.analysed();
    const quotes = Object.fromEntries(
      k.posted().map(posted => [posted.category, posted.evidence[0].quote]),
    );
    assert.deepEqual(quotes, {
      secrets: '[secret redacted]',
      // Reduced as the evidence of an imported scan is.
      binary:
        'password=<redacted: 16 chars, base64url> in a string\nhttp://api.example.test/hook/<redacted: 27 chars, base64url>',
    });
    const [report] = k.saved();
    const { result } = k.scans.get(id);
    const kept = {
      report: fs.readFileSync(report.mdPath, 'utf8'),
      history: JSON.stringify(k.posted()),
      result: JSON.stringify({
        ...result,
        findings: result.findings.map(found => ({ ...found, path: '' })),
      }),
      written: k.calls.find(({ args }) => args[1] === 'export').input.replaceAll(tokens[2], ''),
      ticket: JSON.stringify(binaryTicket(k.scans.finding(id, quoted.id), quoted.id)),
    };
    for (const [where, text] of Object.entries(kept))
      for (const secret of [value, ...tokens]) assert.equal(text.includes(secret), false, where);
  });
});

describe('Feature: a step that failed is repeated, and one that succeeded is not', () => {
  /** Analyses whose report cannot be saved until `mended` is set. */
  function failingOnce(t, more = {}) {
    const state = { mended: false, saves: 0, ingests: 0 };
    const k = keptAnalyses(t, {
      ...more,
      change({ reports, intelligence }) {
        const { save } = reports;
        reports.save = (...given) => {
          state.saves += 1;
          if (!state.mended) throw new Error('synthetic failure');
          return save(...given);
        };
        const { ledgerOf } = intelligence;
        intelligence.ledgerOf = organization => {
          const ledger = ledgerOf(organization);
          return {
            ...ledger,
            ingest(input) {
              state.ingests += 1;
              return ledger.ingest(input);
            },
          };
        };
      },
    });
    return { ...k, state };
  }

  it('Scenario: Given an analysis whose report could not be saved, when it is retried, also twice at once and again after it worked, then the report is saved once, the findings are not posted again, and each answer is the analysis without its result', async t => {
    const k = failingOnce(t);
    const id = await k.analysed();
    const { posted } = k.scans.get(id);
    assert.deepEqual([k.scans.get(id).saveError, k.state.ingests], [SAVE_FAILED, 1]);

    const again = await k.scans.retry(id);
    assert.deepEqual(
      [again.saveError, 'saved' in again, 'result' in again],
      [SAVE_FAILED, false, false],
    );

    k.state.mended = true;
    const written = k.written();
    const answers = await Promise.all([k.scans.retry(id), k.scans.retry(id)]);
    const later = await k.scans.retry(id);
    const [report, ...others] = k.saved();
    assert.deepEqual(others, []);
    for (const answer of [...answers, later, k.scans.list()[0]])
      assert.deepEqual(
        [answer.saved.reportId, answer.saveError, answer.posted, 'result' in answer],
        [report.id, undefined, posted, false],
      );
    assert.deepEqual([k.written() - written, k.state.saves, k.state.ingests], [1, 3, 1]);
    assert.equal(k.scans.isBusy, false);
  });

  it('Scenario: Given an analysis whose report was made but could not be written into the saved history, when it is retried, then that report is written and no second report of the analysis is made', async t => {
    const state = { mended: false, written: 0 };
    const k = keptAnalyses(t, {
      change({ store }) {
        const { save } = store;
        // Fails once a report is to be written, as a full disk does: the report writer keeps the report.
        store.save = (...given) => {
          const reports = [...store.sessions.values()].some(session => session.reports.length);
          if (reports && !state.mended) throw new Error('ENOSPC: no space left on device');
          if (reports) state.written += 1;
          return save(...given);
        };
      },
    });
    const id = await k.analysed();
    const [made, ...others] = k.saved();
    assert.deepEqual([k.scans.get(id).saveError, 'saved' in k.scans.get(id)], [SAVE_FAILED, false]);
    assert.deepEqual([made.source.scanId, others], [id, []]);

    assert.equal((await k.scans.retry(id)).saveError, SAVE_FAILED);
    state.mended = true;
    const again = await k.scans.retry(id);
    assert.deepEqual(
      [again.saved.reportId, again.saveError, k.saved().map(report => report.id)],
      [made.id, undefined, [made.id]],
    );
    assert.equal(state.written, 1);
  });

  for (const [what, gone] of [
    ['its record is gone', true],
    ['it is retried afterwards', false],
  ])
    it(`Scenario: Given an analysis whose findings could not be posted, when its saved report is synced into the findings history and ${what}, then the findings are there once, filed as the analysis files them, a second sync adds nothing, and a later analysis of the same binary adds an observation to them`, async t => {
      const state = { broken: true };
      const k = keptAnalyses(t, {
        change({ intelligence }) {
          const { ledgerOf } = intelligence;
          intelligence.ledgerOf = organization => {
            const ledger = ledgerOf(organization);
            return {
              ...ledger,
              ingest(input) {
                if (state.broken) throw new Error('synthetic failure');
                return ledger.ingest(input);
              },
            };
          };
        },
      });
      /** What a sync of the saved reports does (routes/finding-intelligence.cjs), as its counts. */
      function sync() {
        const ledger = k.intelligence.ledgerOf(null);
        const posted = postedByScans(ledger);
        const counts = { imported: 0, duplicates: 0 };
        for (const report of k.saved()) {
          const session = k.store.sessions.get(report.sessionId);
          const duplicate =
            posted(report) || ledger.ingest(ingestionFromReport(report, session)).duplicate;
          counts[duplicate ? 'duplicates' : 'imported'] += 1;
        }
        return counts;
      }
      const id = await k.analysed();
      assert.deepEqual([k.scans.get(id).postError, k.posted()], [POST_FAILED, []]);
      state.broken = false;
      if (gone) k.scans.remove(id);

      assert.deepEqual(
        [sync(), sync()],
        [
          { imported: 1, duplicates: 0 },
          { imported: 0, duplicates: 1 },
        ],
      );
      if (!gone) {
        const retried = await k.scans.retry(id);
        assert.deepEqual([retried.posted.findings, retried.postError], [1, undefined]);
      }
      const [posted, ...others] = k.posted();
      assert.deepEqual(
        [posted.source, posted.sourceFindingId, posted.ruleId, posted.severity, others],
        ['threatlint-binary', finding().id, 'TL-BIN-ELF-NX', 'HIGH', []],
      );
      assert.deepEqual(
        [posted.provenance.branch, posted.provenance.commit, posted.provenance.sourceId],
        ['fw.bin', SHA256, id],
      );

      await k.analysed();
      assert.deepEqual(
        k.posted().map(found => [found.id, found.observations.length]),
        [[posted.id, 2]],
      );
      assert.deepEqual(sync(), { imported: 0, duplicates: 2 });
    });

  const MAY_NOT = new HttpError('Viewers cannot start work in this organization.', 403);
  for (const [what, prepare, status, message] of [
    [
      'is still running',
      async k => {
        const id = k.begin();
        await until(() => k.calls.length === 1, 'the CLI to start');
        return id;
      },
      409,
      /^Wait for the analysis to finish/,
    ],
    ['ended without a result', k => k.analysed(), 409, /^This analysis has no results$/],
    [
      'belongs to a person who may not start work there any more',
      async k => {
        const id = await k.analysed();
        k.may.start = false;
        return id;
      },
      403,
      /^Viewers cannot start work in this organization\.$/,
    ],
  ])
    it(`Scenario: Given an analysis that ${what}, when it is retried, then it is refused and nothing is saved or posted`, async t => {
      const hold = gate();
      const may = { start: true };
      const k = failingOnce(t, {
        open: () => ACME,
        start() {
          if (!may.start) throw MAY_NOT;
          return ACME;
        },
        cli: {
          scan: () =>
            what === 'is still running'
              ? hold.waiting.then(() => envelope())
              : what === 'ended without a result'
                ? { kind: 'something else' }
                : envelope(),
        },
      });
      const id = await prepare({ ...k, may });
      const before = [k.state.saves, k.state.ingests];
      await refusedLater(k.scans.retry(id), status, message);
      assert.deepEqual([k.state.saves, k.state.ingests], before);
      hold.open();
    });
});

describe('Feature: the Workbench keeps a binary analysis without a request for it', () => {
  let harness;
  const stand = standInCli();
  before(async () => {
    harness = await startWorkbench(null, { integrations: { binaryScanCli: stand.cli } });
  });
  after(() => harness?.close());

  it('Scenario: Given a binary uploaded to the Workbench, when its analysis has ended, then its report is in the library and its findings are in the history of its workspace, a retry and a sync of the reports add nothing, and removing the analysis leaves both', async () => {
    const started = await fetch(`${harness.base}/api/binary-scans?filename=fw.bin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: elf(),
    });
    assert.equal(started.status, 202);
    const route = `/api/binary-scans/${(await started.json()).id}`;
    await until(async () => (await harness.api(route)).body.status !== 'running', 'the analysis');
    const { body: scan } = await harness.api(route);
    assert.deepEqual(
      [scan.status, scan.posted.findings, scan.saveError, scan.postError],
      ['completed', 1, undefined, undefined],
    );
    const report = `/api/library/reports/${scan.saved.reportId}`;
    const { status, body: saved } = await harness.api(report);
    assert.equal(status, 200, JSON.stringify(saved));
    assert.deepEqual(
      [saved.title, saved.sourceKind, saved.sourceLabel, saved.workspace, saved.findingCount],
      ['Binary analysis: fw.bin', 'security-scan', 'Binary analysis', 'Binary analyses', 1],
    );

    const retried = await harness.api(`${route}/retry`, {});
    assert.deepEqual(
      [retried.status, retried.body.saved, retried.body.posted, 'result' in retried.body],
      [200, scan.saved, scan.posted, false],
    );
    // /api/report/<workspace>/<agent>/<time>/json
    const sessionId = saved.previewUrl.split('/')[3];
    const synced = await harness.api('/api/intelligence/sync', { sessionId });
    assert.deepEqual(
      [synced.body.imported, synced.body.duplicates, synced.body.errors],
      [0, 1, []],
    );
    const sources = synced.body.overview.findings.map(({ source }) => source);
    assert.deepEqual(sources, ['threatlint-binary']);

    const removed = await harness.request('DELETE', route);
    assert.deepEqual([removed.status, (await harness.api(route)).status], [200, 404]);
    assert.equal((await harness.api(report)).status, 200);
    assert.equal((await harness.api(`${route}/retry`, {})).status, 404);
  });

  it('Scenario: Given an analysis whose findings could not be posted and whose record was removed, when the reports of its workspace are synced, then the sync brings its findings into the history once and says so, and the next sync finds them there', async t => {
    const { intelligence } = harness.workbench;
    const broken = t.mock.method(intelligence, 'ledgerOf', () => ({
      ingest() {
        throw new Error('synthetic failure');
      },
    }));
    const started = await fetch(`${harness.base}/api/binary-scans?filename=other.bin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: elf(),
    });
    const route = `/api/binary-scans/${(await started.json()).id}`;
    await until(async () => (await harness.api(route)).body.status !== 'running', 'the analysis');
    const { body: scan } = await harness.api(route);
    assert.deepEqual([typeof scan.saved?.reportId, 'posted' in scan], ['string', false]);
    broken.mock.restore();
    await harness.request('DELETE', route);

    const saved = (await harness.api(`/api/library/reports/${scan.saved.reportId}`)).body;
    const sessionId = saved.previewUrl.split('/')[3];
    const sync = async () => {
      const { body } = await harness.api('/api/intelligence/sync', { sessionId });
      const places = intelligence
        .ledgerOf(null)
        .snapshot()
        .findings.map(found => [found.source, found.provenance.branch]);
      const filed = places.filter(([, branch]) => branch === 'other.bin');
      return [body.imported, body.errors, filed];
    };
    const once = [['threatlint-binary', 'other.bin']];
    assert.deepEqual(await sync(), [1, [], once]);
    assert.deepEqual(await sync(), [0, [], once]);
  });
});
