'use strict';

/**
 * Stand-ins for the Threatlint CLI of a binary analysis: what `binary-scan scan` prints for one binary,
 * and the Markdown `binary-scan export --format markdown` writes of a result. No Python starts.
 *
 * reportMarkdown() follows the structure of to_markdown() in src/threatlint/binary_scan/export.py as far
 * as the report reader reads it (the title, one card for each of the first 500 findings with its
 * heading, facts, fingerprint and evidence); tests/test_binary_scan_export.py pins the real text.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createBinaryScans } = require('../../lib/binary-scan.cjs');
const { createBinaryScanFiling } = require('../../lib/binary-scan-filing.cjs');
const { createReportWriter } = require('../../lib/report-writer.cjs');
const { createScopedIntelligence } = require('../../lib/scoped-intelligence.cjs');
const { createStore } = require('../../lib/store.cjs');
const { createWorkScope } = require('../../lib/work-scope.cjs');
const { convertToPdf } = require('./pdf.cjs');
const { until } = require('./wait.cjs');

const SHA256 = 'ab'.repeat(32);
/** A fingerprint as the analysis makes one: 64 hexadecimal characters. A finding's id is its start. */
const fingerprintOf = seed => crypto.createHash('sha256').update(String(seed)).digest('hex');

function finding(seed = 'nx', changes = {}) {
  const fingerprint = fingerprintOf(seed);
  return {
    id: fingerprint.slice(0, 24),
    fingerprint,
    category: 'binary',
    source: 'threatlint-binary',
    ruleId: 'TL-BIN-ELF-NX',
    title: 'The stack is executable',
    severity: 'HIGH',
    confidence: 'PATTERN_MATCH',
    path: 'fw.bin',
    line: 1,
    snippet: 'PT_GNU_STACK flags RWE',
    impact: 'Injected data on the stack can run as code.',
    recommendation: 'Link with -z noexecstack.',
    cwe: ['CWE-693'],
    ...changes,
  };
}

/** The result of one analysis; `changes` replace its top-level fields. */
function envelope(changes = {}) {
  return {
    schemaVersion: 1,
    kind: 'binary-scan',
    status: 'completed',
    observedAt: '2026-12-29T10:00:00Z',
    subject: { name: 'fw.bin', sha256: SHA256, bytes: 64, format: 'elf' },
    hardening: [],
    components: [],
    findings: [finding()],
    coverage: { status: 'complete', limitations: [] },
    summary: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0, UNKNOWN: 0 },
    engine: { id: 'threatlint-binary', version: '0.0.0' },
    ...changes,
  };
}

const TITLE_CASE = value => `${value[0]}${value.slice(1).toLowerCase()}`;
/** The card of the finding at `number`. */
function card(number, item) {
  // Longer than any run of tildes in the evidence, as the CLI makes it: nothing inside closes it.
  const runs = String(item.snippet).match(/~+/g) || [];
  const fence = '~'.repeat(Math.max(4, ...runs.map(run => run.length + 1)));
  return [
    `## [BIN-${String(number).padStart(3, '0')}] \u2014 ${item.title}`,
    '',
    `**Severity**: ${TITLE_CASE(item.severity)}`,
    '**Confidence**: Pattern match',
    `**Location**: \`${item.path}\``,
    `**Rule**: \`${item.ruleId}\``,
    `**CWE**: ${item.cwe?.join(', ') || '-'}`,
    `**Fingerprint**: \`${item.fingerprint}\``,
    `**Impact**: ${item.impact}`,
    '',
    '### Evidence',
    '',
    `- Location: \`${item.path}\``,
    '',
    `${fence}text`,
    item.snippet,
    fence,
    '',
    `**Remediation**: ${item.recommendation}`,
    '',
  ];
}
function reportMarkdown(result) {
  return [
    `# Binary analysis: ${result.subject.name}`,
    '',
    `**File name**: \`${result.subject.name}\``,
    `**SHA-256**: \`${result.subject.sha256}\``,
    '',
    '## Findings',
    '',
    ...(result.findings.length ? [] : ['No findings.', '']),
    ...result.findings.slice(0, 500).flatMap((item, index) => card(index + 1, item)),
    '## Coverage and limitations',
    '',
    '**Coverage**: Complete',
    '',
  ].join('\n');
}

const answered = (stdout, more = {}) => ({ code: 0, stdout, stderr: '', ...more });

/** The envelope of a binary with the name the CLI was given for it (--name), as the analysis answers it. */
const named = ({ args }) => envelope({ subject: { ...envelope().subject, name: args.at(-1) } });

/**
 * A CLI that records its calls. scan: what `binary-scan scan` answers, the envelope of a binary with the
 * name it was given by default. markdown: the text `binary-scan export --format markdown` writes of the
 * result it is given, reportMarkdown by default. Each may be a function of the call, may return a
 * promise, and may throw.
 */
function standInCli({ scan = named, markdown = reportMarkdown } = {}) {
  const calls = [];
  async function cli(args, given = {}) {
    calls.push({ args, ...given });
    if (args[1] === 'scan') return answered(JSON.stringify(await scan({ args, ...given })));
    const { result } = JSON.parse(given.input);
    const text = await markdown(result);
    return answered(
      JSON.stringify({
        contentType: 'text/markdown',
        filename: `threatlint-binary-${result.subject.sha256.slice(0, 12)}.md`,
        encoding: 'base64',
        body: Buffer.from(text).toString('base64'),
      }),
    );
  }
  return { cli, calls };
}

/** The first bytes of an ELF file: enough for an upload that no stand-in parses. */
const elf = (size = 64) => Buffer.concat([Buffer.from('\u007fELF'), Buffer.alloc(size, 7)]);

/**
 * Analyses that keep their report and findings as the Workbench does: a store, a report writer and the
 * findings histories of a folder that goes with the test, over a stand-in CLI.
 *
 *   open, endsWork, start   whose work it is (work-scope.cjs); one person's own by default
 *   cli                     what standInCli() takes
 *   change(parts)           may replace functions of { store, reports, intelligence } before they are used
 *   names(organization)     the name of an organization as this Workbench knows it; none by default
 */
function keptAnalyses(
  t,
  { open = () => null, endsWork, start, cli, change, names, ...options } = {},
) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-binary-kept-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const work = createWorkScope({ current: open, start: start || (() => open()), endsWork });
  const store = createStore(directory);
  const reports = createReportWriter(store, { convertToPdf, workContext: work.start });
  const intelligence = createScopedIntelligence({ directory, work });
  change?.({ store, reports, intelligence });
  const stand = standInCli(cli);
  const scans = createBinaryScans({
    integrations: { binaryScanCli: stand.cli },
    work,
    filing: createBinaryScanFiling({
      store,
      reports,
      ledgerOf: organization => intelligence.ledgerOf(organization),
      ...(names ? { organizationName: names } : {}),
    }),
    ...options,
  });
  t.after(() => scans.close());
  const begin = (filename = 'fw.bin', content = elf()) => scans.start({ filename, content }).id;
  const ended = id => until(() => scans.get(id).status !== 'running', 'the analysis to end');
  return {
    ...{ directory, work, store, reports, intelligence, scans, calls: stand.calls, begin, ended },
    /** The id of an analysis that has ended. */
    async analysed(...upload) {
      const id = begin(...upload);
      await ended(id);
      return id;
    },
    /** Every saved report of the store, oldest first. */
    saved: () => [...store.sessions.values()].flatMap(session => session.reports),
    /** The findings in the findings history of organization, or of the person's own work. */
    posted: (organization = null) => intelligence.ledgerOf(organization).snapshot().findings,
    /** How often the CLI was asked for the Markdown of a report. */
    written: () => stand.calls.filter(({ args }) => args[1] === 'export').length,
  };
}

module.exports = {
  keptAnalyses,
  SHA256,
  fingerprintOf,
  finding,
  envelope,
  card,
  reportMarkdown,
  answered,
  standInCli,
  elf,
};
