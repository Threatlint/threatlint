'use strict';

/**
 * What is kept of a finished binary analysis (binary-scan.cjs asks for both when an analysis ends, and
 * again when a person retries a step that failed). The binary itself is never here: only its result.
 *
 *   save({ id, organization, result, markdown })   the report, in the report library, through the report
 *       writer every other report is saved with: Markdown and PDF, the library entry, and the stamp of the
 *       organization the analysis was started in, so that its members get it as they get every report
 *       (report-writer.cjs). Each analysis saves a report of its own, as each scan report upload does: a
 *       second analysis of the same binary is a second report. One analysis has one report: a save that
 *       is repeated after the report was made answers that report and makes no other. Answers
 *       { reportId, shared, organization }: shared says whether the report carries the stamp of an
 *       organization, so that its library gives it to the members; organization is that organization's
 *       name when this Workbench knows it, or null.
 *   post({ id, organization, result })   the findings, in the findings history of that organization
 *       (scoped-intelligence.cjs ledgerOf), as a finished security scan posts its own. Answers { findings }.
 *
 * Both are for the organization the analysis was started in, whichever is open when they run.
 *
 * A saved report can also bring its findings into the history when its analysis could not (the post
 * failed and the record of the analysis is gone): reportIngestion() makes of the report what post() makes
 * of the result, so the findings are the same ones whichever way they came, and postedByItsScan() says
 * whether the history has them already (finding-intelligence-ingestion.cjs uses both for a sync).
 *
 * The report is the Markdown the Threatlint CLI wrote from the result (`binary-scan export --format
 * markdown`), and its text comes from the binary. Before it is saved it is read as the report reader will
 * read it: it must hold one finding card for each finding of the result (the first 500), numbered in a
 * row, each with the fingerprint of a finding of the result and none twice. A report in which text of
 * the binary reads as one more finding, or as another one, is not saved.
 *
 * The same check keeps text of the binary from becoming something a reader acts on. The report is shown
 * as HTML by the report reader and laid out as a PDF, and its writer puts every text of the binary in a
 * code span or a fence, or writes it so that it stays text. Should it ever miss a case, the report is
 * not saved: outside code it must hold no HTML, no link, no image and no address that a reader turns
 * into a link (inert()).
 *
 * The findings history files a finding under a repository, a branch and a revision. A binary has none:
 * its findings are filed under the workspace that holds the reports of binary analyses, with the name of
 * the binary as the branch and its SHA-256 as the revision. A second analysis of the same binary (the
 * same name and SHA-256) therefore finds the same findings and adds an observation to each; it makes no
 * second finding. Only what a finding of the result carries is stored, clipped to what the history
 * takes, with secret values in its text reduced as the evidence of an imported scan is
 * (scan-import/redaction.cjs); the evidence of a secret finding is never stored.
 *
 * Every refusal is an HttpError with a plain sentence. Nothing else that goes wrong is worded here: the
 * caller shows a fixed sentence for it, never a path or the text of an error.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { HttpError } = require('./http.cjs');
const { parseReport, field } = require('./reports.cjs');
const { structure } = require('./finding-disposition.cjs');
const { sameScope } = require('./work-scope.cjs');
const { redactText } = require('./scan-import/redaction.cjs');
const { ENGINE, idOf, SHA256, SCAN_ID } = require('./binary-scan-ticket.cjs');

/** The reports are saved under this agent: the one whose reports are findings of a scan. */
const AGENT_ID = 'appsec-vulnerability-scanner';
const LABEL = 'Binary analysis';
/** Among the kinds the shared library knows (data/library-model.cjs SOURCE_KINDS): a new one needs a migration. */
const SOURCE_KIND = 'security-scan';
const SCANNER = 'Threatlint binary analysis';
const WORKSPACE = 'Binary analyses';
const SESSION_KIND = 'binary-scan';
/** As MAX_PDF_FINDINGS in src/threatlint/binary_scan/export.py: the cards a report holds. */
const MAX_CARDS = 500;
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN'];
const REDACTED = '[secret redacted]';

const NOT_CHECKED =
  'The report of this analysis could not be checked against its findings and was not saved.';
/** What the report writer says when the saved history is full (report-writer.cjs). */
const NO_ROOM =
  'The saved history has no room for this report. Delete reports you no longer need, then try again.';
const HISTORY_FULL = 'The findings history has no room for these findings.';

/** What the ledger says when an ingestion is there already with other content (finding-intelligence.cjs). */
const ALREADY_THERE = /already ingested with different content/;

const string = value => (typeof value === 'string' ? value : '');
/** At most `limit` characters of a text, without what the findings history refuses. */
const clipped = (value, limit) => string(value).replaceAll('\u0000', ' ').trim().slice(0, limit);

/** A character that a backslash before it makes plain text (CommonMark: ASCII punctuation). */
const ESCAPABLE = /[!-/:-@[-`{-~]/;
/**
 * What a reader makes more than text of: the start of an HTML tag, comment or instruction (also of
 * <https://…>), a link or image target, and an address that is linked as it stands.
 */
const ACTIVE = /<[A-Za-z/!?]|\]\(|(?:\b(?:https?|ftp):\/\/|\bwww\.)[^\s<]/i;
/** A line that gives a name to an address, for [name] elsewhere to link to; also as an item of a list. */
const DEFINITION = /^\s*(?:(?:[-*+]|\d+[.)])\s+|>\s*)*\[[^\]]*\]:/;

/** One line of Markdown without its code spans and its escaped characters: each is a space here. */
function outsideCode(line) {
  let plain = '';
  for (let at = 0; at < line.length;) {
    if (line[at] === '\\' && ESCAPABLE.test(line[at + 1] ?? '')) {
      plain += ' ';
      at += 2;
      continue;
    }
    const ticks = /^`+/.exec(line.slice(at))?.[0];
    if (!ticks) {
      plain += line[at];
      at += 1;
      continue;
    }
    // A code span ends at the next run of as many backticks; without one the backticks are text.
    let close = -1;
    for (const run of line.slice(at + ticks.length).matchAll(/`+/g))
      if (run[0].length === ticks.length) {
        close = at + ticks.length + run.index;
        break;
      }
    plain += close < 0 ? ticks : ' ';
    at = close < 0 ? at + ticks.length : close + ticks.length;
  }
  return plain;
}

/**
 * The cells of a table row, as the reader splits them before it reads any code span: at each | that
 * an even number of backslashes precedes. Any other line is one cell.
 */
function cells(line) {
  if (!line.trimStart().startsWith('|')) return [line];
  const parts = [];
  let from = 0;
  for (let at = 0, slashes = 0; at < line.length; at += 1) {
    if (line[at] === '|' && slashes % 2 === 0) {
      parts.push(line.slice(from, at));
      from = at + 1;
    }
    slashes = line[at] === '\\' ? slashes + 1 : 0;
  }
  return [...parts, line.slice(from)];
}

/**
 * Whether a reader shows the report as text and nothing else: outside its fences and code spans it has
 * no HTML, no link or image, no address that is linked as it stands, and no line that defines a link.
 */
function inert(markdown) {
  return structure(markdown.replaceAll('\r\n', '\n'))
    .split('\n')
    .every(
      line => !DEFINITION.test(line) && cells(line).every(cell => !ACTIVE.test(outsideCode(cell))),
    );
}

/**
 * Refuses a report that the reader would not read as the findings of result, or would show as more than
 * text: see the top of this file. markdown is the text `binary-scan export --format markdown` wrote.
 */
function checkReport(markdown, result) {
  const expected = new Set(result.findings.slice(0, MAX_CARDS).map(finding => finding.id));
  const cards = parseReport(markdown, AGENT_ID).findings;
  const seen = new Set();
  const matches =
    inert(markdown) &&
    markdown.startsWith('# Binary analysis: ') &&
    cards.length === expected.size &&
    cards.every((card, index) => {
      const fingerprint = field(card.body, 'Fingerprint');
      const id = SHA256.test(fingerprint) ? idOf(fingerprint) : '';
      const numbered = card.id === `BIN-${String(index + 1).padStart(3, '0')}`;
      if (!numbered || !expected.has(id) || seen.has(id)) return false;
      seen.add(id);
      return true;
    });
  if (!matches) throw new HttpError(NOT_CHECKED, 500);
}

/** One finding of a result as the findings history takes it: only these fields, each bounded. */
function ledgerFinding(finding) {
  const severity = string(finding.severity).toUpperCase();
  const secret = finding.category === 'secrets';
  return {
    id: finding.id,
    fingerprint: clipped(finding.fingerprint, 200) || finding.id,
    source: ENGINE,
    category: clipped(finding.category, 100) || 'binary',
    ruleId: clipped(finding.ruleId, 300) || 'TL-BIN',
    title: redactText(clipped(finding.title, 900)).slice(0, 1000) || 'Binary finding',
    severity: SEVERITIES.includes(severity) ? severity : 'UNKNOWN',
    confidence: clipped(finding.confidence, 100) || 'PATTERN_MATCH',
    // Where the finding is can be the name of a file inside an archive, which is text of the binary too.
    path: redactText(clipped(finding.path, 1900)).slice(0, 2000),
    line: Number.isSafeInteger(finding.line) && finding.line >= 1 ? finding.line : 1,
    snippet: secret ? REDACTED : redactText(clipped(finding.snippet, 8000)).slice(0, 12000),
    recommendation: redactText(clipped(finding.recommendation, 8000)).slice(0, 12000),
  };
}

/** The result of an analysis as one ingestion of the findings history, filed under session. */
function ingestionOf(id, result, session) {
  const { name, sha256 } = result.subject;
  const observed = Date.parse(string(result.observedAt));
  const coverage = result.coverage || {};
  return {
    repo: { id: session.repoPath, name: WORKSPACE },
    sessionId: session.id,
    // The place of a finding: there is no repository, so the binary's name and SHA-256 stand for it.
    branch: clipped(name, 500) || 'binary',
    commit: sha256,
    contentDigest: `sha256:${sha256}`,
    source: ENGINE,
    sourceId: id,
    origin: 'local-scan',
    ...(Number.isFinite(observed) && observed >= 0 ? { observedAt: observed } : {}),
    coverage: {
      status: ['complete', 'partial'].includes(coverage.status) ? coverage.status : 'unknown',
      scope: `Binary analysis of ${clipped(name, 200) || 'binary'} (SHA-256 ${sha256})`,
      limitations: (Array.isArray(coverage.limitations) ? coverage.limitations : [])
        .slice(0, 50)
        .map(item => clipped(item, 2000)),
    },
    findings: result.findings.map(ledgerFinding),
  };
}

/** Whether report is the saved report of a binary analysis, with what its findings are filed under. */
const isBinaryReport = report =>
  report?.source?.engine === ENGINE &&
  SHA256.test(report.source.sha256) &&
  SCAN_ID.test(string(report.source.scanId));

/**
 * Whether the findings of the saved report of a binary analysis are in the findings history already,
 * posted by its analysis or by an earlier sync. False for every other report, and for a report whose
 * analysis could not post them: that one is ingested (reportIngestion). ingestions() answers the
 * ingestions of the history the report belongs to, and is asked only for the report of an analysis.
 */
function postedByItsScan(report, ingestions) {
  if (!isBinaryReport(report)) return false;
  return ingestions().some(
    ({ provenance }) =>
      provenance?.source === ENGINE && provenance.sourceId === report.source.scanId,
  );
}

/**
 * The saved report of a binary analysis as the ingestion its analysis posts (ingestionOf): the same
 * workspace, name, SHA-256, source and analysis, and for each card the fingerprint and the rule of its
 * finding. So a finding that comes from the report is the one its analysis, or a later analysis of the
 * same binary, posts, never a second one. A report holds the first MAX_CARDS findings and less of each
 * than the result did: its coverage says so. Null for any other report.
 */
function reportIngestion(report, session) {
  if (!isBinaryReport(report)) return null;
  const { scanId, sha256 } = report.source;
  const name = clipped(report.source.name, 500) || 'binary';
  const cards = Array.isArray(report.findings)
    ? report.findings
    : parseReport(string(report.markdown), AGENT_ID).findings;
  const findings = cards.flatMap(card => {
    const body = string(card.body);
    const fingerprint = field(body, 'Fingerprint');
    if (!SHA256.test(fingerprint)) return [];
    return [
      ledgerFinding({
        id: idOf(fingerprint),
        fingerprint,
        ruleId: field(body, 'Rule'),
        title: card.title,
        severity: card.severity,
        confidence: field(body, 'Confidence').toUpperCase().replace(/\s+/g, '_'),
        path: field(body, 'Location'),
        recommendation: field(body, 'Remediation'),
      }),
    ];
  });
  return {
    repo: { id: session.repoPath, name: WORKSPACE },
    sessionId: session.id,
    branch: name,
    commit: sha256,
    contentDigest: `sha256:${sha256}`,
    source: ENGINE,
    sourceId: scanId,
    origin: 'saved-report',
    observedAt: report.timestamp,
    coverage: {
      status: 'unknown',
      scope: `Binary analysis of ${name.slice(0, 200)} (SHA-256 ${sha256})`,
      limitations: [
        `Taken from the saved report of the analysis, which holds at most its first ${MAX_CARDS} findings and not their evidence.`,
      ],
    },
    findings,
  };
}

/**
 * store and reports are the real ones, not those of the scope open now (work-scope.cjs): an analysis is
 * kept for its own organization. ledgerOf(organization) answers that organization's findings history.
 * organizationName(organization), when given, answers the name of that organization as this Workbench
 * knows it, or null.
 */
function createBinaryScanFiling({ store, reports, ledgerOf, organizationName = () => null }) {
  /** The workspace that holds organization's reports of binary analyses, made when the first is kept. */
  function workspace(organization) {
    const existing = [...store.sessions.values()].find(
      session =>
        session.provenance?.kind === SESSION_KIND &&
        sameScope(session.organization, organization) &&
        fs.existsSync(session.repoPath),
    );
    if (existing) return existing;
    // An empty folder: the reports of a workspace need one, and nothing of a binary is ever in it.
    const directory = store.directory
      ? path.join(store.directory, 'binary-scans')
      : fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-binary-scans-'));
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    return store.sessions.get(
      store.create(directory, false, null, organization, {
        kind: SESSION_KIND,
        repository: WORKSPACE,
      }),
    );
  }

  /** The report that was made of the analysis `id` for organization, or undefined. */
  const reportOf = (id, organization) =>
    [...store.sessions.values()]
      .filter(session => sameScope(session.organization, organization))
      .flatMap(session => session.reports)
      .find(report => report.source?.engine === ENGINE && report.source.scanId === id);

  /** What save() answers for a report: see the top of this file. */
  const answer = (report, organization) => ({
    reportId: report.id,
    shared: Boolean(report.organization),
    organization: report.organization ? (organizationName(organization) ?? null) : null,
  });

  async function save({ id, organization = null, result, markdown }) {
    checkReport(markdown, result);
    // Made by an earlier save that failed after it: the report writer keeps such a report for the next
    // save of the store, which is this one. A second report of the same analysis is never made.
    const made = reportOf(id, organization);
    if (made) {
      store.save();
      return answer(made, organization);
    }
    const { name, sha256 } = result.subject;
    try {
      const report = await reports.save(AGENT_ID, markdown, workspace(organization).id, {
        title: `Binary analysis: ${name}`,
        label: LABEL,
        // engine and sha256 are what a ticket from this report is remembered by (binary-scan-ticket.cjs).
        source: { kind: SOURCE_KIND, scanner: SCANNER, engine: ENGINE, scanId: id, sha256, name },
        context: organization,
      });
      return answer(report, organization);
    } catch (error) {
      if (error?.message === NO_ROOM) throw new HttpError(NO_ROOM, 507);
      throw error;
    }
  }

  function post({ id, organization = null, result }) {
    const ingestion = ingestionOf(id, result, workspace(organization));
    try {
      ledgerOf(organization).ingest(ingestion);
    } catch (error) {
      if (/capacity reached/.test(String(error?.message))) throw new HttpError(HISTORY_FULL, 507);
      // A sync of the saved report brought the findings of this analysis in before this could: they
      // are the same findings (reportIngestion), and they are there.
      if (!ALREADY_THERE.test(String(error?.message))) throw error;
    }
    return { findings: ingestion.findings.length };
  }

  return { save, post };
}

module.exports = {
  createBinaryScanFiling,
  checkReport,
  ingestionOf,
  reportIngestion,
  postedByItsScan,
  AGENT_ID,
  MAX_CARDS,
};
