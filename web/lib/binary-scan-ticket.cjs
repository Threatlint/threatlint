'use strict';

/**
 * The text of the ticket that one finding of a binary analysis is sent to a tracker as. Every part of
 * it that comes from the binary (the file name, a member path, the evidence, and whatever the analysis
 * wrote around them) is attacker-controlled, and a tracker renders what it is sent: GitHub and
 * DefectDojo as Markdown. So the ticket is written here, never taken from a browser:
 *
 * - Outside the code fence each value is one line behind a fixed label, without control characters or
 *   characters that hide or reorder text, and without what a tracker turns into a mention, a link,
 *   an issue reference, HTML, a character reference or a heading.
 * - The evidence is inside a code fence that is longer than any run of backticks in it, so nothing in
 *   it can close the fence.
 *
 * The reference of the ticket is the binary's SHA-256 and the finding's id, not the analysis and not the
 * name the file was uploaded under: a second analysis of the same binary finds the ticket that the first
 * one opened (routes/management.cjs). Whoever has the binary can work that reference out, so a ticket
 * says `predictable`, and the route adds a random code of the ticket's own to its reference line.
 *
 * One reference, whichever way the ticket is asked for. Every finished analysis is also saved as a report
 * (binary-scan-filing.cjs), and "Push findings" of the reader opens tickets from a saved report. A ticket
 * from that report is remembered by the same reference as one from the analysis (savedReportKey), not by
 * the report: so the two ways open one ticket for a finding, in either order, whether or not the report
 * could be saved, and also from the report of a later analysis of the same binary. That holds for the
 * report as this Workbench saved it, in the ticket journal of this Workbench or organization. A copy of
 * the report that another member's library hands out keeps the kind of its source only (report-library.cjs
 * publicSource, working-copies.cjs): a ticket from such a copy is remembered by the copy, as for every
 * other report.
 *
 * Secret values in what a ticket quotes of the binary (the evidence, and the place of the finding, which
 * can be the name of a file inside an archive) are reduced as in the evidence of an imported scan
 * (scan-import/redaction.cjs), as the findings history has them. The evidence of the result a ticket is
 * written from is reduced already (binary-scan.cjs envelopeOf); it is reduced here again. The title, the
 * impact and the recommendation are sentences of the analysis, not text of the binary.
 */
const { SEVERITY_LEVELS } = require('./trackers/shared.cjs');
const { field } = require('./reports.cjs');
const { redactText } = require('./scan-import/redaction.cjs');

const SHA256 = /^[0-9a-f]{64}$/;
const FINDING_ID = /^[0-9a-f]{24}$/;
/** What the source of a saved report says when it is the report of a binary analysis. */
const ENGINE = 'threatlint-binary';
/** The id of a finding is the start of its fingerprint (src/threatlint/security_scanner/normalize.py). */
const idOf = fingerprint => fingerprint.slice(0, 24);
const referenceOf = sha256 => `binary-${sha256}`;
const SCAN_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** Control characters, and the characters that hide, join or reorder text (also the tag characters). */
const HIDDEN =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff\ufff9-\ufffb\u{e0000}-\u{e007f}]/gu;
/** The same, but a line break stays one: the evidence keeps its lines. */
const HIDDEN_IN_LINES =
  /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff\ufff9-\ufffb\u{e0000}-\u{e007f}]/gu;
const LIMITS = Object.freeze({
  title: 200,
  name: 200,
  path: 300,
  rule: 200,
  prose: 2000,
  evidence: 8000,
  weaknesses: 8,
});

const string = value => (typeof value === 'string' ? value : '');
/** The first `limit` characters of a string, with no half of a character pair left at the cut. */
const clipped = (value, limit) => string(value).slice(0, limit).toWellFormed();

/**
 * One line of plain text for a place outside the code fence. What is replaced, and why:
 * `&` no character reference, `@` no mention, a backtick no code span, `<` and `>` no HTML or
 * autolink, `[` and `]` no link or image, `#` no heading or issue reference, `://` and `www.` no
 * bare link, `GH-` no issue reference.
 */
function line(value, limit) {
  return clipped(value, limit)
    .replace(HIDDEN, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/&/g, '(&)')
    .replace(/@/g, '(at)')
    .replace(/`/g, "'")
    .replace(/[<[]/g, '(')
    .replace(/[>\]]/g, ')')
    .replace(/#/g, '(#)')
    .replace(/:\/\//g, '(:)//')
    .replace(/\bwww\./gi, match => `${match.slice(0, 3)}(.)`)
    .replace(/\bGH-/gi, match => `${match.slice(0, 2)}(-)`);
}

/** The lines of a code fence around value: no run of backticks in it is as long as the fence. */
function fenced(value, limit) {
  const text = clipped(redactText(clipped(value, limit)), limit)
    .replace(/\r\n?/g, '\n')
    .replace(HIDDEN_IN_LINES, ' ')
    .replace(/^\n+|\s+$/g, '');
  if (!text) return [];
  const longest = (text.match(/`+/g) || []).reduce((most, run) => Math.max(most, run.length), 0);
  const fence = '`'.repeat(Math.max(3, longest + 1));
  return [fence, ...text.split('\n'), fence];
}

/** 'CWE-121, CWE-787' from what the analysis listed as numbers or as CWE-<number>; nothing else is kept. */
function weaknesses(value) {
  const listed = (Array.isArray(value) ? value : [])
    .map(item => /^(?:CWE-)?([1-9][0-9]{0,5})$/i.exec(String(item ?? '').trim())?.[1])
    .filter(Boolean)
    .map(number => `CWE-${number}`);
  return [...new Set(listed)].slice(0, LIMITS.weaknesses).join(', ') || 'none listed';
}

/**
 * The ticket for located = {subject: {name, sha256}, finding}, the answer of createBinaryScans().finding(),
 * or null when located is not that answer for findingId. reportId and findingId are what the ticket is
 * remembered by; lines follow the reference line that the route writes.
 */
function binaryTicket(located, findingId) {
  const { subject, finding } = located || {};
  if (
    !subject ||
    typeof subject !== 'object' ||
    !SHA256.test(subject.sha256) ||
    !finding ||
    typeof finding !== 'object' ||
    Array.isArray(finding) ||
    !FINDING_ID.test(finding.id) ||
    finding.id !== findingId
  )
    return null;
  const name = line(subject.name, LIMITS.name) || 'binary';
  const severity = string(finding.severity).trim().toUpperCase();
  const evidence = fenced(finding.snippet, LIMITS.evidence);
  return {
    reportId: referenceOf(subject.sha256),
    findingId: finding.id,
    predictable: true,
    title: `${line(finding.title, LIMITS.title) || 'Binary finding'} in ${name}`,
    severity,
    lines: [
      `Binary: ${name}`,
      `SHA-256: ${subject.sha256}`,
      `Location: ${line(redactText(clipped(finding.path, LIMITS.path)), LIMITS.path) || name}`,
      `Rule: ${line(finding.ruleId, LIMITS.rule) || 'not given'}`,
      `Severity: ${SEVERITY_LEVELS.includes(severity) ? severity : 'UNSPECIFIED'}`,
      `CWE: ${weaknesses(finding.cwe)}`,
      '',
      `Impact: ${line(finding.impact, LIMITS.prose) || 'not given'}`,
      '',
      `Recommendation: ${line(finding.recommendation, LIMITS.prose) || 'not given'}`,
      ...(evidence.length ? ['', 'Evidence:', ...evidence] : []),
    ],
  };
}

/**
 * What a ticket for `finding` of the saved report `report` is remembered by when that is the report of a
 * binary analysis: { reportId, findingId, predictable } as binaryTicket() answers them for the same finding. Null for
 * every other report, and for a card without the fingerprint of its finding: those keep the report's own
 * reference. The source of a report is written by this Workbench when it saves one, never by a model.
 */
function savedReportKey(report, finding) {
  const source = report?.source;
  if (!source || source.engine !== ENGINE || !SHA256.test(source.sha256)) return null;
  const fingerprint = field(string(finding?.body), 'Fingerprint');
  if (!SHA256.test(fingerprint)) return null;
  return { reportId: referenceOf(source.sha256), findingId: idOf(fingerprint), predictable: true };
}

module.exports = { binaryTicket, savedReportKey, idOf, ENGINE, SHA256, SCAN_ID, FINDING_ID };
