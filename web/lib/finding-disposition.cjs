'use strict';

const CONSERVATIVE_NOTE =
  'True positive (unverified): false positive was not proven beyond reasonable doubt. Left open pending the evidence the report names; this is not a claim of verified exploitation.';

/** Review outcomes are binary; uncertainty never closes or confirms a finding. */
function dispositionState(value, unverified = false) {
  const supplied = String(value || '')
    .trim()
    .toUpperCase();
  const valid = supplied === 'TRUE POSITIVE' || supplied === 'FALSE POSITIVE';
  return {
    disposition:
      valid && !(supplied === 'FALSE POSITIVE' && unverified) ? supplied : 'TRUE POSITIVE',
    unverified: Boolean(unverified || !valid),
  };
}

/** The pattern of a line that gives one of these fields ("A|B") a value: its label and, in group 2, the value. */
const labelledLine = names =>
  new RegExp(
    String.raw`^( {0,3}(?:[-*+][ \t]+)?(?:\*\*(?:${names})(?:\*\*[ \t]*:|[ \t]*:\*\*)|(?:${names})[ \t]*:)[ \t]*)(.+)$`,
    'i',
  );
const VERDICT_LINE = labelledLine('Disposition|Verdict');
const STATUS_LINE = labelledLine('Decision basis|Validation status');

/** The Markdown with its fenced code as spaces, so every offset stays the same. */
function structure(body) {
  let fence = null;
  return body
    .split(/(?<=\n)/)
    .map(line => {
      const marker = /^\s*(`{3,}|~{3,})/.exec(line);
      const masked = fence !== null || marker !== null;
      if (marker) {
        if (!fence) fence = marker[1];
        else if (marker[1].startsWith(fence)) fence = null;
      }
      // A run at a time: a replacement for each character takes about 25 bytes of memory.
      return masked ? line.replace(/[^\r\n]+/g, run => ' '.repeat(run.length)) : line;
    })
    .join('');
}

function hasFpEvidence(body) {
  const structural = structure(body);
  const fieldStart = String.raw` {0,3}(?:[-*+][ \t]+)?`;
  const ending = String.raw`(?:[ \t]*:[ \t]*\*\*|\*\*[ \t]*:|\*\*(?=[ \t]*\r?$))`;
  const section = name => {
    const match = new RegExp(
      String.raw`^${fieldStart}(?:\*\*${name}${ending}|#{2,6}[ \t]+${name}[ \t]*:?[ \t]*(?:#+[ \t]*)?\r?$)`,
      'im',
    ).exec(structural);
    if (!match) return false;
    const start = match.index + match[0].length;
    const following = new RegExp(
      String.raw`^${fieldStart}(?:\*\*[^*\r\n]+?${ending}|#{1,6}[ \t])`,
      'm',
    ).exec(structural.slice(start));
    const value = body.slice(start, following ? start + following.index : body.length).trim();
    return (
      value &&
      !/^(?:none|n\/a|unknown|not available|not inspected|unverified|tbd)[.!]?$/i.test(value)
    );
  };
  return Boolean(section('Evidence') && section('Verified Safe Behavior'));
}

/** The sections of a report that start with a finding's heading, each up to the next one. */
function findingBodies(text) {
  const boundaries = [
    0,
    ...[...structure(text).matchAll(/^#{2,6}\s+\[?[A-Z][A-Z0-9]*-\d+\b/gm)].map(
      match => match.index,
    ),
    text.length,
  ];
  return boundaries
    .slice(0, -1)
    .map((start, index) => text.slice(start, boundaries[index + 1]))
    .filter(section => /^#{2,6}\s+\[?[A-Z][A-Z0-9]*-\d+\b/.test(section));
}

/** A large report is copied only when a line of it changes. */
function normalizeReviewMarkdown(markdown) {
  const text = String(markdown || '');
  let renamed = false,
    changed = false,
    fence = null;
  // Evidence from a different finding must not justify closing this one.
  let bodies = null;
  let finding = -1;
  const findingBody = () => (bodies ??= findingBodies(text))[finding] || '';
  const normalized = line => {
    const marker = /^\s*(`{3,}|~{3,})/.exec(line);
    if (marker) {
      if (!fence) fence = marker[1];
      else if (marker[1].startsWith(fence)) fence = null;
      return line;
    }
    if (fence) return line;
    if (/^#{2,6}\s+\[?[A-Z][A-Z0-9]*-\d+\b/.test(line)) finding += 1;
    if (
      /^#\s+(?:false[ -]+positive review|fp review|findings? triage|finding review)\b/i.test(line)
    ) {
      renamed = true;
      return line.replace(
        /^(#\s+)(?:false[ -]+positive review|fp review|findings? triage|finding review)\b/i,
        '$1Finding Review',
      );
    }
    const match = VERDICT_LINE.exec(line);
    if (!match) return line;
    const raw = match[2].replaceAll('*', '').trim();
    if (
      raw.toUpperCase() !== 'AMBIGUOUS' &&
      !(raw.toUpperCase() === 'FALSE POSITIVE' && !hasFpEvidence(findingBody() || text))
    )
      return line;
    return `${match[1]}TRUE POSITIVE\n**Decision basis**: CONSERVATIVE DEFAULT\n**Decision rationale**: ${CONSERVATIVE_NOTE}`;
  };
  const lines = text.split('\n');
  lines.forEach((line, index) => {
    const result = normalized(line);
    if (result === line) return;
    lines[index] = result;
    changed = true;
  });
  const result = changed ? lines.join('\n') : text;
  return renamed ? result : `# Finding Review\n\n${result}`;
}

/**
 * What closingDecision asks of a finding of a saved report (parseReport): its verdict, its proof, and whether another
 * labelled line of its text, outside fenced code, contradicts the verdict or leaves a question open.
 */
function closingFacts({ id, disposition, unverified, body }) {
  const lines = structure(body).split('\n');
  const valuesOf = pattern =>
    lines
      .map(line => (pattern.exec(line)?.[2] || '').replaceAll(/[*_`]/g, '').trim())
      .filter(Boolean);
  return {
    id,
    disposition,
    unverified:
      Boolean(unverified) ||
      valuesOf(STATUS_LINE).some(value => /^(?:UNVERIFIED|CONSERVATIVE DEFAULT)\b/i.test(value)),
    proven: hasFpEvidence(body),
    conflicting: valuesOf(VERDICT_LINE).some(
      value => !/^FALSE POSITIVE(?:\s*\((?:CONFIRMED|PLAUSIBLE|THEORETICAL)\))?$/i.test(value),
    ),
  };
}

/**
 * Whether a reviewed finding may close something as a false positive. Every entrance of the Workbench asks here.
 * `agentId` is the current id of the report's agent, and `matches` are the facts of the findings that the caller found:
 * { id, disposition, unverified, proven, conflicting }. Who may close, and the confirmation, stay with the caller.
 */
function closingDecision({ agentId, matches }) {
  const refuse = (reason, message) => ({ allowed: false, reason, message });
  if (agentId !== 'appsec-findings-reviewer')
    return refuse(
      'not-finding-review',
      'Only a Finding Review report can close something as a false positive',
    );
  if (!matches.length) return refuse('not-found', 'Finding not found in this report');
  const [{ id, disposition, unverified, proven, conflicting }] = matches;
  if (matches.length > 1)
    return refuse('not-unique', `The report has ${id} more than once. Review the finding again`);
  if (disposition !== 'FALSE POSITIVE')
    return refuse(
      'not-false-positive',
      `${id} is ${disposition || 'not triaged'}, not FALSE POSITIVE`,
    );
  if (!proven)
    return refuse(
      'not-proven',
      `${id} is not a proven FALSE POSITIVE: its Evidence or its Verified Safe Behavior is missing`,
    );
  if (unverified)
    return refuse('open-question', `The review of ${id} left an open question (unverified)`);
  if (conflicting)
    return refuse('conflicting', `${id} has conflicting dispositions. Review the finding again`);
  return { allowed: true };
}

/** The decision for a record that several findings are about: each id is asked about, and the first refusal counts. */
function closingDecisionForAll({ agentId, matches }) {
  const ids = [...new Set(matches.map(match => match.id))];
  const [first, ...others] = (ids.length ? ids : ['']).map(id =>
    closingDecision({ agentId, matches: matches.filter(match => match.id === id) }),
  );
  const refused = others.find(decision => !decision.allowed);
  if (!first.allowed || !refused) return first;
  return { ...refused, message: `${refused.message}. It is about the same record` };
}

module.exports = {
  closingDecision,
  closingDecisionForAll,
  closingFacts,
  dispositionState,
  normalizeReviewMarkdown,
  CONSERVATIVE_NOTE,
  hasFpEvidence,
  structure,
};
