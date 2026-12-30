'use strict';

/**
 * Analyses of one uploaded binary. The upload is attacker-controlled: it is held in memory only while
 * its analysis waits and runs, is handed to the Threatlint CLI on stdin as the bytes it is, and is never
 * written to disk, logged, encoded as text or put in a record. When the analysis ends, however it ends,
 * the memory that held the upload is overwritten with zeros and every reference to it is dropped. That
 * is done only once nothing reads it any more: the CLI has ended, or never got it.
 *
 * Memory. This process holds each upload once: the Buffer its request was read into is the one the CLI's
 * pipe is given, and nothing copies it. A place is taken before a request's body is read (reserve), so
 * the uploads that are being received, wait and run are together at most running + waiting = 2, which
 * is 200 MiB here at the most. The CLI is another process and holds its own copy of the one binary it
 * analyses, plus what it inflates of an archive, under its own limit (src/threatlint/binary_scan/cli.py).
 * A hosted Workbench has 2 GB for everything in it and no swap. With four waiting, as at first, this
 * process alone could hold 500 MiB of uploads beside the CLI, reviews and scanners: so one may wait.
 *
 * The binary is never stored. What is kept of a finished analysis (completed or partial) is kept without a
 * person asking: its report is saved in the report library, where the members of its organization get it
 * as they get every report, and its findings are posted to the findings history (binary-scan-filing.cjs,
 * handed in as `filing`). An analysis is running until both were tried, so whoever sees it ended sees what
 * became of them: `saved` {reportId, shared, organization?, at} or `saveError`, and `posted` {findings, at}
 * or `postError`, each error a plain sentence. saved.shared says whether the report was saved for an
 * organization, whose library gives it to the members as it gives them every report (false for the
 * person's own work, and in a worker of the web gateway, where the gateway's library decides);
 * saved.organization is that organization's name when this Workbench knows it. A step that fails never
 * fails the analysis and never loses its result; retry(id) repeats the steps that have not succeeded,
 * and none that has. While an analysis is running it is answered without its result, also while its
 * report is being saved.
 *
 * The record of an analysis, with its result, stays in this Workbench's memory until the person removes
 * it, 25 newer analyses of the same scope push it out, or the Workbench stops. That takes the record
 * only: the saved report and the posted findings stay. A download is made at the moment it is asked for
 * and is not kept.
 *
 * An analysis belongs to the organization that was open when it started (work-scope.cjs) and is found
 * only there; its report and findings are kept for that organization, whichever is open when it ends.
 * This module requires no file system module: it writes nothing itself.
 */
const crypto = require('node:crypto');
const { HttpError } = require('./http.cjs');
const { createLimiter } = require('./concurrency.cjs');
const { runCli } = require('./python-cli.cjs');
const { OWN_WORK, sameScope, ACCESS_ENDED } = require('./work-scope.cjs');
const { redactText } = require('./scan-import/redaction.cjs');

// As MAX_BINARY_BYTES in src/threatlint/binary_scan/limits.py.
const MAX_BINARY = 100 * 1024 * 1024;
const MEGABYTES = MAX_BINARY / 1024 / 1024;
const LIMITS = Object.freeze({
  maxBytes: MAX_BINARY,
  // One analysis at a time, and one that waits: see "Memory" above before raising either.
  running: 1,
  waiting: 1,
  kept: 25,
  // What the kept results of one scope may hold together, as printed: unusually large results push
  // older ones out sooner, so that 25 of them never fill the memory of a shared server's worker.
  keptBytes: 100 * 1024 * 1024,
  // From the moment the CLI starts; waiting for a turn is not counted. The analysis stops itself well
  // before (TIME_BUDGET_SECONDS in limits.py), so this ends only one that hangs.
  timeoutMs: 5 * 60_000,
  // What the CLI may print: an envelope, or a download (base64 of at most the envelope as a PDF).
  // The same bound holds for what it prints on standard error.
  maxOutput: 20 * 1024 * 1024,
  maxExportOutput: 64 * 1024 * 1024,
  exportTimeoutMs: 2 * 60_000,
  exportsWaiting: 8,
  // The reports of ended analyses that may wait to be written, apart from the downloads.
  savesWaiting: 32,
  // As MAX_FINDINGS in src/threatlint/security_scanner/normalize.py.
  maxFindings: 2000,
  maxRows: 5000,
});
const STATUSES = ['completed', 'partial'];
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN'];
const SHA256 = /^[0-9a-f]{64}$/;
const FINDING_ID = /^[0-9a-f]{24}$/;
const STRICT_BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;
/** The only content type and file extension a download of each format may have. */
const EXPORTS = Object.freeze({
  json: Object.freeze({ contentType: 'application/json', extension: 'json' }),
  sarif: Object.freeze({ contentType: 'application/sarif+json', extension: 'sarif' }),
  pdf: Object.freeze({ contentType: 'application/pdf', extension: 'pdf' }),
});
/** What the CLI makes of a result: the downloads, and the Markdown that is saved as its report. */
const FORMATS = Object.freeze({
  ...EXPORTS,
  markdown: Object.freeze({ contentType: 'text/markdown', extension: 'md' }),
});
/** How what the CLI made in a format begins; JSON and SARIF begin as an object. */
const OPENINGS = Object.freeze({ pdf: '%PDF-', markdown: '# Bin' });
const REDACTED = '[secret redacted]';

const BUSY = 'A binary is already being analysed. Wait for it to finish.';
const FAILED = 'The binary could not be analysed. No result is claimed.';
const INVALID =
  'The binary analysis returned a result that could not be read. No result is claimed.';
const TOO_MUCH = 'The binary analysis returned too much output. No result is claimed.';
const TIMED_OUT = 'The binary analysis took too long and was stopped. No result is claimed.';
const CANCELLED = 'The analysis was cancelled.';
const CLOSING = 'Binary analysis is closing';
const EXPORT_FAILED = 'The download could not be made. Try again.';
const EXPORT_BUSY = 'Too many downloads are being made. Wait for one to finish.';
const SAVE_FAILED = 'The report could not be saved. Try again.';
const POST_FAILED = 'The findings could not be added to the findings history. Try again.';
const SAVE_STOPPED = 'The report was not saved: the analysis was stopped first. Try again.';
const POST_STOPPED =
  'The findings were not added to the findings history: the analysis was stopped first. Try again.';

/** Why a CLI command gave no answer: `kind` is tooMuch, timedOut or failed. Its text is never shown. */
class CommandFailure extends Error {
  constructor(kind) {
    super(kind);
    this.kind = kind;
  }
}
const SAID = Object.freeze({ tooMuch: TOO_MUCH, timedOut: TIMED_OUT, failed: FAILED });

const copy = value => structuredClone(value);
/** An analysis as callers see it, without whose it is. */
const shown = ({ organization: _organization, ...scan }) => copy(scan);
/** The same without its result: what a list holds, and what a retry answers. */
const listed = ({ result: _result, ...scan }) => shown(scan);
const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
// Control characters, and the characters that reorder or hide text, never reach a page or a ticket.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;
const plain = (value, limit) =>
  typeof value === 'string' ? value.replace(UNSAFE, ' ').trim().slice(0, limit) : '';

/**
 * A label only, never a path: the name the person's file had, without folders or unusual characters,
 * and with a secret value in it reduced as in the evidence of an imported scan (a name can carry a
 * token, as the name of a download does). The label goes to the page, the CLI, the report, the
 * findings history and a ticket.
 */
function displayName(filename) {
  return (
    // The last part after either separator: a browser on Windows may send a path, whatever runs the Workbench.
    redactText(
      String(filename || '')
        .split(/[\\/]/)
        .pop() || 'binary',
    )
      .replace(/[^\w.() -]/g, '_')
      // It is also an argument of the CLI (--name), where a leading hyphen would read as an option.
      .replace(/^-+/, match => '_'.repeat(match.length))
      .slice(0, 200) || 'binary'
  );
}

/** What the CLI said went wrong, when it said so as {"error": "..."}; never its other output. */
function saidError(stderr) {
  const text = String(stderr || '').trim();
  for (const candidate of [text, text.split(/\r?\n/).pop() || '']) {
    try {
      const said = plain(JSON.parse(candidate)?.error, 300);
      if (said) return said;
    } catch {
      /* not the CLI's own error; what else it printed may hold parts of the binary */
    }
  }
  return '';
}

/** Reduces the secret values in the texts of item that `fields` names (scan-import/redaction.cjs). */
function reduce(item, fields) {
  if (!isObject(item)) return;
  for (const name of fields)
    if (typeof item[name] === 'string') item[name] = redactText(item[name]);
}

function subjectOf(subject) {
  if (!isObject(subject) || !SHA256.test(subject.sha256)) throw new HttpError(INVALID);
  return {
    name: plain(subject.name, 200) || 'binary',
    sha256: subject.sha256,
    bytes: Number.isSafeInteger(subject.bytes) && subject.bytes >= 0 ? subject.bytes : 0,
    format: plain(subject.format, 40),
    architecture: plain(subject.architecture, 40),
    bits: Number.isSafeInteger(subject.bits) && subject.bits >= 0 ? subject.bits : 0,
    kind: plain(subject.kind, 40),
  };
}

function summaryOf(summary) {
  const counted = isObject(summary) ? summary : {};
  return Object.fromEntries(
    SEVERITIES.map(severity => [
      severity,
      Number.isSafeInteger(counted[severity]) && counted[severity] >= 0 ? counted[severity] : 0,
    ]),
  );
}

/**
 * The envelope of `threatlint binary-scan scan` (schema version 1), or a refusal. Its text comes from
 * the binary: it is kept as data and every sink treats it as untrusted.
 */
function envelopeOf(stdout, limits) {
  let result;
  try {
    result = JSON.parse(stdout);
  } catch {
    throw new HttpError(INVALID);
  }
  const rows = value => Array.isArray(value) && value.length <= limits.maxRows;
  if (
    !isObject(result) ||
    result.kind !== 'binary-scan' ||
    result.schemaVersion !== 1 ||
    !STATUSES.includes(result.status) ||
    !Array.isArray(result.findings) ||
    result.findings.length > limits.maxFindings ||
    !result.findings.every(finding => isObject(finding) && FINDING_ID.test(finding.id)) ||
    !rows(result.hardening) ||
    !rows(result.components) ||
    !isObject(result.coverage)
  )
    throw new HttpError(INVALID);
  result.subject = subjectOf(result.subject);
  result.summary = summaryOf(result.summary);
  // No download, report, ticket or posted finding is made from anything else than this result. So
  // here, once for all of them: the evidence of a secret is never kept, whatever the analysis printed
  // as it, and a secret value in any other text that quotes the binary (evidence, the detail of a
  // check, what a component was recognised by) is reduced as in the evidence of an imported scan,
  // which knows more kinds of secrets than the analysis reports. The sentences of the analysis (title,
  // impact, recommendation) are not text of the binary. Where a finding is (its path) stays as it is:
  // the analysis and its report name the finding by it; a ticket reduces it (binary-scan-ticket.cjs).
  for (const finding of result.findings) {
    if (finding.category === 'secrets') finding.snippet = REDACTED;
    reduce(finding, ['snippet']);
  }
  for (const row of result.hardening) reduce(row, ['detail']);
  for (const row of result.components) reduce(row, ['evidence']);
  return result;
}

/**
 * filing: { save, post } of binary-scan-filing.cjs, which keep the report and the findings of a finished
 * analysis. Without it nothing is kept, and an analysis says nothing of a report or of posted findings.
 */
function createBinaryScans({
  integrations = {},
  work = OWN_WORK,
  limits: asked = {},
  filing = null,
} = {}) {
  const limits = { ...LIMITS, ...asked };
  const scans = new Map();
  const controllers = new Map();
  const pending = new Set();
  /** The retries that run now, by analysis: a second one waits for the first and repeats nothing. */
  const retries = new Map();
  /** How much the CLI printed for a kept result. */
  const sizes = new WeakMap();
  let closed = false;
  const cli = integrations.binaryScanCli || integrations.threatlintCli || runCli;
  const analyse = createLimiter(limits.running, limits.waiting, { fullMessage: BUSY });
  const download = createLimiter(1, limits.exportsWaiting, { fullMessage: EXPORT_BUSY });
  // The report of an ended analysis is written in a line of its own: downloads never take its place.
  const keep = createLimiter(1, limits.savesWaiting, { fullMessage: SAVE_FAILED });

  function scanFor(id) {
    const scan = scans.get(id);
    if (!work.owns(scan)) throw new HttpError('Binary analysis not found', 404);
    return scan;
  }
  function track(promise) {
    pending.add(promise);
    promise.then(
      () => pending.delete(promise),
      () => pending.delete(promise),
    );
    return promise;
  }
  /** The limit counts one scope at a time: work in one organization never pushes out another's analyses. */
  function trim(organization) {
    const kept = [...scans.values()].filter(scan => sameScope(scan.organization, organization));
    const ended = kept.filter(scan => scan.status !== 'running');
    let extra = kept.length - limits.kept;
    let bytes = kept.reduce((total, scan) => total + (sizes.get(scan) || 0), 0);
    for (const [index, oldest] of ended.entries()) {
      // The newest result stays, however large: it was just made.
      const tooLarge = bytes > limits.keptBytes && index < ended.length - 1;
      if (extra <= 0 && !tooLarge) break;
      scans.delete(oldest.id);
      extra -= 1;
      bytes -= sizes.get(oldest) || 0;
    }
  }

  /** The places taken by requests whose body is still being read. */
  let reserved = 0;
  const full = () => reserved + analyse.active + analyse.queued >= limits.running + limits.waiting;

  /**
   * One CLI command with a bound on what it may print. Answers {code, stdout, stderr}, or throws a
   * CommandFailure; a command that `signal` stopped throws what the CLI threw. `input` is text, or the
   * bytes of an upload as a Buffer, which the CLI writes to the command as they are.
   */
  async function command(args, input, signal, { timeoutMs, maxOutput }) {
    let tooMuch = false;
    const own = new AbortController();
    const stop = () => own.abort();
    if (signal.aborted) stop();
    else signal.addEventListener('abort', stop, { once: true });
    try {
      const result = await cli(args, {
        input,
        signal: own.signal,
        timeoutMs,
        // The CLI stops a command that prints more, on either stream, and keeps no more of it.
        maxOutput,
        onStdout: printed => {
          if (printed.length <= maxOutput || tooMuch) return;
          tooMuch = true;
          stop();
        },
      });
      if (tooMuch || String(result?.stdout ?? '').length > maxOutput)
        throw new CommandFailure('tooMuch');
      return result;
    } catch (error) {
      if (tooMuch) throw new CommandFailure('tooMuch');
      if (error instanceof CommandFailure || signal.aborted) throw error;
      // A start or time-limit failure names programs and folders of this computer: never shown.
      const said = String(error?.message || '');
      throw new CommandFailure(
        /too much output/i.test(said)
          ? 'tooMuch'
          : /time limit/i.test(said)
            ? 'timedOut'
            : 'failed',
      );
    } finally {
      signal.removeEventListener('abort', stop);
    }
  }

  /**
   * What the CLI makes of result in one format of FORMATS: {contentType, filename, body: Buffer}, checked
   * against this module's own table. Throws when it could not be made, or made something else.
   */
  async function made(result, format, signal) {
    const expected = {
      contentType: FORMATS[format].contentType,
      filename: `threatlint-binary-${result.subject.sha256.slice(0, 12)}.${FORMATS[format].extension}`,
    };
    const answer = await track(
      (Object.hasOwn(EXPORTS, format) ? download : keep)(
        () =>
          command(
            ['binary-scan', 'export', '--format', format],
            JSON.stringify({ result }),
            signal,
            {
              timeoutMs: limits.exportTimeoutMs,
              maxOutput: limits.maxExportOutput,
            },
          ),
        { signal },
      ),
    );
    if (answer.code !== 0) throw new HttpError(saidError(answer.stderr) || EXPORT_FAILED, 500);
    let printed;
    try {
      printed = JSON.parse(answer.stdout);
    } catch {
      throw new HttpError(EXPORT_FAILED, 500);
    }
    // What the CLI names is compared, never used: a header is built from this module's own table.
    if (
      !isObject(printed) ||
      printed.contentType !== expected.contentType ||
      printed.filename !== expected.filename ||
      printed.encoding !== 'base64' ||
      typeof printed.body !== 'string' ||
      !printed.body ||
      !STRICT_BASE64.test(printed.body)
    )
      throw new HttpError(EXPORT_FAILED, 500);
    const body = Buffer.from(printed.body, 'base64');
    if (
      !body
        .subarray(0, 5)
        .toString('latin1')
        .startsWith(OPENINGS[format] ?? '{')
    )
      throw new HttpError(EXPORT_FAILED, 500);
    return { ...expected, body };
  }

  /**
   * One step of keeping a finished analysis: `work()` answers what scan[done] becomes, with the time. A
   * step that was done is not done again. Whatever goes wrong becomes the sentence scan[failed], never a
   * throw: a refusal of the filing in its own words (an HttpError), everything else as `fallback`, which
   * names no path, no program and nothing of the binary. A stopped analysis keeps nothing more.
   */
  async function step(scan, signal, why, { done, failed, work: doIt, fallback, stopped }) {
    if (scan[done]) return;
    delete scan[failed];
    try {
      if (signal.aborted) throw signal.reason;
      scan[done] = { ...(await doIt()), at: Date.now() };
    } catch (error) {
      scan[failed] = signal.aborted
        ? why.cancelled || stopped
        : error instanceof HttpError
          ? error.message
          : fallback;
    }
  }

  /**
   * Saves the report of a finished analysis and posts its findings, for the organization it was started
   * in: each once, and each whatever became of the other. Never throws.
   */
  async function file(scan, signal, why) {
    if (!filing) return;
    const { id, organization, result } = scan;
    await step(scan, signal, why, {
      done: 'saved',
      failed: 'saveError',
      fallback: SAVE_FAILED,
      stopped: SAVE_STOPPED,
      async work() {
        let markdown;
        try {
          markdown = (await made(result, 'markdown', signal)).body.toString('utf8');
        } catch {
          // The words of a failed download are not those of a report that was not saved.
          throw new Error(SAVE_FAILED);
        }
        if (signal.aborted) throw signal.reason;
        const {
          reportId,
          shared,
          organization: name,
        } = await filing.save({
          ...{ id, organization, result, markdown },
        });
        return {
          reportId,
          shared: shared === true,
          ...(shared && name ? { organization: name } : {}),
        };
      },
    });
    await step(scan, signal, why, {
      done: 'posted',
      failed: 'postError',
      fallback: POST_FAILED,
      stopped: POST_STOPPED,
      async work() {
        const { findings } = await filing.post({ id, organization, result });
        return { findings };
      },
    });
  }

  /**
   * Overwrites the memory of an upload with zeros and lets it go. Only for an upload that nothing reads
   * any more: its CLI has ended (the CLI answers once its process and the pipe to it are closed), or it
   * never reached one.
   */
  function destroy(held) {
    for (const bytes of [held.whole, held.content]) if (Buffer.isBuffer(bytes)) bytes.fill(0);
    held.content = held.whole = null;
  }

  /**
   * The detached analysis of one upload. `held` has the only references to its bytes: content, and whole
   * when content is a part of a larger body (a form).
   */
  async function run(scan, held, controller, why) {
    const ended = work.track(scan.organization, () => {
      why.cancelled ||= ACCESS_ENDED;
      controller.abort();
    });
    try {
      const result = await analyse(
        () =>
          // The very Buffer of the upload, never a copy and never text: the name goes as an argument.
          command(
            ['binary-scan', 'scan', '--stdin', '--name', scan.subject.name],
            held.content,
            controller.signal,
            limits,
          ),
        { signal: controller.signal },
      );
      // The CLI has ended and read what it would: the result needs none of the bytes.
      destroy(held);
      if (controller.signal.aborted) throw new HttpError(CANCELLED);
      if (result.code !== 0) throw new HttpError(saidError(result.stderr) || FAILED);
      const envelope = envelopeOf(result.stdout, limits);
      // The name is the one the analysis answers: the label it was given (--name), with what it
      // knows as a secret reduced as well.
      scan.result = envelope;
      sizes.set(scan, result.stdout.length);
      scan.subject = copy(envelope.subject);
      scan.summary = copy(envelope.summary);
      // The analysis is done and holds none of the upload. Its report and findings are kept before it is
      // said to have ended; neither step can fail it or take its result.
      await file(scan, controller.signal, why);
      // The one place where an analysis becomes completed or partial.
      scan.status = envelope.status;
    } catch (error) {
      scan.status = controller.signal.aborted ? 'cancelled' : 'failed';
      scan.error = controller.signal.aborted
        ? why.cancelled || CANCELLED
        : error instanceof HttpError
          ? error.message
          : SAID[error?.kind] || FAILED;
    } finally {
      ended();
      // Destroyed, however the analysis ended (completed, partial, failed, cancelled, out of time, or
      // this Workbench closing): the CLI has ended or was never started, the bytes are overwritten and
      // nothing here refers to them any more.
      destroy(held);
      scan.endedAt = Date.now();
      scan.upload = { destroyed: true, at: scan.endedAt };
      controllers.delete(scan.id);
      trim(scan.organization);
    }
  }

  /**
   * Takes a place for an upload whose body is not read yet, or refuses (429 when every place is taken),
   * so that no more uploads are in memory than may wait and run. Answers the function that gives the
   * place back; call it right before start(), and when the upload does not arrive. Calling it again
   * does nothing.
   */
  function reserve() {
    if (closed) throw new HttpError(CLOSING, 503);
    if (full()) throw new HttpError(BUSY, 429);
    reserved += 1;
    let taken = true;
    return () => {
      if (taken) reserved -= 1;
      taken = false;
    };
  }

  /**
   * Whether the person may start an analysis for `named` now, asked before an upload is read: throws
   * what start() would throw for it first (a viewer, a suspended organization, another one than is open).
   */
  function mayStart(named) {
    work.start(named);
    if (closed) throw new HttpError(CLOSING, 503);
  }

  /**
   * Starts the analysis of {filename, content: Buffer} and answers {id} at once. The upload becomes this
   * module's: its content is taken out of the object the caller passed, and is overwritten with zeros
   * when the analysis ends. whole, when given, is the Buffer that content is a part of (a form): it is
   * taken and overwritten with it. An upload that is refused stays the caller's.
   * named: the organization the starting page shows, null when it did not say (report-writer.cjs startWork()).
   */
  function start(upload, { named } = {}) {
    // Before anything else: whose analysis this is, and whether the person may start one there.
    const organization = work.start(named);
    if (closed) throw new HttpError(CLOSING, 503);
    const content = upload?.content;
    if (!Buffer.isBuffer(content))
      throw new HttpError('Send the binary as {filename, content}, with its bytes in content');
    if (!content.length) throw new HttpError('The binary is empty');
    if (content.length > limits.maxBytes)
      throw new HttpError(`The binary exceeds the ${MEGABYTES} MB limit`, 413);
    if (full()) throw new HttpError(BUSY, 429);
    const held = { content, whole: Buffer.isBuffer(upload.whole) ? upload.whole : null };
    upload.content = upload.whole = undefined;
    const id = crypto.randomUUID();
    const controller = new AbortController();
    const scan = {
      id,
      status: 'running',
      startedAt: Date.now(),
      subject: { name: displayName(upload.filename), bytes: content.length },
      ...(organization ? { organization } : {}),
    };
    scans.set(id, scan);
    controllers.set(id, controller);
    trim(organization);
    void track(run(scan, held, controller, { cancelled: '' }));
    return { id };
  }

  function resultOf(id) {
    const scan = scanFor(id);
    if (scan.status === 'running')
      throw new HttpError('Wait for the analysis to finish before using its results', 409);
    if (!scan.result) throw new HttpError('This analysis has no results', 409);
    return scan.result;
  }

  /**
   * {contentType, filename, body: Buffer} for json, sarif or pdf, made now and kept nowhere. signal, when
   * given, stops it: the one who asked has gone, and the download is not made for nobody.
   */
  async function exportScan(id, format, { signal } = {}) {
    if (!Object.hasOwn(EXPORTS, format))
      throw new HttpError('Choose json, sarif or pdf as the download format');
    const result = resultOf(id);
    if (closed) throw new HttpError(CLOSING, 503);
    if (download.queued >= limits.exportsWaiting) throw new HttpError(EXPORT_BUSY, 429);
    const controller = new AbortController();
    const key = crypto.randomUUID();
    const left = () => controller.abort();
    controllers.set(key, controller);
    if (signal?.aborted) left();
    else signal?.addEventListener('abort', left, { once: true });
    try {
      return await made(result, format, controller.signal);
    } catch (error) {
      if (error instanceof HttpError) throw error;
      if (controller.signal.aborted)
        throw new HttpError(signal?.aborted ? CANCELLED : CLOSING, 503);
      throw new HttpError(EXPORT_FAILED, 500);
    } finally {
      signal?.removeEventListener('abort', left);
      controllers.delete(key);
    }
  }

  /** {subject: {name, sha256}, finding}: what a ticket for one finding is written from. */
  function finding(id, findingId) {
    const result = resultOf(id);
    const found =
      typeof findingId === 'string' && FINDING_ID.test(findingId)
        ? result.findings.find(item => item.id === findingId)
        : null;
    if (!found) throw new HttpError('Finding not found', 404);
    return {
      subject: { name: result.subject.name, sha256: result.subject.sha256 },
      finding: copy(found),
    };
  }

  /**
   * Repeats what could not be kept of a finished analysis: the report when it is not saved, the findings
   * when they are not posted. Only a person who may start an analysis there may (work.start refuses in
   * the words a new analysis is refused with), and it is for the organization the analysis was started
   * in. What succeeded is never done again: a retry of an analysis that is saved and posted changes
   * nothing, and two at once are one. Answers the analysis without its result.
   */
  async function retry(id, { named } = {}) {
    const scan = scanFor(id);
    // The scope open now is the analysis's own (scanFor): what the person may start here, they may retry.
    work.start(named);
    resultOf(id);
    if (closed) throw new HttpError(CLOSING, 503);
    if (filing && !(scan.saved && scan.posted)) {
      if (!retries.has(id)) {
        const controller = new AbortController();
        const key = crypto.randomUUID();
        const why = { cancelled: '' };
        controllers.set(key, controller);
        const ended = work.track(scan.organization, () => {
          why.cancelled ||= ACCESS_ENDED;
          controller.abort();
        });
        retries.set(
          id,
          track(
            file(scan, controller.signal, why).finally(() => {
              ended();
              controllers.delete(key);
              retries.delete(id);
            }),
          ),
        );
      }
      await retries.get(id);
    }
    return listed(scan);
  }

  return {
    mayStart,
    reserve,
    start,
    retry,
    /**
     * Newest first, without the results: {id, status, startedAt, endedAt, subject, summary, upload, error,
     * saved, posted, saveError, postError}.
     */
    list: () =>
      [...scans.values()]
        .filter(scan => work.owns(scan))
        .reverse()
        .map(listed),
    /** One analysis with its result, once it has ended: nothing uses the result of a running one. */
    get(id) {
      const scan = scanFor(id);
      return scan.status === 'running' ? listed(scan) : shown(scan);
    },
    cancel(id) {
      scanFor(id);
      controllers.get(id)?.abort();
      return { ok: true };
    },
    remove(id) {
      if (scanFor(id).status === 'running')
        throw new HttpError('Cancel the analysis before you remove it', 409);
      scans.delete(id);
      return { ok: true };
    },
    export: exportScan,
    finding,
    /** Whether an analysis, a download or a retry goes on: a worker of the web gateway stays while it does. */
    get isBusy() {
      return pending.size > 0;
    },
    async close() {
      closed = true;
      for (const controller of controllers.values()) controller.abort();
      await Promise.allSettled([...pending]);
    },
  };
}

module.exports = { createBinaryScans, MAX_BINARY, EXPORTS };
