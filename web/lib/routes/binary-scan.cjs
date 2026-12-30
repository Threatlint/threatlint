'use strict';

/**
 * Analysis of one uploaded binary: POST starts it and answers its id at once, GET polls it, POST
 * /:id/cancel stops it, DELETE /:id removes its record now, and GET /:id/export makes a download (PDF,
 * SARIF or JSON) at that moment. The binary is the body of the POST as it is (application/octet-stream,
 * with ?filename= and ?organization=), or the one file of a multipart/form-data body. It is held in
 * memory once and only while it is analysed; nothing here writes it, or a download, to disk
 * (lib/binary-scan.cjs). The memory an upload was read into is overwritten with zeros when it is let
 * go: here when the upload does not arrive whole or is refused, and by the analysis when it ends.
 *
 * No route saves a report or posts findings: an analysis that ends keeps both itself, and says in its
 * record what became of them (saved, posted, saveError, postError). POST /:id/retry only repeats a step
 * that failed, for a person who may start an analysis; what succeeded is not done again. DELETE takes the
 * record out of memory, never the saved report or the posted findings.
 */

// Mount behind the server's same-origin loopback securityHeaders middleware.
const { handle, sendError, HttpError } = require('../http.cjs');
const { MAX_BINARY } = require('../binary-scan.cjs');
const { parseMultipart, MAX_FIELD } = require('../scan-import/vocabulary.cjs');

const ROUTE = '/api/binary-scans';
const TOO_LARGE = `The binary exceeds the ${MAX_BINARY / 1024 / 1024} MB limit`;
const HOW_TO_UPLOAD =
  'Send the binary as the request body with Content-Type application/octet-stream and its name in ?filename=, or as multipart/form-data with one file part';
const NO_LENGTH = 'Send the size of the binary in Content-Length';
const INTERRUPTED = 'The upload of the binary was interrupted';
/** The two ways a binary is sent, with the largest body of each. JSON with base64 is not one of them. */
const KINDS = Object.freeze([
  { kind: 'bytes', type: /^application\/octet-stream\s*(?:;|$)/i, limit: MAX_BINARY },
  // Beside its one file a form has its boundaries, the headers of its parts and small fields.
  { kind: 'form', type: /^multipart\/form-data\s*(?:;|$)/i, limit: MAX_BINARY + MAX_FIELD * 8 },
]);

/**
 * The size an upload of at most `limit` bytes states for its body, or a refusal: what its headers alone
 * say against it (411, 415, 413, 400), before one byte of it is read.
 */
function statedLength(req, limit) {
  const stated = req.headers['content-length'];
  if (req.headers['transfer-encoding'] !== undefined || !/^\d{1,15}$/.test(stated ?? ''))
    throw new HttpError(NO_LENGTH, 411);
  if (!/^(?:identity)?$/i.test(req.headers['content-encoding'] ?? ''))
    throw new HttpError(HOW_TO_UPLOAD, 415);
  const length = Number(stated);
  if (length > limit) throw new HttpError(TOO_LARGE, 413);
  if (!length) throw new HttpError('The binary is empty');
  return length;
}

/**
 * The whole body of an upload of `length` bytes, in the one Buffer that is made for it. The size must
 * be stated: the Buffer is made that large once and filled as the bytes arrive, so no second copy of
 * the upload exists at any moment, as it would while a list of pieces is joined. A body that does not
 * arrive whole is overwritten with zeros before it is let go.
 */
function readUpload(req, length) {
  return new Promise((resolve, reject) => {
    let body = Buffer.allocUnsafe(length);
    let received = 0;
    // Also after the body is handed over: nothing of this request refers to it then.
    const end = error => {
      if (error) body?.fill(0);
      body = null;
      req.off('data', piece);
      if (error) reject(error);
    };
    function piece(chunk) {
      if (received + chunk.length > length) return end(new HttpError(TOO_LARGE, 413));
      received += chunk.copy(body, received);
    }
    req.on('data', piece);
    req.once('end', () => {
      if (received !== length) return end(new HttpError(INTERRUPTED));
      resolve(body);
      end();
    });
    req.once('error', () => end(new HttpError(INTERRUPTED)));
    req.once('close', () => end(new HttpError(INTERRUPTED)));
  });
}

/** One text value of the query string, or null: a name given twice is none. */
const asked = value => (typeof value === 'string' ? value : null);

/**
 * Reads the upload of this route only, before the Workbench's 7 MB JSON parser would see it. In this
 * order, and all but the last before one byte of the body is read: the way it is sent (415), what its
 * headers say of its size (411, 415, 413, 400), whether the person may start an analysis in the
 * organization the address names (binaryScans.mayStart; a form may name it in a field, which is read
 * with the body), a place for it (429, binaryScans.reserve), the time a large upload may take
 * (uploads.allow, so only an upload that will be read gets it), then the body.
 */
function binaryScanBodyParsers(app, { binaryScans, uploads }) {
  app.post(ROUTE, (req, res, next) => {
    const sent = KINDS.find(({ type }) => type.test(String(req.headers['content-type'] || '')));
    if (!sent) return sendError(res, new HttpError(HOW_TO_UPLOAD, 415));
    let length, place;
    try {
      length = statedLength(req, sent.limit);
      if (sent.kind === 'bytes') binaryScans.mayStart(asked(req.query.organization));
      place = binaryScans.reserve();
    } catch (error) {
      return sendError(res, error);
    }
    // Given back when the analysis takes the upload over, or when this request ends without one.
    res.once('close', place);
    uploads?.allow(req, res);
    readUpload(req, length).then(
      body => {
        req.body = body;
        req.binaryUpload = { kind: sent.kind, place };
        next('route');
      },
      error => {
        place();
        // A client that has gone gets no answer.
        if (!res.destroyed) sendError(res, error);
      },
    );
  });
}

/**
 * {filename, content: Buffer, whole: Buffer, organization} of an upload, with the refusals worded for a
 * binary. whole is the memory the request was read into: content itself, or the form it is a part of.
 */
function uploadOf(req) {
  const { kind } = req.binaryUpload || {};
  const whole = req.body;
  if (!kind || !Buffer.isBuffer(whole)) throw new HttpError(HOW_TO_UPLOAD, 415);
  const organization = asked(req.query.organization);
  if (kind === 'bytes')
    return { filename: asked(req.query.filename) ?? '', content: whole, whole, organization };
  try {
    // The file is a view of the body it arrived in, not a copy of it.
    const { filename, content, fields } = parseMultipart(whole, req.headers['content-type']);
    return { filename, content, whole, organization: fields.organization ?? organization };
  } catch {
    // The shared reader words its refusals for a scan report.
    throw new HttpError(HOW_TO_UPLOAD);
  }
}

function registerBinaryScanRoutes(app, { binaryScans }) {
  app.post(
    ROUTE,
    handle(
      req => {
        const received = req.body;
        try {
          const { organization, ...upload } = uploadOf(req);
          // The request keeps no copy: the analysis holds the only one, and destroys it when it ends.
          req.body = undefined;
          // The place of the request becomes the place of its analysis, with nothing in between.
          req.binaryUpload.place();
          // What the page names (report-writer.cjs startWork()), before the first wait.
          return binaryScans.start(upload, { named: organization });
        } catch (error) {
          // An upload that no analysis took over is destroyed here.
          req.body = undefined;
          if (Buffer.isBuffer(received)) received.fill(0);
          throw error;
        }
      },
      { status: 202 },
    ),
  );
  app.get(
    ROUTE,
    handle(() => binaryScans.list()),
  );
  app.get(
    `${ROUTE}/:id`,
    handle(req => binaryScans.get(req.params.id)),
  );
  app.post(
    `${ROUTE}/:id/cancel`,
    handle(req => binaryScans.cancel(req.params.id)),
  );
  // {"organization"} is what the page shows, as for a start (report-writer.cjs startWork()). Answers the
  // analysis without its result: saved and posted, or saveError and postError.
  app.post(
    `${ROUTE}/:id/retry`,
    handle(req => binaryScans.retry(req.params.id, { named: req.body?.organization ?? null })),
  );
  app.delete(
    `${ROUTE}/:id`,
    handle(req => binaryScans.remove(req.params.id)),
  );
  // Made now and kept nowhere. The file name and type come from the service's fixed table, never from
  // the binary; the global nosniff and no-store headers apply.
  app.get(
    `${ROUTE}/:id/export`,
    handle(async (req, res) => {
      const format = typeof req.query.format === 'string' ? req.query.format : 'json';
      // A download nobody waits for any more is not made: its place is the next one's.
      const left = new AbortController();
      res.once('close', () => res.writableEnded || left.abort());
      const file = await binaryScans.export(req.params.id, format, { signal: left.signal });
      res.attachment(file.filename);
      res.setHeader('Content-Type', file.contentType);
      res.status(200).send(file.body);
    }),
  );
}

module.exports = { registerBinaryScanRoutes, binaryScanBodyParsers };
