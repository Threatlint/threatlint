'use strict';

/**
 * Manual PDF or supported structured scan report upload: POST queues the import for background triage
 * (and, when it names a ServiceNow record, the report's attachment to it once triage is done), GET polls
 * it, and POST /:id/cancel stops it while it is live. POST /:id/upload attaches the finished report to
 * its record again, and POST /:id/servicenow (or /:id/scanner with {tool}) posts the finished report;
 * each of those three only with {confirm: true}.
 */

const express = require('express');
const { handle, HttpError } = require('../http.cjs');
const {
  MAX_UPLOAD,
  MAX_FIELD,
  parseJsonUpload,
  parseMultipart,
} = require('../scan-import/vocabulary.cjs');

// JSON uploads carry the file base64-encoded (a third larger): 25 MB of report fits in 36 MiB of JSON.
const JSON_LIMIT = 36 * 1024 * 1024;

/** Upload-sized body parsers for this route only; mounted before the Workbench's 7 MB JSON parser. */
function scanImportBodyParsers(app) {
  const tooLarge = (error, _req, res, next) =>
    error?.status === 413
      ? res
          .status(413)
          .json({ error: `The upload exceeds the ${MAX_UPLOAD / 1024 / 1024} MB limit` })
      : next(error);
  app.post(
    '/api/scan-import',
    express.raw({ type: 'multipart/form-data', limit: MAX_UPLOAD + MAX_FIELD * 8 }),
    express.json({ limit: JSON_LIMIT }),
    tooLarge,
    (_req, _res, next) => next('route'),
  );
}

function registerScanImportRoutes(app, { scanImports }) {
  app.post(
    '/api/scan-import',
    handle(
      async req => {
        const type = String(req.headers['content-type'] || '');
        const upload = /^multipart\/form-data/i.test(type)
          ? parseMultipart(req.body, type)
          : /json/i.test(type)
            ? parseJsonUpload(req.body)
            : (() => {
                throw new HttpError(
                  'Upload as multipart/form-data or JSON {filename, content}',
                  415,
                );
              })();
        // What the page names (report-writer.cjs startWork()), before the first wait.
        const context = scanImports.startWork?.(upload.fields.organization ?? null);
        const { accepted } = await scanImports.create({ ...upload, context });
        return accepted;
      },
      { status: 201 },
    ),
  );
  app.get(
    '/api/scan-import',
    handle(() => scanImports.list()),
  );
  app.get(
    '/api/scan-import/:id',
    handle(req => scanImports.get(req.params.id)),
  );
  // {id, accepted}: accepted is false once the import has ended (an import whose triage is done has
  // ended, even while its report is still being attached to its record). A stopped import posts nothing.
  app.post(
    '/api/scan-import/:id/cancel',
    handle(req => scanImports.cancel(req.params.id)),
  );
  // Starts the report's attachment to the import's ServiceNow record again ({"number"} names one for an
  // import without a record); answers the job at once, with job.upload pending.
  app.post(
    '/api/scan-import/:id/upload',
    handle(req => scanImports.upload(req.params.id, req.body || {})),
  );
  app.post(
    '/api/scan-import/:id/servicenow',
    handle(req => scanImports.post(req.params.id, req.body || {})),
  );
  // DefectDojo ({"tool": "dojo"}) or SonarQube ({"tool": "sonar"}); also only with {"confirm": true}.
  app.post(
    '/api/scan-import/:id/scanner',
    handle(req => scanImports.postScanner(req.params.id, req.body || {})),
  );
}

module.exports = {
  registerScanImportRoutes,
  scanImportBodyParsers,
  parseMultipart,
  JSON_LIMIT,
  MAX_FIELD,
};
