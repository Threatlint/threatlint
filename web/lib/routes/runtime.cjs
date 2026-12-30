'use strict';

/** Authorized runtime scanning. Credentials stay in runner memory for one scan. */

const { handle } = require('../http.cjs');

const EXPORT_FORMATS = ['json', 'md', 'html'];

function registerRuntimeRoutes(app, { runtime, history }) {
  app.post(
    '/api/runtime/scans',
    handle(
      async req => {
        const { organization, ...config } = req.body || {};
        const { id } = await runtime.start(config, { named: organization ?? null });
        history.add(id);
        return { id };
      },
      { status: 202, fallback: 'Scan rejected' },
    ),
  );
  app.get('/api/runtime/scans', (_req, res) => res.json(history.summaries()));
  app.get(
    '/api/runtime/scans/:id',
    handle(req => runtime.get(req.params.id)),
  );
  app.post(
    '/api/runtime/scans/:id/cancel',
    handle(req => {
      runtime.cancel(req.params.id);
      return { ok: true };
    }),
  );
  app.get('/api/runtime/scans/:id/export', (req, res) => {
    const format = EXPORT_FORMATS.includes(req.query.format) ? req.query.format : 'json';
    handle(() => {
      const { contentType, body } = runtime.exportScan(req.params.id, format);
      res.setHeader('Content-Type', contentType);
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="threatlint-runtime-${req.params.id.slice(0, 8)}.${format}"`,
      );
      res.send(body);
    })(req, res);
  });
  app.post(
    '/api/runtime/auth/browser/start',
    handle(req => runtime.startBrowser(req.body), {
      status: 201,
      fallback: 'Browser sign-in unavailable',
    }),
  );
  app.post(
    '/api/runtime/auth/browser/:id/finish',
    handle(req => runtime.finishBrowser(req.params.id), { fallback: 'Browser sign-in incomplete' }),
  );
}

module.exports = { registerRuntimeRoutes };
