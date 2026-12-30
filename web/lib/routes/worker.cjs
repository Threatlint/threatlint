'use strict';

/**
 * What only the web gateway asks of a profile worker, with the worker's private credential (../http.cjs
 * localRequest). server.js registers these routes in a worker alone; anywhere else /internal is 404.
 * No answer holds a local report path or a credential of a connection.
 *
 *   GET  /internal/management/report/:id           { report, parsed }: a saved report
 *   GET  /internal/management/binary-scan/:scanId/finding/:findingId
 *                                                  { subject: { name, sha256 }, finding }: one finding of a
 *                                                  finished binary analysis (../binary-scan.cjs)
 *   POST /internal/management/source               connects a source with the gateway's activation input
 *   POST /internal/management/trackers             { connections, choices } for ticket triage and Metrics
 *   POST /internal/management/scm                  { connections } for this profile's CLI runs
 *   GET  /internal/management/servicenow/source    { available, instance? }: this profile's ServiceNow
 *   POST /internal/management/servicenow/page      { instance, filters, offset }: one page of its AVITs
 *   GET  /internal/activity                        { busy, working }
 *
 * The rest of /internal: registerInternalLibraryRoutes() (library.cjs) and registerModelQuestionRoutes()
 * (organization-model.cjs).
 *
 * rows is createGatewayRows() (../gateway-rows.cjs), and activity() answers { busy, working }.
 */
const { handle } = require('../http.cjs');
const { pickActivation } = require('../saved-sources.cjs');
const servicenow = require('../servicenow.cjs');

function registerWorkerRoutes(
  app,
  { rows, reports, binaryScans, activateSavedSource, fetchImpl, activity },
) {
  app.get('/internal/management/report/:id', (req, res) => {
    const located = reports.find(req.params.id);
    if (!located) return res.status(404).json({ error: 'Report not found' });
    res.json({ report: reports.metadata(located.report), parsed: reports.read(located.report) });
  });
  // What a ticket for the finding is written from: 404 when it is not kept here, 409 while it is analysed.
  app.get(
    '/internal/management/binary-scan/:scanId/finding/:findingId',
    handle(req => binaryScans.finding(req.params.scanId, req.params.findingId)),
  );
  app.post('/internal/management/source', async (req, res) => {
    try {
      // The gateway's activation input (management-gateway.cjs): only the activation fields are read.
      res.json(await activateSavedSource(pickActivation(req.body || {})));
    } catch {
      res.status(502).json({
        error: 'Source connection could not be activated. Check its credentials and permissions.',
      });
    }
  });
  app.post('/internal/management/trackers', (req, res) => {
    const connections = req.body?.connections;
    if (!Array.isArray(connections) || connections.length > 10)
      return res.status(400).json({ error: 'Invalid tracker connections' });
    res.json({ ok: true, count: rows.takeTrackers(connections, req.body?.choices) });
  });
  app.post('/internal/management/scm', (req, res) => {
    const connections = req.body?.connections;
    if (!Array.isArray(connections) || connections.length > 64)
      return res.status(400).json({ error: 'Invalid source-control connections' });
    res.json({ ok: true, count: rows.takeScm(connections) });
  });
  app.get('/internal/management/servicenow/source', (_req, res) => {
    try {
      const credentials = servicenow.validateCredentials({});
      res.json({ instance: credentials.instance, available: true });
    } catch {
      res.json({ available: false });
    }
  });
  app.post(
    '/internal/management/servicenow/page',
    handle(async (req, res) => {
      try {
        const credentials = servicenow.validateCredentials({});
        if (credentials.instance !== req.body?.instance)
          return res.status(409).json({ error: 'ServiceNow instance changed' });
        res.json(
          await servicenow.fetchAvitPage(credentials, {
            filters: req.body?.filters || {},
            offset: req.body?.offset ?? 0,
            fetchImpl: fetchImpl || fetch,
            signal: AbortSignal.timeout(25_000),
          }),
        );
      } catch {
        res.status(502).json({
          error:
            'ServiceNow issues could not be read. Check this profile’s ServiceNow Settings and filters.',
        });
      }
    }),
  );
  app.get('/internal/activity', (_req, res) => res.json(activity()));
}

module.exports = { registerWorkerRoutes };
