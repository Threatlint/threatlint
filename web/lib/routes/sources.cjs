'use strict';

/** The /api/scm routes: each asks the source service (source-service.cjs), which every other caller uses too. */

const { SOURCE_MANAGER_CAPABILITIES } = require('../scm.cjs');
const { handle } = require('../http.cjs');

function registerSourceRoutes(app, { sources }) {
  const { list, connect, reconnect, disconnect, repositories, branches, checkout } = sources;
  app.get('/api/scm/providers', (_req, res) => res.json(SOURCE_MANAGER_CAPABILITIES));
  app.get('/api/scm/connections', handle(list, { fallback: 'Connections unavailable' }));
  app.post(
    '/api/scm/reconnect',
    handle(req => reconnect(req.body), { fallback: 'The saved GitHub App could not reconnect' }),
  );
  app.post(
    '/api/scm/connections',
    handle(req => connect(req.body), { status: 201, fallback: 'Connection failed' }),
  );
  app.delete('/api/scm/connections/:id', (req, res) =>
    res.status(disconnect(req.params.id) ? 204 : 404).end(),
  );
  app.get(
    '/api/scm/connections/:id/repositories',
    handle(
      async req => {
        const input = {};
        if (typeof req.query.search === 'string' && req.query.search)
          input.search = req.query.search;
        if (req.query.page !== undefined) input.page = Number(req.query.page);
        return repositories(req.params.id, input);
      },
      { fallback: 'Repositories unavailable' },
    ),
  );
  app.get(
    '/api/scm/connections/:id/branches',
    handle(
      async req =>
        branches(
          req.params.id,
          String(req.query.repositoryId || ''),
          req.query.page !== undefined ? { page: Number(req.query.page) } : {},
        ),
      { fallback: 'Branches unavailable' },
    ),
  );
  app.post(
    '/api/scm/checkout',
    handle(req => checkout(req.body), { status: 201, fallback: 'Checkout failed' }),
  );
}

module.exports = { registerSourceRoutes };
