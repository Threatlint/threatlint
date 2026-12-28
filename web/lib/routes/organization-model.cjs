'use strict';

/**
 * GET /api/organization-model: the model of the open organization (../organization-model.cjs status()),
 * for every member, a viewer too. organization is null while none is open. It holds no secret.
 *
 * And for the web gateway alone, in its workers (../model-questions.cjs):
 *   GET  /internal/organization-model/question   { question: { id, kind, purpose } or null }: what a run here
 *        asks for. Held for a while when there is nothing. It does not count as activity of the worker
 *   POST /internal/organization-model/answer     { id, value } or { id, refusal }. 404 for a question that
 *        is not open. value may hold the organization's key, and no route ever answers it
 */
const { routeSteps } = require('../shared-library/route-step.cjs');

function registerOrganizationModelRoutes(
  app,
  { organizationModel, log = message => console.error(message) },
) {
  const step = routeSteps(() => organizationModel, log);
  app.get(
    '/api/organization-model',
    step(() => organizationModel.status()),
  );
}

/** questions is createModelQuestions()'s in a worker, and null everywhere else: then both are 404. */
function registerModelQuestionRoutes(app, { questions }) {
  const notFound = res => res.status(404).json({ error: 'Not found' });
  // Not through handle(): a held request must not keep the worker from being retired.
  app.get('/internal/organization-model/question', async (_req, res) => {
    if (!questions) return notFound(res);
    const gone = new AbortController();
    res.once('close', () => gone.abort());
    const question = await questions.next(gone.signal);
    // A kept connection would hold up the end of a worker that closes just then.
    if (!res.destroyed) res.set('Connection', 'close').json({ question });
  });
  app.post('/internal/organization-model/answer', (req, res) => {
    const { id, value, refusal } = req.body || {};
    if (!questions?.answer(id, { value, refusal })) return notFound(res);
    res.json({ ok: true });
  });
}

module.exports = { registerOrganizationModelRoutes, registerModelQuestionRoutes };
