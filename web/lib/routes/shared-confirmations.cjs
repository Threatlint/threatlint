'use strict';

/**
 * How a request for the confirmation page stands (lib/organization-data/confirmations.cjs), the same in
 * both apps. The steps that make one answer { confirmation } themselves (shared-connections.cjs,
 * shared-members.cjs); the page of the app then follows it here. There is no route that confirms: that is
 * between the person, the page and the project.
 *
 *   GET  /api/shared-library/confirmations/:id?organization=<id>
 *   POST /api/shared-library/confirmations/:id/decline?organization=<id>   takes it back while it waits.
 *                                       After an answer it changes nothing, and says how it was answered
 *
 * Both answer { id, kind, state, until, link }, to the person who asked for it only: 404 not_found for
 * everybody else. state is 'waiting', 'confirmed', 'declined' or 'expired'; link is the page with the
 * request's id behind the #. Refusals besides: 409 organization_changed (another one is open here), 409
 * library_outdated, 409 no_confirmation_page, and those of the organization steps.
 */
const { routeSteps } = require('../shared-library/route-step.cjs');

const CONFIRMATIONS = '/api/shared-library/confirmations';

/**
 * shared: the shared library (createSharedLibrary), or null when none is configured. sharedFor(req)
 * answers it instead where each request has a person of its own; only its confirmations are used.
 */
function registerSharedConfirmationRoutes(
  app,
  { shared = null, sharedFor = () => shared, log = message => console.error(message) } = {},
) {
  const step = routeSteps(sharedFor, log);
  app.get(
    `${CONFIRMATIONS}/:id`,
    step((_body, req, { confirmations }) =>
      confirmations.state(req.query.organization, req.params.id),
    ),
  );
  app.post(
    `${CONFIRMATIONS}/:id/decline`,
    step((_body, req, { confirmations }) =>
      confirmations.decline(req.query.organization, req.params.id),
    ),
  );
}

module.exports = { registerSharedConfirmationRoutes };
