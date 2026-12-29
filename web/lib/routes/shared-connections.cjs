'use strict';

/**
 * The routes for the connections of an organization and the choice of its model, for whichever app
 * mounts them: each asks one function of the service (organization-data/connection-service.cjs), and
 * holds no rule of its own.
 *
 *   addConnectionRoutes(router, { step, openId, shown })
 *     step(work)   a handler that answers work(body, req, service), or the refusal
 *                  (shared-library/route-step.cjs routeSteps())
 *     openId(req)  the id of the organization that is open for this request
 *     shown(configuration)   what a page gets for the whole configuration
 *
 *   GET    /connections               the configuration (organization-data/integrations.cjs read())
 *   GET    /connections/:id/history
 *   POST   /connections, .../connect  the form of a connection. It is saved without a test: that needs
 *                                     its secret. With useForOrganization and organizationModelFrom its
 *                                     model also becomes the organization's
 *   POST   /connections/organization-model  { integration, from }: the connection whose model is the
 *                                     organization's, or null for none
 *   POST   /connections/web-model     { allowed, from }: whether the web app may use the organization's
 *                                     model. from is the id of the choice that the page shows
 *   POST   /connections/models        { id, provider, apiKey, family, ...address }: the models a key can
 *                                     use, asked of its service with the typed key, or the saved one of
 *                                     connection id. It changes nothing and is for an administrator
 *   POST   /connections/:id/default
 *   DELETE /connections/:id
 *
 * Each change names the organization its page shows in the query (?organization=<id>; in a form, that
 * is a field of some connections) and is refused 409 organization_changed when another one, or none, is
 * open; so nothing meant for one place is saved in another. A change answers what the first route does.
 * On the web a change, but to end the use there, is refused 403 sign_in_again without a sign-in of the
 * last hours (../gateway/organization-routes.cjs), and so is the list of the models.
 */

/** The organization the page that sent a change shows. */
const namedBy = req => req.query.organization;

function addConnectionRoutes(router, { step, openId, shown }) {
  const change = work =>
    step(async (body, req, service) =>
      shown(await work(service, namedBy(req), body, req.params.id)),
    );
  const save = change((service, org, form) => service.save(org, form));

  router.get(
    '/connections',
    step(async (_body, req, service) => shown(await service.read(openId(req)))),
  );
  router.get(
    '/connections/:id/history',
    step((_body, req, service) => service.history(openId(req), req.params.id)),
  );
  router.post('/connections', save);
  router.post('/connections/connect', save);
  router.post(
    '/connections/organization-model',
    change((service, org, { integration, from }) =>
      service.chooseModel(org, { integration, from }),
    ),
  );
  router.post(
    '/connections/web-model',
    change((service, org, { allowed, from }) => service.allowWebModel(org, { allowed, from })),
  );
  router.post(
    '/connections/models',
    step((form, req, service) => service.listModels(namedBy(req), form)),
  );
  router.post(
    '/connections/:id/default',
    change((service, org, _body, id) => service.setDefault(org, id)),
  );
  router.delete(
    '/connections/:id',
    change((service, org, _body, id) => service.remove(org, id)),
  );
}

module.exports = { addConnectionRoutes, namedBy };
