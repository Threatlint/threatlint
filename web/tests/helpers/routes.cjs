'use strict';

/**
 * Which /api routes an Express app has. registered(stack) answers a Set of "METHOD /path" for the layers of
 * a router (app.router.stack), and for the routers inside it.
 *
 * A layer does not say where a router inside it is mounted, unless that is at /. Those that this knows are
 * the routers of the open organization's connections, of the desktop app and of the web app. A route of any
 * other is "METHOD ? /path", which no list of routes has: register the route with its whole address, or tell
 * its mount here.
 *
 * organizationRoutes() answers those for the connections of the open organization, a router that is
 * mounted under /api/management only in an app with a shared library. webOrganizationRoutes() answers those
 * of the web app.
 */
const express = require('express');
const {
  registerOrganizationIntegrationRoutes,
} = require('../../lib/routes/organization-integrations.cjs');
const { addConnectionRoutes } = require('../../lib/routes/shared-connections.cjs');

/** A route registered for every method answers all the rest with 405. */
const EVERY_METHOD = 20;

/** The router of the open organization's connections in the desktop app, as { mount, stack }. */
function organizationRouter() {
  let mounted = null;
  registerOrganizationIntegrationRoutes(
    { use: (mount, { stack }) => (mounted = { mount, stack }) },
    { configuration: {}, localConnections: async () => 0 },
  );
  return mounted;
}

/** The same in the web app (lib/gateway/organization-routes.cjs), which lists no models of a typed key. */
function webOrganizationRouter() {
  const router = express.Router();
  addConnectionRoutes(router, { step: () => () => {}, listsModels: false });
  return { mount: '/api/shared-library', stack: router.stack };
}

/** The addresses in a router itself, by which one is told from another. */
const addressesIn = stack => stack.flatMap(({ route }) => route?.path ?? []).join(' ');

/** Where a router that is not at / is mounted, or '? '. */
function mountOf(stack) {
  const known = [organizationRouter(), webOrganizationRouter()];
  return known.find(each => addressesIn(stack) === addressesIn(each.stack))?.mount ?? '? ';
}

function registered(stack) {
  const found = new Set();
  const walk = (stack, mount) => {
    for (const { route, handle, slash } of stack) {
      if (route) {
        const methods = Object.keys(route.methods).map(name => name.toUpperCase());
        const named = methods.length > EVERY_METHOD ? ['GET', 'POST', 'DELETE'] : methods;
        for (const address of [route.path].flat().map(each => `${mount}${each}`))
          if (/^(?:\/api|\? )/.test(address))
            for (const method of named) found.add(`${method} ${address}`);
      } else if (handle?.stack) walk(handle.stack, slash ? mount : mountOf(handle.stack));
    }
  };
  walk(stack, '');
  return found;
}

function organizationRoutes() {
  return [...registered([{ handle: organizationRouter() }])];
}

function webOrganizationRoutes() {
  return [...registered([{ handle: webOrganizationRouter() }])];
}

module.exports = { registered, organizationRoutes, webOrganizationRoutes };
