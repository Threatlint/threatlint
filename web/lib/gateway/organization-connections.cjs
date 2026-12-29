'use strict';

/**
 * The connections of an organization of the team library's Supabase project in the web app: the service of
 * ../organization-data/connection-service.cjs, asked for the person of a browser session with the
 * gateway's own login. The rules are that service's; here is only what this app is.
 *
 *   createWebConnections({ places, log }) -> { serviceFor(user, token) }
 *     places   createOrganizationPlaces()'s (organization-place.cjs)
 *     user     that of the verified session. Its organization is the only one that the service answers for,
 *              else 409 organization_changed
 *     token    the access token of the person's sign-in while it counts for a change (kept-tokens.cjs), or
 *              null. Without one a change is refused 403 sign_in_again, and nothing is sent
 *
 * This process acts for everybody who uses it, so it is trusted with less than a person's own app:
 * - its login of the database reads, and ends the web app's use of the organization's model. Every other
 *   change goes with the person's token to the credential service, which checks it by itself
 * - a typed key is sent there alone, to be sealed, and a saved one never comes back. The service also asks
 *   a model service for its models: this server never asks an address that somebody typed
 * - it is about model services: the web app has other connections of its own (management-gateway.cjs)
 */
const { createConnectionService } = require('../organization-data/connection-service.cjs');
const { organizationChanged } = require('../organization-data/refusals.cjs');
const { changeAndRead } = require('../shared-library/change-and-read.cjs');

/** What only shows something, and so may go by an answer about the person that is seconds old. */
const READS = new Set(['read', 'history', 'list', 'organizationModel', 'webModel']);

function createWebConnections({ places, log = message => console.error(message) }) {
  const sayFailed = (doing, error) =>
    log(
      `Organizations: ${doing} for connections failed (${error?.code || error?.name || 'error'}).`,
    );

  /** To end the use on the web needs no token, and so it is a function of its own here. */
  const callAs = (place, token) => (called, args) => {
    if (called !== 'set_web_model') return places.rpc(place, called, args, { token });
    return args.p_choice === null
      ? places.rpc(place, 'end_web_model')
      : places.rpc(place, 'allow_web_model', args, { token });
  };

  function credentialsOf(place, token) {
    const ask = (action, request) =>
      places.invoke(
        place,
        'threatlint-credentials',
        { action, organization: place.id, ...request },
        { token },
      );
    return {
      // Whether the service is there is said when it is needed.
      ready: async () => true,
      seal: async request => (await ask('seal', request))?.secrets,
      models: request => ask('models', request),
    };
  }

  function serviceFor(user, token = null) {
    const access = {
      async open() {
        if (!user.company) return null;
        const { id, name, role } = await places.placeOf(user);
        return { id, name, role };
      },
      async run(org, step, work) {
        if (!user.company || org !== user.company.organizationId) throw organizationChanged();
        try {
          const place = await places.placeOf(user, { fresh: !READS.has(step) });
          const { id, name, role, number } = place;
          return await work({
            ...{ org: id, name, role, reader: number },
            call: callAs(place, token),
            change: ({ send, read, shown }) =>
              changeAndRead({ make: send, read, shown, sayFailed }),
            credentials: credentialsOf(place, token),
          });
        } catch (error) {
          throw places.toldOf(error, user.company.name);
        }
      },
      // Nothing outlives a request: the link ends the calls that run (project-link.cjs).
      settle: async () => {},
      close() {},
    };
    return createConnectionService({ access, can: {}, kinds: ['model'] });
  }

  return { serviceFor };
}

module.exports = { createWebConnections };
