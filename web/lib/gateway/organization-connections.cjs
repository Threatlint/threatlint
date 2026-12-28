'use strict';

/**
 * The connections of an organization of the team library's Supabase project in the web app: the service of
 * ../organization-data/connection-service.cjs, asked for the person of a browser session with the
 * gateway's own login. The rules are that service's; here is only what this app is.
 *
 *   createWebConnections({ places, page, log }) -> { serviceFor(user) }
 *     places   createOrganizationPlaces()'s (organization-place.cjs)
 *     page     the address of the confirmation page, or null: then the connections can only be read
 *     user     that of the verified session. Its organization is the only one that the service answers for,
 *              else 409 organization_changed
 *
 * This process acts for everybody who uses it, so it is trusted with less than a person's own app:
 * - it changes nothing itself: a change is a request that the person confirms on the page, where they are
 *   signed in to the project and this server is not. The project refuses the gateway anything more. Only
 *   the end of the web app's use of the organization's model is made here
 * - it takes, seals and opens no secret, so it asks no model service for its models either
 * - it is about model services: the web app has other connections of its own (management-gateway.cjs)
 */
const { createConnectionService } = require('../organization-data/connection-service.cjs');
const { organizationChanged } = require('../organization-data/refusals.cjs');
const { changeAndRead } = require('../shared-library/change-and-read.cjs');

/** What only shows something, and so may go by an answer about the person that is seconds old. */
const READS = new Set(['read', 'history', 'list', 'organizationModel', 'webModel', 'state']);

const noSecrets = async () => {
  throw new TypeError('The web gateway neither seals nor opens a secret of a connection');
};
const CREDENTIALS = Object.freeze({ ready: async () => false, seal: noSecrets, open: noSecrets });

function createWebConnections({ places, page = null, log = message => console.error(message) }) {
  const sayFailed = (doing, error) =>
    log(
      `Organizations: ${doing} for connections failed (${error?.code || error?.name || 'error'}).`,
    );

  /** The gateway's login has a function of its own for the one change that it makes. */
  const callAs = place => (called, args) =>
    called === 'set_web_model' && args.p_choice === null
      ? places.rpc(place, 'end_web_model')
      : places.rpc(place, called, args);

  function serviceFor(user) {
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
            call: callAs(place),
            change: ({ send, read, shown }) =>
              changeAndRead({ make: send, read, shown, sayFailed }),
            credentials: CREDENTIALS,
          });
        } catch (error) {
          throw places.toldOf(error, user.company.name);
        }
      },
      // Nothing outlives a request: the link ends the calls that run (project-link.cjs).
      settle: async () => {},
      close() {},
    };
    return createConnectionService({ access, page, can: {}, kinds: ['model'] });
  }

  return { serviceFor };
}

module.exports = { createWebConnections };
