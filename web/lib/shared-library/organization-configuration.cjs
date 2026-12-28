'use strict';

/**
 * The connections of the open organization on the desktop, and the choice of its model: the service of
 * organization-data/connection-service.cjs, asked with the person's own session. Here all of it is
 * allowed, for every kind of connection.
 *
 *   createOrganizationConfiguration({ session, client, organizations, network, page, log })
 *   -> that service
 *     network  what a request to a model service goes through (model-services.cjs listModels())
 *     page     the address of the confirmation page, or null. With one, and a project that knows it, a
 *              change is confirmed there and not made here
 *
 *   open()  waits for the saved sign-in to be read
 *   The others are refused 409 organization_changed unless org is the open organization, and
 *   otherwise as organization-turns.cjs says.
 *
 * Secrets are sealed and opened by the project's credential service, which asks the database with the
 * same session; this computer never has the key.
 */
const { createConnectionService } = require('../organization-data/connection-service.cjs');
const { isServiceMissing } = require('../organization-data/integrations.cjs');
const { listModels } = require('../organization-data/model-services.cjs');
const { createOrganizationTurns } = require('./organization-turns.cjs');

const CREDENTIAL_SERVICE = 'threatlint-credentials';

function createOrganizationConfiguration({
  session,
  client,
  organizations,
  network,
  page = null,
  log,
}) {
  const turns = createOrganizationTurns({
    session,
    client,
    organizations,
    what: 'connections',
    log,
  });

  /** Once the credential service answered, it is not asked again whether it is there. */
  let serviceFound = false;
  function credentialsOf({ who, org }) {
    const ask = (body, secrets) =>
      session.withTokenFor(who, token =>
        client.invoke(CREDENTIAL_SERVICE, body, { token, secrets }),
      );
    return {
      async ready() {
        if (serviceFound) return true;
        try {
          serviceFound = (await ask({ action: 'status' }))?.ready === true;
          return serviceFound;
        } catch (error) {
          // Any other failure is not a missing service: saving a secret says what is wrong then.
          return !isServiceMissing(error);
        }
      },
      seal: async request =>
        (
          await ask(
            { action: 'seal', organization: org, ...request },
            Object.values(request.secrets),
          )
        )?.secrets,
      open: request => ask({ action: 'open', organization: org, ...request }),
    };
  }

  const access = {
    async open() {
      if (session.method !== 'github') return null;
      await session.load();
      return organizations.active();
    },
    async run(org, step, work) {
      const who = await turns.requirePerson();
      return turns.run(who, org, { step }, turn =>
        work({
          org,
          name: turn.open.name,
          role: turn.open.role,
          reader: who.githubId,
          call: (called, values) => turn.call(`threatlint_${called}`, values),
          change: turn.change,
          credentials: credentialsOf(turn),
        }),
      );
    },
    settle: turns.settle,
    close: turns.close,
  };

  return createConnectionService({
    ...{ access, page },
    listModels: connection => listModels(connection, network),
    can: { change: true, openSaved: true },
    kinds: null,
  });
}

module.exports = { createOrganizationConfiguration };
