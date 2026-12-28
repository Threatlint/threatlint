'use strict';

/**
 * Everything that can be done with an organization's connections and the choice of its model
 * (integrations.cjs), as one service: for a route, a tool or a script, whichever app it runs in. It
 * knows no server and no session.
 *
 *   createConnectionService({ access, listModels, can, kinds })
 *   -> { open(), read(org), save(org, form), remove(org, id), setDefault(org, id), history(org, id),
 *        chooseModel(org, choice), allowWebModel(org, choice), organizationModel(org), webModel(org),
 *        listModels(org, form), list(org), use(org, id, purpose), settle(), close() }
 *
 *   access      how this app asks the project for a person:
 *     open()    the open organization { id, name, role }, or null
 *     run(org, step, work)   answers work(place), with the place that integrations.cjs takes, while org is
 *               the open organization; else 409 organization_changed. step names the call. A refusal is
 *               an HttpError
 *     settle()  resolves once the calls that run now have ended
 *     close()   no further call
 *   listModels(connection)   asks the model service of that connection what its key can use
 *               (model-services.cjs); the app says through which network. An app without it has the
 *               project's credential service ask (models() of integrations.cjs)
 *   can, kinds  what this app may do, and with which connections (integrations.cjs). What is not
 *               stated is refused
 *
 * listModels(org, form) is for the connection that a form describes. An app that asks the model service
 * itself does so after the turn with the project has ended, so a slow service holds up nothing else.
 * use() answers a secret in plain: never answer it to a page, and never log or keep it.
 */
const { createOrganizationIntegrations } = require('./integrations.cjs');

function createConnectionService({ access, listModels = null, can, kinds }) {
  const integrations = createOrganizationIntegrations({ can, kinds });
  const step =
    name =>
    (org, ...args) =>
      access.run(org, name, place => integrations.of(place)[name](...args));
  const modelConnection = step('modelConnection');

  return {
    open: access.open,
    read: step('read'),
    save: step('save'),
    remove: step('remove'),
    setDefault: step('setDefault'),
    history: step('history'),
    chooseModel: step('chooseModel'),
    allowWebModel: step('allowWebModel'),
    organizationModel: step('organizationModel'),
    webModel: step('webModel'),
    listModels: listModels
      ? async (org, form) => listModels(await modelConnection(org, form))
      : step('models'),
    list: step('list'),
    use: step('use'),
    settle: access.settle,
    close: access.close,
  };
}

module.exports = { createConnectionService };
