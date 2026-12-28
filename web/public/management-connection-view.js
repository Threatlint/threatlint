'use strict';

// One view of saved connections, as the Integrations page shows it: the list with its rows, the
// connection dialog, and what an open organization adds. It composes the four parts that draw it
// (management-organization.js, management-models.js, management-integrations.js and
// management-connections.js) and gives them what makes this view the one it is: elements (its own part
// of the page, management-view-elements.js), path (where its connections are answered), organization
// (the one it starts with, or null), createForms (the single forms, or null for a view without them),
// state (its connections and providers), can (what the person may do with them) and gate, which marks a
// control that only an administrator may press. Nothing is kept outside of a view, so a page can have two.
// management.js calls createConnectionView with every page global and helper by name; no browser global
// but window is defined here (see eslint.config.cjs).
(window.ThreatlintManagement ||= {}).createConnectionView = function createConnectionView({
  parts,
  elements,
  path,
  organization: opened,
  createForms,
  state,
  fallbackProviders,
  replacedByNote,
  receivedPlace,
  fillTrackerFilters,
  document,
  profile,
  confirm,
  CustomEvent,
  api,
  node,
  button,
  option,
  toast,
  navigate,
  modelName,
  can,
  gate,
  focusLost,
  automaticServiceNow,
  createConfirmation,
}) {
  const { $, idOf, nameOf } = elements;
  function providerFor(id) {
    return state.providers.find(p => p.id === id) || fallbackProviders.find(p => p.id === id);
  }
  // The latest load by show(), which a section that names a provider waits for.
  let loading = Promise.resolve();
  const confirmation = createConfirmation(() => state.organization);
  /**
   * Asks for a change of the connections and shows the list after it. One that the person confirms on
   * the confirmation page answers no list, so it is read then. isConfirmed: false for a change that is
   * made at once, for which no tab may open.
   */
  async function change(url, options, { isConfirmed = true } = {}) {
    const asked = api(organization.placed(url), options);
    const result = await (isConfirmed ? confirmation.follow(asked) : asked);
    if (!Array.isArray(result?.connections)) {
      await loadConnections();
      return;
    }
    organization.take(result);
    renderConnections();
  }
  const organization = parts.createOrganizationPanel({
    $,
    document,
    profile,
    path,
    opened,
    replacedByNote,
    receivedPlace,
    state,
    api,
    node,
    button,
    CustomEvent,
    can,
    providerFor,
    renderConnections: () => renderConnections(),
    confirmation,
  });
  const models = parts.createModelPanel({
    $,
    idOf,
    path,
    confirm,
    state,
    api,
    node,
    button,
    option,
    toast,
    modelName,
    focusLost,
    providerFor,
    renderConnections: () => renderConnections(),
    providerControl: provider => providerControl(provider),
    organization,
    change,
  });
  const {
    renderConnections,
    providerControl,
    openSection,
    integrationStatus,
    integrationConnected,
    wireSecretSource,
    loadImports,
  } = parts.createIntegrations({
    $,
    idOf,
    nameOf,
    document,
    profile,
    path,
    opened,
    state,
    api,
    node,
    toast,
    can,
    gate,
    mayChange: organization.mayChange,
    automaticServiceNow,
    openConnection: (...args) => openConnection(...args),
    connectionCard: connection => connectionCard(connection),
    connectionsLoaded: () => loading,
    reloadConnections: () => loadConnections(),
    providerFor,
    models,
    createForms,
  });
  const { loadConnections, connectionCard, openConnection } = parts.createConnections({
    $,
    idOf,
    document,
    path,
    confirm,
    CustomEvent,
    state,
    api,
    node,
    button,
    option,
    toast,
    navigate,
    can,
    gate,
    focusLost,
    providerFor,
    automaticServiceNow,
    fallbackProviders,
    fillTrackerFilters,
    renderConnections,
    providerControl,
    wireSecretSource,
    organization,
    models,
    change,
  });
  /** Loads the list for a person who opens it, and then what can be imported into it. */
  function show() {
    loading = loadConnections();
    void loading.then(loadImports);
  }
  /** Loads the list where nothing has read it yet: what a member is told of it is for every page. */
  async function readOnce() {
    if (state.organization?.unread) await loading;
    if (state.organization?.unread) await loadConnections();
  }
  return {
    organization,
    providerFor,
    readOnce,
    show,
    loadConnections,
    renderConnections,
    openConnection,
    openSection,
    integrationStatus,
    integrationConnected,
  };
};
