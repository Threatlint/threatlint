'use strict';

// The model of the open organization on the Integrations page: which connection to a model service
// has it, what is said of it there, and the part of the connection dialog that lists the models of a
// key and chooses one. Here an administrator also allows the web app to use that model. The server
// decides who may change it and never answers a key
// (web/lib/routes/organization-integrations.cjs). Where changes are confirmed on the confirmation
// page (organization.confirmedOn()), the key, the list of its models and the choice for the
// organization are there, and only a model ID is typed here. A library without it keeps its
// connections: then this part shows one sentence and sends nothing. management-connection-view.js calls
// createModelPanel once for each view and passes, by name, every page global and helper these functions
// use; no browser global but window is defined here (see eslint.config.cjs).
(window.ThreatlintManagement ||= {}).createModelPanel = function createModelPanel({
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
  renderConnections,
  providerControl,
  organization,
  change,
}) {
  // The fields of a model service that this part shows instead of the dialog's own ones.
  const FIELDS = Object.freeze(['model', 'effort', 'family']);
  const isModel = provider => Boolean(state.organization) && provider?.kind === 'model';
  const supported = () => Boolean(state.organization) && state.organization.choosesModel !== false;
  /** The connection whose model is the organization's, or null. */
  const chosen = () =>
    state.connections.find(({ id }) => id === state.organizationModel?.integration) || null;
  const isChosen = connection => Boolean(connection) && connection === chosen();
  /** The company or cloud alone: the row of Anthropic also names Claude. */
  const serviceOf = provider => (providerFor(provider)?.label || provider).replace(/ \(.*\)$/, '');
  const nameOf = ({ provider, model }) => `${modelName(model)} from ${serviceOf(provider)}`;
  /** The permission is for the choice that counts now, so it ends with it. */
  const endsWeb = () =>
    state.webModel?.allowed
      ? ' The web app then stops using the organization model until you allow it again.'
      : '';
  /** What choosing another model does to the one before, or '' when there is none. */
  const replaces = () =>
    chosen()
      ? `This replaces ${nameOf(chosen())}. People who chose their own model keep it.${endsWeb()}`
      : '';
  /** What the organization loses when `connection` is removed or turned off, or ''. */
  const losing = connection =>
    isChosen(connection)
      ? `${nameOf(connection)} is the organization model. ${state.organization.name} then has none, and nobody can review with it until you choose another.${endsWeb()}`
      : '';

  /**
   * Whether the web app may use the organization's model: a choice for who may change it, else a
   * sentence. An administrator can end it everywhere, as that needs no confirmation. Nothing without a
   * model, or from a library without migration 0011.
   */
  function webUse() {
    if (!chosen() || !state.webModel) return [];
    const { allowed, setBy, setAt } = state.webModel;
    const note = node('p', 'field-note small subtle');
    if (!organization.mayChange() && !(allowed && organization.administers())) {
      note.textContent = allowed
        ? 'The web app may use it too.'
        : `The web app may not use it. An administrator can allow that ${organization.changesHere() ? 'here' : 'in the Threatlint desktop app'}.`;
      return [note];
    }
    const label = node('label', 'checkbox-label');
    const use = Object.assign(node('input'), { type: 'checkbox', checked: allowed });
    use.id = idOf('organization-model-web');
    note.id = idOf('organization-model-web-note');
    use.setAttribute('aria-describedby', note.id);
    note.textContent = [
      'The web app’s server then receives the key for each review, and keeps it in memory until a set of reviews ends. It does not save it.',
      allowed && setAt ? `Allowed ${organization.signed(setBy, setAt)}.` : '',
    ]
      .filter(Boolean)
      .join(' ');
    label.append(use, node('span', '', 'Also use it on the web'));
    use.addEventListener('change', () => void setWebUse(use));
    return [label, note];
  }
  async function setWebUse(control) {
    const allowed = control.checked;
    control.disabled = true;
    try {
      // The choice that this page shows: another one by now is refused.
      const body = { allowed, from: state.organizationModel.id };
      const isConfirmed = allowed;
      await change(`${path}/connections/web-model`, { method: 'POST', body }, { isConfirmed });
      toast(
        allowed
          ? 'The web app may use the organization model now.'
          : 'The web app no longer uses the organization model.',
      );
    } catch (error) {
      toast(error.message, true);
      control.checked = !allowed;
      control.disabled = false;
    }
    if (focusLost()) $('organization-model-web')?.focus();
  }

  /** What stands above the model services: which model it is, and whether the web app may use it. */
  function summary() {
    const line = node('p', 'organization-model-line');
    if (!supported())
      line.textContent =
        'This library cannot choose an organization model yet. The library owner has to update it.';
    else if (chosen()) line.append('Organization model: ', node('strong', '', nameOf(chosen())));
    else line.textContent = 'No organization model is chosen.';
    return [line, ...webUse()];
  }
  const tag = () => node('span', 'model-tag', 'Organization model');

  /** The button that makes a connection's model the organization's, or null where it cannot be. */
  function useButton(connection) {
    if (!supported() || !connection.model || !connection.hasApiKey) return null;
    if (connection.enabled === false || isChosen(connection)) return null;
    return button('Use for the organization', async control => {
      const question = `Use ${nameOf(connection)} for the reviews of ${state.organization.name}?`;
      const text = [question, replaces()].filter(Boolean).join(' ');
      if (!organization.confirmedOn() && !confirm(text)) return;
      control.disabled = true;
      try {
        await change(`${path}/connections/organization-model`, {
          method: 'POST',
          body: { integration: connection.id, from: state.organizationModel?.id ?? null },
        });
        if (focusLost()) providerControl(connection.provider)?.focus();
        toast(`${nameOf(connection)} is now the organization model.`);
      } catch (error) {
        toast(error.message, true);
        control.disabled = false;
        if (focusLost()) control.focus();
      }
    });
  }

  // ── The connection dialog ────────────────────────────────────────────────────────────────────

  // What the dialog shows: { provider, connection }, or null for a service without models.
  let open = null;
  // The latest load; an answer to an earlier one, or for another service, is dropped.
  let loads = 0;
  const families = () => [...$('management-model-family').querySelectorAll('input')];
  const model = () => $('management-model-id').value.trim() || $('management-model').value;

  /** Lists `models` in the select, with the saved one, which this key may not list. */
  function fillModels(models, selected) {
    const listed = models.map(({ id, name }) => option(id, name === id ? modelName(id) : name));
    if (selected && !models.some(({ id }) => id === selected))
      listed.unshift(option(selected, modelName(selected)));
    const none = models.length ? 'Choose a model' : 'Load models to choose';
    $('management-model').replaceChildren(option('', none), ...listed);
    $('management-model').value = selected;
  }
  /** The choice for the organization follows the form: only an enabled connection with a model has it. */
  function renderChoice() {
    const use = $('management-model-use');
    const onPage = organization.confirmedOn();
    const possible = Boolean(model()) && $('management-connection-enabled').checked;
    use.disabled = !possible;
    const known = isChosen(open.connection);
    $('management-model-use-label').hidden = known || Boolean(onPage);
    // An effort is one of a model, so it needs the ID here.
    $('management-model-effort').disabled = Boolean(onPage) && !model();
    let about = replaces();
    if (known)
      about = `This is the organization model of ${state.organization.name}. A change here applies to everyone who uses it.`;
    else if (onPage) about = `On ${onPage} you also choose whether it is the organization model.`;
    else if (!possible) about = 'Choose a model and keep the connection enabled to use it.';
    $('management-model-use-note').textContent = about;
  }
  /** Shows the models of one service in the dialog, or nothing for any other kind of connection. */
  function show(provider, connection) {
    loads++;
    const shown = isModel(provider) && supported();
    $('management-connection-model').hidden = !shown;
    open = shown ? { provider, connection } : null;
    if (!open) return;
    const saved = connection?.model || '';
    // Microsoft Foundry lists nothing, and Amazon Bedrock no Claude: there the ID is typed.
    const foundry = provider.id === 'foundry';
    const typed = foundry || provider.id === 'bedrock';
    // Where the key is entered on the confirmation page, its models are listed there.
    const onPage = organization.confirmedOn();
    $('management-model-picker').hidden = foundry || Boolean(onPage);
    const manual = $('management-model-manual');
    if (typed) $('management-model-manual-place').append(manual);
    else $('management-model-more-fields').append(manual);
    $('management-model-id-label').textContent = foundry
      ? 'Deployment name'
      : typed
        ? 'Or a model or inference profile ID, as for Claude'
        : 'Model ID';
    const isEntered = foundry || Boolean(onPage);
    $('management-model-id-note').hidden = !onPage;
    $('management-model-id-note').textContent = foundry
      ? 'Without one you cannot use this connection for reviews.'
      : `Leave it empty to choose from the models of the key on ${onPage}.`;
    fillModels([], isEntered ? '' : saved);
    $('management-model-id').value = isEntered ? saved : '';
    $('management-model-family').hidden = !foundry;
    for (const radio of families()) radio.checked = radio.value === connection?.family;
    const effort = provider.fields.find(({ name }) => name === 'effort');
    $('management-model-effort').replaceChildren(
      ...(effort?.options || []).map(({ value, label }) => option(value, label)),
    );
    $('management-model-effort').value = connection?.effort || '';
    $('management-model-more').open = false;
    $('management-model-source').textContent = '';
    $('management-model-load').disabled = false;
    $('management-model-use').checked = !chosen() && !onPage;
    renderChoice();
  }
  /** Asks the service for its models, with the typed key or the saved one: only on the button. */
  async function loadModels() {
    const load = ++loads;
    const { provider, connection } = open;
    const body = { provider: provider.id };
    if (connection) body.id = connection.id;
    for (const control of $('management-connection-fields').querySelectorAll('input, select'))
      if (!control.disabled) body[control.name] = control.value.trim();
    const key = $('management-connection-apiKey').value.trim();
    if (key) body.apiKey = key;
    $('management-model-load').disabled = true;
    $('management-connection-error').textContent = '';
    $('management-model-source').textContent = 'Loading models…';
    try {
      const { models } = await api(organization.placed(`${path}/connections/models`), {
        method: 'POST',
        body,
      });
      if (load !== loads) return;
      fillModels(models, $('management-model').value);
      $('management-model-source').textContent = models.length
        ? `${models.length} model${models.length > 1 ? 's' : ''} available with this key`
        : 'This key lists no models. Enter a model ID instead.';
      renderChoice();
    } catch (error) {
      if (load !== loads) return;
      $('management-model-source').textContent = '';
      $('management-connection-error').textContent = error.message;
    } finally {
      if (load === loads) $('management-model-load').disabled = false;
    }
  }
  /** What the dialog adds to the form of a model service, or an error that says what is missing. */
  function values() {
    if (!open) return {};
    const chosenModel = model();
    const form = {
      model: chosenModel,
      effort: chosenModel ? $('management-model-effort').value : '',
    };
    if (open.provider.id === 'foundry') {
      form.family = families().find(radio => radio.checked)?.value || '';
      if (chosenModel && !form.family) throw new Error('Say whether it is a Claude model.');
    }
    const use = $('management-model-use');
    if (use.checked && !use.disabled && !isChosen(open.connection)) {
      form.useForOrganization = true;
      form.organizationModelFrom = state.organizationModel?.id ?? null;
    }
    return form;
  }
  /** Whether the person agrees to what saving this form takes from the organization. */
  function agreed({ enabled, model: kept }) {
    if (organization.confirmedOn()) return true;
    const lost = open && (!enabled || !kept) ? losing(open.connection) : '';
    return (
      !lost ||
      confirm(`Save ${open.connection.name} ${enabled ? 'without a model' : 'turned off'}? ${lost}`)
    );
  }

  $('management-model-load').addEventListener('click', loadModels);
  $('management-model').addEventListener('change', () => {
    $('management-model-id').value = '';
    renderChoice();
  });
  $('management-model-id').addEventListener('input', () => {
    $('management-model').value = '';
    renderChoice();
  });
  $('management-connection-enabled').addEventListener('change', () => {
    if (open) renderChoice();
  });
  // An answer that arrives after the dialog closed says nothing to the next one.
  $('management-connection-dialog').addEventListener('close', () => loads++);

  return { FIELDS, isModel, isChosen, losing, summary, tag, useButton, show, values, agreed };
};
