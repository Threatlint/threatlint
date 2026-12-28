'use strict';

// The connect sub-card of the Integrations page: the form of one integration that has a single saved
// configuration, shown alone in #integration-connect-dialog. The forms themselves belong to
// workbench-integration-settings.js and scanners.js; this part keeps which one is open, which are
// connected, and what the user typed while a form was being filled. management-integrations.js calls
// createIntegrationForms once and passes, by name, every helper these functions use; an item is a row
// of its catalogue. No browser global but window is defined here (see eslint.config.cjs). A secret
// input is only ever emptied here, never read.
(window.ThreatlintManagement ||= {}).createIntegrationForms = function createIntegrationForms({
  $,
  wireSecretSource,
  resetSecretSources,
}) {
  // Whether each single-configuration integration is connected, as its script last announced.
  const configured = new Map();
  // The integration whose form the sub-card shows.
  let current = null;
  // The sub-card's fields the user changed since it opened, with what they typed, so a status
  // load that finishes while the sub-card is open does not overwrite them.
  const edited = new Map();
  const subCard = $('integration-connect-dialog');

  const isConnected = item => configured.get(item.id) === true;
  const setConnected = (item, connected) => configured.set(item.id, connected);
  /** The sub-card's heading and submit wording for a single-configuration integration. */
  function nameSubCard(item) {
    const form = $(item.form);
    const submit = form?.querySelector('button[type="submit"]');
    if (submit) submit.textContent = isConnected(item) ? 'Save and reconnect' : 'Connect';
    $('integration-connect-title').textContent =
      `${isConnected(item) ? 'Manage' : 'Connect'} ${item.name}`;
  }
  /** Opens the sub-card with the form of an integration, under the title of its group. */
  function open(item, groupTitle) {
    current = item.id;
    edited.clear();
    for (const form of $('integration-connect-body').querySelectorAll('form')) {
      form.hidden = form.id !== item.form;
      if (form.hidden) continue;
      const alert = form.querySelector('[role="alert"]');
      if (alert) alert.textContent = '';
    }
    $('integration-connect-eyebrow').textContent = groupTitle.toUpperCase();
    nameSubCard(item);
    subCard.showModal();
  }
  /** Closes the sub-card if it shows this integration. */
  function close(item) {
    if (current === item.id) subCard.close();
  }
  /** Puts back what the user typed that a status load overwrote while the sub-card was open. */
  function restoreEdits() {
    for (const [field, value] of edited) if (field.value !== value) field.value = value;
  }
  /** After the script of an integration filled its form: an open sub-card of it follows the state. */
  function refresh(item) {
    if (current !== item.id) return;
    restoreEdits();
    nameSubCard(item);
  }

  for (const select of subCard.querySelectorAll('.secret-source-select')) wireSecretSource(select);
  // What the user types into the open sub-card's text fields. The scripts that own its forms fill
  // them when their saved settings load, which can finish after a deep link has opened the
  // sub-card. A secret input is never read or kept here.
  subCard.addEventListener('input', event => {
    const field = event.target;
    if (
      current &&
      field?.localName === 'input' &&
      !['checkbox', 'radio', 'password'].includes(field.type)
    )
      edited.set(field, field.value);
  });
  // A submit sends what was typed; the load that follows a successful connect fills the saved state.
  subCard.addEventListener('submit', () => edited.clear());
  subCard.addEventListener('close', () => {
    current = null;
    edited.clear();
    // A typed secret never outlives the sub-card.
    for (const input of $('integration-connect-body').querySelectorAll('input[type="password"]'))
      input.value = '';
    resetSecretSources($('integration-connect-body'));
  });

  return { isConnected, setConnected, open, close, refresh };
};
