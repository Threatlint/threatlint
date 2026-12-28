'use strict';

// The Integrations page while an organization is open: whose connections these are and who may
// change them, the history of a connection, and the notice about a connection that goes to a new
// place. Its model is management-models.js. The server answers all of it with the connections
// (web/lib/routes/organization-integrations.cjs); management-connections.js hands every answer to
// take(). While an organization is open but not read, or cannot be read, the page shows nothing of this
// computer in its place. Without an organization the page is the person's own, as before.
// management-connection-view.js calls createOrganizationPanel once for each view and passes, by name,
// every page global and helper these functions use. opened is the organization the view starts with, or
// null; replacedByNote names what its note stands in place of, and receivedPlace is where Roles &
// access says what a computer received, or null for a view that says nothing there. An answer with can
// or kinds is of an app that does less with these connections itself: the page offers what the answer
// says, and never asks which app it is in. No browser global but window is defined here (see
// eslint.config.cjs). No answer holds a secret, so none is shown.
(window.ThreatlintManagement ||= {}).createOrganizationPanel = function createOrganizationPanel({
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
  renderConnections,
  confirmation,
}) {
  const CONNECTIONS = `${path}/connections`;
  // Until the first answer the page knows only which organization is open, and may change nothing.
  if (opened) state.organization = { ...opened, canChange: false, unread: true };
  const current = () => state.organization;
  /** Where a change is confirmed, or '' when the app makes it itself and asks before. */
  const confirmedOn = confirmation.host;
  /** Whether this app can change these connections: by itself, or on the confirmation page. */
  const changesHere = () => Boolean(confirmedOn()) || current()?.can?.change !== false;
  /** Whether the person may change them at all: their own, or the organization's as an administrator. */
  const administers = () => can('manageSettings') && current()?.canChange !== false;
  /** Whether the person may change connections here. */
  const mayChange = () => administers() && changesHere();
  /** url for a change; it names the organization this page shows, so it never lands in another. */
  const placed = url =>
    current() ? `${url}?organization=${encodeURIComponent(current().id)}` : url;

  // ── Who and when ─────────────────────────────────────────────────────────────────────────────

  const personOf = login => (login ? `@${login}` : 'someone');
  function dayOf(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime())
      ? ''
      : ` on ${date.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' })}`;
  }
  const signed = (login, at) => `by ${personOf(login)}${dayOf(at)}`;

  /** What a member sees of a connection besides its name: its fields, its secrets, who and when. */
  function factsOf(connection) {
    const list = node('dl', 'organization-facts');
    const fact = (label, value) => list.append(node('dt', '', label), node('dd', '', value));
    for (const field of providerFor(connection.provider)?.fields || []) {
      const value = connection[field.name];
      const chosen = field.options?.find(choice => choice.value === value)?.label;
      if (value) fact(field.label || field.name, chosen || value);
    }
    for (const secret of connection.secrets || [])
      fact(secret.label, `Saved ${signed(secret.setBy, secret.setAt)}`);
    fact('Last changed', signed(connection.changedBy, connection.changedAt));
    return list;
  }

  // ── The history of a connection ──────────────────────────────────────────────────────────────

  function historyEntry({ at, by, text, changes = [] }) {
    const entry = node('li');
    entry.append(node('p', '', `${text} ${signed(by, at)}`));
    const list = node('ul', 'small subtle');
    for (const { label, from, to } of changes)
      list.append(node('li', '', `${label}: ${from ? `${from} → ` : ''}${to || 'empty'}`));
    if (changes.length) entry.append(list);
    return entry;
  }
  async function openHistory(connection) {
    const list = $('management-history-list');
    list.replaceChildren(node('li', 'subtle', 'Loading…'));
    $('management-history-title').textContent = `History of ${connection.name}`;
    $('management-history-dialog').showModal();
    try {
      const { entries } = await api(`${CONNECTIONS}/${encodeURIComponent(connection.id)}/history`);
      list.replaceChildren(...entries.map(historyEntry));
    } catch (error) {
      list.replaceChildren(node('li', 'form-error', error.message));
    }
  }

  // ── Whose connections these are ──────────────────────────────────────────────────────────────

  function whoChanges({ name, canChange }) {
    if (!canChange) return `Only an administrator of ${name} can change them.`;
    if (!changesHere())
      return "Connections can be changed here when the library's owner has set up the confirmation page. Until then, administrators change them in the Threatlint desktop app, in Settings → Integrations.";
    const where = confirmedOn() ? `, and confirm each change on ${confirmedOn()}` : '';
    return `Administrators change them${where}. A connection is not tested when it is saved.`;
  }
  function noteText({ name, canChange, kinds, localConnections: count }) {
    const own =
      count === 1
        ? '1 connection saved on this computer is your own: it is not listed here.'
        : `${count} connections saved on this computer are your own: they are not listed here.`;
    return [
      kinds
        ? `These are the model services of ${name}. Every member sees the same. One of them can be the organization model.`
        : `These are the connections of ${name}. Every member sees the same. Threatlint uses the ones for source control, Jira, Azure Boards and GitHub Issues, and the organization model, for everyone who can start work here. It does not use the others yet.`,
      whoChanges({ name, canChange }),
      ...(count ? [own] : []),
    ].join(' ');
  }

  // ── A connection that goes to a new place ────────────────────────────────────────────────────

  // Which changes the person has seen, on this computer: { <connection>: <time of the change> }.
  const seenKey = () => `threatlint.moved.${profile?.person?.githubId || ''}.${current().id}`;
  function seen() {
    try {
      return JSON.parse(profile.storage.getItem(seenKey())) || {};
    } catch {
      return {};
    }
  }
  function renderMoved() {
    const known = current() ? seen() : {};
    const moved = (current()?.moved || []).filter(({ id, at }) => known[id] !== at);
    $('organization-moved').hidden = !moved.length;
    $('organization-moved-text').textContent = moved.map(({ text }) => text).join(' ');
  }
  $('organization-moved-close').addEventListener('click', () => {
    const all = Object.fromEntries((current()?.moved || []).map(({ id, at }) => [id, at]));
    try {
      profile.storage.setItem(seenKey(), JSON.stringify(all));
    } catch {
      // Not kept: the notice shows again with the next page.
    }
    $('organization-moved').hidden = true;
  });

  // ── What the computers of people who may no longer use a connection received ─────────────────

  function secretsReceived(secrets) {
    const list = node('ul');
    for (const { name, label, receivedAt } of secrets)
      list.append(node('li', '', `${name}: ${label}, received${dayOf(receivedAt)}`));
    return list;
  }
  const CANNOT_LIST =
    'This library cannot list the tokens that the computers of people who left or were made a viewer received. The library owner has to update it.';
  /** The library's migration 0005 is older than this list: the server answers null then. */
  const cannotList = () => current()?.received === null;
  /** For administrators: each saved secret that somebody who left, or is a viewer now, received. */
  function renderReceived() {
    const people = current()?.received || [];
    $('organization-received').hidden = !people.length && !cannotList();
    $('organization-received-about').hidden = cannotList();
    $('organization-received-unknown').hidden = !cannotList();
    $('organization-received-unknown').textContent = cannotList() ? CANNOT_LIST : '';
    $('organization-received-list').replaceChildren(
      ...people.map(({ login, role, endedAt, secrets }) => {
        const entry = node('li');
        const isViewer = role === 'viewer';
        const who = login ? `@${login}` : isViewer ? 'A member' : 'A former member';
        const what = isViewer ? 'is a viewer now' : `left${dayOf(endedAt)}`;
        entry.append(node('strong', '', `${who} ${what}`), secretsReceived(secrets));
        return entry;
      }),
    );
  }
  /**
   * The same for the person just removed or made a viewer under Roles & access (management-members.js),
   * where that was done. Any other role uses the connections: then what was said of that person goes,
   * and what was said of somebody else stays.
   */
  let changes = 0;
  let toldOf = '';
  async function showReceivedBy({ detail }) {
    if (!receivedPlace) return;
    const { organization, member } = detail;
    const usesConnections = member.role !== null && member.role !== 'viewer';
    const person = `${organization} ${member.githubId || member.login}`;
    if (usesConnections && person !== toldOf) return;
    toldOf = person;
    const change = ++changes;
    const show = (...parts) => {
      if (change !== changes) return;
      receivedPlace.hidden = !parts.length;
      receivedPlace.replaceChildren(...parts);
    };
    show();
    if (organization !== current()?.id || !member.login || usesConnections) return;
    const who = `@${member.login}`;
    let answer;
    try {
      answer = await api(CONNECTIONS);
    } catch {
      show(
        node(
          'p',
          '',
          `Which tokens the computer of ${who} received could not be read. Look under Tokens to replace in Settings → Integrations.`,
        ),
      );
      return;
    }
    if (answer.organization?.id !== organization) return;
    take(answer);
    renderConnections();
    if (cannotList()) {
      show(node('p', '', CANNOT_LIST));
      return;
    }
    const receiver = current().received?.find(({ login }) => login === member.login);
    if (receiver)
      show(
        node(
          'p',
          '',
          `The computer of ${who} received these tokens. Replace them at their services; Settings → Integrations lists them until you do.`,
        ),
        secretsReceived(receiver.secrets),
      );
  }

  /** Shows text about the open organization in place of what is said of this computer's connections. */
  function renderNote(text) {
    for (const own of replacedByNote) $(own).hidden = Boolean(current());
    $('organization-note').hidden = !text;
    $('organization-note').textContent = text;
  }
  renderNote('');
  // The organization's model and its use on the web as the last answer had them, so that General hears
  // of a change only.
  let modelTaken;
  function announceModel() {
    const { integration } = state.organizationModel || {};
    const { enabled, revision } = state.connections.find(({ id }) => id === integration) || {};
    const allowed = state.webModel?.allowed;
    const taken = JSON.stringify([current()?.id, integration, enabled, revision, allowed]);
    if (modelTaken !== undefined && modelTaken !== taken)
      document.dispatchEvent(new CustomEvent('threatlint:organization-model'));
    modelTaken = taken;
  }
  /** Takes an answer of the server: the connections and what is said about them. */
  function take(answer) {
    state.connections = Array.isArray(answer.connections) ? answer.connections : [];
    state.organization = answer.organization || null;
    state.organizationModel = answer.organizationModel || null;
    state.webModel = answer.webModel || null;
    renderNote(current() ? noteText(current()) : '');
    renderMoved();
    renderReceived();
    announceModel();
  }

  /** After a read that failed: what an earlier one answered stays, and nothing else takes its place. */
  function readFailed() {
    if (!current()?.unread) return;
    $('management-connections').replaceChildren();
    renderNote(
      `${current().name} is open, but its connections could not be read.${replacedByNote.length ? ' Your own are not shown or used meanwhile.' : ''}`,
    );
  }

  const historyButton = connection => button('History', () => openHistory(connection));

  return {
    ...{ take, readFailed, mayChange, placed, factsOf, historyButton, showReceivedBy },
    ...{ confirmedOn, administers, changesHere, signed, dayOf },
  };
};
