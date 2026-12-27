'use strict';

(() => {
  const $ = id => document.getElementById(id);
  const buttons = [...document.querySelectorAll('[data-identity]')];
  // An invitation link (/invite#t=…) keeps its token in this tab only, out of the address bar,
  // until the invitee has signed in; POST /auth/invitations/accept then checks it.
  const PENDING_INVITATION = 'threatlint.auth.pending-invitation.v1';
  const INVITATION_TOKEN = /^[A-Za-z0-9_-]{43}$/;
  const invited = location.pathname === '/invite';
  const enabledProviders = new Set();
  // Messages a page that sends the visitor back here may ask for with ?notice=.
  const NOTICES = {
    'provider-logout':
      'You are signed out of Threatlint. Your identity provider session may still be active.',
    // Signing in again reuses the refused account, so only its own workspace or an invitation helps.
    'organization-denied': invited
      ? 'That account isn’t a member of this organization.'
      : 'That account isn’t a member of this organization. Use your own workspace, or ask an administrator to invite you.',
    full: 'All places on this server are in use. Try again shortly.',
  };
  const CREATION_DRAFT = 'threatlint.organization-create.v1';
  const EMAIL_INVITATIONS =
    'Invitations by email do not work here yet. Ask an administrator to add your GitHub username.';
  const JOIN_HOLD_MS = 1000;
  let pending = true,
    currentUser = null,
    // The organizations are those of the team library, which the desktop app has too.
    shared = false,
    nameMax = 120;
  function setPending(value, status = '') {
    pending = value;
    for (const button of document.querySelectorAll('#workspace-options button'))
      button.disabled = value;
    for (const button of buttons)
      button.disabled = value || !enabledProviders.has(button.dataset.identity);
    $('identity-options').setAttribute('aria-busy', String(value));
    $('login-status').textContent = status;
  }
  function showError(error) {
    $('login-error').textContent =
      error?.error === 'access_denied'
        ? 'Sign-in was not completed. Choose an account to try again.'
        : error?.message || 'Secure sign-in could not complete. Please try again.';
  }
  async function request(url, options = {}) {
    const headers = {
      ...options.headers,
      ...(currentUser?.id ? { 'X-Threatlint-Profile': currentUser.id } : {}),
    };
    const response = await fetch(url, {
      credentials: 'same-origin',
      cache: 'no-store',
      ...options,
      headers,
    });
    const result = await response.json().catch(() => ({}));
    const { status } = response;
    const { code } = result;
    if (status === 409 && code === 'profile_changed') {
      location.reload();
      throw Object.assign(new Error('Your active account changed. Reloading your workspaces…'), {
        ...{ status, code },
      });
    }
    if (!response.ok)
      throw Object.assign(
        new Error(result.error || 'Your workspaces could not be loaded. Try again.'),
        { status, code },
      );
    return result;
  }
  const post = body => ({
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  /** The other tabs then check whose session it is now. */
  function tellOtherTabs() {
    try {
      const channel = new BroadcastChannel('threatlint-auth');
      channel.postMessage({ type: 'session-changed' });
      channel.close();
    } catch {
      /* other tabs recheck on focus */
    }
  }
  function pendingInvitation() {
    try {
      const token = window.sessionStorage.getItem(PENDING_INVITATION);
      return INVITATION_TOKEN.test(token || '') ? token : null;
    } catch {
      return null;
    }
  }
  function clearInvitation() {
    try {
      window.sessionStorage.removeItem(PENDING_INVITATION);
    } catch {
      /* the token ends with this tab */
    }
  }
  /** Moves the token of an invitation link into this tab's storage and out of the address bar. */
  function captureInvitation() {
    if (!invited) return;
    const token = new URLSearchParams((location.hash || '').slice(1)).get('t');
    if (token === null) return;
    history.replaceState({}, document.title, '/invite');
    if (!INVITATION_TOKEN.test(token)) return;
    try {
      window.sessionStorage.setItem(PENDING_INVITATION, token);
    } catch {
      /* without storage the invitation cannot survive sign-in; the page says so */
    }
  }
  function showInvitation() {
    $('login-title').textContent = 'Accept your invitation';
    if (!pendingInvitation())
      throw new Error('This invitation link is incomplete. Open the link from your email again.');
    $('login-description').textContent =
      'You’ve been invited to join an organization on Threatlint. Sign in to accept.';
  }
  function showProviders(config) {
    for (const provider of Array.isArray(config.enabledProviders) ? config.enabledProviders : [])
      enabledProviders.add(provider);
    for (const button of buttons) button.hidden = !enabledProviders.has(button.dataset.identity);
    $('identity-sso-divider').hidden = !(
      enabledProviders.has('sso') && enabledProviders.has('github')
    );
    if (!buttons.some(button => !button.hidden))
      throw new Error('Sign-in is not configured. Contact your administrator.');
  }
  function showCompany(company) {
    if (!company) return;
    $('company-context').hidden = false;
    $('company-name').textContent = company.name;
    $('personal-login-link').hidden = false;
    $('login-title').textContent = 'Organization workspace';
    $('login-description').textContent =
      `Sign in to ${company.name} with your organization account.`;
  }
  function goHome(user) {
    const slug = user?.company?.slug;
    location.replace(slug ? `/c/${window.ThreatlintAuth.normalizeCompanySlug(slug)}/` : '/');
  }
  /**
   * Whether Auth0 refused an organization sign-in. The pending company that chose the sign-in's
   * configuration says it was one; Auth0's description is a fallback when that hint was lost.
   */
  function organizationRefused(error, config) {
    return (
      error?.error === 'access_denied' &&
      (Boolean(config.company) ||
        /\bis not part of the \S+ organization\b/i.test(error.error_description || ''))
    );
  }
  /**
   * The account that just signed in is not a member of the organization it was sent to. The
   * session still open on this gateway may belong to another account, whose workspace list would
   * open that organization again: it ends, and the sign-in options show. ?choose=1 keeps a session
   * that could not end from opening the organization again. A pending invitation stays in this tab.
   */
  async function leaveRefusedOrganization() {
    setPending(true, 'Signing out…');
    try {
      await request('/auth/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
    } catch {
      /* ?choose=1 stops the organization opening again */
    }
    location.replace(
      `${pendingInvitation() ? '/invite' : '/login'}?choose=1&notice=organization-denied`,
    );
  }
  function showNotice(params, emailed = false) {
    const notice = emailed ? EMAIL_INVITATIONS : NOTICES[params.get('notice')];
    if (notice && !$('login-error').textContent) $('login-error').textContent = notice;
  }
  async function openOrganization(company) {
    setPending(true, `Opening ${company.name}…`);
    $('login-error').textContent = '';
    try {
      await window.ThreatlintAuth.loginOrganization(company);
    } catch (error) {
      showError(error);
      setPending(false);
    }
  }
  function personal() {
    if (!currentUser?.company) {
      location.replace('/');
      return;
    }
    location.assign('/login?workspace=personal');
  }
  function workspaceButton(label, note, choose) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'identity-button workspace-organization';
    const name = document.createElement('span');
    name.textContent = label;
    if (note) {
      const small = document.createElement('small');
      small.textContent = note;
      name.append(small);
    }
    const arrow = document.createElement('span');
    arrow.textContent = '→';
    arrow.setAttribute('aria-hidden', 'true');
    button.append(name, arrow);
    button.addEventListener('click', () => {
      if (!pending) void choose();
    });
    return button;
  }
  function renderOrganizations(organizations) {
    $('organization-list').replaceChildren(
      ...organizations.map(company =>
        workspaceButton(company.name, '', () => openOrganization(company)),
      ),
    );
  }
  /** Puts the name of an unfinished creation of this account back into the form. */
  function showDraft() {
    try {
      const draft = JSON.parse(window.sessionStorage.getItem(CREATION_DRAFT));
      if (
        draft?.userId === currentUser?.id &&
        typeof draft.name === 'string' &&
        draft.name.length <= nameMax
      ) {
        $('organization-name').value = draft.name;
        $('workspace-description').textContent =
          'Finish your earlier organization setup, or continue with your personal workspace.';
      }
    } catch {
      /* Storage can be unavailable; the form remains usable. */
    }
  }
  /**
   * The UUID of this account's request for an organization of that name. It is kept until the answer has
   * come, so trying again never makes a second one.
   */
  function creationRequest(name) {
    const storage = window.sessionStorage;
    let previous;
    try {
      previous = JSON.parse(storage.getItem(CREATION_DRAFT));
    } catch {
      /* a new request is safe before any network call */
    }
    if (
      !previous ||
      previous.userId !== currentUser?.id ||
      previous.name !== name ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
        previous.idempotencyKey || '',
      )
    ) {
      previous = { userId: currentUser?.id, name, idempotencyKey: crypto.randomUUID() };
      storage.setItem(CREATION_DRAFT, JSON.stringify(previous));
    }
    return previous.idempotencyKey;
  }
  async function loadWorkspaces({ automatic = false } = {}) {
    setPending(true, 'Finding your workspaces…');
    $('identity-options').hidden = true;
    $('company-context').hidden = true;
    $('personal-login-link').hidden = true;
    $('workspace-options').hidden = false;
    $('organization-create').hidden = true;
    $('organizations-retry').hidden = true;
    $('invitation-retry').hidden = true;
    $('invitation-workspaces').hidden = true;
    $('invitation-hint').hidden = true;
    $('organization-list').replaceChildren();
    $('login-error').textContent = '';
    try {
      const data = await request('/auth/organizations');
      if (!data.managementAvailable)
        throw new Error(
          'Organization discovery is unavailable. Try again or continue with your personal workspace.',
        );
      if (!Array.isArray(data.organizations))
        throw new Error('Your workspace list could not be verified. Try again.');
      const organizations = data.organizations;
      $('login-title').textContent = organizations.length
        ? 'Choose a workspace'
        : 'Set up your workspace';
      $('login-description').textContent = currentUser?.email
        ? `Signed in as ${currentUser.email}`
        : 'You’re signed in securely.';
      $('workspace-description').textContent = organizations.length
        ? 'You already belong to these organizations. Choose where to continue.'
        : 'Create an organization to work with your team, or continue with your personal workspace.';
      renderOrganizations(organizations);
      $('invitation-hint').hidden = organizations.length > 0;
      $('organization-create').hidden = !(data.canCreate === true && organizations.length === 0);
      if (!$('organization-create').hidden) showDraft();
      setPending(false);
      if (automatic && organizations.length === 1) await openOrganization(organizations[0]);
    } catch (error) {
      $('login-title').textContent = 'Your workspaces';
      $('workspace-description').textContent =
        'Your personal workspace is still available. Retry to load organization membership.';
      $('organizations-retry').hidden = false;
      showError(error);
      setPending(false);
    }
  }
  /** Only the workspace choices that are always there, with this description. */
  function workspaceOptions(description) {
    $('identity-options').hidden = true;
    $('company-context').hidden = true;
    $('personal-login-link').hidden = true;
    $('workspace-options').hidden = false;
    $('organization-create').hidden = true;
    $('organizations-retry').hidden = true;
    $('invitation-hint').hidden = true;
    $('invitation-workspaces').hidden = true;
    $('workspace-description').textContent = description;
  }
  /** Accepts the pending invitation with the access token of the account that just signed in. */
  async function acceptInvitation() {
    setPending(true, 'Accepting your invitation…');
    workspaceOptions('');
    $('invitation-retry').hidden = true;
    $('organization-list').replaceChildren();
    $('login-title').textContent = 'Your invitation';
    $('login-description').textContent = currentUser?.email
      ? `Signed in as ${currentUser.email}`
      : 'You’re signed in securely.';
    $('login-error').textContent = '';
    let response, result;
    try {
      const accessToken = await window.ThreatlintAuth.accessToken();
      response = await fetch('/auth/invitations/accept', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
          ...(currentUser?.id ? { 'X-Threatlint-Profile': currentUser.id } : {}),
        },
        body: JSON.stringify({ token: pendingInvitation() }),
      });
      result = await response.json().catch(() => ({}));
    } catch (error) {
      $('invitation-retry').hidden = false;
      showError(error);
      setPending(false);
      return;
    }
    // An account that already belongs to the organization opens it; the invitation stays for its invitee.
    if (response.ok && ['accepted', 'member'].includes(result.status) && result.company) {
      clearInvitation();
      const joined = result.status === 'accepted';
      $('login-title').textContent = joined ? 'Invitation accepted' : 'Already a member';
      workspaceOptions(
        joined
          ? `You’ve joined ${result.company.name}. Opening it now.`
          : `You’re already a member of ${result.company.name}. Opening it now.`,
      );
      renderOrganizations([result.company]);
      await openOrganization(result.company);
      return;
    }
    if (response.ok && result.status === 'awaiting_approval') {
      // The token is no longer needed: once approved, the organization is among this account's
      // workspaces. Keeping it would bring every later sign-in in this tab back to this screen.
      clearInvitation();
      $('login-title').textContent = 'Waiting for approval';
      workspaceOptions(
        'An administrator of this organization needs to confirm this account. Once they do, it’s among your workspaces. To accept with another account, use another account and open the link from your email again.',
      );
      $('invitation-workspaces').hidden = false;
      setPending(false);
      return;
    }
    // A used, expired or revoked link, or a refused account, cannot succeed later. "Sign in again"
    // keeps the invitation, so the next sign-in in this tab accepts it.
    const final =
      [400, 403, 410].includes(response.status) && result.code !== 'invitation_sign_in_again';
    if (final) clearInvitation();
    $('invitation-retry').hidden = final;
    showError(
      new Error(
        result.error ||
          (response.ok
            ? 'Your invitation could not be verified. Try again.'
            : 'Your invitation could not be accepted. Try again.'),
      ),
    );
    setPending(false);
  }
  // ── The organizations of the team library ──────────────────────────────────────────────────────

  const ROLES = Object.freeze({
    administrator: 'Administrator',
    analyst: 'Analyst',
    viewer: 'Viewer',
  });
  const NAME_MAX = 80;
  const UNREAD = 'Your organizations could not be read just now.';
  // An organization is open in the session, as far as this page knows.
  let isOpen = false,
    // The account has no GitHub sign-in, so there is no organization to close either.
    needsGitHub = false;

  const text = value => (typeof value === 'string' ? value.trim() : '');
  const nameOf = entry => text(entry.name) || 'this organization';
  const roleOf = entry => (Object.hasOwn(ROLES, entry.role) ? ROLES[entry.role] : 'Member');
  const inviterOf = ({ addedBy }) =>
    text(addedBy?.login)
      ? `@${text(addedBy.login)}`
      : text(addedBy?.githubId)
        ? `GitHub account ${text(addedBy.githubId)}`
        : '';
  function dayOf(value) {
    const date = new Date(text(value));
    return Number.isNaN(date.getTime())
      ? ''
      : date.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' });
  }
  /** A refusal in the server's words; a request without an answer has none. */
  const messageOf = error =>
    error?.status ? error.message : 'The server did not answer. Check your connection.';

  /** Fits the page to these organizations. Whether somebody came with an invitation by email. */
  function prepareShared() {
    nameMax = NAME_MAX;
    $('organization-name').setAttribute('maxlength', String(NAME_MAX));
    $('organization-create-note').textContent =
      'You’ll be its first administrator. People join when somebody adds them, or through a connected GitHub organization.';
    $('organizations-retry').textContent = 'Check again';
    const emailed = invited || pendingInvitation() !== null;
    clearInvitation();
    return emailed;
  }
  /**
   * Asks whose session this is, and keeps the answer in currentUser. reason: the server's sentence when
   * the open organization cannot be used now, or when the access to it ended.
   */
  async function readSession() {
    currentUser = null;
    const response = await fetch('/auth/session', {
      credentials: 'same-origin',
      cache: 'no-store',
    });
    const result = await response.json().catch(() => ({}));
    const { status } = response;
    if (status === 401)
      return { signedIn: false, reason: result.code === 'access_ended' ? text(result.error) : '' };
    const unverified =
      (status === 409 && result.code === 'paused') ||
      (status === 503 && result.code === 'access_unknown');
    if (!response.ok && !unverified)
      throw Object.assign(new Error('Your sign-in could not be checked. Try again shortly.'), {
        status,
      });
    currentUser = result.user ?? null;
    isOpen = unverified || Boolean(currentUser?.company);
    return { signedIn: true, reason: unverified ? text(result.error) : '' };
  }
  /** The sign-in page asks for the session itself, and says why it ended. */
  const signInAgain = () => location.replace('/login');
  /** Whether the refusal ends this page: nobody is signed in any more, or another profile is. */
  function hasLeft(error) {
    if (error?.status === 401) signInAgain();
    return error?.status === 401 || error?.code === 'profile_changed';
  }
  const ask = (name, body) => request(`/api/shared-library/organizations/${name}`, post(body));

  /** The memberships and invitations, with the paused memberships that the list does not have. */
  function entriesOf(organization) {
    const valid = list => (Array.isArray(list) ? list : []).filter(entry => text(entry?.id));
    const listed = valid(organization.list);
    const others = valid(organization.paused).filter(({ id }) => !listed.some(e => e.id === id));
    return [
      ...listed,
      ...others.map(({ id, name }) => ({ id, name, accepted: true, paused: true })),
    ];
  }
  function noteOf(entry) {
    if (entry.accepted !== true) {
      const from = inviterOf(entry);
      return `Invitation${from ? ` from ${from}` : ''}, as ${roleOf(entry).toLowerCase()}`;
    }
    if (entry.paused === true) return 'Paused';
    return `${roleOf(entry)}${entry.lasting === false ? ' · You are in it through GitHub' : ''}`;
  }
  function strong(value) {
    const element = document.createElement('strong');
    element.textContent = value;
    return element;
  }
  /** For when the button that had the focus has gone. Never to one that joins. */
  function focusTitle() {
    $('login-title').tabIndex = -1;
    $('login-title').focus();
  }
  /**
   * Says what an invitation is to, before it is accepted: names are not unique, and one may read like
   * the rest of the sentence. The button that joins is held for JOIN_HOLD_MS, as it can appear under a
   * pointer that is still clicking on the list.
   */
  function showQuestion(entry, back) {
    const name = nameOf(entry);
    const from = inviterOf(entry);
    const slug = text(entry.slug);
    const created = dayOf(entry.createdAt);
    $('login-title').textContent = `Join ${name}?`;
    workspaceOptions('');
    $('workspace-description').replaceChildren(
      ...(from ? [strong(from), ' added you to '] : ['You were added to ']),
      strong(name),
      ` as ${roleOf(entry)}.`,
      ...(created
        ? [' ', strong(name), ` was created on ${created}${slug ? ` (${slug})` : ''}.`]
        : []),
      ' Joining opens it.',
    );
    $('login-error').textContent = '';
    $('login-status').textContent = '';
    let isHeld = true;
    const join = workspaceButton(`Join ${name}`, '', () =>
      isHeld
        ? null
        : step(
            `Joining ${name}…`,
            'accept',
            { organization: entry.id },
            `You joined ${name}. Choose it to open it.`,
          ),
    );
    join.disabled = true;
    setTimeout(() => {
      isHeld = false;
      join.disabled = pending;
    }, JOIN_HOLD_MS);
    $('organization-list').replaceChildren(
      join,
      workspaceButton('Back to the list', '', () => {
        back();
        focusTitle();
      }),
    );
    focusTitle();
  }
  const openShared = entry => step(`Opening ${nameOf(entry)}…`, 'open', { organization: entry.id });

  /** Draws what the project answered (null: it did not), and answers the entries. */
  function drawShared(status, reason) {
    const isKnown = Boolean(currentUser?.id);
    const organization = status?.state === 'signed_in' ? status.organization : null;
    const isRead = organization?.state === 'ready';
    const entries = isRead ? entriesOf(organization) : [];
    // A list that was not read is not an empty one.
    const mayCreate = isRead && !entries.length && organization.canCreate === true;
    needsGitHub = status?.state === 'signed_out';
    let title = 'Your workspaces';
    let description = [reason, UNREAD].filter(Boolean).join(' ');
    if (!isKnown) description = reason || 'Your sign-in could not be checked. Try again shortly.';
    else if (needsGitHub) description = 'Sign in with GitHub to use organizations.';
    else if (entries.length) {
      title = 'Choose a workspace';
      description = reason || 'Choose where to continue.';
    } else if (isRead) {
      title = 'Set up your workspace';
      description = mayCreate
        ? 'Create an organization to work with your team, or continue with your personal workspace.'
        : 'You are in no organization. Continue with your personal workspace.';
    }
    $('login-title').textContent = title;
    $('login-description').textContent = currentUser?.email
      ? `Signed in as ${currentUser.email}`
      : isKnown
        ? 'You’re signed in securely.'
        : '';
    workspaceOptions(description);
    const names = entries.map(nameOf);
    $('organization-list').replaceChildren(
      ...entries.map(entry => {
        const name = nameOf(entry);
        const slug = names.filter(other => other === name).length > 1 ? text(entry.slug) : '';
        return workspaceButton(slug ? `${name} (${slug})` : name, noteOf(entry), () =>
          entry.accepted === true
            ? openShared(entry)
            : showQuestion(entry, () => drawShared(status, reason)),
        );
      }),
    );
    $('organization-create').hidden = !mayCreate;
    if (mayCreate) showDraft();
    const hints = [
      organization?.githubAccess === 'unavailable' && isRead
        ? 'GitHub could not be asked just now, so an organization you are in through GitHub may be missing here.'
        : '',
      isRead && !entries.length
        ? 'Expecting an invitation? Ask an administrator to add your GitHub username.'
        : '',
    ].filter(Boolean);
    $('invitation-hint').textContent = hints.join(' ');
    $('invitation-hint').hidden = !hints.length;
    $('organizations-retry').hidden = needsGitHub;
    // Without the profile's id a step could act for whoever has signed in since.
    $('personal-workspace').hidden = !isKnown;
    return entries;
  }
  /**
   * Reads the organizations of the account in currentUser. automatic: right after a sign-in, when the
   * only one opens by itself if the person has opened it before. said and error are shown with the list.
   */
  async function loadShared({
    automatic = false,
    now = false,
    reason = '',
    said = '',
    error = '',
  } = {}) {
    setPending(true, 'Finding your organizations…');
    workspaceOptions('');
    $('organization-list').replaceChildren();
    $('login-error').textContent = '';
    let status = null;
    let refusal = '';
    try {
      if (currentUser?.id) status = await ask('refresh', now ? { now: true } : {});
    } catch (failure) {
      if (hasLeft(failure)) return;
      if (failure.code === 'github_needed') status = { state: 'signed_out' };
      // The page says itself that nothing was read.
      else if (failure.status && failure.status !== 503) refusal = failure.message;
    }
    const entries = drawShared(status, reason);
    $('login-error').textContent = error || refusal;
    setPending(false, said);
    const [only] = entries;
    if (
      automatic &&
      entries.length === 1 &&
      only.accepted === true &&
      only.paused !== true &&
      only.opened === true
    )
      await openShared(only);
  }
  /** The same, but the session is asked first whose it is: a step, or another tab, may have changed it. */
  async function checkShared(options) {
    setPending(true, 'Finding your organizations…');
    let session;
    try {
      session = await readSession();
    } catch (failure) {
      session = { signedIn: true, reason: messageOf(failure) };
    }
    if (session.signedIn) await loadShared({ ...options, reason: session.reason });
    else signInAgain();
  }
  /**
   * One step. The page of the organization that it opened loads; when it opened none, the list shows
   * again with said. Whether the step was done.
   */
  async function step(doing, name, body, said = '') {
    setPending(true, doing);
    $('login-error').textContent = '';
    let status;
    try {
      status = await ask(name, body);
    } catch (failure) {
      if (!hasLeft(failure)) await checkShared({ error: messageOf(failure) });
      return false;
    }
    const open = status.organization?.active;
    // Another one than was asked for is the one that was open before.
    if (open && (!body.organization || open.id === body.organization)) {
      tellOtherTabs();
      goHome({ company: open });
    } else await checkShared({ said });
    return true;
  }
  /** The personal workspace. The open organization is closed first, or its page would load. */
  async function openPersonal() {
    if (!needsGitHub) {
      setPending(true, 'Opening your personal workspace…');
      $('login-error').textContent = '';
      try {
        await ask('not-now', {});
        tellOtherTabs();
      } catch (failure) {
        if (hasLeft(failure)) return;
        if (isOpen) {
          await checkShared({ error: messageOf(failure) });
          return;
        }
      }
    }
    goHome(null);
  }
  /** A visit without a sign-in: it opens nothing by itself. */
  async function startShared(params, emailed) {
    const { signedIn, reason } = await readSession();
    if (signedIn) await loadShared({ reason });
    else {
      $('login-error').textContent = reason;
      setPending(false);
    }
    showNotice(params, emailed);
    // The reason has been read. The next person at this computer must not see it.
    if (!signedIn && reason) await request('/auth/logout', post({})).catch(() => {});
  }
  $('invitation-retry')?.addEventListener('click', () => {
    if (!pending) void acceptInvitation();
  });
  $('invitation-workspaces')?.addEventListener('click', () => {
    if (!pending) void loadWorkspaces();
  });
  $('personal-workspace')?.addEventListener('click', () => {
    if (!pending) void (shared ? openPersonal() : personal());
  });
  $('use-another-account')?.addEventListener('click', async () => {
    if (pending) return;
    setPending(true, 'Signing out…');
    try {
      await request('/auth/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      await window.ThreatlintAuth.logout();
    } catch (error) {
      showError(error);
      setPending(false);
    }
  });
  $('organizations-retry')?.addEventListener('click', () => {
    if (!pending) void (shared ? checkShared({ now: true }) : loadWorkspaces());
  });
  $('organization-create')?.addEventListener('submit', async event => {
    event.preventDefault();
    if (pending) return;
    const name = $('organization-name').value.trim();
    if (!name) {
      $('organization-name').focus();
      return;
    }
    setPending(true, 'Creating your organization…');
    $('login-error').textContent = '';
    try {
      const idempotencyKey = creationRequest(name);
      if (shared) {
        if (await step(`Creating ${name}…`, 'create', { name, request: idempotencyKey }))
          window.sessionStorage.removeItem(CREATION_DRAFT);
        return;
      }
      const result = await request('/auth/organizations', post({ name, idempotencyKey }));
      window.sessionStorage.removeItem(CREATION_DRAFT);
      $('organization-create').hidden = true;
      $('login-title').textContent = 'Your organization is ready';
      $('workspace-description').textContent =
        'Continue to your new organization. If sign-in is interrupted, choose it again below.';
      renderOrganizations([result.organization]);
      await openOrganization(result.organization);
    } catch (error) {
      showError(error);
      setPending(false);
    }
  });
  for (const button of buttons)
    button.addEventListener('click', async () => {
      if (pending || !enabledProviders.has(button.dataset.identity)) return;
      setPending(true, 'Opening secure sign-in…');
      $('login-error').textContent = '';
      try {
        await window.ThreatlintAuth.login(button.dataset.identity);
      } catch (error) {
        showError(error);
        setPending(false);
      }
    });
  (async () => {
    try {
      captureInvitation();
      const { config } = await window.ThreatlintAuth.initialize();
      shared = config.organizations === 'supabase';
      const emailed = shared && prepareShared();
      showProviders(config);
      showCompany(config.company);
      if (window.ThreatlintAuth.callbackPresent()) {
        setPending(true, 'Completing sign-in…');
        let result;
        try {
          result = await window.ThreatlintAuth.completeRedirect();
        } catch (error) {
          if (!organizationRefused(error, config)) throw error;
          await leaveRefusedOrganization();
          return;
        }
        currentUser = result.user;
        tellOtherTabs();
        if (currentUser?.company || result.personalRequested) {
          goHome(currentUser);
          return;
        }
        if (shared) {
          await loadShared({ automatic: true });
          if (emailed) showNotice(new URLSearchParams(), emailed);
          return;
        }
        // An invitation is accepted before discovery, and its invitee is not asked to create one.
        if (pendingInvitation()) {
          await acceptInvitation();
          return;
        }
        await loadWorkspaces({ automatic: true });
        return;
      }
      const params = new URLSearchParams(location.search);
      if (shared) {
        await startShared(params, emailed);
        return;
      }
      // An invitation needs a fresh sign-in: only its access token proves the account's email.
      if (invited) showInvitation();
      if (
        !invited &&
        !config.company &&
        typeof fetch === 'function' &&
        params.get('workspace') !== 'personal'
      ) {
        const response = await fetch('/auth/session', {
          credentials: 'same-origin',
          cache: 'no-store',
        });
        if (response.ok) {
          const result = await response.json();
          currentUser = result.user;
          if (currentUser) {
            await loadWorkspaces({ automatic: params.get('choose') !== '1' });
            showNotice(params);
            return;
          }
        } else if (response.status !== 401)
          throw new Error('Your sign-in could not be checked. Reload to try again.');
      }
      showNotice(params);
      setPending(false);
    } catch (error) {
      showError(error);
      setPending(false);
    }
  })();
})();
