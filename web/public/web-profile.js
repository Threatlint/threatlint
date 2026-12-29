'use strict';

// Resolve identity before the workbench reads browser preferences. Desktop keeps its existing storage keys.
// In local mode under `npm start`, url and fetch add the per-launch secret (launch-secret.js).
(() => {
  const profile = {
    web: false,
    user: null,
    role: 'administrator',
    permissions: {
      read: true,
      review: true,
      manageFindings: true,
      manageSettings: true,
      manageMembers: true,
    },
    // Why the person may only view or, on the web, why nothing starts in a suspended organization: in the
    // server's words, or ''. Who may only view has no permission to review.
    explanation: '',
    // What the person can do in this app, by name (lib/capabilities.cjs), in the server's answer. A page
    // offers only what is true here: nothing, until there is an answer and when there is none.
    capabilities: {},
    // On the web only: whether its organizations are the shared ones, and the one that is open,
    // { id, name, role }. profile.organization is the desktop's and stays null there.
    sharedOrganizations: false,
    webOrganization: null,
    ready: null,
  };
  let identityResolved = false;
  function storageKey(key) {
    if (!identityResolved) throw new Error('Profile is still loading.');
    return profile.web ? `threatlint.profile.${profile.user.id}.${key}` : key;
  }
  const scoped = storageName => ({
    getItem(key) {
      return window[storageName].getItem(storageKey(key));
    },
    setItem(key, value) {
      window[storageName].setItem(storageKey(key), value);
    },
    removeItem(key) {
      window[storageName].removeItem(storageKey(key));
    },
  });
  profile.storage = scoped('localStorage');
  profile.sessionStorage = scoped('sessionStorage');
  // The per-launch secret's helpers (launch-secret.js), read at each call; absent in tests and pages
  // that do not load it.
  const launch = () => window.ThreatlintLaunch;
  /**
   * Refuses an address whose path the browser would change: one that steps up ('..', also encoded), or with
   * a character that no path has. An ID in it can be any text that a server answered, and would lead the
   * person's own request to another route.
   */
  function assertPlain(url) {
    const path = typeof url === 'string' ? url.split(/[?#]/, 1)[0] : '';
    const isPlain =
      /^[\w\-.~%!$&'()*+,;=:@/[\]]*$/.test(path) &&
      !path.split('/').some(segment => /^(?:\.|%2e){1,2}$/i.test(segment));
    if (!isPlain) throw new Error('This address cannot be used.');
  }
  profile.url = url => {
    assertPlain(url);
    // Local mode: a navigation or download of an /api/ path carries the per-launch secret as launch=.
    if (!profile.web) return launch()?.withLaunch?.(url) ?? url;
    if (!identityResolved) return url;
    let target;
    try {
      target = new URL(String(url), location.href);
    } catch {
      return url;
    }
    if (target.origin !== location.origin || !target.pathname.startsWith('/api/')) return url;
    target.searchParams.set('_profile', profile.user.id);
    return `${target.pathname}${target.search}${target.hash}`;
  };
  profile.fetch = async (url, options = {}) => {
    assertPlain(url);
    // Local mode: a same-origin request carries the per-launch secret as X-Threatlint-Launch.
    if (!profile.web) return fetch(url, launch()?.withHeader?.(url, options) ?? options);
    if (!identityResolved) return fetch(url, options);
    let target;
    try {
      target = new URL(typeof url === 'string' ? url : url?.url || String(url), location.href);
    } catch {
      return fetch(url, options);
    }
    const protectedRequest =
      target.origin === location.origin &&
      (target.pathname.startsWith('/api/') || target.pathname === '/auth/logout');
    if (!protectedRequest) return fetch(url, options);
    const headers = new Headers(options.headers || url?.headers);
    headers.set('X-Threatlint-Profile', profile.user.id);
    const send = sent => fetch(url, { ...options, headers: sent });
    // A change that needs a newer sign-in asks for it (sign-in-again.js), where that part is loaded. Only
    // the gateway answers below this path: from a worker, the same answer could ask at any time.
    const again =
      target.pathname.startsWith('/api/shared-library/') && window.ThreatlintSignInAgain;
    const response = await (again ? again.through(headers, send) : send(headers));
    if (leaving && response.status === 401 && target.pathname !== '/auth/logout')
      return new Promise(() => {});
    if (response.status === 409) profile.check().catch(() => {});
    return response;
  };
  // The company pattern web/lib/companies.cjs enforces, checked here too, or ''.
  function slugOf(user) {
    const slug = user?.company?.slug;
    return typeof slug === 'string' && /^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/.test(slug) ? slug : '';
  }
  // A profile slug outside the pattern is ignored, so the page path decides as when the profile has
  // no company. The shared organizations have one sign-in page, whose list has them all.
  function loginPath() {
    if (profile.sharedOrganizations) return '/login';
    const company =
      slugOf(profile.user) ||
      /^\/c\/([a-z0-9][a-z0-9-]{0,61}[a-z0-9])(?:\/|$)/.exec(location.pathname || '/')?.[1];
    return company ? `/c/${company}/login` : '/login';
  }
  profile.loginPath = loginPath;
  /** The sign-in page, saying that the identity provider's session may still be active. */
  const redirectWithNotice = () => {
    location.replace(`${loginPath()}?notice=provider-logout`);
  };
  const redirect = () => {
    if (hasFailedSignOut) redirectWithNotice();
    else location.replace(loginPath());
  };
  /** The address of a user's organization, or of the personal workspace. */
  function homeOf(user) {
    const slug = slugOf(user);
    return slug ? `/c/${slug}/` : '/';
  }
  // How long each part of a sign-out may take: ending the session here, and leaving for the identity
  // provider, after which the sign-in page says that it may not have ended there.
  const SIGN_OUT_MS = 15 * 1000;
  // While the person signs out: the session ends before the provider's does, and nothing that notices it
  // (the closed socket, a request) may load the sign-in page first. The provider would keep its session.
  let leaving = false;
  // Whether a sign-out failed here. It may still have ended the session later, without the provider's.
  let hasFailedSignOut = false;
  // How often loadPageOf ran here: a 401 to a question from before is about the session before.
  let pageLoads = 0;
  /** Loads the page of the session's organization, or of the personal workspace. */
  function loadPageOf(user) {
    pageLoads += 1;
    const home = homeOf(user);
    // replace() to the same address with a hash would only move to the hash.
    if (location.pathname === home) location.reload();
    else location.replace(`${home}${location.hash || ''}`);
  }
  const askSession = () =>
    fetch('/auth/session', {
      cache: 'no-store',
      credentials: 'same-origin',
    });
  let channel;
  try {
    channel = new BroadcastChannel('threatlint-auth');
  } catch {
    /* older browsers still recheck on focus */
  }
  channel?.addEventListener('message', () => {
    if (!profile.web || leaving) return;
    // This address may be of an organization that the session does not have open any more.
    if (profile.sharedOrganizations) profile.check().catch(() => {});
    else location.reload();
  });
  profile.check = async () => {
    if (!profile.web) return true;
    const loadsBefore = pageLoads;
    const response = await askSession();
    if (leaving) return false;
    if (response.status === 401) {
      if (pageLoads === loadsBefore) redirect();
      return false;
    }
    if (!response.ok) {
      // The project says nothing good of another organization that was opened meanwhile. The sign-in
      // page says what, and this page is not that organization's.
      const { user } = profile.sharedOrganizations ? await response.json() : {};
      if (user && user.id !== profile.user.id) redirect();
      return false;
    }
    const current = await response.json();
    if (current.user?.id !== profile.user.id) {
      if (profile.sharedOrganizations) loadPageOf(current.user);
      else location.reload();
      return false;
    }
    if (current.user.company?.slug !== profile.user.company?.slug) {
      profile.user = current.user;
      const canonical = homeOf(current.user);
      location.replace(`${canonical}${location.hash || ''}`);
      return false;
    }
    if (current.role && current.role !== profile.role) {
      location.reload();
      return false;
    }
    // A suspension changes neither the role nor its permissions.
    if (profile.sharedOrganizations && (current.explanation || '') !== profile.explanation) {
      location.reload();
      return false;
    }
    if (current.user.company?.name !== profile.user.company?.name) {
      profile.user = current.user;
      location.reload();
      return false;
    }
    return true;
  };
  /**
   * Why this page has no connection to the Workbench and tries none: the person may only view, or nothing
   * starts in their suspended organization. '' when it has one, or gets it again.
   */
  profile.noConnection = () =>
    profile.permissions.review === false ? 'Viewer access' : profile.explanation;
  /**
   * After a step with a shared organization on the web: loads the page of the session when the step
   * brought another one, and tells the other tabs. Whether another page loads now. Never rejects:
   * without an answer the page stays, and the next check finds what changed.
   */
  profile.reload = async () => {
    if (!profile.sharedOrganizations) return false;
    try {
      const response = await askSession();
      if (leaving) return true;
      if (!response.ok) {
        redirect();
        return true;
      }
      const { user } = await response.json();
      if (user.id === profile.user.id) return false;
      channel?.postMessage({ type: 'session-changed' });
      loadPageOf(user);
      return true;
    } catch {
      return false;
    }
  };
  const NOT_SIGNED_OUT = 'Sign out could not complete. Please try again.';
  const inTime = work =>
    Promise.race([
      work,
      new Promise((_resolve, reject) => {
        setTimeout(() => reject(new Error(NOT_SIGNED_OUT)), SIGN_OUT_MS);
      }),
    ]);
  /** Ends the session here. Fails only when it goes on, or when nobody knows. */
  async function endSession() {
    const request = profile.fetch('/auth/logout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
      credentials: 'same-origin',
    });
    const response = await inTime(request).catch(() => null);
    if (response?.ok || response?.status === 401) return;
    // It may have ended before (409: no profile is left to compare), or its answer was lost.
    const session = await inTime(askSession()).catch(() => null);
    if (session?.status !== 401) throw new Error(NOT_SIGNED_OUT);
  }
  /** Runs write once the page's own text is there to be replaced. */
  function whenParsed(write) {
    if (document.readyState === 'loading')
      document.addEventListener('DOMContentLoaded', write, { once: true });
    else write();
  }
  function showIdentity() {
    if (!profile.web || !profile.user) return;
    document.body.classList.add('web-workbench');
    const setCopy = (id, text) => {
      const node = document.getElementById(id);
      if (node) node.textContent = text;
    };
    setCopy(
      'model-server-note',
      'This URL is reached from your profile runtime on the server. Loopback refers to that runtime, so it cannot reach a model running only on your laptop. Use an accessible HTTPS model server.',
    );
    setCopy(
      'github-private-key-note',
      'Use a private key file provisioned inside your profile runtime. Only its path is saved; the key stays in that file. This server cannot read a path on your laptop. Leave fields blank to keep saved values.',
    );
    setCopy(
      'repository-description',
      'Open source already available in your personal profile runtime, or check out a repository from Connect source. This browser cannot browse folders on your laptop.',
    );
    setCopy('repo-path-label', 'Profile folder');
    setCopy('repository-history-note', 'Report history is saved to your profile on the server.');
    setCopy(
      'runtime-auth-storage-note',
      'Auth material is sent to your profile runtime on the server for this scan and is not persisted by this interface. Imported browser state replays cookies only. Sanitized evidence can be shared with specialists.',
    );
    const repoDescription = document.getElementById('onboarding-repo-description');
    if (repoDescription?.firstChild)
      repoDescription.firstChild.textContent = 'A profile folder, or ';
    const browserButton = document.getElementById('browse-repository');
    if (browserButton) browserButton.textContent = 'Browse profile…';
    const repoPath = document.getElementById('repo-path');
    if (repoPath) repoPath.placeholder = '/home/threatlint/path/to/repository';
    const metricsExport = document.getElementById('metrics-export');
    if (metricsExport) metricsExport.href = profile.url(metricsExport.href);
    const account = document.getElementById('web-profile');
    const name = document.getElementById('web-profile-name');
    const signout = document.getElementById('web-signout');
    if (!account || !name || !signout) return;
    account.hidden = false;
    name.textContent = `${profile.user.company ? `${profile.user.company.name} · ` : ''}${profile.user.displayName || profile.user.email}`;
    name.title = `${profile.user.email}${profile.user.company ? ` · ${profile.user.company.name} (${profile.user.company.slug})` : ''}`;
    const avatar = document.getElementById('profile-avatar');
    if (avatar) {
      avatar.textContent = (profile.user.displayName || profile.user.email)
        .slice(0, 2)
        .toUpperCase();
      avatar.setAttribute('aria-label', profile.user.email || profile.user.displayName);
    }
    signout.addEventListener('click', async () => {
      signout.disabled = true;
      leaving = true;
      try {
        await endSession();
      } catch (error) {
        leaving = false;
        hasFailedSignOut = true;
        signout.disabled = false;
        document.getElementById('web-profile-error').textContent = error.message;
        profile.check().catch(() => {});
        return;
      }
      channel?.postMessage({ type: 'session-changed' });
      try {
        // It answers before the browser has left this page, which may still fail.
        await inTime(window.ThreatlintAuth.logout().then(() => new Promise(() => {})));
      } catch {
        redirectWithNotice();
      }
    });
  }
  /**
   * Local mode (the desktop, or `npm start` in a browser): whether this Workbench is signed in to a
   * team's shared library (GET /api/shared-library, answered by the local server from memory).
   * Shared only when the answer says active: signed in as a member who answered the consent
   * question. Anything else, an older server or a failed read, keeps today's local mode. With a
   * GitHub sign-in the person (GitHub account number, login, name) is kept for the header whatever
   * the library makes of them. On a 0004 project user.id is the GitHub account number and the email
   * is empty (never show it), and organization is the one that is open on this computer: the one this
   * page was loaded with, whatever a later status says.
   */
  async function readSharedLibrary() {
    profile.sharedLibrary = null;
    profile.shared = false;
    profile.person = null;
    profile.organization = null;
    let status;
    try {
      const response = await profile.fetch('/api/shared-library', {
        cache: 'no-store',
        credentials: 'same-origin',
      });
      if (!response.ok || !response.headers.get('content-type')?.includes('application/json'))
        return;
      status = await response.json();
    } catch {
      return;
    }
    if (!status || typeof status !== 'object' || Array.isArray(status)) return;
    profile.sharedLibrary = status;
    profile.person = githubPerson(status);
    profile.organization = status.organization?.active ?? null;
    const user = status.user;
    const member =
      user &&
      typeof user === 'object' &&
      typeof user.id === 'string' &&
      user.id &&
      typeof user.email === 'string';
    if (status.active !== true || !member) return;
    profile.shared = true;
    profile.user = {
      id: user.id,
      name: typeof user.name === 'string' ? user.name : '',
      email: user.email,
    };
  }
  /** Says where reports are saved while an organization is open: not only on this computer. */
  function sayWhereReportsGo() {
    const name = profile.organization?.name;
    if (!name) return;
    const saved = `Reports are saved for ${name}, and everyone in ${name} sees them.`;
    const node = document.getElementById('repository-history-note');
    if (node) node.textContent = saved;
  }
  /**
   * Why there is no issue inbox while an organization is open, in the words of the server's refusal
   * (lib/routes/organization-integrations.cjs connectionsNotUsed), or ''.
   */
  profile.noTickets = () =>
    profile.organization
      ? `Threatlint cannot use the connections of ${profile.organization.name} for this yet, and does not use your own while it is open.`
      : '';
  /**
   * What the person can do in this app, and their role in the open organization with what it may do:
   * the local server decides all three. With no organization open only the first is taken. The work is
   * the person's own then, and signed out the answer says "viewer", which is about no organization.
   */
  async function readAccess() {
    const { organization } = profile;
    if (organization) {
      whenParsed(sayWhereReportsGo);
      profile.role = organization.role;
    }
    try {
      const response = await profile.fetch('/api/access', { cache: 'no-store' });
      const access = response.ok ? await response.json() : null;
      profile.capabilities = access?.capabilities ?? {};
      if (!organization || !access?.permissions) return;
      profile.permissions = access.permissions;
      profile.explanation = access.explanation || '';
    } catch {
      // The controls stay as they are: the server still refuses what the role may not do.
    }
  }
  /** The person of a GitHub-mode status's stored sign-in: { githubId, login, name }, or null. */
  function githubPerson(status) {
    const person = status.method === 'github' ? status.person : null;
    if (!person || typeof person !== 'object' || !/^[1-9][0-9]{0,18}$/.test(person.githubId))
      return null;
    return {
      githubId: person.githubId,
      login: typeof person.login === 'string' ? person.login : '',
      name: typeof person.name === 'string' ? person.name : '',
    };
  }
  profile.sharedLibrary = null;
  profile.shared = false;
  profile.person = null;
  profile.organization = null;
  /**
   * What every request that starts work says: the organization whose name its start controls show, or
   * 'none', so that the local server refuses it when another window has opened another one since. {}
   * without organizations, and on the web, where the profile id of each request does this.
   */
  profile.startsFor = () => {
    if (profile.web) return {};
    const status = window.ThreatlintSharedLibrary?.status() ?? profile.sharedLibrary;
    return status?.schema === '0004'
      ? { organization: status.organization?.active?.id ?? 'none' }
      : {};
  };
  /** `npm start` without the per-launch secret: nothing here can work, so the boot stops. */
  function launchBlocked() {
    const blocked = launch()?.blocked;
    if (blocked) throw new Error(blocked.message);
  }
  profile.ready = (async () => {
    // A launch link's one-time token is exchanged for the secret before any other request.
    await launch()?.ready;
    // Native desktop is an individual local application, even when no network is available.
    if (window.threatlintDesktop) {
      identityResolved = true;
      await readSharedLibrary();
      await readAccess();
      return;
    }
    // The Electron/local server has no auth endpoint and serves its app HTML instead.
    const response = await askSession();
    if (response.status === 401) {
      redirect();
      throw new Error('Sign in to continue.');
    }
    if (
      response.status === 404 ||
      !response.headers.get('content-type')?.includes('application/json')
    ) {
      identityResolved = true;
      await readSharedLibrary();
      launchBlocked();
      await readAccess();
      return;
    }
    if (!response.ok) throw new Error('Your profile could not be loaded. Reload to try again.');
    const data = await response.json();
    if (!data.web || !data.user?.id)
      throw new Error('Your profile could not be loaded. Reload to try again.');
    profile.web = true;
    // The web portal signs in its own way: the per-launch secret never applies here.
    launch()?.disable?.();
    profile.user = data.user;
    profile.role = data.role || 'viewer';
    profile.permissions = data.permissions || {
      read: true,
      review: false,
      manageFindings: false,
      manageSettings: false,
      manageMembers: false,
    };
    profile.explanation = data.explanation || '';
    profile.capabilities = data.capabilities ?? {};
    profile.sharedOrganizations = data.organizations === 'supabase';
    const { company } = data.user;
    if (profile.sharedOrganizations && company)
      profile.webOrganization = {
        id: company.organizationId,
        name: company.name,
        role: profile.role,
      };
    identityResolved = true;
    whenParsed(showIdentity);
    window.addEventListener('focus', () => profile.check().catch(() => {}));
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) profile.check().catch(() => {});
    });
    setInterval(() => profile.check().catch(() => {}), 60_000);
  })();
  // app.js handles a failed identity lookup without using unscoped browser data.
  profile.ready.catch(() => {});
  window.ThreatlintProfile = profile;
})();
