'use strict';
const { describe, it, test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  FakeElement,
  createDocument,
  createStorage,
  idsFromHtml,
  loadPublicScript,
  plain,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');

const tick = settle;

// Local extension: the scenarios drive one control and wait for the page to finish reacting.
class LoginElement extends FakeElement {
  async trigger(type) {
    this.dispatchEvent(new Event(type, { cancelable: true }));
    await settle();
  }
}

const LOGIN_HTML = publicSource('login.html');
// Every sign-in button the page ships, in page order.
const IDENTITIES = [...LOGIN_HTML.matchAll(/data-identity="([^"]+)"/g)].map(match => match[1]);

// Stand-ins for login.html, nested like the page wherever login.js selects by structure.
function loginPage() {
  const document = createDocument({ ids: idsFromHtml(LOGIN_HTML), Element: LoginElement });
  const nodes = Object.fromEntries(document.nodes);
  const buttons = IDENTITIES.map(identity => {
    const button = document.createElement('button');
    button.dataset.identity = identity;
    // The page ships them hidden and disabled; login.js reveals the ones that are configured.
    button.hidden = true;
    button.disabled = true;
    return button;
  });
  nodes['identity-options'].append(...buttons);
  const create = nodes['organization-create'];
  create.append(nodes['organization-name'], nodes['organization-create-submit']);
  nodes['workspace-options'].append(
    nodes['workspace-description'],
    nodes['organization-list'],
    nodes['organization-create'],
    nodes['organizations-retry'],
    nodes['invitation-workspaces'],
    nodes['personal-workspace'],
    nodes['use-another-account'],
  );
  return { document, nodes };
}

// `signIn` and `opening` are promises a scenario settles itself, to hold the page while it works.
// `project(step, body)` answers /api/shared-library/organizations/<step>: with it the organizations are
// the team library's. `session()` answers /auth/session.
function setup({
  organizations = [],
  canCreate = true,
  callback = true,
  company,
  managementAvailable = true,
  failure = false,
  search = '',
  create,
  redirectFails = 0,
  storedDraft,
  enabledProviders = ['github', 'sso'],
  signedIn = true,
  signIn,
  opening,
  configCompany,
  pathname = '/',
  hash = '',
  storedInvitation,
  accept = () => response({ status: 'accepted', company: acme }),
  redirectError,
  logout = () => response({ ok: true }),
  project,
  session,
} = {}) {
  const { document, nodes } = loginPage();
  const navigations = [],
    openings = [],
    requests = [],
    values = new Map();
  const logins = [],
    addresses = [],
    tokens = [],
    posted = [],
    timers = [];
  if (storedInvitation) values.set(INVITATION_KEY, storedInvitation);
  if (storedDraft) values.set('threatlint.organization-create.v1', JSON.stringify(storedDraft));
  const user = {
    id: 'personal-profile',
    email: 'member@example.test',
    ...(company ? { company } : {}),
  };
  let creationCalls = 0;
  const auth = {
    initialize: async () => ({
      config: {
        enabledProviders,
        ...(configCompany ? { company: configCompany } : {}),
        ...(project ? { organizations: 'supabase' } : {}),
      },
    }),
    callbackPresent: () => callback,
    completeRedirect: async () => {
      if (redirectError) throw redirectError;
      return { user };
    },
    accessToken: async () => {
      tokens.push('personal');
      return 'personal-access-token';
    },
    loginOrganization: async value => {
      openings.push(plain(value));
      if (opening) await opening;
      if (openings.length <= redirectFails) throw new Error('Sign-in interrupted');
    },
    login: async identity => {
      logins.push(identity);
      if (signIn) await signIn;
    },
    logout: async () => {},
    normalizeCompanySlug: value => value,
  };
  loadPublicScript('login.js', {
    window: { ThreatlintAuth: auth, sessionStorage: createStorage(values) },
    document,
    location: {
      pathname,
      hash,
      search,
      replace: value => navigations.push(value),
      assign: value => navigations.push(value),
      reload: () => navigations.push('reload'),
    },
    BroadcastChannel: class {
      postMessage(message) {
        posted.push(plain(message));
      }
      close() {}
    },
    history: { replaceState: (_state, _title, url) => addresses.push(url) },
    setTimeout: (callback, delay) => timers.push({ callback, delay }),
    URLSearchParams,
    crypto,
    fetch: async (url, options = {}) => {
      requests.push({ url, options: plain(options) });
      if (project && url.startsWith(SHARED))
        return project(url.slice(SHARED.length), JSON.parse(options.body));
      if (session && url === '/auth/session') return session();
      if (url === '/auth/session' && !signedIn) return response({}, { status: 401 });
      if (url === '/auth/session') return { ok: true, status: 200, json: async () => ({ user }) };
      if (url === '/auth/invitations/accept') return accept(JSON.parse(options.body));
      if (url === '/auth/logout') return logout();
      if (options.method === 'POST') {
        creationCalls++;
        if (create) return create(creationCalls, options);
        return {
          ok: true,
          json: async () => ({
            organization: { slug: 'created-org', name: 'Created', organizationId: 'org_created' },
          }),
        };
      }
      return {
        ok: !failure,
        status: failure ? 503 : 200,
        json: async () =>
          failure
            ? { error: 'Organization service unavailable' }
            : { organizations, canCreate, managementAvailable },
      };
    },
  });
  return {
    ...{ document, nodes, navigations, openings, requests, values, logins, addresses, tokens },
    posted,
    timers,
  };
}
const SHARED = '/api/shared-library/organizations/';
const INVITATION_KEY = 'threatlint.auth.pending-invitation.v1';
const acme = { slug: 'acme', name: 'Acme', organizationId: 'org_acme' };
const beta = { slug: 'beta', name: 'Beta', organizationId: 'org_beta' };

test('verified single membership opens the organization without a slug field or domain inference', async () => {
  const ui = setup({ organizations: [acme] });
  await tick();
  await tick();
  assert.deepEqual(ui.openings, [acme]);
  assert.equal(
    ui.requests.find(request => request.url === '/auth/organizations').options.headers[
      'X-Threatlint-Profile'
    ],
    'personal-profile',
  );
  assert.equal(ui.nodes['organization-create'].hidden, true);
  assert.deepEqual(ui.navigations, []);
});
test('multiple memberships require a deliberate choice; switching workspaces does not auto-pick one', async () => {
  const ui = setup({ organizations: [acme, beta] });
  await tick();
  await tick();
  assert.equal(ui.nodes['organization-list'].children.length, 2);
  assert.deepEqual(ui.openings, []);
  await ui.nodes['organization-list'].children[1].trigger('click');
  assert.deepEqual(ui.openings, [beta]);
  const single = setup({ organizations: [acme], callback: false, search: '?choose=1' });
  await tick();
  await tick();
  assert.deepEqual(single.openings, []);
});
test('no memberships offers organization creation or a personal workspace', async () => {
  const ui = setup();
  await tick();
  await tick();
  assert.equal(ui.nodes['organization-create'].hidden, false);
  assert.deepEqual(ui.openings, []);
  await ui.nodes['personal-workspace'].trigger('click');
  assert.deepEqual(ui.navigations, ['/']);
});
test('failed or unavailable membership discovery never masquerades as no membership or enables creation', async () => {
  for (const options of [{ failure: true }, { managementAvailable: false }]) {
    const ui = setup(options);
    await tick();
    await tick();
    assert.equal(ui.nodes['organization-create'].hidden, true);
    assert.equal(ui.nodes['organizations-retry'].hidden, false);
    assert.deepEqual(ui.openings, []);
    assert.deepEqual(ui.navigations, []);
    await ui.nodes['personal-workspace'].trigger('click');
    assert.deepEqual(ui.navigations, ['/']);
  }
});
test('a lost creation response is retried with the same idempotency key, then opens the verified org', async () => {
  const ui = setup({
    create: async count => ({
      ok: count > 1,
      json: async () => (count === 1 ? { error: 'Try again' } : { organization: acme }),
    }),
  });
  await tick();
  await tick();
  ui.nodes['organization-name'].value = 'Acme';
  await ui.nodes['organization-create'].trigger('submit');
  await ui.nodes['organization-create'].trigger('submit');
  const bodies = ui.requests
    .filter(r => r.options.method === 'POST')
    .map(r => JSON.parse(r.options.body));
  assert.equal(bodies.length, 2);
  assert.equal(bodies[0].idempotencyKey, bodies[1].idempotencyKey);
  assert.equal(bodies[0].name, 'Acme');
  assert.ok(
    ui.requests
      .filter(request => request.options.method === 'POST')
      .every(request => request.options.headers['X-Threatlint-Profile'] === 'personal-profile'),
  );
  assert.deepEqual(ui.openings, [acme]);
  assert.equal(ui.values.size, 0);
});

test('a successful creation followed by an interrupted sign-in exposes a workspace retry without creating again', async () => {
  const ui = setup({ redirectFails: 1 });
  await tick();
  await tick();
  ui.nodes['organization-name'].value = 'Acme';
  await ui.nodes['organization-create'].trigger('submit');
  assert.equal(ui.nodes['organization-create'].hidden, true);
  assert.match(ui.nodes['login-error'].textContent, /interrupted/);
  assert.equal(ui.nodes['organization-list'].children.length, 1);
  await ui.nodes['organization-list'].children[0].trigger('click');
  assert.equal(ui.openings.length, 2);
  assert.equal(ui.requests.filter(request => request.options.method === 'POST').length, 1);
});

test('an unfinished creation survives reload for the same profile without reusing another profile’s draft', async () => {
  const draft = {
    userId: 'personal-profile',
    name: 'Earlier Team',
    idempotencyKey: crypto.randomUUID(),
  };
  const ui = setup({ storedDraft: draft });
  await tick();
  await tick();
  assert.equal(ui.nodes['organization-name'].value, draft.name);
  await ui.nodes['organization-create'].trigger('submit');
  assert.equal(
    JSON.parse(ui.requests.find(request => request.options.method === 'POST').options.body)
      .idempotencyKey,
    draft.idempotencyKey,
  );
  const other = setup({ storedDraft: { ...draft, userId: 'different-profile' } });
  await tick();
  await tick();
  assert.equal(other.nodes['organization-name'].value, '');
});

describe('Feature: the sign-in page offers only what is configured and locks while it works', () => {
  const identity = (ui, name) =>
    ui.nodes['identity-options'].children.find(button => button.dataset.identity === name);
  const shown = ui => IDENTITIES.filter(name => !identity(ui, name).hidden);
  const enabled = ui => IDENTITIES.filter(name => !identity(ui, name).disabled);
  const busy = ui => ui.nodes['identity-options'].getAttribute('aria-busy');
  const text = (ui, id) => ui.nodes[id].textContent;
  async function signedOut(options) {
    const ui = setup({ callback: false, signedIn: false, ...options });
    await tick();
    await tick();
    return ui;
  }
  // click() respects the disabled attribute; trigger() gets past it, as a stale page could, so
  // the script's own guard is exercised as well.
  async function press(control) {
    control.click();
    await control.trigger('click');
  }

  it(
    'Scenario: Given only one provider is configured, when the page loads signed out, ' +
      'then only that provider can be used',
    async () => {
      assert.deepEqual(IDENTITIES, ['github', 'sso'], 'what login.html ships');
      const ui = await signedOut({ enabledProviders: ['github'] });
      assert.deepEqual(shown(ui), ['github']);
      assert.deepEqual(enabled(ui), ['github']);
      assert.equal(busy(ui), 'false');
      assert.equal(text(ui, 'login-status'), '');
      assert.equal(text(ui, 'login-error'), '');
      await press(identity(ui, 'sso'));
      assert.deepEqual(ui.logins, [], 'a provider that is not configured never starts a sign-in');
      identity(ui, 'github').click();
      await tick();
      assert.deepEqual(ui.logins, ['github']);
    },
  );

  it(
    'Scenario: Given different provider mixes, when the page loads signed out, ' +
      'then the divider shows only between SSO and GitHub',
    async () => {
      const divider = ui => ui.nodes['identity-sso-divider'].hidden;
      const mixed = await signedOut({ enabledProviders: ['github', 'sso'] });
      assert.deepEqual(shown(mixed), ['github', 'sso']);
      assert.equal(divider(mixed), false);
      assert.equal(divider(await signedOut({ enabledProviders: ['sso'] })), true);
      assert.equal(divider(await signedOut({ enabledProviders: ['github'] })), true);
      const none = await signedOut({ enabledProviders: [] });
      assert.match(text(none, 'login-error'), /Sign-in is not configured/);
      assert.deepEqual(shown(none), []);
      assert.deepEqual(enabled(none), []);
      assert.deepEqual(none.requests, [], 'an unconfigured page does not go on to check a session');
    },
  );

  it(
    'Scenario: Given a sign-in that is still opening, when the visitor presses again, ' +
      'then every provider stays locked until it fails',
    async () => {
      const signIn = Promise.withResolvers();
      const ui = await signedOut({ signIn: signIn.promise });
      assert.deepEqual(enabled(ui), ['github', 'sso']);
      identity(ui, 'github').click();
      await tick();
      assert.deepEqual(enabled(ui), []);
      assert.equal(busy(ui), 'true');
      assert.equal(text(ui, 'login-status'), 'Opening secure sign-in…');
      await press(identity(ui, 'sso'));
      await press(identity(ui, 'github'));
      assert.deepEqual(ui.logins, ['github']);
      signIn.reject(new Error('The sign-in window was closed.'));
      await tick();
      assert.equal(text(ui, 'login-error'), 'The sign-in window was closed.');
      assert.equal(text(ui, 'login-status'), '');
      assert.equal(busy(ui), 'false');
      assert.deepEqual(enabled(ui), ['github', 'sso']);
    },
  );

  it(
    'Scenario: Given several workspaces, when one is being opened, ' +
      'then every workspace control stays locked until it fails',
    async () => {
      const opening = Promise.withResolvers();
      const ui = setup({ organizations: [acme, beta], opening: opening.promise });
      await tick();
      await tick();
      const choices = ui.nodes['organization-list'].children;
      const fixed = [
        'organization-create-submit',
        'organizations-retry',
        'personal-workspace',
        'use-another-account',
      ];
      const controls = [...choices, ...fixed.map(id => ui.nodes[id])];
      const locked = () => controls.map(control => control.disabled);
      assert.equal(choices.length, 2);
      assert.deepEqual(
        locked(),
        controls.map(() => false),
      );
      choices[0].click();
      await tick();
      assert.deepEqual(ui.openings, [acme]);
      assert.deepEqual(
        locked(),
        controls.map(() => true),
      );
      assert.equal(text(ui, 'login-status'), 'Opening Acme…');
      for (const control of [choices[1], ...controls.slice(3)]) await press(control);
      assert.deepEqual(ui.openings, [acme], 'a second workspace cannot be opened meanwhile');
      assert.deepEqual(ui.navigations, []);
      assert.equal(
        ui.requests.some(request => request.url === '/auth/logout'),
        false,
      );
      opening.reject(new Error('Sign-in interrupted'));
      await tick();
      assert.match(text(ui, 'login-error'), /interrupted/);
      assert.deepEqual(
        locked(),
        controls.map(() => false),
      );
      ui.nodes['personal-workspace'].click();
      assert.deepEqual(ui.navigations, ['/']);
    },
  );
});

describe('Feature: an invitation link joins its organization after sign-in', () => {
  const TOKEN = 'A'.repeat(21) + '-_' + 'b'.repeat(20);
  const OTHER = 'C'.repeat(43);
  const text = (ui, id) => ui.nodes[id].textContent;
  const urls = ui => ui.requests.map(request => request.url);
  const identity = (ui, name) =>
    ui.nodes['identity-options'].children.find(button => button.dataset.identity === name);
  async function landed(options) {
    const ui = setup({ callback: false, pathname: '/invite', ...options });
    await tick();
    await tick();
    return ui;
  }
  async function returned(options) {
    const ui = setup({ storedInvitation: TOKEN, ...options });
    await tick();
    await tick();
    await tick();
    return ui;
  }

  it(
    'Scenario: Given an invitation link, when /invite loads, then the token moves to this ' +
      "tab's storage, the fragment leaves the address bar, a generic message and the sign-in " +
      'options show, and no session or workspace is looked up',
    async () => {
      const ui = await landed({ hash: `#t=${TOKEN}` });
      assert.equal(ui.values.get(INVITATION_KEY), TOKEN);
      assert.deepEqual(ui.addresses, ['/invite']);
      assert.equal(text(ui, 'login-title'), 'Accept your invitation');
      assert.equal(
        text(ui, 'login-description'),
        'You’ve been invited to join an organization on Threatlint. Sign in to accept.',
      );
      assert.equal(text(ui, 'login-error'), '');
      assert.equal(identity(ui, 'github').hidden, false);
      assert.deepEqual(ui.requests, [], 'a fresh sign-in is needed, so nothing is looked up');
      identity(ui, 'github').click();
      await tick();
      assert.deepEqual(ui.logins, ['github']);
    },
  );

  it(
    'Scenario: Given a malformed token, or /invite reloaded with no token kept, when it loads, ' +
      'then the fragment is still removed, nothing is stored and the page asks for the link again',
    async () => {
      const malformed = await landed({ hash: '#t=short&x=1' });
      assert.deepEqual(malformed.addresses, ['/invite']);
      assert.equal(malformed.values.has(INVITATION_KEY), false);
      assert.equal(
        text(malformed, 'login-error'),
        'This invitation link is incomplete. Open the link from your email again.',
      );
      const reloaded = await landed({ storedInvitation: OTHER });
      assert.deepEqual(reloaded.addresses, [], 'no fragment, nothing to strip');
      assert.equal(text(reloaded, 'login-error'), '');
      assert.equal(reloaded.values.get(INVITATION_KEY), OTHER);
      const elsewhere = await landed({ pathname: '/login', hash: `#t=${TOKEN}` });
      assert.equal(elsewhere.values.has(INVITATION_KEY), false, 'only /invite reads a token');
    },
  );

  it(
    'Scenario Outline: Given a pending invitation, when sign-in completes and the invitation is ' +
      'accepted, or the account is already a member, then accept is called with the personal ' +
      'access token instead of discovery, the token is cleared and the organization opens',
    async () => {
      for (const [status, description] of [
        ['accepted', 'You’ve joined Acme. Opening it now.'],
        ['member', 'You’re already a member of Acme. Opening it now.'],
      ]) {
        const bodies = [];
        const ui = await returned({
          accept: body => {
            bodies.push(body);
            return response({ status, company: acme });
          },
        });
        assert.deepEqual(urls(ui), ['/auth/invitations/accept'], status);
        const sent = ui.requests[0].options;
        assert.equal(sent.method, 'POST', status);
        assert.equal(sent.headers.Authorization, 'Bearer personal-access-token', status);
        assert.equal(sent.headers['X-Threatlint-Profile'], 'personal-profile', status);
        assert.deepEqual(bodies, [{ token: TOKEN }], status);
        assert.deepEqual(ui.tokens, ['personal'], status);
        assert.equal(ui.values.has(INVITATION_KEY), false, status);
        assert.deepEqual(ui.openings, [acme], status);
        assert.equal(ui.nodes['organization-create'].hidden, true, status);
        assert.equal(ui.nodes['organization-list'].children.length, 1, status);
        assert.equal(text(ui, 'workspace-description'), description, status);
      }
    },
  );

  it(
    'Scenario: Given an account the administrator must confirm, when the invitation is ' +
      'accepted, then the page says so, clears the token, offers the workspaces or another ' +
      'account and no organization to create, and the next sign-in in this tab finds the ' +
      'workspaces instead of this screen',
    async () => {
      const ui = await returned({
        organizations: [acme],
        accept: () => response({ status: 'awaiting_approval' }),
      });
      assert.equal(text(ui, 'login-title'), 'Waiting for approval');
      assert.equal(
        text(ui, 'workspace-description'),
        'An administrator of this organization needs to confirm this account. Once they do, it’s among your workspaces. To accept with another account, use another account and open the link from your email again.',
      );
      assert.equal(ui.values.has(INVITATION_KEY), false);
      assert.deepEqual(ui.openings, []);
      assert.equal(ui.nodes['organization-create'].hidden, true);
      assert.equal(ui.nodes['workspace-options'].hidden, false);
      assert.equal(ui.nodes['invitation-retry'].hidden, true);
      for (const id of ['invitation-workspaces', 'personal-workspace', 'use-another-account'])
        assert.equal(ui.nodes[id].hidden || ui.nodes[id].disabled, false, id);
      assert.deepEqual(urls(ui), ['/auth/invitations/accept']);
      await ui.nodes['invitation-workspaces'].trigger('click');
      assert.deepEqual(urls(ui), ['/auth/invitations/accept', '/auth/organizations']);
      assert.equal(ui.nodes['invitation-workspaces'].hidden, true);
      assert.deepEqual(ui.openings, [], 'a deliberate choice');
      await ui.nodes['organization-list'].children[0].trigger('click');
      assert.deepEqual(ui.openings, [acme]);
      const other = await returned({ accept: () => response({ status: 'awaiting_approval' }) });
      await other.nodes['use-another-account'].trigger('click');
      assert.deepEqual(urls(other), ['/auth/invitations/accept', '/auth/logout']);
      const again = await returned({
        storedInvitation: ui.values.get(INVITATION_KEY),
        organizations: [acme],
        accept: () => response({ status: 'awaiting_approval' }),
      });
      assert.deepEqual(urls(again), ['/auth/organizations']);
      assert.notEqual(text(again, 'login-title'), 'Waiting for approval');
      assert.deepEqual(again.openings, [acme]);
    },
  );

  it(
    'Scenario: Given a used, expired or revoked link, or a refused sign-in provider, when the ' +
      'invitation is refused, then its message shows, the token is cleared and no retry is ' +
      'offered',
    async () => {
      for (const [status, error] of [
        [410, 'This invitation is no longer valid. Ask your administrator to send a new one.'],
        [403, 'Sign in with GitHub to use Threatlint.'],
      ]) {
        const ui = await returned({ accept: () => response({ error }, { status }) });
        assert.equal(text(ui, 'login-error'), error, String(status));
        assert.equal(ui.values.has(INVITATION_KEY), false, String(status));
        assert.equal(ui.nodes['invitation-retry'].hidden, true, String(status));
        assert.equal(ui.nodes['organization-create'].hidden, true, String(status));
        assert.deepEqual(ui.openings, [], String(status));
      }
    },
  );

  it(
    'Scenario: Given a 403 that asks to sign in again, or a profile changed in another tab, when ' +
      'the invitation is refused, then the token is kept and the next sign-in in this tab ' +
      'accepts it',
    async () => {
      for (const [status, body] of [
        [
          403,
          {
            error: 'Sign in again to accept this invitation.',
            code: 'invitation_sign_in_again',
          },
        ],
        [409, { error: 'Your active profile changed. Reload this page.', code: 'profile_changed' }],
      ]) {
        const ui = await returned({ accept: () => response(body, { status }) });
        assert.equal(text(ui, 'login-error'), body.error, String(status));
        assert.equal(ui.values.get(INVITATION_KEY), TOKEN, String(status));
        assert.equal(ui.nodes['organization-create'].hidden, true, String(status));
        const again = await returned({
          storedInvitation: ui.values.get(INVITATION_KEY),
          accept: () => response({ status: 'accepted', company: acme }),
        });
        assert.deepEqual(urls(again), ['/auth/invitations/accept'], String(status));
        assert.deepEqual(again.openings, [acme], String(status));
      }
    },
  );

  it(
    'Scenario: Given a refusal that may pass, when the invitation is refused, then the token ' +
      'is kept, and Try again calls accept once more and opens the organization',
    async () => {
      let calls = 0;
      const ui = await returned({
        accept: () =>
          ++calls === 1
            ? response({ error: 'Too many invitation requests. Try again later.' }, { status: 429 })
            : response({ status: 'accepted', company: acme }),
      });
      assert.equal(text(ui, 'login-error'), 'Too many invitation requests. Try again later.');
      assert.equal(ui.values.get(INVITATION_KEY), TOKEN);
      assert.equal(ui.nodes['invitation-retry'].hidden, false);
      assert.equal(ui.nodes['invitation-retry'].disabled, false);
      await ui.nodes['invitation-retry'].trigger('click');
      await tick();
      assert.equal(calls, 2);
      assert.deepEqual(ui.openings, [acme]);
      assert.equal(ui.values.has(INVITATION_KEY), false);
    },
  );

  it(
    'Scenario: Given no pending invitation, or a company sign-in with one, when sign-in ' +
      'completes, then accept is never called and the usual path runs',
    async () => {
      const none = setup({ organizations: [] });
      await tick();
      await tick();
      assert.equal(urls(none).includes('/auth/invitations/accept'), false);
      assert.equal(none.nodes['organization-create'].hidden, false);
      const company = await returned({ company: acme });
      assert.deepEqual(urls(company), []);
      assert.deepEqual(company.navigations, ['/c/acme/']);
      assert.equal(company.values.get(INVITATION_KEY), TOKEN);
    },
  );

  it(
    'Scenario: Given no organizations, when the workspace list loads, then the invitation hint ' +
      'shows, and with an organization it does not',
    async () => {
      const none = setup();
      await tick();
      await tick();
      assert.equal(none.nodes['invitation-hint'].hidden, false);
      assert.match(
        LOGIN_HTML,
        /<p id="invitation-hint" class="login-footnote" hidden>\s*Expecting an invitation\? Open the link in your email\.\s*<\/p>/,
      );
      const some = setup({ organizations: [acme, beta] });
      await tick();
      await tick();
      assert.equal(some.nodes['invitation-hint'].hidden, true);
    },
  );
});

describe('Feature: an account refused by an organization is signed out instead of sent back', () => {
  const TOKEN = 'D'.repeat(43);
  const DENIED = 'That account isn’t a member of this organization.';
  const NOT_COMPLETED = 'Sign-in was not completed. Choose an account to try again.';
  // What the Auth0 SDK throws for an error= callback: its code and Auth0's own description.
  const refusal = description =>
    Object.assign(new Error(description), {
      error: 'access_denied',
      error_description: description,
    });
  const MEMBER = 'user github|42 is not part of the org_acme organization';
  const logouts = ui => ui.requests.filter(request => request.url === '/auth/logout');

  for (const [name, options, expected] of [
    [
      'an organization sign-in, from its pending company',
      { configCompany: acme, redirectError: refusal('Access denied') },
      { navigation: '/login?choose=1&notice=organization-denied' },
    ],
    [
      'an organization sign-in whose pending company was lost, from Auth0’s description',
      { redirectError: refusal(MEMBER) },
      { navigation: '/login?choose=1&notice=organization-denied' },
    ],
    [
      'an organization sign-in with a pending invitation, which keeps it',
      { configCompany: acme, redirectError: refusal(MEMBER), storedInvitation: TOKEN },
      { navigation: '/invite?choose=1&notice=organization-denied', invitation: TOKEN },
    ],
    [
      'an organization sign-in whose session could not end',
      {
        configCompany: acme,
        redirectError: refusal(MEMBER),
        logout: () => response({ error: 'Unavailable' }, { status: 503 }),
      },
      { navigation: '/login?choose=1&notice=organization-denied' },
    ],
    [
      'a personal sign-in the visitor cancelled',
      { redirectError: refusal('The user did not authorize the application') },
      { error: NOT_COMPLETED },
    ],
    [
      'a personal sign-in with a pending invitation',
      { redirectError: refusal('Access denied'), storedInvitation: TOKEN },
      { error: NOT_COMPLETED, invitation: TOKEN },
    ],
  ])
    it(`Scenario: Given ${name}, when Auth0 returns access_denied, then the page reacts once`, async () => {
      const ui = setup({ organizations: [acme], ...options });
      await tick();
      await tick();
      assert.deepEqual(ui.openings, [], 'no organization sign-in starts again');
      assert.equal(ui.values.get(INVITATION_KEY), expected.invitation);
      if (expected.navigation) {
        assert.deepEqual(ui.navigations, [expected.navigation]);
        assert.equal(logouts(ui).length, 1);
        assert.equal(logouts(ui)[0].options.method, 'POST');
        assert.equal(ui.nodes['login-status'].textContent, 'Signing out…');
        return;
      }
      assert.deepEqual(ui.navigations, []);
      assert.deepEqual(logouts(ui), [], 'a cancelled personal sign-in ends no session');
      assert.equal(ui.nodes['login-error'].textContent, expected.error);
      assert.equal(ui.nodes['identity-options'].getAttribute('aria-busy'), 'false');
    });

  const OWN_WORKSPACE = `${DENIED} Use your own workspace, or ask an administrator to invite you.`;
  for (const [name, options, notice] of [
    ['signed out', { signedIn: false }, OWN_WORKSPACE],
    ['still signed in, as when the session could not end', {}, OWN_WORKSPACE],
    [
      'on /invite with a pending invitation',
      { pathname: '/invite', storedInvitation: TOKEN },
      DENIED,
    ],
  ])
    it(`Scenario: Given the page it is sent to, ${name}, then it says why and opens nothing`, async () => {
      const ui = setup({
        callback: false,
        organizations: [acme],
        search: '?choose=1&notice=organization-denied',
        ...options,
      });
      await tick();
      await tick();
      assert.deepEqual(ui.openings, []);
      assert.deepEqual(ui.navigations, []);
      assert.equal(ui.nodes['login-error'].textContent, notice);
      assert.equal(ui.nodes['identity-options'].getAttribute('aria-busy'), 'false');
      assert.equal(ui.values.get(INVITATION_KEY), options.storedInvitation);
    });
});

describe('Feature: the sign-in page lists the organizations of the team library', () => {
  const ME = 'personal-profile';
  const UNREAD = 'Your organizations could not be read just now.';
  const PAUSED = 'GitHub could not confirm that you are still a member of Acme. Try again shortly.';
  const DRAFT_KEY = 'threatlint.organization-create.v1';
  const entry = (slug, more = {}) => ({
    ...{ id: `org_${slug}`, slug, name: slug[0].toUpperCase() + slug.slice(1), role: 'analyst' },
    ...{ accepted: true, opened: true, suspended: false, lasting: true, paused: false },
    ...{ createdAt: '2026-03-05T10:00:00Z', addedBy: null },
    ...more,
  });
  const invitation = (slug, more) =>
    entry(slug, {
      ...{ accepted: false, opened: false, addedBy: { githubId: '42', login: 'octo' } },
      ...more,
    });
  const status = (organization = {}) => ({
    ...{ configured: true, method: 'github', state: 'signed_in', schema: '0004' },
    organization: {
      ...{ state: 'ready', active: null, list: [], paused: [], canCreate: false },
      ...{ githubAccess: 'ok' },
      ...organization,
    },
  });
  const refused = (code, error, httpStatus) => response({ error, code }, { status: httpStatus });
  /** A session of the profile id, with an organization open or not. */
  const sessionOf = (id, company) => () =>
    response({ user: { id, email: 'member@example.test', ...(company ? { company } : {}) } });
  const text = (ui, id) => ui.nodes[id].textContent;
  const labels = ui =>
    ui.nodes['organization-list'].children.map(button => {
      const [name] = button.children;
      const note = name.querySelector('small')?.textContent;
      return note ? [name.ownText, note] : [name.ownText];
    });
  const offered = ui =>
    ['organization-create', 'organizations-retry', 'personal-workspace', 'use-another-account']
      .filter(id => !ui.nodes[id].hidden)
      .map(id => id.replace('organization-', '').replace('organizations-', ''));
  const steps = ui =>
    ui.requests
      .filter(({ url }) => url.startsWith(SHARED))
      .map(({ url, options }) => [url.slice(SHARED.length), JSON.parse(options.body)]);
  const profiles = ui =>
    ui.requests
      .filter(({ url }) => url.startsWith(SHARED))
      .map(({ options }) => options.headers['X-Threatlint-Profile']);
  const choose = (ui, index = 0) =>
    ui.nodes['organization-list'].children[index].trigger('click').then(() => settle(4));
  /** Says yes to the invitation question, once its button takes a click. */
  const join = ui => {
    for (const { callback } of ui.timers.splice(0)) callback();
    return choose(ui);
  };
  const press = (ui, id, type = 'click') => ui.nodes[id].trigger(type).then(() => settle(4));

  /** The page on a plain visit. steps are the answers to other steps than the reading of the list. */
  async function visit({ list = status(), steps: answers = {}, ...options } = {}) {
    const ui = setup({
      ...{ callback: false, pathname: '/login' },
      project: (step, body) => {
        const answer = answers[step] ?? list;
        const given = typeof answer === 'function' ? answer(body) : answer;
        return given.json ? given : response(given);
      },
      ...options,
    });
    await settle(6);
    return ui;
  }

  const ALWAYS = ['retry', 'personal-workspace', 'use-another-account'];
  const acmeMember = ['Acme', 'Analyst'];
  for (const [name, list, expected] of [
    ['a membership', status({ list: [entry('acme')] }), { labels: [acmeMember] }],
    [
      'a membership through GitHub',
      status({ list: [entry('acme', { lasting: false, role: 'viewer' })] }),
      { labels: [['Acme', 'Viewer · You are in it through GitHub']] },
    ],
    [
      'two organizations of one name',
      status({ list: [entry('acme'), entry('acme-2', { name: 'Acme' }), entry('beta')] }),
      {
        labels: [
          ['Acme (acme)', 'Analyst'],
          ['Acme (acme-2)', 'Analyst'],
          ['Beta', 'Analyst'],
        ],
      },
    ],
    [
      'invitations',
      status({
        list: [
          invitation('acme'),
          invitation('beta', { addedBy: { githubId: '42', login: null }, role: 'viewer' }),
        ],
      }),
      {
        labels: [
          ['Acme', 'Invitation from @octo, as analyst'],
          ['Beta', 'Invitation from GitHub account 42, as viewer'],
        ],
      },
    ],
    [
      'paused memberships, one of which only the answer names',
      status({
        list: [entry('acme', { paused: true })],
        paused: [
          { id: 'org_acme', name: 'Acme' },
          { id: 'org_beta', name: 'Beta' },
        ],
        canCreate: true,
      }),
      {
        labels: [
          ['Acme', 'Paused'],
          ['Beta', 'Paused'],
        ],
      },
    ],
    [
      'a list without what GitHub says',
      status({ list: [entry('acme')], githubAccess: 'unavailable' }),
      { labels: [acmeMember], hint: /through GitHub may be missing/ },
    ],
    [
      'an empty list',
      status({ canCreate: true }),
      { offered: ['create', ...ALWAYS], hint: /add your GitHub username/ },
    ],
    [
      'an empty list of somebody who may create none',
      status(),
      { says: /You are in no organization/, hint: /add your GitHub username/ },
    ],
    ...[
      ['a project that is offline', status({ state: 'offline', canCreate: true })],
      ['a list that is still being read', status({ state: 'checking', canCreate: true })],
      ['no answer of the project', refused('library_unavailable', 'Unavailable', 503)],
    ].map(([what, answer]) => [what, answer, { says: new RegExp(`^${UNREAD}$`) }]),
    [
      'too many requests',
      refused('rate_limited', 'Too many organization requests. Try again later.', 429),
      { says: new RegExp(UNREAD), error: 'Too many organization requests. Try again later.' },
    ],
    ...[
      ['an account without GitHub', refused('github_needed', 'Sign in with GitHub.', 409)],
      ['a status that is signed out', { configured: true, state: 'signed_out', schema: null }],
    ].map(([what, answer]) => [
      what,
      answer,
      { says: /^Sign in with GitHub to use organizations\.$/, offered: ALWAYS.slice(1) },
    ]),
  ])
    it(`Scenario: Given ${name}, when the list is drawn, then it offers what can be done`, async () => {
      const ui = await visit({ list });
      assert.deepEqual(labels(ui), expected.labels ?? []);
      assert.deepEqual(offered(ui), expected.offered ?? ALWAYS);
      assert.match(text(ui, 'workspace-description'), expected.says ?? /./);
      assert.equal(ui.nodes['invitation-hint'].hidden, !expected.hint);
      assert.match(text(ui, 'invitation-hint'), expected.hint ?? /^$/);
      assert.equal(text(ui, 'login-error'), expected.error ?? '');
      assert.deepEqual(steps(ui), [['refresh', {}]]);
      assert.deepEqual(profiles(ui), [ME]);
    });

  it('Scenario: Given a list that was not read, when Check again is pressed, then the project is asked now', async () => {
    let list = status({ state: 'offline' });
    const ui = await visit({ steps: { refresh: () => list } });
    assert.equal(text(ui, 'organizations-retry'), 'Check again');
    list = status({ list: [entry('acme')] });
    await press(ui, 'organizations-retry');
    assert.deepEqual(steps(ui).at(-1), ['refresh', { now: true }]);
    assert.deepEqual(labels(ui), [acmeMember]);
    assert.deepEqual(ui.navigations, [], 'only a sign-in opens the organization');
  });

  const one = status({ list: [entry('acme')] });
  for (const [name, options, opens] of [
    ['the one organization that the person has opened before', { list: one }, true],
    ['two', { list: status({ list: [entry('acme'), entry('beta')] }) }],
    ['an invitation beside it', { list: status({ list: [entry('acme'), invitation('beta')] }) }],
    ['one that is paused', { list: status({ list: [entry('acme', { paused: true })] }) }],
    ['one that was never opened', { list: status({ list: [entry('acme', { opened: false })] }) }],
    ['a plain visit', { list: one, callback: false }],
  ])
    it(`Scenario: Given ${name}, when a sign-in is completed, then ${opens ? 'it opens' : 'the list waits for a choice'}`, async () => {
      const ui = await visit({
        ...{ callback: true, steps: { open: status({ active: entry('acme') }) } },
        ...options,
      });
      assert.deepEqual(ui.navigations, opens ? ['/c/acme/'] : []);
      assert.deepEqual(steps(ui).slice(1), opens ? [['open', { organization: 'org_acme' }]] : []);
    });

  it('Scenario: Given a membership, when it is chosen, then the page of the open organization loads and other tabs hear of it', async () => {
    const ui = await visit({
      list: status({ list: [entry('acme'), entry('beta')] }),
      steps: { open: status({ active: entry('beta') }) },
    });
    await choose(ui, 1);
    assert.deepEqual(steps(ui).at(-1), ['open', { organization: 'org_beta' }]);
    assert.deepEqual(ui.navigations, ['/c/beta/']);
    assert.deepEqual(ui.posted, [{ type: 'session-changed' }]);
    assert.equal(ui.nodes['personal-workspace'].disabled, true, 'locked until the page loads');
  });

  it('Scenario: Given an invitation, when it is chosen, then a question says what it is to, and only a yes accepts it', async () => {
    const ui = await visit({
      list: status({ list: [invitation('acme')] }),
      steps: { accept: status({ active: entry('acme') }) },
    });
    await choose(ui);
    const day = new Date('2026-03-05T10:00:00Z').toLocaleDateString(undefined, {
      ...{ day: 'numeric', month: 'long', year: 'numeric' },
    });
    assert.equal(text(ui, 'login-title'), 'Join Acme?');
    assert.deepEqual(
      Array.from(
        ui.nodes['workspace-description'].querySelectorAll('strong'),
        node => node.textContent,
      ),
      ['@octo', 'Acme', 'Acme'],
      'the names stand apart from the sentence',
    );
    assert.equal(
      text(ui, 'workspace-description'),
      `@octo added you to Acme as Analyst. Acme was created on ${day} (acme). Joining opens it.`,
    );
    assert.equal(ui.document.activeElement, ui.nodes['login-title'], 'no button that joins');
    await choose(ui, 1);
    assert.deepEqual(labels(ui), [['Acme', 'Invitation from @octo, as analyst']]);
    assert.equal(steps(ui).length, 1, 'nothing was accepted');
    await choose(ui);
    assert.equal(ui.nodes['organization-list'].children[0].disabled, true);
    await choose(ui);
    assert.equal(steps(ui).length, 1, 'the second click of a double click joins nothing');
    assert.deepEqual(
      ui.timers.map(({ delay }) => delay),
      [1000, 1000],
    );
    await join(ui);
    assert.deepEqual(steps(ui).at(-1), ['accept', { organization: 'org_acme' }]);
    assert.deepEqual(ui.navigations, ['/c/acme/']);
  });

  for (const [name, active] of [
    ['none', null],
    ['the one from before', entry('beta')],
  ])
    it(`Scenario: Given an invitation that is accepted and leaves ${name} open, when the step ends, then the list shows again and the next step carries the profile of now`, async () => {
      let id = ME;
      const ui = await visit({
        session: () => sessionOf(id)(),
        list: status({ list: [invitation('acme')], active }),
        steps: {
          accept: () => {
            id = 'other-profile';
            return status({ list: [entry('acme')], active });
          },
        },
      });
      await choose(ui);
      await join(ui);
      assert.deepEqual(ui.navigations, []);
      assert.equal(text(ui, 'login-status'), 'You joined Acme. Choose it to open it.');
      assert.deepEqual(profiles(ui), [ME, ME, 'other-profile']);
    });

  it('Scenario: Given no organization, when one is created, then a second try sends the same request, and its page loads', async () => {
    let tries = 0;
    const ui = await visit({
      list: status({ canCreate: true }),
      steps: {
        create: () => {
          if (++tries === 1) throw new TypeError('Failed to fetch');
          return status({ active: entry('acme') });
        },
      },
    });
    assert.equal(ui.nodes['organization-name'].getAttribute('maxlength'), '80');
    assert.match(text(ui, 'organization-create-note'), /connected GitHub organization/);
    ui.nodes['organization-name'].value = ' Acme ';
    await press(ui, 'organization-create', 'submit');
    assert.match(text(ui, 'login-error'), /did not answer/);
    assert.equal(ui.nodes['organization-name'].value, 'Acme', 'the draft is kept');
    await press(ui, 'organization-create', 'submit');
    const [first, second] = steps(ui).filter(([step]) => step === 'create');
    assert.deepEqual(Object.keys(first[1]), ['name', 'request']);
    assert.equal(first[1].name, 'Acme');
    assert.deepEqual(second, first);
    assert.deepEqual(ui.navigations, ['/c/acme/']);
    assert.equal(ui.values.has(DRAFT_KEY), false);
  });

  it('Scenario: Given a step that is refused, when the answer comes, then its text shows and the list is read again', async () => {
    const ui = await visit({
      list: one,
      steps: { open: refused('not_member', 'You are not a member of Acme.', 403) },
    });
    await choose(ui);
    assert.equal(text(ui, 'login-error'), 'You are not a member of Acme.');
    assert.deepEqual(
      steps(ui).map(([step]) => step),
      ['refresh', 'open', 'refresh'],
    );
    assert.deepEqual(ui.navigations, []);
    assert.equal(ui.nodes['organization-list'].children[0].disabled, false);
  });

  for (const [name, answer, navigation] of [
    ['the session has ended', refused('access_ended', 'Your access ended.', 401), '/login'],
    ['another profile is signed in', refused('profile_changed', 'Changed.', 409), 'reload'],
  ])
    it(`Scenario: Given that ${name}, when a step is sent, then the page loads again and sends no more`, async () => {
      const ui = await visit({ list: one, steps: { open: answer } });
      await choose(ui);
      assert.deepEqual(ui.navigations, [navigation]);
      assert.equal(steps(ui).length, 2);
    });

  const unverified = (code, httpStatus) => () =>
    response({ error: PAUSED, code, user: { id: ME } }, { status: httpStatus });
  const failing = refused('library_unavailable', 'Not saved. Try again.', 503);
  for (const [name, options, expected] of [
    [
      'an organization is open',
      { session: sessionOf(ME, acme), steps: { 'not-now': status() } },
      { navigations: ['/'], posted: 1 },
    ],
    [
      'an organization is open and cannot be closed',
      { session: sessionOf(ME, acme), steps: { 'not-now': failing } },
      { navigations: [], error: 'Not saved. Try again.' },
    ],
    [
      'the open organization is paused and cannot be closed',
      { session: unverified('paused', 409), steps: { 'not-now': failing } },
      { navigations: [], error: 'Not saved. Try again.' },
    ],
    [
      'none is open, and the answer is not saved',
      { steps: { 'not-now': failing } },
      { navigations: ['/'] },
    ],
    [
      'the account has no GitHub sign-in',
      { list: refused('github_needed', 'Sign in with GitHub.', 409) },
      { navigations: ['/'], asks: 0 },
    ],
  ])
    it(`Scenario: Given that ${name}, when the personal workspace is chosen, then ${expected.error ? 'the failure stays on the page' : 'it loads'}`, async () => {
      const ui = await visit({ list: one, ...options });
      await press(ui, 'personal-workspace');
      const asked = steps(ui).filter(([step]) => step === 'not-now');
      assert.deepEqual(asked, expected.asks === 0 ? [] : [['not-now', {}]]);
      assert.deepEqual(ui.navigations, expected.navigations);
      assert.equal(text(ui, 'login-error'), expected.error ?? '');
      assert.equal(ui.posted.length, expected.posted ?? 0);
    });

  for (const [name, session] of [
    ['paused', unverified('paused', 409)],
    ['unknown', unverified('access_unknown', 503)],
  ])
    it(`Scenario: Given a session whose access is ${name}, when the page opens, then the server's sentence is above the list, and steps carry the profile`, async () => {
      const ui = await visit({
        ...{ session, list: status({ list: [entry('acme', { paused: true }), entry('beta')] }) },
        steps: { open: status({ active: entry('beta') }) },
      });
      assert.equal(text(ui, 'workspace-description'), PAUSED);
      assert.equal(labels(ui).length, 2);
      await choose(ui, 1);
      assert.deepEqual(profiles(ui), [ME, ME]);
      assert.deepEqual(ui.navigations, ['/c/beta/']);
    });

  it('Scenario: Given an access that ended, when the page opens, then it says so beside the sign-in, and signs out so that nobody reads it again', async () => {
    const ended = 'Your access to Acme ended. Sign in again.';
    const ui = await visit({ session: () => refused('access_ended', ended, 401) });
    assert.equal(text(ui, 'login-error'), ended);
    assert.equal(ui.nodes['identity-options'].children[0].disabled, false);
    assert.deepEqual(
      ui.requests.map(({ url }) => url),
      ['/auth/session', '/auth/logout'],
    );
    assert.equal(ui.requests[1].options.headers['X-Threatlint-Profile'], undefined);
    const plainly = await visit({ signedIn: false });
    assert.equal(text(plainly, 'login-error'), '');
    assert.equal(plainly.requests.length, 1, 'nothing to end');
  });

  it('Scenario: Given an answer without a user id, when the page opens, then it offers no step and reads no draft', async () => {
    const draft = { name: 'Earlier Team', idempotencyKey: crypto.randomUUID() };
    const ui = await visit({
      list: status({ canCreate: true }),
      ...{ session: () => refused('paused', PAUSED, 409), storedDraft: draft },
    });
    assert.equal(text(ui, 'workspace-description'), PAUSED);
    assert.deepEqual(offered(ui), ['retry', 'use-another-account']);
    assert.deepEqual(steps(ui), []);
    assert.equal(ui.nodes['organization-name'].value, '');
    assert.deepEqual(JSON.parse(ui.values.get(DRAFT_KEY)), draft);
  });

  const EMAILED =
    'Invitations by email do not work here yet. Ask an administrator to add your GitHub username.';
  const TOKEN = 'E'.repeat(43);
  for (const [name, options] of [
    ['a link of an email invitation', { pathname: '/invite', hash: `#t=${TOKEN}` }],
    ['the same, signed out', { pathname: '/invite', hash: `#t=${TOKEN}`, signedIn: false }],
    ['a token kept in this tab', { storedInvitation: TOKEN }],
    ['a token kept over the sign-in', { storedInvitation: TOKEN, callback: true }],
  ])
    it(`Scenario: Given ${name}, when the page opens, then the token is gone and the page says whom to ask`, async () => {
      const ui = await visit(options);
      assert.equal(ui.values.has(INVITATION_KEY), false);
      assert.deepEqual(ui.addresses, options.hash ? ['/invite'] : []);
      assert.equal(text(ui, 'login-error'), EMAILED);
      assert.equal(
        ui.requests.some(({ url }) => url === '/auth/invitations/accept'),
        false,
      );
    });

  it('Scenario: Given a server without a free place, when it sends the person here, then the page says so and opens nothing', async () => {
    const ui = await visit({ list: one, search: '?notice=full' });
    assert.equal(
      text(ui, 'login-error'),
      'All places on this server are in use. Try again shortly.',
    );
    assert.deepEqual(labels(ui), [acmeMember]);
    assert.deepEqual(ui.navigations, []);
  });
});
