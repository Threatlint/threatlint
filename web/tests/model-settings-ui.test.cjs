'use strict';

// Feature: Settings > General, "Which model runs your reviews?" (web/public/model-settings.js): the
// organization's model, the person's own, and what the page sends for each. The real app.js runs in
// the fake DOM (helpers/shell-fixture.cjs). That every provider is reached in the setup and sends
// only its own key is held by ui-shell-invariants.test.cjs.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { confirmationTabs } = require('./helpers/confirmation-tabs.cjs');
const {
  bootShell,
  chooseProvider,
  pick,
  posts,
  reply,
  useOwnModel,
} = require('./helpers/shell-fixture.cjs');

const KEY = 'synthetic-session-key-5b1d';
const ACME = { id: 'org_acme', name: 'Acme', role: 'analyst' };
const OPUS = {
  ...{ integration: 'i1', name: 'Anthropic key', provider: 'claude', service: 'Anthropic' },
  ...{ model: 'claude-opus-5-6', effort: '', destination: 'Anthropic' },
};
const OPENAI = { provider: 'openai', models: { openai: 'gpt-6-sol' } };
const SESSIONS = [{ id: 's1', repoPath: '/repos/alpha', reportCount: 0 }];

/** What GET /api/organization-model answers for Acme. */
const answer = ({ canChange = false, ...rest } = {}) => ({
  ...{ organization: { id: ACME.id, name: ACME.name, canChange } },
  ...{ model: OPUS, problem: null, supported: true, ...rest },
});

const PAGE = 'https://confirm.example.com/';
const CONNECTIONS = '/api/shared-library/connections';
const DESKTOP_CONNECTIONS = '/api/management/connections';
/**
 * What an app answers for the connections of Acme, with a confirmation page or without one. The web app
 * makes no change itself, and says so.
 */
const connectionsOf = ({ page = null, choice = { id: 7 }, web = true } = {}) => ({
  organization: {
    ...{ id: ACME.id, canChange: true },
    ...(web && { can: { change: false, openSaved: false } }),
    ...(page && { confirmsOnPage: true, confirmationPage: page }),
  },
  organizationModel: choice,
});

/**
 * Settings > General of a member of Acme; status is the answer about its model, or a function, and
 * connections that about its connections: null when they cannot be read. route answers before both.
 */
async function general({
  status = answer(),
  web = false,
  connections = connectionsOf({ web }),
  organization = ACME,
  review,
  route = () => undefined,
  ...options
} = {}) {
  function answered({ url }) {
    if (url === '/api/organization-model')
      return reply(...[typeof status === 'function' ? status() : status].flat());
    if (url !== (web ? CONNECTIONS : DESKTOP_CONNECTIONS)) return undefined;
    return connections ? reply(connections) : reply({ error: 'Not read.' }, { status: 503 });
  }
  const f = await bootShell({
    profile: { web, [web ? 'webOrganization' : 'organization']: organization, review },
    route: request => route(request) ?? answered(request),
    ...options,
  });
  f.emit('threatlint:navigate', { view: 'settings' });
  await f.flush();
  return f;
}
const press = async (f, id) => {
  f.node(id).click();
  await f.flush();
};
const text = (f, id) => (f.node(id).hidden ? '' : f.node(id).textContent);
const shown = (f, ...ids) => ids.filter(id => !f.node(id).hidden);
const settings = f => {
  const contexts = f.events('threatlint:context');
  f.emit('threatlint:request-context');
  return contexts.at(-1).settings;
};
const ORGANIZATION_CONTROLS = [
  'organization-model-use',
  'organization-model-change',
  'organization-model-own',
  'organization-model-retry',
  'organization-model-stop',
  'organization-model-allow',
];
const OWN_CONTROLS = ['own-model-use', 'own-model-organization', 'own-model-change'];

describe('Feature: the organization card', () => {
  const problem = (code, at = '2026-12-26T10:00:00.000Z') => ({ code, text: 'x', at });
  for (const [what, options, expected] of [
    [
      'an analyst whose organization has a model',
      {},
      {
        name: 'Claude Opus 5.6',
        lines: ['Runs with Acme’s Anthropic key', 'Code is sent to Anthropic'],
        tag: true,
        controls: [],
      },
    ],
    [
      'an administrator',
      { status: answer({ canChange: true }) },
      { name: 'Claude Opus 5.6', tag: true, controls: ['Change in Integrations'] },
    ],
    [
      'an administrator of an organization without a model',
      { status: answer({ canChange: true, model: null }) },
      { name: 'Acme has not chosen a model', controls: ['Choose one in Integrations'] },
    ],
    [
      'an analyst when the service refused the key',
      { status: answer({ problem: problem('key') }) },
      {
        name: 'Anthropic did not accept Acme’s key',
        lines: ['Ask an administrator of Acme to replace it, or use your own model.', ''],
        problem: true,
        controls: ['Use my own model'],
      },
    ],
    [
      'an administrator when the service refused the key',
      { status: answer({ canChange: true, problem: problem('key') }) },
      {
        name: 'Anthropic did not accept Acme’s key',
        lines: [
          'Claude Opus 5.6 is the organization model. Threatlint did not switch to another one.',
          '',
        ],
        problem: true,
        controls: ['Fix the key'],
      },
    ],
    [
      'a key that is missing, which no service refused',
      { status: answer({ canChange: true, problem: problem('key', null) }) },
      { name: 'Acme has no usable Anthropic key', problem: true, controls: ['Fix the key'] },
    ],
    [
      'a model that the service does not offer',
      { status: answer({ canChange: true, problem: problem('model') }) },
      {
        name: 'Anthropic does not offer Claude Opus 5.6 to Acme',
        problem: true,
        controls: ['Choose another model'],
      },
    ],
    [
      'a library that is too old',
      { status: answer({ canChange: true, model: null, supported: false }) },
      {
        name: 'Acme cannot choose a model yet',
        lines: ['The team library is too old for this. The library owner has to update it.', ''],
        controls: [],
      },
    ],
    [
      'an answer that fails',
      { status: [{ error: 'The team library cannot be reached' }, { status: 503 }] },
      {
        name: 'The organization model could not be read',
        lines: ['The team library cannot be reached', ''],
        controls: ['Try again'],
      },
    ],
  ])
    it(`Scenario: Given ${what}, when General opens, then the card says so and offers only what helps`, async () => {
      const f = await general(options);
      assert.equal(f.node('organization-model-card').hidden, false);
      assert.equal(text(f, 'organization-model-name'), expected.name);
      if (expected.lines)
        assert.deepEqual(
          ['organization-model-runs', 'organization-model-sent'].map(id => text(f, id)),
          expected.lines,
        );
      assert.equal(!f.node('organization-model-tag').hidden, expected.tag === true);
      assert.equal(!f.node('organization-model-problem').hidden, expected.problem === true);
      const controls = shown(f, ...ORGANIZATION_CONTROLS).map(id => {
        const { textContent } = f.node(id);
        // The fake page has the ids of index.html, not its text.
        if (id === 'organization-model-own') return 'Use my own model';
        return id === 'organization-model-retry' ? 'Try again' : textContent;
      });
      assert.deepEqual(controls, expected.controls);
    });

  it('Scenario: Given a viewer, when General opens, then the model shows as text, with no control and no card of their own', async () => {
    const f = await general({ review: false });
    assert.equal(text(f, 'organization-model-name'), 'Claude Opus 5.6');
    assert.match(text(f, 'organization-model-sent'), /^Viewers read reports and cannot start/);
    assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS, 'organization-model-tag'), []);
    assert.equal(f.node('settings-form').hidden, true);
  });

  it('Scenario: Given no organization, when General opens, then only the own card shows, and nothing is asked about an organization', async () => {
    const f = await general({ organization: null });
    assert.equal(f.node('organization-model-card').hidden, true);
    assert.deepEqual(shown(f, ...OWN_CONTROLS), ['own-model-change']);
    assert.equal(f.node('own-model-change').textContent, 'Set up my own');
    assert.equal(
      f.requests.some(item => item.url === '/api/organization-model'),
      false,
    );
  });

  it('Scenario: Given an administrator changes the model on the Integrations page, when General hears of it, then it reads the model again', async () => {
    let status = answer();
    const f = await general({ status: () => status });
    status = answer({ model: { ...OPUS, model: 'claude-sonnet-5' } });
    f.emit('threatlint:organization-model');
    await f.flush();
    assert.equal(text(f, 'organization-model-name'), 'Claude Sonnet 5');
    assert.equal(f.node('stat-provider').textContent, 'Claude Sonnet 5');
  });
});

describe('Feature: the organization card in the web app', () => {
  const STOP = '/api/shared-library/organizations/web-model/stop';
  const on = (web, rest = {}) => answer({ web, needsPermission: true, ...rest });
  const refused = on({ allowed: false, canStop: true }, { canChange: true });
  const allowed = on({ allowed: true, canStop: true }, { canChange: true });
  const NOT_YET = 'Acme does not allow its model on the web yet';

  for (const [what, options, expected] of [
    [
      'an analyst whose organization does not allow it',
      { status: on({ allowed: false, canStop: false }) },
      {
        name: NOT_YET,
        lines: ['Ask an administrator of Acme to allow it, or use your own model.', ''],
        controls: ['organization-model-own'],
      },
    ],
    [
      'an administrator who did not allow it',
      { status: refused },
      {
        name: NOT_YET,
        lines: [
          'Allow it in the Threatlint desktop app, in Settings → Integrations.',
          'This server then receives Acme’s Anthropic key for each review, and does not save it.',
        ],
        controls: ['organization-model-own'],
      },
    ],
    [
      'a viewer of an organization that does not allow it',
      { status: on({ allowed: false, canStop: false }), review: false },
      { name: NOT_YET, controls: [] },
    ],
    [
      'a library without this permission',
      { status: on(null, { canChange: true }) },
      {
        name: 'Acme cannot allow its model on the web yet',
        lines: ['The team library is too old for this. The library owner has to update it.', ''],
        controls: ['organization-model-own'],
      },
    ],
    [
      'an analyst whose own model runs',
      {
        status: on({ allowed: false, canStop: false }),
        preferences: { ...OPENAI, organizationChoices: { org_acme: 'own' } },
      },
      { name: NOT_YET, controls: [] },
    ],
    [
      'an analyst whose organization allows it',
      { status: on({ allowed: true, canStop: false }) },
      {
        name: 'Claude Opus 5.6',
        lines: ['Runs with Acme’s Anthropic key', 'Code is sent to Anthropic'],
        tag: true,
        controls: [],
      },
    ],
    [
      'an administrator who allowed it',
      { status: allowed },
      {
        name: 'Claude Opus 5.6',
        tag: true,
        elsewhere: true,
        controls: ['organization-model-stop'],
      },
    ],
    [
      'an administrator of a suspended organization, who has the rights of a viewer',
      { status: allowed, review: false },
      { name: 'Claude Opus 5.6', controls: ['organization-model-stop'] },
    ],
    [
      'an administrator of an organization without a model',
      { status: on({ allowed: false, canStop: true }, { canChange: true, model: null }) },
      { name: 'Acme has not chosen a model', elsewhere: true, controls: [] },
    ],
    [
      'an administrator whose organization has no usable key',
      {
        status: on(
          { allowed: true, canStop: true },
          { canChange: true, problem: { code: 'key', text: 'x', at: null } },
        ),
      },
      {
        name: 'Acme has no usable Anthropic key',
        elsewhere: true,
        controls: ['organization-model-own', 'organization-model-stop'],
      },
    ],
  ])
    it(`Scenario: Given ${what}, and no confirmation page, when General opens on the web, then the card says so, and nothing on it leads to where nothing can be changed or allows the model`, async () => {
      const f = await general({ web: true, ...options });
      assert.equal(text(f, 'organization-model-name'), expected.name);
      if (expected.lines)
        assert.deepEqual(
          ['organization-model-runs', 'organization-model-sent'].map(id => text(f, id)),
          expected.lines,
        );
      assert.equal(!f.node('organization-model-tag').hidden, expected.tag === true);
      assert.equal(!f.node('organization-model-elsewhere').hidden, expected.elsewhere === true);
      assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), expected.controls);
    });

  it('Scenario: Given a model that is not allowed on the web, when a review is started, then nothing runs, no other key is used and the page says why; a saved own model still runs', async () => {
    const status = on({ allowed: false, canStop: false });
    const f = await general({ web: true, status, sessions: SESSIONS, lastSession: 's1' });
    f.sockets[0].open();
    await press(f, 'start-run');
    assert.equal(
      f.sockets[0].sent.some(message => message.action === 'run_pipeline'),
      false,
    );
    assert.equal(f.toast(), `${NOT_YET}. Ask an administrator, or set up your own in Settings.`);
    assert.equal(f.node('stat-provider').textContent, 'Not allowed');
    const own = await general({ web: true, status, preferences: OPENAI });
    assert.equal(settings(own).provider, 'openai');
    assert.equal(own.node('organization-model-use').hidden, true);
    assert.equal(own.node('own-model-organization').hidden, true);
  });

  it('Scenario: Given an allowed model, when an administrator stops it, then only a yes sends it, for Acme, and a read that began before does not bring it back', async () => {
    let read = () => reply(allowed);
    const route = ({ url }) => {
      if (url === '/api/organization-model') return read();
      return url === STOP ? reply(refused) : undefined;
    };
    const no = await general({ web: true, route });
    await press(no, 'organization-model-stop');
    assert.deepEqual(posts(no, STOP), []);

    const f = await general({ web: true, route, confirm: true });
    const late = Promise.withResolvers();
    read = () => late.promise;
    f.emit('threatlint:organization-model');
    await press(f, 'organization-model-stop');
    late.resolve(reply(allowed));
    await f.flush();
    assert.deepEqual(
      posts(f, STOP).map(({ body }) => ({ ...body })),
      [{ organization: ACME.id }],
    );
    assert.equal(text(f, 'organization-model-name'), NOT_YET);
    assert.equal(
      f.node('model-status').textContent,
      'The web app no longer uses the model of Acme.',
    );
    assert.equal(f.node('organization-model-stop').hidden, true);
    assert.equal(f.document.activeElement, f.node('organization-model-card'));
  });

  const CHANGE = 'organization-model-change';
  const noKey = { code: 'key', text: 'x', at: null };
  const permitted = { allowed: true, canStop: true };
  for (const [where, connections] of [
    ['with a confirmation page', connectionsOf({ page: PAGE })],
    ['while the connections cannot be read', null],
  ])
    for (const [what, status, button, controls] of [
      [
        'an administrator who allowed the model',
        allowed,
        'Change in Integrations',
        [CHANGE, 'organization-model-stop'],
      ],
      [
        'an administrator of an organization without a model',
        on({ allowed: false, canStop: true }, { canChange: true, model: null }),
        'Choose one in Integrations',
        [CHANGE],
      ],
      [
        'an administrator whose organization has no usable key',
        on(permitted, { canChange: true, problem: noKey }),
        'Fix the key',
        [CHANGE, 'organization-model-stop'],
      ],
      [
        'an administrator who did not allow the model',
        refused,
        'Change in Integrations',
        [
          ...[CHANGE, 'organization-model-own'],
          ...(connections ? ['organization-model-allow'] : []),
        ],
      ],
    ])
      it(`Scenario: Given ${what}, ${where}, when General opens on the web, then the button of the desktop app leads to the model services, and no text names another app`, async () => {
        const f = await general({ web: true, status, connections });
        assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), controls);
        assert.equal(f.node(CHANGE).textContent, button);
        assert.equal(f.node('organization-model-elsewhere').hidden, true);
        for (const id of ['organization-model-runs', 'organization-model-sent'])
          assert.doesNotMatch(text(f, id), /desktop app/, id);
        const opened = [];
        f.document.addEventListener('threatlint:settings-section', ({ detail }) =>
          opened.push(detail.section),
        );
        await press(f, CHANGE);
        assert.deepEqual(opened, ['models']);
      });

  describe('and a confirmation page', () => {
    const ALLOW = `${CONNECTIONS}/web-model?organization=${ACME.id}`;
    const waiting = { id: 'c1', kind: 'allow_web_model', state: 'waiting', link: `${PAGE}#c1` };
    /** An administrator's General on the web; become(state) is what the page has made of the request. */
    async function withPage() {
      const now = { state: 'waiting', status: refused };
      const f = await general({
        web: true,
        route: ({ url }) => {
          if (url === '/api/organization-model') return reply(now.status);
          if (url === CONNECTIONS) return reply(connectionsOf({ page: PAGE }));
          if (url === ALLOW) return reply({ confirmation: waiting });
          if (url.startsWith('/api/shared-library/confirmations/c1'))
            return reply({ ...waiting, state: now.state });
          return undefined;
        },
      });
      const tabs = confirmationTabs();
      Object.assign(f.window, { open: tabs.globals.open });
      const become = async (state, status = now.status) => {
        Object.assign(now, { state, status });
        f.window.dispatchEvent(new Event('focus'));
        await f.flush();
      };
      return { f, tabs, become };
    }

    it('Scenario: Given an administrator, when they allow it on the web, then the page opens for the choice that counts, and the model runs here once it is confirmed there', async () => {
      const { f, tabs, become } = await withPage();
      assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), [
        ...[CHANGE, 'organization-model-own', 'organization-model-allow'],
      ]);
      assert.equal(text(f, 'organization-model-runs'), 'You confirm it on confirm.example.com.');
      await press(f, 'organization-model-allow');
      assert.deepEqual(
        posts(f, ALLOW).map(({ body }) => ({ ...body })),
        [{ allowed: true, from: 7 }],
      );
      assert.equal(tabs.opened[0].url, waiting.link);
      assert.equal(f.node('confirmation-dialog').open, true);
      assert.equal(f.node('organization-model-allow').disabled, true);
      await become('confirmed', allowed);
      assert.equal(f.node('confirmation-dialog').open, false);
      assert.equal(text(f, 'organization-model-name'), 'Claude Opus 5.6');
      assert.equal(
        f.node('model-status').textContent,
        'The web app may use the model of Acme now.',
      );
      assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), [CHANGE, 'organization-model-stop']);
    });

    it('Scenario: Given an administrator, when they cancel it on the page, then the card says that nothing was changed and offers it again', async () => {
      const { f, become } = await withPage();
      await press(f, 'organization-model-allow');
      await become('declined');
      assert.equal(
        f.node('settings-error').textContent,
        'This was cancelled. Nothing was changed.',
      );
      assert.equal(f.node('model-status').textContent, '');
      assert.equal(f.node('organization-model-allow').disabled, false);
      assert.equal(f.document.activeElement, f.node('organization-model-allow'));
    });
  });

  for (const [what, code, after, name, controls, review] of [
    [
      ...['the role changed meanwhile', 403, on({ allowed: true, canStop: false })],
      ...['Claude Opus 5.6', []],
    ],
    [
      ...['the library cannot be reached', 503, allowed],
      ...['Claude Opus 5.6', ['organization-model-stop']],
    ],
    [
      ...['it was stopped and the answer could not be read', 503, refused],
      ...[NOT_YET, ['organization-model-own']],
    ],
    [
      ...['a suspended organization whose library cannot be reached', 503, allowed],
      ...['Claude Opus 5.6', ['organization-model-stop'], false],
    ],
  ])
    it(`Scenario: Given ${what}, when an administrator stops it, then the reason shows and the card says what counts now`, async () => {
      let status = allowed;
      const f = await general({
        ...{ web: true, confirm: true, review },
        route: ({ url }) => {
          if (url === '/api/organization-model') return reply(status);
          if (url !== STOP) return undefined;
          status = after;
          return reply({ error: 'Refused.' }, { status: code });
        },
      });
      await press(f, 'organization-model-stop');
      const said = review === false ? f.toast() : f.node('settings-error').textContent;
      assert.equal(said, 'Refused.');
      assert.equal(f.node('model-status').textContent, '');
      assert.equal(text(f, 'organization-model-name'), name);
      assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), controls);
      assert.equal(f.node('organization-model-stop').disabled, false);
    });
});

describe('Feature: the use on the web, on the organization card of the desktop app', () => {
  const RUNS = ['Runs with Acme’s Anthropic key', 'Code is sent to Anthropic'];
  const WEB_MODEL = `${DESKTOP_CONNECTIONS}/web-model?organization=${ACME.id}`;
  const [CHANGE, STOP, ALLOW] = ['change', 'stop', 'allow'].map(id => `organization-model-${id}`);
  const MAY = 'The web app may use it too.';
  const MAY_NOT = 'The web app may not use it.';
  const MEANS =
    ' When you allow it, its server receives Acme’s Anthropic key for each review, and does not save it.';
  const by = (canChange, allowed, rest) =>
    answer({ canChange, web: { allowed, canStop: canChange }, ...rest });

  /** Acme's card for an administrator, over a server that keeps what it is sent. */
  async function administrator({ allowed, page = null, refuse = false, ...options }) {
    const now = { allowed, state: 'waiting' };
    const waiting = { id: 'c1', kind: 'allow_web_model', link: `${PAGE}#c1` };
    const f = await general({
      status: () => by(true, now.allowed),
      connections: connectionsOf({ page, web: false }),
      route({ url, body }) {
        if (url.startsWith('/api/shared-library/confirmations/c1'))
          return reply({ ...waiting, state: now.state });
        if (url !== WEB_MODEL) return undefined;
        if (refuse) return reply({ error: 'Refused.' }, { status: 409 });
        if (page && body.allowed) return reply({ confirmation: { ...waiting, state: now.state } });
        now.allowed = body.allowed;
        return reply({ webModel: { allowed: now.allowed } });
      },
      ...options,
    });
    return { f, now };
  }
  const sent = f => posts(f, WEB_MODEL).map(({ body }) => ({ ...body }));

  for (const [what, status, line, controls, reads] of [
    ['an analyst, and it is allowed', by(false, true), MAY, [], false],
    ['an analyst, and it is not allowed', by(false, false), MAY_NOT, [], false],
    ['an administrator who allowed it', by(true, true), MAY, [CHANGE, STOP], false],
    ['an administrator who did not', by(true, false), MAY_NOT + MEANS, [CHANGE, ALLOW], true],
    ['a library that is too old for it', by(true, false, { web: null }), '', [CHANGE], false],
    ['no model', by(true, false, { model: null }), '', [CHANGE], true],
  ])
    it(`Scenario: Given ${what}, when General opens, then the card says whether the web app may use the model, the model runs here all the same, and only who can change that has a button`, async () => {
      const f = await general({ status });
      assert.equal(text(f, 'organization-model-web-use'), line);
      assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), controls);
      assert.equal(f.node('organization-model-elsewhere').hidden, true);
      const isRead = f.requests.some(({ url }) => url === DESKTOP_CONNECTIONS);
      assert.equal(isRead, reads);
      if (!status.model) return;
      assert.equal(f.node('organization-model-tag').hidden, false);
      assert.deepEqual(
        ['organization-model-runs', 'organization-model-sent'].map(id => text(f, id)),
        RUNS,
      );
    });

  it('Scenario: Given the organization was closed since the page was read, when General reads the connections, then those of the computer are not taken for its own, and nothing can be allowed', async () => {
    const f = await general({ status: by(true, false), connections: { connections: [] } });
    assert.equal(text(f, 'organization-model-web-use'), MAY_NOT);
    assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), [CHANGE]);
  });

  it('Scenario: Given no confirmation page, when an administrator allows it and ends it again, then each is sent only after a yes, for Acme and the choice that counts, and the card follows', async () => {
    const no = await administrator({ allowed: false });
    await press(no.f, ALLOW);
    assert.deepEqual(sent(no.f), []);

    const { f } = await administrator({ allowed: false, confirm: true });
    await press(f, ALLOW);
    assert.deepEqual(sent(f), [{ allowed: true, from: 7 }]);
    assert.equal(f.node('model-status').textContent, 'The web app may use the model of Acme now.');
    assert.equal(text(f, 'organization-model-web-use'), MAY);
    assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), [CHANGE, STOP]);
    await press(f, STOP);
    assert.deepEqual(sent(f).slice(1), [{ allowed: false }]);
    assert.equal(
      f.node('model-status').textContent,
      'The web app no longer uses the model of Acme.',
    );
    assert.equal(text(f, 'organization-model-web-use'), MAY_NOT + MEANS);
    assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), [CHANGE, ALLOW]);
  });

  it('Scenario: Given a confirmation page, when an administrator allows it, then that page asks and not this one, and the card follows once it is confirmed', async () => {
    const { f, now } = await administrator({ allowed: false, page: PAGE });
    const tabs = confirmationTabs();
    Object.assign(f.window, { open: tabs.globals.open });
    await press(f, ALLOW);
    assert.equal(tabs.opened[0].url, `${PAGE}#c1`);
    assert.equal(text(f, 'organization-model-web-use'), MAY_NOT + MEANS);
    Object.assign(now, { state: 'confirmed', allowed: true });
    f.window.dispatchEvent(new Event('focus'));
    await f.flush();
    assert.equal(text(f, 'organization-model-web-use'), MAY);
    assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), [CHANGE, STOP]);
  });

  for (const [what, allowed, button] of [
    ['allowed', false, ALLOW],
    ['ended', true, STOP],
  ])
    it(`Scenario: Given a library that refuses, when it is to be ${what}, then the reason shows and the button stays`, async () => {
      const { f } = await administrator({ allowed, refuse: true, confirm: true });
      await press(f, button);
      assert.equal(f.node('settings-error').textContent, 'Refused.');
      assert.equal(f.node('model-status').textContent, '');
      assert.deepEqual(shown(f, ...ORGANIZATION_CONTROLS), [CHANGE, button]);
      assert.equal(f.node(button).disabled, false);
    });
});

describe('Feature: which of the two models runs', () => {
  const own = { ...OPENAI };
  for (const [what, preferences, organization] of [
    ['nothing saved', null, true],
    ['a model of their own and no choice for Acme', own, false],
    ['preferences without a model', { provider: 'lmstudio', models: { lmstudio: '' } }, true],
    ['the own model chosen for Acme', { ...own, organizationChoices: { org_acme: 'own' } }, false],
    [
      'the organization chosen for Acme',
      { ...own, organizationChoices: { org_acme: 'organization' } },
      true,
    ],
    [
      'a choice for another organization',
      { ...own, organizationChoices: { org_beta: 'organization' } },
      false,
    ],
  ])
    it(`Scenario: Given ${what}, when a page asks what to send, then it is ${organization ? 'the organization alone, without a key, model or effort' : 'the own model'}`, async () => {
      const f = await general({ preferences });
      const sent = settings(f);
      if (organization) assert.deepEqual({ ...sent }, { provider: 'organization' });
      else assert.deepEqual([sent.provider, sent.model], ['openai', 'gpt-6-sol']);
      assert.equal(!f.node('organization-model-tag').hidden, organization);
    });

  it('Scenario: Given the own model in use, when "Use this model" of the organization is pressed, then only then the choice is saved, for Acme alone, and a review names the organization and no key', async () => {
    const preferences = { ...OPENAI, organizationChoices: { org_beta: 'own' } };
    const f = await general({
      ...{ preferences, sessions: SESSIONS, lastSession: 's1' },
      config: { providers: { openai: 'OPENAI_API_KEY' } },
    });
    f.sockets[0].open();
    assert.deepEqual(posts(f, '/api/model-preferences'), []);
    await press(f, 'organization-model-use');
    const [put] = posts(f, '/api/model-preferences');
    assert.deepEqual(put.body.organizationChoices, {
      org_beta: 'own',
      org_acme: 'organization',
    });
    assert.equal(put.body.provider, 'openai', 'the own model stays for later');
    assert.equal(f.node('model-status').textContent, 'Reviews now use Claude Opus 5.6.');
    await press(f, 'start-run');
    const run = f.sockets[0].sent.find(message => message.action === 'run_pipeline');
    assert.equal(run.provider, 'organization');
    for (const field of ['model', 'effort', 'openaiApiKey', 'lmstudioUrl'])
      assert.equal(run[field], undefined, field);
    await press(f, 'own-model-use');
    assert.equal(posts(f, '/api/model-preferences')[1].body.organizationChoices.org_acme, 'own');
    assert.equal(settings(f).provider, 'openai');
  });

  it('Scenario: Given the choice cannot be saved, when a card is chosen, then the one before stays in use and the page says why', async () => {
    const f = await general({
      preferences: OPENAI,
      route: request => {
        if (request.url === '/api/organization-model') return reply(answer());
        if (request.method === 'PUT') return reply({ error: 'The disk is full' }, { status: 500 });
      },
    });
    await press(f, 'organization-model-use');
    assert.equal(f.node('settings-error').textContent, 'The disk is full');
    assert.equal(settings(f).provider, 'openai');
    assert.equal(f.node('organization-model-use').hidden, false);
  });

  it('Scenario: Given saved preferences that cannot be read, when the page starts, then the organization’s key is not used on a guess', async () => {
    const f = await general({
      route: request => {
        if (request.url === '/api/organization-model') return reply(answer());
        if (request.url === '/api/model-preferences') return reply({ error: 'x' }, { status: 500 });
      },
    });
    assert.notEqual(settings(f).provider, 'organization');
  });

  it('Scenario: Given preferences that could be read only later, when the organization card is chosen, then they are read first and nothing saved is lost, and a second failure saves nothing', async () => {
    const saved = { ...OPENAI, organizationChoices: { org_beta: 'own' } };
    let readable = false;
    const f = await general({
      route: request => {
        if (request.url === '/api/organization-model') return reply(answer());
        if (request.url !== '/api/model-preferences' || request.method === 'PUT') return undefined;
        return readable
          ? reply({ preferences: saved })
          : reply({ error: 'The file is locked' }, { status: 500 });
      },
    });
    await press(f, 'organization-model-use');
    assert.equal(f.node('settings-error').textContent, 'The file is locked');
    assert.deepEqual(posts(f, '/api/model-preferences'), []);
    readable = true;
    await press(f, 'organization-model-use');
    const [put] = posts(f, '/api/model-preferences');
    assert.deepEqual(
      [put.body.provider, put.body.models.openai, put.body.organizationChoices],
      ['openai', 'gpt-6-sol', { org_beta: 'own', org_acme: 'organization' }],
    );
  });

  it('Scenario: Given preferences that could be read only later, when the setup is opened, then it opens on what is saved, and the page shows the model that runs even when the save is refused', async () => {
    const saved = {
      ...{ provider: 'bedrock-models', models: { 'bedrock-models': 'us.meta.llama-fixture' } },
      ...{ bedrockRegion: 'eu-west-1', efforts: { 'bedrock-models': 'high' } },
      organizationChoices: { org_acme: 'organization' },
    };
    let readable = false;
    const f = await general({
      route: request => {
        if (request.url === '/api/organization-model') return reply(answer());
        if (request.url !== '/api/model-preferences' || request.method === 'PUT') return undefined;
        return readable
          ? reply({ preferences: saved })
          : reply({ error: 'The file is locked' }, { status: 500 });
      },
    });
    await press(f, 'own-model-change');
    assert.equal(f.node('settings-error').textContent, 'The file is locked');
    assert.equal(f.node('own-model-setup').hidden, true);
    readable = true;
    await press(f, 'own-model-change');
    assert.equal(f.node('own-model-setup').hidden, false);
    assert.equal(f.node('settings-error').textContent, '');
    assert.equal(f.node('bedrock-region').value, 'eu-west-1');
    await useOwnModel(f);
    assert.equal(f.node('settings-error').textContent, 'Enter your Amazon Bedrock API key.');
    assert.deepEqual(posts(f, '/api/model-preferences'), []);
    assert.equal(settings(f).provider, 'organization');
    assert.equal(f.node('stat-provider').textContent, 'Claude Opus 5.6');
    await useOwnModel(f, KEY);
    const [put] = posts(f, '/api/model-preferences');
    assert.deepEqual(
      [put.body.bedrockRegion, put.body.efforts['bedrock-models']],
      ['eu-west-1', 'high'],
    );
  });

  it('Scenario: Given an organization without a model, when a review is started, then nothing runs, Settings opens and the page says what to do', async () => {
    const f = await general({
      ...{ status: answer({ model: null }), sessions: SESSIONS, lastSession: 's1' },
    });
    f.sockets[0].open();
    await press(f, 'start-run');
    assert.equal(
      f.sockets[0].sent.some(message => message.action === 'run_pipeline'),
      false,
    );
    assert.equal(f.toast(), 'Acme has not chosen a model. Set up your own in Settings.');
  });
});

describe('Feature: the own card', () => {
  it('Scenario: Given a saved model whose session key is gone, when General opens, then it needs the key, and typing it is enough: nothing is saved', async () => {
    const f = await general({ preferences: OPENAI });
    assert.equal(text(f, 'own-model-name'), 'GPT-6 Sol');
    assert.equal(text(f, 'own-model-problem-text'), 'Needs your key');
    assert.equal(f.node('own-model-problem').hidden, false);
    assert.equal(f.node('own-model-key-label').textContent, 'OpenAI API key');
    assert.deepEqual(shown(f, ...OWN_CONTROLS), ['own-model-organization', 'own-model-change']);
    f.node('own-model-key-input').value = KEY;
    f.submit('settings-form');
    await f.flush();
    assert.equal(settings(f).openaiApiKey, KEY);
    assert.equal(f.node('own-model-key-input').value, '');
    assert.equal(f.node('own-model-tag').hidden, false);
    assert.deepEqual(posts(f, '/api/model-preferences'), []);
    assert.equal(JSON.stringify([f.requests, [...f.entries]]).includes(KEY), false);
  });

  it('Scenario: Given the setup is open, when choices are made and then cancelled, then nothing was applied, and it says what runs until then', async () => {
    const f = await general();
    await chooseProvider(f, 'openai', 'gpt-6-sol');
    f.node('api-key').value = KEY;
    f.node('api-key').dispatchEvent(new Event('input'));
    assert.equal(f.node('use-own-model').textContent, 'Use GPT-6 Sol');
    assert.equal(
      f.node('model-terms').textContent,
      'Runs with your OpenAI key. Code is sent to OpenAI.',
    );
    assert.equal(text(f, 'until-then'), 'Until then, reviews keep using Claude Opus 5.6.');
    assert.deepEqual({ ...settings(f) }, { provider: 'organization' });
    await press(f, 'cancel-own-model');
    assert.equal(f.node('api-key').value, '');
    assert.equal(f.node('own-model-setup').hidden, true);
    assert.deepEqual({ ...settings(f) }, { provider: 'organization' });
    assert.equal(JSON.stringify(f.requests).includes(KEY), false);
  });

  it('Scenario: Given a typed key, when another service is chosen, then the field is empty and Load models sends the first key nowhere', async () => {
    const f = await general({ organization: null });
    await chooseProvider(f, 'openai');
    f.node('api-key').value = KEY;
    pick(f, 'model-connection', 'gemini');
    assert.equal(f.node('api-key').value, '');
    await press(f, 'discover-models');
    const [load] = posts(f, '/api/models');
    assert.deepEqual(load.body, { provider: 'gemini' });
  });

  it('Scenario: Given models that load after another service was chosen, when the answer arrives, then it is dropped', async () => {
    let finish;
    const f = await general({
      organization: null,
      route: request =>
        request.url === '/api/models'
          ? new Promise(resolve => {
              finish = () => resolve(reply({ models: [{ id: 'late', name: 'Late' }] }));
            })
          : undefined,
    });
    await chooseProvider(f, 'openai', '');
    f.node('discover-models').click();
    pick(f, 'model-connection', 'gemini');
    finish();
    await f.flush();
    const options = f.node('model-select').children.map(option => option.value);
    assert.equal(options.includes('late'), false);
    assert.equal(f.node('discover-models').disabled, false);
  });

  it('Scenario: Given Microsoft Foundry, when nobody said whether it is a Claude model, then nothing is saved and the page asks', async () => {
    const f = await general({ organization: null });
    await chooseProvider(f, 'foundry', 'team-deployment');
    pick(f, 'model-family', 'yes');
    f.node('model-id').value = 'other-deployment';
    for (const radio of f.document.querySelectorAll('input[name=model-family]'))
      radio.checked = false;
    await useOwnModel(f, KEY);
    assert.equal(f.node('settings-error').textContent, 'Say whether it is a Claude model.');
    assert.deepEqual(posts(f, '/api/model-preferences'), []);
  });

  for (const [model, saved, asked, provider] of [
    ['a1b2c3d4e5f6', 'bedrock', true, 'bedrock'],
    ['a1b2c3d4e5f6', 'bedrock-models', true, 'bedrock-models'],
    ['arn:aws:bedrock:us-east-1:1:x/y', 'bedrock', true, 'bedrock'],
    ['us.anthropic.claude-fixture', 'bedrock', false, 'bedrock'],
    ['us.meta.llama-fixture', 'bedrock-models', false, 'bedrock-models'],
  ])
    it(`Scenario: Given ${model} saved for ${saved}, when it is used again from the setup, then it ${asked ? 'asks with the saved answer' : 'does not ask'} and stays with ${provider}`, async () => {
      const preferences = { provider: saved, models: { [saved]: model } };
      const f = await general({ organization: null, preferences });
      await press(f, 'own-model-change');
      assert.equal(f.node('model-family').hidden, !asked);
      await useOwnModel(f, KEY);
      const [put] = posts(f, '/api/model-preferences');
      assert.deepEqual([put.body.provider, put.body.models[provider]], [provider, model]);
    });

  it('Scenario: Given a typed model, when a listed one is chosen, then the typed one leaves the list', async () => {
    const f = await general({ organization: null });
    await chooseProvider(f, 'claude', 'claude-sonnet-5');
    const select = f.node('model-select');
    const typed = () => select.children.some(option => option.value === 'typed');
    assert.equal(typed(), true);
    select.value = '';
    select.dispatchEvent(new Event('change'));
    assert.deepEqual([typed(), select.value, f.node('model-id').value], [false, '', '']);
  });

  it('Scenario: Given a sign-in on this computer and an entered token, when the token is forgotten, then its field stays in view', async () => {
    const f = await general({
      ...{ organization: null, config: { providers: { 'claude-code': 'Claude Code login' } } },
    });
    await chooseProvider(f, 'claude-code');
    await useOwnModel(f, KEY);
    await chooseProvider(f, 'claude-code');
    assert.equal(f.node('model-more').open, false);
    await press(f, 'forget-key');
    assert.equal(f.node('model-more').open, true);
  });

  it('Scenario: Given a model server, when its address is typed, then code is said to stay on this computer only for a loopback address in the desktop app, and a remote one needs HTTPS', async () => {
    for (const [desktop, url, sent] of [
      [{}, 'http://localhost:1234/v1', 'Code stays on this computer.'],
      [{}, 'https://models.example.test/v1', 'Code is sent to models.example.test.'],
      [undefined, 'http://localhost:1234/v1', 'Code is sent to localhost:1234.'],
    ]) {
      const f = await general({ organization: null, desktop });
      await chooseProvider(f, 'lmstudio');
      f.node('model-url').value = url;
      f.node('model-url').dispatchEvent(new Event('input'));
      assert.equal(f.node('model-terms').textContent, `Runs on your model server. ${sent}`);
      f.node('model-url').value = 'http://remote.example.test/v1';
      await useOwnModel(f);
      assert.match(f.node('settings-error').textContent, /Remote servers require HTTPS/);
      assert.deepEqual(posts(f, '/api/model-preferences'), []);
    }
  });

  it('Scenario: Given an entered key, when it is forgotten, then no page gets it any more', async () => {
    const f = await general({ organization: null });
    await chooseProvider(f, 'openai');
    await useOwnModel(f, KEY);
    await chooseProvider(f, 'openai');
    assert.equal(f.node('forget-key').hidden, false);
    await press(f, 'forget-key');
    assert.equal(settings(f).openaiApiKey, undefined);
    assert.equal(f.node('forget-key').hidden, true);
  });
});
