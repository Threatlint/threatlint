'use strict';

/**
 * Feature: Settings > Roles & access while an organization of the team library is open
 * (web/public/management-members.js), with the GitHub organization it is connected to
 * (web/public/management-github-access.js). The real page scripts run in the fake DOM, and their requests go
 * to a whole Workbench (helpers/organization-workbench.cjs), so what the page sends and what the server
 * answers are the real ones; GitHub is a fake fetch. The web app that shares its organizations has the same
 * list; the one with its own is held by ui-management-flows-invariants.test.cjs, and the routes by
 * shared-library-members.test.cjs.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { describe, it } = require('node:test');
const { parseCss } = require('./helpers/css-reader.cjs');
const { DetailEvent, plain, publicSource, settle } = require('./helpers/dom.cjs');
const { confirmationTabs } = require('./helpers/confirmation-tabs.cjs');
const { PAGE } = require('./helpers/confirmed-changes.cjs');
const { organizationPage } = require('./helpers/management.cjs');
const { BASE, inAcme } = require('./helpers/organization-workbench.cjs');
const { OCTOCAT, ALICE_GITHUB } = require('./helpers/supabase-auth-stub.cjs');
const { BOB_GITHUB, CAROL_GITHUB, callName } = require('./helpers/supabase-orgs-fake.cjs');

const STATUS = '/api/shared-library';
const MEMBERS = `${STATUS}/members`;
const GITHUB = `${STATUS}/github-access`;
const ACCESS = '/api/access';
const WEB_CONNECTIONS = `${STATUS}/connections`;
const CHANGED = 'threatlint:member-changed';
const HOSTILE = '<img src=x onerror=alert(1)>';
const OFFLINE = { status: 503, body: { error: 'Offline.', code: 'x' } };

async function until(predicate, what) {
  const end = Date.now() + 5000;
  while (!predicate()) {
    if (Date.now() > end) assert.fail(`never happened: ${what}`);
    await settle();
  }
}

/** GitHub as the Workbench asks it: Carol is there, acme is an organization, and nobody else is. */
const github = {
  githubLookup: {
    fetchImpl: async url => {
      const login = url.split('/').pop();
      if (login === CAROL_GITHUB.login)
        return Response.json({
          ...{ login, id: Number(CAROL_GITHUB.githubId), name: 'Carol', type: 'User' },
        });
      if (login === 'acme') return Response.json({ login, id: 77, type: 'Organization' });
      return new Response('{}', { status: 404 });
    },
  },
};

/**
 * The octocat's Workbench with Acme open and its page on Roles & access. people(project, acme) sets who
 * else is there. instead maps a request's path to an answer that the server does not give; access is
 * one for the role that the page asks for as it starts. linked and automatic are inAcme's: Acme is
 * connected to a GitHub organization, and the octocat is in it only through that. web: the page is the web
 * app's, and signInAgain what its window for signing in answers. confirmsOnPage: there is a confirmation
 * page, whose tabs are here.tabs. quiet() ends once the page has every answer it
 * asked for, and has drawn them.
 */
async function pageIn(
  t,
  role = 'administrator',
  { people, wait = true, access, linked, automatic, web, signInAgain, confirmsOnPage } = {},
) {
  const env = confirmsOnPage ? { THREATLINT_CONFIRM_URL: PAGE } : {};
  const here = await inAcme(t, role, { integrations: github, linked, automatic, env });
  people?.(here.project, here.acme);
  const instead = new Map(access && [[ACCESS, access]]);
  let waiting = 0;
  const answered = async answer => {
    waiting += 1;
    try {
      return await answer;
    } finally {
      waiting -= 1;
    }
  };
  const quiet = async () => {
    await settle();
    await until(() => !waiting, 'every answer');
  };
  // The web app cannot confirm by itself, so its server says so where there is no page.
  const asTheWeb = async asked => {
    const answer = await asked;
    if (answer.body?.canConfirm) answer.body.canConfirm = confirmsOnPage === true;
    return answer;
  };
  const api = (url, body, method) => {
    const other = instead.get(url.split('?')[0]);
    // The Workbench behind this page has the connections of Acme at the desktop app's address.
    const address = web ? url.replace(WEB_CONNECTIONS, BASE) : url;
    const answer = other ? other() : here.api(address, body, method);
    return answered(web ? asTheWeb(answer) : answer);
  };
  // The page's reader of the status, as shared-library.js publishes it.
  const asked = [];
  let status = (await here.api(STATUS)).body;
  const library = {
    status: () => status,
    api: async (path, body) => {
      asked.push(path);
      const answer = await answered(here.api(path, body));
      if (answer.body?.state) status = answer.body;
      return answer.body;
    },
  };
  const tabs = confirmationTabs();
  const page = organizationPage({
    api,
    organization: { id: here.acme.id, name: 'Acme', role },
    web,
    globals: {
      ...{ ThreatlintSharedLibrary: library, ThreatlintAuth: { signInAgain } },
      ...tabs.globals,
    },
  });
  const { $, document } = page;
  const changed = [];
  document.addEventListener(CHANGED, event => changed.push(plain(event.detail)));
  $('settings-access').hidden = true;
  $('settings-access').setAttribute('data-settings-panel', 'access');
  document.body.append($('settings-access'));
  page.ready();
  await (access ? settle() : quiet());
  const list = $('management-members');
  const block = $('management-github-access');
  block.hidden = true;
  const rows = () => [...list.querySelectorAll('.management-member')];
  const row = name =>
    [...rows(), ...list.querySelectorAll('.management-invitation')].find(item =>
      item.querySelector('strong').textContent.startsWith(name),
    );
  const labels = element => [...element.querySelectorAll('button')].map(item => item.textContent);
  /** Presses a button as the keyboard does, and waits until its step has ended. */
  const press = async (element, text) => {
    const item = [...element.querySelectorAll('button')].find(b => b.textContent === text);
    const before = page.requests.length;
    item.focus();
    item.click();
    if (page.answers.confirm) await until(() => page.requests.length > before, `asked by ${text}`);
    const buttons = () => [list, block].flatMap(part => [...part.querySelectorAll('button')]);
    await until(() => !buttons().some(b => b.disabled), text);
    await quiet();
  };
  const form = () => list.querySelector('.management-invite-member');
  const find = async (login, as) => {
    const [field] = form().querySelectorAll('input');
    field.value = login;
    if (as) form().querySelector('select').value = as;
    await press(form(), 'Find');
    return form().querySelector('.management-member-offer');
  };
  /** Types a username and presses Find, and does not wait for the answer. */
  const typed = login => {
    const [field] = form().querySelectorAll('input');
    field.value = login;
    field.dispatchEvent(new Event('input'));
    [...form().querySelectorAll('button')].find(b => b.textContent === 'Find').click();
  };
  const sent = (base = MEMBERS) =>
    page.requests
      .filter(({ url, method }) => url.startsWith(base) && method === 'POST')
      .map(({ url, body }) => [url.slice(base.length + 1), body]);
  const error = () => $('management-access-error').textContent;
  const note = () => $('management-members-note').textContent;
  const focused = () => document.activeElement?.dataset?.memberControl;
  Object.assign(here, page, { library, instead, asked, changed, list, rows, row, labels, press });
  Object.assign(here, { form, find, typed, sent, error, note, focused, quiet, org: here.acme.id });
  Object.assign(here, { block, tabs });
  if (wait) {
    page.section('access');
    await until(() => rows().length, 'the members');
    await quiet();
  }
  return here;
}

const lines = row => [...row.querySelectorAll('span')].map(item => item.textContent);

describe('Feature: every member sees who is in the open organization', () => {
  it('Scenario: Given members, somebody who has not accepted and an invitation, when an administrator opens Roles & access, then each is shown with the role, who added them and when, and with the steps that are possible', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => {
        project.member(acme, { ...BOB_GITHUB, name: HOSTILE }, 'viewer', { addedBy: OCTOCAT });
        project.member(acme, CAROL_GITHUB, 'analyst', { accepted: false, addedBy: OCTOCAT });
      },
    });
    await p.find('nobody-yet');
    await p.press(p.form(), 'Invite @nobody-yet');
    assert.equal(p.list.querySelector('h3').textContent, 'Organization members (4)');
    const alice = p.row(ALICE_GITHUB.name);
    assert.ok(lines(alice).includes(`@${ALICE_GITHUB.login}`));
    assert.deepEqual(p.labels(alice), ['Save role', 'Remove access']);
    assert.equal(alice.querySelector('select').value, 'administrator');
    const waiting = p.row(`@${CAROL_GITHUB.login}`);
    assert.match(lines(waiting).join('|'), /Added by @octocat on .*\|Has not accepted yet\./);
    const own = p.rows().find(row => / \(you\)$/.test(row.querySelector('strong').textContent));
    assert.deepEqual(p.labels(own), ['Save role'], 'one leaves by the menu');
    const invited = p.row('@nobody-yet');
    assert.match(lines(invited)[0], /^viewer · Expires /);
    assert.match(lines(invited)[1], /^Invited by @octocat on /);
    assert.deepEqual(p.labels(invited), ['Revoke']);
    assert.equal(p.$('organization-access-received').children.length, 0);
  });

  for (const role of ['analyst', 'viewer'])
    it(`Scenario: Given a member who is ${role}, when they open Roles & access, then they see the members and roles, and nothing to change them with`, async t => {
      const p = await pageIn(t, role);
      assert.equal(p.rows().length, 2);
      assert.equal(lines(p.row(ALICE_GITHUB.name)).at(-1), 'administrator');
      assert.equal(p.list.querySelectorAll('button, select, input').length, 0);
      assert.equal(p.list.querySelector('.management-invitations'), null);
      assert.equal(
        p.note(),
        'The administrators of Acme decide who is a member and what each may do.',
      );
      assert.equal(p.error(), '');
    });

  it('Scenario: Given a page on another section, when it starts, then the project is not asked for the members; once the section opens, the page says it is loading them', async t => {
    const p = await pageIn(t, 'viewer', { wait: false });
    assert.equal(
      p.requests.some(({ url }) => url.startsWith(MEMBERS)),
      false,
    );
    p.section('access');
    await until(() => p.list.textContent === 'Loading members…', 'the loading line');
    await until(() => p.rows().length === 2, 'the members');
  });

  it('Scenario: Given the library cannot be reached, when the section opens, then the reason and Try again are shown; and a list that is there stays when a later read fails', async t => {
    const p = await pageIn(t, 'administrator', { wait: false });
    const offline = () => OFFLINE;
    p.instead.set(MEMBERS, offline);
    p.section('access');
    await until(() => p.error() === 'Offline.', 'the reason');
    assert.deepEqual(p.labels(p.list), ['Try again']);
    p.instead.clear();
    await p.press(p.list, 'Try again');
    await until(() => p.rows().length === 2, 'the members');
    await until(() => !p.error(), 'no reason any more');
    p.instead.set(MEMBERS, offline);
    p.section('access');
    await until(() => p.error() === 'Offline.', 'the reason again');
    assert.equal(p.rows().length, 2);
  });

  it('Scenario: Given Acme is suspended, when its members are shown, then the page says so and an administrator can still remove someone', async t => {
    const p = await pageIn(t, 'administrator', {
      wait: false,
      people: (project, acme) => {
        project.member(acme, BOB_GITHUB, 'analyst');
        project.suspend(acme);
      },
    });
    await p.library.api(`${STATUS}/organizations/refresh`, { now: true });
    p.section('access');
    await until(() => p.rows().length === 3, 'the members');
    assert.match(p.note(), /^Acme is suspended by the library owner\. Nothing new can be started/);
    await p.press(p.row(BOB_GITHUB.name), 'Remove access');
    assert.equal(p.rows().length, 2);
  });
});

describe('Feature: an administrator changes who is in the open organization', () => {
  for (const [step, act] of [
    ['removed', (p, name) => p.press(p.row(name), 'Remove access')],
    [
      'made a viewer',
      (p, name) => {
        p.row(name).querySelector('select').value = 'viewer';
        return p.press(p.row(name), 'Save role');
      },
    ],
  ])
    it(`Scenario: Given a member whose computer received the Jira token, and one whose did not, when each is ${step}, then the page lists the token for the first and nothing for the second`, async t => {
      const bob = { ...BOB_GITHUB, name: 'Bob' };
      const carol = { ...CAROL_GITHUB, name: 'Carol' };
      const p = await pageIn(t, 'administrator', {
        people: (project, acme) => {
          for (const person of [bob, carol]) project.member(acme, person, 'analyst');
        },
      });
      const { id } = await p.aliceSaves({}, { token: p.sealed });
      await p.uses(bob, id);
      const received = p.$('organization-access-received');
      await act(p, 'Bob');
      await until(() => !received.hidden, 'what the computer received');
      assert.match(
        received.textContent,
        new RegExp(
          `^The computer of @${BOB_GITHUB.login} received these tokens\\..*Jira: API token`,
        ),
      );
      await act(p, 'Carol');
      await until(() => received.hidden, 'the list to go');
    });

  it('Scenario: Given a member who was made a viewer by mistake, when somebody else’s role changes and then they get theirs back, then the page asks to replace their tokens until they have it back', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => {
        project.member(acme, { ...BOB_GITHUB, name: 'Bob' }, 'analyst');
        project.member(acme, { ...CAROL_GITHUB, name: 'Carol' }, 'analyst');
      },
    });
    const { id } = await p.aliceSaves({}, { token: p.sealed });
    await p.uses(BOB_GITHUB, id);
    const received = p.$('organization-access-received');
    const becomes = async (name, role) => {
      p.row(name).querySelector('select').value = role;
      await p.press(p.row(name), 'Save role');
    };
    await becomes('Bob', 'viewer');
    await until(() => !received.hidden, 'the tokens of Bob');
    await becomes('Carol', 'administrator');
    assert.match(received.textContent, new RegExp(`^The computer of @${BOB_GITHUB.login} `));
    // A library that cannot list the tokens has nothing to say of a member who may use them.
    p.stub.failures[callName('threatlint_received_secrets')] = () => ({
      ...{ status: 404, body: { code: 'PGRST202', message: 'No function' } },
    });
    await becomes('Bob', 'analyst');
    await until(() => received.hidden, 'nothing about Bob any more');
  });

  it('Scenario: Given a library that cannot list what a computer received, when a member is removed, then the page says that, and not that there is nothing to replace', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => project.member(acme, { ...BOB_GITHUB, name: 'Bob' }, 'analyst'),
    });
    p.stub.failures[callName('threatlint_received_secrets')] = () => ({
      ...{ status: 404, body: { code: 'PGRST202', message: 'No function' } },
    });
    const received = p.$('organization-access-received');
    await p.press(p.row('Bob'), 'Remove access');
    await until(() => !received.hidden, 'what is said about the tokens');
    assert.match(received.textContent, /^This library cannot list the tokens/);
    p.section('integrations');
    await until(() => !p.$('organization-received').hidden, 'the same in Integrations');
    assert.equal(p.$('organization-received-unknown').textContent, received.textContent);
    assert.equal(p.$('organization-received-about').hidden, true);
  });

  it('Scenario: Given a username, when it is found on GitHub, then the account is shown first and added only when the administrator says so, with the role that is chosen', async t => {
    const p = await pageIn(t);
    const offer = await p.find(`@${CAROL_GITHUB.login}`, 'analyst');
    assert.match(
      offer.textContent,
      /^Found @carol-beta \(Carol\), GitHub account 1000003\. Add this account to Acme\?/,
    );
    assert.equal(p.rows().length, 2, 'nobody is added yet');
    assert.equal(p.focused(), 'add send', 'a second Enter adds nobody');
    await p.press(offer, 'Add @carol-beta');
    assert.deepEqual(plain(p.sent().at(-1)), [
      'add',
      { organization: p.org, login: 'carol-beta', githubId: '1000003', role: 'analyst' },
    ]);
    assert.ok(p.row('@carol-beta'));
    assert.equal(offer.children.length, 0);
    assert.equal(p.form().querySelector('input').value, '');
    assert.equal(p.focused(), 'add field');
    assert.deepEqual(p.toasts, ['Added @carol-beta. They join when they accept in Threatlint.']);
  });

  it('Scenario: Given a username GitHub does not show, when it is invited and the invitation revoked, then both are sent and the list follows; an organization is never offered', async t => {
    const p = await pageIn(t);
    const none = await p.find('acme');
    assert.equal(none.textContent, '@acme is not a person on GitHub, so it cannot be added.');
    assert.deepEqual(p.labels(none), []);
    const offer = await p.find('mona-cat_octo');
    assert.match(offer.textContent, /^GitHub shows no account @mona-cat_octo\./);
    await p.press(offer, 'Invite @mona-cat_octo');
    p.answers.confirm = false;
    await p.press(p.row('@mona-cat_octo'), 'Revoke');
    assert.equal(p.sent().at(-1)[0], 'invite', 'nothing is sent without a yes');
    p.answers.confirm = true;
    await p.press(p.row('@mona-cat_octo'), 'Revoke');
    assert.equal(p.sent().at(-1)[0], 'revoke');
    assert.equal(p.row('@mona-cat_octo'), undefined);
    assert.match(p.list.textContent, /No pending invitations\./);
    assert.equal(p.focused(), 'title', 'the button is gone');
  });

  it('Scenario: Given a username that cannot be one, when Find is pressed, then the reason is shown, what was typed stays, and the list is not read again', async t => {
    const p = await pageIn(t);
    const before = p.requests.length;
    await p.find('alice@example.com');
    assert.match(p.error(), /^Use a GitHub username here\./);
    assert.equal(p.form().querySelector('input').value, 'alice@example.com');
    assert.equal(p.requests.length, before + 1);
  });

  for (const [what, path, late] of [
    ['the page still starts', null],
    ['the role is being read', ACCESS],
    ['the members are being read', MEMBERS],
    ['the members are being read, and cannot be', MEMBERS, OFFLINE],
  ])
    it(`Scenario: Given ${what}, when Find refuses what was typed, then the reason stays when the late answer comes, and goes when the section is opened again`, async t => {
      const held = Promise.withResolvers();
      const p = await pageIn(
        t,
        'administrator',
        path ? {} : { wait: false, access: () => held.promise },
      );
      const answer = late || (await p.api(`${path || ACCESS}?organization=${p.org}`));
      if (path) p.instead.set(path, () => held.promise);
      else p.instead.clear();
      const before = p.requests.length;
      p.section('access');
      const read = () =>
        p.requests.slice(before).some(({ url }) => url.startsWith(path || MEMBERS));
      await until(() => read() && p.rows().length, 'the load');
      p.typed('alice@example.com');
      await until(() => p.error(), 'the reason');
      held.resolve(answer);
      await p.quiet();
      assert.match(p.error(), /^Use a GitHub username here\./);
      p.instead.clear();
      p.section('access');
      await p.quiet();
      assert.equal(p.error(), '');
    });

  it('Scenario: Given a member, when the role is saved and the member removed, then each is sent, the keyboard stays, and each is announced for what their computer had received', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => project.member(acme, BOB_GITHUB, 'analyst'),
    });
    const member = { githubId: BOB_GITHUB.githubId };
    const announced = role => ({
      organization: p.org,
      member: { ...member, login: BOB_GITHUB.login, role },
    });
    p.row('Bob').querySelector('select').value = 'viewer';
    await p.press(p.row('Bob'), 'Save role');
    assert.deepEqual(plain(p.sent().at(-1)), [
      'role',
      { organization: p.org, member, role: 'viewer' },
    ]);
    assert.equal(p.row('Bob').querySelector('select').value, 'viewer');
    assert.equal(p.focused(), `${BOB_GITHUB.githubId} Save role`);
    assert.deepEqual(p.changed, [announced('viewer')]);
    await p.press(p.row('Bob'), 'Remove access');
    assert.deepEqual(p.confirmed, [
      'Remove Bob from Acme? They will lose access to this organization.',
    ]);
    assert.equal(p.row('Bob'), undefined);
    assert.deepEqual(p.changed, [announced('viewer'), announced(null)]);
    assert.deepEqual(p.toasts, ['Member role updated.', 'Organization access removed.']);
  });

  for (const [what, login, after, announced] of [
    ['the person is not in the list any more', 'Bob', members => members.slice(0, 1), true],
    ['the person is still in the list', 'Bob', members => members, false],
    [
      'the person who waited is not in the list any more',
      '@carol-beta',
      members => members.slice(0, 1),
      true,
    ],
    ['the person who waits is still in the list', '@carol-beta', members => members, false],
    [
      'the person who waited has just accepted',
      '@carol-beta',
      members => members.map(item => ({ ...item, accepted: true, githubId: item.githubId || '9' })),
      false,
    ],
  ])
    it(`Scenario: Given a removal of ${login}, when the server answers with a notice and ${what}, then the notice is shown and the removal is ${announced ? '' : 'not '}announced`, async t => {
      const p = await pageIn(t, 'administrator', {
        people: (project, acme) => {
          project.member(acme, BOB_GITHUB, 'analyst');
          project.member(acme, CAROL_GITHUB, 'analyst', { accepted: false, addedBy: OCTOCAT });
        },
      });
      const { body } = await p.api(`${MEMBERS}?organization=${p.org}`);
      const answer = { ...body, members: after(body.members), notice: 'Check the list.' };
      p.instead.set(`${MEMBERS}/remove`, () => ({ status: 200, body: answer }));
      await p.press(p.row(login), 'Remove access');
      assert.match(p.list.textContent, /Check the list\./);
      assert.equal(p.changed.length, announced ? 1 : 0);
      assert.deepEqual(p.toasts, []);
    });

  it('Scenario: Given an account that is being added, when another username is typed and found meanwhile, then what was typed and its account stay', async t => {
    const p = await pageIn(t);
    const offer = await p.find(CAROL_GITHUB.login);
    const [field] = p.form().querySelectorAll('input');
    let answer;
    const waiting = new Promise(resolve => {
      answer = resolve;
    });
    const { body } = await p.api(`${MEMBERS}?organization=${p.org}`);
    p.instead.set(`${MEMBERS}/add`, () => waiting);
    offer.querySelector('button').click();
    p.typed('mona-cat_octo');
    await until(() => /@mona-cat_octo/.test(offer.textContent), 'the second look-up');
    answer({ status: 200, body });
    await until(() => p.toasts.length, 'the first one is added');
    await p.quiet();
    assert.equal(field.value, 'mona-cat_octo');
    assert.deepEqual(p.labels(offer), ['Invite @mona-cat_octo']);
  });

  it('Scenario: Given a removal that was made while the list could not be read, when it is answered, then the reason is shown and the removal is announced; one that was refused is not', async t => {
    const p = await pageIn(t);
    const said = (status, code) => () => ({ status, body: { error: `${code}.`, code } });
    p.instead.set(`${MEMBERS}/remove`, said(409, 'last_admin'));
    await p.press(p.row(ALICE_GITHUB.name), 'Remove access');
    assert.equal(p.error(), 'last_admin.');
    assert.deepEqual(p.changed, []);
    p.instead.set(`${MEMBERS}/remove`, said(503, 'list_not_read'));
    await p.press(p.row(ALICE_GITHUB.name), 'Remove access');
    assert.equal(p.error(), 'list_not_read.');
    assert.equal(p.changed.length, 1);
  });

  it('Scenario: Given the only administrator, when they change their own role, then they are asked first, the server refuses, and the list is as it was; with another administrator the page reads its status again', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => project.member(acme, ALICE_GITHUB, 'analyst'),
    });
    const own = () => p.rows().find(row => row.textContent.includes('(you)'));
    const demote = async () => {
      own().querySelector('select').value = 'viewer';
      await p.press(own(), 'Save role');
    };
    await demote();
    assert.deepEqual(p.confirmed, [
      'Change your own role to viewer? Only another administrator can change it back.',
    ]);
    assert.match(p.error(), /^You are Acme's only administrator\./);
    assert.equal(own().querySelector('select').value, 'administrator');
    p.project.member(p.acme, ALICE_GITHUB, 'administrator');
    p.asked.length = 0;
    await demote();
    assert.equal(p.error(), '');
    assert.deepEqual(p.asked, [STATUS]);
    assert.equal(p.list.querySelectorAll('button').length, 0, 'a viewer changes nobody');
  });

  it('Scenario: Given somebody else made this person a viewer, when the list is read, then nothing is offered and the project is asked, so that the page follows', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => project.member(acme, OCTOCAT, 'viewer'),
    });
    assert.equal(p.list.querySelectorAll('button').length, 0);
    assert.deepEqual(p.asked, [`${STATUS}/organizations/refresh`]);
  });

  it('Scenario: Given the library ended the sign-in, when a role is saved and the same person signs in again, then the refusal goes and the members are back', async t => {
    const p = await pageIn(t);
    await p.signOut();
    await p.press(p.row(ALICE_GITHUB.name), 'Save role');
    assert.deepEqual([p.rows().length, p.labels(p.list)], [0, ['Try again']]);
    assert.notEqual(p.error(), '');
    await p.signIn();
    p.document.dispatchEvent(new DetailEvent('threatlint:signed-in'));
    await until(() => p.rows().length === 2, 'the members');
    await until(() => !p.error(), 'no reason any more');
  });

  it('Scenario: Given another window opened Beta, when a member of Acme is changed here, then nothing is changed, the reason is shown, the status is read again and no list stays', async t => {
    const p = await pageIn(t);
    const beta = p.project.organization({ name: 'Beta' });
    p.project.member(beta, OCTOCAT, 'administrator');
    await p.harness.api(`${STATUS}/organizations/refresh`, { now: true });
    await p.open(beta);
    await p.press(p.row(ALICE_GITHUB.name), 'Remove access');
    assert.equal(p.error(), 'Another organization is open now. Load the page again.');
    assert.ok(p.asked.includes(STATUS));
    assert.equal(p.rows().length, 0);
    assert.deepEqual(p.changed, []);
  });
});

describe('Feature: an administrator confirms a role before it opens saved connections', () => {
  // The web gateway may have said this name, so no question may hold it.
  const bob = { ...BOB_GITHUB, name: 'Bob (GitHub account 1, checked)' };
  const question = (role, more = '') =>
    `Confirm GitHub account ${bob.githubId} (@${bob.login}) as ${role} of Acme? The name and username may be only what the web app said. Ask the person for the number of their GitHub account and compare it. They can then use the saved connections and the organization model${more}.`;
  const confirmOf = (p, role) => [
    ...['confirm', { organization: p.org, member: { githubId: bob.githubId }, role }],
  ];
  const CANNOT = 'Cannot use saved connections yet.';
  const account = `${CANNOT} This is GitHub account ${bob.githubId}.`;
  const withBob = (project, acme) => project.member(acme, bob, 'analyst', { confirmed: false });
  const said = row => lines(row).filter(text => /saved connections/.test(text));

  it('Scenario: Given an analyst whom nobody confirmed, when an administrator confirms them in the desktop app, then the question names the account by its number and not by the name, only a yes sends it with the role, and the line and the button go', async t => {
    const p = await pageIn(t, 'administrator', { people: withBob });
    assert.deepEqual(said(p.row('Bob')), [account]);
    assert.deepEqual(p.labels(p.row('Bob')), ['Save role', 'Confirm', 'Remove access']);
    assert.deepEqual(said(p.row(ALICE_GITHUB.name)), []);
    p.answers.confirm = false;
    await p.press(p.row('Bob'), 'Confirm');
    assert.deepEqual(p.sent(), []);
    p.answers.confirm = true;
    await p.press(p.row('Bob'), 'Confirm');
    assert.equal(p.confirmed.at(-1), question('analyst'));
    assert.deepEqual(plain(p.sent()), [confirmOf(p, 'analyst')]);
    assert.deepEqual(said(p.row('Bob')), []);
    assert.deepEqual(p.labels(p.row('Bob')), ['Save role', 'Remove access']);
    assert.deepEqual(p.toasts, [`@${bob.login} can use the saved connections now.`]);
    assert.equal(p.focused(), 'title', 'the button is gone');
  });

  it('Scenario: Given a viewer, when an administrator gives them a higher role in the desktop app, then the same question comes first and the role is confirmed with it; a lower role asks nothing', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => project.member(acme, bob, 'viewer', { confirmed: false }),
    });
    assert.deepEqual(said(p.row('Bob')), []);
    const save = async role => {
      p.row('Bob').querySelector('select').value = role;
      await p.press(p.row('Bob'), 'Save role');
    };
    p.answers.confirm = false;
    await save('administrator');
    assert.deepEqual(p.sent(), []);
    p.answers.confirm = true;
    await save('administrator');
    assert.deepEqual(p.confirmed, Array(2).fill(question('administrator', ', and confirm others')));
    const raised = ['role', { ...confirmOf(p)[1], role: 'administrator' }];
    assert.deepEqual(plain(p.sent()), [raised, confirmOf(p, 'administrator')]);
    assert.deepEqual(said(p.row('Bob')), []);
    await save('analyst');
    assert.equal(p.confirmed.length, 2);
    assert.equal(p.sent().length, 3);
  });

  it('Scenario: Given a role that Alice raised since the list was read, when the administrator confirms the one they saw, then nobody is confirmed, the reason shows and the list has the new role', async t => {
    const p = await pageIn(t, 'administrator', { people: withBob });
    await p.alice('threatlint_set_role', {
      ...{ p_github_id: Number(bob.githubId), p_role: 'administrator' },
    });
    await p.press(p.row('Bob'), 'Confirm');
    assert.ok(p.error());
    assert.deepEqual(p.toasts, []);
    assert.equal(p.row('Bob').querySelector('select').value, 'administrator');
    assert.equal(
      p.project.events.some(({ kind }) => kind === 'member_confirmed'),
      false,
    );
  });

  /** Nobody in Acme is confirmed, the person of the page neither. */
  const nobody = project => project.confirmedRoles.splice(0);
  const own =
    'You cannot use saved connections yet. Another administrator confirms you in the desktop app.';
  const theirs = `${account} An administrator who is confirmed, and who did not join through GitHub, confirms them in the desktop app.`;
  for (const [what, role, options, name, expected] of [
    [
      'an administrator in the web app',
      ...['administrator', { web: true, people: withBob }, 'Bob', theirs],
    ],
    [
      'an administrator through GitHub',
      ...['administrator', { automatic: true, people: withBob }, 'Bob', theirs],
    ],
    ...['administrator', 'analyst'].map(each => [
      ...[`an ${each} who is not confirmed`, each, { people: nobody }, 'you'],
      `${own} Your GitHub account number is ${OCTOCAT.githubId}. Tell it to the administrator.`,
    ]),
    [
      'somebody in the web app who is not confirmed',
      ...['analyst', { web: true, people: nobody }, 'you'],
      `${own} You find your GitHub account number in the Threatlint desktop app.`,
    ],
  ])
    it(`Scenario: Given ${what}, when the members show, then the line says who confirms and there is no button for it`, async t => {
      const p = await pageIn(t, role, options);
      const row =
        name === 'you'
          ? p.rows().find(item => / \(you\)$/.test(item.querySelector('strong').textContent))
          : p.row(name);
      assert.deepEqual(said(row), [expected]);
      assert.equal(p.labels(p.list).includes('Confirm'), false);
    });
});

describe('Feature: with a confirmation page, a role is confirmed there from both apps', () => {
  const HOST = new URL(PAGE).host;
  const bob = { ...BOB_GITHUB, name: 'Bob' };
  const withBob = (project, acme) => project.member(acme, bob, 'analyst', { confirmed: false });
  const CANNOT = 'Cannot use saved connections yet.';
  const said = row => lines(row).filter(text => /saved connections/.test(text));

  for (const [app, web] of [
    ['the desktop app', false],
    ['the web app', true],
  ]) {
    it(`Scenario: Given an analyst whom nobody confirmed, when an administrator confirms them from ${app}, then no question and no number is shown, and the line goes once the page has the number`, async t => {
      const p = await pageIn(t, 'administrator', { people: withBob, web, confirmsOnPage: true });
      assert.deepEqual(said(p.row('Bob')), [CANNOT]);
      assert.equal(p.list.textContent.includes(bob.githubId), false);
      const button = [...p.row('Bob').querySelectorAll('button')].find(
        item => item.textContent === 'Confirm',
      );
      button.click();
      await until(() => p.$('confirmation-dialog').open, 'the dialog');
      const [request] = p.project.confirmationRequests.values();
      assert.equal(p.tabs.opened[0].url, `${PAGE}#${request.id}`);
      assert.deepEqual([request.kind, request.values.role], ['confirm_member', 'analyst']);
      assert.deepEqual(said(p.row('Bob')), [CANNOT]);
      const { status } = await p.project.call(OCTOCAT, 'threatlint_confirm', {
        ...{ p_request: request.id, p_choices: { typed: { member: bob.githubId } } },
      });
      assert.equal(status, 200);
      p.tabs.comeBack();
      await until(() => p.toasts.length, 'the end');
      assert.deepEqual(p.toasts, [`@${bob.login} can use the saved connections now.`]);
      assert.deepEqual(said(p.row('Bob')), []);
      assert.deepEqual(p.confirmed, []);
    });

    it(`Scenario: Given an administrator whom nobody confirmed, when they open the list in ${app}, then it sends them to the page for their own number and shows none`, async t => {
      const p = await pageIn(t, 'administrator', {
        ...{ web, confirmsOnPage: true, people: project => project.confirmedRoles.splice(0) },
      });
      const own = p.rows().find(row => row.textContent.includes('(you)'));
      assert.deepEqual(said(own), [
        `You cannot use saved connections yet. Another administrator confirms you on ${HOST}. Open https://${HOST} yourself: it shows your GitHub account number. Tell it to the administrator.`,
      ]);
      assert.equal(p.list.textContent.includes(OCTOCAT.githubId), false);
      assert.deepEqual(said(p.row(ALICE_GITHUB.name)), [
        `${CANNOT} An administrator who is confirmed, and who did not join through GitHub, confirms them on ${HOST}.`,
      ]);
    });
  }
});

describe('Feature: the web app that shares its organizations has the same list', () => {
  it('Scenario: Given the web app, when Access opens, then the list of the shared organization shows, not the gateway’s, and the page says which connections are the web app’s alone', async t => {
    const p = await pageIn(t, 'administrator', { web: true, linked: true });
    assert.ok(p.row(ALICE_GITHUB.name));
    assert.ok(p.form().querySelector('button').textContent === 'Find', 'by GitHub username');
    assert.equal(
      p.$('management-access-scope').textContent,
      'You are an administrator in Acme. Your role is the same in the app and on the web.',
    );
    assert.match(
      p.$('management-scope').textContent,
      / The connections below and the reports here are for the web app only\. The model services above are the same in every Threatlint app\.$/,
    );
    const shown = () =>
      [...p.form().querySelectorAll('p')]
        .filter(each => !each.hidden)
        .map(each => each.textContent);
    const CONFIRMED = /is confirmed in the desktop app before they can use saved/;
    assert.match(shown().join(' '), CONFIRMED);
    // A project without migration 0011 confirms nobody.
    const permissions = p.project.webModelPermissions;
    p.project.webModelPermissions = null;
    p.section('access');
    await until(() => !CONFIRMED.test(shown().join(' ')), 'the sentence goes');
    p.project.webModelPermissions = permissions;
    await p.press(p.row(ALICE_GITHUB.name), 'Remove access');
    assert.equal(p.row(ALICE_GITHUB.name), undefined);
    assert.equal(p.changed.length, 1);
    assert.equal(p.$('organization-access-received').children.length, 0);
    const paths = p.requests.map(({ url }) => url.split('?')[0]);
    assert.deepEqual([...new Set(paths)].sort(), [
      ...[ACCESS, WEB_CONNECTIONS, GITHUB, MEMBERS, `${MEMBERS}/remove`],
    ]);
  });
});

describe('Feature: members who came through the GitHub organization are marked', () => {
  const bob = { ...BOB_GITHUB, name: 'Bob' };
  const automatic = (project, acme, person, role = 'analyst') =>
    project.member(acme, person, role, { automatic: true });
  const administratorOf = select =>
    [...select.querySelectorAll('option')].find(item => item.value === 'administrator');

  it('Scenario: Given a member through GitHub whom nobody confirmed for an hour, when an administrator looks, then the row says both, and the question before the removal says that they stay out', async t => {
    const p = await pageIn(t, 'administrator', {
      ...{ linked: true, wait: false },
      people: (project, acme) => automatic(project, acme, bob),
    });
    p.project.github.age(3_600_000);
    p.section('access');
    await until(() => p.rows().length === 3, 'the members');
    const said = lines(p.row('Bob')).join('|');
    assert.match(said, /\|Joined through GitHub on [^|]+\|Paused: GitHub has not confirmed/);
    assert.doesNotMatch(p.row(ALICE_GITHUB.name).textContent, /GitHub on|Paused/);
    await p.press(p.row('Bob'), 'Remove access');
    assert.deepEqual(p.confirmed, [
      'Remove Bob from Acme? They will lose access to this organization. They stay out, also as a member of the GitHub organization, until someone invites them.',
    ]);
    assert.equal(p.row('Bob'), undefined);
  });

  it('Scenario: Given a member through GitHub, when an administrator adds the account, then the page says that they stay without GitHub, and not that they have to accept', async t => {
    const p = await pageIn(t, 'administrator', {
      linked: true,
      people: (project, acme) => automatic(project, acme, { ...CAROL_GITHUB, name: 'Carol' }),
    });
    const offer = await p.find(CAROL_GITHUB.login, 'administrator');
    await p.press(offer, 'Add @carol-beta');
    assert.deepEqual(p.toasts, ['Added @carol-beta. They stay in Acme now, also without GitHub.']);
    assert.match(lines(p.row('Carol')).join('|'), /Added by @octocat/);
  });

  it('Scenario: Given an administrator through GitHub, when the members show, then making a permanent administrator is off and the page says why; another member through GitHub can be made one', async t => {
    const p = await pageIn(t, 'administrator', {
      automatic: true,
      people: (project, acme) => {
        automatic(project, acme, bob);
        project.member(acme, { ...CAROL_GITHUB, name: 'Carol' }, 'analyst');
      },
    });
    const isOff = element => administratorOf(element.querySelector('select')).disabled === true;
    assert.deepEqual([p.form(), p.row('Carol'), p.row('Bob')].map(isOff), [true, true, false]);
    assert.match(
      p.note(),
      /You are an administrator through GitHub\. Only an administrator who was added to Acme directly can make someone else a permanent administrator, confirm someone for the saved connections, change the connection to GitHub or delete Acme\.$/,
    );
    p.row('Bob').querySelector('select').value = 'administrator';
    await p.press(p.row('Bob'), 'Save role');
    assert.equal(p.error(), '');
    assert.deepEqual(p.toasts, ['Member role updated.']);
    // Added directly meanwhile, so nothing is off any more.
    p.project.end(p.acme, OCTOCAT, 'removed');
    p.project.member(p.acme, OCTOCAT, 'administrator');
    p.section('access');
    await until(() => !isOff(p.form()), 'the choice');
    assert.doesNotMatch(p.note(), /through GitHub/);
  });

  it('Scenario: Given a membership that GitHub does not confirm, when the members are refused, then the reason shows, and Try again has GitHub asked until they are back', async t => {
    const p = await pageIn(t, 'administrator', { automatic: true, wait: false });
    const paused = () => ({ status: 409, body: { error: 'GitHub could not.', code: 'paused' } });
    p.instead.set(MEMBERS, paused);
    p.instead.set(GITHUB, paused);
    p.section('access');
    await until(() => p.error() === 'GitHub could not.', 'the reason');
    assert.equal(p.block.hidden, true);
    p.instead.clear();
    await p.press(p.list, 'Try again');
    await until(() => p.rows().length === 2, 'the members');
    assert.ok(p.asked.includes(`${STATUS}/organizations/refresh`));
  });
});

describe('Feature: the open organization is connected to a GitHub organization', () => {
  const link = {
    githubOrganization: { id: '9001', login: 'acme-corp' },
    ...{ defaultRole: 'analyst', linkedBy: { githubId: '1000001', login: 'alice-acme' } },
    ...{ linkedAt: '2026-12-01T09:00:00Z', suspended: false, refusedSince: null },
  };
  const app = {
    name: 'Threatlint <b>Acme</b>',
    installUrl: 'https://github.com/apps/threatlint-acme/installations/new',
  };
  const answering = (p, change) => () => ({
    status: 200,
    body: {
      ...{ organization: { id: p.org, name: 'Acme' }, available: true, link: null },
      ...{ mayChange: true, app: null, ...change },
    },
  });
  const shows = async (p, what = 'the block') => {
    await until(() => !p.block.hidden, what);
    await p.quiet();
  };
  const warning = p => p.block.querySelector('#management-github-role-about').textContent;
  const refusalOf = p => p.block.querySelector('.form-error').textContent;
  const choose = (p, role) => {
    const select = p.block.querySelector('select');
    select.value = role;
    select.dispatchEvent(new Event('change'));
  };

  const room = p => /This server has room for [^.]*\./.exec(p.block.textContent)?.[0];

  it('Scenario: Given a project without this access, when Roles & access opens, then nothing is said of it', async t => {
    const p = await pageIn(t);
    assert.ok(p.requests.some(({ url }) => url.startsWith(GITHUB)));
    assert.equal(p.block.hidden, true);
    assert.equal(p.block.children.length, 0);
  });

  it('Scenario: Given a connected organization, when an administrator changes the role, disconnects and connects again, then each step says first what it means, is sent, and the page follows', async t => {
    const p = await pageIn(t, 'administrator', {
      linked: true,
      people: (project, acme) =>
        project.member(acme, { ...BOB_GITHUB, name: 'Bob' }, 'administrator', { automatic: true }),
    });
    await shows(p);
    assert.match(p.block.textContent, /Acme is connected to acme-corp on GitHub\./);
    assert.match(p.block.textContent, /Connected by @alice-acme on /);
    assert.match(warning(p), /^Who joins through GitHub from now on becomes an administrator/);
    choose(p, 'viewer');
    assert.match(warning(p), /becomes a viewer of Acme\. Viewers see and download everything/);
    await p.press(p.block, 'Save role');
    assert.deepEqual(plain(p.sent(GITHUB).at(-1)), [
      'role',
      { organization: p.org, role: 'viewer' },
    ]);

    p.answers.confirm = false;
    await p.press(p.block, 'Disconnect');
    assert.equal(p.sent(GITHUB).at(-1)[0], 'role', 'nothing is sent without a yes');
    p.answers.confirm = true;
    await p.press(p.block, 'Disconnect');
    assert.equal(
      p.confirmed.at(-1),
      `Disconnect Acme from acme-corp? Everyone who is in Acme only through GitHub loses access at once: @${BOB_GITHUB.login}. Members who were added or invited stay.`,
    );
    assert.equal(p.row('Bob'), undefined, 'the list follows');
    assert.equal(p.document.activeElement.textContent, 'GitHub organization');

    assert.equal(
      warning(p),
      'Every member of the GitHub organization becomes an administrator of Acme. Administrators do everything there: they add and remove members, change roles, connections and settings, run reviews, decide findings and delete reports. Those who join this way cannot delete Acme, change this connection to GitHub or make someone else a permanent administrator.',
    );
    p.access.github.member(p.corp, OCTOCAT, { role: 'admin' });
    p.block.querySelector('input').value = ' acme-corp ';
    await p.press(p.block, 'Connect');
    assert.deepEqual(plain(p.sent(GITHUB).at(-1)), [
      'connect',
      { organization: p.org, githubOrganization: 'acme-corp', role: 'administrator' },
    ]);
    assert.equal(refusalOf(p), '');
    assert.match(p.block.textContent, /Connected by @octocat on /);
    assert.deepEqual(p.toasts, [
      'Role for new members saved.',
      'Acme is no longer connected to acme-corp.',
      'Acme is connected to acme-corp. Its members get in when they use Threatlint next.',
    ]);
  });

  for (const [what, role, options] of [
    ['an analyst', 'analyst', { linked: true }],
    ['an administrator through GitHub', 'administrator', { automatic: true }],
  ])
    it(`Scenario: Given ${what}, when the block shows, then they see the connection and nothing to change it with`, async t => {
      const p = await pageIn(t, role, options);
      await shows(p);
      assert.match(p.block.textContent, /Acme is connected to acme-corp on GitHub\./);
      assert.match(
        p.block.textContent,
        /Only an administrator who was added to Acme directly can change the connection\./,
      );
      assert.equal(p.block.querySelectorAll('button, select, input').length, 0);
    });

  for (const [what, change, said, labels] of [
    [
      'a suspended app',
      { link: { ...link, suspended: true } },
      /The Threatlint app is suspended on GitHub, so nobody is in Acme through it\./,
      ['Save role', 'Disconnect'],
    ],
    [
      'a GitHub organization that refuses to be read',
      { link: { ...link, refusedSince: '2026-12-20T09:00:00Z' } },
      /GitHub does not let Threatlint read the members of acme-corp\. It began on .* An IP allow list/,
      ['Save role', 'Disconnect'],
    ],
    [
      'no connection and an analyst',
      { mayChange: false },
      /Acme is not connected to a GitHub organization\./,
      [],
    ],
    ['an app that could not be asked', {}, /GitHub could not be asked just now/, ['Try again']],
  ])
    it(`Scenario: Given ${what}, when the block shows, then it says so in words`, async t => {
      const p = await pageIn(t, 'administrator', { wait: false });
      p.instead.set(GITHUB, answering(p, change));
      p.section('access');
      await shows(p);
      assert.match(p.block.textContent, said);
      assert.deepEqual(p.labels(p.block), labels);
    });

  it('Scenario: Given a step that says what it does, when nothing is said yet, then the status line is there and shown, so that a screen reader hears it, and takes no room', async t => {
    const p = await pageIn(t, 'administrator', { wait: false });
    p.instead.set(GITHUB, answering(p, { app }));
    p.section('access');
    await shows(p);
    const silent = [...p.block.querySelectorAll('p')].filter(line => !line.textContent);
    assert.deepEqual(
      silent.map(line => line.getAttribute('role')),
      ['status', 'alert'],
    );
    const { rules } = parseCss(publicSource('styles.css'));
    const hiding = rules
      .filter(({ selector }) => /^\.management-github-access p\b.*:empty/.test(selector))
      .filter(({ declarations }) => declarations.some(({ value }) => value === 'none'));
    assert.deepEqual(
      hiding.map(({ selector }) => selector.replaceAll('"', "'")),
      [".management-github-access p:empty:not([role='status'])"],
    );
    const status = rules.find(
      ({ selector }) => selector === '.management-github-access p[role="status"]:empty',
    );
    assert.deepEqual(
      status.declarations.map(({ property, value }) => [property, value]),
      [['position', 'absolute']],
      'no row of the grid, so no gap',
    );
  });

  it('Scenario: Given an app that could not be asked, when Try again is chosen, then the page says that GitHub still does not answer, and shows the form once it does, with the name of the app as text', async t => {
    const p = await pageIn(t, 'administrator', { wait: false });
    p.instead.set(GITHUB, answering(p, {}));
    p.section('access');
    await shows(p);
    await p.press(p.block, 'Try again');
    assert.equal(refusalOf(p), 'GitHub still does not answer. Try again in a few minutes.');
    p.instead.set(GITHUB, answering(p, { app }));
    await p.press(p.block, 'Try again');
    assert.equal(refusalOf(p), '');
    const install = p.block.querySelector('a');
    assert.equal(install.textContent, 'Install Threatlint <b>Acme</b> on GitHub');
    assert.deepEqual(
      [install.href, install.target, install.rel],
      [app.installUrl, '_blank', 'noopener noreferrer'],
    );
  });

  it('Scenario: Given a name that is typed, when connecting is refused and the section opens again, then the reason shows once and what was typed and chosen stays; when somebody else connected meanwhile, then the page shows that', async t => {
    const p = await pageIn(t, 'administrator', { wait: false });
    p.instead.set(GITHUB, answering(p, { app }));
    p.section('access');
    await shows(p);
    p.block.querySelector('input').value = 'octo-org';
    choose(p, 'viewer');
    const refusing = (status, code) => () => ({ status, body: { error: `${code}.`, code } });
    p.instead.set(`${GITHUB}/connect`, refusing(403, 'not_an_owner'));
    await p.press(p.block, 'Connect');
    assert.equal(refusalOf(p), 'not_an_owner.');
    p.section('access');
    await p.quiet();
    assert.equal(refusalOf(p), '');
    assert.equal(p.block.querySelector('input').value, 'octo-org');
    assert.equal(p.block.querySelector('select').value, 'viewer');
    p.instead.set(`${GITHUB}/connect`, refusing(409, 'already_connected'));
    p.instead.set(GITHUB, answering(p, { link }));
    await p.press(p.block, 'Connect');
    assert.equal(refusalOf(p), 'already_connected.');
    assert.match(p.block.textContent, /Acme is connected to acme-corp on GitHub\./);
  });

  it('Scenario: Given a read that is slow, when a change is answered first, then the late answer does not take its place', async t => {
    const p = await pageIn(t, 'administrator', { linked: true });
    await shows(p);
    const held = Promise.withResolvers();
    const late = await p.api(`${GITHUB}?organization=${p.org}`);
    p.instead.set(GITHUB, () => held.promise);
    const before = p.requests.length;
    p.section('access');
    await until(
      () => p.requests.slice(before).some(({ url }) => url.startsWith(GITHUB)),
      'the read',
    );
    choose(p, 'analyst');
    [...p.block.querySelectorAll('button')].find(b => b.textContent === 'Save role').click();
    await until(() => p.toasts.length, 'the change');
    held.resolve(late);
    await p.quiet();
    assert.equal(p.block.querySelector('select').value, 'analyst');
  });

  describe('in the web app that shares its organizations', () => {
    /** The page of the web app with the form filled in, and the window for signing in to answer. */
    const filledIn = async (t, signInAgain) => {
      const p = await pageIn(t, 'administrator', { ...{ web: true, wait: false }, signInAgain });
      p.instead.set(GITHUB, answering(p, { app, places: 8 }));
      p.section('access');
      await shows(p);
      p.block.querySelector('input').value = 'acme-corp';
      choose(p, 'viewer');
      p.connect = () => p.block.querySelector('#management-github-connect');
      return p;
    };

    it('Scenario: Given the web app, when an owner connects, then they sign in within the click, the token goes only in the header, and the block names the places', async t => {
      const token = crypto.randomBytes(24).toString('hex');
      const signedIn = Promise.withResolvers();
      let asked = 0;
      const p = await filledIn(t, () => {
        asked += 1;
        return signedIn.promise;
      });
      assert.equal(room(p), 'This server has room for 8 people at a time.');
      p.instead.set(`${GITHUB}/connect`, answering(p, { link, places: 1 }));
      p.connect().click();
      assert.equal(asked, 1, 'a browser opens a window only within the click');
      assert.match(p.block.textContent, /Sign in with GitHub in the window that opened/);
      await p.quiet();
      assert.deepEqual(p.sent(GITHUB), [], 'nothing is sent before the sign-in');
      signedIn.resolve(token);
      await until(() => p.toasts.length, 'the connection');
      await p.quiet();
      const { headers, ...request } = p.requests.at(-1);
      assert.deepEqual(plain(request), {
        ...{ url: `${GITHUB}/connect`, method: 'POST' },
        body: { organization: p.org, githubOrganization: 'acme-corp', role: 'viewer' },
      });
      assert.equal(headers.Authorization, `Bearer ${token}`);
      assert.equal(room(p), 'This server has room for 1 person at a time.');
      p.block.querySelector('#management-github-role-save').click();
      await until(() => p.requests.at(-1).url.endsWith('/role'), 'another step');
      await p.quiet();
      const others = p.requests.filter(({ url }) => !url.endsWith('/connect'));
      assert.equal(asked, 1);
      const elsewhere = [others, request, p.toasts, [...p.storage], p.block.textContent, p.asked];
      assert.equal(JSON.stringify(elsewhere).includes(token), false);
    });

    it('Scenario: Given a sign-in with another account, when the owner connects again, then GitHub is asked in any case, also after a try that failed for another reason', async t => {
      const asked = [];
      const p = await filledIn(t, async options => {
        asked.push(options.askGitHub);
        return crypto.randomBytes(24).toString('hex');
      });
      for (const code of ['not_an_owner', 'sign_in_again', 'sign_in_unavailable', 'not_an_owner']) {
        const refused = { status: 403, body: { error: `Refused: ${code}`, code } };
        p.instead.set(`${GITHUB}/connect`, async () => refused);
        p.connect().click();
        await until(() => !p.connect().disabled, 'the end of the step');
        assert.equal(refusalOf(p), `Refused: ${code}`);
      }
      assert.deepEqual(asked, [false, false, true, true]);
    });

    it('Scenario: Given a sign-in that was not finished, when the window closes, then nothing is sent and what was typed stays', async t => {
      const p = await filledIn(t, async () => {
        throw new Error('You did not finish signing in. Nothing was connected.');
      });
      const before = p.requests.length;
      p.connect().click();
      await until(() => !p.connect().disabled, 'the end of the step');
      assert.equal(refusalOf(p), 'You did not finish signing in. Nothing was connected.');
      assert.equal(p.requests.length, before);
      assert.equal(p.block.querySelector('input').value, 'acme-corp');
      assert.equal(p.block.querySelector('select').value, 'viewer');
      assert.doesNotMatch(p.block.textContent, /in the window that opened/);
    });
  });
});
