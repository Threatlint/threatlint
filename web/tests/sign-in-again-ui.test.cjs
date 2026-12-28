'use strict';

/**
 * Feature: a change for which the server wants a newer sign-in asks for it once and is then made
 * (web/public/sign-in-again.js). The real transport of the page (web-profile.js) runs with it on the
 * elements of index.html; the server and the window for signing in are fakes. What the whole page does after
 * such an answer is held by web-connections-ui.test.cjs and organization-members-ui.test.cjs, and the window
 * itself by auth0-client.test.cjs.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { describe, it } = require('node:test');
const { createStorage, loadPublicScript, settle } = require('./helpers/dom.cjs');
const { indexDocument } = require('./helpers/management.cjs');

const CHANGE = '/api/shared-library/connections/connect';
const ORIGIN = 'https://app.threatlint.dev';
const BODY = JSON.stringify({ name: 'Anthropic key' });
const newToken = () => crypto.randomBytes(24).toString('hex');
const refusal = (code, status = 403) => ({ status, body: { error: `Refused: ${code}`, code } });
const DONE = { status: 200, body: { saved: true } };

/**
 * A page of the web app, or of a computer without a sign-in service. answers are those of the server to the
 * changes, one after the other, and windows those of signInAgain(): a token, a promise of one or an error.
 */
async function page({ answers, windows = [], isWeb = true, asked = CHANGE }) {
  const document = indexDocument();
  const sent = [];
  const opened = [];
  const window = {
    ...{ localStorage: createStorage(), sessionStorage: createStorage() },
    addEventListener: () => {},
    ThreatlintAuth: {
      signInAgain: async options => {
        opened.push({ ...options });
        const answer = await windows.shift();
        if (answer instanceof Error) throw answer;
        return answer;
      },
    },
  };
  const fetch = async (url, { headers, method, body } = {}) => {
    if (url === '/auth/session')
      return isWeb
        ? Response.json({ web: true, user: { id: 'one', email: 'octocat@example.com' } })
        : new Response('', { status: 404 });
    if (url !== asked) return new Response('', { status: 404 });
    sent.push({ method, body, headers: Object.fromEntries(new Headers(headers)) });
    const { status, body: answer } = answers.shift();
    return Response.json(answer, { status });
  };
  const context = loadPublicScript('sign-in-again.js', {
    ...{ document, window, fetch, URL, Headers, AbortController, console },
    location: { origin: ORIGIN, href: `${ORIGIN}/`, pathname: '/', replace: () => {} },
    ...{ setInterval: () => 1, setTimeout: () => 1 },
  });
  loadPublicScript('web-profile.js', context);
  await window.ThreatlintProfile.ready;
  const $ = id => document.getElementById(id);
  const change = async (headers = {}) => {
    const options = { method: 'POST', body: BODY, headers };
    const response = await window.ThreatlintProfile.fetch(asked, options);
    return { status: response.status, body: await response.json() };
  };
  return {
    ...{ sent, opened, change, document, window },
    dialog: $('sign-in-again-dialog'),
    button: $('sign-in-again-button'),
    reason: () => $('sign-in-again-error').textContent,
  };
}

describe('Feature: a change that needs a newer sign-in', () => {
  it('Scenario: Given a sign-in that is too old, when a change is refused for it, then one sentence and one button show, and after the sign-in the same request is sent once more with its token, which stays nowhere', async () => {
    const token = newToken();
    const p = await page({ answers: [refusal('sign_in_again'), DONE], windows: [token] });
    const changing = p.change({ 'X-Other': 'kept' });
    await settle(5);
    assert.equal(p.dialog.open, true);
    assert.equal(p.dialog.querySelector('h2').textContent, 'Sign in again to continue.');
    assert.deepEqual([p.sent.length, p.opened.length], [1, 0], 'nothing happens before the click');
    assert.ok(
      p.button.hasAttribute('autofocus'),
      'Enter signs in, and does not close the question',
    );
    p.button.click();
    assert.equal(p.opened.length, 1, 'a browser opens a window only within the click');
    assert.deepEqual(await changing, DONE);
    assert.equal(p.dialog.open, false);
    const [first, second] = p.sent;
    assert.equal(first.headers.authorization, undefined);
    assert.deepEqual(second, {
      ...first,
      headers: { ...first.headers, authorization: `Bearer ${token}` },
    });
    assert.deepEqual([first.body, first.headers['x-threatlint-profile']], [BODY, 'one']);
    assert.equal(p.document.body.textContent.includes(token), false);
    assert.equal(p.sent.length, 2);
  });

  it('Scenario: Given the question, when it is closed, also while the window is open, then the first refusal is the answer and a sign-in that ends later sends nothing', async () => {
    const late = Promise.withResolvers();
    const p = await page({ answers: [refusal('sign_in_again')], windows: [late.promise] });
    const changing = p.change();
    await settle(5);
    p.button.click();
    p.dialog.close();
    assert.deepEqual(await changing, refusal('sign_in_again'));
    late.resolve(newToken());
    await settle(5);
    assert.equal(p.sent.length, 1);
  });

  it('Scenario: Given a window that was blocked, when the button is pressed, then the reason shows, nothing is sent, and the next press can go on', async () => {
    const blocked = new Error('Allow pop-ups for this page, then try again.');
    const p = await page({
      ...{ answers: [refusal('sign_in_again'), DONE], windows: [blocked, newToken()] },
    });
    const changing = p.change();
    await settle(5);
    p.button.click();
    await settle(5);
    assert.deepEqual([p.reason(), p.dialog.open, p.sent.length], [blocked.message, true, 1]);
    p.button.click();
    assert.equal(p.reason(), '');
    assert.deepEqual(await changing, DONE);
  });

  it('Scenario: Given a new sign-in that is refused too, when that is answered, then it is not sent a third time, and the next question asks GitHub in any case until one is taken', async () => {
    const again = refusal('sign_in_again');
    const p = await page({
      answers: [again, again, again, DONE, again, DONE],
      windows: [newToken(), newToken(), newToken()],
    });
    const pressed = async () => {
      const changing = p.change();
      await settle(5);
      p.button.click();
      return changing;
    };
    assert.deepEqual(await pressed(), again);
    assert.equal(p.dialog.open, false);
    assert.deepEqual(await pressed(), DONE);
    assert.deepEqual(await pressed(), DONE);
    assert.deepEqual(
      p.opened.map(({ askGitHub }) => askGitHub),
      [false, true, false],
    );
  });

  it('Scenario: Given two changes that are refused at once, when the person signs in, then they are asked once and both are made', async () => {
    const p = await page({
      answers: [refusal('sign_in_again'), refusal('sign_in_again'), DONE, DONE],
      windows: [newToken()],
    });
    const changing = [p.change(), p.change()];
    await settle(5);
    p.button.click();
    assert.deepEqual(await Promise.all(changing), [DONE, DONE]);
    assert.equal(p.opened.length, 1);
  });

  for (const [what, answer, headers, options] of [
    ['a refusal for another reason', refusal('forbidden')],
    ['the same code with another status', refusal('sign_in_again', 409)],
    [
      'a request that brings its own proof',
      refusal('sign_in_again'),
      { Authorization: 'Bearer own' },
    ],
    ['an app on a computer', refusal('sign_in_again'), {}, { isWeb: false }],
    [
      'an answer of a worker, which is no change of an organization',
      ...[refusal('sign_in_again'), {}, { asked: '/api/sessions/1' }],
    ],
  ])
    it(`Scenario: Given ${what}, when it is answered, then nobody is asked and the answer is passed on`, async () => {
      const p = await page({ answers: [answer], ...options });
      const changing = p.change(headers);
      await settle(5);
      assert.ok(!p.dialog.open);
      assert.deepEqual(await changing, answer);
      assert.equal(p.sent.length, 1);
    });
});
