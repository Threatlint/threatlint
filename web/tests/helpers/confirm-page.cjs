'use strict';

/**
 * The confirmation page (web/confirm/) as a browser runs it, for its tests: the files that
 * scripts/confirm-page.cjs builds, on a fake DOM, against the project in memory of supabase-orgs-fake.cjs
 * with its sign-in. No test reaches a real project or GitHub.
 *
 *   confirmBrowser(project, { person, accounts, service }) -> a browser tab: {
 *     open(fragment)        the page with that behind the #, once GitHub has sent the person back and the
 *                           page has said what it has to say. Answers the page (see below)
 *     load(address)         the same without following a sign-in
 *     storage, asked        its sessionStorage as a Map, and every request [method, address, body, headers]
 *     person                who signs in at GitHub next }
 *   A page: { text(), title, button(label), press(label), input(label), type(label, value),
 *     tick(words), values(), settled(), main, sentTo }. values() are the texts that it draws as data. press() is a person's click: after a second in front, with
 *     the pointer on the page. sentTo is the address the page went to, or ''.
 *
 *   accounts   what api.github.com says, by path: '/users/octocat' or '/user/583231'. Not there: 404
 *   service    what threatlint-credentials-page answers: (body, request) => { status, body }, or a Response,
 *              as the function itself answers the request (pageCredentialService)
 */
const vm = require('node:vm');
const { createDocument, createStorage } = require('./dom.cjs');
const { until } = require('./wait.cjs');
const { confirmPageFiles } = require('../../scripts/confirm-page.cjs');

const ORIGIN = 'https://confirm.example.com';
const SCRIPTS = ['config.js', 'fields.js', 'confirmation-words.js', 'confirm.js'];

function confirmBrowser(project, { person, accounts = {}, service = () => ({ status: 404 }) }) {
  const files = confirmPageFiles(project.stub.env);
  project.stub.redirectUrls.add(`${ORIGIN}/`);
  const storage = new Map();
  const asked = [];
  const browser = { storage, asked, person, open, load };

  async function answered(url, init) {
    const { origin, pathname } = new URL(url);
    const body = init.body ? JSON.parse(init.body) : undefined;
    asked.push([init.method ?? 'GET', String(url), body, init.headers]);
    if (origin === 'https://api.github.com') {
      const account = accounts[pathname];
      return Response.json(account ?? {}, { status: account ? 200 : 404 });
    }
    if (!pathname.startsWith('/functions/')) return project.stub.fetchImpl(url, init);
    const headers = { ...init.headers, Origin: ORIGIN };
    const answer = await service(body, new Request(url, { ...init, headers }));
    if (answer instanceof Response) return answer;
    const { status = 200, body: said = {} } = answer;
    return Response.json(said, { status });
  }

  async function load(address) {
    const at = new URL(address, ORIGIN);
    const document = createDocument({ ids: [{ id: 'page', tag: 'main' }], focusRules: true });
    const main = document.getElementById('page');
    document.body.append(main);
    Object.assign(document, { visibilityState: 'visible', hasFocus: () => true });
    let running = 0;
    const page = { document, main, now: 0, sentTo: '' };
    const window = new EventTarget();
    const location = {
      ...{ origin: ORIGIN, hash: at.hash, search: at.search },
      assign: url => {
        page.sentTo = String(url);
      },
    };
    const fetch = async (url, init = {}) => {
      running += 1;
      try {
        const response = await answered(url, init);
        const text = await response.text();
        return { ok: response.ok, status: response.status, json: async () => JSON.parse(text) };
      } finally {
        // What the page does with an answer runs before a test looks at it.
        setImmediate(() => {
          running -= 1;
        });
      }
    };
    const context = vm.createContext({
      ...{ window, document, location, fetch, performance: { now: () => page.now } },
      history: {
        replaceState: (_state, _title, path) => {
          page.address = path;
        },
      },
      ...{ sessionStorage: createStorage(storage), crypto, btoa, TextEncoder, AbortSignal },
      ...{ URL, URLSearchParams, Uint8Array },
    });
    const text = node =>
      node.hidden
        ? ''
        : (node.childNodes?.map(text).join(node.tagName === 'P' ? '' : ' ') ?? node.data);
    const shown = selector =>
      [...main.querySelectorAll(selector)].filter(node => {
        for (let at = node; at && at !== main; at = at.parentNode) if (at.hidden) return false;
        return true;
      });
    const one = (selector, words) => {
      const found = shown(selector).filter(node => text(node).includes(words));
      if (found.length !== 1) throw new Error(`${found.length} ${selector} with “${words}”`);
      return found[0];
    };
    Object.assign(page, {
      text: () => text(main).replace(/\s+/g, ' ').trim(),
      settled: async () => {
        await new Promise(resolve => setImmediate(resolve));
        await until(() => running === 0, 'the answers to the page');
        await new Promise(resolve => setImmediate(resolve));
      },
      buttons: () => shown('button').map(text),
      values: () => shown('code').map(text),
      button: label => one('button', label),
      /** The control under a label. */
      input: label => {
        const { htmlFor } = shown('label').find(node => text(node) === label);
        return [...main.querySelectorAll('*')].find(({ id }) => id === htmlFor);
      },
      ticks: () => shown('label.tick').map(node => node.querySelector('input')),
      async press(label) {
        page.now += 1000;
        document.dispatchEvent(new Event('pointerdown'));
        one('button', label).click();
        await page.settled();
      },
      type(label, value) {
        const input = page.input(label);
        input.value = value;
        input.dispatchEvent(new Event('input'));
      },
      tick(words) {
        const input = one('label.tick', words).querySelector('input');
        if (input.disabled) throw new Error(`“${words}” is off`);
        input.checked = !input.checked;
        input.dispatchEvent(new Event('change'));
      },
    });
    page.window = window;
    for (const name of SCRIPTS)
      vm.runInContext(files.get(name).toString('utf8'), context, { filename: `confirm/${name}` });
    await until(() => page.sentTo || main.childNodes.length > 0, 'the page');
    await page.settled();
    return page;
  }

  /** GitHub and the project, once the page went to them: back with a code. */
  async function signedIn(page) {
    await until(() => page.sentTo, 'the way to GitHub');
    const { location } = await project.stub.authorize(page.sentTo, { user: browser.person });
    return load(location);
  }
  async function open(fragment = '') {
    const page = await load(fragment ? `/#${fragment}` : '/');
    if (!page.sentTo) await page.press('Sign in with GitHub');
    return signedIn(page);
  }
  return Object.assign(browser, { signedIn });
}

module.exports = { confirmBrowser, ORIGIN };
