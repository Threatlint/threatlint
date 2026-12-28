'use strict';

/**
 * The one loader for the Management scripts, so every suite runs them as index.html does: the
 * kernel and the confirmation of a change first, then each /management*.js tag of index.html in document order, all in one vm
 * context. A script on disk that index.html does not load is never run here, so a test cannot
 * pass on a file the page would not have.
 */

const vm = require('node:vm');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  loadPublicScript,
  publicSource,
  response,
} = require('./dom.cjs');
const { parseMarkup, walk } = require('./render-proof/markup.cjs');

/** What the Management scripts use of the page, in the order of index.html. */
const SHARED = Object.freeze(['ui-kernel.js', 'confirmation-words.js', 'confirmation.js']);

/** The Management scripts index.html loads, in document order, as file names. */
function managementScripts(html = publicSource('index.html')) {
  return [...html.matchAll(/<script\b[^>]*\ssrc="\/(management[^"/]*\.js)"/g)].map(
    match => match[1],
  );
}

/**
 * Runs SHARED and the Management scripts into one page whose globals are `globals` (or an existing vm
 * context) and returns that context.
 */
function loadManagementPage(globals = {}) {
  const context = vm.isContext(globals) ? globals : vm.createContext(globals);
  for (const name of [...SHARED, ...managementScripts()]) loadPublicScript(name, context);
  return context;
}

/** env.createConfirmation as the page entry of management.js builds it, for a page that loaded SHARED. */
const confirmationFor =
  ({ window, document }) =>
  use =>
    window.ThreatlintConfirmation.createConfirmation(
      { document, window, setTimeout, clearTimeout },
      use,
    );

class FormAwareElement extends FakeElement {
  get elements() {
    return { namedItem: name => this.querySelector(`[name="${name}"]`) };
  }

  reset() {}
}

function child(document, parent, tag, attributes = {}, text) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  if (text !== undefined) element.textContent = text;
  parent.append(element);
  return element;
}

/** A document whose body is the one of index.html: the real elements, in one tree. */
function indexDocument() {
  const document = createDocument({ Element: FormAwareElement, focusRules: true });
  const fill = (element, { attributes, children }) => {
    for (const [name, value] of attributes) element.setAttribute(name, value);
    for (const item of children) {
      if (item.type === 'text') element.append(document.createTextNode(item.value));
      if (item.type === 'element') element.append(fill(document.createElement(item.name), item));
    }
    return element;
  };
  const markup = parseMarkup(publicSource('index.html'));
  fill(
    document.body,
    [...walk(markup)].find(({ name }) => name === 'body'),
  );
  return document;
}

/** The Metrics AVIT filter form that management.js clones when it boots. */
function aggregateForm(document) {
  const form = document.register('avit-aggregate-form', 'form');
  const scm = child(document, child(document, form, 'label'), 'select', { name: 'scm' });
  child(document, scm, 'option', { value: 'github' }, 'GitHub');
  child(document, scm, 'option', { value: 'ado' }, 'Azure DevOps');
  for (const field of ['organization', 'project', 'repository', 'branch']) {
    child(document, child(document, form, 'label'), 'input', {
      name: field,
      id: `avit-${field}`,
      list: `avit-sg-${field}`,
    });
    child(document, form, 'datalist', { id: `avit-sg-${field}` });
  }
  child(document, child(document, form, 'label'), 'input', { name: 'state' });
  child(document, form, 'button', { type: 'submit' }, 'Load summary');
  child(document, form, 'p', { id: 'avit-aggregate-dirty' });
  child(document, form, 'button', { id: 'avit-aggregate-configure' });
  return form;
}

/**
 * The Management page while `organization` is open, or none (null), not booted yet: ready() lets it boot.
 * web: in the web app, whose session has it open. isWhole: with the elements of index.html in their
 * places, instead of a stand-in for each one that is asked for. api answers its requests
 * (helpers/organization-workbench.cjs), and globals are more of the page's window. answers.confirm is what
 * the person says to a question.
 */
function organizationPage({
  api,
  organization,
  web = false,
  isWhole = false,
  storage = new Map(),
  before,
  globals = {},
}) {
  const document = isWhole
    ? indexDocument()
    : createDocument({ autoCreate: true, Element: FormAwareElement, focusRules: true });
  (document.getElementById('view-management') ?? document.register('view-management')).hidden =
    true;
  if (!isWhole) aggregateForm(document);
  before?.(document);
  const requests = [];
  const toasts = [];
  document.addEventListener('threatlint:toast', event => toasts.push(event.detail.message));
  const confirmed = [];
  const answers = { confirm: true };
  const confirm = question => confirmed.push(question) > 0 && answers.confirm;
  let ready;
  const profile = {
    ...(web
      ? {
          ...{ web, sharedOrganizations: true, webOrganization: organization },
          ...{ person: null, organization: null },
          user: {
            id: 'web-profile',
            company: organization && {
              ...{ slug: 'acme', name: organization.name, organizationId: organization.id },
            },
          },
        }
      : { web, user: null, person: { githubId: '583231' }, organization }),
    storage: createStorage(storage),
    ready: new Promise(resolve => {
      ready = resolve;
    }),
    fetch: async (url, { method, body, headers } = {}) => {
      const sent = body ? JSON.parse(body) : undefined;
      requests.push({ url, method: method || 'GET', body: sent, headers });
      const answer = await api(url, sent, method || 'GET');
      return response(answer.body, { status: answer.status });
    },
    loginPath: () => '/login',
  };
  const window = { ThreatlintProfile: profile, confirm, ...globals };
  loadManagementPage({
    ...{ document, confirm, window, location: { replace: () => {} }, FormData: class {} },
    ...{ CustomEvent: DetailEvent, Event, URL, URLSearchParams, AbortController },
    // A page that still waits for somebody when its test ends keeps no test run alive.
    setTimeout: (...timer) => setTimeout(...timer).unref(),
    ...{ clearTimeout, console },
  });
  const section = name =>
    document.dispatchEvent(
      new DetailEvent('threatlint:settings-section', { detail: { section: name } }),
    );
  const $ = id => document.getElementById(id);
  return {
    ...{ $, document, profile, requests, toasts, confirmed, answers, storage },
    ...{ ready, section },
  };
}

module.exports = {
  SHARED,
  confirmationFor,
  organizationPage,
  FormAwareElement,
  aggregateForm,
  child,
  indexDocument,
  managementScripts,
  loadManagementPage,
};
