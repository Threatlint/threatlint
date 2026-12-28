'use strict';

// The confirmation page: a static site on a host of its own (deploy/supabase/organizations-contract.md,
// section 19). A person signs in to the library's Supabase project here, with GitHub, sees what the
// project says a request is, and confirms it or not. The web app's server has no part in it: it only
// knows the address with the id of a request behind the #.
//
// Two rules make this more than a second "Are you sure?". What a server could have swapped (an address,
// a secret, the account of a member) is typed here and never shown; what lets something more happen is a
// tick that starts empty. The project checks both again (op_confirm). And what a request says is drawn as
// data, apart from the sentences of the page: whoever asked could write one that gives directions.
//
// Opened without an id it shows a member the number of their GitHub account, from GitHub itself.
//
// The sign-in is PKCE: the verifier is in this tab's sessionStorage until GitHub sends the person back,
// and a code that comes without it is not taken. The tokens are in one variable and never in a
// storage; the refresh token is not read. Every sentence and name is written as text.
//
// It is built by web/scripts/confirm-page.cjs, which adds config.js (the project and its publishable key)
// and confirmation-words.js; fields.js is made by web/scripts/credential-bindings.cjs.
(() => {
  const { url: PROJECT, key: KEY } = window.ThreatlintConfirmConfig;
  const SERVICES = window.ThreatlintConfirmFields;
  const WORDS = window.ThreatlintConfirmationWords;
  const HOME = `${location.origin}/`;
  const SAVED = 'threatlint.confirmation';
  const FUNCTION = '/functions/v1/threatlint-credentials-page';
  const GITHUB = 'https://api.github.com';
  const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const CODE = /^[A-Za-z0-9_-]{1,200}$/;
  const VERIFIER = /^[A-Za-z0-9_-]{43}$/;
  const USERNAME = /^@?([A-Za-z0-9][A-Za-z0-9_-]{0,99})$/;
  const NUMBER = /^[1-9]\d{0,18}$/;
  const RAISED = /^([a-z][a-z0-9_]{0,63}): ?([\s\S]*)$/;
  const TIMEOUT_MS = 30_000;
  /** How long the page has to be in front before a click on it can confirm something. */
  const FRONT_MS = 1000;
  const AGAIN = 'Start again in Threatlint.';

  const page = document.getElementById('page');
  /** { token, github } of the sign-in, or null. Nothing else has them. */
  let session = null;

  // ── What is drawn ────────────────────────────────────────────────────────────────────────────

  /**
   * Text of others with a mark for what cannot be seen, looks like a space, or could change how the rest
   * reads. The sign that gives an emoji its colours stays.
   */
  const UNSEEN =
    /(?!(?<=\p{Extended_Pictographic})\uFE0F)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}/gu;
  const plain = value => String(value ?? '').replace(UNSEEN, '\uFFFD');
  function el(tag, className, ...content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.append(...content.map(item => (typeof item === 'string' ? plain(item) : item)));
    return node;
  }
  const text = (words, className) => el('p', className, words);
  /** The values of a request (confirmation-words.js, valuesOf), each in an element that looks like data. */
  const data = value => el('code', '', value);
  function valueList({ title, rows }) {
    const items = rows.flatMap(({ label, value, was, words }) => [
      el('dt', '', label),
      ...(value === undefined ? [] : [el('dd', '', data(value))]),
      ...(words === undefined ? [] : [el('dd', '', words)]),
      ...(was === undefined ? [] : [el('dd', '', 'Before: ', data(was))]),
    ]);
    return rows.length ? [el('h2', '', title), el('dl', '', ...items)] : [];
  }
  /**
   * Turns buttons off while something is asked for, and on again. One that has the focus loses it then, so
   * it gets it back, unless the focus went elsewhere meanwhile: a keyboard and a screen reader stay there.
   */
  function busy(...buttons) {
    const held = buttons.find(each => each === document.activeElement);
    for (const each of buttons) each.disabled = true;
    return () => {
      for (const each of buttons) each.disabled = false;
      if (document.activeElement === document.body) held?.focus();
    };
  }
  function button(label, className, action) {
    const node = el('button', className, label);
    node.type = 'button';
    node.addEventListener('click', action);
    return node;
  }
  function show(title, ...content) {
    document.title = `${plain(title)} · Threatlint`;
    page.className = '';
    page.replaceChildren(el('h1', '', title), ...content);
    page.focus();
  }
  function errorLine() {
    const line = text('', 'error');
    line.setAttribute('role', 'alert');
    return line;
  }
  const actions = (...buttons) => el('div', 'actions', ...buttons);
  /** A labelled control with a sentence about it: { box, input }. */
  function field(id, label, about, input) {
    input.id = id;
    const name = el('label', '', label);
    name.htmlFor = id;
    const note = text(about, 'quiet');
    note.id = `${id}-about`;
    input.setAttribute('aria-describedby', note.id);
    return { box: el('div', 'field', name, note, input), input, note };
  }
  function textInput({ type = 'text', maxLength = 1000 } = {}) {
    const input = el('input');
    Object.assign(input, { type, maxLength, spellcheck: false });
    input.autocomplete = type === 'password' ? 'new-password' : 'off';
    return input;
  }
  function tickBox(id, label) {
    const input = el('input');
    Object.assign(input, { type: 'checkbox', id, checked: false });
    const name = el('label', 'tick', input, el('span', '', label));
    return { box: name, input };
  }
  /** A date in the browser's words, which have spaces of other kinds in some languages. */
  function written(value, words) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? 'an unknown time' : words(date).replace(/\p{Zs}/gu, ' ');
  }
  const DAY = { day: 'numeric', month: 'long', year: 'numeric' };
  const dayOf = value => written(value, date => date.toLocaleDateString(undefined, DAY));
  const timeOf = value => written(value, date => date.toLocaleString());
  const hourOf = value => written(value, date => date.toLocaleTimeString());
  /** A person by the username of their last sign-in here, and by the number, which stays when that changes. */
  function personOf(person) {
    const account = `GitHub account ${person?.githubId ?? 'unknown'}`;
    return person?.login ? `@${person.login} (${account})` : account;
  }

  /** Letters of other alphabets, and digits, that look like a letter. All are in lower case. */
  const LOOKS = {
    ...{ a: '\u0430\u03b1', b: '\u0432\u03b2', c: '\u0441\u03f2', d: '\u0501', e: '\u0435\u03b5' },
    ...{ h: '\u043d\u04bb', i: '\u0456\u03b9\u0131l1\u04cf', j: '\u0458\u03f3', k: '\u043a\u03ba' },
    ...{ m: '\u043c\u03bc', n: '\u03b7\u0578', o: '\u043e\u03bf0', p: '\u0440\u03c1', q: '\u051b' },
    ...{
      s: '\u0455',
      t: '\u0442\u03c4',
      u: '\u03c5\u057d',
      v: '\u03bd\u0475',
      w: '\u051d\u0461\u03c9',
    },
    ...{ x: '\u0445\u03c7', y: '\u0443\u04af' },
    // One letter: which of the two a capital becomes depends on what comes after it.
    '\u03c3': '\u03c2',
  };
  const LETTERS = new Map(
    Object.entries(LOOKS).flatMap(([letter, others]) => [...others].map(each => [each, letter])),
  );
  const plainLetters = text =>
    [...text.toLowerCase()].map(each => LETTERS.get(each) ?? each).join('');
  /**
   * A name as it looks: without case, accents, spaces, signs and what cannot be seen. The letters are
   * looked up before normalize() too, as it makes a sigma of one that looks like a c.
   */
  const lookOf = name =>
    plainLetters(plainLetters(name).normalize('NFKD')).replace(
      /\p{Default_Ignorable_Code_Point}|[^\p{L}\p{N}]/gu,
      '',
    );

  // ── In front, and used ───────────────────────────────────────────────────────────────────────

  // Another window can lie over this one and go away under a click, so a button that confirms works only
  // when this page, with what it confirms, was in front for a second and the pointer or a key was used on
  // it since then. A first press counts as that use, as assistive technology may send nothing but a click.
  let frontSince = null;
  let isUsed = false;
  function look() {
    const isFront = document.visibilityState === 'visible' && document.hasFocus();
    if (isFront && frontSince === null) frontSince = performance.now();
    if (!isFront) {
      frontSince = null;
      isUsed = false;
    }
  }
  const isArmed = () => {
    look();
    return isUsed && frontSince !== null && performance.now() - frontSince >= FRONT_MS;
  };
  /** Starts again, once there is something new to read. */
  function startGuard() {
    frontSince = null;
    isUsed = false;
    look();
  }
  for (const name of ['focus', 'blur']) window.addEventListener(name, look);
  document.addEventListener('visibilitychange', look);
  for (const name of ['pointerdown', 'pointermove', 'keydown'])
    document.addEventListener(name, () => {
      look();
      isUsed = frontSince !== null;
    });
  look();

  // ── The project and GitHub ───────────────────────────────────────────────────────────────────

  class Refusal extends Error {
    constructor(code, message = '') {
      super(message);
      this.code = code;
    }
  }
  async function send(url, options) {
    try {
      return await fetch(url, {
        ...{ cache: 'no-store', credentials: 'omit', redirect: 'error' },
        ...{ referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(TIMEOUT_MS) },
        ...options,
      });
    } catch {
      throw new Refusal('unreachable');
    }
  }
  const jsonOf = response => response.json().catch(() => null);
  function refusalOf(status, answer) {
    const code = typeof answer?.code === 'string' ? answer.code : '';
    const said = RAISED.exec(typeof answer?.message === 'string' ? answer.message : '');
    if (said && ['P0001', '42501'].includes(code)) return new Refusal(said[1], said[2]);
    if (status === 401 || /^PGRST30[123]$/.test(code)) return new Refusal('signed_out');
    if (status >= 500 || status === 429) return new Refusal('unreachable');
    return new Refusal(code || `http_${status}`);
  }
  /** Asks the project, as the person once they are signed in. */
  async function ask(path, body) {
    const headers = { apikey: KEY, 'Content-Type': 'application/json' };
    if (session) headers.Authorization = `Bearer ${session.token}`;
    const response = await send(`${PROJECT}${path}`, {
      ...{ method: 'POST', headers, body: JSON.stringify(body) },
    });
    const answer = await jsonOf(response);
    if (response.ok) return answer;
    throw refusalOf(response.status, answer);
  }
  const rpc = (name, args) => ask(`/rest/v1/rpc/threatlint_${name}`, args);
  /** The project's service for secrets. One that is not there, or has no key, is a refusal of its own. */
  const askService = body =>
    ask(FUNCTION, body).catch(error => {
      const isMissing = ['NOT_FOUND', 'http_404', 'not_configured'].includes(error.code);
      throw isMissing ? new Refusal('no_service') : error;
    });
  /** What GitHub says of an account, asked with the GitHub token of this sign-in. */
  async function github(path) {
    const headers = { Accept: 'application/vnd.github+json' };
    if (session?.github) headers.Authorization = `Bearer ${session.github}`;
    const response = await send(`${GITHUB}${path}`, { headers });
    if (response.status === 404) throw new Refusal('no_account');
    const account = response.ok ? await jsonOf(response) : null;
    const isWhole = NUMBER.test(String(account?.id)) && USERNAME.test(account?.login ?? '');
    if (!isWhole) throw new Refusal('github_silent');
    return account;
  }

  // ── The sign-in ──────────────────────────────────────────────────────────────────────────────

  function base64url(bytes) {
    return btoa(String.fromCharCode(...new Uint8Array(bytes)))
      .replaceAll('+', '-')
      .replaceAll('/', '_')
      .replace(/=+$/, '');
  }
  /** Goes to GitHub through the project. id is the request to come back to, or ''. */
  async function signIn(id, { isOther = false } = {}) {
    const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
    sessionStorage.setItem(SAVED, JSON.stringify({ id, verifier }));
    const query = new URLSearchParams({
      ...{ provider: 'github', redirect_to: HOME },
      ...{ code_challenge: base64url(digest), code_challenge_method: 's256' },
      ...(isOther ? { prompt: 'select_account' } : {}),
    });
    location.assign(`${PROJECT}/auth/v1/authorize?${query}`);
  }
  /** Ends this sign-in at the project. Its tokens are gone here first, whatever the project answers. */
  async function signOut() {
    if (!session) return;
    const headers = { apikey: KEY, Authorization: `Bearer ${session.token}` };
    session = null;
    await send(`${PROJECT}/auth/v1/logout?scope=local`, {
      ...{ method: 'POST', headers, keepalive: true },
    }).catch(() => {});
  }
  /** What signIn() kept, once: { id, verifier }, or null. */
  function takeSaved() {
    let saved = null;
    try {
      saved = JSON.parse(sessionStorage.getItem(SAVED));
    } catch {
      // Not written by this page.
    }
    sessionStorage.removeItem(SAVED);
    const isWhole = VERIFIER.test(saved?.verifier) && (saved.id === '' || UUID.test(saved.id));
    return isWhole ? saved : null;
  }
  function signInFailed(id, words) {
    const again = button('Sign in with GitHub', 'confirm', () => void signIn(id));
    show('You are not signed in', text(words), actions(again));
  }
  async function exchange(code, { id, verifier }) {
    show('Signing in…');
    let answer;
    try {
      answer = await ask('/auth/v1/token?grant_type=pkce', {
        ...{ auth_code: code, code_verifier: verifier },
      });
    } catch {
      answer = null;
    }
    if (typeof answer?.access_token !== 'string') {
      signInFailed(id, 'The sign-in did not finish. Nothing was confirmed.');
      return;
    }
    const { access_token: token, provider_token: hub } = answer;
    session = { token, github: typeof hub === 'string' ? hub : '' };
    if (id) await openRequest(id);
    else await showNumber();
  }

  // ── The end ──────────────────────────────────────────────────────────────────────────────────

  /** The last thing this page says. The sign-in ends with it. */
  async function finish(title, words) {
    const ended = signOut();
    show(title, text(words), text('You can close this tab.', 'quiet'));
    await ended;
  }
  const ENDS = {
    declined: ['Nothing was changed', 'This request was cancelled.'],
    expired: ['This request is too old', `Nothing was changed. ${AGAIN}`],
  };
  /** The end of a request that was confirmed before this page was opened. */
  async function finishAnswered({ kind, answered }) {
    const ended = signOut();
    const { at, connection } = answered;
    const rows = connection === null ? [] : [{ label: 'Name', value: connection }];
    show(
      'This was confirmed before',
      text(`It was confirmed on ${timeOf(at)}. Nothing was changed now.`),
      text(`What was confirmed: ${WORDS.titleOf(kind)}.`),
      ...valueList({ title: 'The connection', rows }),
      text('For another change, start again in Threatlint. You can close this tab.', 'quiet'),
    );
    await ended;
  }
  const finishAs = (state, kind) =>
    state === 'confirmed'
      ? finish('Done', WORDS.doneOf(kind))
      : finish(...(ENDS[state] ?? ['Nothing was changed', AGAIN]));

  /** Takes the request back, and says why. */
  async function decline({ id, organization }, title, words) {
    try {
      const args = { p_org: organization.id, p_request: id };
      const { state } = await rpc('decline_confirmation', args);
      if (state === 'confirmed') {
        await finish(
          'This was confirmed before',
          'It was not cancelled. Look at it in Threatlint.',
        );
        return;
      }
    } catch {
      words = `${words} The library could not be told, so the request ends by itself after 15 minutes.`;
    }
    await finish(title, words);
  }

  // ── A request ────────────────────────────────────────────────────────────────────────────────

  /** What the project says in a refusal (0004), as a sentence. */
  function sentence(words) {
    if (!words) return 'The library refused this.';
    return `${words[0].toUpperCase()}${words.slice(1)}${/[.!?]$/.test(words) ? '' : '.'}`;
  }
  /** What a refusal means here: { words, isOver }. When it is over, nothing on this page helps. */
  function told({ code, message }, name) {
    switch (code) {
      // Also when the project may have done it, and only its answer was lost. Then trying again says so.
      case 'unreachable':
      case 'unavailable':
        return { words: 'The library does not answer. What you typed is still here. Try again.' };
      case 'no_service':
        return {
          words:
            'The key could not be saved, because the library has no service for that yet. Nothing was saved. The library’s owner has to set it up.',
        };
      case 'invalid':
        return {
          words: 'The library did not accept this. Nothing was saved. Check what you entered.',
        };
      case 'signed_out':
        return {
          words: `Your sign-in on this page has ended. Nothing was saved. ${AGAIN}`,
          isOver: true,
        };
      case 'conflict':
        return {
          words: `This was changed after you asked for it, or the request is too old. Nothing was saved. ${AGAIN}`,
          isOver: true,
        };
      case 'suspended':
        return {
          words: `${name} is suspended by the library’s owner. Nothing was saved.`,
          isOver: true,
        };
      case 'forbidden':
      case 'not_member':
        return {
          words: `Only an administrator of ${name} whose role is confirmed can do this. Another administrator confirms it, on this page. Nothing was saved.`,
          isOver: true,
        };
      default:
        return { words: `${sentence(message.trim())} Nothing was saved.` };
    }
  }

  /** Whether what the request is about was removed, or is not what it says any more. */
  function isGone({ kind, changed, connection, member, asks }) {
    if (changed) return true;
    if (kind === 'confirm_member') return !member;
    return !connection && (kind !== 'choose_model' || asks.savedSecret.required.length > 0);
  }

  async function openRequest(id) {
    show('Reading the request…');
    let details;
    try {
      details = await rpc('confirmation', { p_request: id });
    } catch (error) {
      if (error.code === 'unreachable') {
        const again = button('Try again', 'confirm', () => void openRequest(id));
        show('The library does not answer', text('Nothing was changed.'), actions(again));
        return;
      }
      const other = button('Use another account', '', () => void useAnother(id));
      show(
        'This request is not there for you',
        text(
          'Only the person who asked for it can confirm it. Sign in with the GitHub account that you use in Threatlint.',
        ),
        actions(other),
      );
      return;
    }
    if (details.state === 'confirmed') await finishAnswered(details);
    else if (details.state !== 'waiting') await finishAs(details.state, details.kind);
    else if (isGone(details))
      await decline(
        details,
        'This was changed meanwhile',
        `What the request is about is no longer as it was. ${AGAIN}`,
      );
    else if (WORDS.KINDS.includes(details.kind)) drawRequest(details);
    else await finish('This page does not know this request', 'Nothing was changed.');
  }
  async function useAnother(id) {
    await signOut();
    await signIn(id, { isOther: true });
  }

  /** Who the person is here, in which organization, and what is odd about it. */
  function aboutRequest(details) {
    const { id, person, organization, askedAt, until, onWeb } = details;
    const { name, createdBy, createdAt, members, first, others } = organization;
    const asked = `Asked for on ${timeOf(askedAt)}, in the ${onWeb ? 'web app' : 'desktop app'}. It can be confirmed until ${hourOf(until)}.`;
    const alike = others.filter(other => lookOf(other.name) === lookOf(name));
    const isLike = alike.some(({ deletedAt }) => !deletedAt);
    const deletions = alike.flatMap(({ deletedAt }) => (deletedAt ? [new Date(deletedAt)] : []));
    const count = members === 1 ? '1 member' : `${members} members`;
    const who = el('p', '', 'You are ', el('strong', '', personOf(person)), '. ');
    who.append(button('Use another account', 'link', () => void useAnother(id)));
    return [
      text(asked, 'quiet'),
      who,
      el('p', '', 'The organization is ', el('strong', '', name), '.'),
      ...(first
        ? [
            text(
              `You confirm something in this organization for the first time. ${createdBy ? `${personOf(createdBy)} made it` : 'It was made'} on ${dayOf(createdAt)}; it has ${count}. Who made an organization in the web app is only its server’s word.`,
              'warning',
            ),
          ]
        : []),
      ...(isLike
        ? [
            text(
              'Another organization of yours has this name, or one that looks like it. Cancel if you mean the other one.',
              'warning',
            ),
          ]
        : []),
      ...(deletions.length
        ? [
            text(
              `An organization of yours with this name, or one that looks like it, was deleted on ${dayOf(Math.max(...deletions))}. If you did not do that, cancel and tell the owner of the library.`,
              'warning',
            ),
          ]
        : []),
      // Whoever has the web app's server chooses which organization this is. Its name may look like one
      // of these in a way that nobody thought of, so the person sees them all.
      ...(others.length
        ? [
            el(
              ...['p', first || alike.length ? 'warning' : 'quiet', 'You are, or were, also in '],
              ...others.flatMap((other, at) => [
                ...(at ? [', '] : []),
                data(WORDS.otherName(details, other.name, SERVICES)),
                ...(other.deletedAt ? [` (deleted on ${dayOf(other.deletedAt)})`] : []),
              ]),
              '. Cancel if you mean one of these.',
            ),
          ]
        : []),
    ];
  }

  /**
   * Draws a request. The part of its kind is { content, choices(), secrets(), refused(error), isLater }:
   * choices() and secrets() answer what is sent, or throw a Refusal 'incomplete' that says what is
   * missing, or 'mismatch' when that was said already; refused(error) answers whether it dealt with a
   * refusal of the project itself; isLater leaves the button out until the part asks for it.
   */
  function drawRequest(details) {
    const { id, kind, organization } = details;
    const error = errorLine();
    const confirm = button('', 'confirm', () => void press());
    const cancel = button('Cancel', '', () => {
      busy(confirm, cancel);
      void decline(details, ...ENDS.declined);
    });
    const request = {
      details,
      say: words => {
        error.textContent = plain(words);
      },
      setWider(isWider) {
        page.className = isWider ? 'wider' : '';
      },
      setLabel(label, isReady = true) {
        confirm.textContent = plain(label);
        confirm.hidden = !isReady;
      },
      decline: (title, words) => {
        busy(confirm, cancel);
        return decline(details, title, words);
      },
      /** Says what a refusal means, or ends the page with it. */
      async refuse(refused) {
        const { words, isOver } = told(refused, organization.name);
        if (isOver) await finish('Nothing was changed', words);
        else request.say(words);
      },
    };

    async function press() {
      if (confirm.disabled) return;
      request.say('');
      if (!isArmed()) {
        request.say('Read this page first, then press the button again.');
        isUsed = frontSince !== null;
        return;
      }
      const ready = busy(confirm, cancel);
      try {
        const choices = await part.choices();
        const secrets = part.secrets?.() ?? {};
        const { state } = Object.keys(secrets).length
          ? await askService({ action: 'confirm', request: id, choices, secrets })
          : await rpc('confirm', { p_request: id, p_choices: choices, p_secrets: {} });
        await finishAs(state, kind);
        return;
      } catch (refused) {
        if (!(refused instanceof Refusal)) throw refused;
        if (refused.code === 'mismatch' || (await part.refused?.(refused))) return;
        if (refused.code === 'incomplete') {
          request.say(refused.message);
          return;
        }
        await request.refuse(refused);
        if (['unreachable', 'unavailable'].includes(refused.code)) request.setLabel('Try again');
      } finally {
        if (session) ready();
      }
    }

    const part = (PARTS[kind] ?? stepPart)(request);
    const isKnown = WORDS.isKnown(details, SERVICES);
    show(
      WORDS.titleOf(kind, details, SERVICES),
      ...aboutRequest(details),
      el('ul', '', ...WORDS.linesOf(details, SERVICES).map(line => el('li', '', line))),
      ...valueList(WORDS.valuesOf(details, SERVICES)),
      ...(isKnown ? part.content : [text(NOT_KNOWN, 'warning')]),
      error,
      actions(confirm, cancel),
    );
    request.setWider(WORDS.isWider(details));
    request.setLabel(WORDS.buttonOf(details), isKnown && !part.isLater);
    startGuard();
  }
  const incomplete = (words, control) => {
    control?.focus();
    return new Refusal('incomplete', words);
  };

  /**
   * Answers what is done about a typed value that is not the request's. The first may be a typing
   * mistake; another wrong one ends the request, and the same one again does not count.
   */
  function mismatches(request, { again, ended }) {
    const wrong = new Set();
    return async value => {
      if (wrong.size > 0 && !wrong.has(value)) {
        await request.decline('Nothing was changed', ended);
        return;
      }
      wrong.add(value);
      request.say(again);
    };
  }
  const NOT_KNOWN =
    'This request has a value that the service does not know, so it cannot be confirmed. Cancel it. If you chose nothing unusual, tell the owner of the library.';
  const SWAPPED =
    'If you typed it right, somebody changed it on the way. Tell the owner of the library.';

  // ── The ticks ────────────────────────────────────────────────────────────────────────────────

  const TICKS = {
    useForOrganization: ({ organization }) =>
      `Use it for the reviews of everybody in ${organization.name}`,
    makeDefault: ({ connection }) =>
      `Use it by default for ${SERVICES[connection.provider]?.label ?? connection.provider}`,
    allowWeb: () =>
      'The web app may use this connection too: its server then receives this key for each review',
  };
  /** The ticks that one of these asks has, in this order. replaceSecret has a place of its own. */
  const tickNames = (...asks) =>
    Object.keys(TICKS).filter(name =>
      asks.some(({ required, offered }) => required.includes(name) || offered.includes(name)),
    );
  /** The ticks of a request, all empty: { boxes, chosen(), require(names) }. */
  function ticksOf(details, names) {
    const rows = new Map(names.map(name => [name, tickBox(`tick-${name}`, TICKS[name](details))]));
    return {
      rows,
      boxes: [...rows.values()].map(({ box }) => box),
      chosen: () =>
        Object.fromEntries(
          [...rows].filter(([, { input }]) => input.checked).map(([name]) => [name, true]),
        ),
      require(required) {
        const missing = required.find(name => !rows.get(name)?.input.checked);
        if (!missing) return;
        const words = `Tick “${TICKS[missing](details)}” if you agree, or cancel.`;
        throw incomplete(words, rows.get(missing)?.input);
      },
    };
  }
  /** A step that has nothing but its ticks. */
  function stepPart({ details }) {
    const { savedSecret } = details.asks;
    const ticks = ticksOf(details, tickNames(savedSecret));
    return {
      content: ticks.boxes,
      choices() {
        ticks.require(savedSecret.required);
        return ticks.chosen();
      },
    };
  }

  const PARTS = {};

  // ── A connection ─────────────────────────────────────────────────────────────────────────────

  const FORMATS = {
    token: {
      read: value => value.trim(),
      isValid: value => value.length <= 8192 && !/[\s\p{Cc}\p{Cf}]/u.test(value),
      words: 'It has no spaces in it.',
    },
    password: {
      read: value => value,
      isValid: value => value.length <= 1024 && !/[\p{Cc}\p{Cf}]/u.test(value),
      words: 'It is one line.',
    },
    pem: {
      read: value => value.trim().replace(/\r\n/g, '\n'),
      isValid: value =>
        value.length <= 16384 &&
        /^-----BEGIN (RSA )?PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+\n-----END (RSA )?PRIVATE KEY-----$/.test(
          value,
        ),
      words: 'Paste the whole .pem file, with its first and last line.',
    },
  };
  function secretInput({ format }) {
    if (format !== 'pem') return textInput({ type: 'password', maxLength: 8192 });
    const input = el('textarea');
    Object.assign(input, { rows: 6, maxLength: 16384, spellcheck: false, autocomplete: 'off' });
    return input;
  }

  PARTS.save_connection = request => {
    const { details } = request;
    const { connection, organization, model, asks } = details;
    const { fields, before, savedSecrets, enabled, isModel } = connection;
    const service = SERVICES[connection.provider];

    // The addresses that are new: each is typed whole.
    const addresses = asks.savedSecret.typed.map(name => {
      const row = service.fields.find(item => item.name === name) ?? { name, label: name };
      const { label, example } = row;
      const about = `This goes to a place of your own. Enter the whole ${label}, from ${service.label} or your own notes, not from the Threatlint app. If you gave no ${label}, cancel.${example ? ` It looks like this: ${example}` : ''}`;
      return { row, ...field(`address-${name}`, label, about, textInput()) };
    });
    const mismatch = mismatches(request, {
      again: 'This is not what the request says. Look for a typing mistake.',
      ended: `What you typed is not what the request says. ${SWAPPED}`,
    });
    /** The typed addresses as they are saved. One that is not the request's is a Refusal 'mismatch'. */
    async function typedAddresses() {
      const typed = {};
      for (const { row, input } of addresses) {
        const value = WORDS.asSaved(row, input.value);
        if (!value) throw incomplete(`Enter the ${row.label}.`, input);
        typed[row.name] = value;
      }
      const wrong = addresses.find(({ row }) => typed[row.name] !== fields[row.name]);
      if (wrong) {
        wrong.input.focus();
        await mismatch(JSON.stringify(typed));
        throw new Refusal('mismatch');
      }
      return typed;
    }

    // Its secrets: a saved one stays while nothing that it is bound to changes.
    const isKept = ({ name, bound }) =>
      savedSecrets.includes(name) &&
      bound.every(item => (before?.fields[item] ?? '') === (fields[item] ?? ''));
    const secrets = service.secrets
      .filter(({ showWhen }) => !showWhen || fields[showWhen.field] === showWhen.equals)
      .map(row => {
        const kept = isKept(row);
        const isOptional = !kept && before !== null && savedSecrets.length === 0;
        const about = isOptional
          ? 'None is saved. Leave it empty to save the connection without one.'
          : `It goes to ${service.label} and is saved encrypted, for ${organization.name}. It is not shown again. The desktop apps of its administrators and analysts receive it when they use the connection.`;
        const control = field(`secret-${row.name}`, row.label, about, secretInput(row));
        return { row, kept, isOptional, ...control };
      });
    const replaceable = secrets.filter(({ kept }) => kept).map(({ row }) => row.label);
    const replace =
      enabled && replaceable.length
        ? tickBox('replace-secret', `Replace the saved ${replaceable.join(' and ')}`)
        : null;
    const isAsked = ({ kept }) => !kept || Boolean(replace?.input.checked);
    const typedSecrets = () => {
      const typed = {};
      for (const { row, isOptional, input, ...rest } of secrets) {
        if (!isAsked(rest)) continue;
        const { read, isValid, words } = FORMATS[row.format];
        const value = read(input.value);
        if (!value && isOptional) continue;
        if (!value) throw incomplete(`Enter the ${row.label}.`, input);
        if (!isValid(value)) throw incomplete(`This is not a ${row.label}. ${words}`, input);
        typed[row.name] = value;
      }
      return typed;
    };
    const isNewSecret = () =>
      secrets.some(item => isAsked(item) && (!item.isOptional || item.input.value !== ''));
    const asksNow = () => asks[isNewSecret() ? 'newSecret' : 'savedSecret'];

    // The model of a model service, unless the request names one.
    const picker =
      enabled && asks.savedSecret.choosesModel
        ? modelPicker({ request, service, fields, typedAddresses, typedSecrets, refresh })
        : null;

    const ticks = ticksOf(details, tickNames(asks.savedSecret, asks.newSecret));
    const tick = name => ticks.rows.get(name)?.input;
    const losesWeb = text('The web app can then no longer review with this model.', 'warning');
    function refresh() {
      for (const item of secrets) item.box.hidden = !isAsked(item);
      const names = tickNames(asksNow());
      for (const [name, { box, input }] of ticks.rows) {
        box.hidden = !names.includes(name);
        input.disabled = box.hidden;
      }
      const use = tick('useForOrganization');
      const web = tick('allowWeb');
      const hasModel = Boolean(fields.model || picker?.chosen());
      if (use && !hasModel) use.disabled = true;
      if (use?.disabled) use.checked = false;
      if (web && !isModel && !use?.checked) web.disabled = true;
      if (web?.disabled) web.checked = false;
      losesWeb.hidden = !(isModel && model?.allowedOnWeb && isNewSecret() && !web?.checked);
    }
    const inputs = [...secrets, ...ticks.rows.values(), ...(replace ? [replace] : [])];
    for (const { input } of inputs)
      for (const name of ['input', 'change']) input.addEventListener(name, refresh);
    for (const { input } of secrets) input.addEventListener('input', () => picker?.reset());
    refresh();

    return {
      content: [
        ...addresses.map(({ box }) => box),
        ...(replace ? [replace.box] : []),
        ...secrets.map(({ box }) => box),
        ...(picker ? [picker.box] : []),
        ...ticks.boxes,
        losesWeb,
      ],
      async choices() {
        const typed = await typedAddresses();
        typedSecrets();
        const chosen = picker?.toSend();
        // Without a model it could not stay the organization's.
        if (picker && isModel && !chosen)
          throw incomplete('Choose a model, or cancel.', picker.input);
        ticks.require(asksNow().required.filter(name => name !== 'replaceSecret'));
        return {
          ...(addresses.length ? { typed } : {}),
          ...(chosen ? { model: chosen } : {}),
          ...(replace?.input.checked ? { replaceSecret: true } : {}),
          ...ticks.chosen(),
        };
      },
      secrets: typedSecrets,
    };
  };

  /** A text on one line that can be seen whole, as the project takes one. Some gateways use spaces. */
  const MODEL_ID = /^[^\p{Cc}\p{Cf}\p{Zl}\p{Zp}]{1,200}$/u;
  /**
   * The models that the typed or saved key can use: { box, input, chosen(), toSend(), reset() }.
   * chosen() is '' as long as there is none; toSend() is the same, and refuses an ID that is not one.
   */
  function modelPicker({ request, service, fields, typedAddresses, typedSecrets, refresh }) {
    // Only Threatlint's own form asks whether a deployment is a Claude model.
    if (service.fields.some(({ name }) => name === 'family') && !fields.family) {
      const words =
        'It has no model yet. To choose one, cancel and enter its deployment name in Threatlint, under More options.';
      const none = () => '';
      return { box: text(words, 'quiet'), input: null, chosen: none, toSend: none, reset() {} };
    }
    const select = el('select');
    const said = text('', 'quiet');
    said.setAttribute('role', 'status');
    const manual = field(
      'model-id',
      'Model ID',
      `As ${service.label} writes it.`,
      textInput({ maxLength: 200 }),
    );
    let loads = 0;
    let ready = () => {};
    function fill(models, first) {
      const none = el('option', '', first);
      none.value = '';
      const options = models.map(({ id, name }) => {
        const option = el('option', '', name && name !== id ? `${name} (${id})` : id);
        option.value = id;
        return option;
      });
      select.replaceChildren(none, ...options);
      select.value = '';
      select.disabled = !models.length;
    }
    function reset() {
      loads += 1;
      fill([], 'Load the models to choose one');
      said.textContent = '';
      ready();
      refresh();
    }
    const load = button('Load models', '', async () => {
      request.say('');
      const current = ++loads;
      ready = busy(load);
      /** To what comes next, when the person is still where they were. */
      const goOn = control => {
        if ([document.body, load].includes(document.activeElement)) control.focus();
      };
      try {
        const body = { typed: await typedAddresses(), secrets: typedSecrets() };
        said.textContent = 'Loading models…';
        const answer = await askService({
          ...{ action: 'models', request: request.details.id },
          ...body,
        });
        if (current !== loads) return;
        fill(answer.models, answer.models.length ? 'Choose a model' : 'No model is listed');
        manual.box.hidden = !answer.manual && answer.models.length > 0;
        const count = answer.models.length;
        said.textContent = count
          ? `${count === 1 ? '1 model is' : `${count} models are`} listed. Choose one.`
          : 'No model is listed. Enter the model ID instead.';
        goOn(count ? select : manual.input);
      } catch (refused) {
        if (!(refused instanceof Refusal)) throw refused;
        if (current !== loads || refused.code === 'mismatch') return;
        said.textContent = '';
        if (refused.code === 'incomplete') request.say(refused.message);
        else if (refused.code === 'not_listed') {
          manual.box.hidden = false;
          request.say('The models could not be listed. Check the key, or enter the model ID.');
        } else await request.refuse(refused);
      } finally {
        if (current === loads) ready();
        refresh();
      }
    });
    const list = field('model', 'Model', 'The model of the reviews with this connection.', select);
    list.box.append(actions(load), said);
    manual.box.hidden = true;
    for (const input of [select, manual.input])
      for (const name of ['input', 'change']) input.addEventListener(name, () => refresh());
    fill([], 'Load the models to choose one');
    const named = () => (manual.box.hidden ? '' : manual.input.value.trim()) || select.value;
    const isWrong = () => named() !== '' && !MODEL_ID.test(named());
    const chosen = () => (isWrong() ? '' : named());
    return {
      box: el('div', '', list.box, manual.box),
      get input() {
        return select.disabled ? load : select;
      },
      chosen,
      toSend() {
        if (isWrong())
          throw incomplete(
            `This model ID has signs in it that cannot be seen. Enter it as ${service.label} writes it.`,
            manual.box.hidden ? select : manual.input,
          );
        return chosen();
      },
      reset,
    };
  }

  // ── A member ─────────────────────────────────────────────────────────────────────────────────

  PARTS.confirm_member = request => {
    const { member } = request.details;
    const warning = text(
      'Do not take this from the Threatlint web app. Ask the person, in a way you trust, for their GitHub username or account number.',
      'warning',
    );
    const asked = field(
      'account',
      'GitHub username or account number',
      'The person finds the number on this page, opened without a request.',
      textInput({ maxLength: 101 }),
    );
    const profile = el('div');
    let account = null;
    let finds = 0;
    let ready = () => {};
    function forget() {
      finds += 1;
      account = null;
      profile.replaceChildren();
      request.setLabel('', false);
      ready();
    }
    const mismatch = mismatches(request, {
      again:
        'This is not the account that the request is about. Look for a typing mistake, and ask the person again.',
      ended: `The account you entered is not the one that the request is about. ${SWAPPED}`,
    });
    const FAILED = {
      no_account:
        'GitHub does not show this account to you, so it cannot be confirmed here. Look for a typing mistake. An administrator who can see it on GitHub has to do it.',
      signed_out: `Your sign-in on this page has ended. ${AGAIN}`,
    };
    const find = button('Show the account', '', async () => {
      forget();
      request.say('');
      const typed = asked.input.value.trim();
      const path = NUMBER.test(typed)
        ? `/user/${typed}`
        : USERNAME.test(typed)
          ? `/users/${encodeURIComponent(USERNAME.exec(typed)[1])}`
          : '';
      if (!path) {
        request.say('Enter a GitHub username, such as octocat, or the number of an account.');
        asked.input.focus();
        return;
      }
      const current = finds;
      ready = busy(find);
      try {
        const found = await github(path);
        if (current !== finds) return;
        if (found.type !== 'User') {
          request.say(`@${found.login} is not a person on GitHub, so it cannot be confirmed.`);
          return;
        }
        account = found;
        const heading = el('h2', '', 'This is what GitHub says');
        heading.tabIndex = -1;
        profile.replaceChildren(heading, ...profileOf(found));
        request.setLabel(`Yes, this is the person: ${member.role}`);
        // It was not there when the button was pressed, so somebody who cannot see it is taken to it.
        heading.focus();
        startGuard();
      } catch (refused) {
        if (!(refused instanceof Refusal)) throw refused;
        if (current === finds)
          request.say(FAILED[refused.code] ?? 'GitHub does not answer for now. Try again later.');
      } finally {
        if (current === finds) ready();
      }
    });
    function profileOf({ id, login, name, created_at: madeAt }) {
      const picture = el('img');
      Object.assign(picture, { alt: '', width: 72, height: 72 });
      picture.src = `https://avatars.githubusercontent.com/u/${id}?s=144`;
      const link = el('a', '', 'Open the profile on GitHub');
      Object.assign(link, { target: '_blank', rel: 'noopener noreferrer' });
      link.href = `https://github.com/${encodeURIComponent(login)}`;
      const facts = el('div', '', el('p', '', el('strong', '', name || login)));
      facts.append(
        text(`@${login}, GitHub account ${id}`),
        text(`The account was made on ${dayOf(madeAt)}.`),
        el('p', '', link),
      );
      return [
        el('div', 'account', picture, facts),
        text('Is this the person you asked, and not somebody with a similar name?'),
      ];
    }
    asked.input.addEventListener('input', forget);
    const added = `${personOf(member.addedBy)} added this member on ${dayOf(member.addedAt)}. For somebody added in the web app this is only its server’s word.`;
    return {
      isLater: true,
      content: [warning, text(added, 'quiet'), asked.box, actions(find), profile],
      choices: () => ({ typed: { member: String(account.id) } }),
      async refused({ code }) {
        if (code !== 'invalid') return false;
        const { id } = account;
        forget();
        await mismatch(String(id));
        return true;
      },
    };
  };

  // ── Without a request ────────────────────────────────────────────────────────────────────────

  function openWithoutRequest() {
    show(
      'Your GitHub account number',
      text(
        'An administrator who confirms you in Threatlint asks for it. Sign in with GitHub, and this page shows it.',
      ),
      text('To confirm something yourself, open its link in Threatlint again.', 'quiet'),
      actions(button('Sign in with GitHub', 'confirm', () => void signIn(''))),
    );
  }
  async function showNumber() {
    try {
      const { login, id } = await github('/user');
      await finish(
        `You are @${login}`,
        `Your GitHub account number is ${id}. Tell this to the administrator yourself.`,
      );
    } catch {
      await signOut();
      signInFailed('', 'GitHub did not say who you are. Try again.');
    }
  }

  // ── The start ────────────────────────────────────────────────────────────────────────────────

  async function start() {
    const fragment = location.hash.slice(1);
    const query = new URLSearchParams(location.search);
    const saved = takeSaved();
    history.replaceState(null, '', '/');
    if (query.has('code') || query.has('error')) {
      const code = query.get('code') ?? '';
      if (!saved) signInFailed('', 'This sign-in was not started in this tab, so it was not used.');
      else if (CODE.test(code)) await exchange(code, saved);
      else signInFailed(saved.id, 'The sign-in was cancelled or did not finish.');
    } else if (UUID.test(fragment)) await signIn(fragment);
    else if (fragment)
      signInFailed('', 'This address is not complete. Open the link in Threatlint again.');
    else openWithoutRequest();
  }
  // A link to another request that is opened in this tab only changes what is behind the #.
  window.addEventListener('hashchange', () => location.reload());
  void start();
})();
