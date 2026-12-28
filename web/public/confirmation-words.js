'use strict';

// What a confirmation is called and what it does, in words, once for every page that says it: the
// dialog of both apps (confirmation.js) and the confirmation page (web/confirm/confirm.js), which is on
// a host of its own and is built with a copy of this file (web/scripts/confirm-page.cjs). The kinds are
// those of confirmation_kind() in deploy/supabase/migrations/0013_threatlint_confirmations.sql.
//
//   KINDS                      the kinds
//   titleOf(kind)              what is confirmed, for a page that knows only the kind
//   titleOf(kind, details, services)   the same for this request
//   doneOf(kind)               what is said once it was confirmed
//   buttonOf(details)          what the button says that confirms it
//   linesOf(details, services) what it does, one sentence each
//   valuesOf(details, services) { title, rows }: what the request or the library says of the connection.
//                              A row is { label, value, was, words }: value and was are texts of others,
//                              words this file's own, and each may be missing
//   isKnown(details, services) whether every choice in a save is one that the service has
//   asSaved(field, typed)      a typed value of a field in that table as the app saves it, so that the two
//                              can be compared letter for letter
//   otherName(details, name, services)   the name of an organization, without an address that has to be typed
//   isWider(details)           whether it lets something go to a place, or somebody do something, that
//                              was not so before. The page looks different then
//
// details is what threatlint_confirmation answers about a request, and services the table of
// web/confirm/fields.js. Whoever asked wrote the name and the fields, and may be somebody who took over a
// server. So none of them is ever in a sentence or a title, where it could read as this page's own words:
// each is a row of valuesOf(), which the page draws as data. A new address is in no row either: it has to
// be typed, and where another value says it, UNSAID stands in its place, however it is spelled: whatever
// the page would take for that address when it is copied. Every answer is text and never markup. No
// browser global but window and URL is used.
(window => {
  const WORDS = Object.freeze({
    save_connection: ['Save a connection', 'Connection saved.'],
    remove_connection: ['Remove a connection', 'Connection removed.'],
    default_connection: ['Change the default connection', 'The default connection is changed.'],
    choose_model: ['Change the organization model', 'The organization model is changed.'],
    allow_web_model: [
      'Allow the organization model on the web',
      'The web app may use the organization model now.',
    ],
    confirm_member: ['Confirm a member', 'The member is confirmed.'],
  });
  const wordsOf = kind =>
    Object.hasOwn(WORDS, kind) ? WORDS[kind] : ['Confirm a change', 'The change is made.'];
  const labelOf = (rows, name) => rows.find(row => row.name === name)?.label ?? name;
  /** The table's row of a service, or one that names it by its id. */
  const serviceOf = (services, id) =>
    services?.[id] ?? { label: id, kind: '', fields: [], secrets: [] };
  const UNSAID = '[what you enter below]';
  /** A value of a field as the app's form shows it, or null for a choice that the field does not have. */
  const shownValue = (field, value) =>
    field?.options ? (field.options.find(option => option.value === value)?.label ?? null) : value;
  const LETTER = '[\\p{L}\\p{N}]';
  const escaped = text => text.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&');
  /** The host of an address, or of a piece of one, in the one form that a browser gives it. */
  function hostOf(address) {
    try {
      return new URL(address).hostname;
    } catch {
      return '';
    }
  }
  /** The forms of fields.js, for an address that ends without a slash. */
  const FORMS = {
    /** The API of a GitHub whose web address was typed, as web/lib/github-endpoints.cjs says it. */
    github(address) {
      const { host, pathname } = new URL(address);
      if (pathname !== '/' || host === 'api.github.com' || /^api\..*\.ghe\.com$/.test(host))
        return address;
      return host.endsWith('.ghe.com') ? `https://api.${host}` : `https://${host}/api/v3`;
    },
    /** A server whose API address was typed, as web/lib/scanners.cjs says it. */
    base: address => address.replace(/\/api(?:\/v2)?(?:\/.*)?$/, ''),
  };
  function asSaved({ isUrl, form, isLowerCase }, typed) {
    const value = isLowerCase ? typed.trim().toLowerCase() : typed.trim();
    if (!isUrl) return value;
    try {
      const url = new URL(value);
      const isPlain = !url.username && !url.password && !url.search && !url.hash;
      if (url.protocol !== 'https:' || !isPlain) return value;
      const address = url.href.replace(/\/+$/, '');
      return FORMS[form]?.(address) ?? address;
    } catch {
      return value;
    }
  }
  /** The hosts that can be typed for a saved one: itself, and the one that a form puts api. before. */
  function typedHosts(field, host) {
    const bare = host.replace(/^api\./, '');
    const isTyped = bare !== host && hostOf(asSaved(field, `https://${bare}`)) === host;
    return isTyped ? [host, bare] : [host];
  }
  /**
   * A text of an address without its codes and what cannot be seen, and with plain signs: %67 is a g and
   * 。 a full stop. The letters stay as they were written, as only the browser knows which one it makes of
   * each in a host: a lunate sigma is a σ there, and normalize() makes a ς of it.
   */
  function withPlainSigns(text) {
    const decoded = text.replace(/(?:%[0-9a-f]{2})+/gi, codes => {
      try {
        return decodeURIComponent(codes);
      } catch {
        return codes;
      }
    });
    return decoded
      .replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}\u2800]/gu, '')
      .replace(/[^\p{L}\p{N}\p{M}]/gu, sign => sign.normalize('NFKC'))
      .replaceAll('\u3002', '.');
  }
  /** The same to compare: a full-width G is a g too, and a sigma is one letter, wherever it stands. */
  const readAs = text =>
    withPlainSigns(text).normalize('NFKC').toLowerCase().replaceAll('\u03c2', '\u03c3');
  // What a text has around an address: brackets, quotes and the signs that end a sentence.
  const AROUND = '[\\p{Ps}\\p{Pe}\\p{Pi}\\p{Pf}"\'`*.,;!_~-]+';
  const BEFORE = new RegExp(`^${AROUND}`, 'u');
  const AFTER = new RegExp(`${AROUND}$`, 'u');
  /** Every host that a browser finds in a word or in a piece of it. */
  function hostsIn(word) {
    const pieces = [
      ...word.split(/[^\p{L}\p{N}\p{M}._-]+/u),
      // A browser takes signs in a host that a text has between words, but for these.
      ...word.split(/[#%/:<>?@[\\\]^|]+/),
    ].map(piece => piece.replace(AFTER, ''));
    // Behind https:// such a sign is the host's own.
    pieces.push(...pieces.map(piece => piece.replace(BEFORE, '')));
    pieces.push(...(word.match(/\[[^\]]*\]/g) ?? []));
    return [word, ...[word, ...pieces].map(each => `https://${each}`)].map(hostOf);
  }
  /**
   * What has to be typed, taken out of the other texts: { place(text), sent(text), saved(text) }.
   *   place   of the names of organizations: every word that says the host or the path of a typed address,
   *           in any spelling. A plain word stays, as an organization may be called like its account
   *   sent    of what whoever asked wrote: the same, and every other typed value where it is a word of its
   *           own
   *   saved   of what the library has already, which nobody could write for this request: only a host or
   *           a value that is wholly the typed one. The rest is to be read, as it says what stays
   */
  function unsaid({ connection, asks }, services) {
    // An account that has to be typed is not in the details at all.
    const names = connection ? asks.savedSecret.typed : [];
    const typed = names.map(name => connection.fields[name]);
    const rows = connection ? serviceOf(services, connection.provider).fields : [];
    const places = names.flatMap(name => {
      const value = connection.fields[name];
      const host = /^https?:\/\//i.test(value) ? hostOf(value) : '';
      if (!host) return [];
      const path = readAs(new URL(value).pathname).replace(/^\/|\/+$/g, '');
      // A path of one part is a word like any other without its slash.
      const said = path && `${path.includes('/') ? '' : '/'}${path}`;
      const pathly = said && new RegExp(`(?<!${LETTER})${escaped(said)}(?!${LETTER}|[_-])`, 'u');
      const field = rows.find(row => row.name === name) ?? {};
      return typedHosts(field, host).map(each => ({
        ...{ host: each, isName: /[.:]/.test(each), path: pathly },
      }));
    });
    const words = typed.filter(value => !hostOf(value)).map(escaped);
    const wordly =
      words.length && new RegExp(`(?<!${LETTER})(?:${words.join('|')})(?!${LETTER})`, 'giu');
    function saysPlace(word) {
      const read = readAs(word);
      const found = [word, withPlainSigns(word), read].flatMap(hostsIn);
      return places.some(
        ({ host, isName, path }) =>
          (isName && read.includes(host)) ||
          found.some(each => (isName ? each.includes(host) : each === host)) ||
          (path && path.test(read)),
      );
    }
    const isTyped = text => typed.some(value => readAs(value) === readAs(text));
    const hosts = places.map(({ host, isName }) =>
      isName
        ? `(?<!${LETTER}|[.-])${escaped(host)}(?!${LETTER}|-|\\.${LETTER})`
        : `(?<=//)${escaped(host)}(?!${LETTER}|[.-])`,
    );
    const hostly = hosts.length && new RegExp(hosts.join('|'), 'giu');
    const place = text =>
      places.length ? text.replace(/\S+/g, word => (saysPlace(word) ? UNSAID : word)) : text;
    return {
      place,
      sent: text => (wordly ? place(text).replace(wordly, UNSAID) : place(text)),
      saved(text) {
        if (isTyped(text)) return UNSAID;
        return hostly ? text.replace(hostly, UNSAID) : text;
      },
    };
  }

  /** Whether this save turns off a connection that is on. */
  const turnsOff = ({ enabled, before }) => Boolean(before?.enabled) && !enabled;

  const TITLES = {
    save_connection({ connection }, services) {
      if (!connection.before) return `Add ${serviceOf(services, connection.provider).label}`;
      return turnsOff(connection) ? 'Turn off a connection' : 'Change a connection';
    },
    choose_model: ({ connection, organization }) =>
      connection
        ? 'Choose the model of everybody’s reviews'
        : `Choose no model for ${organization.name}`,
    confirm_member: ({ member }) => `Confirm a member as ${member.role}`,
  };
  const titleOf = (kind, details, services) =>
    details && Object.hasOwn(TITLES, kind) ? TITLES[kind](details, services) : wordsOf(kind)[0];

  const placeLine = ({ provider }, services) =>
    `It goes to ${serviceOf(services, provider).label}.`;
  /** What a save turns on or off, one sentence each. */
  function switchesOf({ enabled, isDefault, before }) {
    const lines = [];
    if (before ? before.enabled !== enabled : !enabled)
      lines.push(enabled ? 'It is turned on.' : 'It is turned off, and nothing uses it then.');
    if (before?.isDefault && !isDefault) lines.push('It is no longer used by default.');
    return lines;
  }

  // ── The values ──

  /** What a save sets or changes, and the parts of an address that stay. */
  function savedRows(details, services) {
    const { connection, asks } = details;
    const { name, fields, before } = connection;
    const { sent, saved } = unsaid(details, services);
    const rowOf = (label, now, old) => ({
      label,
      ...(now ? { value: old === now ? saved(now) : sent(now) } : {}),
      ...(old && old !== now ? { was: saved(old) } : {}),
    });
    const rows = [rowOf('Name', name, before?.name)];
    const table = serviceOf(services, connection.provider).fields;
    const known = table.map(field => field.name);
    // A field that this page's table does not have is shown by its own name, never left out.
    const names = [
      ...known,
      ...Object.keys({ ...before?.fields, ...fields }).filter(field => !known.includes(field)),
    ];
    for (const field of names) {
      const row = table.find(item => item.name === field);
      const label = labelOf(table, field);
      const [was, is] = [before?.fields[field] || '', fields[field] || ''];
      const now = is && shownValue(row, is);
      const changed = rowOf(label, now, was && (shownValue(row, was) ?? was));
      if (was === is) {
        if (is && row?.isAddress) rows.push({ ...changed, words: 'It stays.' });
      } else if (asks.savedSecret.typed.includes(field))
        rows.push({ label, words: 'It is new. You enter it below.' });
      else if (now) rows.push(changed);
      else rows.push({ ...changed, words: is ? 'Not a known value.' : 'It is empty now.' });
    }
    return rows;
  }
  /** What the library says of a connection: its name, every address in it and its model. */
  function libraryRows({ provider, name, fields }, services) {
    const isShown = ({ name: field, isAddress }) =>
      (isAddress || field === 'model') && fields[field];
    return [
      { label: 'Name', value: name },
      ...serviceOf(services, provider)
        .fields.filter(isShown)
        .map(({ name: field, label }) => ({ label, value: fields[field] })),
    ];
  }
  function valuesOf(details, services) {
    const { kind, connection, model } = details;
    if (kind === 'save_connection')
      return { title: 'What Threatlint sent', rows: savedRows(details, services) };
    const rows = connection ? libraryRows(connection, services) : [];
    if (kind === 'choose_model' && model) rows.push({ label: 'The model now', value: model.name });
    return { title: 'The connection', rows };
  }
  const isKnown = ({ kind, connection }, services) =>
    kind !== 'save_connection' ||
    serviceOf(services, connection.provider).fields.every(field => {
      const value = connection.fields[field.name];
      return !value || shownValue(field, value) !== null;
    });

  // ── The sentences ──

  const noModel = organization =>
    `${organization.name} then has no model of its own. Each person’s own model is used.`;

  const LINES = {
    save_connection(details, services) {
      const { connection, organization, model } = details;
      const { label, kind } = serviceOf(services, connection.provider);
      const goes =
        kind === 'model'
          ? `Reviews, with source code, are sent to ${label}.`
          : `Requests and the secret of this connection go to ${label}.`;
      const lines = [...(connection.enabled ? [goes] : []), ...switchesOf(connection)];
      if (connection.isModel)
        lines.push(
          connection.enabled
            ? `This is the model of everybody’s reviews in ${organization.name}.`
            : `This was the model of everybody’s reviews. ${noModel(organization)}`,
          ...(model?.allowedOnWeb ? ['The web app’s server can read its key now.'] : []),
        );
      return lines;
    },
    remove_connection({ connection, organization }, services) {
      return [
        placeLine(connection, services),
        `Its saved secrets are deleted, for every member of ${organization.name}.`,
        ...(connection.isModel
          ? [`This was the model of everybody’s reviews. ${noModel(organization)}`]
          : []),
      ];
    },
    default_connection: ({ connection }, services) => [
      placeLine(connection, services),
      'What names no connection goes to it.',
    ],
    choose_model: ({ connection, organization }, services) =>
      connection
        ? [placeLine(connection, services), 'Everybody’s reviews, with source code, go to it.']
        : [noModel(organization)],
    allow_web_model: ({ connection }, services) => [
      placeLine(connection, services),
      'The web app’s server then receives its key for each review.',
    ],
    confirm_member: ({ member, organization }) => [
      `This person can then use the saved connections and the model of ${organization.name}.`,
      ...(member.role === 'administrator'
        ? ['They can also change where reviews and findings go, and confirm others.']
        : []),
    ],
  };
  const linesOf = (details, services) =>
    Object.hasOwn(LINES, details.kind) ? LINES[details.kind](details, services) : [];

  function isWider({ kind, connection, asks }) {
    if (kind === 'remove_connection') return false;
    if (kind === 'choose_model') return Boolean(connection);
    if (kind !== 'save_connection') return true;
    const { before, enabled, isDefault, isModel } = connection;
    if (!enabled) return false;
    if (!before?.enabled || asks.savedSecret.typed.length > 0 || isModel) return true;
    return isDefault && !before.isDefault;
  }

  const BUTTONS = {
    save_connection({ connection }) {
      if (turnsOff(connection)) return 'Turn off';
      return connection.before ? 'Save the change' : 'Add';
    },
    remove_connection: () => 'Remove',
    default_connection: () => 'Use by default',
    choose_model: ({ connection }) => (connection ? 'Use for everybody' : 'Use no model'),
    allow_web_model: () => 'Allow',
  };
  const buttonOf = details => BUTTONS[details.kind]?.(details) ?? 'Confirm';

  window.ThreatlintConfirmationWords = Object.freeze({
    KINDS: Object.freeze(Object.keys(WORDS)),
    titleOf,
    doneOf: kind => wordsOf(kind)[1],
    buttonOf,
    linesOf,
    valuesOf,
    isKnown,
    isWider,
    asSaved,
    otherName: (details, name, services) => unsaid(details, services).place(name),
  });
})(window);
