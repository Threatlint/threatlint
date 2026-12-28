'use strict';

/**
 * Builds the confirmation page (web/confirm/), and tells whether the published one is what this source
 * makes. The host that publishes it runs the first form, so it needs nothing but Node:
 *
 *   node web/scripts/confirm-page.cjs --out dist-confirm
 *   node web/scripts/confirm-page.cjs --check https://confirm.example.com/
 *
 * Both read the library's project from THREATLINT_SUPABASE_URL (with THREATLINT_SUPABASE_ALLOWED_HOSTS
 * for a domain of its own) and THREATLINT_SUPABASE_PUBLISHABLE_KEY. Both are public: they are in the
 * page. Any other key is refused.
 *
 * The page is every file of web/confirm/, a copy of web/public/confirmation-words.js, config.js with the
 * project, and _headers, in which {{PROJECT}} becomes the project.
 *
 * --check asks for each file and compares its bytes and the headers of _headers (.github/workflows/
 * confirm-page.yml). A host needs some minutes after a push, so it asks again before it says that they
 * differ. It exits 1 then, and names the files.
 *
 * Messages are GitHub workflow commands. None echoes the URL or the key: a secret that was put into the
 * wrong place must not reach a public log.
 */

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { projectUrl, confirmPage, PUBLISHABLE_KEY } = require('../lib/shared-library/config.cjs');

const SOURCE = path.join(__dirname, '../confirm');
const WORDS = path.join(__dirname, '../public/confirmation-words.js');
const HEADERS = '_headers';
const TIMINGS = Object.freeze({ attempts: 20, restMs: 30_000, timeoutMs: 30_000 });
const MESSAGES = Object.freeze({
  usage: 'Usage: node web/scripts/confirm-page.cjs --out <folder> | --check <https address>',
  url: 'THREATLINT_SUPABASE_URL must be the address of the Supabase project, https://<project>.supabase.co.',
  key: "THREATLINT_SUPABASE_PUBLISHABLE_KEY must be the project's publishable key (sb_publishable_…).",
});

/** The files of the page, by name: a Map of Buffers. Throws an Error with one of MESSAGES. */
function confirmPageFiles(env) {
  const project = projectUrl(String(env.THREATLINT_SUPABASE_URL ?? '').trim(), env);
  if (project.error) throw new Error(MESSAGES.url);
  const key = String(env.THREATLINT_SUPABASE_PUBLISHABLE_KEY ?? '').trim();
  if (!PUBLISHABLE_KEY.test(key)) throw new Error(MESSAGES.key);
  const files = new Map(
    fs.readdirSync(SOURCE).map(name => [name, fs.readFileSync(path.join(SOURCE, name))]),
  );
  files.set(path.basename(WORDS), fs.readFileSync(WORDS));
  const config = JSON.stringify({ url: project.url, key });
  files.set(
    'config.js',
    Buffer.from(`'use strict';\nwindow.ThreatlintConfirmConfig = Object.freeze(${config});\n`),
  );
  const headers = files.get(HEADERS).toString('utf8').replaceAll('{{PROJECT}}', project.url);
  return files.set(HEADERS, Buffer.from(headers));
}

/** The headers that every answer of the page has: [[name, value]]. */
const headersOf = files =>
  files
    .get(HEADERS)
    .toString('utf8')
    .split('\n')
    .filter(line => line.startsWith('  '))
    .map(line => line.trim().split(/: (.*)/s, 2));

/** What is wrong with one published file, or ''. */
async function differenceOf(name, { files, address, fetch, timeoutMs }) {
  // The host answers a page's own file name with a redirect to its folder.
  const url = new URL(name === 'index.html' ? '/' : name, address);
  try {
    const response = await fetch(url, {
      ...{ redirect: 'manual', cache: 'no-store', signal: AbortSignal.timeout(timeoutMs) },
    });
    if (response.status !== 200) return `HTTP ${response.status}`;
    const wrong = headersOf(files).find(
      ([header, value]) => response.headers.get(header) !== value,
    );
    if (wrong) return `another ${wrong[0]}`;
    const bytes = Buffer.from(await response.arrayBuffer());
    return bytes.equals(files.get(name)) ? '' : 'other content';
  } catch {
    return 'no answer';
  }
}

/** The files of the published page that are not those: [`<name>: <what>`]. */
async function differences(files, address, { fetch = globalThis.fetch, ...timings } = {}) {
  const { attempts, restMs, timeoutMs } = { ...TIMINGS, ...timings };
  const names = [...files.keys()].filter(name => name !== HEADERS);
  for (let attempt = 1; ; attempt += 1) {
    const found = await Promise.all(
      names.map(async name => [
        name,
        await differenceOf(name, { files, address, fetch, timeoutMs }),
      ]),
    );
    const wrong = found.filter(([, what]) => what).map(([name, what]) => `${name}: ${what}`);
    if (!wrong.length || attempt >= attempts) return wrong;
    await delay(restMs);
  }
}

/** Runs the script: { code, lines }. */
async function main({ argv, env, cwd = process.cwd(), ...check }) {
  const [form, value] = argv;
  const address = form === '--check' && value ? confirmPage(value) : null;
  if (argv.length !== 2 || !value || !(form === '--out' || address))
    return { code: 1, lines: [`::error::${MESSAGES.usage}`] };
  let files;
  try {
    files = confirmPageFiles(env);
  } catch (error) {
    return { code: 1, lines: [`::error::${error.message}`] };
  }
  if (address) {
    const wrong = await differences(files, address, check);
    return wrong.length
      ? {
          code: 1,
          lines: wrong.map(
            line => `::error::The published confirmation page is not this source. ${line}`,
          ),
        }
      : { code: 0, lines: ['The published confirmation page is this source.'] };
  }
  const folder = path.resolve(cwd, value);
  fs.mkdirSync(folder, { recursive: true });
  for (const [name, bytes] of files) fs.writeFileSync(path.join(folder, name), bytes);
  return { code: 0, lines: [`The confirmation page: ${files.size} files.`] };
}

if (require.main === module)
  main({ argv: process.argv.slice(2), env: process.env }).then(({ code, lines }) => {
    for (const line of lines) process.stdout.write(`${line}\n`);
    process.exitCode = code;
  });

module.exports = { main, confirmPageFiles, headersOf, MESSAGES };
