'use strict';

/**
 * Where the web app keeps its organizations. THREATLINT_WEB_ORGANIZATIONS is 'auth0' (also when it is not
 * set) or 'supabase': the list the desktop app uses too, in the team library's Supabase project.
 *
 * webOrganizationsConfig(env) answers null for 'auth0', and for 'supabase'
 *   { url, key, host, confirmUrl, database }
 *     url, key, host   the project and its publishable key (shared-library/config.cjs)
 *     confirmUrl       the address of its confirmation page, or null: then nobody is confirmed and no
 *                      connection changed in the web app
 *     database         the pool options of the login threatlint_gateway, from
 *                      THREATLINT_ORGANIZATIONS_DATABASE_URL (deploy/supabase/README.md, "Connect the web
 *                      gateway")
 *
 * It throws, naming the setting and never its value, when one is missing or not usable, and when
 * THREATLINT_SUPABASE_SECRET_KEY is set: with the secret key of the organizations' project, whoever has this
 * server would have every key saved there. The database URL
 * holds a password, and whoever has it can act as any member of every organization:
 * - it must name the login threatlint_gateway, which can do nothing but call the gateway's functions
 * - it must check the server's certificate and name (sslmode=verify-full), except on this computer
 * - it may carry no other option: `pg` lets those of a URL replace the host, the user and the time limits
 */
const fs = require('node:fs');
const path = require('node:path');
const { sharedLibraryConfig } = require('../shared-library/config.cjs');

const ORGANIZATIONS_ENV = 'THREATLINT_WEB_ORGANIZATIONS';
const DATABASE_URL_ENV = 'THREATLINT_ORGANIZATIONS_DATABASE_URL';
const SECRET_KEY_ENV = 'THREATLINT_SUPABASE_SECRET_KEY';
/** A pooler of Supabase wants the project's ref after the login's name. */
const LOGIN = /^threatlint_gateway(?:\.[a-z0-9]{1,64})?$/;
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);
/** The pooler's port for single transactions: a session's time limits do not last there. */
const TRANSACTION_PORT = '6543';
const MAX_CERTIFICATE_BYTES = 1024 * 1024;

const refused = problem => new Error(`Check ${DATABASE_URL_ENV}: ${problem}`);

function certificate(file) {
  if (!path.isAbsolute(file)) throw refused('sslrootcert must be an absolute path');
  let text = '';
  try {
    if (fs.statSync(file).size <= MAX_CERTIFICATE_BYTES) text = fs.readFileSync(file, 'utf8');
  } catch {
    throw refused('the file of sslrootcert cannot be read');
  }
  if (!text.includes('-----BEGIN CERTIFICATE-----'))
    throw refused('the file of sslrootcert holds no certificate in PEM form');
  return text;
}

/** The value of the option name, which may be there once, or null. */
function optionOf(params, name) {
  const values = params.getAll(name);
  if (values.length > 1) throw refused(`${name} is there more than once`);
  return values[0] ?? null;
}

function sslOf({ searchParams, hostname }) {
  for (const name of searchParams.keys())
    if (name !== 'sslmode' && name !== 'sslrootcert')
      throw refused('it may have no option but sslmode and sslrootcert');
  const mode = optionOf(searchParams, 'sslmode');
  const file = optionOf(searchParams, 'sslrootcert');
  if (mode === null && file === null && LOOPBACK.has(hostname)) return false;
  if (mode !== 'verify-full') throw refused('it must end with sslmode=verify-full');
  return { rejectUnauthorized: true, ...(file === null ? {} : { ca: certificate(file) }) };
}

/** The pool options that text, a postgres:// URL, names. */
function databaseOptions(text) {
  let url;
  let user;
  let password;
  let database;
  try {
    url = new URL(text);
    [user, password] = [url.username, url.password].map(decodeURIComponent);
    database = decodeURIComponent(url.pathname.slice(1));
  } catch {
    throw refused('it is not a valid URL');
  }
  if (!['postgres:', 'postgresql:'].includes(url.protocol))
    throw refused('it must start with postgresql://');
  if (!url.hostname || !database || url.hash)
    throw refused('it must name a host and a database, and nothing after the options');
  if (!LOGIN.test(user)) throw refused('it must sign in as threatlint_gateway');
  if (!password) throw refused('it must have the password of threatlint_gateway');
  if (url.port === TRANSACTION_PORT)
    throw refused(`use the session pooler (port 5432), not port ${TRANSACTION_PORT}`);
  return {
    host: url.hostname.replace(/^\[|\]$/g, ''),
    port: Number(url.port || 5432),
    user,
    password,
    database,
    ssl: sslOf(url),
  };
}

function webOrganizationsConfig(env = process.env) {
  const where = String(env[ORGANIZATIONS_ENV] || 'auth0').trim();
  if (where === 'auth0') return null;
  if (where !== 'supabase') throw new Error(`${ORGANIZATIONS_ENV} must be auth0 or supabase`);
  const project = sharedLibraryConfig(env);
  if (!project)
    throw new Error(
      `${ORGANIZATIONS_ENV}=supabase needs THREATLINT_SUPABASE_URL and THREATLINT_SUPABASE_PUBLISHABLE_KEY`,
    );
  if (project.error) throw new Error(project.error);
  // It would open and change everything there, past every check. Nothing here uses it.
  if (String(env[SECRET_KEY_ENV] || '').trim())
    throw new Error(
      `${ORGANIZATIONS_ENV}=supabase does not start with ${SECRET_KEY_ENV}: a web app that shares the organizations must not have the project's secret key. Remove it from the settings of this server (docs/web-app.md).`,
    );
  const text = String(env[DATABASE_URL_ENV] || '').trim();
  if (!text) throw new Error(`${ORGANIZATIONS_ENV}=supabase needs ${DATABASE_URL_ENV}`);
  const { url, key, host, confirmUrl = null } = project;
  return { url, key, host, confirmUrl, database: databaseOptions(text) };
}

module.exports = { webOrganizationsConfig, ORGANIZATIONS_ENV, DATABASE_URL_ENV };
