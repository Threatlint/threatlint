/**
 * The confirmation page's entrance of the credential service (deploy/supabase/organizations-contract.md
 * §19): it seals the secrets that a person types there, for the connection that their request saves, and
 * lists the models that a key can use.
 *
 *   createPageCredentialService({ projectUrl, pageOrigin, key, previousKeys, fetchImpl }) -> handle(request)
 *     pageOrigin          the origin of the page (web/confirm), the only one that is answered
 *     key, previousKeys   those of ../threatlint-credentials/service.mjs
 *
 * POST, JSON in and out, with the person's own access token and the project's publishable key:
 *
 *   { action: 'models', request, typed, secrets }
 *       -> { models: [{ id, name }], manual }: what the typed key can use, or without one the saved key.
 *       manual says that the service cannot name them all. typed is what choices.typed is for confirm
 *   { action: 'confirm', request, choices, secrets: { <name>: <text> } }
 *       -> { id, kind, state, until }, as threatlint_confirm answers
 *
 * It decides nothing about people. What a request is about is read from the database, as the caller, and
 * a refusal is answered as the database gave it. A secret is sealed for the organization, the connection
 * and the address of that answer. A caller that names others changes nothing.
 *
 * The list is asked for at an address that a person typed, or at the service's own. So nothing goes out
 * before all of the address was typed; an address of their own is https with a name, never a number or a
 * redirect; and whatever fails there is told in one sentence, not_listed. No answer, error or log line holds a secret.
 */
import { BINDINGS } from '../threatlint-credentials/bindings.mjs';
import {
  Refusal,
  answered,
  askDatabase,
  callerHeaders,
  createKeyReader,
  invalid,
  openSecrets,
  readBody,
  refuse,
  requirePost,
  sealSecrets,
} from '../threatlint-credentials/service.mjs';
import { ADDRESSES, DAYBREAK_BLUE, bedrockModelFamily, listedModels } from './models.mjs';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const REGION = /^[a-z]{2,5}(?:-[a-z0-9]+)+-\d{1,2}$/;
/** A key as it is put in a header. */
const KEY = /^[\x21-\x7e]{1,8192}$/;
const LIST_MS = 8000;
const MAX_LIST_BYTES = 1024 * 1024;
const MAX_MODELS = 2000;
const MAX_NAME = 200;

const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
/** Not a 502 or 504: a proxy before the function may put a page of its own in the place of those. */
const notListed = () =>
  refuse('not_listed', 'the models could not be listed; check the key, or enter the model ID', 422);

/** The origin of an https address without a path, or null. */
function originOf(address) {
  try {
    const { protocol, origin, href } = new URL(address);
    return protocol === 'https:' && href === `${origin}/` ? origin : null;
  } catch {
    return null;
  }
}

/** An address that somebody typed: https, and a host with a public kind of name. */
function publicAddress(address) {
  let url;
  try {
    url = new URL(address);
  } catch {
    throw notListed();
  }
  // The parser writes every form of an IPv4 address as four numbers, and IPv6 in brackets.
  const labels = url.hostname.replace(/\.$/, '').split('.');
  const isName =
    labels.length > 1 &&
    /^[a-z][a-z0-9-]*$/.test(labels.at(-1)) &&
    !['localhost', 'local', 'internal'].includes(labels.at(-1));
  if (url.protocol !== 'https:' || !isName || url.username || url.password) throw notListed();
  if (url.search || url.hash || /[?#]/.test(address)) throw notListed();
  return address.replace(/\/+$/, '');
}

/** The JSON that is at url; it stops reading at the limit, whatever length was declared. */
async function readList(fetchImpl, url, headers) {
  const response = await fetchImpl(url, {
    headers: { Accept: 'application/json', ...headers },
    redirect: 'error',
    signal: AbortSignal.timeout(LIST_MS),
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw notListed();
  }
  const decoder = new TextDecoder();
  let size = 0;
  let text = '';
  for await (const chunk of response.body ?? []) {
    size += chunk.length;
    if (size > MAX_LIST_BYTES) throw notListed();
    text += decoder.decode(chunk, { stream: true });
  }
  return JSON.parse(text + decoder.decode());
}

/** What the key can use at the service of these fields: { models, manual }. */
async function modelsOf(fetchImpl, { provider, fields }, key) {
  const isBedrock = provider === 'bedrock';
  if (isBedrock && (!REGION.test(fields.region) || fields.region.startsWith('cn-')))
    throw notListed();
  const own = provider === 'claude' && fields.baseUrl ? publicAddress(fields.baseUrl) : null;
  const address = isBedrock
    ? `https://bedrock-mantle.${fields.region}.api.aws/v1`
    : (own ?? ADDRESSES[provider]);
  if (!address || !KEY.test(key)) throw notListed();
  let listed;
  try {
    listed = await listedModels(
      isBedrock ? 'bedrock-models' : provider,
      { address, key },
      {
        read: (url, headers) => readList(fetchImpl, url, headers),
        modelFamily: bedrockModelFamily,
      },
    );
  } catch {
    // What failed could name the key or the network, so it is neither told nor logged.
    throw notListed();
  }
  const clean = text => String(text).split(key).join('[REDACTED]').slice(0, MAX_NAME);
  return {
    models: [...(isBedrock && fields.region === 'us-east-2' ? [DAYBREAK_BLUE] : []), ...listed]
      .slice(0, MAX_MODELS)
      .map(({ id, name }) => ({ id: clean(id), name: clean(name) })),
    // Bedrock lists its other models, but not Claude.
    manual: isBedrock,
  };
}

export function createPageCredentialService({
  projectUrl,
  pageOrigin,
  key,
  previousKeys = '',
  fetchImpl = globalThis.fetch,
}) {
  const requireKeys = createKeyReader(key, previousKeys);
  const page = originOf(pageOrigin);

  const ask = (request, name, args) =>
    askDatabase({ projectUrl, fetchImpl }, callerHeaders(request), name, args);

  /** What the caller's request to save a connection says; the database refuses one that is not theirs. */
  async function readRequest(request, id) {
    const details = await ask(request, 'threatlint_confirmation', { p_request: id });
    if (details?.kind !== 'save_connection')
      throw invalid('only a connection that is saved has a secret');
    return details;
  }

  async function models(request, { request: id, typed = {}, secrets = {} }) {
    if (!isObject(typed) || !isObject(secrets)) throw invalid('the request is not complete');
    const keys = await requireKeys();
    const { state, asks, connection, organization } = await readRequest(request, id);
    const { provider, fields } = connection;
    if (state !== 'waiting')
      throw refuse('conflict', 'this request has its answer or is too old; ask for it again');
    if (BINDINGS[provider]?.kind !== 'model')
      throw invalid('this request has no models to choose from');
    const names = asks.savedSecret.typed;
    if (
      Object.keys(typed).length !== names.length ||
      names.some(name => !Object.hasOwn(typed, name) || typed[name] !== fields[name])
    )
      throw invalid('what was entered is not what this request says');
    // Its key cannot ask Microsoft Foundry for the deployments, so their names are typed.
    if (provider === 'foundry') return { models: [], manual: true };
    if (Object.keys(secrets).length) {
      if (Object.keys(secrets).length > 1 || typeof secrets.apiKey !== 'string')
        throw invalid('a model service has one secret, its API key');
      return modelsOf(fetchImpl, connection, secrets.apiKey);
    }
    const used = await ask(request, 'threatlint_confirmation_secrets', { p_request: id });
    const saved = await openSecrets(keys, organization.id, used);
    // The database gives it only while the address stays. This is the service that sends it.
    const bound = BINDINGS[provider].secrets.apiKey;
    if (
      used.provider !== provider ||
      bound.some(name => (used.fields[name] ?? '') !== (fields[name] ?? ''))
    )
      throw invalid('this request has no saved key to use; enter the key');
    return modelsOf(fetchImpl, connection, saved.apiKey);
  }

  async function confirm(request, { request: id, choices = {}, secrets }) {
    if (!isObject(choices)) throw invalid('the request is not complete');
    const keys = await requireKeys();
    const { connection, organization } = await readRequest(request, id);
    const { id: integration, provider, fields } = connection;
    const sealed = await sealSecrets(keys, {
      ...{ organization: organization.id, integration, provider, fields, secrets },
    });
    return ask(request, 'threatlint_confirm', {
      ...{ p_request: id, p_choices: choices, p_secrets: sealed },
    });
  }

  const ACTIONS = { models, confirm };

  async function run(request) {
    if (!page) throw refuse('not_configured', 'the address of the confirmation page is not set', 503);
    if (request.headers.get('origin') !== page)
      throw new Refusal(403, { code: '42501', message: 'forbidden: only for the confirmation page' });
    requirePost(request);
    callerHeaders(request);
    const body = await readBody(request);
    if (!Object.hasOwn(ACTIONS, String(body.action))) throw invalid('this action is not known');
    if (typeof body.request !== 'string' || !UUID.test(body.request))
      throw invalid('the request for a confirmation is missing');
    return ACTIONS[body.action](request, body);
  }

  return async function handle(request) {
    const isPage = page !== null && request.headers.get('origin') === page;
    const isPreflight = isPage && request.method === 'OPTIONS';
    const response = isPreflight
      ? new Response(null, { status: 204 })
      : await answered(() => run(request));
    response.headers.set('Vary', 'Origin');
    if (isPage) response.headers.set('Access-Control-Allow-Origin', page);
    if (isPreflight) {
      response.headers.set('Access-Control-Allow-Methods', 'POST');
      response.headers.set('Access-Control-Allow-Headers', 'authorization, apikey, content-type');
      response.headers.set('Access-Control-Max-Age', '600');
    }
    return response;
  };
}
