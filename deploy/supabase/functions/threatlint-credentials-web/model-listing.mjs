/**
 * The models that a key can use, for the web app's entrance of the credential service (service.mjs): asked
 * for from here, so that neither the key nor the address reaches the network of the web app's server.
 *
 *   modelsOf(fetchImpl, { provider, fields }, key) -> { models: [{ id, name }], manual }
 *     manual says that the service cannot name them all
 *
 * The list is asked for at an address that a person typed, or at the service's own. An address of their
 * own is https with a name, never a number or a redirect; and whatever fails there is told in one
 * sentence, not_listed. No answer, error or log line holds the key.
 */
import { refuse } from '../threatlint-credentials/service.mjs';
import { ADDRESSES, DAYBREAK_BLUE, bedrockModelFamily, listedModels } from './models.mjs';

const REGION = /^[a-z]{2,5}(?:-[a-z0-9]+)+-\d{1,2}$/;
/** A key as it is put in a header. */
const KEY = /^[\x21-\x7e]{1,8192}$/;
const LIST_MS = 8000;
const MAX_LIST_BYTES = 1024 * 1024;
const MAX_MODELS = 2000;
const MAX_NAME = 200;
/** As the database takes for a field of a connection. */
const MAX_ADDRESS = 8192;

/** Not a 502 or 504: a proxy before the function may put a page of its own in the place of those. */
const notListed = () =>
  refuse('not_listed', 'the models could not be listed; check the key, or enter the model ID', 422);

/** An address that somebody typed: https, and a host with a public kind of name. */
function publicAddress(address) {
  if (address.length > MAX_ADDRESS) throw notListed();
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
export async function modelsOf(fetchImpl, { provider, fields }, key) {
  // Its key cannot ask Microsoft Foundry for the deployments, so their names are typed.
  if (provider === 'foundry') return { models: [], manual: true };
  const isBedrock = provider === 'bedrock';
  if (isBedrock && (!REGION.test(fields.region) || fields.region.startsWith('cn-')))
    throw notListed();
  const own = provider === 'claude' && fields.baseUrl ? publicAddress(fields.baseUrl) : null;
  const address = isBedrock
    ? `https://bedrock-mantle.${fields.region}.api.aws/v1`
    : (own ?? ADDRESSES[provider]);
  if (!address || !KEY.test(key)) throw notListed();
  const clean = text => String(text).split(key).join('[REDACTED]').slice(0, MAX_NAME);
  try {
    const listed = await listedModels(
      isBedrock ? 'bedrock-models' : provider,
      { address, key },
      {
        read: (url, headers) => readList(fetchImpl, url, headers),
        modelFamily: bedrockModelFamily,
      },
    );
    return {
      models: [...(isBedrock && fields.region === 'us-east-2' ? [DAYBREAK_BLUE] : []), ...listed]
        .slice(0, MAX_MODELS)
        .map(({ id, name }) => ({ id: clean(id), name: clean(name) })),
      // Bedrock lists its other models, but not Claude.
      manual: isBedrock,
    };
  } catch {
    // What failed could name the key or the network, so it is neither told nor logged.
    throw notListed();
  }
}
