/**
 * The web app's entrance of the credential service (deploy/supabase/organizations-contract.md §17 and §19).
 * It opens the model connection of an organization for one run of one person, when an administrator
 * allowed that. And it makes the changes of an administrator who is signed in to the web app: the web
 * gateway's own login of the database can make none of them.
 *
 *   createWebCredentialService({ projectUrl, secretKeys, serviceRoleKey, key, previousKeys, person,
 *                                fetchImpl }) -> handle(request)
 *     secretKeys, serviceRoleKey   the project's secret key (../threatlint-github/service-headers.mjs)
 *     key, previousKeys            those of ../threatlint-credentials/service.mjs
 *     person                       the check of a person's own sign-in to the web app, at most
 *                                  MAX_SIGN_IN_SECONDS old (../threatlint-github-web/person-token.mjs)
 *
 * POST, JSON in and out. For a run:
 *
 *   { action: 'open', ticket, purpose: 'review' or 'chat' }
 *       -> what `open` of threatlint-credentials answers: { id, provider, kind, name, revision, fields,
 *       secrets }, with each secret opened
 *
 * The ticket is one that threatlint_gw_web_model_ticket gave the web gateway. It is for one person, one
 * organization and one choice of a model, good once and for 60 seconds. Whose it is and which connection it
 * opens is what the database answers for it. A request that names an organization or a connection changes
 * nothing. A ticket is used up only when this service has the keys to go on with.
 *
 * For an administrator, each with personToken, the access token of their sign-in, and organization:
 *
 *   { action: 'seal', integration, provider, fields, secrets: { <name>: <text> } }
 *       -> what `seal` of threatlint-credentials answers: { secrets: { <name>: <sealed> } }
 *   { action: 'models', integration, provider, fields, secrets: { apiKey } or {} }
 *       -> { models: [{ id, name }], manual }: what the typed key can use (model-listing.mjs), or without
 *       one the saved key of that connection, while its address is that of fields. integration is null for
 *       a connection that is not saved yet
 *   { action: 'change', change, values }
 *       -> what threatlint_svc_<change> answers. change is one of CHANGES, and values has its arguments;
 *       one that is missing is null
 *
 * Who asks is the GitHub number in the token, which this service checks by itself, never a value of the
 * request. Without a usable token the answer is 403 sign_in_again, and nothing was done. What that person
 * may do is the database's to say.
 *
 * There is no `status`. An opened key goes to the caller for a ticket alone. No error and no log line holds
 * a ticket, a token, a secret or a key.
 */
import { BINDINGS } from '../threatlint-credentials/bindings.mjs';
import {
  Refusal,
  answering,
  askDatabase,
  createKeyReader,
  invalid,
  isObject,
  openSecrets,
  readBody,
  refuse,
  requireIntegration,
  requireNotSuspended,
  requireOrganization,
  sealFor,
} from '../threatlint-credentials/service.mjs';
import { serviceHeaders } from '../threatlint-github/service-headers.mjs';
import { modelsOf } from './model-listing.mjs';

/** The web gateway has the same limit (web/lib/gateway/kept-tokens.cjs). */
export const MAX_SIGN_IN_SECONDS = 8 * 60 * 60;

const TICKET = /^[0-9a-f]{64}$/;
const PURPOSES = ['review', 'chat'];

/** The changes: the functions threatlint_svc_*, with their arguments after p_actor and p_org. */
const CHANGES = {
  save_integration: ['p_integration', 'p_revision', 'p_connection', 'p_secrets'],
  remove_integration: ['p_integration'],
  set_default_integration: ['p_integration'],
  set_organization_model: ['p_integration', 'p_from'],
  allow_web_model: ['p_choice'],
  confirm_member: ['p_github_id', 'p_role'],
  add_member: ['p_github_id', 'p_login', 'p_name', 'p_role'],
  invite: ['p_login', 'p_role'],
  set_role: ['p_github_id', 'p_role'],
  set_github_role: ['p_role'],
};

/** The bound fields of a connection's key, as a text: another address is another text. */
const placeOf = (provider, fields) =>
  JSON.stringify(BINDINGS[provider].secrets.apiKey.map(name => fields[name] ?? ''));

export function createWebCredentialService({
  projectUrl,
  secretKeys = '',
  serviceRoleKey = '',
  key,
  previousKeys = '',
  person,
  fetchImpl = globalThis.fetch,
}) {
  const requireKeys = createKeyReader(key, previousKeys);

  /** Asks a function of the database for the service. */
  function askAsService(name, args) {
    let headers;
    try {
      headers = serviceHeaders(secretKeys, serviceRoleKey);
    } catch {
      throw refuse('not_configured', 'the credential service has no key of the project', 503);
    }
    return askDatabase({ projectUrl, fetchImpl }, headers, `threatlint_svc_${name}`, args);
  }

  async function open({ ticket, purpose }) {
    if (!PURPOSES.includes(purpose)) throw invalid('the model is used for a review or a chat');
    const keys = await requireKeys();
    const { organization, ...used } = await askAsService('open_web_model', {
      p_ticket: ticket,
      p_purpose: purpose,
    });
    return { ...used, secrets: await openSecrets(keys, organization, used) };
  }

  // ── For an administrator ─────────────────────────────────────────────────────────────────────

  /** The GitHub number that the token was signed for. */
  async function personIn(token) {
    if (!person.ready)
      throw refuse('sign_in_not_configured', 'the sign-in of the web app is not set up here', 503);
    let number;
    try {
      number = await person.personIn(token);
    } catch {
      throw refuse('unavailable', 'the sign-in service did not answer', 503);
    }
    if (!number)
      throw refuse('sign_in_again', 'sign in to Threatlint again, then make this change', 403);
    return number;
  }

  /** Asks for whoever signed the request in: ask(name, arguments after p_actor and p_org). */
  async function asPerson({ personToken, organization }) {
    const actor = await personIn(personToken);
    return (name, args = {}) =>
      askAsService(name, { p_actor: actor, p_org: organization, ...args });
  }

  async function seal(body) {
    requireIntegration(body);
    const stateOf = async () => (await asPerson(body))('organization_state');
    return sealFor(requireKeys, stateOf, body);
  }

  async function models(body) {
    const { organization, integration, provider, fields, secrets } = body;
    if (integration !== null) requireIntegration(body);
    if (!Object.hasOwn(BINDINGS, String(provider)) || BINDINGS[provider].kind !== 'model')
      throw invalid('this is not a model service');
    if (!isObject(fields) || Object.values(fields).some(value => typeof value !== 'string'))
      throw invalid('the fields are not complete');
    if (!isObject(secrets) || Object.keys(secrets).some(name => name !== 'apiKey'))
      throw invalid('a model service has one secret, its API key');
    const { apiKey: typed } = secrets;
    if (typed === undefined ? integration === null : typeof typed !== 'string' || !typed)
      throw invalid('enter the API key');
    const ask = await asPerson(body);
    requireNotSuspended(await ask('organization_state'));
    if (typed !== undefined) return modelsOf(fetchImpl, { provider, fields }, typed);
    const keys = await requireKeys();
    const used = await ask('use_integration', { p_integration: integration, p_purpose: 'test' });
    // The key goes only where it was saved for.
    if (used.provider !== provider || placeOf(provider, used.fields) !== placeOf(provider, fields))
      throw invalid('the saved key is for another address; enter the key');
    const { apiKey } = await openSecrets(keys, organization, used);
    if (!apiKey) throw invalid('this connection has no saved key; enter the key');
    return modelsOf(fetchImpl, { provider, fields }, apiKey);
  }

  async function change(body) {
    const { change: name, values } = body;
    if (typeof name !== 'string' || !Object.hasOwn(CHANGES, name))
      throw invalid('this change is not known');
    // p_actor and p_org among them, which only this service sets.
    if (!isObject(values) || Object.keys(values).some(key => !CHANGES[name].includes(key)))
      throw invalid('a value of this change is not known');
    const ask = await asPerson(body);
    return ask(name, Object.fromEntries(CHANGES[name].map(key => [key, values[key] ?? null])));
  }

  const FOR_ADMINISTRATORS = { seal, models, change };

  return answering(async request => {
    const body = await readBody(request);
    const { action, ticket } = body;
    if (typeof action === 'string' && Object.hasOwn(FOR_ADMINISTRATORS, action)) {
      requireOrganization(body);
      return FOR_ADMINISTRATORS[action](body);
    }
    // The database's own words for a ticket it does not take.
    if (typeof ticket !== 'string' || !TICKET.test(ticket))
      throw new Refusal(403, {
        code: '42501',
        message: 'forbidden: this ticket is not valid; ask for a new one',
      });
    if (action !== 'open') throw invalid('this action is not known');
    return open(body);
  });
}
