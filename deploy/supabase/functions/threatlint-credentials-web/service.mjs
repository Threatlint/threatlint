/**
 * The web app's entrance of the credential service (deploy/supabase/organizations-contract.md §17): it
 * opens the model connection of an organization for one run of one person, when an administrator allowed
 * that in the desktop app.
 *
 *   createWebCredentialService({ projectUrl, secretKeys, serviceRoleKey, key, previousKeys, fetchImpl })
 *       -> handle(request)
 *     secretKeys, serviceRoleKey   the project's secret key (../threatlint-github/service-headers.mjs)
 *     key, previousKeys            those of ../threatlint-credentials/service.mjs
 *
 * POST, JSON in and out:
 *
 *   { action: 'open', ticket, purpose: 'review' or 'chat' }
 *       -> what `open` of threatlint-credentials answers: { id, provider, kind, name, revision, fields,
 *       secrets }, with each secret opened
 *
 * A caller has no sign-in of the project, only a ticket that threatlint_gw_web_model_ticket gave the web
 * gateway. It is for one person, one organization and one choice of a model, good once and for 60
 * seconds. Whose it is and which connection it opens is what the database answers for it. A request that
 * names an organization or a connection changes nothing.
 *
 * There is no `status`, and nothing at all without a ticket. A ticket is used up only when this service
 * has the keys to go on with. No error and no log line holds a ticket, a secret or a key.
 */
import {
  Refusal,
  answering,
  askDatabase,
  createKeyReader,
  invalid,
  openSecrets,
  readBody,
  refuse,
} from '../threatlint-credentials/service.mjs';
import { serviceHeaders } from '../threatlint-github/service-headers.mjs';

const TICKET = /^[0-9a-f]{64}$/;
const PURPOSES = ['review', 'chat'];

export function createWebCredentialService({
  projectUrl,
  secretKeys = '',
  serviceRoleKey = '',
  key,
  previousKeys = '',
  fetchImpl = globalThis.fetch,
}) {
  const requireKeys = createKeyReader(key, previousKeys);

  function requireServiceHeaders() {
    try {
      return serviceHeaders(secretKeys, serviceRoleKey);
    } catch {
      throw refuse('not_configured', 'the credential service has no key of the project', 503);
    }
  }

  return answering(async request => {
    const { action, ticket, purpose } = await readBody(request);
    // The database's own words for a ticket it does not take.
    if (typeof ticket !== 'string' || !TICKET.test(ticket))
      throw new Refusal(403, {
        code: '42501',
        message: 'forbidden: this ticket is not valid; ask for a new one',
      });
    if (action !== 'open') throw invalid('this action is not known');
    if (!PURPOSES.includes(purpose)) throw invalid('the model is used for a review or a chat');
    const keys = await requireKeys();
    const { organization, ...used } = await askDatabase(
      { projectUrl, fetchImpl },
      requireServiceHeaders(),
      'threatlint_svc_open_web_model',
      { p_ticket: ticket, p_purpose: purpose },
    );
    return { ...used, secrets: await openSecrets(keys, organization, used) };
  });
}
