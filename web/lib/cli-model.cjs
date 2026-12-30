'use strict';

/**
 * A request's model choice as the Python CLI takes it: its --provider and --model, the key in the child's
 * environment alone, and a redact() that takes that key out of what the child printed. The CLI sends an Anthropic
 * key to Anthropic alone, and has no gateway address: only the providers in CLI_PROVIDERS are passed on.
 *
 *   planCliModel(body, { organization, organizationModel })  refuses at once what can never run (HttpError)
 *   resolveCliModel(planned, { organizationModel, work })    -> { args, env, redact }, asked when the run starts
 */
const { plannedSettings, runSettings } = require('./pipeline.cjs');
const {
  usesOrganizationModel,
  requireOrganization,
  NO_ORGANIZATION_MODEL,
} = require('./organization-model.cjs');
const { ANTHROPIC_API } = require('./model-catalog.cjs');
const { HttpError } = require('./http.cjs');

/** The providers whose own program or key the Python CLI can use as the Workbench does. */
const CLI_PROVIDERS = Object.freeze(['claude', 'claude-code', 'codex', 'copilot']);

/** The environment variable the Python CLI reads each provider's key from. */
const FP_KEY_VARIABLES = Object.freeze(
  Object.assign(Object.create(null), {
    claude: 'ANTHROPIC_API_KEY',
    // A `claude setup-token` token typed for the session; the Python runner passes it on to the claude CLI.
    'claude-code': 'CLAUDE_CODE_OAUTH_TOKEN',
    copilot: 'COPILOT_GITHUB_TOKEN',
  }),
);

/** Whether name can be an argument of the CLI: it never starts with a dash and holds no space. */
const validModelName = name => /^[A-Za-z0-9._:/@][A-Za-z0-9._:/@-]{0,119}$/.test(name);

/** text => text without key; without a key, text as it is. */
const withoutKey = key => text => (key ? String(text ?? '').replaceAll(key, '[REDACTED]') : text);

const refuse = why => {
  throw new HttpError(
    `${why} Choose your own Claude, Claude Code, Codex, or Copilot model for this.`,
    412,
  );
};

/** Refuses Claude settings whose key would go to another address, or is not an Anthropic key. */
function requireAnthropic(settings, why) {
  if (settings.provider !== 'claude') return;
  if (settings.bearer || settings.baseUrl !== ANTHROPIC_API) refuse(why);
}

const OWN_GATEWAY =
  'The model code scan sends an Anthropic key to Anthropic alone, and this Claude key is for a gateway address.';
const ORGANIZATION =
  'The model code scan cannot use this organization model: that needs an Anthropic key without a gateway address.';

/**
 * The model of body, checked as far as it can be before the run: { settings, organization }. settings is
 * plannedSettings()'s answer, never stored on a record.
 */
function planCliModel(body, { organization = null, organizationModel = NO_ORGANIZATION_MODEL }) {
  if (usesOrganizationModel(body)) {
    requireOrganization(body, organization, organizationModel);
    // On the web its key goes to no other program: the Python CLI would get it in its environment.
    if (organizationModel.fromGateway)
      refuse('The model code scan cannot use the organization model in the web app.');
  } else if (!CLI_PROVIDERS.includes(body.provider || 'claude'))
    refuse('The model code scan cannot use this model provider.');
  const settings = plannedSettings(body, 'review');
  requireAnthropic(settings, OWN_GATEWAY);
  if (settings.model && !validModelName(settings.model)) throw new HttpError('Invalid model name');
  return { settings, organization: usesOrganizationModel(body) };
}

/** What the CLI gets for planCliModel()'s answer. The organization's key is asked for here, for this run. */
async function resolveCliModel(planned, { organizationModel = NO_ORGANIZATION_MODEL, work }) {
  // Another service's key is never opened: what is chosen is asked first.
  if (planned.organization && (await organizationModel.chosen({ work })).provider !== 'claude')
    refuse(ORGANIZATION);
  const settings = await runSettings(planned.settings, {
    organizationModel,
    purpose: 'review',
    work,
  });
  if (planned.organization) {
    if (settings.provider !== 'claude') refuse(ORGANIZATION);
    requireAnthropic(settings, ORGANIZATION);
    if (settings.model && !validModelName(settings.model))
      throw new HttpError('Invalid model name');
  }
  const { provider, key, model } = settings;
  return {
    args: ['--provider', provider, ...(model ? ['--model', model] : [])],
    // Each provider's key reaches only its own variable; a provider without one here passes no key.
    env:
      key && Object.hasOwn(FP_KEY_VARIABLES, provider) ? { [FP_KEY_VARIABLES[provider]]: key } : {},
    redact: text => withoutKey(key)(String(text ?? '')),
  };
}

module.exports = {
  CLI_PROVIDERS,
  FP_KEY_VARIABLES,
  validModelName,
  withoutKey,
  planCliModel,
  resolveCliModel,
};
