'use strict';

/**
 * A request's model choice as the Python CLI takes it: its --provider and --model, the key in the child's
 * environment alone, and a redact() that takes that key out of what the child printed. The CLI reads no gateway
 * or proxy address: it sends a key to the address its provider has by itself. So a model is passed on only when
 * the settings Node resolved name that same address, with no bearer and no header of their own, and is refused
 * otherwise. CLI_ROUTES is the one place that says so, a row for each provider of the registry.
 *
 *   planCliModel(body, { organization, organizationModel, loopbackModels })
 *                                              refuses at once what can never run (HttpError)
 *   resolveCliModel(planned, { organizationModel, work })    -> { args, env, redact }, asked when the run starts
 *
 * `effort` is checked with the other fields and not passed on: the CLI has no flag for it.
 */
const { plannedSettings, runSettings } = require('./pipeline.cjs');
const {
  usesOrganizationModel,
  requireOrganization,
  NO_ORGANIZATION_MODEL,
} = require('./organization-model.cjs');
const { ANTHROPIC_API } = require('./model-catalog.cjs');
const { OPENAI_API, GEMINI_API, GROK_API } = require('./model-providers.cjs');
const {
  bedrockCredential,
  bedrockModelsCredential,
  daybreakBedrockCredential,
  bedrockRegion,
} = require('./bedrock.cjs');
const { foundryCredential, foundryResource } = require('./foundry.cjs');
const { HttpError } = require('./http.cjs');

/** The environment variable the Python CLI reads each provider's key from: the first it looks at. */
const FP_KEY_VARIABLES = Object.freeze(
  Object.assign(Object.create(null), {
    claude: 'ANTHROPIC_API_KEY',
    // A `claude setup-token` token typed for the session; the Python runner passes it on to the claude CLI.
    'claude-code': 'CLAUDE_CODE_OAUTH_TOKEN',
    copilot: 'COPILOT_GITHUB_TOKEN',
    openai: 'OPENAI_API_KEY',
    daybreak: 'OPENAI_API_KEY',
    gemini: 'GEMINI_API_KEY',
    grok: 'XAI_API_KEY',
    bedrock: 'AWS_BEARER_TOKEN_BEDROCK',
    'bedrock-models': 'AWS_BEARER_TOKEN_BEDROCK',
    'daybreak-bedrock': 'AWS_BEARER_TOKEN_BEDROCK',
    'foundry-claude': 'AZURE_FOUNDRY_API_KEY',
    foundry: 'AZURE_FOUNDRY_API_KEY',
  }),
);

/** Whether name can be an argument of the CLI: it never starts with a dash and holds no space. */
const validModelName = name => /^[A-Za-z0-9._:/@][A-Za-z0-9._:/@-]{0,119}$/.test(name);

/** text => text without key; without a key, text as it is. */
const withoutKey = key => text => (key ? String(text ?? '').replaceAll(key, '[REDACTED]') : text);

const OWN = 'Choose another of your own models for this.';
const refuse = (why, remedy = OWN) => {
  throw new HttpError(`${why} ${remedy}`, 412);
};

/** Refuses Claude settings whose key would go to another address, or is not an Anthropic key. */
function requireAnthropic(settings, why, remedy) {
  if (settings.provider !== 'claude') return;
  if (settings.bearer || settings.baseUrl !== ANTHROPIC_API) refuse(why, remedy);
}

const UNKNOWN =
  'The model code scan cannot use this model provider. Choose a model provider from Settings for this.';
const OWN_GATEWAY =
  'The model code scan sends an Anthropic key to Anthropic alone, and this Claude key is for a gateway address.';
const OTHER_ADDRESS =
  'The model code scan sends a key only to the address its provider has by itself, and these settings name another one.';
const NO_REGION = `${OTHER_ADDRESS} Enter the AWS region in Settings, or choose another of your own models for this.`;
const NO_RESOURCE =
  'The model code scan takes the Microsoft Foundry resource from Settings alone. Enter its name there, or choose another of your own models for this.';
const NOT_LOCAL =
  'The model code scan runs a local model only where the app runs on your own computer.';
const BAD_KEY =
  'The model code scan cannot pass this key on: it holds a space, a quote, a backslash or a control character.';
const USE_OWN = 'Choose your own model for this.';
const ORGANIZATION =
  'The model code scan cannot use this organization model: that needs an Anthropic key without a gateway address.';

/** A placeholder for a key where only the address a credential names is asked for. */
const NO_KEY = 'address-only';
/** Only what the request says counts for an address: no variable or settings file of this computer. */
const REQUEST_ALONE = Object.freeze({});

/** The AWS region of the request, checked as bedrock.cjs checks it; without one, the default the CLI has too. */
const regionOf = body => bedrockRegion(body.bedrockRegion, REQUEST_ALONE, REQUEST_ALONE);
/** The Microsoft Foundry resource of the request, checked and lower-cased; refused when the request has none. */
function resourceOf(body) {
  const resource = foundryResource(body.foundryResource, REQUEST_ALONE, REQUEST_ALONE);
  if (!resource) throw new HttpError(NO_RESOURCE, 412);
  return resource;
}
const bedrockRoute = credential => ({
  address: (body, settings) =>
    credential(NO_KEY, { env: REQUEST_ALONE, region: regionOf(body), model: settings.model })
      .baseUrl,
  args: body => ['--bedrock-region', regionOf(body)],
  otherAddress: NO_REGION,
});
const foundryRoute = provider => ({
  address: body =>
    foundryCredential(provider, NO_KEY, { env: REQUEST_ALONE, resource: resourceOf(body) }).baseUrl,
  args: body => ['--foundry-resource', resourceOf(body)],
  otherAddress: `${OTHER_ADDRESS} Enter the Microsoft Foundry resource in Settings, or choose another of your own models for this.`,
});
/** The provider's own program runs: it reaches its own host with its own sign-in, and gets no address. */
const PROGRAM = Object.freeze({ program: true });

/**
 * How the Python CLI runs each provider of the registry (model-providers.cjs), for a person's own model:
 *   program       true when the CLI starts the provider's own program; no address is compared then
 *   address       (body, settings) => the address the CLI uses by itself, as Node writes it: the settings must
 *                 name exactly this one. It is built from the request alone, never from this computer's variables
 *   args          (body, settings) => the flags after --provider and --model
 *   local         true for a model server the person names: only where local models are allowed
 *   otherAddress  the refusal when the settings name another address
 * The key goes to FP_KEY_VARIABLES[provider]; a provider without a row there gets none.
 */
const CLI_ROUTES = Object.freeze(
  Object.assign(Object.create(null), {
    claude: { address: () => ANTHROPIC_API, otherAddress: `${OWN_GATEWAY} ${OWN}` },
    'claude-code': PROGRAM,
    codex: {
      ...PROGRAM,
      args: (_body, settings) => (settings.daybreakBlue ? ['--daybreak-blue'] : []),
    },
    // Node asks Copilot's API and the CLI runs the Copilot program: both sign in to GitHub with this token.
    copilot: { ...PROGRAM, headers: true },
    openai: { address: () => OPENAI_API },
    gemini: { address: () => GEMINI_API },
    grok: { address: () => GROK_API },
    bedrock: bedrockRoute(bedrockCredential),
    'bedrock-models': bedrockRoute(bedrockModelsCredential),
    // Its one region is fixed; a request that names another was refused with the other fields.
    'daybreak-bedrock': {
      address: () => daybreakBedrockCredential(NO_KEY, { env: REQUEST_ALONE }).baseUrl,
      args: () => ['--bedrock-region', 'us-east-2'],
    },
    'foundry-claude': foundryRoute('foundry-claude'),
    foundry: foundryRoute('foundry'),
    daybreak: { address: () => OPENAI_API },
    lmstudio: {
      local: true,
      // validateBaseUrl()'s answer for the request's lmstudioUrl: http or https, without a name, password or query.
      address: (_body, settings) => settings.baseUrl,
      args: (_body, settings) => ['--base-url', settings.baseUrl],
    },
  }),
);
/** The providers the model code scan runs with a person's own model: every one of the registry. */
const CLI_PROVIDERS = Object.freeze(Object.keys(CLI_ROUTES));

/** A key the child's environment and redact() can hold as it is: one word without a quote or a backslash. */
const validKey = key => typeof key === 'string' && !/[\s"\\\p{Cc}]/u.test(key);

/**
 * What the CLI is started with for a person's own settings: { provider, args }. Refuses settings whose key the
 * CLI would send somewhere else than Node, or with another sign-in.
 */
function cliTarget(body, settings, { loopbackModels, env }) {
  const route = CLI_ROUTES[settings.provider];
  // A guard of the process as well as what the app offers: the CLI has no protection of the host's own network
  // for an address a person names (providers.cjs modelServerFetch has it for Node).
  if (route.local && (loopbackModels !== true || env.THREATLINT_PROFILE_WORKER)) refuse(NOT_LOCAL);
  // Daybreak Blue without an API key anywhere: Node lets the signed-in Codex program run it, and so does the CLI.
  if (settings.transport === 'codex') {
    const codex =
      settings.provider === 'daybreak' &&
      settings.key === null &&
      settings.baseUrl === null &&
      settings.daybreakBlue === true;
    if (!codex) refuse(OTHER_ADDRESS);
    return { provider: 'codex', args: ['--daybreak-blue'] };
  }
  if (settings.bearer || (settings.headers !== undefined && !route.headers)) {
    if (settings.provider === 'claude') refuse(OWN_GATEWAY);
    refuse(OTHER_ADDRESS);
  }
  if (!route.program) {
    const address = route.address(body, settings);
    if (typeof address !== 'string' || !address || settings.baseUrl !== address)
      throw new HttpError(route.otherAddress || `${OTHER_ADDRESS} ${OWN}`, 412);
    // A keyed provider always has its key here, so the CLI never looks for another one.
    const keyed = Object.hasOwn(FP_KEY_VARIABLES, settings.provider);
    if (keyed !== (typeof settings.key === 'string' && settings.key !== '')) refuse(OTHER_ADDRESS);
    if (settings.daybreakBlue) refuse(OTHER_ADDRESS);
  }
  return { provider: settings.provider, args: route.args ? route.args(body, settings) : [] };
}

/** Refuses a model name or a key that cannot be passed on. The key is in no message. */
function requirePassable(settings) {
  if (settings.model && !validModelName(settings.model)) throw new HttpError('Invalid model name');
  if (settings.key && !validKey(settings.key)) refuse(BAD_KEY);
}

/**
 * The model of body, checked as far as it can be before the run: { settings, organization, target }. settings is
 * plannedSettings()'s answer, never stored on a record. loopbackModels is what the app can do
 * (capabilities.cjs); without it a local model is refused.
 */
function planCliModel(
  body,
  {
    organization = null,
    organizationModel = NO_ORGANIZATION_MODEL,
    loopbackModels = false,
    env = process.env,
  },
) {
  if (usesOrganizationModel(body)) {
    requireOrganization(body, organization, organizationModel);
    // On the web its key goes to no other program: the Python CLI would get it in its environment.
    if (organizationModel.fromGateway)
      refuse('The model code scan cannot use the organization model in the web app.', USE_OWN);
    return { settings: plannedSettings(body, 'review'), organization: true };
  }
  const provider = body.provider || 'claude';
  if (typeof provider !== 'string' || !Object.hasOwn(CLI_ROUTES, provider))
    throw new HttpError(UNKNOWN, 412);
  const settings = plannedSettings(body, 'review');
  const target = cliTarget(body, settings, { loopbackModels, env });
  requirePassable(settings);
  return { settings, organization: false, target };
}

/** What the CLI gets for planCliModel()'s answer. The organization's key is asked for here, for this run. */
async function resolveCliModel(planned, { organizationModel = NO_ORGANIZATION_MODEL, work }) {
  // Another service's key is never opened: what is chosen is asked first.
  if (planned.organization && (await organizationModel.chosen({ work })).provider !== 'claude')
    refuse(ORGANIZATION, USE_OWN);
  const settings = await runSettings(planned.settings, {
    organizationModel,
    purpose: 'review',
    work,
  });
  if (planned.organization) {
    if (settings.provider !== 'claude') refuse(ORGANIZATION, USE_OWN);
    requireAnthropic(settings, ORGANIZATION, USE_OWN);
    requirePassable(settings);
  }
  const { key, model } = settings;
  // The organization's model runs as Claude alone; a person's own as planCliModel() mapped it.
  const { provider, args } = planned.target || { provider: 'claude', args: [] };
  return {
    args: ['--provider', provider, ...(model ? ['--model', model] : []), ...args],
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
