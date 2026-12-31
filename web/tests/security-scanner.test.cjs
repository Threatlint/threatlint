'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createSecurityScanner } = require('../lib/security-scanner.cjs');
const { CLI_PROVIDERS } = require('../lib/cli-model.cjs');
const { MODEL_PROVIDERS } = require('../lib/model-providers.cjs');
const { createWorkScope } = require('../lib/work-scope.cjs');
const { createReviewSlots } = require('../lib/concurrency.cjs');

const tick = () => new Promise(resolve => setImmediate(resolve));
/** Waits for a scan to end, its temporary folder removed. */
async function ended(scanner, id) {
  while (scanner.get(id).status === 'running') await tick();
}
function fixture(t, options = {}) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'security-scanner-test-'));
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));
  const store = {
    sessions: new Map([
      ['session', { id: 'session', repoPath: repo }],
      ['alias', { id: 'alias', repoPath: repo }],
    ]),
  };
  const calls = [];
  const scan = {
    status: 'partial',
    binding: {
      repository: fs.realpathSync(repo),
      branch: 'main',
      commit: 'a'.repeat(40),
      contentDigest: 'b'.repeat(64),
    },
    findings: [{ id: 'finding', severity: 'MEDIUM', fixAvailable: true }],
    coverage: { status: 'partial' },
    engines: [],
  };
  const plan = {
    status: 'proposed',
    binding: scan.binding,
    path: 'settings.py',
    ruleId: 'TL-DEBUG-ENABLED',
    findingId: 'finding',
    before: 'DEBUG = True',
    after: 'DEBUG = False',
  };
  const cli = async (args, input) => {
    calls.push({ args, ...input });
    return {
      code: 0,
      stdout: JSON.stringify(
        args[1] === 'scan' ? scan : args[1] === 'propose' ? plan : { status: 'applied', scan },
      ),
      stderr: '',
    };
  };
  const scanner = createSecurityScanner({
    store,
    integrations: { securityScannerCli: options.cli || cli },
    ...options,
  });
  t.after(() => scanner.close());
  return { scanner, calls, scan, plan, store };
}

test('session binding, explicit engine selection, and completion ingestion', async t => {
  const finished = [];
  const { scanner } = fixture(t, {
    onScanComplete: (scan, session) => finished.push([scan, session]),
  });
  assert.throws(() => scanner.start({ sessionId: 'missing' }), /Session not found/);
  assert.throws(() => scanner.start({ sessionId: 'session', engines: ['arbitrary'] }), /supported/);
  const { id } = scanner.start({ sessionId: 'session' });
  assert.throws(() => scanner.start({ sessionId: 'alias' }), /active scan/);
  await ended(scanner, id);
  assert.equal(scanner.get(id).status, 'partial');
  assert.equal(finished.length, 1);
  assert.equal(scanner.list('session').length, 1);
  assert.equal(scanner.list('missing').length, 0);
  const result = scanner.get(id);
  result.status = 'modified';
  assert.equal(scanner.get(id).status, 'partial');
});

test('server-owned proposal prevents arbitrary client edits and applies only after confirmation', async t => {
  const { scanner, calls } = fixture(t);
  const { id } = scanner.start({ sessionId: 'session' });
  await ended(scanner, id);
  const plan = await scanner.propose(id, { findingId: 'finding' });
  await assert.rejects(scanner.apply(plan.id, {}), /confirm/);
  const result = await scanner.apply(plan.id, {
    confirm: true,
    after: 'malicious client replacement',
  });
  assert.equal(result.status, 'applied');
  const applied = calls.find(call => call.args[1] === 'apply');
  assert.equal(JSON.parse(applied.input).plan.after, 'DEBUG = False');
  assert.ok(applied.signal);
  await assert.rejects(scanner.apply(plan.id, { confirm: true }), /already been applied/);
});

test('session repo changes and active reviews reject fix execution', async t => {
  let busy = false;
  const { scanner, store } = fixture(t, { isSessionBusy: () => busy });
  const { id } = scanner.start({ sessionId: 'session' });
  await ended(scanner, id);
  busy = true;
  await assert.rejects(scanner.propose(id, { findingId: 'finding' }), /active scan/);
  busy = false;
  store.sessions.get('session').repoPath = os.tmpdir();
  await assert.rejects(scanner.propose(id, { findingId: 'finding' }), /repository changed/);
});

test('a workspace whose folder is gone is busy only with a scan of that folder', async t => {
  let release;
  const { scanner, store } = fixture(t, {
    cli: () =>
      new Promise(resolve => {
        release = () => resolve({ code: 1, stderr: '', stdout: '' });
      }),
  });
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-gone-test-'));
  t.after(() => {
    release();
    fs.rmSync(folder, { recursive: true, force: true });
  });
  for (const id of ['one', 'two']) {
    fs.mkdirSync(path.join(folder, id));
    store.sessions.set(id, { id, repoPath: path.join(folder, id) });
  }
  const { id } = scanner.start({ sessionId: 'one' });
  while (!release) await tick();
  for (const name of ['one', 'two']) fs.rmdirSync(path.join(folder, name));
  const busy = () => [...store.sessions.keys()].filter(name => scanner.isBusy(name));
  assert.deepEqual(busy(), ['one']);
  release();
  await ended(scanner, id);
  assert.deepEqual(busy(), []);
});

test('shutdown aborts and drains a native scanner before resolving', async t => {
  let release, observedSignal;
  const { scanner } = fixture(t, {
    cli: (_args, { signal }) =>
      new Promise(resolve => {
        observedSignal = signal;
        release = resolve;
      }),
  });
  const { id } = scanner.start({ sessionId: 'session' });
  let closed = false;
  const closing = scanner.close().then(() => {
    closed = true;
  });
  await tick();
  assert.equal(observedSignal.aborted, true);
  assert.equal(closed, false);
  release({ code: 1, stderr: '', stdout: '' });
  await closing;
  assert.equal(scanner.get(id).status, 'cancelled');
  assert.throws(() => scanner.start({ sessionId: 'session' }), /closing/);
});

test('a command that is killed leaves nothing of its snapshot', async t => {
  let folder;
  const { scanner } = fixture(t, {
    cli: async (_args, { env }) => {
      folder = env.TMPDIR;
      fs.mkdirSync(path.join(folder, 'src-abcdefgh', 'src'), {
        recursive: true,
      });
      throw Object.assign(new Error('Run cancelled'), { name: 'AbortError' });
    },
  });
  const { id } = scanner.start({ sessionId: 'session' });
  await ended(scanner, id);
  assert.equal(scanner.get(id).status, 'failed');
  assert.equal(path.dirname(folder), path.resolve(os.tmpdir()));
  assert.equal(fs.existsSync(folder), false);
});

test('shutdown drains apply and never asserts rollback when interrupted', async t => {
  const { scanner, scan, plan } = fixture(t);
  await scanner.close();
  let release, observedSignal;
  const source = createSecurityScanner({
    store: {
      sessions: new Map([['session', { id: 'session', repoPath: scan.binding.repository }]]),
    },
    integrations: {
      securityScannerCli: (args, { signal }) =>
        args[1] === 'apply'
          ? new Promise(resolve => {
              observedSignal = signal;
              release = resolve;
            })
          : Promise.resolve({ code: 0, stdout: JSON.stringify(args[1] === 'scan' ? scan : plan) }),
    },
  });
  const { id } = source.start({ sessionId: 'session' });
  await ended(source, id);
  const proposed = await source.propose(id, { findingId: 'finding' });
  const applying = source.apply(proposed.id, { confirm: true });
  const rejected = assert.rejects(applying, /No completed validation/);
  let closed = false;
  const closing = source.close().then(() => {
    closed = true;
  });
  await tick();
  assert.equal(observedSignal.aborted, true);
  assert.equal(closed, false);
  release({ code: 1, stderr: '', stdout: '' });
  await Promise.all([closing, rejected]);
});

test('automatic policy must explicitly name the proposed supported rule', async t => {
  const { scanner, plan, calls } = fixture(t);
  plan.ruleId = 'TL-PY-YAML';
  plan.before = 'value = yaml.load(data)';
  plan.after = 'value = yaml.safe_load(data)';
  const { id } = scanner.start({ sessionId: 'session' });
  await ended(scanner, id);
  const proposed = await scanner.propose(id, { findingId: 'finding' });
  await assert.rejects(
    scanner.apply(proposed.id, { policy: { autoApply: true, rules: ['TL-DEBUG-ENABLED'] } }),
    /confirm/,
  );
  await assert.rejects(
    scanner.apply(proposed.id, { policy: { autoApply: true, rules: ['TL-PY-YAML', 'arbitrary'] } }),
    /confirm/,
  );
  assert.equal(calls.filter(call => call.args[1] === 'apply').length, 0);
  const result = await scanner.apply(proposed.id, {
    policy: { autoApply: true, rules: ['TL-PY-YAML'] },
  });
  assert.equal(result.status, 'applied');
  assert.deepEqual(JSON.parse(calls.find(call => call.args[1] === 'apply').input).policy, {
    autoApply: true,
    rules: ['TL-PY-YAML'],
  });
});

test('unsupported local application remains a reviewable proposal and never invokes mutation', async t => {
  const { scanner, plan, calls } = fixture(t);
  plan.canApply = false;
  plan.applyUnavailableReason =
    'Safe directory-relative replacement is unavailable; apply the reviewed diff manually. No files were changed.';
  const { id } = scanner.start({ sessionId: 'session' });
  await ended(scanner, id);
  const proposed = await scanner.propose(id, { findingId: 'finding' });
  assert.equal(proposed.after, 'DEBUG = False');
  assert.equal(proposed.canApply, false);
  await assert.rejects(
    scanner.apply(proposed.id, { confirm: true }),
    /apply the reviewed diff manually.*No files were changed/,
  );
  await assert.rejects(
    scanner.apply(proposed.id, { policy: { autoApply: true, rules: ['TL-DEBUG-ENABLED'] } }),
    /apply the reviewed diff manually/,
  );
  assert.equal(calls.filter(call => call.args[1] === 'apply').length, 0);
});

test('a scan and its fix proposal belong to the organization they were made in', async t => {
  const acme = { project: 'project-1', githubId: '1', org: 'org_acme' };
  let open = acme;
  const work = createWorkScope({ current: () => open, start: () => open, endsWork: () => false });
  const { scanner, calls, store } = fixture(t, { work });
  store.sessions.get('session').organization = acme;
  const { id } = scanner.start({ sessionId: 'session' });
  await ended(scanner, id);
  const plan = await scanner.propose(id, { findingId: 'finding' });
  assert.equal(scanner.list().length, 1);
  assert.equal(scanner.get(id).organization, undefined);
  const before = calls.length;
  for (const other of [null, { ...acme, org: 'org_beta' }, { ...acme, githubId: '2' }]) {
    open = other;
    assert.deepEqual(scanner.list(), []);
    assert.throws(() => scanner.get(id), { status: 404 });
    assert.throws(() => scanner.start({ sessionId: 'session' }), /Session not found/);
    await assert.rejects(scanner.propose(id, { findingId: 'finding' }), { status: 404 });
    await assert.rejects(scanner.apply(plan.id, { confirm: true }), {
      message: 'Fix proposal not found',
    });
  }
  assert.equal(calls.length, before, 'nothing ran');
  open = acme;
  await scanner.apply(plan.id, { confirm: true });
  assert.equal(scanner.list().length, 2, 'the scan after the fix is the same organization’s');
});

const KEY = 'fixture-model-key-0001';
const MODEL_SCAN = { sessionId: 'session', modelScan: true };
/** The Claude address of this run, whatever the computer's own settings say. */
function claudeAddress(t, url = 'https://api.anthropic.com') {
  const before = process.env.ANTHROPIC_BASE_URL;
  process.env.ANTHROPIC_BASE_URL = url;
  t.after(() => {
    if (before === undefined) delete process.env.ANTHROPIC_BASE_URL;
    else process.env.ANTHROPIC_BASE_URL = before;
  });
}
/** An organization model that answers `settings`; asked is what it was asked for. */
function organizationOf(settings, extra = {}) {
  const asked = [];
  const answer = name => async () => {
    asked.push(name);
    return { key: KEY, bearer: false, model: 'm', ...settings };
  };
  return { asked, chosen: answer('chosen'), settings: answer('settings'), ...extra };
}

/** Variables that would give a provider a key, a region, a resource or another address on this computer. */
const OWN_VARIABLES = [
  ...['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN'],
  ...['OPENAI_API_KEY', 'GEMINI_API_KEY', 'GOOGLE_API_KEY', 'XAI_API_KEY', 'CODEX_HOME'],
  ...['AWS_BEARER_TOKEN_BEDROCK', 'BEDROCK_API_KEY', 'AWS_REGION', 'AWS_DEFAULT_REGION'],
  ...['AZURE_FOUNDRY_API_KEY', 'ANTHROPIC_FOUNDRY_API_KEY'],
  ...['AZURE_FOUNDRY_RESOURCE', 'ANTHROPIC_FOUNDRY_RESOURCE', 'THREATLINT_PROFILE_WORKER'],
];
/** A computer without settings of its own for any provider, but `values`; an undefined one is taken away. */
function computer(t, values = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'security-scanner-home-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const wanted = {
    ...Object.fromEntries(OWN_VARIABLES.map(name => [name, undefined])),
    ...{ HOME: home, USERPROFILE: home, ANTHROPIC_BASE_URL: 'https://api.anthropic.com' },
    ...values,
  };
  const before = Object.fromEntries(Object.keys(wanted).map(name => [name, process.env[name]]));
  const set = all => {
    for (const [name, value] of Object.entries(all))
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
  };
  set(wanted);
  t.after(() => set(before));
}

const BEDROCK = { bedrockApiKey: KEY, model: 'anthropic.claude-1' };
const FOUNDRY = { foundryApiKey: KEY, model: 'model-1', foundryResource: ' My-Foundry ' };
const MODEL_1 = ['--model', 'model-1'];
const DAYBREAK_CODEX = ['--provider', 'codex', '--model', 'gpt-6-sol', '--daybreak-blue'];
// [provider, the other model fields, the one variable of the key, the flags after --model-scan]
for (const [provider, fields, variable, flags] of [
  ['claude', { apiKey: KEY, model: 'model-1' }, 'ANTHROPIC_API_KEY', MODEL_1],
  ['claude-code', { claudeCodeToken: KEY, model: 'model-1' }, 'CLAUDE_CODE_OAUTH_TOKEN', MODEL_1],
  // Without a typed token the Claude Code program uses its own login.
  ['claude-code', { model: 'model-1' }, null, MODEL_1],
  ['copilot', { copilotToken: KEY, model: 'model-1' }, 'COPILOT_GITHUB_TOKEN', MODEL_1],
  // effort is checked and not passed on: the CLI has no flag for it.
  ['openai', { openaiApiKey: KEY, model: 'model-1', effort: 'high' }, 'OPENAI_API_KEY', MODEL_1],
  ['gemini', { geminiApiKey: KEY, model: 'model-1' }, 'GEMINI_API_KEY', MODEL_1],
  ['grok', { xaiApiKey: KEY, model: 'model-1' }, 'XAI_API_KEY', MODEL_1],
  [
    'bedrock',
    { ...BEDROCK, bedrockRegion: 'eu-west-1' },
    'AWS_BEARER_TOKEN_BEDROCK',
    ['--model', 'anthropic.claude-1', '--bedrock-region', 'eu-west-1'],
  ],
  [
    'bedrock',
    BEDROCK,
    'AWS_BEARER_TOKEN_BEDROCK',
    ['--model', 'anthropic.claude-1', '--bedrock-region', 'us-east-1'],
  ],
  [
    'bedrock-models',
    { bedrockApiKey: KEY, model: 'openai.gpt-oss-1', bedrockRegion: 'us-west-2' },
    'AWS_BEARER_TOKEN_BEDROCK',
    ['--model', 'openai.gpt-oss-1', '--bedrock-region', 'us-west-2'],
  ],
  [
    'daybreak-bedrock',
    { bedrockApiKey: KEY },
    'AWS_BEARER_TOKEN_BEDROCK',
    ['--model', 'openai.gpt-daybreak-blue-5.6-sol', '--bedrock-region', 'us-east-2'],
  ],
  ['foundry', FOUNDRY, 'AZURE_FOUNDRY_API_KEY', [...MODEL_1, '--foundry-resource', 'my-foundry']],
  [
    'foundry-claude',
    FOUNDRY,
    'AZURE_FOUNDRY_API_KEY',
    [...MODEL_1, '--foundry-resource', 'my-foundry'],
  ],
  ['daybreak', { openaiApiKey: KEY }, 'OPENAI_API_KEY', ['--model', 'gpt-6-sol']],
  // Without a key anywhere Node lets the signed-in Codex program run Daybreak Blue, and so does the CLI.
  ['daybreak', {}, null, DAYBREAK_CODEX],
  ['codex', { codexDaybreak: true }, null, DAYBREAK_CODEX],
  ['codex', { model: 'model-1' }, null, ['--provider', 'codex', ...MODEL_1]],
  [
    'lmstudio',
    { lmstudioUrl: 'http://localhost:1234/v1/', lmstudioModel: 'model-1' },
    null,
    [...MODEL_1, '--base-url', 'http://localhost:1234/v1'],
  ],
])
  test(`a model code scan on ${provider} with ${Object.keys(fields)} gets its flags, an hour, and the key in the environment alone`, async t => {
    computer(t);
    const { scanner, calls, scan } = fixture(t, { loopbackModels: true });
    scan.findings[0].snippet = `token = "${KEY}"`;
    const { id } = scanner.start({
      ...MODEL_SCAN,
      provider,
      ...fields,
      engines: ['semgrep'],
      checks: ['sql-injection', 'xss'],
    });
    await ended(scanner, id);
    const [{ args, env, timeoutMs }] = calls;
    assert.deepEqual(args.slice(4), [
      ...['--engine', 'semgrep', '--model-scan'],
      ...(flags[0] === '--provider' ? flags : ['--provider', provider, ...flags]),
      ...['--check', 'sql-injection', '--check', 'xss'],
    ]);
    assert.equal(timeoutMs, 80 * 60_000);
    if (variable) assert.equal(env[variable], KEY);
    assert.deepEqual(
      Object.keys(env).sort(),
      ['THREATLINT_REVIEWED_TRIVY_POLICY', 'TMPDIR', ...(variable ? [variable] : [])].sort(),
    );
    const record = scanner.get(id);
    assert.deepEqual(
      [record.status, record.modelScan, record.requestedChecks],
      ['partial', true, ['sql-injection', 'xss']],
    );
    // Without a key of the request nothing is taken out: the snippet is the repository's own text.
    const snippet = variable ? 'token = "[REDACTED]"' : `token = "${KEY}"`;
    assert.equal(record.findings[0].snippet, snippet);
    const shown = JSON.stringify(variable ? [args, record, scanner.list()] : args);
    assert.equal(shown.includes(variable ? KEY : '--api-key'), false);
  });

test('the model code scan has a row for every model provider of the registry', () => {
  assert.deepEqual([...CLI_PROVIDERS].sort(), [...MODEL_PROVIDERS].sort());
});

test('a scan without the model code scan passes no model flag, key or longer limit', async t => {
  const { scanner, calls } = fixture(t);
  const { id } = scanner.start({ sessionId: 'session', provider: 'claude', apiKey: KEY });
  await ended(scanner, id);
  const [{ args, env, timeoutMs }] = calls;
  assert.deepEqual([args.slice(4), timeoutMs], [[], undefined]);
  assert.deepEqual(Object.keys(env).sort(), ['THREATLINT_REVIEWED_TRIVY_POLICY', 'TMPDIR']);
  assert.equal('modelScan' in scanner.get(id), false);
});

const GATEWAY = { ANTHROPIC_BASE_URL: 'https://models.example' };
const LMSTUDIO = { provider: 'lmstudio', lmstudioModel: 'model-1' };
// [the model fields, the status (none: the route answers 400), the words of the refusal, this computer's
// variables, local models allowed]
for (const [model, status, words, variables = {}, loopbackModels = true] of [
  [{ provider: 'claude', apiKey: KEY }, 412, /gateway address/, GATEWAY],
  // A token in place of a key is a gateway's, also at Anthropic's own address.
  [{ provider: 'claude' }, 412, /gateway address/, { ANTHROPIC_AUTH_TOKEN: KEY }],
  [{ provider: 'organization' }, 412, /organization model in the web app/],
  [{ provider: 'gitlab', apiKey: KEY }, 412, /cannot use this model provider/],
  [{ provider: 'constructor', apiKey: KEY }, 412, /cannot use this model provider/],
  [LMSTUDIO, 412, /your own computer/, {}, false],
  [LMSTUDIO, 412, /your own computer/, {}, null],
  [LMSTUDIO, 412, /your own computer/, { THREATLINT_PROFILE_WORKER: '1' }],
  [{ ...LMSTUDIO, lmstudioUrl: 'http://models.example/v1' }, undefined, /must use HTTPS/],
  [{ ...LMSTUDIO, lmstudioUrl: 'file:///etc/passwd' }, undefined, /HTTP\(S\)/],
  // A region or a resource of this computer alone would move the key to a host the request never named.
  [{ provider: 'bedrock', ...BEDROCK }, 412, /AWS region in Settings/, { AWS_REGION: 'eu-west-1' }],
  [
    { provider: 'bedrock-models', bedrockApiKey: KEY, model: 'openai.gpt-oss-1' },
    412,
    /AWS region in Settings/,
    { AWS_DEFAULT_REGION: 'eu-west-1' },
  ],
  [
    { provider: 'foundry', ...FOUNDRY, foundryResource: undefined },
    412,
    /Microsoft Foundry resource from Settings alone/,
    { AZURE_FOUNDRY_RESOURCE: 'other-foundry' },
  ],
  ...['--api-key', 'us-east-1 --api-key', 'us-east-1.evil.example', 'US-EAST-1'].map(region => [
    { provider: 'bedrock', ...BEDROCK, bedrockRegion: region },
    400,
    /AWS region/,
  ]),
  [
    { provider: 'daybreak-bedrock', bedrockApiKey: KEY, bedrockRegion: 'eu-west-1' },
    400,
    /us-east-2/,
  ],
  ...['-x', 'my foundry', 'my-foundry.evil.example', 'a/b'].map(resource => [
    { provider: 'foundry-claude', ...FOUNDRY, foundryResource: resource },
    400,
    /Foundry resource name/,
  ]),
  [{ provider: 'openai', openaiApiKey: KEY, model: '--api-key' }, 400, /Invalid model name/],
  [{ provider: 'openai', openaiApiKey: KEY, model: 'm', effort: 'most' }, 400, /effort/],
  ...['"', '\\', ' ', '\n', '\0'].map(character => [
    { provider: 'grok', xaiApiKey: `${KEY}${character}${KEY}`, model: 'm' },
    412,
    /cannot pass this key on/,
  ]),
])
  test(`a model code scan is refused at once for ${JSON.stringify(model).replaceAll(KEY, 'key')} with ${JSON.stringify(variables)}, local models ${loopbackModels}`, t => {
    computer(t, variables);
    const gateway = organizationOf({ provider: 'claude' }, { fromGateway: true });
    const { scanner, calls } = fixture(t, { organizationModel: gateway, loopbackModels });
    assert.throws(
      () => scanner.start({ ...MODEL_SCAN, ...model }),
      error => error.status === status && words.test(error.message) && !error.message.includes(KEY),
    );
    assert.deepEqual([calls, gateway.asked, scanner.list()], [[], [], []]);
  });

test('a model code scan that cannot start shows no key', async t => {
  computer(t);
  const cli = async (_args, { env }) => {
    throw new Error(`The argument 'options.env' is invalid: ${env.OPENAI_API_KEY}`);
  };
  const { scanner } = fixture(t, { cli });
  const { id } = scanner.start({
    ...MODEL_SCAN,
    provider: 'openai',
    openaiApiKey: KEY,
    model: 'm',
  });
  await ended(scanner, id);
  assert.deepEqual(
    [scanner.get(id).status, scanner.get(id).error],
    ['failed', "The argument 'options.env' is invalid: [REDACTED]"],
  );
});

test('unsupported checks of a model code scan are refused at once', t => {
  const { scanner, calls } = fixture(t);
  for (const body of [
    { sessionId: 'session', checks: ['xss'] },
    { ...MODEL_SCAN, checks: 'xss' },
    { ...MODEL_SCAN, checks: ['injection'] },
    { ...MODEL_SCAN, checks: ['XSS'] },
    { ...MODEL_SCAN, checks: ['--passes'] },
    { ...MODEL_SCAN, checks: [7] },
    { ...MODEL_SCAN, checks: Array(19).fill('xss') },
  ])
    assert.throws(() => scanner.start({ provider: 'codex', ...body }), /Choose supported checks/);
  assert.throws(() => scanner.start({ ...MODEL_SCAN, modelScan: 'yes' }), /modelScan must be/);
  assert.deepEqual([calls, scanner.list()], [[], []]);
});

test('the organization model runs a model code scan only as Claude at the Anthropic address', async t => {
  const acme = { project: 'project-1', githubId: '1', org: 'org_acme' };
  const work = createWorkScope({ current: () => acme, start: () => acme, endsWork: () => false });
  const body = { ...MODEL_SCAN, provider: 'organization' };
  for (const [settings, asked, error] of [
    [{ provider: 'claude', baseUrl: 'https://api.anthropic.com' }, ['chosen', 'settings']],
    [
      { provider: 'openai', baseUrl: 'https://api.openai.com/v1' },
      ['chosen'],
      /organization model/,
    ],
    [
      { provider: 'claude', baseUrl: 'https://models.example' },
      ['chosen', 'settings'],
      /organization model/,
    ],
  ]) {
    const organizationModel = organizationOf(settings);
    const { scanner, calls, store } = fixture(t, { work, organizationModel });
    store.sessions.get('session').organization = acme;
    const { id } = scanner.start(body);
    await ended(scanner, id);
    assert.deepEqual(organizationModel.asked, asked);
    if (error) {
      assert.match(scanner.get(id).error, error);
      assert.deepEqual([scanner.get(id).status, calls], ['failed', []]);
    } else {
      assert.equal(calls[0].env.ANTHROPIC_API_KEY, KEY);
      assert.deepEqual(calls[0].args.slice(4), [
        '--model-scan',
        '--provider',
        'claude',
        '--model',
        'm',
      ]);
    }
  }
  const { scanner } = fixture(t, { organizationModel: organizationOf({}) });
  assert.throws(() => scanner.start(body), { status: 409, code: 'no_organization' });
});

test('a failed scan shows the error of the last line of stderr alone, without the key', async t => {
  claudeAddress(t);
  for (const [stderr, shown] of [
    [
      `pass 1 of 1\nsource ${KEY}\n{"error": "The provider refused ${KEY}"}\n`,
      'The provider refused [REDACTED]',
    ],
    ['{"error": "No repository"}', 'No repository'],
    [`{"error": "first"}\nsource ${KEY}`, 'Security scanner failed; no clean result is claimed'],
  ]) {
    const { scanner } = fixture(t, { cli: async () => ({ code: 1, stdout: '', stderr }) });
    const { id } = scanner.start({ ...MODEL_SCAN, provider: 'claude', apiKey: KEY });
    await ended(scanner, id);
    assert.deepEqual([scanner.get(id).status, scanner.get(id).error], ['failed', shown]);
  }
});

test('a model code scan takes a review slot, and the scan after a fix never asks the model', async t => {
  claudeAddress(t);
  const slots = [];
  const { scanner, calls } = fixture(t, {
    reviewSlots: (work, options) => {
      slots.push(options.signal instanceof AbortSignal);
      return work();
    },
  });
  const { id } = scanner.start({
    ...MODEL_SCAN,
    provider: 'claude',
    apiKey: KEY,
    engines: ['trivy'],
  });
  await ended(scanner, id);
  const plan = await scanner.propose(id, { findingId: 'finding' });
  const { scan } = await scanner.apply(plan.id, { confirm: true });
  const applied = calls.find(call => call.args[1] === 'apply');
  assert.deepEqual(applied.args, ['security-scanner', 'apply', '--confirm', '--engine', 'trivy']);
  assert.deepEqual(Object.keys(applied.env).sort(), ['THREATLINT_REVIEWED_TRIVY_POLICY', 'TMPDIR']);
  assert.deepEqual([applied.timeoutMs, scan.modelScan, slots], [undefined, undefined, [true]]);
});

/** One review slot that is taken until free() is called. */
function takenSlot(t) {
  const reviewSlots = createReviewSlots(1);
  let free;
  void reviewSlots(
    () =>
      new Promise(resolve => {
        free = resolve;
      }),
  );
  t.after(() => free());
  return reviewSlots;
}
const waits = (scanner, id) => scanner.get(id).waiting === true;

for (const how of ['cancel', 'close'])
  test(`a model code scan that waits for a review slot ends cancelled on ${how}, and the CLI never runs`, async t => {
    claudeAddress(t);
    const { scanner, calls } = fixture(t, { reviewSlots: takenSlot(t) });
    const { id } = scanner.start({ ...MODEL_SCAN, provider: 'claude', apiKey: KEY });
    while (!waits(scanner, id)) await tick();
    assert.deepEqual(
      [scanner.get(id).status, scanner.isBusy('session'), scanner.modelScans],
      ['running', true, 1],
    );
    if (how === 'cancel') scanner.cancel(id);
    else await scanner.close();
    await ended(scanner, id);
    const record = scanner.get(id);
    assert.deepEqual(
      [record.status, 'waiting' in record, scanner.isBusy('session'), scanner.modelScans, calls],
      ['cancelled', false, false, 0, []],
    );
  });

test('model code scans that wait for a review slot are among the three scans that run', async t => {
  claudeAddress(t);
  const { scanner, store } = fixture(t, {
    reviewSlots: takenSlot(t),
    // Runs until the scanner closes.
    cli: (_args, { signal }) =>
      new Promise(resolve => {
        signal.addEventListener('abort', () => resolve({ code: 1, stdout: '', stderr: '' }));
      }),
  });
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'security-scanner-many-test-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  const start = (name, model) => {
    fs.mkdirSync(path.join(folder, name));
    store.sessions.set(name, { id: name, repoPath: path.join(folder, name) });
    return scanner.start({ ...model, sessionId: name }).id;
  };
  const queued = ['a', 'b', 'c'].map(name =>
    start(name, { modelScan: true, provider: 'claude', apiKey: KEY }),
  );
  while (!queued.every(id => waits(scanner, id))) await tick();
  assert.throws(() => start('d'), { status: 429, message: 'Three scans are already running' });
  assert.equal(scanner.list().length, 3);
});
