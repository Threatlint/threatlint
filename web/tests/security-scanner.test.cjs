'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createSecurityScanner } = require('../lib/security-scanner.cjs');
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

for (const [provider, keys, variable] of [
  ['claude', { apiKey: KEY }, 'ANTHROPIC_API_KEY'],
  ['copilot', { copilotToken: KEY }, 'COPILOT_GITHUB_TOKEN'],
])
  test(`a model code scan on ${provider} gets its flags, an hour, and the key in the environment alone`, async t => {
    claudeAddress(t);
    const { scanner, calls, scan } = fixture(t);
    scan.findings[0].snippet = `token = "${KEY}"`;
    const body = { ...MODEL_SCAN, provider, model: 'model-1', ...keys };
    const { id } = scanner.start({
      ...body,
      engines: ['semgrep'],
      checks: ['sql-injection', 'xss'],
    });
    await ended(scanner, id);
    const [{ args, env, timeoutMs }] = calls;
    assert.deepEqual(args.slice(4), [
      ...['--engine', 'semgrep', '--model-scan', '--provider', provider, '--model', 'model-1'],
      ...['--check', 'sql-injection', '--check', 'xss'],
    ]);
    assert.equal(timeoutMs, 80 * 60_000);
    assert.equal(env[variable], KEY);
    assert.deepEqual(
      Object.keys(env).sort(),
      ['THREATLINT_REVIEWED_TRIVY_POLICY', 'TMPDIR', variable].sort(),
    );
    const record = scanner.get(id);
    assert.deepEqual(
      [record.status, record.modelScan, record.requestedChecks],
      ['partial', true, ['sql-injection', 'xss']],
    );
    assert.equal(record.findings[0].snippet, 'token = "[REDACTED]"');
    assert.equal(JSON.stringify([args, record, scanner.list()]).includes(KEY), false);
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

test('a model code scan is refused at once for a model the CLI cannot use, and for unsupported checks', async t => {
  claudeAddress(t, 'https://models.example');
  const gateway = organizationOf({ provider: 'claude' }, { fromGateway: true });
  const { scanner, calls } = fixture(t, { organizationModel: gateway });
  for (const model of [
    { provider: 'openai', openaiApiKey: KEY },
    { provider: 'lmstudio' },
    { provider: 'claude', apiKey: KEY },
    { provider: 'organization' },
  ])
    assert.throws(
      () => scanner.start({ ...MODEL_SCAN, ...model }),
      error =>
        error.status === 412 &&
        /Claude, Claude Code, Codex, or Copilot/.test(error.message) &&
        !error.message.includes(KEY),
      model.provider,
    );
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
  assert.deepEqual([calls, gateway.asked, scanner.list()], [[], [], []]);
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
