'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  createDocument,
  idsFromIndexHtml,
  loadPublicScript,
  response,
  settle,
} = require('./helpers/dom.cjs');

const scan = {
  id: 'initial',
  status: 'partial',
  findings: [
    {
      id: 'debug',
      title: '<img src=x> debug setting',
      severity: 'MEDIUM',
      path: 'settings.py',
      line: 1,
      snippet: 'DEBUG = True',
      fixAvailable: true,
      ruleId: 'TL-DEBUG-ENABLED',
    },
  ],
  engines: [],
  coverage: { status: 'partial' },
};
/** timer: the page's setTimeout; a test that follows a scan over several reads passes one that does not wait. */
function fixture(fetch, profile, timer = setTimeout) {
  const document = createDocument({ ids: idsFromIndexHtml() });
  const nodes = document.nodes;
  const window = { ThreatlintProfile: profile };
  const globals = { document, fetch, window, CustomEvent: DetailEvent, setTimeout: timer };
  loadPublicScript('security-platform.js', globals);
  const session = (id, model = {}) =>
    document.dispatchEvent(
      new DetailEvent('threatlint:context', {
        detail: { session: { id, repoPath: `/repos/${id}` }, ...model },
      }),
    );
  return { nodes, document, session };
}
/** A server that starts a scan and answers every read with `result`; `calls` records each request. */
function serving(result, calls = []) {
  return (url, options) => {
    calls.push({ url, options });
    if (url.endsWith('/apply'))
      return Promise.resolve(response({ scan: { ...scan, id: 'rescan' } }));
    if (url.endsWith('/fixes')) return Promise.resolve(response({ id: 'plan' }));
    if (url.includes('?sessionId=')) return Promise.resolve(response([]));
    if (url === '/api/security-scanner/scans') return Promise.resolve(response({ id: 'initial' }));
    return Promise.resolve(response(result));
  };
}
async function submit(app, model, modelScan) {
  app.session('fixture', model);
  await settle();
  app.nodes.get('security-model-scan').checked = modelScan;
  app.nodes.get('security-scan-form').dispatchEvent(new Event('submit', { cancelable: true }));
  await settle();
}
const READY = {
  ready: true,
  settings: { provider: 'anthropic', model: 'fixture-model', apiKey: 'fixture-key' },
};

test('scanner requests wait for identity and use the profile-bound transport for reads and writes', async () => {
  let ready;
  const calls = [];
  const app = fixture(
    () => {
      throw new Error('Unscoped transport must not be used');
    },
    {
      ready: new Promise(resolve => {
        ready = resolve;
      }),
      fetch: async (url, options) => {
        calls.push({ url, options });
        if (url.includes('?sessionId=')) return response([]);
        if (url === '/api/security-scanner/scans') return response({ id: 'initial' });
        return response(scan);
      },
    },
  );
  app.session('profile-workspace');
  await settle();
  assert.equal(calls.length, 0, 'a pending identity must not issue an unbound request');
  ready();
  await settle();
  app.nodes.get('security-scan-form').dispatchEvent(new Event('submit', { cancelable: true }));
  await settle();
  assert.equal(calls[0].url, '/api/security-scanner/scans?sessionId=profile-workspace');
  const created = calls.find(call => call.options.method === 'POST');
  assert.equal(created.url, '/api/security-scanner/scans');
  assert.equal(JSON.parse(created.options.body).sessionId, 'profile-workspace');
});

test('switching workspace during automatic apply does not relock or overwrite the new workspace', async () => {
  let release;
  const calls = [];
  const app = fixture((url, options) => {
    calls.push({ url, options });
    if (url.endsWith('/apply'))
      return new Promise(resolve => {
        release = resolve;
      });
    if (url.endsWith('/fixes')) return Promise.resolve(response({ id: 'plan' }));
    if (url.includes('?sessionId=')) return Promise.resolve(response([]));
    if (url === '/api/security-scanner/scans') return Promise.resolve(response({ id: 'initial' }));
    return Promise.resolve(response(scan));
  });
  app.session('older');
  await settle();
  app.nodes.get('experience-mode').value = 'advanced';
  app.nodes.get('security-auto-fix').checked = true;
  app.nodes.get('security-scan-form').dispatchEvent(new Event('submit', { cancelable: true }));
  await settle();
  assert.equal(typeof release, 'function');
  assert.deepEqual(JSON.parse(calls.find(call => call.url.endsWith('/apply')).options.body), {
    policy: { autoApply: true, rules: ['TL-DEBUG-ENABLED', 'TL-PY-YAML', 'TL-TLS-VERIFY-OFF'] },
  });
  assert.equal(
    app.nodes.get('security-auto-fix').checked,
    false,
    'automatic authorization applies to this one scan only',
  );
  app.session('current');
  await settle();
  release(response({ scan: { ...scan, id: 'rescanned', findings: [] } }));
  await settle();
  assert.equal(app.nodes.get('security-scan-start').disabled, false);
  assert.equal(app.nodes.get('security-status').textContent, 'No scan selected in this workspace.');
  assert.equal(app.nodes.get('security-source').textContent, '/repos/current');
  assert.equal(calls.filter(call => call.url.endsWith('/apply')).length, 1);
});

test('scan cancellation waits for terminal evidence and never becomes a clean result', async () => {
  let release,
    cancelled = false;
  const app = fixture(url => {
    if (url.endsWith('/cancel')) {
      cancelled = true;
      return Promise.resolve(response({ ok: true }));
    }
    if (url.includes('?sessionId=')) return Promise.resolve(response([]));
    if (url === '/api/security-scanner/scans') return Promise.resolve(response({ id: 'initial' }));
    return new Promise(resolve => {
      release = resolve;
    });
  });
  app.session('fixture');
  await settle();
  app.nodes.get('security-scan-form').dispatchEvent(new Event('submit', { cancelable: true }));
  await settle();
  assert.equal(app.nodes.get('security-scan-cancel').hidden, false);
  app.nodes.get('security-scan-cancel').dispatchEvent(new Event('click'));
  await settle();
  assert.equal(cancelled, true);
  assert.equal(app.nodes.get('security-scan-start').disabled, true);
  release(response({ status: 'cancelled', error: 'Scan cancelled. No clean result is claimed.' }));
  await settle();
  assert.equal(app.nodes.get('security-scan-cancel').hidden, true);
  assert.equal(app.nodes.get('security-scan-start').disabled, false);
  assert.match(app.nodes.get('security-status').textContent, /cancelled.*No clean result/);
});

test('unsupported local writer shows a useful manual diff without an Apply button', async () => {
  const reason =
    'Safe directory-relative replacement is unavailable; apply the reviewed diff manually and scan again. No files were changed.';
  const result = { ...scan, policy: { localApplySupported: false, localApplyReason: reason } };
  const app = fixture(url => {
    if (url.endsWith('/fixes'))
      return Promise.resolve(
        response({
          id: 'manual-plan',
          canApply: false,
          applyUnavailableReason: reason,
          before: 'DEBUG = True',
          after: 'DEBUG = False',
          description: 'Review this setting.',
        }),
      );
    if (url.includes('?sessionId=')) return Promise.resolve(response([]));
    if (url === '/api/security-scanner/scans') return Promise.resolve(response({ id: 'initial' }));
    return Promise.resolve(response(result));
  });
  app.session('fixture');
  await settle();
  app.nodes.get('security-scan-form').dispatchEvent(new Event('submit', { cancelable: true }));
  await settle();
  [...app.nodes.get('security-findings').querySelectorAll('button')]
    .find(button => button.textContent === 'Review suggested change')
    .dispatchEvent(new Event('click'));
  await settle();
  assert.match(app.nodes.get('security-findings').textContent, /DEBUG = False/);
  assert.match(app.nodes.get('security-findings').textContent, /apply the reviewed diff manually/);
  assert.equal(
    [...app.nodes.get('security-findings').querySelectorAll('button')].some(button =>
      button.textContent.includes('Apply this change'),
    ),
    false,
  );
});

test('automatic authorization cannot trigger writes when the scan reports an unsupported writer', async () => {
  const calls = [];
  const reason = 'Apply the reviewed diff manually and scan again. No files were changed.';
  const app = fixture(url => {
    calls.push(url);
    if (url.includes('?sessionId=')) return Promise.resolve(response([]));
    if (url === '/api/security-scanner/scans') return Promise.resolve(response({ id: 'initial' }));
    return Promise.resolve(
      response({ ...scan, policy: { localApplySupported: false, localApplyReason: reason } }),
    );
  });
  app.session('fixture');
  await settle();
  app.nodes.get('experience-mode').value = 'advanced';
  app.nodes.get('security-auto-fix').checked = true;
  app.nodes.get('security-scan-form').dispatchEvent(new Event('submit', { cancelable: true }));
  await settle();
  assert.equal(
    calls.some(url => url.endsWith('/fixes') || url.endsWith('/apply')),
    false,
  );
  assert.equal(app.nodes.get('security-status').textContent, reason);
  assert.equal(app.nodes.get('security-scan-start').disabled, false);
});

for (const [name, modelScan, expected] of [
  ['without the model box', false, { sessionId: 'fixture', engines: [] }],
  [
    'with the model box',
    true,
    { ...READY.settings, modelScan: true, sessionId: 'fixture', engines: [] },
  ],
]) {
  test(`a scan started ${name} sends the model settings only when asked`, async () => {
    const calls = [];
    const app = fixture(serving(scan, calls));
    await submit(app, READY, modelScan);
    const created = calls.find(call => call.options?.method === 'POST');
    assert.deepEqual(JSON.parse(created.options.body), expected);
  });
}

for (const [name, model] of [
  ['no model context', {}],
  ['a model that is not ready', { ...READY, ready: false }],
  ['no provider', { ready: true, settings: {} }],
]) {
  test(`the model code scan does not start with ${name}`, async () => {
    const calls = [];
    const app = fixture(serving(scan, calls));
    await submit(app, model, true);
    assert.equal(
      calls.some(call => call.options?.method === 'POST'),
      false,
    );
    assert.equal(
      app.nodes.get('security-status').textContent,
      'Choose a model in Settings before running the model code scan.',
    );
    assert.equal(app.nodes.get('security-status').classList.contains('error'), true);
    assert.equal(app.nodes.get('security-scan-start').disabled, false);
  });
}

test('the model card shows who answered, the passes and each check, and model text stays text', async () => {
  const hostile = '<img src=x onerror=alert(1)>';
  const result = {
    ...scan,
    modelScan: true,
    findings: [
      {
        ...scan.findings[0],
        source: 'threatlint-ai',
        check: hostile,
        modelConfidence: 'PLAUSIBLE',
        agreement: { passes: 2, of: 3 },
      },
    ],
    engines: [
      {
        id: 'ai-code-scan',
        status: 'partial',
        detail: hostile,
        passes: { requested: 3, completed: 2 },
        provenance: { provider: 'anthropic', model: hostile, promptDigest: 'digest' },
        checks: [
          { id: 'injection', status: 'examined', passes: 2, findings: 1 },
          { id: 'mobile', status: 'notApplicable', passes: 0, findings: 0 },
          { id: 'crypto', status: 'notExamined', passes: 0, findings: 0 },
          { id: hostile, status: 'covered', passes: 0, findings: 0 },
        ],
      },
    ],
  };
  const app = fixture(serving(result));
  await submit(app, READY, true);
  const coverage = app.nodes.get('security-coverage');
  const card = coverage.querySelector('.platform-coverage-card');
  assert.equal(card.querySelector('strong').textContent, 'Model code scan · partial');
  assert.match(card.textContent, new RegExp(`anthropic · ${hostile.replace(/[()]/g, '\\$&')}`));
  assert.match(card.textContent, /Passes: 2 of 3 completed/);
  assert.match(
    card.textContent,
    /1 examined, 1 not applicable, 2 not examined \(the model's own statement, not proof\)/,
  );
  assert.doesNotMatch(card.textContent, /rules: unrecorded/);
  const items = [...card.querySelectorAll('.platform-checks li')];
  assert.deepEqual(
    items.map(item => [item.textContent, item.dataset.status]),
    [
      ['injection · examined · 1 findings', 'examined'],
      ['mobile · not applicable · 0 findings', 'notApplicable'],
      ['crypto · not examined · 0 findings', 'notExamined'],
      [`${hostile} · not examined · 0 findings`, 'notExamined'],
    ],
  );
  const findings = app.nodes.get('security-findings');
  assert.ok(
    findings.textContent.includes(
      `threatlint-ai · analysis · check ${hostile} · model confidence PLAUSIBLE · reported by 2 of 3 passes`,
    ),
  );
  assert.equal(
    findings.querySelectorAll('img').length + coverage.querySelectorAll('img').length,
    0,
  );

  const click = label =>
    [...findings.querySelectorAll('button')]
      .find(button => button.textContent === label)
      .dispatchEvent(new Event('click'));
  click('Review suggested change');
  await settle();
  click('Apply this change & rescan');
  await settle();
  assert.match(
    app.nodes.get('security-status').textContent,
    /^Change applied and rescanned\..* The model code scan was not repeated/,
  );
});

test('a scan found running in the history is followed again: it says when it waits, can be cancelled, and its result is shown', async () => {
  const calls = [];
  const reads = [];
  const app = fixture(
    url => {
      calls.push(url);
      if (url.endsWith('/cancel')) return Promise.resolve(response({ ok: true }));
      if (url.includes('?sessionId='))
        return Promise.resolve(response(reads.length ? [] : [{ ...scan, status: 'running' }]));
      return new Promise(resolve => {
        reads.push(resolve);
      });
    },
    undefined,
    run => run(),
  );
  const status = () => app.nodes.get('security-status').textContent;
  const answer = async result => {
    reads.at(-1)(response(result));
    await settle();
  };
  app.session('fixture');
  await settle();
  assert.equal(calls.at(-1), '/api/security-scanner/scans/initial');
  assert.deepEqual(
    [app.nodes.get('security-scan-cancel').hidden, app.nodes.get('security-scan-start').disabled],
    [false, true],
  );
  await answer({ status: 'running', waiting: true });
  assert.equal(status(), 'Waiting for a free review slot...');
  await answer({ status: 'running' });
  assert.match(status(), /^Scanning the selected workspace/);
  app.nodes.get('security-scan-cancel').dispatchEvent(new Event('click'));
  await settle();
  assert.ok(calls.includes('/api/security-scanner/scans/initial/cancel'));
  await answer(scan);
  assert.match(status(), /^Scan finished/);
  assert.match(app.nodes.get('security-findings').textContent, /debug setting/);
  assert.deepEqual(
    [app.nodes.get('security-scan-cancel').hidden, app.nodes.get('security-scan-start').disabled],
    [true, false],
  );
  assert.equal(reads.length, 3, 'the scan is followed once');
});
