'use strict';

/**
 * Feature: everything that works on the files of a workspace keeps a copy of a repository there meanwhile, gets it again
 * when it is away, and lets it go after a scan (lib/repository-copies.cjs, which its own suite covers). The whole
 * Workbench runs; the model, the scanner's CLI and the sandbox are stand-ins, and git reaches made-up repositories.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: pause } = require('node:timers/promises');
require('./helpers/private-home.cjs').usePrivateHome();
const { INVICTI, OCTOCAT, computer } = require('./helpers/organizations-computer.cjs');
const { callMcp } = require('./helpers/mcp-call.cjs');
const { repositoryServer, URL } = require('./helpers/repository-copies.cjs');
const { until } = require('./helpers/wait.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

const HOUR = 3_600_000;
const FILE = 'app.js';
const MODEL = { provider: 'lmstudio', lmstudioModel: 'fixture' };
const REVIEWER = 'appsec-code-reviewer';
const REPORT =
  '# Report\n\n## Findings\n\n### [CR-001] Built query\n\n**Severity:** HIGH\n**Confidence:** CONFIRMED\n\nEvidence: app.js:1\n';
const EXCEPTION = `# Finding Review\n\n#### [FR-001] Trivy finding\n**Disposition**: FALSE POSITIVE\n**Severity**: HIGH\n**Confidence**: CONFIRMED\n**Evidence**: app.js:1 uses the verified control.\n**Verified Safe Behavior**: All input reaches the parameterized call.\n**Scanner origin**: trivy\n**Scanner target**: ${JSON.stringify({ kind: 'vulnerabilities', rule: 'CVE-2026-1111', path: FILE })}\n`;
const SCAN = Object.freeze({
  ...{ status: 'completed', findings: [], engines: [], coverage: { status: 'complete' } },
  binding: { branch: 'main', commit: 'a'.repeat(40), contentDigest: 'b'.repeat(64) },
});
const FETCH_FAILED = /^The files of team\/app could not be fetched again\. /;

const parentOf = copy => path.dirname(copy.repoPath);
const isGone = copy => !fs.existsSync(parentOf(copy));
/** Nothing of any copy is left, under none of its names. */
const allGone = ({ server }) =>
  until(() => fs.readdirSync(server.temporary).length === 0, 'the copies to go');
/** Removes the files as a person does on the page, who waits until they are gone. */
async function removeFiles({ request }, { sessionId }) {
  const { status, body } = await request('DELETE', `/api/session/${sessionId}/files`);
  assert.equal(status, 200, JSON.stringify(body));
}

/** The stand-ins. `outside.work({ folder, signal })` is what each of them does; `outside.calls` counts them. */
function standIns() {
  const outside = { calls: 0, work: async () => {} };
  const act = async asked => {
    outside.calls++;
    await outside.work(asked);
  };
  const integrations = {
    securityScannerCli: async (args, { signal }) => {
      const folder = args.includes('--repo') ? args[args.indexOf('--repo') + 1] : null;
      await act({ folder, signal });
      if (folder) outside.binding = { ...SCAN.binding, repository: folder };
      const { binding } = outside;
      const scan = { ...SCAN, binding };
      const answers = {
        scan,
        propose: { binding, path: FILE, ruleId: 'TL-DEBUG-ENABLED', findingId: 'F-1' },
        apply: { status: 'applied', scan },
      };
      return { code: 0, stdout: JSON.stringify(answers[args[1]]), stderr: '' };
    },
    runtimeSpawn: () => {
      const stopped = new AbortController();
      const child = Object.assign(new EventEmitter(), {
        stdout: new EventEmitter(),
        stderr: new EventEmitter(),
        kill: () => stopped.abort(new Error('killed')),
        stdin: {
          end: input =>
            act({ folder: JSON.parse(input).repoPath, signal: stopped.signal }).then(
              () => {
                child.stdout.emit('data', '{"result":{"identities":{},"responses":[]}}\n');
                child.emit('close', 0);
              },
              () => child.emit('close', 1),
            ),
        },
      });
      return child;
    },
  };
  const runProvider = async ({ repoPath, signal }) => {
    await act({ folder: repoPath, signal });
    return REPORT;
  };
  return { outside, integrations, runProvider };
}
/** The integrations that let a Workbench clone from `server`. */
const clonesFrom = server => ({
  execFile: server.execFile,
  createRepositoryDirectory: prefix => fs.mkdtempSync(path.join(server.temporary, prefix)),
});
async function clone({ api }, named = {}) {
  const { status, body } = await api('/api/session/clone', { url: URL, ...named });
  assert.equal(status, 200, JSON.stringify(body));
  return body;
}

/** A Workbench with one copy of a repository. */
async function world(t) {
  const server = repositoryServer(t);
  const { outside, integrations, runProvider } = standIns();
  const harness = await startWorkbench(t, {
    env: { THREATLINT_PYTHON: 'synthetic-python-not-run' },
    runProvider,
    integrations: { ...integrations, ...clonesFrom(server) },
  });
  const post = async (route, body = {}) => {
    const answer = await harness.api(route, body);
    assert.ok(answer.status < 300, `${route}: ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  return { ...harness, server, outside, post, copy: await clone(harness) };
}

/** Starts a job of a route; ended() waits until it is over and answers it. */
async function job({ api, post }, route, body) {
  const { id } = await post(route, body);
  const isOver = one => !/queued|running|parsing|triaging|cancelling/.test(one.status);
  return {
    stop: () => post(`${route}/${id}/cancel`),
    async ended() {
      let one;
      do {
        await pause(5);
        ({ body: one } = await api(`${route}/${id}`));
      } while (!isOver(one));
      return one;
    },
  };
}
/** An action of the page's connection; ended() answers its last event. */
async function action({ connect, run }, message, stop) {
  const socket = await connect();
  const events = [];
  const done = run(socket, { ...MODEL, ...message }, { onEvent: event => events.push(event) });
  return {
    events,
    stop: () => socket.send(JSON.stringify({ action: stop })),
    ended: async () => (await done).at(-1),
  };
}
const review = (w, { sessionId }, more) =>
  action(w, { action: 'run_pipeline', sessionId, agentIds: [REVIEWER], ...more }, 'cancel');
const ask = (w, { sessionId }, context) =>
  action(w, { action: 'chat', sessionId, question: 'Is it safe?', context }, 'chat_cancel');
const importScan = (w, { sessionId }) =>
  job(w, '/api/scan-import', {
    ...{ filename: 'invicti.json', content: INVICTI, workspaceId: sessionId, ...MODEL },
  });

/** Each way to scan a workspace. */
const SCANS = {
  'a review': review,
  'a security scan': (w, { sessionId }) => job(w, '/api/security-scanner/scans', { sessionId }),
  'an import that a model triages': importScan,
  'a runtime scan': (w, { sessionId }) =>
    job(w, '/api/runtime/scans', {
      paths: ['/'],
      authorization: { confirmed: true, reason: 'Owned fixture' },
      source: { workspaceId: sessionId, confirmBuild: true, anonymousConfirmed: true },
    }),
};
const untilStopped = signal =>
  new Promise((_resolve, reject) => {
    const stop = () => reject(new DOMException('Stopped', 'AbortError'));
    if (signal.aborted) stop();
    else signal.addEventListener('abort', stop, { once: true });
  });
/** How a scan ends: what its stand-in does, and the status afterwards. An import goes on without its model. */
const ENDS = [
  ['ended', async () => {}, /^(?:completed?|done)$/],
  [
    'failed',
    async () => {
      throw new Error('synthetic failure');
    },
    /^(?:failed|error|done)$/,
  ],
  ['was stopped', ({ signal }) => untilStopped(signal), /^cancelled$/],
];

describe('Feature: a scan gets the files of its workspace, and they go after it', () => {
  for (const [what, start] of Object.entries(SCANS))
    it(`Scenario: Given a copy that is away, when ${what} ended, failed or was stopped, then it had the files, and they are gone again`, async t => {
      const w = await world(t);
      for (const [how, end, status] of ENDS) {
        await removeFiles(w, w.copy);
        const reached = Promise.withResolvers();
        w.outside.work = async asked => {
          reached.resolve(fs.readFileSync(path.join(asked.folder, FILE), 'utf8'));
          await end(asked);
        };
        const run = await start(w, w.copy);
        assert.equal(await reached.promise, 'one\n', how);
        if (how === 'was stopped') await run.stop();
        assert.match((await run.ended()).status, status, how);
        await allGone(w);
      }
    });

  for (const [what, start] of Object.entries({ ...SCANS, 'a question': ask }))
    // The page of a runtime scan has nothing to stop before it runs.
    if (what !== 'a runtime scan')
      it(`Scenario: Given ${what} that waits for the files, when it is stopped, then the fetch ends, nothing else begins, and nothing is left`, async t => {
        const w = await world(t);
        await removeFiles(w, w.copy);
        const fetching = Promise.withResolvers();
        w.server.before = async (args, { signal }) => {
          if (!args.includes('fetch')) return;
          fetching.resolve();
          await untilStopped(signal);
        };
        const run = await start(w, w.copy);
        await fetching.promise;
        await run.stop();
        await run.ended();
        assert.equal(w.outside.calls, 0);
        await allGone(w);
      });

  it('Scenario: Given a copy that is away, when a review starts, then the page is told of the fetch; a request that is refused fetches nothing', async t => {
    const w = await world(t);
    await removeFiles(w, w.copy);
    const { length } = w.server.runs;
    const refused = await review(w, w.copy, { agentIds: [] });
    assert.equal((await refused.ended()).type, 'error');
    assert.equal(w.server.runs.length, length);
    const run = await review(w, w.copy);
    assert.equal((await run.ended()).status, 'complete');
    const told = run.events.filter(event => event.type === 'repository_fetch');
    assert.deepEqual(told, [{ type: 'repository_fetch', name: 'team/app' }]);
    await allGone(w);
  });

  it('Scenario: Given a folder that a person opened, when everything here has worked on it, then nothing in it has changed', async t => {
    const w = await world(t);
    const opened = await w.createWorkspace('opened', { [FILE]: 'mine\n' });
    const look = () =>
      fs.readdirSync(opened.repoPath, { recursive: true }).map(name => {
        const { mtimeMs, size } = fs.statSync(path.join(opened.repoPath, name));
        return [name, size, mtimeMs];
      });
    const before = look();
    for (const start of [...Object.values(SCANS), ask]) await (await start(w, opened)).ended();
    await callMcp(w)('save_report', {
      ...{ sessionId: opened.sessionId, agentId: REVIEWER, markdown: REPORT, confirm: true },
    });
    assert.equal(w.outside.calls, Object.keys(SCANS).length + 1);
    await pause(100);
    assert.deepEqual(look(), before);
  });
});

describe('Feature: what is no scan leaves the copy there', () => {
  it('Scenario: Given a copy that is away, when a person asks about it, proposes and applies a fix or saves an exception, then the files come back and stay', async t => {
    const w = await world(t);
    const scan = await SCANS['a security scan'](w, w.copy);
    const { id } = await scan.ended();
    await allGone(w);
    const { workbench, copy } = w;
    const report = await workbench.generateReport(
      'appsec-findings-reviewer',
      EXCEPTION,
      copy.sessionId,
    );
    let plan;
    for (const use of [
      async () => (await ask(w, copy)).ended(),
      async () => {
        plan = await w.post(`/api/security-scanner/scans/${id}/fixes`, { findingId: 'F-1' });
      },
      () => w.post(`/api/security-scanner/fixes/${plan.id}/apply`, { confirm: true }),
      async () => {
        const answer = await w.post('/api/triage/scanner-tuning', {
          ...{ reportId: report.id, findingId: 'FR-001', confirm: true },
        });
        assert.equal(answer.appliedLocally, true);
      },
    ]) {
      if (!isGone(copy)) await removeFiles(w, copy);
      await use();
      await pause(50); // A removal would begin at once.
      assert.equal(fs.readFileSync(path.join(copy.repoPath, FILE), 'utf8'), 'one\n');
    }
  });

  it('Scenario: Given an AI tool that reads a copy, when a review of it ends, then the files stay for the AI tool, and go an hour after its last call', async t => {
    const w = await world(t);
    const { sessionId } = w.copy;
    await removeFiles(w, w.copy);
    const call = callMcp(w);
    assert.match((await call('read_file', { sessionId, path: FILE })).result.text, /one/);
    await (await review(w, w.copy)).ended();
    // Only what waits for an hour: the connection to the Workbench has timers of its own.
    const { setTimeout } = globalThis;
    let hourIsOver;
    t.mock.method(globalThis, 'setTimeout', (work, ms, ...rest) => {
      if (ms === HOUR) hourIsOver = work;
      return setTimeout(work, ms, ...rest);
    });
    const report = { sessionId, agentId: REVIEWER, markdown: REPORT, confirm: true };
    assert.equal((await call('save_report', report)).result.findingCount, 1);
    assert.equal(isGone(w.copy), false);
    hourIsOver();
    await allGone(w);
  });
});

describe('Feature: files that cannot be had', () => {
  /** A copy that is away, whose server does not answer, and a report about it. */
  async function unreachable(t) {
    const w = await world(t);
    const report = await w.workbench.generateReport(
      'appsec-findings-reviewer',
      EXCEPTION,
      w.copy.sessionId,
    );
    await removeFiles(w, w.copy);
    w.server.before = async args => {
      if (args.includes('fetch')) throw new Error('synthetic: no answer');
    };
    return { ...w, report };
  }

  it('Scenario: Given a report, when a person asks about it, then the answer uses its text in an empty folder, and the page is told why', async t => {
    const w = await unreachable(t);
    let folder;
    w.outside.work = async asked => {
      ({ folder } = asked);
      assert.deepEqual(fs.readdirSync(folder), []);
    };
    const run = await ask(w, w.copy, { type: 'report', reportId: w.report.id });
    const { type, conversationId } = await run.ended();
    assert.equal(type, 'chat_complete');
    const [first, second, ...others] = run.events.filter(one => one.type === 'repository_fetch');
    const event = { type: 'repository_fetch', conversationId, name: 'team/app' };
    assert.deepEqual([first, others], [event, []]);
    assert.match(second.reason, FETCH_FAILED);
    assert.deepEqual({ ...second, reason: 0 }, { ...event, reason: 0 });
    assert.equal(path.dirname(folder), path.resolve(os.tmpdir()));
    await until(() => !fs.existsSync(folder), 'the empty folder to go');
  });

  it('Scenario: Given a question about the workspace, a review or a security scan, when the files cannot be had, then it ends with the reason and no model or scanner runs', async t => {
    const w = await unreachable(t);
    for (const [start, type] of [
      [ask, 'chat_error'],
      [review, 'error'],
    ]) {
      const last = await (await start(w, w.copy)).ended();
      assert.equal(last.type, type);
      assert.match(last.message, FETCH_FAILED);
    }
    const scan = await (await SCANS['a security scan'](w, w.copy)).ended();
    assert.equal(scan.status, 'failed');
    assert.match(scan.error, FETCH_FAILED);
    assert.equal(w.outside.calls, 0);
  });

  it('Scenario: Given an exception for a file that cannot be had, when it is saved, then the policy is only for download', async t => {
    const w = await unreachable(t);
    const answer = await w.post('/api/triage/scanner-tuning', {
      ...{ reportId: w.report.id, findingId: 'FR-001', confirm: true },
    });
    assert.equal(answer.appliedLocally, false);
  });
});

describe('Feature: work that waits keeps its files', () => {
  it('Scenario: Given imports that take every place, when one that waits is stopped, then the copy goes only after the last that runs', async t => {
    const w = await world(t);
    const gate = Promise.withResolvers();
    w.outside.work = () => gate.promise;
    const running = [];
    for (let n = 0; n < 3; n++) running.push(await importScan(w, w.copy));
    await until(() => w.outside.calls === 3, 'three imports to run');
    const waiting = await importScan(w, w.copy);
    await waiting.stop();
    assert.equal((await waiting.ended()).status, 'cancelled');
    assert.equal(fs.existsSync(w.copy.repoPath), true);
    gate.resolve();
    for (const one of running) await one.ended();
    assert.equal(w.outside.calls, 3);
    await allGone(w);
  });

  it('Scenario: Given a review of two repositories of Acme whose files are away, when Beta opens during the first, then the second was fetched ahead and is reviewed too, and both go', async t => {
    const server = repositoryServer(t);
    const { outside, runProvider } = standIns();
    const c = await computer(t, { runProvider, integrations: clonesFrom(server) });
    await c.signIn(OCTOCAT);
    await c.open(c.acme);
    const named = { organization: c.acme.id };
    const [one, two] = [await clone(c.harness, named), await clone(c.harness, named)];
    await removeFiles(c.harness, one);
    await removeFiles(c.harness, two);
    const folders = [];
    outside.work = async ({ folder }) => {
      folders.push(folder);
      if (folders.length > 1) return;
      await until(() => fs.existsSync(two.repoPath), 'the second to be fetched ahead');
      await c.open(c.beta);
    };
    const run = await action(c.harness, {
      ...{ action: 'run_pipeline', agentIds: [REVIEWER], ...named },
      sessionIds: [one.sessionId, two.sessionId],
    });
    assert.equal((await run.ended()).status, 'complete');
    assert.deepEqual(folders, [one.repoPath, two.repoPath]);
    await allGone({ server });
  });
});

describe('Feature: the Workbench cleans up from its start to its end', () => {
  it('Scenario: Given a copy that nobody used for two days, when a Workbench starts, then the copy goes, and its workspace stays', async t => {
    const server = repositoryServer(t);
    const { createStore } = require('../lib/store.cjs');
    const { createWorkbench } = require('../server.js');
    const storageDir = path.join(server.root, 'state');
    const now = Date.now();
    t.mock.method(Date, 'now', () => now - 50 * HOUR);
    const copy = await server.clone(createStore(storageDir));
    Date.now.mock.restore();
    const workbench = createWorkbench({ storageDir, integrations: clonesFrom(server) });
    t.after(() => workbench.close());
    await new Promise(resolve => workbench.server.listen(0, '127.0.0.1', resolve));
    await allGone({ server });
    assert.equal(workbench.store.sessions.has(copy.id), true);
  });
});
