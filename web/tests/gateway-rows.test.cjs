'use strict';

/**
 * Feature: a profile worker holds what the gateway handed it (lib/gateway-rows.cjs). Which fields of a row
 * are kept is in scm-handoff.test.cjs, and the tracker rows as triage uses them are in
 * ticket-ingestion-connections.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: pause } = require('node:timers/promises');
const { createGatewayRows } = require('../lib/gateway-rows.cjs');
const { HELD_MS, SCM_CREDENTIALS_ENV } = require('../lib/scm-handoff.cjs');
const { isConnected, savedConnection } = require('../lib/ticket-ingestion.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

const NOW = 1_800_000_000_000;
const SCM = { id: 'a1', provider: 'azure-devops', organization: 'contoso', token: 'fixture-token' };
const TRACKER = {
  ...{ id: 'j1', kind: 'tracker', provider: 'jira', name: 'Jira', enabled: true },
  ...{ baseUrl: 'https://acme.example.test', username: 'a@example.test', token: 'fixture-token' },
};
const idsOf = rows => rows.map(row => row.id);

/** A profile worker. ask() is api() and send() is request(), as the gateway calls them. */
async function startWorker(t, options) {
  const token = crypto.randomBytes(16).toString('hex');
  const headers = { 'x-threatlint-worker': token };
  const harness = await startWorkbench(t, {
    env: { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token },
    ...options,
  });
  return {
    root: harness.root,
    ask: (route, body) => harness.api(route, body, headers),
    send: (method, route) => harness.request(method, route, undefined, headers),
  };
}

/** A source manager with one repository, whose folders are made in root(). `connects` has what each connect() got. */
function oneRepository(root) {
  const REPOSITORY = {
    ...{ id: 'r1', fullName: 'payments/api', branch: 'main' },
    webUrl: 'https://dev.azure.com/contoso/payments/_git/api',
  };
  const connects = [];
  const sessions = [];
  const repositoryIn = tempDir => {
    const repoPath = path.join(tempDir, 'repository');
    fs.mkdirSync(path.join(repoPath, '.git'), { recursive: true });
    return repoPath;
  };
  const managers = {
    list: () => [...sessions],
    connect: async (input, options) => {
      connects.push([input, options]);
      const session = { id: `s${connects.length}`, provider: input.provider, account: 'contoso' };
      if (!options?.unlisted) sessions.push(session);
      return session;
    },
    disconnect: id => {
      const at = sessions.findIndex(session => session.id === id);
      return at >= 0 && Boolean(sessions.splice(at, 1));
    },
    repositories: async () => ({ repositories: [REPOSITORY], hasMore: false }),
    checkout: async () => {
      const tempDir = fs.mkdtempSync(path.join(root(), 'threatlint-scm-'));
      const { fullName: repository, webUrl, branch } = REPOSITORY;
      const provenance = { provider: SCM.provider, repository, webUrl, branch };
      provenance.commit = 'a'.repeat(40);
      return { tempDir, repoPath: repositoryIn(tempDir), provenance };
    },
    restore: async (_id, { tempDir }) => Boolean(repositoryIn(tempDir)),
  };
  return { managers, connects };
}

describe('Feature: a worker uses the last hand-off alone', () => {
  it('Scenario: Given source-control rows, when time passes and a newer hand-off comes, then each read says what a run may use at that moment', t => {
    t.mock.timers.enable({ apis: ['Date'], now: NOW });
    const rows = createGatewayRows();
    assert.deepEqual(rows.scm(), []);
    const minted = { ...SCM, id: 'a2', tokenType: 'bearer', expiresAt: NOW + 60_000 };
    assert.equal(rows.takeScm([SCM, minted, { id: 'malformed' }]), 2);
    assert.deepEqual(idsOf(rows.scm()), ['a1', 'a2']);
    t.mock.timers.setTime(NOW + 60_000);
    assert.deepEqual(idsOf(rows.scm()), ['a1']);
    t.mock.timers.setTime(NOW + HELD_MS);
    assert.deepEqual(rows.scm(), []);
    assert.equal(rows.takeScm([SCM]), 1);
    assert.deepEqual(idsOf(rows.scm()), ['a1']);
    assert.equal(rows.takeScm([]), 0);
    assert.deepEqual(rows.scm(), []);
  });

  it('Scenario: Given tracker rows and choices, when an empty hand-off comes, then both are gone', () => {
    const rows = createGatewayRows();
    const choice = { id: 'j1', provider: 'jira', name: 'Jira', isDefault: true };
    assert.equal(rows.takeTrackers([TRACKER, { ...SCM, kind: 'scm' }], [choice]), 1);
    assert.deepEqual(idsOf(rows.trackers()), ['j1']);
    assert.deepEqual(rows.choices(), [choice]);
    assert.equal(rows.takeTrackers([], undefined), 0);
    assert.deepEqual([rows.trackers(), rows.choices()], [[], []]);
  });

  it('Scenario: Given choices without a row, as a viewer’s worker gets them, when the trackers are read, then they are connected by name, and none can be opened', async () => {
    const rows = createGatewayRows();
    const [first, second] = [
      { id: 'j1', provider: 'jira', name: 'Jira', isDefault: true },
      { id: 'g1', provider: 'github-issues', name: 'Issues', isDefault: false },
    ];
    assert.equal(rows.takeTrackers([TRACKER], [first, second]), 1);
    assert.deepEqual(idsOf(rows.trackers()), ['j1', 'g1']);
    assert.equal(rows.trackers()[0].token, TRACKER.token);
    assert.equal(rows.takeTrackers([], [first, { ...second, token: 'fixture-token' }]), 0);
    assert.deepEqual(idsOf(rows.trackers()), ['j1', 'g1']);
    assert.doesNotMatch(JSON.stringify(rows.trackers()), /fixture-token/);
    const connections = async () => rows.trackers();
    for (const id of ['jira', 'github']) {
      assert.equal(await isConnected(id, connections), true, id);
      await assert.rejects(savedConnection(id, connections), { status: 403 }, id);
    }
    assert.equal(await isConnected('azure-devops', connections), false);
  });

  it('Scenario: Given a worker, when the gateway posts source-control rows, then it answers how many it kept, its CLI runs get them, and a body that is no list or too long is refused', async t => {
    const runs = [];
    const sidekickCli = async ([command], _input, _onLine, { env }) => {
      runs.push({ command, handed: JSON.parse(env[SCM_CREDENTIALS_ENV] ?? '{}').connections });
      return { code: 0, json: { organizations: [], default: '' } };
    };
    const { ask } = await startWorker(t, { integrations: { sidekickCli } });
    const post = connections => ask('/internal/management/scm', { connections });
    assert.deepEqual((await post([SCM, { id: 'malformed' }])).body, { ok: true, count: 1 });
    const { organizations } = (await ask('/api/sidekick/orgs')).body;
    assert.deepEqual(organizations, ['contoso']);
    const branches = { project: 'payments', repository: 'api' };
    assert.equal((await ask('/api/sidekick/branches', branches)).status, 200);
    assert.deepEqual(runs.at(-1), { command: 'branches', handed: [SCM] });
    for (const connections of [undefined, 'not-a-list', Array(65).fill(SCM)]) {
      const refused = await post(connections);
      assert.equal(refused.status, 400);
      assert.deepEqual(refused.body, { error: 'Invalid source-control connections' });
    }
  });

  it('Scenario: Given a worker that has no connections of its own, when the gateway connects a source and later hands over its row, then the source stays connected, and a clone is fetched again with that row', async t => {
    let root = '';
    const { managers, connects } = oneRepository(() => root);
    const worker = await startWorker(t, {
      sourceManagers: managers,
      integrations: {
        execFile: async () => {
          throw new Error('no git in this test');
        },
        securityScannerCli: async () => ({ code: 0, stdout: '{"status":"completed"}', stderr: '' }),
      },
    });
    const { ask, send } = worker;
    root = worker.root;
    const { id: _row, ...input } = SCM;
    const activation = { ...input, connectionId: crypto.randomUUID() };
    const { id: connectionId } = (await ask('/internal/management/source', activation)).body;
    // The worker's own registry is empty: were it asked, the session would count as one whose row is gone.
    assert.deepEqual(idsOf((await ask('/api/scm/connections')).body), [connectionId]);

    const { status, body } = await ask('/api/scm/checkout', { connectionId, repositoryId: 'r1' });
    assert.equal(status, 201, JSON.stringify(body));
    await send('DELETE', `/api/scm/connections/${connectionId}`);
    assert.equal((await send('DELETE', `/api/session/${body.sessionId}/files`)).status, 200);
    assert.equal(fs.existsSync(body.repoPath), false);
    await ask('/internal/management/scm', { connections: [SCM] });
    const { id } = (await ask('/api/security-scanner/scans', { sessionId: body.sessionId })).body;
    let scan;
    do {
      await pause(5);
      scan = (await ask(`/api/security-scanner/scans/${id}`)).body;
    } while (scan.status === 'running');
    assert.deepEqual([scan.status, scan.error], ['completed', undefined]);
    assert.deepEqual(connects, [
      [input, undefined],
      [input, { unlisted: true }],
    ]);
  });
});
