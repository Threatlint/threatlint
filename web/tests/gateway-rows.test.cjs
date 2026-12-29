'use strict';

/**
 * Feature: a profile worker holds what the gateway handed it (lib/gateway-rows.cjs). Which fields of a row
 * are kept is in scm-handoff.test.cjs, and the tracker rows as triage uses them are in
 * ticket-ingestion-connections.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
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
    const token = crypto.randomBytes(16).toString('hex');
    const runs = [];
    const sidekickCli = async ([command], _input, _onLine, { env }) => {
      runs.push({ command, handed: JSON.parse(env[SCM_CREDENTIALS_ENV] ?? '{}').connections });
      return { code: 0, json: { organizations: [], default: '' } };
    };
    const harness = await startWorkbench(t, {
      env: { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token },
      integrations: { sidekickCli },
    });
    const ask = (route, body) => harness.api(route, body, { 'x-threatlint-worker': token });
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
});
