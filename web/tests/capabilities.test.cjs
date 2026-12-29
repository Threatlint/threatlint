'use strict';

/**
 * Feature: the server asks once which app it runs in (lib/capabilities.cjs), and passes the answer on. The
 * texts of each service with and without a capability are in the suite of that service.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { hostCapabilities } = require('../lib/capabilities.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

describe('Feature: what each host can do has a name of its own', () => {
  const OWN_COMPUTER = { handOff: false, capabilities: { terminal: true } };
  const PROFILE_WORKER = { handOff: true, capabilities: { terminal: false } };
  for (const [value, expected] of [
    [undefined, OWN_COMPUTER],
    ['', OWN_COMPUTER],
    ['0', OWN_COMPUTER],
    ['true', OWN_COMPUTER],
    ['1', PROFILE_WORKER],
  ])
    it(`Scenario: Given THREATLINT_PROFILE_WORKER is ${JSON.stringify(value) ?? 'not set'}, when the host is asked, then it is ${expected.handOff ? 'a worker' : "the person's own computer"}, and nobody can change the answer`, () => {
      const host = hostCapabilities({ THREATLINT_PROFILE_WORKER: value });
      assert.deepEqual(host, expected);
      assert.ok(Object.isFrozen(host) && Object.isFrozen(host.capabilities));
    });
});

describe('Feature: a Workbench tells its services what the person can do', () => {
  const token = crypto.randomBytes(16).toString('hex');
  for (const [name, worker, says] of [
    ["the person's own computer", undefined, /Install (?:it|Codex)/],
    ['a profile worker', '1', /in your profile runtime\. Ask your administrator/],
  ])
    it(`Scenario: Given ${name} without Codex, when Settings, a sign-in and an MCP client ask for it, then each gets the text for that host`, async t => {
      const missing = async () => ({ installed: false, loggedIn: false });
      const harness = await startWorkbench(t, {
        env: { THREATLINT_PROFILE_WORKER: worker, THREATLINT_WORKER_TOKEN: worker && token },
        integrations: { codexStatus: missing, codexLogin: { codexPath: null, status: missing } },
      });
      const ask = (route, body) =>
        harness.api(route, body, worker ? { 'x-threatlint-worker': token } : {});
      const models = await ask('/api/models', { provider: 'codex' });
      assert.equal(models.status, 401);
      assert.match(models.body.error, says);
      const signIn = await ask('/api/codex/login', {});
      assert.equal(signIn.status, 412);
      assert.match(signIn.body.error, says);
      const { list_models: listModels } = harness.workbench.createMcpServer()._registeredTools;
      const tool = await listModels.handler({ provider: 'codex' }, {});
      assert.equal(tool.isError, true);
      assert.match(tool.content[0].text, says);
    });
});
