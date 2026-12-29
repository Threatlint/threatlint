'use strict';

/**
 * Feature: the server asks once which app it runs in (lib/capabilities.cjs), and passes the answer on. The
 * texts of each service and page with and without a capability are in the suite of that service or page.
 * How a page gets them is in web-profile.test.cjs, and what the web gateway answers in
 * gateway-permission-pins.test.cjs and gateway-organization-routes.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { hostCapabilities } = require('../lib/capabilities.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

describe('Feature: what each host can do has a name of its own', () => {
  const OWN_COMPUTER = {
    handOff: false,
    capabilities: {
      terminal: true,
      loopbackModels: true,
      manualBrowser: true,
      parameterStore: true,
    },
  };
  const PROFILE_WORKER = {
    handOff: true,
    capabilities: {
      terminal: false,
      loopbackModels: false,
      manualBrowser: false,
      parameterStore: false,
    },
  };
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
  for (const [name, worker, says, folders, models] of [
    [
      "the person's own computer",
      undefined,
      /Install (?:it|Codex)/,
      /^Pick a local folder/,
      /^Choose LM Studio/,
    ],
    [
      'a profile worker',
      '1',
      /in your profile runtime\. Ask your administrator/,
      /inside your personal profile runtime/,
      /reachable from your profile runtime/,
    ],
  ]) {
    it(`Scenario: Given ${name}, when a page asks, then GET /api/access says what the person can do there, and the help speaks of its folders and models`, async t => {
      const harness = await startWorkbench(t, {
        env: { THREATLINT_PROFILE_WORKER: worker, THREATLINT_WORKER_TOKEN: worker && token },
      });
      const headers = worker ? { 'x-threatlint-worker': token } : {};
      const read = async route => (await harness.api(route, undefined, headers)).body;
      const { capabilities } = hostCapabilities({ THREATLINT_PROFILE_WORKER: worker });
      assert.deepEqual((await read('/api/access')).capabilities, capabilities);
      const { tooltips } = await read('/api/help');
      assert.match(tooltips['open-repo'], folders);
      assert.match(tooltips.provider, models);
      assert.match(tooltips['dashboard-builder'], /Dashboards are saved to your profile\.$/);
    });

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
  }
});
