'use strict';

/**
 * Feature: the organization routes serve many people at once (lib/routes/shared-status.cjs,
 * shared-organizations.cjs, shared-members.cjs and shared-github-access.cjs with sharedFor): every
 * request works with the library of whoever sent it, and with nobody else's. Each person's library is
 * a stand-in here that says whose it is.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const express = require('express');
const { HttpError } = require('../lib/http.cjs');
const { registerSharedGithubAccessRoutes } = require('../lib/routes/shared-github-access.cjs');
const { registerSharedMemberRoutes } = require('../lib/routes/shared-members.cjs');
const { registerSharedOrganizationRoutes } = require('../lib/routes/shared-organizations.cjs');
const { registerSharedStatusRoutes } = require('../lib/routes/shared-status.cjs');
const { UNREACHABLE } = require('../lib/routes/shared-library.cjs');

const ROOT = '/api/shared-library';
/** Every route of the four modules: method, path and the step of the library that answers it. */
const ROUTES = [
  ['GET', '', 'status'],
  ['POST', '/organizations/refresh', 'organizations.refresh'],
  ['POST', '/organizations/create', 'organizations.create'],
  ['POST', '/organizations/accept', 'organizations.accept'],
  ['POST', '/organizations/decline', 'organizations.decline'],
  ['POST', '/organizations/open', 'organizations.open'],
  ['POST', '/organizations/leave', 'organizations.leave'],
  ['POST', '/organizations/delete', 'organizations.delete'],
  ['POST', '/organizations/not-now', 'organizations.notNow'],
  ['GET', '/members', 'members.list'],
  ['POST', '/members/find', 'members.find'],
  ['POST', '/members/add', 'members.add'],
  ['POST', '/members/invite', 'members.invite'],
  ['POST', '/members/revoke', 'members.revoke'],
  ['POST', '/members/role', 'members.setRole'],
  ['POST', '/members/remove', 'members.remove'],
  ['GET', '/github-access', 'githubAccess.read'],
  ['POST', '/members/confirm', 'members.confirm'],
  ['POST', '/github-access/connect', 'githubAccess.connect'],
  ['POST', '/github-access/role', 'githubAccess.setRole'],
  ['POST', '/github-access/disconnect', 'githubAccess.disconnect'],
];

/** A library whose every step answers whose it is and which step ran, after a wait of its own. */
function libraryOf(person, wait) {
  const answers = step => async () => {
    await new Promise(resolve => setTimeout(resolve, wait()));
    return { person, step };
  };
  const library = {};
  for (const [, , step] of ROUTES) {
    const [part, name] = step.split('.');
    if (name) (library[part] ??= {})[name] = answers(step);
    else library[part] = answers(step);
  }
  return library;
}

async function serve(t, sharedFor) {
  const logs = [];
  const log = message => logs.push(message);
  const app = express();
  app.use(express.json());
  for (const register of [
    registerSharedStatusRoutes,
    registerSharedOrganizationRoutes,
    registerSharedMemberRoutes,
    registerSharedGithubAccessRoutes,
  ])
    register(app, { sharedFor, log });
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections();
    return new Promise(resolve => server.close(resolve));
  });
  const ask = async ([method, path], person) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${ROOT}${path}`, {
      method,
      headers: { 'content-type': 'application/json', 'x-person': person },
      ...(method === 'POST' ? { body: '{}' } : {}),
    });
    return { status: response.status, body: await response.json() };
  };
  return { ask, logs, app };
}

describe('Feature: the organization routes with a person of its own for each request', () => {
  it('Scenario: Given two people whose slow requests on every route cross each other, when they are answered, then each gets the answer of their own library', async t => {
    let turn = 0;
    // The later a request came, the sooner its library answers.
    const wait = () => Math.max(0, 40 - turn++);
    const people = { alice: libraryOf('alice', wait), bob: libraryOf('bob', wait) };
    const { ask, app } = await serve(t, async req => {
      await new Promise(resolve => setTimeout(resolve, Number(turn % 3)));
      return people[req.get('x-person')];
    });
    const asked = ROUTES.flatMap(route => ['alice', 'bob'].map(person => ({ route, person })));
    const answers = await Promise.all(asked.map(({ route, person }) => ask(route, person)));
    answers.forEach((answer, n) => {
      const { route, person } = asked[n];
      assert.deepEqual(answer, { status: 200, body: { person, step: route[2] } }, route[1]);
    });
    const mounted = app.router.stack.flatMap(({ route }) => (route ? [route.path] : []));
    assert.deepEqual(
      mounted.sort(),
      ROUTES.map(([, path]) => `${ROOT}${path}`).sort(),
      'every route of the modules is listed here',
    );
  });

  it('Scenario: Given a request without a person, one that is refused and one whose person cannot be told, when it is sent, then no step runs and it is told so', async t => {
    const { ask, logs } = await serve(t, req => {
      const who = req.get('x-person');
      if (who === 'expired')
        throw Object.assign(new HttpError('Sign in again.', 401), { code: 'signed_out' });
      if (who === 'broken') throw new Error('the store said: secret');
      return null;
    });
    for (const route of ROUTES.slice(1)) {
      const nobody = await ask(route, 'nobody');
      assert.deepEqual([nobody.status, nobody.body.code], [409, 'shared_library_off'], route[1]);
      const expired = await ask(route, 'expired');
      assert.deepEqual([expired.status, expired.body.code], [401, 'signed_out'], route[1]);
      const broken = await ask(route, 'broken');
      assert.deepEqual([broken.status, broken.body.error], [503, UNREACHABLE], route[1]);
    }
    const [status] = ROUTES;
    assert.deepEqual((await ask(status, 'nobody')).body, { configured: false, state: 'off' });
    assert.equal((await ask(status, 'expired')).status, 401);
    assert.equal(logs.length, ROUTES.length - 1);
    assert.doesNotMatch(logs.join('\n'), /secret/);
  });
});
