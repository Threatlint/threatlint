'use strict';

/**
 * The Supabase project and GitHub as the web app sees them, for tests: the project in memory of
 * supabase-orgs-fake.cjs, asked by the real link (lib/web-organizations/project-link.cjs) through its
 * gateway functions, with the real GitHub access service in front; GitHub is a fake.
 *
 *   startWebProject(t) -> { project, stub, access, link, lookup, now, log, logs, github, advance, callsOf }
 *     access is startGithubAccess()'s, github.down makes GitHub's search fail, advance(ms) moves the clock,
 *     callsOf(name) has the project's calls, named as the desktop names them (callName()).
 *     At the end of the test what closers holds is closed, then the link, and nothing logged may name a
 *     person
 *
 *   startWebGateway(t) -> { …startWebProject(t), web, origin, workers, tokenOf, signIn, call }
 *     The web gateway itself over that project, with the Auth0 fixture and one fake worker for each profile:
 *     workers.running (id -> { user, sockets }), .acquired and .stopped (ids), .handed (id -> the
 *     connections it was given last). One is started by a request only, and a stop ends its sockets.
 *     tokenOf(person, { claims }) is an access token of the Auth0 fixture, given to person just now.
 *     signIn(person) -> a browser: { cookie, user, get(route), post(route, json), socket() }. An answer is
 *     { status, body, cookie }, and the browser goes on with the cookie that came last. socket() opens the
 *     page's WebSocket: { status, isOpen() }. at(cookie) is a browser with another cookie
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { WebSocket, WebSocketServer } = require('ws');
const { createWebApp } = require('../../web-server.cjs');
const { createAuth0Fixture } = require('./auth0.cjs');
const { boundPort } = require('./ports.cjs');
const { createGitHubLookup } = require('../../lib/github-lookup.cjs');
const { createProjectLink } = require('../../lib/web-organizations/project-link.cjs');
const { OCTOCAT, ALICE_GITHUB } = require('./supabase-auth-stub.cjs');
const { startOrganizationsProject, BOB_GITHUB, CAROL_GITHUB } = require('./supabase-orgs-fake.cjs');
const { startGithubAccess } = require('./supabase-orgs-github-fake.cjs');

const PEOPLE = [OCTOCAT, ALICE_GITHUB, BOB_GITHUB, CAROL_GITHUB];

async function startWebProject(t) {
  const project = await startOrganizationsProject(t);
  const { stub } = project;
  let time = Date.now();
  const now = () => time;
  stub.now = now;
  const access = await startGithubAccess(project);
  const logs = [];
  const log = message => logs.push(message);
  const github = { down: false };
  const lookup = createGitHubLookup({
    async fetchImpl(url) {
      if (github.down) throw new TypeError('fetch failed');
      const name = url.split('/').pop();
      const { login, githubId } = PEOPLE.find(({ login: a, githubId: b }) => [a, b].includes(name));
      return Response.json({ login, id: Number(githubId), name: login, type: 'User' });
    },
  });
  const link = createProjectLink({
    config: { url: stub.url, key: stub.key, database: {} },
    ...{ fetchImpl: access.fetchImpl, createPool: project.gatewayPool, log },
  });
  const closers = [];
  t.after(async () => {
    for (const close of closers) await close();
    await link.close();
    const logged = logs.join('\n');
    for (const { login, githubId } of PEOPLE)
      for (const personal of [login, githubId]) assert.equal(logged.includes(personal), false);
  });
  return {
    ...{ project, stub, access, link, lookup, now, log, logs, github, closers },
    advance: ms => (time += ms),
    callsOf: name => stub.calls.filter(call => call.name === name),
  };
}

const listen = server =>
  new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
const shut = server => {
  server.closeAllConnections();
  return new Promise(resolve => server.close(resolve));
};

/** The workers of the profiles: one server for all, which tells them apart by the worker's own token. */
async function startWorkers() {
  const running = new Map();
  const [acquired, stopped, handed] = [[], [], new Map()];
  const ownerOf = req => req.headers['x-threatlint-worker'];
  const server = http.createServer((req, res) => {
    let text = '';
    req.on('data', chunk => (text += chunk));
    req.on('end', () => {
      if (req.url === '/internal/management/scm')
        handed.set(ownerOf(req), JSON.parse(text).connections);
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ worker: ownerOf(req), path: req.url }));
    });
  });
  const wss = new WebSocketServer({ server });
  wss.on('connection', (socket, req) => running.get(ownerOf(req))?.sockets.add(socket));
  const port = await listen(server);
  const lease = ({ user }) => ({
    ...{ user, worker: { port, workerPort: port, token: user.id } },
    release() {},
  });
  const workers = {
    async acquire(user) {
      acquired.push(user.id);
      const entry = running.get(user.id) ?? { sockets: new Set() };
      running.set(user.id, Object.assign(entry, { user }));
      return lease(entry);
    },
    leaseIfReady: id => (running.has(id) ? lease(running.get(id)) : null),
    runningIds: () => [...running.keys()],
    isWorking: async () => true,
    async stopProfile(id) {
      const entry = running.get(id);
      running.delete(id);
      stopped.push(id);
      for (const socket of entry?.sockets ?? []) socket.terminate();
      return Boolean(entry);
    },
    async close() {
      for (const socket of wss.clients) socket.terminate();
      wss.close();
      await shut(server);
    },
  };
  return { workers, running, acquired, stopped, handed };
}

async function startWebGateway(t) {
  const context = await startWebProject(t);
  const { project, stub, access, lookup, now, log, logs, closers } = context;
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-web-gateway-'));
  const provider = createAuth0Fixture();
  /** fail(address) answers instead of the sign-in service, or throws, unless it is null. */
  const signInService = { fail: null };
  const auth0Fetch = async (...request) =>
    signInService.fail?.(String(request[0])) ?? provider.fetch(...request);
  const { workers, ...seen } = await startWorkers();
  const bound = await boundPort();
  const origin = `http://127.0.0.1:${bound.port}`;
  const web = createWebApp({
    ...{ directory, origin, workers, log, mode: 'process', companies: [], supabaseUsers: false },
    ...{ auth0: provider.configuration, auth0Fetch },
    adminSubjects: [`github|${BOB_GITHUB.githubId}`],
    webOrganizations: {
      config: { url: stub.url, key: stub.key, host: 'project.example', database: {} },
      ...{ createPool: project.gatewayPool, fetchImpl: access.fetchImpl, lookup, now },
    },
  });
  await bound.serveOn(web.server);
  closers.push(async () => {
    await web.close();
    await bound.close();
    fs.rmSync(directory, { recursive: true, force: true });
    assert.deepEqual(
      logs.filter(line => /changed access failed/.test(line)),
      [],
    );
  });

  async function call(
    route,
    { cookie, json, headers = {}, method = json ? 'POST' : 'GET', signal } = {},
  ) {
    const response = await fetch(`${origin}${route}`, {
      ...{ method, redirect: 'manual', signal },
      headers: {
        ...{ Connection: 'close', Origin: origin },
        ...(cookie ? { Cookie: cookie } : {}),
        ...(json ? { 'Content-Type': 'application/json' } : {}),
        ...headers,
      },
      ...(json ? { body: JSON.stringify(json) } : {}),
    });
    const text = await response.text();
    const isJson = response.headers.get('content-type')?.includes('json');
    return {
      ...{ status: response.status, body: isJson ? JSON.parse(text) : text },
      ...{ cookie: response.headers.get('set-cookie')?.split(';')[0], headers: response.headers },
    };
  }

  function at(cookie, user = null) {
    const go = async (route, options) => {
      const answer = await call(route, { cookie: browser.cookie, ...options });
      if (answer.cookie) browser.cookie = answer.cookie;
      return answer;
    };
    const browser = {
      ...{ cookie, user },
      get: (route, options) => go(route, options),
      post: (route, json = {}, options) => go(route, { json, ...options }),
      socket() {
        const url = `${origin.replace('http:', 'ws:')}/`;
        const socket = new WebSocket(url, { origin, headers: { Cookie: browser.cookie } });
        const isOpen = () => socket.readyState === WebSocket.OPEN;
        return new Promise(resolve => {
          socket.on('error', () => {});
          socket.once('open', () => resolve({ status: 101, isOpen }));
          socket.once('unexpected-response', (_req, { statusCode }) => {
            socket.terminate();
            resolve({ status: statusCode, isOpen });
          });
        });
      },
    };
    return browser;
  }

  /** person of the project, or the subject of another sign-in. */
  function tokenOf(person, { claims } = {}) {
    const subject = person.githubId ? `github|${person.githubId}` : person.subject;
    const [displayName, email] = ['Somebody', `${crypto.randomUUID()}@example.test`];
    return provider.issue({ subject, displayName, email, claims });
  }
  /** claims and headers as they are sent. */
  async function signIn(person, { claims, headers } = {}) {
    const Authorization = `Bearer ${tokenOf(person, { claims })}`;
    const answer = await call('/auth/session', {
      ...{ method: 'POST', headers: { Authorization, ...headers } },
    });
    return Object.assign(at(answer.cookie, answer.body.user), { answer });
  }
  return {
    ...{ ...context, web, origin, directory, workers: { ...workers, ...seen } },
    ...{ call, at, tokenOf, signIn, signInService },
  };
}

module.exports = { startWebProject, startWebGateway };
