'use strict';

/**
 * The Supabase project and GitHub as the web app sees them, for tests: the project in memory of
 * supabase-orgs-fake.cjs, asked by the real link (lib/web-organizations/project-link.cjs) through its
 * gateway functions, with the real GitHub access service and the real entrance for the web of the credential
 * service in front, which believe the subject of a person's token, and the real report files service; GitHub
 * is a fake.
 *
 *   startWebProject(t) -> { project, stub, access, fetchImpl, createPool, opened, credentials, link, lookup,
 *                           now, log, logs, github, advance, callsOf }
 *     fetchImpl reaches the project and its services, and opened has what the credential service was asked.
 *     credentials.models(url, headers) answers it for a model service, and credentials.handle is the
 *     service itself; a test may put another there.
 *     access is startGithubAccess()'s, github.down makes GitHub's search fail, advance(ms) moves the clock,
 *     callsOf(name) has the project's calls, named as the desktop names them (callName()).
 *     At the end of the test what closers holds is closed, then the link, and nothing logged may name a
 *     person. With { project, access } it is over that project and that GitHub access service instead of
 *     new ones, which the test may share with a desktop app (organizations-computer.cjs). A project on
 *     PostgreSQL has createPool (gatewayPools() of supabase-pg.cjs), and is its own stub
 *   searchAt(github)   the fetch of GitHub's search of usernames, for another app over the same project
 *
 *   startWebGateway(t) -> { …startWebProject(t), web, origin, workers, tokenOf, signIn, call }
 *     The web gateway itself over that project, with the Auth0 fixture and one fake worker for each
 *     profile: workers.running (id -> { user, sockets }), .acquired and .stopped (ids), .handed (id ->
 *     the connections it was given last), .requests ({ url, headers, text } of what they were sent). One
 *     is started by a request only, and a stop ends its sockets. workers.modelOf(id) is the organization
 *     model in the worker of a profile (lib/model-questions.cjs), which the gateway answers over the real
 *     routes; workers.asked has the bodies of those answers, by id. tokenOf(person, { claims }) is an
 *     access token of provider, the Auth0 fixture, given to person just now.
 *     signIn(person) -> a browser: { cookie, user, token, get(route), post(route, json), socket() }. An answer is
 *     { status, body, cookie }, and the browser goes on with the cookie that came last. socket() opens the
 *     page's WebSocket: { status, isOpen() }. at(cookie) is a browser with another cookie.
 *     With { workbench: { port, token } } the worker of every profile is that Workbench, started in a
 *     worker's environment with that token (workbench.cjs). workbench(user) may answer another for each
 *     profile, such as a library worker (library-worker.cjs). The rest of the options go to
 *     startWebProject()
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const { WebSocket, WebSocketServer } = require('ws');
const { createWebApp } = require('../../web-server.cjs');
const { createAuth0Fixture } = require('./auth0.cjs');
const { boundPort } = require('./ports.cjs');
const { webCredentialService } = require('./credential-service.cjs');
const { PATH: REPORT_FILES_PATH, reportFilesService } = require('./report-files-service.cjs');
const { createModelQuestions, createWorkerModel } = require('../../lib/model-questions.cjs');
const { registerModelQuestionRoutes } = require('../../lib/routes/organization-model.cjs');
const { createGitHubLookup } = require('../../lib/github-lookup.cjs');
const { createProjectLink } = require('../../lib/web-organizations/project-link.cjs');
const { OCTOCAT, ALICE_GITHUB } = require('./supabase-auth-stub.cjs');
const { startOrganizationsProject, BOB_GITHUB, CAROL_GITHUB } = require('./supabase-orgs-fake.cjs');
const { BELIEVING, startGithubAccess } = require('./supabase-orgs-github-fake.cjs');

const CREDENTIALS_PATH = '/functions/v1/threatlint-credentials-web';
const PEOPLE = [OCTOCAT, ALICE_GITHUB, BOB_GITHUB, CAROL_GITHUB];

/** The fetch of GitHub's search, which knows PEOPLE, unless github.down. */
const searchAt = github => async url => {
  if (github.down) throw new TypeError('fetch failed');
  const name = url.split('/').pop();
  const { login, githubId } = PEOPLE.find(({ login: a, githubId: b }) => [a, b].includes(name));
  return Response.json({ login, id: Number(githubId), name: login, type: 'User' });
};

async function startWebProject(t, shared = {}) {
  const project = shared.project ?? (await startOrganizationsProject(t));
  const { stub } = project;
  let time = Date.now();
  const now = () => time;
  stub.now = now;
  const access = shared.access ?? (await startGithubAccess(project));
  const credentials = { models: () => Response.json({ data: [] }) };
  credentials.handle = await webCredentialService(
    (url, init) =>
      String(url).startsWith(stub.url)
        ? stub.fetchImpl(url, init)
        : credentials.models(String(url), new Headers(init.headers)),
    { person: BELIEVING },
  );
  const reportFiles = { handle: await reportFilesService(stub.fetchImpl), isMissing: false };
  const opened = [];
  const fetchImpl = async (url, init) => {
    const { pathname } = new URL(String(url));
    if (pathname === REPORT_FILES_PATH)
      return reportFiles.isMissing
        ? Response.json({ code: 'NOT_FOUND', message: 'Not deployed' }, { status: 404 })
        : reportFiles.handle(new Request(url, init));
    if (pathname !== CREDENTIALS_PATH) return access.fetchImpl(url, init);
    opened.push(JSON.parse(init.body));
    return credentials.handle(new Request(url, init));
  };
  const logs = [];
  const log = message => logs.push(message);
  const github = { down: false };
  const lookup = createGitHubLookup({ fetchImpl: searchAt(github) });
  /** The project in memory names a function that it does not have as PostgREST does; PostgreSQL says 42883. */
  const memoryPool = () => {
    const pool = project.gatewayPool();
    return {
      ...pool,
      async connect() {
        const client = await pool.connect();
        const query = async (...statement) => {
          try {
            return await client.query(...statement);
          } catch (error) {
            throw error.code === 'PGRST202' ? Object.assign(error, { code: '42883' }) : error;
          }
        };
        return { ...client, query };
      },
    };
  };
  const { createPool = memoryPool } = project;
  const link = createProjectLink({
    config: { url: stub.url, key: stub.key, database: {} },
    ...{ fetchImpl, createPool, log },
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
    ...{
      project,
      stub,
      access,
      fetchImpl,
      opened,
      credentials,
      reportFiles,
      link,
      lookup,
      now,
      log,
      logs,
      github,
      closers,
    },
    createPool,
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

/**
 * The workers of the profiles: one server for all, which tells them apart by the worker's own token, or
 * workbench, a real one that every profile has, or the function that has one for each.
 */
async function startWorkers(workbench) {
  const running = new Map();
  const [acquired, stopped, requests, handed, asked] = [[], [], [], new Map(), new Map()];
  let onReady = null;
  /** The part of a worker that asks for the organization's model. */
  function questionsOf(id) {
    const questions = createModelQuestions();
    const app = express();
    app.use(express.json(), (req, _res, next) => {
      if (req.method === 'POST') asked.set(id, [...(asked.get(id) ?? []), req.body]);
      next();
    });
    registerModelQuestionRoutes(app, { questions });
    return { questions, app };
  }
  const ownerOf = req => req.headers['x-threatlint-worker'];
  const server = http.createServer((req, res) => {
    if (req.url.startsWith('/internal/organization-model/')) {
      const app = running.get(ownerOf(req))?.app;
      return app ? app(req, res) : req.destroy();
    }
    let text = '';
    req.on('data', chunk => (text += chunk));
    req.on('end', () => {
      requests.push({ url: req.url, headers: req.headers, text });
      if (req.url === '/internal/management/scm')
        handed.set(ownerOf(req), JSON.parse(text).connections);
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ worker: ownerOf(req), path: req.url }));
    });
  });
  const wss = new WebSocketServer({ server });
  wss.on('connection', (socket, req) => running.get(ownerOf(req))?.sockets.add(socket));
  const port = await listen(server);
  const lease = ({ user, worker }) => ({ user, worker, release() {} });
  const isIn = entry => running.get(entry.user.id) === entry;
  const workers = {
    async acquire(user) {
      acquired.push(user.id);
      const known = running.get(user.id);
      const entry = known ?? { sockets: new Set(), ...questionsOf(user.id) };
      const own = typeof workbench === 'function' ? workbench(user) : workbench;
      const place = own ?? { port, token: user.id };
      entry.worker ??= { workerPort: place.port, ...place, alive: () => isIn(entry) };
      running.set(user.id, Object.assign(entry, { user }));
      if (!known) onReady(user, entry.worker);
      return lease(entry);
    },
    leaseIfReady: id => (running.has(id) ? lease(running.get(id)) : null),
    runningIds: () => [...running.keys()],
    isWorking: async () => true,
    async stopProfile(id) {
      const entry = running.get(id);
      running.delete(id);
      stopped.push(id);
      entry?.questions.close();
      for (const socket of entry?.sockets ?? []) socket.terminate();
      return Boolean(entry);
    },
    async close() {
      for (const { questions } of running.values()) questions.close();
      for (const socket of wss.clients) socket.terminate();
      wss.close();
      await shut(server);
    },
  };
  const start = hooks => {
    ({ onReady } = hooks);
    return workers;
  };
  const modelOf = id => createWorkerModel(running.get(id).questions);
  return { workers, start, running, acquired, stopped, requests, handed, asked, modelOf };
}

async function startWebGateway(t, { workbench, ...shared } = {}) {
  const context = await startWebProject(t, shared);
  const { stub, fetchImpl, createPool, lookup, now, log, logs, closers } = context;
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-web-gateway-'));
  const provider = createAuth0Fixture();
  /** fail(address) answers instead of the sign-in service, or throws, unless it is null. */
  const signInService = { fail: null };
  const auth0Fetch = async (...request) =>
    signInService.fail?.(String(request[0])) ?? provider.fetch(...request);
  const { workers, start, ...seen } = await startWorkers(workbench);
  const bound = await boundPort();
  const origin = `http://127.0.0.1:${bound.port}`;
  const web = createWebApp({
    librarySync: { throttleMs: 0, intervalMs: 0 },
    ...{
      directory,
      origin,
      workers: start,
      log,
      mode: 'process',
      companies: [],
      supabaseUsers: false,
    },
    ...{ auth0: provider.configuration, auth0Fetch },
    adminSubjects: [`github|${BOB_GITHUB.githubId}`],
    webOrganizations: {
      config: { url: stub.url, key: stub.key, host: 'project.example', database: {} },
      ...{ createPool, fetchImpl, lookup, now },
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
      ...{ status: response.status, body: isJson && text ? JSON.parse(text) : text },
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
    const token = tokenOf(person, { claims });
    const Authorization = `Bearer ${token}`;
    const answer = await call('/auth/session', {
      ...{ method: 'POST', headers: { Authorization, ...headers } },
    });
    return Object.assign(at(answer.cookie, answer.body.user), { answer, token });
  }
  return {
    ...{ ...context, web, origin, directory, workers: { ...workers, ...seen } },
    ...{ call, at, tokenOf, signIn, signInService, provider },
  };
}

module.exports = { searchAt, startWebProject, startWebGateway };
