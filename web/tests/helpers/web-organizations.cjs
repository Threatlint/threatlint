'use strict';

/**
 * The Supabase project and GitHub as the web app sees them, for tests: the project in memory of
 * supabase-orgs-fake.cjs, asked by the real link (lib/web-organizations/project-link.cjs) through its
 * gateway functions, with the real GitHub access service in front; GitHub is a fake.
 *
 *   startWebProject(t) -> { project, stub, access, link, lookup, now, log, logs, github, advance, callsOf }
 *     access is startGithubAccess()'s, github.down makes GitHub's search fail, advance(ms) moves the clock,
 *     callsOf(name) has the project's calls, named as the desktop names them (callName()).
 *     At the end of the test nothing logged may name a person
 */
const assert = require('node:assert/strict');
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
  t.after(async () => {
    await link.close();
    const logged = logs.join('\n');
    for (const { login, githubId } of PEOPLE)
      for (const personal of [login, githubId]) assert.equal(logged.includes(personal), false);
  });
  return {
    ...{ project, stub, access, link, lookup, now, log, logs, github },
    advance: ms => (time += ms),
    callsOf: name => stub.calls.filter(call => call.name === name),
  };
}

module.exports = { startWebProject };
