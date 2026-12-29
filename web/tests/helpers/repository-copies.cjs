'use strict';

/**
 * Made-up repositories on a made-up server, for the tests of the copies that ThreatLint makes of them. Git is the
 * real one; it reaches a folder of this computer in place of the server, and nothing else.
 *
 *   const server = repositoryServer(t);            its folder is server.root, and copies are made in server.temporary
 *   server.commit({ 'app.js': 'x\n' });            another commit on main; answers its name
 *   const store = createStore(...);
 *   const copy = await server.clone(store);        the workspace of a real clone, made by workspaces.cjs
 *   server.execFile                                git as the modules start it, with URL as the server's address
 *   server.settings                                { name: value } that the person set for all repositories of the computer
 *   server.before, server.after                    (args, options) => ...: runs around each git, for what happens meanwhile
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { after } = require('node:test');
const { execFileTree } = require('../../lib/child-lifecycle.cjs');
const { createWorkspaces } = require('../../lib/workspaces.cjs');
const { temporaryDirectory } = require('./fs-env.cjs');
const { git, gitEnvironment } = require('./test-git.cjs');

const URL = 'https://git.example.test/team/app.git';

/** env with more settings of git, after those that it has. */
function withSettings(env, settings = {}) {
  let count = Number(env.GIT_CONFIG_COUNT);
  for (const [name, value] of Object.entries(settings)) {
    env[`GIT_CONFIG_KEY_${count}`] = name;
    env[`GIT_CONFIG_VALUE_${count++}`] = value;
  }
  return Object.assign(env, { GIT_CONFIG_COUNT: String(count) });
}

/** By their files: the repositories as they begin, made once for a test file. */
const made = new Map();
after(() => {
  for (const folder of made.values()) fs.rmSync(folder, { recursive: true, force: true });
});

function repositoryServer(t, files = { 'app.js': 'one\n', 'src/lib.js': 'two\n' }) {
  const root = fs.realpathSync.native(temporaryDirectory(t, 'threatlint-copies-test-'));
  const [served, temporary] = [path.join(root, 'server'), path.join(root, 'tmp')];
  fs.mkdirSync(temporary);
  /** Every git that ran, as its words. */
  const runs = [];
  const server = {
    root,
    temporary,
    served,
    runs,
    git: (...args) => git(served, args).trim(),
    commit(changes) {
      for (const [name, content] of Object.entries(changes)) {
        fs.mkdirSync(path.dirname(path.join(served, name)), { recursive: true });
        fs.writeFileSync(path.join(served, name), content);
      }
      server.git('add', '--', ...Object.keys(changes)); // not --all, which would also change line ends
      server.git('commit', '-q', '-m', 'change');
      return server.git('rev-parse', 'HEAD');
    },
    async execFile(program, args, options) {
      runs.push(args);
      await server.before?.(args, options);
      const reaches = args.includes(URL) && !args.includes('config');
      const words = reaches ? args.map(word => (word === URL ? server.served : word)) : [...args];
      // A clone of a folder would copy it whole, whatever --depth says.
      if (words.includes('clone')) words.splice(words.indexOf('clone') + 1, 0, '--no-local');
      const answer = await execFileTree(program, words, {
        ...options,
        env: withSettings(gitEnvironment(options.env), server.settings),
      });
      if (words.includes('clone')) {
        git(words.at(-1), ['config', 'remote.origin.url', URL]);
        const log = path.join(words.at(-1), '.git', 'logs', 'HEAD');
        fs.writeFileSync(log, fs.readFileSync(log, 'utf8').replace(/from .+/, `from ${URL}`));
      }
      await server.after?.(args, options);
      return answer;
    },
    async clone(store, { branch, folder = temporary } = {}) {
      const workspaces = createWorkspaces({
        store,
        integrations: {
          execFile: server.execFile,
          createRepositoryDirectory: prefix => fs.mkdtempSync(path.join(folder, prefix)),
        },
      });
      const { sessionId } = await workspaces.clone({ url: URL, branch });
      return store.sessions.get(sessionId);
    },
  };
  const key = JSON.stringify(files);
  if (made.has(key)) {
    fs.cpSync(made.get(key), served, { recursive: true });
    return server;
  }
  fs.mkdirSync(served);
  server.git('init', '-q', '--initial-branch=main');
  server.git('config', 'core.autocrlf', 'false');
  server.commit(files);
  made.set(key, fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-copies-made-')));
  fs.cpSync(served, made.get(key), { recursive: true });
  return server;
}

module.exports = { repositoryServer, URL };
