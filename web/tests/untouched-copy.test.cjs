'use strict';

/**
 * Feature: a copy of a repository goes only when nothing in it would be lost (lib/untouched-copy.cjs). Real git, on
 * a made-up repository that the real clone copied.
 */
const { describe, it } = require('node:test');
// The review tools' git reads the profile folder on Windows: a made-up one.
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { createStore } = require('../lib/store.cjs');
const { untouchedCopy } = require('../lib/untouched-copy.cjs');
const { repositoryServer, URL } = require('./helpers/repository-copies.cjs');
const { git } = require('./helpers/test-git.cjs');
const { until } = require('./helpers/wait.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

const isUntouched = ({ server, repoPath, commit, tag }) =>
  untouchedCopy({
    git: (args, options) => server.execFile('git', args, options),
    repoPath,
    commit,
    url: URL,
    tag,
  });

/** A new clone of a repository after prepare(server), and git in it. */
async function cloned(t, prepare = () => {}, tag) {
  const server = repositoryServer(t);
  prepare(server);
  const { repoPath } = await server.clone(createStore(null), { branch: tag });
  const run = (...args) => git(repoPath, args).trim();
  return { server, repoPath, commit: run('rev-parse', 'HEAD'), tag, run };
}
/** What `git tag -a` does. */
function annotate(folder, name, commit) {
  const text = `object ${commit}\ntype commit\ntag ${name}\ntagger t <t@example.invalid> 1 +0000\n\nnotes\n`;
  const object = `tag ${text.length}\0${text}`;
  const id = crypto.createHash('sha1').update(object).digest('hex');
  const place = path.join(folder, '.git', 'objects', id.slice(0, 2));
  fs.mkdirSync(place, { recursive: true });
  fs.writeFileSync(path.join(place, id.slice(2)), zlib.deflateSync(object));
  fs.writeFileSync(path.join(folder, '.git', 'refs', 'tags', name), `${id}\n`);
}

describe('Feature: a review leaves the copy as it was fetched', () => {
  it('Scenario: Given a model that reads files and asks git, when its review of a clone has ended, then the copy is untouched, so it goes', async t => {
    const server = repositoryServer(t);
    const tools = [
      ['Read', { file_path: 'app.js' }],
      ['Glob', { pattern: '**/*' }],
      ['Grep', { pattern: 'two' }],
      ['Bash', { command: 'git status --short' }],
      ['Bash', { command: 'git log --oneline -3' }],
      ['Bash', { command: 'git diff HEAD' }],
    ];
    const harness = await startWorkbench(t, {
      integrations: {
        execFile: server.execFile,
        createRepositoryDirectory: prefix => fs.mkdtempSync(path.join(server.temporary, prefix)),
      },
      runProvider: async ({ execute }) => {
        for (const [name, input] of tools) answers.push(await execute(name, input));
        return '# Report\n\nNo findings.\n';
      },
    });
    const answers = [];
    const { body } = await harness.api('/api/session/clone', { url: URL });
    const events = await harness.run(await harness.connect(), {
      action: 'run_pipeline',
      sessionId: body.sessionId,
      agentIds: ['appsec-code-reviewer'],
      provider: 'lmstudio',
      model: 'test-fixture',
      target: 'the repository',
    });
    assert.equal(events.at(-1).status, 'complete', JSON.stringify(events.at(-1)));
    assert.equal(answers.length, tools.length);
    assert.doesNotMatch(answers.join('\n'), /Error|Tool error/);
    await until(() => fs.readdirSync(server.temporary).length === 0, 'the copy to go');
  });
});

describe('Feature: work that is saved nowhere else is found', () => {
  const write = (repoPath, name, text = 'mine\n') => {
    fs.mkdirSync(path.dirname(path.join(repoPath, name)), { recursive: true });
    fs.writeFileSync(path.join(repoPath, name), text);
  };
  function commitMine({ repoPath, run }) {
    run('commit', '-q', '--allow-empty', '-m', 'mine');
    fs.rmSync(path.join(repoPath, '.git', 'COMMIT_EDITMSG')); // which other ways to a commit do not leave
  }
  /** Makes a commit that only this name still knows: HEAD left it, and the record of that is gone. */
  const nameAside =
    name =>
    ({ repoPath, run }) => {
      const log = path.join(repoPath, '.git', 'logs', 'HEAD');
      const before = fs.readFileSync(log);
      commitMine({ repoPath, run });
      write(repoPath, `.git/${name}`, `${run('rev-parse', 'HEAD')}\n`);
      run('reset', '-q', '--hard', 'HEAD~1');
      fs.writeFileSync(log, before);
    };
  /** Git names the folder of a submodule by a commit, and says nothing about files that are put into it. */
  const withSubmodule = server => {
    server.git('update-index', '--add', '--cacheinfo', `160000,${'1'.repeat(40)},sub`);
    server.git('commit', '-q', '-m', 'submodule');
  };
  for (const [work, change, prepare = () => {}] of [
    ['an edited file', ({ repoPath }) => write(repoPath, 'app.js')],
    ['a new file', ({ repoPath }) => write(repoPath, 'notes.md')],
    [
      'a file that git ignores',
      ({ repoPath }) => write(repoPath, 'local.env'),
      server => server.commit({ '.gitignore': 'local.env\n' }),
    ],
    ['a deleted file', ({ repoPath }) => fs.rmSync(path.join(repoPath, 'app.js'))],
    [
      'an edit that was only added',
      ({ repoPath, run }) => {
        write(repoPath, 'app.js');
        run('add', 'app.js');
      },
    ],
    ['a changed mode', ({ run }) => run('update-index', '--chmod=+x', 'app.js')],
    [
      'an edit that git was told not to look at',
      ({ repoPath, run }) => {
        write(repoPath, 'app.js');
        run('update-index', '--assume-unchanged', 'app.js');
      },
    ],
    [
      'an edit in a file that git was told to skip',
      ({ repoPath, run }) => {
        write(repoPath, 'app.js');
        run('update-index', '--skip-worktree', 'app.js');
      },
    ],
    ['a commit', commitMine],
    [
      'a commit that HEAD has left again',
      copy => {
        commitMine(copy);
        copy.run('reset', '-q', '--hard', 'HEAD~1');
      },
    ],
    [
      'only the end of the record of where HEAD was',
      ({ repoPath, run }) => {
        fs.writeFileSync(path.join(repoPath, '.git', 'logs', 'HEAD'), ''); // as git reflog expire
        run('reset', '-q', '--hard');
      },
    ],
    [
      'the address of another server',
      ({ run }) => run('config', 'remote.origin.url', 'https://other.example.test/app.git'),
    ],
    ['a hook', ({ repoPath }) => write(repoPath, '.git/hooks/pre-commit')],
    ['a pattern of files to ignore', ({ repoPath }) => write(repoPath, '.git/info/exclude')],
    ['a file beside those of git', ({ repoPath }) => write(repoPath, '.git/notes.txt')],
    [
      // Git for Windows does not open such a folder, and says so only as a warning.
      'a file with a path of more than 260 characters',
      ({ repoPath }) => write(repoPath, `${`${'d'.repeat(20)}/`.repeat(12)}notes.md`),
    ],
    [
      'a repository in a folder with files of this one',
      ({ repoPath }) => git(path.join(repoPath, 'src'), ['init', '-q']),
    ],
    ['a commit on a branch of its own', nameAside('refs/heads/mine')],
    ['a stash', nameAside('refs/stash')],
    ['a commit that only a tag names', nameAside('refs/tags/mine')],
    ['a commit below the name of another server', nameAside('refs/remotes/mine/main')],
    ['a tag with a text', ({ repoPath, commit }) => annotate(repoPath, 'mine', commit)],
    [
      'another checkout',
      ({ repoPath }) =>
        fs.mkdirSync(path.join(repoPath, '.git', 'worktrees', 'mine'), { recursive: true }),
    ],
    [
      'a submodule',
      ({ repoPath }) =>
        fs.mkdirSync(path.join(repoPath, '.git', 'modules', 'sub'), { recursive: true }),
    ],
    [
      'a file in the folder of a submodule that was not fetched',
      ({ repoPath }) => write(repoPath, path.join('sub', 'notes.md')),
      withSubmodule,
    ],
    [
      'a link to a folder of a person in the place of a submodule',
      ({ server, repoPath }) => {
        fs.rmdirSync(path.join(repoPath, 'sub'));
        fs.symlinkSync(path.join(server.served, 'src'), path.join(repoPath, 'sub'), 'junction');
      },
      withSubmodule,
    ],
    ['a setting that no clone writes', ({ run }) => run('config', 'core.autocrlf', 'false')],
    ['another value of one that it writes', ({ run }) => run('config', 'core.splitIndex', 'true')],
    [
      'a repository in it',
      ({ repoPath }) => {
        fs.mkdirSync(path.join(repoPath, 'inner'));
        git(path.join(repoPath, 'inner'), ['init', '-q']);
      },
    ],
    [
      'no record of where HEAD was',
      ({ repoPath }) => fs.rmSync(path.join(repoPath, '.git', 'logs'), { recursive: true }),
    ],
    [
      'no repository of its own, but one above it',
      ({ server, repoPath }) => {
        fs.rmSync(path.join(repoPath, '.git'), { recursive: true });
        for (const name of fs.readdirSync(repoPath))
          fs.rmSync(path.join(repoPath, name), { recursive: true });
        git(server.root, ['init', '-q']);
      },
    ],
  ])
    it(`Scenario: Given a new clone, when there is ${work} in it, then it is no longer what was fetched`, async t => {
      const copy = await cloned(t, prepare);
      assert.equal(await isUntouched(copy), true);
      change(copy);
      assert.equal(await isUntouched(copy), false);
    });

  it('Scenario: Given a clone of a tag with a text, when it is looked at, then that tag is no work of a person', async t => {
    const copy = await cloned(
      t,
      server => annotate(server.served, 'v1', server.git('rev-parse', 'HEAD')),
      'v1',
    );
    assert.notEqual(copy.run('rev-parse', 'refs/tags/v1'), copy.commit);
    assert.equal(await isUntouched(copy), true);
  });

  it('Scenario: Given a copy of an earlier version, with the examples that git puts into a clone, when it is looked at, then they are no work of a person', async t => {
    const copy = await cloned(t);
    write(copy.repoPath, '.git/hooks/pre-commit.sample');
    write(copy.repoPath, '.git/info/exclude', '# git ls-files --others\n#\n\n');
    write(copy.repoPath, '.git/description');
    assert.equal(await isUntouched(copy), true);
  });

  it('Scenario: Given a copy whose settings name a program for its files, when it is looked at, then that program is not started', async t => {
    const copy = await cloned(t, one => one.commit({ '.gitattributes': '* filter=mine\n' }));
    const { server, repoPath } = copy;
    const ran = path.join(server.root, 'ran').replaceAll('\\', '/');
    const setting = `[filter "mine"]\n\tclean = "echo ran > '${ran}'; cat"\n`;
    fs.appendFileSync(path.join(repoPath, '.git', 'config'), setting);
    fs.utimesSync(path.join(repoPath, 'app.js'), 1, 1); // so that git would look into it
    assert.equal(await isUntouched(copy), false);
    assert.equal(fs.existsSync(ran), false);
    git(repoPath, ['status']);
    assert.equal(fs.existsSync(ran), true);
  });

  it('Scenario: Given a changed file that is too large to hold in memory, when the copy is looked at, then it is not read here', async t => {
    const copy = await cloned(t);
    fs.truncateSync(path.join(copy.repoPath, 'app.js'), 64 * 1024 * 1024 + 1);
    const read = t.mock.method(fs.promises, 'readFile');
    assert.equal(await isUntouched(copy), false);
    assert.equal(read.mock.callCount(), 0);
  });

  it('Scenario: Given a program of this computer that leaves out a part of a file for git, when a person adds such a part, then the copy is no longer what was fetched, although git shows no change', async t => {
    const copy = await cloned(t, one =>
      one.commit({ 'book.txt': 'code\n', '.gitattributes': '*.txt filter=strip -text\n' }),
    );
    // The tests keep the settings of the computer away from git, so only its list of them names the program.
    const { execFile } = copy.server;
    copy.server.execFile = async (program, args, options) => {
      const { stdout } = await execFile(program, args, options);
      const isOfComputer = args.includes('config') && !args.includes('--local');
      return { stdout: isOfComputer ? `${stdout}filter.strip.clean\0` : stdout };
    };
    assert.equal(await isUntouched(copy), true);
    const [book, config] = ['book.txt', '.git/config'].map(name => path.join(copy.repoPath, name));
    const before = fs.readFileSync(config, 'utf8');
    fs.appendFileSync(config, '[filter "strip"]\n\tclean = "sed /output/d"\n');
    fs.appendFileSync(book, 'output of a long run\n');
    fs.utimesSync(book, 1, 1); // so that git need not read it once more
    copy.run('add', 'book.txt');
    fs.writeFileSync(config, before);
    assert.equal(copy.run('status', '--porcelain'), '');
    assert.equal(await isUntouched(copy), false);
  });

  it('Scenario: Given the commit that was fetched, when the copy is at another one, then it is not what was fetched', async t => {
    const copy = await cloned(t);
    assert.equal(await isUntouched({ ...copy, commit: 'a'.repeat(40) }), false);
  });
});

describe('Feature: a file that git shows as changed from the start is not work of a person', () => {
  // Git writes these as they are, and then compares them with what it would save: Unix line ends.
  for (const [ends, text] of [
    ['Windows line ends', 'one\r\ntwo\r\n'],
    ['mixed line ends', 'one\r\ntwo\n'],
  ])
    it(`Scenario: Given a repository that holds ${ends} in a file called text, when it is cloned, then the copy is untouched until the file is edited`, async t => {
      const copy = await cloned(t, server => {
        server.commit({ 'windows.txt': text });
        server.commit({ '.gitattributes': '*.txt text\n' });
      });
      const { repoPath } = copy;
      // The time of the file no longer says that it is the one git wrote.
      const file = path.join(repoPath, 'windows.txt');
      fs.utimesSync(file, 1, 1);
      assert.match(git(repoPath, ['status', '--porcelain']), /windows\.txt/);
      assert.equal(await isUntouched(copy), true);
      fs.appendFileSync(file, 'mine\n');
      assert.equal(await isUntouched(copy), false);
    });

  it('Scenario: Given many files whose line ends git changes, when the copy is looked at, then what git wrote counts as untouched, and one git tells of all', async t => {
    const copy = await cloned(t, server => {
      const names = Array.from({ length: 250 }, (_, n) => `more/a file ${n}.txt`);
      const files = ['windows.txt', ...names].map(name => [name, 'one\r\ntwo\n']);
      server.commit(Object.fromEntries(files));
      server.commit({ '.gitattributes': '*.txt text eol=crlf\n' });
    });
    const file = path.join(copy.repoPath, 'windows.txt');
    assert.equal(fs.readFileSync(file, 'utf8'), 'one\r\ntwo\r\n');
    for (const name of fs.readdirSync(copy.repoPath, { recursive: true }))
      if (name.endsWith('.txt')) fs.utimesSync(path.join(copy.repoPath, name), 1, 1);
    const { runs } = copy.server;
    runs.length = 0;
    assert.equal(await isUntouched(copy), true);
    assert.equal(runs.filter(args => args.includes('cat-file')).length, 1);
    fs.appendFileSync(file, 'mine\r\n');
    assert.equal(await isUntouched(copy), false);
  });
});
