'use strict';

/** Feature: a profile container starts without what a killed process left in its temporary folder (lib/leftovers.cjs). */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {
  leftoverFolders,
  removeLeftovers,
  RUN_PREFIXES,
  WORKSPACE_PREFIXES,
} = require('../lib/leftovers.cjs');
const { createStore } = require('../lib/store.cjs');
const { profileEnvironment, temporaryDirectory } = require('./helpers/fs-env.cjs');
const { repositoryServer } = require('./helpers/repository-copies.cjs');

function profile(t) {
  const home = temporaryDirectory(t, 'threatlint-leftovers-test-');
  const temporary = path.join(home, 'tmp');
  fs.mkdirSync(temporary);
  const store = createStore(path.join(home, 'state'));
  return {
    home,
    temporary,
    store,
    folder(name) {
      const folder = path.join(temporary, name);
      fs.mkdirSync(path.join(folder, 'repo'), { recursive: true });
      fs.writeFileSync(path.join(folder, 'repo', 'app.js'), 'source\n');
      return folder;
    },
    workspace: folder => store.create(path.join(folder, 'repo'), true, folder),
    async clean() {
      await removeLeftovers(leftoverFolders(temporary), store);
      return fs.readdirSync(temporary).sort();
    },
  };
}

describe('Feature: a profile container removes what a killed process left', () => {
  it('Scenario: Given folders of runs, clones without a workspace, workspaces and other files, when they are cleaned, then only the first two are gone', async t => {
    const p = profile(t);
    for (const name of [
      'threatlint-avit-Ab12Cd',
      'threatlint-avit-line-a1b2c3_4',
      'threatlint-defectdojo-Ab12Cd',
      'threatlint-tuning-Ab12Cd',
      'threatlint-xshell-run-Ab12Cd',
      'threatlint-fetch-Ab12Cd',
      'threatlint-gone-Ab12Cd',
      'threatlint-Cut0ff',
      'threatlint-scm-Cut0ff',
    ])
      p.folder(name);
    const kept = ['threatlint-Kept01', 'threatlint-scm-Kept01', 'threatlint-xshell-Kept01'];
    for (const name of kept) p.workspace(p.folder(name));
    // Opened as a local folder, which names no folder of its own.
    for (const name of ['threatlint-Opened', 'threatlint-fix-review']) {
      kept.push(name);
      p.store.create(path.join(p.folder(name), 'repo'), false, null);
    }
    // Not a name that a run's folder has.
    const others = ['notes', 'threatlint-avit-', 'threatlint-avit-my-notes', 'threatlint-security'];
    others.push('threatlint-aside-Ab12Cd'); // a copy whose check was cut off: it may hold work
    for (const name of others) p.folder(name);
    fs.writeFileSync(path.join(p.temporary, 'threatlint-avit-Fil3aa'), 'a file');
    assert.deepEqual(await p.clean(), [...kept, ...others, 'threatlint-avit-Fil3aa'].sort());
    assert.equal(p.store.sessions.size, kept.length);
  });

  it('Scenario: Given a review that was cut off, when its checkout is removed, then its workspace is forgotten, unless a report was saved in it', async t => {
    const p = profile(t);
    const empty = p.workspace(p.folder('threatlint-avit-Empty1'));
    const reported = p.workspace(p.folder('threatlint-avit-Report'));
    p.store.sessions.get(reported).reports.push({ id: 'report', timestamp: 1 });
    p.store.save();
    assert.deepEqual(await p.clean(), []);
    const saved = [...createStore(path.join(p.home, 'state')).sessions.keys()];
    assert.deepEqual(saved, [reported]);
    assert.notEqual(empty, reported);
  });

  it('Scenario: Given links with the name of a run’s folder, inside one, or as the temporary folder, when they are cleaned, then what they lead to stays', async t => {
    const p = profile(t);
    const outside = path.join(p.home, 'outside');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'precious'), 'kept');
    fs.symlinkSync(outside, path.join(p.temporary, 'threatlint-avit-Link01'), 'junction');
    fs.symlinkSync(outside, path.join(p.folder('threatlint-avit-Ab12Cd'), 'link'), 'junction');
    assert.deepEqual(await p.clean(), ['threatlint-avit-Link01']);
    assert.deepEqual(fs.readdirSync(outside), ['precious']);

    fs.mkdirSync(path.join(outside, 'threatlint-avit-Ab12Cd'));
    const linked = path.join(p.home, 'linked');
    fs.symlinkSync(outside, linked, 'junction');
    assert.deepEqual(leftoverFolders(linked), []);
    assert.deepEqual(leftoverFolders(path.join(p.home, 'missing')), []);
  });

  it('Scenario: Given every temporary folder the code makes, when its prefix is read, then it is a leftover, or here with the reason why not', () => {
    const ELSEWHERE = {
      // It may hold work that exists nowhere else: only repository-copies.cjs, which looks, decides.
      'threatlint-aside-': 'repository-copies.cjs',
      // Without a state folder only, which a profile always has.
      'threatlint-binary-scans-': 'binary-scan-filing.cjs',
      'threatlint-library-copy-': 'working-copies.cjs',
      'threatlint-scan-imports-': 'scan-import/jobs.cjs',
      'threatlint-scanner-reviews-': 'scanner-batch.cjs',
      // Commands that no Workbench starts, or that need a mobile scanner, which a profile lacks.
      'threatlint-abap-': 'abap_scanner.py',
      'threatlint-assure-': 'assurance/pipeline.py',
      'threatlint-dast-': 'runtime_env.py, for dast and red-team runs',
      'threatlint-repo-': 'runtime_env.py, when a caller names no prefix, which none does',
      'threatlint-mobsf-': 'security_scanner/mobile.py',
    };
    const root = path.join(__dirname, '..', '..');
    const made = new Set();
    for (const [folder, extension, call] of [
      [
        'web/lib',
        '.cjs',
        /(?:mkdtempSync|[dD]irectory\)?)\(\s*(?:path\.join\([^;]*?)?['`](threatlint-[^'`]*)['`]/g,
      ],
      [
        'src/threatlint',
        '.py',
        /(?:mkdtemp|TemporaryDirectory|temporary_repo|scratch_dir)\(\s*prefix(?:: str )?=? ?"(threatlint-[^"]*)"/g,
      ],
    ])
      for (const file of fs.readdirSync(path.join(root, folder), { recursive: true }))
        if (file.endsWith(extension))
          for (const [, prefix] of fs
            .readFileSync(path.join(root, folder, file), 'utf8')
            .matchAll(call))
            for (const name of prefix.includes('${spec.name}') ? ['defectdojo', 'sonarqube'] : [''])
              made.add(prefix.replace('${spec.name}', name));
    // The steps of a copy that goes or comes back get the end of the name of its own folder.
    const steps = fs
      .readFileSync(path.join(root, 'web', 'lib', 'repository-copies.cjs'), 'utf8')
      .matchAll(/^const [A-Z]+ = '(threatlint-[a-z]+-)';$/gm);
    for (const [, prefix] of steps) made.add(prefix);
    assert.ok(made.size > 25, [...made].join(' '));
    const known = [...RUN_PREFIXES, ...WORKSPACE_PREFIXES, ...Object.keys(ELSEWHERE)];
    assert.deepEqual([...made].sort(), known.sort());
  });

  it('Scenario: Given a copy that lies in the folder of its run, when both names are read, then its paths are no longer than before there was one', () => {
    for (const [run, command, before] of [
      ['threatlint-rt-', 'runtime_workbench.py', 'threatlint-workbench-runtime-'],
      ['threatlint-sc-', 'security_scanner/engines.py', 'threatlint-security-scan-'],
    ]) {
      const source = fs.readFileSync(
        path.join(__dirname, '..', '..', 'src', 'threatlint', command),
        'utf8',
      );
      assert.ok(RUN_PREFIXES.includes(run), run);
      // Windows refuses a path over about 260 characters unless long paths are switched on.
      assert.ok(source.includes('prefix="src-"'), command);
      assert.ok(`${run}xxxxxx/src-xxxxxxxx`.length <= `${before}xxxxxxxx`.length, run);
    }
  });
});

describe('Feature: the home of a stopped profile is cleaned without its Workbench (profile-cleanup.cjs)', () => {
  function cleanup(home, env) {
    return spawnSync(process.execPath, [path.join(__dirname, '..', 'profile-cleanup.cjs')], {
      cwd: home,
      encoding: 'utf8',
      env: {
        ...process.env,
        ...profileEnvironment(home),
        THREATLINT_STATE_DIR: path.join(home, 'state'),
        THREATLINT_PROFILE_WORKER: '1',
        ...env,
      },
    });
  }

  it('Scenario: Given what a killed run left, clones and an opened folder, when it is cleaned, then the first and the clone that nobody used for two days are gone, and nothing else', async t => {
    const p = profile(t);
    const server = repositoryServer(t);
    const [old, recent] = [
      await server.clone(p.store, { folder: p.temporary }),
      await server.clone(p.store, { folder: p.temporary }),
    ];
    old.updatedAt -= 48 * 3_600_000;
    p.store.save();
    p.folder('threatlint-avit-Ab12Cd');
    const opened = p.folder('threatlint-Opened');
    p.store.create(path.join(opened, 'repo'));
    const { status, stderr } = cleanup(p.home);
    assert.equal(status, 0, stderr);
    assert.deepEqual(
      fs.readdirSync(p.temporary).sort(),
      [recent.tempDir, opened].map(folder => path.basename(folder)).sort(),
    );
    const origin = path.join(p.home, 'state', 'repository-copies', `${old.id}.origin.json`);
    assert.equal(JSON.parse(fs.readFileSync(origin, 'utf8')).branch, 'main');
  });

  for (const [what, env, damage] of [
    ['a computer that is no web profile', { THREATLINT_PROFILE_WORKER: undefined }],
    [
      'saved workspaces that cannot be read',
      {},
      p => fs.writeFileSync(path.join(p.home, 'state', 'sessions.json'), 'not json'),
    ],
    [
      'what is known of the copies in a form that cannot be cleaned up',
      {},
      p =>
        fs.mkdirSync(path.join(p.home, 'state', 'repository-copies', 'unknown.use.json'), {
          recursive: true,
        }),
    ],
  ])
    it(`Scenario: Given ${what}, when it is started, then it fails and removes nothing of a workspace`, t => {
      const p = profile(t);
      p.workspace(p.folder('threatlint-Kept01'));
      damage?.(p);
      const { status, stderr } = cleanup(p.home, env);
      assert.equal(status, 1);
      assert.match(stderr, /could not be cleaned up/);
      assert.deepEqual(fs.readdirSync(p.temporary), ['threatlint-Kept01']);
    });
});
