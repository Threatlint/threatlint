'use strict';

/**
 * Feature: a desktop release goes out without its macOS files, and they follow
 * (.github/scripts/desktop-release.cjs, which desktop-installers.yml and desktop-release-mac.yml run).
 *
 * GitHub is a function here that answers each `gh api` call; tests/test_ci_github_workflows_invariants.py
 * reads the workflows and runs their shell over a release in a folder.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const {
  FILES,
  describeRelease,
  lookForMac,
  main,
  startAgain,
} = require('../../.github/scripts/desktop-release.cjs');
const { prepareReleaseUpdate, MANIFEST } = require('../desktop/release-update.cjs');

const [A, B, C] = ['a', 'b', 'c'].map(letter => letter.repeat(40));
const FIRST = ['windows-latest', 'ubuntu-latest'];
const MAC = ['macos-latest'];
const isMac = name => name.startsWith('Threatlint-mac-');
const others = FILES.filter(name => !isMac(name));
/** A build of commit: each file's checksum tells which commit it is from. */
const build = (names, commit) =>
  Object.fromEntries(names.map(name => [name, { sha256: commit[0].repeat(64), size: 9 }]));
const assetsOf = files =>
  Object.entries(files).map(([name, { sha256, size }]) => ({
    name,
    size,
    digest: `sha256:${sha256}`,
  }));

/** Publishes commit on systems over release ({ files, manifest }); answers the release after it. */
function publish(release, commit, systems, options = {}) {
  const built = options.built ?? build(systems === MAC ? FILES.filter(isMac) : others, commit);
  const result = describeRelease({
    built,
    commit,
    systems,
    follows: systems === MAC,
    assets: assetsOf(release.files),
    manifest: release.manifest,
    repository: 'example/threatlint',
    now: new Date('2026-12-28T10:00:00.123Z'),
  });
  return result && { ...result, files: { ...release.files, ...built } };
}
const NOTHING = { files: {}, manifest: null };
/** A release as it was published while every platform was built in one run. */
const together = commit => ({
  files: build(FILES, commit),
  manifest: { commit, files: build(FILES, commit) },
});

describe('Feature: the manifest lists only files of the commit it names', () => {
  it('Scenario: Given a release of every platform, when Windows and Linux of a newer commit are published, then the earlier Mac files stay unlisted, with their checksums and their commit', () => {
    const release = publish(together(A), B, FIRST);

    assert.deepEqual(Object.keys(release.manifest.files).sort(), [...others].sort());
    assert.deepEqual(release.manifest.builtFrom, { linux: B, mac: A, windows: B });
    assert.equal(release.manifest.publishedAt, '2026-12-28T10:00:00Z');
    const sums = release.sums.trimEnd().split('\n');
    assert.deepEqual(
      sums,
      [...FILES].sort().map(name => `${(isMac(name) ? 'a' : 'b').repeat(64)}  ${name}`),
    );
    assert.match(release.notes, /^- macOS: built from aaaaaaa\. The build of bbbbbbb follows\.$/m);
    assert.match(release.notes, /^- Windows: built from bbbbbbb$/m);
  });

  it('Scenario: Given the Mac files of the published commit, when they follow, then the release is complete', () => {
    const release = publish(publish(together(A), B, FIRST), B, MAC);

    assert.deepEqual(release.manifest.files, build([...FILES].sort(), B));
    assert.deepEqual(release.manifest.builtFrom, { linux: B, mac: B, windows: B });
    assert.doesNotMatch(release.notes, /follows/);
  });

  it('Scenario: Given a newer release or none, when Mac files follow, then they are dropped', () => {
    assert.equal(publish(publish(together(A), C, FIRST), B, MAC), null);
    assert.equal(publish(NOTHING, B, MAC), null);
  });

  it('Scenario: Given two releases without a Mac, when the second is published, then the Mac files keep the commit they are from', () => {
    const release = publish(publish(together(A), B, FIRST), C, FIRST);

    assert.equal(release.manifest.builtFrom.mac, A);
    assert.equal(Object.keys(release.manifest.files).some(isMac), false);
  });

  it('Scenario: Given a release that lost its manifest, when the same commit is published twice again, then the Mac files are never taken for its own', () => {
    const lost = { files: build(FILES, A), manifest: null };
    const once = publish(lost, B, FIRST);
    const twice = publish(once, B, FIRST);

    for (const release of [once, twice]) {
      assert.equal(Object.keys(release.manifest.files).some(isMac), false);
      assert.match(release.notes, /^- macOS: an earlier build, or none\. /m);
    }
  });

  it('Scenario: Given a complete release, when its commit is published again, then its Mac files stay listed as they were', () => {
    const release = publish(together(B), B, FIRST);

    assert.deepEqual(release.manifest.files, build([...FILES].sort(), B));
  });

  it('Scenario: Given a live manifest, when files are published, then it says whether it lists one of them', () => {
    const first = publish(together(A), B, FIRST);
    const complete = publish(first, B, MAC);

    assert.equal(first.replaces, true);
    assert.equal(complete.replaces, false);
    // The same Mac run started again, after its files are listed.
    assert.equal(publish(complete, B, MAC).replaces, true);
    assert.equal(publish(NOTHING, B, FIRST).replaces, false);
  });

  it('Scenario: Given an installer that is missing or empty, when a release is described, then nothing is published', () => {
    for (const [systems, names] of [
      [FIRST, others],
      [MAC, FILES.filter(isMac)],
    ])
      for (const name of names) {
        const built = build(names, B);
        const { [name]: _, ...missing } = built;
        for (const broken of [missing, { ...built, [name]: { ...built[name], size: 0 } }])
          assert.throws(
            () => publish(publish(together(A), B, FIRST), B, systems, { built: broken }),
            new Error(`${name} was not built; not publishing a partial release`),
          );
      }
  });

  it('Scenario: Given a file that stays without a checksum from GitHub, when a release is described, then it fails', () => {
    const release = together(A);
    release.files['Threatlint-mac-x64.dmg'] = { sha256: 'unknown', size: 9 };

    assert.throws(() => publish(release, B, FIRST), /no SHA-256 for Threatlint-mac-x64\.dmg/);
  });

  it('Scenario: Given an installed Mac app and a release whose Mac files follow, when it starts, then it downloads nothing and says so', async () => {
    const { manifest } = publish(together(A), B, FIRST);
    const seen = [];
    const result = await prepareReleaseUpdate({
      info: { commit: A.slice(0, 7) },
      platform: 'darwin',
      arch: 'arm64',
      env: {},
      fetchImpl: async url => {
        seen.push(url.split('/').pop());
        return Response.json(manifest);
      },
    });

    assert.deepEqual(result, {
      action: 'none',
      notice: 'A new version is out. The one for this computer follows.',
    });
    assert.deepEqual(seen, [MANIFEST]);
  });
});

describe('Feature: a Mac is asked for only while the release lacks its macOS files', () => {
  const job = (name, conclusion, runner_id = 7) => ({ name, conclusion, runner_id });
  const build = 'installers / build (macos-latest)';
  const noMac = [job('look', 'success'), job(build, 'cancelled', 0)];
  const broken = [job(build, 'failure')];
  const stopped = [job(build, 'cancelled')];
  const nothingToDo = [job('look', 'success')];
  /** A Desktop release run while its last job starts the Mac workflow: it has no conclusion yet. */
  const release = (gate = 'success', published = 'success') => ({
    head_sha: B,
    event: 'push',
    conclusion: null,
    jobs: [
      job('gate / Security gate', gate),
      job('installers / publish', published),
      job('start-mac', null),
    ],
  });

  /**
   * GitHub, the routes that were read and the starts that were asked for. earlier: the jobs of each
   * earlier run of the workflow, the newest first; a run ends as its last job does, and GitHub answers
   * at most 100 of them. starts: how many workflow_dispatch runs it counts since the release.
   */
  function github({ manifest, released = [release()], earlier = [], starts = 1 }) {
    const routes = [];
    const started = [];
    const all = {
      'desktop-release.yml': released.map((run, index) => ({ ...run, id: `release-${index}` })),
      'desktop-release-mac.yml': earlier.map((jobs, id) => ({
        id: String(id),
        conclusion: jobs.at(-1).conclusion,
        jobs,
      })),
    };
    const gh = (...args) => {
      if (args.includes('POST')) {
        started.push(args);
        return '';
      }
      const route = args.at(-1).replace('repos/example/threatlint/', '');
      routes.push(route);
      if (route === 'releases/tags/desktop-latest')
        return JSON.stringify({
          assets: manifest ? [{ name: MANIFEST, url: 'manifest-asset' }] : [],
        });
      if (route === 'manifest-asset') return JSON.stringify(manifest);
      const id = /^actions\/runs\/([^/]+)\/jobs$/.exec(route)?.[1];
      if (id)
        return JSON.stringify(
          Object.values(all)
            .flat()
            .find(run => run.id === id),
        );
      const { pathname, searchParams } = new URL(route, 'https://api.example');
      if (searchParams.get('event')) return JSON.stringify({ total_count: starts });
      const status = searchParams.get('status');
      const runs = all[pathname.split('/')[3]].filter(
        ({ conclusion }) => !status || conclusion === status,
      );
      return JSON.stringify({ workflow_runs: runs.slice(0, 100) });
    };
    return { gh, routes, started };
  }
  function look({ byHand = false, ...options }) {
    const { gh, routes } = github(options);
    return { ...lookForMac({ gh, repository: 'example/threatlint', byHand }), routes };
  }
  const { manifest } = publish(together(A), B, FIRST);

  it('Scenario: Given a complete release, when it is looked at, then two requests end it', () => {
    const { commit, routes } = look({ manifest: together(B).manifest });
    assert.deepEqual([commit, routes.length], ['', 2]);
  });

  it('Scenario: Given a release without its Mac files, when it is looked at, then its own commit is built', () => {
    const { commit, routes } = look({ manifest });
    assert.equal(commit, B);
    assert.deepEqual(routes.slice(2), [
      `actions/workflows/desktop-release.yml/runs?per_page=100&branch=main&head_sha=${B}`,
      'actions/runs/release-0/jobs',
      ...['failure', 'cancelled', 'timed_out'].map(
        status =>
          `actions/workflows/desktop-release-mac.yml/runs?per_page=100&status=${status}&created=%3E%3D2026-12-28T10%3A00%3A00Z`,
      ),
    ]);
  });

  it('Scenario: Given no release run of main whose gate and publishing succeeded for the commit, when it is looked at, then nothing is built, also by hand', () => {
    for (const released of [
      [],
      [{ ...release(), event: 'pull_request' }],
      [{ ...release(), head_sha: A }],
      [{ ...release(), jobs: [job('installers / publish', 'success')] }],
      ...['failure', 'skipped', 'cancelled', null].flatMap(conclusion => [
        [release(conclusion)],
        [release('success', conclusion)],
      ]),
      // The gate of one run is no proof for the files of another.
      [release('failure'), release('success', 'failure')],
    ])
      assert.equal(look({ manifest, released, byHand: true }).commit, '');
  });

  it('Scenario: Given a release run that failed only to start the Mac workflow, when it is looked at, then its commit is built', () => {
    const released = [release('failure'), { ...release(), conclusion: 'failure' }];
    assert.equal(look({ manifest, released }).commit, B);
  });

  for (const [what, options, expected] of [
    ['any number of runs that found no Mac', { earlier: Array(9).fill(noMac) }, B],
    ['two builds that failed on a Mac', { earlier: [broken, noMac, broken] }, B],
    ['three builds that failed on a Mac', { earlier: [broken, stopped, noMac, broken] }, ''],
    [
      'three such builds and then two days of looks',
      { earlier: [...Array(100).fill(nothingToDo), broken, broken, broken] },
      '',
    ],
    ['three and a start by hand', { earlier: [broken, broken, broken], byHand: true }, B],
    ['three looks that failed themselves', { earlier: Array(3).fill([job('look', 'failure')]) }, B],
    [
      'three runs that found no Mac and could not start the next',
      { earlier: Array(3).fill([...noMac, job('again', 'failure')]) },
      B,
    ],
  ])
    it(`Scenario: Given ${what}, when the release is looked at, then ${expected ? 'the build is tried again' : 'it waits for a person'}`, () => {
      assert.equal(look({ manifest, ...options }).commit, expected);
    });

  it('Scenario: Given a release without a manifest, or one that names no commit, when it is looked at, then the run fails', () => {
    assert.throws(() => look({ manifest: null }), /start Desktop release again/);
    assert.throws(
      () => look({ manifest: { commit: `${B}\ncommit=${A}`, files: {} } }),
      /names no commit/,
    );
  });

  it('Scenario: Given GitHub does not answer, when the release is looked at, then the run fails and nothing is built', () => {
    const gh = () => {
      throw Object.assign(new Error('gh failed'), { stderr: 'gh: Bad Gateway (HTTP 502)' });
    };
    assert.throws(() => lookForMac({ gh, repository: 'example/threatlint' }), /gh failed/);
  });

  for (const [what, options, expected] of [
    ['found no Mac', {}, true],
    ['found no Mac, before the last start', { starts: 47 }, true],
    ['found no Mac, after the last start', { starts: 48 }, false],
    ['found no Mac, without a count from GitHub', { starts: null }, false],
    ['failed on a Mac', { earlier: [broken] }, false],
    ['was stopped on a Mac', { earlier: [stopped] }, false],
    [
      'failed to publish what a Mac built',
      { earlier: [[job(build, 'success'), job('installers / publish', 'failure')]] },
      false,
    ],
  ])
    it(`Scenario: Given a run that ${what}, when it ends, then ${expected ? 'it starts the next one, marked as automatic' : 'it starts none'}`, () => {
      const { gh, routes, started } = github({ manifest, earlier: [noMac], ...options });
      startAgain({ gh, repository: 'example/threatlint', run: '0' });

      const workflow = 'actions/workflows/desktop-release-mac.yml';
      const start = `repos/example/threatlint/${workflow}/dispatches`;
      assert.deepEqual(
        started,
        expected
          ? [['api', '--method', 'POST', start, '-f', 'ref=main', '-f', 'inputs[automatic]=true']]
          : [],
      );
      // The count covers this release only, so a newer one has all its starts.
      if (expected)
        assert.equal(
          routes.at(-1),
          `${workflow}/runs?per_page=1&event=workflow_dispatch&created=%3E%3D2026-12-28T10%3A00%3A00Z`,
        );
    });

  it('Scenario: Given a release that lost its manifest, when a run found no Mac, then it fails and starts none', () => {
    const { gh, started } = github({ manifest: null, earlier: [noMac] });
    assert.throws(
      () => startAgain({ gh, repository: 'example/threatlint', run: '0' }),
      /start Desktop release again/,
    );
    assert.deepEqual(started, []);
  });

  it('Scenario: Given GitHub does not count the starts, when a run found no Mac, then it fails and starts none', () => {
    const { gh, started } = github({ manifest, earlier: [noMac] });
    const failing = (...args) => {
      if (args.at(-1).includes('event=workflow_dispatch')) throw new Error('gh failed');
      return gh(...args);
    };
    assert.throws(
      () => startAgain({ gh: failing, repository: 'example/threatlint', run: '0' }),
      /gh failed/,
    );
    assert.deepEqual(started, []);
  });

  /** Runs a command as a job of the workflow does, and answers the commit it gives to the next job. */
  function command(name, gh, env, pause = () => {}) {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-release-'));
    const GITHUB_OUTPUT = path.join(folder, 'output');
    try {
      fs.writeFileSync(GITHUB_OUTPUT, '');
      main([name], {
        env: { GITHUB_REPOSITORY: 'example/threatlint', GITHUB_OUTPUT, ...env },
        gh,
        pause,
      });
      return /^commit=(.*)$/m.exec(fs.readFileSync(GITHUB_OUTPUT, 'utf8'))?.[1];
    } finally {
      fs.rmSync(folder, { recursive: true });
    }
  }
  const failsWith = stderr => Object.assign(new Error('gh failed'), { stderr });

  for (const [who, BY_HAND, commit] of [
    ['a person', 'true', B],
    ['a workflow', 'false', ''],
  ])
    it(`Scenario: Given three builds that failed on a Mac and a run that ${who} started, when it finds no Mac, then the next run is started the same way`, () => {
      // The run itself is the newest one. The other numbers of a run must not be taken for its ID.
      const { gh, started } = github({ manifest, earlier: [noMac, broken, broken, broken] });
      const env = { BY_HAND, GITHUB_RUN_ID: '0', GITHUB_RUN_NUMBER: '1' };

      assert.equal(command('look', gh, env), commit);
      command('again', gh, env);

      assert.deepEqual(
        started.map(args => args.at(-1)),
        [`inputs[automatic]=${BY_HAND !== 'true'}`],
      );
    });

  it('Scenario: Given a read that GitHub fails twice, when the release is looked at, then it is asked again after a pause', () => {
    const { gh } = github({ manifest });
    let failures = 2;
    let pauses = 0;
    const failing = (...args) => {
      if (failures-- > 0) throw failsWith('gh: Bad Gateway (HTTP 502)');
      return gh(...args);
    };

    assert.equal(
      command('look', failing, {}, () => (pauses += 1)),
      B,
    );
    assert.equal(pauses, 2);
  });

  for (const [what, name, fails, stderr, calls] of [
    ['a read that keeps failing', 'look', () => true, 'gh: Bad Gateway (HTTP 502)', 3],
    ['a read that GitHub refuses', 'look', () => true, 'gh: Forbidden (HTTP 403)', 1],
    // It may have been taken all the same.
    ['a start', 'again', args => args.includes('POST'), 'gh: Bad Gateway (HTTP 502)', 1],
  ])
    it(`Scenario: Given ${what}, when it fails, then it is asked for ${calls === 1 ? 'once' : `${calls} times`} and the run fails`, () => {
      const { gh } = github({ manifest, earlier: [noMac] });
      let failed = 0;
      const failing = (...args) => {
        if (!fails(args)) return gh(...args);
        failed += 1;
        throw failsWith(stderr);
      };

      assert.throws(() => command(name, failing, { GITHUB_RUN_ID: '0' }), /gh failed/);
      assert.equal(failed, calls);
    });
});
