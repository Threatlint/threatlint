'use strict';

/**
 * Feature: a desktop release goes out without its macOS files, and they follow
 * (.github/scripts/desktop-release.cjs, which desktop-installers.yml and desktop-release-mac.yml run).
 *
 * GitHub is a function here that answers each `gh api` call; tests/test_ci_github_workflows_invariants.py
 * reads the workflows and runs their shell over a release in a folder.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { FILES, describeRelease, lookForMac } = require('../../.github/scripts/desktop-release.cjs');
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
  const release = { head_sha: B, event: 'push' };
  const noMac = [
    { name: 'installers / build (macos-latest)', runner_id: 0, conclusion: 'failure' },
  ];
  const broken = [{ ...noMac[0], runner_id: 7 }];
  const stopped = [{ ...broken[0], conclusion: 'cancelled' }];
  const nothingToDo = [{ name: 'look', runner_id: 7, conclusion: 'success' }];

  /**
   * What the look answers, and the routes it read. earlier: the jobs of each earlier run of the workflow,
   * the newest first; a run ends as its last job does, and GitHub answers at most 100 of them.
   */
  function look({ manifest, released = [release], earlier = [], byHand = false }) {
    const routes = [];
    const gh = (...args) => {
      const route = args.at(-1).replace('repos/example/threatlint/', '');
      routes.push(route);
      const job = /^actions\/runs\/(\d+)\/jobs$/.exec(route);
      if (job) return JSON.stringify({ jobs: earlier[job[1]] });
      if (route === 'releases/tags/desktop-latest')
        return JSON.stringify({
          assets: manifest ? [{ name: MANIFEST, url: 'manifest-asset' }] : [],
        });
      if (route === 'manifest-asset') return JSON.stringify(manifest);
      const status = new URL(route, 'https://api.example').searchParams.get('status');
      const runs = route.startsWith('actions/workflows/desktop-release.yml/')
        ? released
        : earlier
            .map((jobs, id) => ({ id, conclusion: jobs.at(-1).conclusion }))
            .filter(({ conclusion }) => !status || conclusion === status);
      return JSON.stringify({ workflow_runs: runs.slice(0, 100) });
    };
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
      `actions/workflows/desktop-release.yml/runs?per_page=100&status=success&branch=main&head_sha=${B}`,
      ...['failure', 'cancelled', 'timed_out'].map(
        status =>
          `actions/workflows/desktop-release-mac.yml/runs?per_page=100&status=${status}&created=%3E%3D2026-12-28T10%3A00%3A00Z`,
      ),
    ]);
  });

  it('Scenario: Given no successful release run of main for the commit, when it is looked at, then nothing is built, also by hand', () => {
    for (const released of [
      [],
      [{ ...release, event: 'pull_request' }],
      [{ ...release, head_sha: A }],
    ])
      assert.equal(look({ manifest, released, byHand: true }).commit, '');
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
    [
      'three looks that failed themselves',
      { earlier: Array(3).fill([{ name: 'look', runner_id: 7, conclusion: 'failure' }]) },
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
});
