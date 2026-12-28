'use strict';
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../../web/lib/program-search.cjs');

/**
 * What the published desktop release (desktop-latest) holds and lacks:
 *
 *   describe  desktop-installers.yml, before it publishes: checks the installers in dist/, and writes
 *             dist/SHA256SUMS.txt, dist/desktop-latest.json and notes.md for the release with them
 *   look      desktop-release-mac.yml: the commit whose macOS files are still to be built, if any
 *
 * A platform's files can come later than those of the others, and its earlier files then stay for the
 * download links. desktop-latest.json lists only files built from the commit it names: an app compares
 * that commit with its own, and would install an older file again at every launch. builtFrom in it
 * says which commit each platform's files are from.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { MANIFEST, SCHEMA } = require('../../web/desktop/release-update.cjs');

const PLATFORMS = Object.freeze({
  mac: { label: 'macOS', runner: 'macos-latest' },
  windows: { label: 'Windows', runner: 'windows-latest' },
  linux: { label: 'Linux', runner: 'ubuntu-latest' },
});
// Installers the site links to, then the archives the desktop app updates from.
const FILES = Object.freeze([
  'Threatlint-mac-arm64.dmg',
  'Threatlint-mac-x64.dmg',
  'Threatlint-windows-x64-setup.exe',
  'Threatlint-windows-arm64-setup.exe',
  'Threatlint-linux-x64.AppImage',
  'Threatlint-linux-arm64.AppImage',
  'Threatlint-linux-x64.deb',
  'Threatlint-linux-arm64.deb',
  'Threatlint-mac-arm64.zip',
  'Threatlint-mac-x64.zip',
  'Threatlint-windows-x64.zip',
  'Threatlint-windows-arm64.zip',
]);
const COMMIT = /^[0-9a-f]{40}$/;
const MAC_TRIES = 3;
const platformOf = name => name.split('-')[1];

/** The release's assets and its manifest: none, and null, while there is no such thing. */
function publishedRelease(gh, repository) {
  let assets;
  try {
    ({ assets } = JSON.parse(gh('api', `repos/${repository}/releases/tags/desktop-latest`)));
  } catch (error) {
    if (/HTTP 404/.test(error.stderr)) return { assets: [], manifest: null };
    throw error;
  }
  const asset = assets.find(({ name }) => name === MANIFEST);
  return {
    assets,
    manifest: asset
      ? JSON.parse(gh('api', '-H', 'Accept: application/octet-stream', asset.url))
      : null,
  };
}

function assetEntry({ name, digest, size }) {
  const sha256 = /^sha256:([0-9a-f]{64})$/.exec(digest)?.[1];
  if (!sha256) throw new Error(`GitHub gives no SHA-256 for ${name}`);
  return { sha256, size };
}

/**
 * The release once built ({ name: { sha256, size } }, from commit on systems) is on it: { sums, manifest,
 * notes, replaces }, or null when the files follow a release that names another commit, or none, by now.
 * replaces: whether the live manifest lists one of them, as it does when a run is started again later.
 */
function describeRelease({
  built,
  commit,
  systems,
  follows,
  assets,
  manifest: previous,
  repository,
  now = new Date(),
}) {
  if (!COMMIT.test(commit)) throw new Error('The commit to publish is not a full SHA');
  if (follows && previous?.commit !== commit) return null;
  for (const name of FILES)
    if (systems.includes(PLATFORMS[platformOf(name)].runner) && !built[name]?.size)
      throw new Error(`${name} was not built; not publishing a partial release`);

  const kept = assets.filter(({ name }) => FILES.includes(name) && !Object.hasOwn(built, name));
  const listed = previous?.commit === commit ? previous.files : {};
  const files = {
    ...Object.fromEntries(kept.map(asset => [asset.name, listed[asset.name] ?? assetEntry(asset)])),
    ...built,
  };
  const names = Object.keys(files).sort();
  // A manifest without builtFrom is from the time when one build made the files of every platform.
  const before = platform =>
    previous?.builtFrom ? previous.builtFrom[platform] : previous?.commit;
  const builtFrom = {};
  for (const name of names)
    builtFrom[platformOf(name)] = Object.hasOwn(built, name) ? commit : before(platformOf(name));

  const short = value => value.slice(0, 7);
  const origins = Object.entries(PLATFORMS).map(([platform, { label }]) => {
    const from = builtFrom[platform];
    if (from === commit) return `- ${label}: built from ${short(commit)}`;
    const state = from ? `built from ${short(from)}` : 'an earlier build, or none';
    return `- ${label}: ${state}. The build of ${short(commit)} follows.`;
  });
  return {
    replaces: Object.keys(built).some(name => previous?.files[name]),
    sums: names.map(name => `${files[name].sha256}  ${name}\n`).join(''),
    manifest: {
      schema: SCHEMA,
      commit,
      publishedAt: now.toISOString().replace(/\.\d+Z$/, 'Z'),
      builtFrom,
      files: Object.fromEntries(
        names
          .filter(name => builtFrom[platformOf(name)] === commit)
          .map(name => [name, files[name]]),
      ),
    },
    notes: `ThreatLint desktop app.\n\n${origins.join('\n')}\n\nInstallers are unsigned: see https://github.com/${repository}/blob/main/docs/setup.md for the one-time prompt on each OS, and SHA256SUMS.txt to check a download.\n`,
  };
}

/** { commit, says }: the published commit when its macOS files are to be built now, or '' and why not. */
function lookForMac({ gh, repository, byHand }) {
  const { manifest } = publishedRelease(gh, repository);
  if (!manifest) throw new Error(`desktop-latest has no ${MANIFEST}: start Desktop release again`);
  const { commit, publishedAt, files } = manifest;
  if (FILES.every(name => platformOf(name) !== 'mac' || files[name]))
    return { commit: '', says: '::notice::The release has its macOS files.' };
  if (!COMMIT.test(commit)) throw new Error(`${MANIFEST} names no commit`);

  const get = route => JSON.parse(gh('api', `repos/${repository}/actions/${route}`));
  const runs = (workflow, status, query) =>
    get(`workflows/${workflow}/runs?per_page=100&status=${status}&${query}`).workflow_runs;
  // The release's own run holds the security gate of this commit, so its success is the proof.
  const released = runs('desktop-release.yml', 'success', `branch=main&head_sha=${commit}`);
  if (
    !released.some(
      run => run.head_sha === commit && ['push', 'workflow_dispatch'].includes(run.event),
    )
  )
    return {
      commit: '',
      says: `::warning::No Desktop release run of main has succeeded for ${commit}, so nothing is built for it.`,
    };

  // A job that no machine took has no runner, and does not count as a try.
  const failedOnMac = ({ id }) =>
    get(`runs/${id}/jobs`).jobs.some(
      job =>
        job.name !== 'look' &&
        job.runner_id > 0 &&
        !['success', 'skipped'].includes(job.conclusion),
    );
  // Only these are asked for: a look that builds nothing succeeds, and two days of them fill a page.
  const failedRuns = () =>
    ['failure', 'cancelled', 'timed_out'].flatMap(status =>
      runs('desktop-release-mac.yml', status, `created=${encodeURIComponent(`>=${publishedAt}`)}`),
    );
  if (!byHand && failedRuns().filter(failedOnMac).length >= MAC_TRIES)
    return {
      commit: '',
      says: `::warning::The macOS files of ${commit} failed ${MAC_TRIES} times. Start this workflow by hand to try again.`,
    };
  return { commit, says: `::notice::Building the macOS files of ${commit}.` };
}

function main([command]) {
  const { env } = process;
  const repository = env.GITHUB_REPOSITORY;
  const gh = (...args) =>
    execFileSync('gh', args, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  const output = (name, value) => fs.appendFileSync(env.GITHUB_OUTPUT, `${name}=${value}\n`);
  if (command === 'look') {
    const { commit, says } = lookForMac({
      gh,
      repository,
      byHand: env.GITHUB_EVENT_NAME === 'workflow_dispatch',
    });
    console.log(says);
    output('commit', commit);
  } else if (command === 'describe') {
    const built = {};
    for (const name of fs.readdirSync('dist')) {
      const bytes = fs.readFileSync(path.join('dist', name));
      const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
      built[name] = { sha256, size: bytes.length };
    }
    const release = describeRelease({
      built,
      commit: env.COMMIT,
      systems: JSON.parse(env.SYSTEMS),
      follows: env.FOLLOWS === 'true',
      ...publishedRelease(gh, repository),
      repository,
    });
    output('publish', Boolean(release));
    if (!release) {
      console.log('::notice::The release no longer names this commit, so its files are dropped.');
      return;
    }
    output('replaces', release.replaces);
    fs.writeFileSync(path.join('dist', 'SHA256SUMS.txt'), release.sums);
    fs.writeFileSync(path.join('dist', MANIFEST), `${JSON.stringify(release.manifest, null, 2)}\n`);
    fs.writeFileSync('notes.md', release.notes);
    console.log(`${release.sums}\n${release.notes}`);
  } else throw new Error('Usage: desktop-release.cjs describe | look');
}

if (require.main === module)
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.log(`::error::${error.message}`);
    process.exitCode = 1;
  }
module.exports = { FILES, describeRelease, lookForMac };
