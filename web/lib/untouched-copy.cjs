'use strict';

/**
 * Whether a copy of a repository is exactly what was fetched, so that nothing is lost when it is removed and fetched
 * again: no changed, added or ignored file, no commit, tag, stash or hook of its own, no other repository in it.
 *
 *   untouchedCopy({ git, repoPath, commit, url, tag }) -> Promise<boolean>
 *     git(args, options)   Promise of { stdout }: runs git as the clone ran, with the options of execFileTree
 *     commit               the one that was fetched. Never one that is only found in the copy now: a person's own
 *                          commit can be all that is left there
 *     url                  the address that it was fetched from; left out: any
 *     tag                  the tag that it was fetched by, if not by a branch
 *   clonedFrom(repoPath) -> { url, commit } of the clone that made the copy, as git recorded it then, or null
 *
 * Every command names the repository, so git never answers for one above it, and writes nothing. No program that the
 * copy names is started: its configuration must be the one that a clone writes. Whatever is unclear counts as touched:
 * git fails, a file cannot be read, or the record of where HEAD was does not go back to the beginning.
 *
 * A repository that holds Windows line ends in a file that .gitattributes calls text shows that file as changed from
 * the start. So a file counts as changed only when its bytes are neither those of the commit nor those that git
 * writes for it.
 */
const fs = require('node:fs');
const path = require('node:path');
const { FOR_COPIES, SAVED } = require('./copy-settings.cjs');

/** How much is compared with what git writes: it is held in memory. */
const COMPARED_BYTES = 64 * 1024 * 1024;
const OUTPUT_BYTES = 256 * 1024 * 1024;
const COMMAND_MS = 300_000;
// A file changed in the folder only, with the same mode, and the same object in HEAD and the index.
const SAME_IN_INDEX = /^1 \.M N\.\.\. (100644|100755) \1 \1 ([0-9a-f]+) \2 (.+)$/s;
// What git init, a clone, fetch-commit.cjs and Git LFS write into the configuration of a repository, some of it only
// with one value. Any other name can be that of a program that git starts, such as filter.<name>.clean, or of a file
// with more of them.
const OWN_SETTINGS = new Set([
  ...['repositoryformatversion', 'filemode', 'bare', 'logallrefupdates'].map(key => `core.${key}`),
  ...['symlinks', 'ignorecase', 'precomposeunicode'].map(key => `core.${key}`),
  'extensions.objectformat',
  ...['url', 'fetch', 'tagopt'].map(key => `remote.origin.${key}`),
  'lfs.repositoryformatversion',
  ...Object.entries(SAVED).map(([name, value]) => `${name.toLowerCase()}\n${value}`),
]);
/** Whether a setting, as git config lists it, with its value in the next line, is one of them. */
const isOwnSetting = setting =>
  [setting, setting.split('\n', 1)[0]].some(text => OWN_SETTINGS.has(text)) ||
  /^(?:branch\..+\.(?:remote|merge|rebase)|lfs\..+\.access)\n/.test(setting);
// What git, a clone and Git LFS put into .git. Another checkout, a submodule or a person puts something else there.
const OWN_ENTRIES = new Set([
  ...['HEAD', 'FETCH_HEAD', 'ORIG_HEAD', 'config', 'description', 'index'],
  ...['packed-refs', 'shallow', 'branches', 'hooks', 'info', 'lfs', 'logs', 'objects', 'refs'],
]);
/** The mode of a submodule among the files. */
const SUBMODULE = '160000';
/** A file as ls-files lists it: its mode, the name of its content, and its path. */
const FILE = /^H (\d+) ([0-9a-f]+) 0\t(.+)$/s;

/** What git recorded of HEAD, the oldest first: { from, to, what }. */
function headLog(repoPath) {
  const text = fs.readFileSync(path.join(repoPath, '.git', 'logs', 'HEAD'), 'utf8');
  return text
    .split('\n')
    .filter(Boolean)
    .map(line => {
      const [entry, what] = line.split('\t', 2);
      const [from, to] = entry.split(' ', 2);
      return { from, to, what };
    });
}

function clonedFrom(repoPath) {
  try {
    const [{ to: commit, what }] = headLog(repoPath);
    const [, url] = /^clone: from (.+)$/.exec(what);
    return { url, commit };
  } catch {
    return null;
  }
}

/** Whether HEAD was at this commit alone since the copy was made: the record then begins with no commit, all zeros. */
function wasOnlyAt(repoPath, commit) {
  const [begin, ...later] = headLog(repoPath).flatMap(({ from, to }) => [from, to]);
  return /^0+$/.test(begin) && later.every(name => name === commit);
}

/** Whether .git holds something that no clone put there: also a hook, or a pattern of files to ignore. */
function holdsMore(gitFolder) {
  const list = name => {
    const folder = path.join(gitFolder, name);
    return fs.existsSync(folder) ? fs.readdirSync(folder) : [];
  };
  const info = list('info');
  const patterns = info.includes('exclude')
    ? fs.readFileSync(path.join(gitFolder, 'info', 'exclude'), 'utf8').split('\n')
    : [];
  return !(
    list('').every(name => OWN_ENTRIES.has(name)) &&
    list('hooks').every(name => name.endsWith('.sample')) &&
    info.every(name => ['exclude', 'refs'].includes(name)) &&
    patterns.every(line => !line.trim() || line.startsWith('#'))
  );
}

/**
 * Whether the folder of a repository holds a file that is not one of these, which are paths in small letters. git
 * status does not tell of all: not of a repository in a folder with files of this one, not of a file in the folder of
 * a submodule, and on Windows not of one with a path that is too long for it. Links are not followed.
 */
async function holdsOther(folder, files, above = '') {
  for (const entry of await fs.promises.readdir(folder, { withFileTypes: true })) {
    const name = above + entry.name;
    if (name === '.git') continue;
    if (
      entry.isDirectory()
        ? await holdsOther(path.join(folder, entry.name), files, `${name}/`)
        : !files.has(name.toLowerCase())
    )
      return true;
  }
  return false;
}

async function isUntouched({ git, repoPath, commit, url, tag }) {
  const gitFolder = path.join(repoPath, '.git');
  const run = async (args, options) => {
    const { stdout } = await git(
      [
        '--no-optional-locks',
        ...FOR_COPIES,
        `--git-dir=${gitFolder}`,
        `--work-tree=${repoPath}`,
        ...args,
      ],
      { cwd: repoPath, timeout: COMMAND_MS, maxBuffer: OUTPUT_BYTES, ...options },
    );
    return stdout;
  };
  const list = async (command, ...args) =>
    (await run([command, '-z', ...args])).split('\0').filter(Boolean);
  if (!fs.lstatSync(gitFolder).isDirectory() || holdsMore(gitFolder)) return false;
  // First, and without what it includes: the other commands start the programs that it names.
  const settings = await list('config', '--local', '--no-includes', '--list');
  if (!settings.every(isOwnSetting)) return false;
  const own = new Map(settings.map(setting => setting.split('\n', 2)));
  if (url && own.get('remote.origin.url') !== url) return false;

  if (!wasOnlyAt(repoPath, commit)) return false;
  const fetched = ['refs/remotes/origin/*', ...(tag ? [`refs/tags/${tag}`] : [])];
  const refs = [...fetched.map(name => `--exclude=${name}`), '--all'];
  const named = (await run(['rev-parse', 'HEAD', ...refs])).split('\n').filter(Boolean);
  if (!named.every(name => name === commit)) return false;

  // By path: { mode, name }. Anything but H is a file that git status was told not to look at.
  const files = new Map();
  for (const line of await list('ls-files', '-v', '--stage')) {
    const [, mode, name, file] = FILE.exec(line) ?? [];
    if (!file) return false;
    files.set(file, { mode, name });
  }
  const compared = new Set();
  const status = ['status', '--porcelain=v2', '--untracked-files=all', '--ignored'];
  for (const line of await list(...status, '--ignore-submodules=none')) {
    const [, , , file] = SAME_IN_INDEX.exec(line) ?? [];
    if (!file) return false;
    compared.add(file);
  }
  // Not the place of a submodule, which a clone leaves as an empty folder.
  const known = new Set(
    [...files].filter(([, { mode }]) => mode !== SUBMODULE).map(([file]) => file.toLowerCase()),
  );
  if (await holdsOther(repoPath, known)) return false;

  // A program of this computer can leave out a part of a file before git compares it, as nbstripout does. Not Git LFS.
  const programs = (await list('config', '--name-only', '--list'))
    .map(setting => /^filter\.(.+)\.(?:clean|process)$/s.exec(setting)?.[1])
    .filter(name => name && name !== 'lfs');
  for (const name of new Set(programs))
    for (const file of await list('ls-files', '--', `:(attr:filter=${name})`)) compared.add(file);

  // No program changes a link.
  const plain = [...compared].filter(file => files.get(file).mode.startsWith('100'));
  if (!plain.length) return true;
  // What git calls the bytes of each as they are now.
  const now = await run(['hash-object', '--no-filters', '--stdin-paths'], {
    input: plain.map(file => `./${file}\n`).join(''),
  });
  const names = now.split('\n').filter(Boolean);
  if (names.length !== plain.length) return false;

  // Of the files whose bytes are not those of the commit: what git is asked, and what it answers if nobody edited one.
  let asked = '';
  let expected = '';
  for (const [index, file] of plain.entries()) {
    const { name } = files.get(file);
    if (names[index] === name) continue;
    const place = path.join(repoPath, file);
    if (expected.length + fs.statSync(place).size > COMPARED_BYTES) return false;
    const bytes = await fs.promises.readFile(place);
    asked += `${name} ${file}\n`;
    expected += `${name}\n${bytes.toString('latin1')}\n`;
  }
  if (!asked) return true;
  const written = await run(['cat-file', '--filters', '--batch=%(objectname)'], {
    encoding: 'latin1',
    input: asked,
    maxBuffer: expected.length,
  });
  return written === expected;
}

const untouchedCopy = asked => isUntouched(asked).catch(() => false);

module.exports = { untouchedCopy, clonedFrom };
