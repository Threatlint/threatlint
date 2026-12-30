'use strict';

/**
 * Fetches one commit of a repository again, into a new folder: the branch, the commit and the origin are those of the
 * copy that was removed, also when the branch has moved on since.
 *
 *   fetchCommit({ git, diskLimits, directory, repoPath, url, branch, tag, commit, depth, detach, signal })
 *     -> Promise<boolean>   false: the server no longer has that commit
 *   git(args, { cwd, signal, remote })   runs git; remote: this one command reaches the server
 *   directory, repoPath                  the folder that counts for the disk limits, and the repository in it
 *   tag                                  the name is a tag, not a branch
 *   detach                               HEAD names the commit, not the branch
 *
 * It rejects as git or the limits do, and the caller removes the directory.
 */

const { SAVED } = require('./copy-settings.cjs');

/** Whether git failed because of its sign-in or the network, as far as scm.cjs could tell. */
const explained = error =>
  String(error?.code).startsWith('SCM_') && error.code !== 'SCM_CHECKOUT_FAILED';

async function fetchCommit({
  git,
  diskLimits,
  directory,
  repoPath,
  url,
  branch,
  tag = false,
  commit,
  depth,
  detach = tag,
  signal,
}) {
  const name = `refs/${tag ? 'tags' : 'heads'}/${branch}`;
  const kept = tag ? name : `refs/remotes/origin/${branch}`;
  const settings = {
    ...SAVED,
    'remote.origin.url': url,
    'remote.origin.fetch': `+${name}:${kept}`,
    ...(detach ? {} : { [`branch.${branch}.remote`]: 'origin', [`branch.${branch}.merge`]: name }),
  };
  return diskLimits.within(
    directory,
    async stopped => {
      const inside = (args, options) => git(args, { cwd: repoPath, signal: stopped, ...options });
      const fetch = what =>
        inside(
          [
            'fetch',
            '--quiet',
            `--depth=${depth}`,
            '--no-tags',
            '--no-recurse-submodules',
            '--',
            url,
            what,
          ],
          { remote: true },
        );
      const format = commit.length === 64 ? ['--object-format=sha256'] : [];
      await git(
        ['init', '--quiet', '--template=', `--initial-branch=${branch}`, ...format, repoPath],
        { cwd: directory, signal: stopped },
      );
      for (const [key, value] of Object.entries(settings)) await inside(['config', key, value]);
      try {
        await fetch(`+${commit}:${kept}`);
      } catch (error) {
        if (stopped.aborted || explained(error)) throw error;
        // Some servers give a commit only as part of a branch.
        await fetch(`+${name}:${kept}`);
        try {
          await inside(['cat-file', '-e', `${commit}^{commit}`]);
        } catch (missing) {
          if (stopped.aborted || explained(missing)) throw missing;
          return false;
        }
      }
      await inside([
        'checkout',
        '--quiet',
        ...(detach ? ['--detach'] : ['-B', branch]),
        commit,
        '--',
      ]);
      return true;
    },
    { signal },
  );
}

module.exports = { fetchCommit };
