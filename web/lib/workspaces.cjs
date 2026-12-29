'use strict';

/** Shared workspace operations for HTTP and MCP; neither requires a browser session. */
const { lookup: nativeLookup } = require('node:dns');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { HttpError } = require('./http.cjs');
const { resolveHost, privateHostsAllowed } = require('./pinned-https.cjs');
const { createRepositoryDirectory, liesIn } = require('./repo-store.cjs');
const { OF_A_WORKSPACE } = require('./leftovers.cjs');
const { createDiskLimits, DiskLimitError } = require('./disk-limits.cjs');
const { execFileTree } = require('./child-lifecycle.cjs');
const { discardFolder } = require('./remove-folder.cjs');
const { FOR_COPIES, SAVED_BY_CLONE } = require('./copy-settings.cjs');
const { pinnedGitEnvironment, gitEnvironment } = require('./scm.cjs');
const CLONE_FAILED =
  'Clone failed. Verify the HTTPS URL, network access, and existing Git credentials.';

const isHosted = () => Boolean(process.env.THREATLINT_PROFILE_WORKER);
/** The environment of git in the folder of a typed clone: the one that it was cloned with, without a server to reach. */
const localGitEnvironment = folder =>
  isHosted()
    ? gitEnvironment(folder)
    : { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '', SSH_ASKPASS: '' };

/**
 * How git reaches the server of a typed URL, as a function from the clone's folder to its environment. On a hosted
 * profile worker the server is checked and pinned as the source manager does it (scm.cjs), so nobody reaches the
 * host's internal network with a clone. Elsewhere git uses this computer's own network, proxy and credentials.
 */
async function cloneEnvironment(url, lookup = nativeLookup) {
  if (!isHosted()) return localGitEnvironment;
  try {
    const addresses = await resolveHost(
      lookup,
      url.hostname.replace(/^\[|\]$/g, ''),
      AbortSignal.timeout(15_000),
      { allowPrivate: privateHostsAllowed(), customHost: true },
    );
    return tempDir => pinnedGitEnvironment(tempDir, addresses, url.href);
  } catch (error) {
    throw error?.code === 'SCM_PRIVATE_HOST' ? error : new HttpError(CLONE_FAILED);
  }
}

/**
 * The address a server redirects a clone of this one to when it wants ".git" at the end, as GitLab does, or
 * undefined when it ends that way already. Git follows no redirect on a hosted worker, so it is asked for by name.
 */
function dotGitAddress(url) {
  const segments = url.pathname.split('/').filter(Boolean);
  if (!segments.length || segments.at(-1).endsWith('.git')) return undefined;
  const address = new URL(url);
  address.pathname = `/${segments.join('/')}.git`;
  return address;
}
const redirected = error => /returned error: 3\d\d\b/.test(String(error?.stderr));

/** The address of a repository that may be cloned, checked: HTTPS alone, without a credential, and a branch by its name. */
function cloneAddress(raw, branch) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new HttpError('Use an HTTPS repository URL without embedded credentials');
  }
  if (url.protocol !== 'https:' || url.username || url.password)
    throw new HttpError('Use an HTTPS repository URL without embedded credentials');
  if (
    branch &&
    (typeof branch !== 'string' || branch.startsWith('-') || !/^[\w./-]{1,200}$/.test(branch))
  )
    throw new HttpError('Invalid branch name');
  return url;
}

/**
 * Whether the workspace is a copy that ThreatLint fetched, as its record says: a folder with the exact name of one,
 * and the repository (or the collected files of a *-Shell fleet review) at its place in it. Every other workspace is a
 * folder that a person opened, or belongs to one run.
 */
const isRepositoryCopy = ({ isTempRepo, tempDir, repoPath }) =>
  isTempRepo === true &&
  typeof tempDir === 'string' &&
  path.isAbsolute(tempDir) &&
  OF_A_WORKSPACE.test(path.basename(tempDir)) &&
  ['repo', 'repository', 'inputs'].some(name => repoPath === path.join(tempDir, name));

/** Whether both are one folder, which exists. */
const sameFolder = (one, other) => {
  try {
    return liesIn(one, other) && liesIn(other, one);
  } catch {
    return false;
  }
};

/** The folder a person or tool named: ~ is the home folder, and a relative path starts in this process's folder. */
const absoluteFolder = folder => path.resolve(folder.replace(/^~(?=[\\/]|$)/, os.homedir()));

/** store is the one of the current scope (work-scope.cjs): a folder opened in one organization is another workspace elsewhere. */
function createWorkspaces({ store, integrations = {}, diskLimits = createDiskLimits() }) {
  function get(sessionId) {
    const session = store.sessions.get(sessionId);
    if (!session) throw new HttpError('Session not found', 404);
    return {
      id: session.id,
      repoPath: session.repoPath,
      reportCount: session.reports.length,
      provenance: session.provenance || null,
    };
  }
  async function cloneInto({ url, branch, organization }) {
    const environment = await cloneEnvironment(url, integrations.lookup);
    let tempDir;
    try {
      tempDir = (integrations.createRepositoryDirectory || createRepositoryDirectory)(
        'threatlint-',
      );
    } catch {
      throw new HttpError(
        'Repository storage is unavailable. Check local disk space and folder permissions.',
        503,
      );
    }
    const repoPath = path.join(tempDir, 'repo');
    const gitClone = (address, signal) =>
      (integrations.execFile || execFileTree)(
        'git',
        [
          ...FOR_COPIES,
          'clone',
          '--depth=20',
          // Like a checkout of a connected source: every tag and hook in the copy is then a person's own.
          '--no-tags',
          '--template=',
          ...SAVED_BY_CLONE,
          ...(branch ? ['--branch', branch] : []),
          '--',
          address.toString(),
          repoPath,
        ],
        {
          signal,
          timeout: 300_000,
          maxBuffer: 1024 * 1024,
          env: environment(tempDir),
          windowsHide: true,
        },
      );
    try {
      await diskLimits.within(tempDir, signal =>
        gitClone(url, signal).catch(error => {
          const address = redirected(error) && dotGitAddress(url);
          if (!address) throw error;
          return gitClone(address, signal);
        }),
      );
    } catch (error) {
      await discardFolder(tempDir);
      throw error instanceof DiskLimitError ? error : new HttpError(CLONE_FAILED);
    }
    return { sessionId: store.create(repoPath, true, tempDir, organization), repoPath };
  }
  return {
    get,
    list: () =>
      [...store.sessions.values()]
        .map(session => ({
          ...get(session.id),
          createdAt: session.createdAt,
          updatedAt: session.updatedAt,
        }))
        .sort((a, b) => b.updatedAt - a.updatedAt),
    open({ repoPath } = {}) {
      if (typeof repoPath !== 'string' || !repoPath.trim())
        throw new HttpError('repoPath required');
      let resolved;
      try {
        resolved = fs.realpathSync(absoluteFolder(repoPath));
      } catch {
        throw new HttpError('That folder does not exist');
      }
      if (!fs.statSync(resolved).isDirectory())
        throw new HttpError('Choose a repository directory, not a file');
      const sessions = [...store.sessions.values()];
      // The folder of a copy is that copy's workspace: a second one would keep it from being removed.
      const copy = sessions.find(
        session => isRepositoryCopy(session) && sameFolder(resolved, session.repoPath),
      );
      if (copy) return { sessionId: copy.id, repoPath: copy.repoPath };
      const existing = sessions.find(
        session => session.repoPath === resolved && !session.isTempRepo,
      );
      return { sessionId: existing?.id || store.create(resolved), repoPath: resolved };
    },
    async clone({ url: raw, branch } = {}) {
      const url = cloneAddress(raw, branch);
      const organization = store.scope();
      return diskLimits.cloning(() => cloneInto({ url, branch, organization }));
    },
  };
}

module.exports = {
  createWorkspaces,
  absoluteFolder,
  cloneAddress,
  cloneEnvironment,
  localGitEnvironment,
  isRepositoryCopy,
  sameFolder,
};
