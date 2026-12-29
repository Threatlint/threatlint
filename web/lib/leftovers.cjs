'use strict';

/**
 * What an earlier process of a profile left in its temporary folder when it was killed: checkouts and other folders
 * of one run, which are copies of source code or quote it, and clones that never became a workspace. A run removes
 * its own folder when it ends, so only a killed process leaves one.
 *
 *   leftoverFolders(directory) -> the folders there now that a run may have left. Asked before this process can make
 *                                 one, so none of them is its own
 *   profileTemporary() -> the temporary folder of this profile, which stays when its container goes: made, and
 *                                 named to all that runs here
 *   removeLeftovers(folders, store) -> Promise: removes them, except the clones that a saved workspace uses and what
 *                                 a person opened as a workspace, and forgets the workspace of a review that was cut off, unless it has a report
 *
 * Only for a process that knows that every earlier one has ended: a container of a profile (profile-worker.cjs,
 * profile-cleanup.cjs), which starts with no other process. On a person's own computer the temporary folder is shared with other Workbenches
 * and command line runs, and nothing says whose folder is still in use, so nothing is removed there.
 *
 * A folder counts only by its exact name: a prefix the code uses, then the 6 characters that Node's mkdtemp adds or,
 * for a run, the 8 of Python's. Links are never followed.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { discardFolder } = require('./remove-folder.cjs');

/**
 * Folders of one run, in Node and in the Python CLI that it starts. threatlint-fetch- and threatlint-gone- are a copy
 * of a repository that is fetched again or being deleted (repository-copies.cjs). Its threatlint-aside- must never be
 * here: whether that one may go was not known yet.
 */
const RUN_PREFIXES = Object.freeze([
  'threatlint-avit-',
  'threatlint-avit-line-',
  'threatlint-bitbucket-fix-',
  'threatlint-claude-code-',
  'threatlint-codex-',
  'threatlint-codex-images-',
  'threatlint-copilot-',
  'threatlint-defectdojo-',
  'threatlint-defectdojo-search-',
  'threatlint-fetch-',
  'threatlint-fix-',
  'threatlint-git-',
  'threatlint-git-shadow-',
  'threatlint-gitlab-fix-',
  'threatlint-gone-',
  'threatlint-live-',
  'threatlint-merge-',
  'threatlint-nofiles-',
  'threatlint-one-pager-',
  'threatlint-preflight-',
  'threatlint-pro-check-',
  'threatlint-publish-',
  'threatlint-rt-',
  'threatlint-rule-',
  'threatlint-sc-',
  'threatlint-sonarqube-',
  'threatlint-sonarqube-search-',
  'threatlint-trivy-policy-',
  'threatlint-tune-',
  'threatlint-tuning-',
  'threatlint-xshell-run-',
]);
/** Folders that become a workspace: kept while one names them. */
const WORKSPACE_PREFIXES = Object.freeze(['threatlint-', 'threatlint-scm-', 'threatlint-xshell-']);

const OF_A_RUN = new RegExp(`^(?:${RUN_PREFIXES.join('|')})(?:[A-Za-z0-9]{6}|[a-z0-9_]{8})$`);
const OF_A_WORKSPACE = new RegExp(`^(?:${WORKSPACE_PREFIXES.join('|')})[A-Za-z0-9]{6}$`);
const ofRun = folder => OF_A_RUN.test(path.basename(folder));

function profileTemporary() {
  const temporary = path.join(os.homedir(), 'tmp');
  fs.mkdirSync(temporary, { recursive: true, mode: 0o700 });
  for (const name of ['TMPDIR', 'TEMP', 'TMP']) process.env[name] = temporary;
  return temporary;
}

function leftoverFolders(directory) {
  try {
    if (!fs.lstatSync(directory).isDirectory()) return []; // A link leads elsewhere.
    return fs
      .readdirSync(directory, { withFileTypes: true })
      .filter(
        entry =>
          entry.isDirectory() && (OF_A_RUN.test(entry.name) || OF_A_WORKSPACE.test(entry.name)),
      )
      .map(entry => path.join(path.resolve(directory), entry.name));
  } catch {
    return [];
  }
}

async function removeLeftovers(folders, store) {
  const folderOf = session => session.tempDir && path.resolve(session.tempDir);
  const cutOff = [...store.sessions.values()].filter(
    session => folders.includes(folderOf(session)) && ofRun(folderOf(session)),
  );
  const holds = (folder, place) =>
    !!place && (path.resolve(place) + path.sep).startsWith(folder + path.sep);
  // The workspace of a run names the run's folder as its own; one that a person opened names none.
  const used = folder =>
    [...store.sessions.values()].some(
      session =>
        !(ofRun(folder) && folderOf(session) === folder) &&
        [session.tempDir, session.repoPath].some(place => holds(folder, place)),
    );
  const unused = folders.filter(folder => !used(folder));
  const forgotten = cutOff.filter(session => !session.reports.length);
  for (const session of forgotten) store.sessions.delete(session.id);
  if (forgotten.length) {
    try {
      store.save();
    } catch {
      /* The next save writes it. */
    }
  }
  // One that cannot be removed is tried again at the next start.
  for (const folder of unused) await discardFolder(folder);
}

module.exports = {
  profileTemporary,
  leftoverFolders,
  removeLeftovers,
  RUN_PREFIXES,
  WORKSPACE_PREFIXES,
  OF_A_WORKSPACE,
};
