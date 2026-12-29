'use strict';

/**
 * What git is told about each copy of a repository that ThreatLint makes, whatever a person set for all repositories of
 * this computer. So every copy has the shape that untouched-copy.cjs knows, and nothing holds its folder.
 *
 *   NO_HOOKS        one setting, as [name, value]: git runs no hook, neither of the repository, nor of a template, nor
 *                   of this computer
 *   SAVED           the settings that are written into the copy, by their names: they also hold for the git that a
 *                   review tool or a person starts there
 *   SAVED_BY_CLONE  the same as options of git clone
 *   FOR_COPIES      all settings as the first words of a git command, where they win over every other one
 */
const os = require('node:os');

const wordsOf = settings => settings.flatMap(([name, value]) => ['-c', `${name}=${value}`]);

// The null device, below which nothing can lie or be made. An empty value also runs no hook, but Git LFS, where a
// computer has it, then writes its own hooks into the top folder of the repository; and it makes a folder that is
// missing, and fills one that is empty.
const NO_HOOKS = Object.freeze(['core.hooksPath', os.devNull]);
const SAVED = Object.freeze({
  // Git's monitor goes on running, and on Windows nobody can move or remove a folder that it watches.
  'core.fsmonitor': 'false',
  // It adds files with changing names to .git.
  'core.splitIndex': 'false',
});
/** How a new repository looks, as git makes it where nobody set anything else. */
const SHAPE = Object.freeze({
  'clone.defaultRemoteName': 'origin',
  'core.logAllRefUpdates': 'true',
  'core.sharedRepository': 'umask',
  'init.defaultRefFormat': 'files',
});
const SAVED_BY_CLONE = Object.freeze(
  Object.entries(SAVED).map(([name, value]) => `--config=${name}=${value}`),
);
const FOR_COPIES = Object.freeze(
  wordsOf([NO_HOOKS, ...Object.entries(SAVED), ...Object.entries(SHAPE)]),
);

module.exports = { NO_HOOKS, SAVED, SAVED_BY_CLONE, FOR_COPIES };
