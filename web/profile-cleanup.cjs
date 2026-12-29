'use strict';

/**
 * Cleans up the home of one web profile while nobody uses it, in a container of its own that has that home and no
 * network: what a killed process left (lib/leftovers.cjs), and the copies of repositories that nobody used for two
 * days (lib/repository-copies.cjs). A profile whose Workbench runs does this itself.
 *
 * It exits with 0 once it has looked at everything, also when it kept something.
 */
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('./lib/program-search.cjs');

const leftovers = require('./lib/leftovers.cjs');
const { workbenchFolder } = require('./lib/mcp-access.cjs');
const { createRepositoryCopies } = require('./lib/repository-copies.cjs');
const { createStore } = require('./lib/store.cjs');

async function main() {
  // It removes what no process uses. Only in a container of its own is that everything it finds.
  if (process.env.THREATLINT_PROFILE_WORKER !== '1') throw new Error('Only for a web profile');
  const left = leftovers.leftoverFolders(leftovers.profileTemporary());
  const store = createStore(workbenchFolder());
  await leftovers.removeLeftovers(left, store);
  const copies = createRepositoryCopies({ store });
  const isDone = await copies.sweep();
  await copies.close();
  if (!isDone) throw new Error('not every copy of a repository could be looked at');
}

main().catch(error => {
  console.error(`The profile could not be cleaned up: ${error.message}`);
  process.exitCode = 1;
});
