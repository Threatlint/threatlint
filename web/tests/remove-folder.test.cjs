'use strict';

/** Feature: a checkout is removed however deep its paths are (lib/remove-folder.cjs). */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { removeFolder, discardFolder } = require('../lib/remove-folder.cjs');
const { temporaryDirectory } = require('./helpers/fs-env.cjs');

/** A checkout in root, `levels` folders deep, made as git does it: no call names the whole path. */
function deepCheckout(root, levels, name) {
  let folder = fs.mkdtempSync(path.join(root, 'part-'));
  fs.writeFileSync(path.join(folder, 'large'), 'zeros');
  for (let level = 0; level < levels; level++) {
    const above = fs.mkdtempSync(path.join(root, 'part-'));
    fs.writeFileSync(path.join(above, 'app.js'), 'source\n');
    fs.renameSync(folder, path.join(above, name));
    folder = above;
  }
  return folder;
}

/** A file system that takes no path of more than `most` bytes, as Linux (4096) and macOS (1024) do. */
function limited(most) {
  const short = file => {
    if (Buffer.byteLength(file) > most)
      throw Object.assign(new Error('name too long'), { code: 'ENAMETOOLONG' });
    return file;
  };
  return {
    readdir: async (folder, options) => fs.promises.readdir(short(folder), options),
    rename: async (from, to) => fs.promises.rename(short(from), short(to)),
    rm: async (folder, options) => {
      for (const file of fs.readdirSync(folder, { recursive: true }))
        short(path.join(folder, file));
      await fs.promises.rm(folder, options);
    },
  };
}

describe('Feature: a checkout is removed however deep its paths are', () => {
  it('Scenario: Given a path that is longer than the system takes, when the checkout is removed, then all of it is gone, and what a link in it leads to stays', async t => {
    const root = temporaryDirectory(t, 'threatlint-remove-');
    const outside = path.join(root, 'outside');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'precious'), 'kept');
    const checkout = deepCheckout(root, 14, 'a-folder-with-a-name-of-40-characters-xx');
    fs.symlinkSync(outside, path.join(checkout, 'link'), 'junction');
    await removeFolder(checkout, undefined, limited(root.length + 350));
    assert.deepEqual(fs.readdirSync(root), ['outside']);
    assert.deepEqual(fs.readdirSync(outside), ['precious']);
  });

  it('Scenario: Given a removal that failed at a long path and still runs, when it takes a folder away or holds one, then the checkout is gone all the same', async t => {
    const root = temporaryDirectory(t, 'threatlint-remove-');
    const checkout = deepCheckout(root, 14, 'a-folder-with-a-name-of-40-characters-xx');
    const taken = path.join(checkout, 'taken');
    fs.mkdirSync(taken);
    const system = limited(root.length + 350);
    let held = true;
    await removeFolder(checkout, undefined, {
      ...system,
      readdir: async (folder, options) => {
        if (folder === taken) fs.rmdirSync(taken);
        return system.readdir(folder, options);
      },
      rename: async (from, to) => {
        if (held) {
          held = false;
          throw Object.assign(new Error('in use'), { code: 'EPERM' });
        }
        return system.rename(from, to);
      },
    });
    assert.deepEqual([held, fs.existsSync(taken)], [false, false]);
    assert.deepEqual(fs.readdirSync(root), []);
  });

  it('Scenario: Given paths that stay too long, when the folder is removed, then it is given up after about ten seconds, saying why', async () => {
    const long = Object.assign(new Error('name too long'), { code: 'ENAMETOOLONG' });
    const system = { rm: () => Promise.reject(long), readdir: async () => [] };
    let waited = 0;
    const pause = async ms => {
      waited += ms;
      assert.ok(waited < 15_000, 'it goes on without an end');
    };
    await assert.rejects(removeFolder('/tmp/threatlint-Ab12Cd', undefined, system, pause), long);
    assert.ok(waited > 5_000, `${waited}`);
  });

  it('Scenario: Given a path of over 5000 bytes on this system, when the checkout is removed, then it is gone', async t => {
    const root = temporaryDirectory(t, 'threatlint-remove-');
    await removeFolder(deepCheckout(root, 26, 'x'.repeat(200)));
    assert.deepEqual(fs.readdirSync(root), []);
  });

  it('Scenario: Given a folder that cannot be removed, when it is discarded after a failure, then the log names it and the failure is not replaced', async t => {
    const locked = Object.assign(new Error('locked'), { code: 'EBUSY' });
    t.mock.method(fs.promises, 'rm', () => Promise.reject(locked));
    const log = t.mock.method(console, 'error', () => {});
    await discardFolder('/tmp/threatlint-Ab12Cd');
    assert.match(log.mock.calls[0].arguments[0], /EBUSY.*threatlint-Ab12Cd/);
    await assert.rejects(removeFolder('/tmp/threatlint-Ab12Cd'), locked);
  });
});
