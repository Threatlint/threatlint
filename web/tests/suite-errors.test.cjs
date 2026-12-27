'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const HELPER = path.join(__dirname, 'helpers', 'suite-errors.cjs');

/** Runs one test file under node --test with the helper preloaded. */
function runFile(t, body) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-se-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  const fixture = path.join(folder, 'fixture.test.cjs');
  fs.writeFileSync(fixture, `const { describe, it, suite } = require('node:test');\n${body}\n`);
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT; // a nested node --test would otherwise report to this runner
  delete env.NODE_OPTIONS;
  const args = ['--require', HELPER, '--test', '--test-reporter=tap', fixture];
  const run = spawnSync(process.execPath, args, {
    encoding: 'utf8',
    env,
    timeout: 60_000,
    windowsHide: true,
  });
  return { status: run.status, output: `${run.stdout}\n${run.stderr}` };
}

describe('Feature: a suite whose body throws fails the run', () => {
  for (const [name, body, reason] of [
    [
      'cannot load a module',
      "describe('broken', () => { require('not-installed'); });",
      /not-installed/,
    ],
    [
      'throws inside another suite',
      "describe('outer', () => { suite('broken', () => { throw new Error('late'); }); });",
      /late/,
    ],
    ['rejects', "describe('broken', async () => { throw new Error('rejected'); });", /rejected/],
  ]) {
    it(`Scenario: Given a suite whose body ${name}, when node --test runs its file, then the run fails and names the suite`, t => {
      const { status, output } = runFile(t, `${body}\nit('passes', () => {});`);
      assert.equal(status, 1, output);
      assert.match(output, /^# fail 1$/m);
      assert.match(output, /not ok \d+ - broken$/m);
      assert.match(output, reason);
    });
  }

  it('Scenario: Given suites that load, one of them skipped, when node --test runs their file, then the run passes', t => {
    const { status, output } = runFile(
      t,
      "describe('loads', { timeout: 60_000 }, () => { it('passes', () => {}); });\n" +
        "describe.skip('skipped', () => { throw new Error('never runs'); });",
    );
    assert.equal(status, 0, output);
    assert.match(output, /^# pass 1$/m);
  });
});
