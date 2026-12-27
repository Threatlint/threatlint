'use strict';

/**
 * A describe body that throws fails the run. node:test marks such a suite "not ok" but counts only
 * tests, and those of the suite were never registered: the run ends with "# fail 0" and exit code 0.
 * An exit code set by the test file does not help, because node --test takes it for a failure it has
 * already counted.
 *
 * Every test script in web/package.json preloads this module, as it does no-network.cjs. It wraps
 * describe (and suite, its other name): an error a body throws, or rejects with, becomes a failing
 * test of that suite.
 */

const test = require('node:test');

const INSTALLED = Symbol.for('threatlint.test.suite-errors');

function reporting(body) {
  return function suiteBody(...args) {
    const fail = error => {
      test.it('the body of this suite runs without an error', () => {
        throw error;
      });
    };
    try {
      const result = body.apply(this, args);
      return typeof result?.then === 'function' ? result.then(undefined, fail) : result;
    } catch (error) {
      return fail(error);
    }
  };
}

if (!globalThis[INSTALLED]) {
  Object.defineProperty(globalThis, INSTALLED, { value: true });
  const { describe } = test;
  // describe([name], [options], [body]): the body is the last argument.
  const reportingDescribe = (...args) => {
    const body = args.at(-1);
    if (typeof body === 'function') {
      // An unnamed suite is called after its body, so the wrapper has the same name.
      args[args.length - 1] = Object.defineProperty(reporting(body), 'name', { value: body.name });
    }
    return describe(...args);
  };
  test.describe = Object.assign(reportingDescribe, describe);
  test.suite = test.describe;
}
