'use strict';

/**
 * Polling waits: until() by the clock, for work that ends when it ends, and holdLane() for scenarios that hold the
 * ServiceNow update lane.
 */

/** Waits, 5ms at a time, until condition() holds; fails naming `what` after 5 seconds. */
async function until(condition, what) {
  const deadline = Date.now() + 5000;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`Timed out waiting for ${what}`);
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

/**
 * A set's update holding the update lane, as a set's ServiceNow update would, until the returned
 * function lets it go.
 */
async function holdLane(lane) {
  let release;
  const held = lane(() => new Promise(resolve => (release = resolve)));
  await until(() => lane.active === 1 && release, 'the set update to hold the lane');
  return async () => {
    release();
    await held;
  };
}

module.exports = { until, holdLane };
