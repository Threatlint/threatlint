'use strict';

/**
 * The line in front of a few database connections. Whoever finds none free waits for their turn, so how many
 * people ask at once decides how long an answer takes, and never whether there is one.
 *
 *   createConnectionLine({ connect, connections, atOnce, waitMs, send, late }) -> ask(question)
 *     connect        a connection, or it rejects with what those who wait for it are told
 *     connections    how many are used at the same time, atOnce how many questions one takes together
 *     send(connection, entries)   answers each { question, resolve, reject } and gives the connection back.
 *                    There may be none: another connection was quicker
 *     waitMs         how long a question waits for its turn before it is refused with late(). That is for a
 *                    database that hangs: one that answers is through with everybody long before
 *
 * The time that a question has for its answer begins with its turn: send() sees to that.
 */
function createConnectionLine({ connect, connections, atOnce, waitMs, send, late }) {
  const waiting = [];
  let used = 0;

  function take(count) {
    const entries = waiting.splice(0, count);
    for (const { timer } of entries) clearTimeout(timer);
    return entries;
  }

  async function serve() {
    used += 1;
    while (waiting.length) {
      let connection;
      try {
        connection = await connect();
      } catch (error) {
        // The other connections go on with those who wait. Without one, nobody would.
        if (used === 1) for (const { reject } of take(waiting.length)) reject(error);
        break;
      }
      await send(connection, take(atOnce));
    }
    used -= 1;
  }

  return question =>
    new Promise((resolve, reject) => {
      const entry = { question, resolve, reject };
      entry.timer = setTimeout(() => {
        waiting.splice(waiting.indexOf(entry), 1);
        reject(late());
      }, waitMs);
      waiting.push(entry);
      if (used < connections) void serve();
    });
}

module.exports = { createConnectionLine };
