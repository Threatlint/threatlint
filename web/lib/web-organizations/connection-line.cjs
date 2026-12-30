'use strict';

/**
 * The line in front of a few database connections. Whoever finds none free waits for their turn, so how many
 * people ask at once decides how long an answer takes, and never whether there is one.
 *
 *   createConnectionLine({ connect, connections, atOnce, waitMs, send, late, perPerson, mostWaiting, full })
 *     -> ask(question, person)
 *     connect        a connection, or it rejects with what those who wait for it are told
 *     connections    how many are used at the same time, atOnce how many questions one takes together
 *     send(connection, entries)   answers each { question, resolve, reject } and gives the connection back.
 *                    There may be none: another connection was quicker
 *     waitMs         how long a question waits for its turn before it is refused with late(). That is for a
 *                    database that hangs: one that answers is through with everybody long before
 *     person         whose question it is. The people take turns, so somebody with many questions waits for
 *                    their own and nobody else does. perPerson of one person are asked at a time, and
 *                    mostWaiting wait: one more is refused with full(). Without a person all are one line
 *
 * The time that a question has for its answer begins with its turn: send() sees to that.
 */
function createConnectionLine({
  connect,
  connections,
  atOnce,
  waitMs,
  send,
  late,
  perPerson = Infinity,
  mostWaiting = Infinity,
  full = late,
}) {
  /** By person, while something of theirs waits or is asked: { waiting, asked }. Whose turn is next comes first. */
  const people = new Map();
  let used = 0;

  function next() {
    for (const [person, theirs] of people)
      if (theirs.waiting.length && theirs.asked < perPerson) return [person, theirs];
    return null;
  }

  function forgetIfDone(person, theirs) {
    if (!theirs.waiting.length && !theirs.asked) people.delete(person);
  }

  /** The next entries, at most count: they are asked now, until ended(entries). */
  function take(count) {
    const entries = [];
    for (let found = next(); found && entries.length < count; found = next()) {
      const [person, theirs] = found;
      const entry = theirs.waiting.shift();
      clearTimeout(entry.timer);
      theirs.asked += 1;
      people.delete(person);
      people.set(person, theirs);
      entries.push(entry);
    }
    return entries;
  }

  function ended(entries) {
    for (const { person } of entries) {
      const theirs = people.get(person);
      theirs.asked -= 1;
      forgetIfDone(person, theirs);
    }
  }

  function refuseAll(error) {
    for (const [person, theirs] of people) {
      for (const { timer, reject } of theirs.waiting.splice(0)) {
        clearTimeout(timer);
        reject(error);
      }
      forgetIfDone(person, theirs);
    }
  }

  async function serve() {
    used += 1;
    while (next()) {
      let connection;
      try {
        connection = await connect();
      } catch (error) {
        // The other connections go on with those who wait. Without one, nobody would.
        if (used === 1) refuseAll(error);
        break;
      }
      const entries = take(atOnce);
      await send(connection, entries);
      ended(entries);
    }
    used -= 1;
  }

  return (question, person = null) =>
    new Promise((resolve, reject) => {
      const theirs = people.get(person) ?? { waiting: [], asked: 0 };
      if (theirs.waiting.length >= mostWaiting) {
        reject(full());
        return;
      }
      people.set(person, theirs);
      const entry = { question, person, resolve, reject };
      entry.timer = setTimeout(() => {
        theirs.waiting.splice(theirs.waiting.indexOf(entry), 1);
        forgetIfDone(person, theirs);
        reject(late());
      }, waitMs);
      theirs.waiting.push(entry);
      if (used < connections) void serve();
    });
}

module.exports = { createConnectionLine };
