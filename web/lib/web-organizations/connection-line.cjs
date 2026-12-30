'use strict';

/**
 * The line in front of a few database connections. Whoever finds none free waits for their turn, so how many
 * people ask at once decides how long an answer takes, and never whether there is one.
 *
 *   createConnectionLine({ connect, connections, atOnce, waitMs, send, late, kinds, perPerson, full, dropped })
 *     -> ask(question, { person, kind, signal })
 *     connect        a connection, or it rejects with what those who wait for it are told
 *     connections    how many are used at the same time, atOnce how many questions one takes together
 *     send(connection, entries)   answers each { question, resolve, reject } and gives the connection back.
 *                    There may be none: another connection was quicker. It never rejects
 *     waitMs         how long a question waits for its turn before it is refused with late(). That is for a
 *                    database that hangs: one that answers is through with everybody long before. Whoever
 *                    waits only for calls of their own is refused with full()
 *     person, kind   whose question it is, and of which kind. Each kind of each person is a lane, and the lanes
 *                    take turns, so somebody with many questions waits for their own and nobody else does
 *     kinds          by name what holds for a kind: ofAll of it are asked at a time, ofOne of them for one
 *                    person, and waiting more of theirs wait: one more is refused with full(). Of all kinds
 *                    together perPerson of one person are asked, but for those that are isApart
 *     signal         ends the waiting with dropped(). What is asked already goes on
 *
 * A limit counts what is being asked, and never what waits. So nobody keeps a turn that others need while they
 * wait for something else: whoever limits a kind of question does it here, and not with a limiter around ask().
 *
 * The time that a question has for its answer begins with its turn: send() sees to that.
 */
const NO_LIMITS = Object.freeze({});

function createConnectionLine({
  connect,
  connections,
  atOnce,
  waitMs,
  send,
  late,
  kinds = {},
  perPerson = Infinity,
  full = late,
  dropped = late,
}) {
  /** By kind and person, while something of theirs waits or is asked. Whose turn is next comes first. */
  const lanes = new Map();
  /** How many are asked: by kind, and by person without what is apart. */
  const askedOfKind = new Map();
  const askedOfPerson = new Map();
  let used = 0;

  function count(counts, key, by) {
    const now = (counts.get(key) ?? 0) + by;
    if (now) counts.set(key, now);
    else counts.delete(key);
  }

  function laneOf(person, kind) {
    const key = `${kind} ${person}`;
    const limits = kinds[kind] ?? NO_LIMITS;
    return lanes.get(key) ?? { key, person, kind, limits, waiting: [], asked: 0 };
  }

  /** Whether the person has as many asked as one person may, of this kind or of all. */
  function waitsForOwn({ person, limits: { ofOne = Infinity, isApart = false }, asked }) {
    return asked >= ofOne || (!isApart && (askedOfPerson.get(person) ?? 0) >= perPerson);
  }

  function mayGo(lane) {
    const { ofAll = Infinity } = lane.limits;
    return (
      lane.waiting.length > 0 && !waitsForOwn(lane) && (askedOfKind.get(lane.kind) ?? 0) < ofAll
    );
  }

  function next() {
    for (const lane of lanes.values()) if (mayGo(lane)) return lane;
    return null;
  }

  function countAsked(lane, by) {
    lane.asked += by;
    count(askedOfKind, lane.kind, by);
    if (!lane.limits.isApart) count(askedOfPerson, lane.person, by);
  }

  function forgetIfDone(lane) {
    if (!lane.waiting.length && !lane.asked) lanes.delete(lane.key);
  }

  /** The next entries, at most atOnce: they are asked now, until ended(entries). */
  function take() {
    const entries = [];
    for (let lane = next(); lane && entries.length < atOnce; lane = next()) {
      const entry = lane.waiting.shift();
      entry.stopWaiting();
      countAsked(lane, 1);
      lanes.delete(lane.key);
      lanes.set(lane.key, lane);
      entries.push(entry);
    }
    return entries;
  }

  function ended(entries) {
    for (const { lane } of entries) {
      countAsked(lane, -1);
      forgetIfDone(lane);
    }
  }

  function refuseAll(error) {
    for (const lane of lanes.values()) {
      for (const entry of lane.waiting.splice(0)) {
        entry.stopWaiting();
        entry.reject(error);
      }
      forgetIfDone(lane);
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
      const entries = take();
      // The end of one question can let two others go: this connection takes one of them, and one more the other.
      serveMore();
      await send(connection, entries);
      ended(entries);
    }
    used -= 1;
  }

  function serveMore() {
    if (used < connections && next()) void serve();
  }

  return (question, { person = null, kind = null, signal = null } = {}) =>
    new Promise((resolve, reject) => {
      const lane = laneOf(person, kind);
      if (signal?.aborted) return reject(dropped());
      if (lane.waiting.length >= (lane.limits.waiting ?? Infinity)) return reject(full());
      lanes.set(lane.key, lane);
      const entry = { question, lane, resolve, reject, stopWaiting };
      function leave(why) {
        stopWaiting();
        lane.waiting.splice(lane.waiting.indexOf(entry), 1);
        forgetIfDone(lane);
        reject(why());
      }
      const drop = () => leave(dropped);
      const timer = setTimeout(() => leave(waitsForOwn(lane) ? full : late), waitMs);
      function stopWaiting() {
        clearTimeout(timer);
        signal?.removeEventListener('abort', drop);
      }
      signal?.addEventListener('abort', drop);
      lane.waiting.push(entry);
      serveMore();
    });
}

module.exports = { createConnectionLine };
