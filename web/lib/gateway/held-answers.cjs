'use strict';

/**
 * Places for answers that hold a whole report or file in memory until whoever asked has taken it.
 *
 *   createHeldAnswers({ atOnce, bytes, waitMs, fairMs, totalMs }) -> hold(key, res, work)
 *     work()   makes the answer and sends it to res
 *     key      whose answer it is: of one key there is one at a time
 *
 * A place is for the making: atOnce are made at a time, and one that has not begun after waitMs is refused with
 * a 503. How slowly an answer is read takes no place from anybody: what is still being sent may come to bytes.
 * Above that the answer that has been on its way longest is cut off, once it had fairMs, and until then the one
 * that went over keeps its place. So the memory is bounded by bytes and atOnce whole files. An answer below SMALL
 * is not counted. No answer takes longer than totalMs to send.
 *
 * The end of an answer is also that of its connection: the answer to a request that was sent before the one
 * ahead of it was answered has no connection of its own yet, and never says that it was closed.
 */
const { finished } = require('node:stream/promises');
const { createLimiter } = require('../concurrency.cjs');
const { HttpError } = require('../http.cjs');
const { createTurns } = require('../turns.cjs');

const MIB = 1024 * 1024;
const SMALL = MIB;

/** Settles when res was sent or its connection is closed. It never rejects. */
function endOf(res) {
  const { socket } = res.req;
  let closed;
  const gone = new Promise(resolve => {
    closed = resolve;
    if (socket.destroyed) resolve();
    else socket.once('close', closed);
  });
  return Promise.race([finished(res).catch(() => {}), gone]).finally(() =>
    socket.off('close', closed),
  );
}

function createHeldAnswers({
  atOnce = 4,
  bytes = 128 * MIB,
  waitMs = 30_000,
  fairMs = 10_000,
  totalMs = 10 * 60_000,
} = {}) {
  const places = createLimiter(atOnce, Infinity);
  const inTurn = createTurns();
  /** What is being sent, the oldest first: { size, cut, isFair, ended, changes }. */
  const sending = new Set();
  const isOver = () => [...sending].reduce((sum, { size }) => sum + size, 0) > bytes;

  /** Counts an answer until it has ended. */
  function send(res, size) {
    const { socket } = res.req;
    const cut = () => socket.destroy();
    const answer = { size, cut, isFair: false };
    const total = setTimeout(cut, totalMs);
    let fair;
    const hadItsTime = new Promise(resolve => {
      fair = setTimeout(() => {
        answer.isFair = true;
        resolve();
      }, fairMs);
    });
    if (size >= SMALL) sending.add(answer);
    answer.ended = endOf(res).then(() => {
      clearTimeout(total);
      clearTimeout(fair);
      sending.delete(answer);
    });
    answer.changes = Promise.race([hadItsTime, answer.ended]);
    return answer;
  }

  /** Waits until what is being sent is within bytes again, or answer has ended. */
  async function room(answer) {
    while (sending.has(answer) && isOver()) {
      const [oldest] = sending;
      if (oldest.isFair) {
        oldest.cut();
        await oldest.ended;
      } else await Promise.race([...sending].map(({ ended }) => ended).concat(oldest.changes));
    }
  }

  return function hold(key, res, work) {
    let state = 'waiting';
    const { promise: late, reject } = Promise.withResolvers();
    const timer = setTimeout(() => {
      state = 'late';
      reject(new HttpError('Too many reports are being opened just now', 503));
    }, waitMs);
    const held = inTurn(key, async () => {
      const answer = await places(async () => {
        clearTimeout(timer);
        if (state === 'late' || res.destroyed) return null;
        state = 'begun';
        await work();
        const made = send(res, res.writableLength);
        await room(made);
        return made;
      });
      await answer?.ended;
    });
    return Promise.race([held, late]);
  };
}

module.exports = { createHeldAnswers };
