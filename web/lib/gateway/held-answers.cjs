'use strict';

/**
 * Answers that are a whole report or file. Each is made in memory, and one of SPOOLED bytes or more is then sent
 * from a file without a name on the disk, so that it takes no memory for as long as somebody reads it.
 *
 *   createHeldAnswers({ directory, log, … }) -> { places(atOnce) -> hold(person, res, make) }
 *     directory   a folder of its own. What an earlier run left there is removed before the first file
 *     places      places of their own for one kind of answer: atOnce are made at a time
 *     make()      answers the body, a Buffer whose headers it has set, or null when it has answered itself
 *
 * A place is for the making alone, so how slowly somebody reads takes nothing from anybody else. One person has
 * PER_PERSON answers at a time, of all kinds together, and one of each kind is being made. WAITING more may wait.
 * Whoever has waited for waitMs, or is one too many, is refused with a 503, and nothing is kept of a request that
 * was refused or whose connection is closed. An answer is given up when its reader takes nothing for stalledMs, or
 * after totalMs. The files take diskBytes at most, and leave the disk the room that clones leave it
 * (../disk-limits.cjs).
 *
 * The end of a connection is taken from its socket: the answer to a request that was sent before the one ahead of it
 * was answered has none of its own yet, and never says that it was closed.
 */
const { randomUUID } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const { createLimiter } = require('../concurrency.cjs');
const { createDiskLimits } = require('../disk-limits.cjs');
const { HttpError } = require('../http.cjs');

const SPOOLED = 256 * 1024;
const PER_PERSON = 3;
const WAITING = 8;

const busy = () => new HttpError('Too many reports are being opened just now', 503);

/** spool(body) -> a stream of it from a file that is gone with the stream, whatever ends it. */
function createSpool({ directory, diskBytes }) {
  const disk = createDiskLimits({ budget: null, home: directory });
  let used = 0;
  let ready = null;

  async function prepare() {
    await fs.promises.rm(directory, { recursive: true, force: true });
    await fs.promises.mkdir(directory, { recursive: true, mode: 0o700 });
  }

  async function written(body) {
    ready ??= prepare().catch(error => {
      ready = null;
      throw error;
    });
    await ready;
    await disk.admit(directory);
    const name = path.join(directory, randomUUID());
    const file = await fs.promises.open(name, 'wx+', 0o600);
    try {
      await fs.promises.unlink(name);
      await file.writeFile(body);
      return file;
    } catch (error) {
      await file.close();
      throw error;
    }
  }

  return async function spool(body) {
    const { length } = body;
    if (used + length > diskBytes) throw busy();
    used += length;
    try {
      const file = await written(body);
      return file.createReadStream({ start: 0 }).once('close', () => (used -= length));
    } catch (error) {
      used -= length;
      throw error;
    }
  };
}

function createHeldAnswers({
  directory,
  log = message => console.error(message),
  waitMs = 30_000,
  stalledMs = 60_000,
  totalMs = 30 * 60_000,
  diskBytes = 8 * 1024 ** 3,
}) {
  const spool = createSpool({ directory, diskBytes });
  /** By person, while something of theirs is asked for: { answers, turns, asked }, turns by kind of answer. */
  const people = new Map();

  /** work(answers, turn), the limits of the person and of theirs in this kind, in which work asks for its turn. */
  async function asPerson(person, kind, work) {
    const theirs = people.get(person) ?? {
      answers: createLimiter(PER_PERSON, Infinity),
      turns: new Map(),
      asked: 0,
    };
    if (theirs.answers.queued >= WAITING) throw busy();
    people.set(person, theirs);
    if (!theirs.turns.has(kind)) theirs.turns.set(kind, createLimiter(1, Infinity));
    theirs.asked += 1;
    try {
      return await work(theirs.answers, theirs.turns.get(kind));
    } finally {
      theirs.asked -= 1;
      if (!theirs.asked) people.delete(person);
    }
  }

  /** The stream of what make() answers, or null when nothing is left to send. */
  async function made(res, make) {
    const body = await make();
    if (!body || res.destroyed) return null;
    res.set('Content-Length', String(body.length));
    if (res.req.method === 'HEAD') {
      res.end();
      return null;
    }
    return body.length < SPOOLED ? Readable.from([body], { objectMode: false }) : spool(body);
  }

  /** hold() of the places of one limiter. */
  const holding = making => async (person, res, make) => {
    const { socket } = res.req;
    if (socket.destroyed) return;
    const stop = new AbortController();
    const { signal } = stop;
    const end = () => stop.abort();
    socket.once('close', end);
    let limit = setTimeout(end, waitMs);
    let hasBegun = false;

    async function send(source) {
      const giveUp = () => {
        socket.destroy();
        end();
      };
      limit = setTimeout(giveUp, totalMs);
      res.setTimeout(stalledMs, giveUp);
      const sent = pipeline(source, res).catch(error => {
        // Whoever asked has gone, or took too long.
        if (!signal.aborted && error.code !== 'ERR_STREAM_PREMATURE_CLOSE')
          log(`Report library: an answer could not be sent: ${error.message}`);
      });
      const ended = new Promise(resolve => {
        if (signal.aborted) resolve();
        else signal.addEventListener('abort', resolve, { once: true });
      });
      // Without a connection of its own the answer does not end, whatever is done to it.
      await Promise.race([sent, ended]);
      source.destroy();
    }

    const begin = () => {
      clearTimeout(limit);
      hasBegun = true;
      return made(res, make);
    };
    try {
      await asPerson(person, making, (answers, turn) =>
        answers(
          async () => {
            const inPlace = () => making(begin, { signal });
            const source = await turn(inPlace, { signal });
            if (source) await send(source);
          },
          { signal },
        ),
      );
    } catch (error) {
      if (hasBegun || !signal.aborted) throw error;
      if (!socket.destroyed) throw busy();
    } finally {
      clearTimeout(limit);
      socket.off('close', end);
    }
  };

  return { places: atOnce => holding(createLimiter(atOnce, Infinity)) };
}

module.exports = { createHeldAnswers };
