'use strict';

/**
 * More time for one large upload to arrive, and for nothing else.
 *
 * Node gives every request of a server the same time to arrive whole, body included
 * (server.requestTimeout, five minutes): a slow sender is then answered 408 and its connection is
 * closed. That is right for every small request. A binary of 100 MB on a slow line needs longer: at
 * 3 Mbit/s it takes about five minutes, at 1 Mbit/s about fifteen. The limit of the server stays as
 * it is, and only a request that a route has admitted here, after its checks, gets UPLOAD_MS from
 * that moment. One that still has not arrived whole then loses its connection. An upload that is
 * answered before it has arrived whole was refused after all: it has the time of every other request
 * again, from that answer on.
 *
 * How: Node reports a request that is out of time as a 'clientError' with the code
 * ERR_HTTP_REQUEST_TIMEOUT, and leaves the answer to a listener when the server has one. The listener
 * here lets an admitted upload go on and answers every other client error as Node itself does.
 */

/** Half an hour: 100 MB arrive in that time at about 0.5 Mbit/s. */
const UPLOAD_MS = 30 * 60_000;
/** The uploads that may take that long: one binary (lib/routes/binary-scan.cjs). */
const SLOW_UPLOADS = Object.freeze(['/api/binary-scans']);
const isSlowUpload = (method, pathname) =>
  method === 'POST' && SLOW_UPLOADS.includes(String(pathname).toLowerCase().replace(/\/$/, ''));

const answer = (status, reason) => `HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\n\r\n`;
/** What Node answers to each client error when a server has no listener (lib/_http_server.js). */
const ANSWERS = Object.freeze({
  HPE_HEADER_OVERFLOW: answer(431, 'Request Header Fields Too Large'),
  HPE_CHUNK_EXTENSIONS_OVERFLOW: answer(413, 'Payload Too Large'),
  ERR_HTTP_REQUEST_TIMEOUT: answer(408, 'Request Timeout'),
});
const BAD_REQUEST = answer(400, 'Bad Request');

/**
 * Sets the server up and answers { allow(req, res) }. allow gives the request `ms` from now to arrive
 * whole; call it only for an upload that passed every check that needs no body. res is its answer: when
 * that is written while the upload still arrives (a refusal that only what reads the body could give,
 * such as a worker's), the longer time ends with it.
 */
function createUploadDeadline(server, { ms = UPLOAD_MS } = {}) {
  /** The connections on which an admitted upload is arriving. */
  const receiving = new WeakSet();
  /** Those of them that are past the time of every other request: Node reports that once only. */
  const overdue = new WeakSet();
  server.on('clientError', (error, socket) => {
    if (error?.code === 'ERR_HTTP_REQUEST_TIMEOUT' && receiving.has(socket))
      return void overdue.add(socket);
    // As Node: an answer only while none has begun on this connection, then the connection ends.
    if (socket.writable && !socket._httpMessage?._headerSent)
      socket.write(ANSWERS[error?.code] || BAD_REQUEST);
    socket.destroy(error);
  });
  return {
    allow(req, res) {
      const { socket } = req;
      if (req.complete || !socket || socket.destroyed) return;
      receiving.add(socket);
      const late = setTimeout(() => socket.destroy(), ms);
      late.unref?.();
      const arrived = () => {
        clearTimeout(late);
        receiving.delete(socket);
        req.off('end', arrived);
        req.off('close', arrived);
        res?.off('finish', answered);
      };
      // Answered before it arrived: no longer an upload that is waited for. Node ends it at its own
      // limit for a request, and at once when that limit has passed already.
      function answered() {
        if (req.complete) return;
        arrived();
        if (overdue.has(socket)) socket.destroy();
      }
      req.once('end', arrived);
      req.once('close', arrived);
      res?.once('finish', answered);
    },
  };
}

module.exports = { createUploadDeadline, isSlowUpload, UPLOAD_MS };
