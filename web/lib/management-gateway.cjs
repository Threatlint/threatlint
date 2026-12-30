'use strict';

const http = require('node:http');
const express = require('express');
const { HttpError } = require('./http.cjs');
const { registerManagementRoutes } = require('./routes/management.cjs');
const { prepareHandoff, trackerChoices } = require('./ticket-ingestion.cjs');
const { pickActivation } = require('./saved-sources.cjs');
const { activationInput, activationAuth } = require('./connection-activation.cjs');
const { resolveHandoff } = require('./scm-handoff.cjs');
const { privateHostsAllowed } = require('./pinned-https.cjs');
const { text } = require('./trackers/shared.cjs');
const { SCAN_ID, FINDING_ID } = require('./binary-scan-ticket.cjs');

/** The worker requests that read the organization's tracker connections (ticket triage, Metrics, MCP). */
const TRACKER_REQUEST =
  /^\/api\/(?:issue-trackers\/[^/]+\/(?:settings|triage)|trackers(?:\/[^/]+\/sync)?|metrics\/(?:trackers|sources)|mcp)\/?$/i;
/**
 * The worker requests that may start a CLI run reaching a repository: Sidekick (but not polling a job),
 * a DefectDojo or SonarQube post (its Semgrep tuning checkout), and MCP (review sets). Review sets started
 * from the page arrive over the WebSocket: its upgrade hands over the same rows (handScm).
 */
const AVIT_REQUEST =
  /^\/api\/(?:sidekick\/(?!jobs\/).+|sidekick\/jobs|scanners\/[^/]+\/resolve|mcp)\/?$/i;

/** How long a worker may take for the whole answer to a private call. */
const WORKER_CALL_MS = 30_000;

/** A bounded private call into the current user's isolated worker. The organization registry
 * stays at the gateway; source credentials enter only the requesting member's runtime. A body may be an
 * async function: it is asked once the worker runs, as a start may take long. `refusals` are the statuses
 * of the worker whose own sentence the caller gets, for a refusal that reads as the desktop app's does: the
 * worker serves this person alone, and the sentence goes to nobody else. */
async function workerCall(workers, user, pathname, body, { refusals = [] } = {}) {
  const lease = await workers.acquire(user);
  // Only runningOnly() answers null.
  if (!lease) return null;
  try {
    const { worker } = lease;
    const content = typeof body === 'function' ? await body() : body;
    return await new Promise((resolve, reject) => {
      const payload = content === undefined ? null : JSON.stringify(content);
      let settled = false;
      const finish = (error, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(limit);
        error ? reject(error) : resolve(value);
      };
      const request = http.request(
        {
          hostname: '127.0.0.1',
          port: worker.port,
          path: pathname,
          method: payload ? 'POST' : 'GET',
          headers: {
            Host: `127.0.0.1:${worker.workerPort}`,
            'x-threatlint-worker': worker.token,
            ...(payload
              ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }
              : {}),
          },
        },
        response => {
          let size = 0;
          const chunks = [];
          response.on('data', chunk => {
            size += chunk.length;
            if (size > 10 * 1024 * 1024) {
              finish(new HttpError('The profile response is too large', 502));
              request.destroy();
              return;
            }
            chunks.push(chunk);
          });
          response.on('error', () =>
            finish(new HttpError('Your profile could not be reached', 502)),
          );
          response.on('end', () => {
            if (refusals.includes(response.statusCode)) {
              let said = '';
              try {
                said = text(JSON.parse(Buffer.concat(chunks).toString('utf8'))?.error, 200).trim();
              } catch {
                /* the fixed sentence below */
              }
              return finish(
                new HttpError(
                  said || 'Your profile could not complete this action',
                  response.statusCode,
                ),
              );
            }
            if (response.statusCode === 404)
              return finish(new HttpError('Report not found in your profile', 404));
            if (response.statusCode < 200 || response.statusCode >= 300)
              return finish(new HttpError('Your profile could not complete this action', 502));
            try {
              finish(null, JSON.parse(Buffer.concat(chunks).toString('utf8')));
            } catch {
              finish(new HttpError('Your profile returned an invalid response', 502));
            }
          });
        },
      );
      // For the whole answer: one that comes byte by byte would keep the lease for ever.
      const limit = setTimeout(() => {
        finish(new HttpError('Your profile did not respond in time', 504));
        request.destroy();
      }, WORKER_CALL_MS);
      const unreachable = () => finish(new HttpError('Your profile could not be reached', 502));
      request.on('error', unreachable);
      // Without this, Node ends the connection of an upgrade that nobody asked for and tells nobody.
      request.on('upgrade', (_response, socket) => {
        socket.destroy();
        unreachable();
      });
      request.end(payload);
    });
  } finally {
    lease.release();
  }
}

/** workers as workerCall takes them, but a worker that does not run is not started. */
const runningOnly = workers => ({ acquire: async user => workers.leaseIfReady(user.id) });

/**
 * Mounts the organization management routes. Each scope's registry document is read and written through
 * `documents` (the file adapter unless one is given); its encryption key stays in the scope directory.
 * confirmChange(req) fails when the person may not make the request any more (routes/management.cjs).
 * mayUseScm(req) says whether the person's worker may hold a credential of a connection, for source control and
 * trackers alike. It is asked again once the worker runs, right before the hand-over: minting tokens and a start
 * take time, and a worker that starts after its person lost that right must not get what was allowed before.
 * With confirmScm(req), an async mayUseScm that asks the Supabase project, that is the one asked then, and
 * handScm with { socket: true } reaches only a worker that runs: one that was just stopped because its member
 * was removed must not start again to be handed connections.
 */
function registerGatewayManagement(
  app,
  {
    scopeDirectory,
    userForRequest,
    workers,
    integrations = {},
    documents,
    mayUseScm = () => true,
    confirmScm = null,
    confirmChange = async () => {},
    scmChanged = () => {},
  },
) {
  // This router is mounted after session, organization and role checks and before the worker proxy.
  app.use('/api/management', express.json({ limit: '128kb' }));
  // A connection saved, connected, made default or deleted changes what the organization's open sockets
  // may hand their runs: once it is answered, scmChanged(req) re-hands every live socket of the scope.
  app.use('/api/management/connections', (req, res, next) => {
    if (req.method !== 'GET' && !/\/(?:test|activate)\/?$/i.test(req.path))
      res.once('finish', () => {
        if (res.statusCode < 300) scmChanged(req);
      });
    next();
  });
  const management = registerManagementRoutes(app, {
    scopeDirectory,
    documents,
    integrations,
    hosted: true,
    confirm: confirmChange,
    actor: req => userForRequest(req).id,
    serviceNowSource: req =>
      workerCall(workers, userForRequest(req), '/internal/management/servicenow/source'),
    serviceNowPage: (req, connection, input) =>
      workerCall(workers, userForRequest(req), '/internal/management/servicenow/page', {
        instance: connection.instance,
        filters: input.filters,
        offset: input.offset,
      }),
    resolveReport: (req, id) => {
      if (typeof id !== 'string' || !/^[a-f0-9-]{36}$/i.test(id))
        throw new HttpError('Report not found', 404);
      return workerCall(
        workers,
        userForRequest(req),
        `/internal/management/report/${encodeURIComponent(id)}`,
      );
    },
    // One finding of a binary analysis, which only the person's worker keeps, and only in its memory.
    resolveBinaryFinding: (req, scanId, findingId) => {
      if (
        typeof scanId !== 'string' ||
        !SCAN_ID.test(scanId) ||
        typeof findingId !== 'string' ||
        !FINDING_ID.test(findingId)
      )
        throw new HttpError('Binary analysis not found', 404);
      return workerCall(
        workers,
        userForRequest(req),
        `/internal/management/binary-scan/${encodeURIComponent(scanId)}/finding/${encodeURIComponent(findingId)}`,
        undefined,
        { refusals: [404, 409] },
      );
    },
    // The activation input (connection-activation.cjs): a PAT row's own token or a minted one, never a
    // password or private key, and only the activation fields.
    activateSource: (req, input) =>
      workerCall(workers, userForRequest(req), '/internal/management/source', async () => {
        await confirmChange(req);
        return pickActivation(input);
      }),
  });
  const network = {
    fetchImpl: integrations.fetchImpl,
    lookup: integrations.lookup,
    allowPrivate: privateHostsAllowed({ hosted: true }),
  };
  /** Whether the person's worker may hold credentials now, asked as late as possible. */
  const mayHold = async req => (await (confirmScm ?? mayUseScm)(req)) === true;
  /**
   * Hand the member's worker the organization's source-control connections, resolved here (Entra and
   * GitHub App tokens minted at the gateway; a password or private key never leaves it), for the CLI runs
   * of the request about to be proxied. Only a member whose role may review (mayUseScm, read again on every
   * call) is handed any: anyone else's worker, and a worker whose registry cannot be read, is handed an
   * empty list, so it keeps no connection it may not use or that may have been removed. Never throws.
   */
  async function handScm(req, { socket = false } = {}) {
    let connections = [];
    try {
      if (mayUseScm(req))
        ({ connections } = await resolveHandoff(
          (await management.storeFor(req)).state.connections,
          {
            resolve: row => activationInput(row, activationAuth(network)),
          },
        ));
    } catch {
      /* Hand over none rather than rows that may be stale. */
      connections = [];
    }
    try {
      const reached = confirmScm && socket ? runningOnly(workers) : workers;
      await workerCall(reached, userForRequest(req), '/internal/management/scm', async () => ({
        connections: (await mayHold(req).catch(() => false)) ? connections : [],
      }));
    } catch {
      /* The proxy reaches the worker next and answers its own error. */
    }
  }
  // Ticket triage and Metrics run in the member's worker, which cannot read this registry. Before a
  // request that may need a tracker is proxied, the worker is handed the organization's chosen tracker
  // rows (prepareHandoff: each provider's default, plus the row ?connection= names) over the private
  // worker transport, as activateSource hands it a source, and every connection triage may name, by id
  // and name only (trackerChoices). Only a member who may review is handed rows (mayUseScm): for anybody
  // else's reads the names say that a tracker is connected. The request body is left unread for the proxy.
  // When the registry cannot be read, or the member may not make the request any more, empty lists are
  // handed over, so the worker keeps no row that may have been removed.
  app.use(async (req, _res, next) => {
    if (AVIT_REQUEST.test(req.path)) await handScm(req);
    if (!TRACKER_REQUEST.test(req.path)) return next();
    let connections = [],
      choices = [];
    try {
      const connectionId =
        typeof req.query?.connection === 'string' ? req.query.connection : undefined;
      const rows = (await management.storeFor(req)).state.connections;
      if (mayUseScm(req)) connections = await prepareHandoff(rows, { connectionId });
      choices = trackerChoices(rows);
    } catch {
      connections = [];
      choices = [];
    }
    try {
      await workerCall(workers, userForRequest(req), '/internal/management/trackers', async () => {
        try {
          await confirmChange(req);
          return { connections: (await mayHold(req)) ? connections : [], choices };
        } catch {
          return { connections: [], choices: [] };
        }
      });
    } catch {
      /* The proxy reaches the worker next and answers its own error. */
    }
    next();
  });
  return Object.assign(management, { handScm });
}

module.exports = { registerGatewayManagement, workerCall, TRACKER_REQUEST, AVIT_REQUEST };
