'use strict';

/**
 * The connections that the web gateway handed to this profile worker (routes/worker.cjs). In memory only:
 * never written to disk, logged or returned. Each hand-off replaces the one before, and an empty list clears
 * it.
 *
 *   takeScm(rows)                 source-control rows for the CLI runs, already resolved: a minted token, never
 *                                 a password or private key. Answers how many were kept
 *   takeTrackers(rows, choices)   the tracker rows of ticket triage and Metrics, and the connections that
 *                                 triage may name, without a token. Answers how many rows were kept
 *   scm()                         the source-control rows that a run started now may use (scm-handoff.cjs
 *                                 heldRows: no expired token, nothing older than HELD_MS)
 *   trackers(), choices()         the tracker rows and choices of the last hand-off
 */
const { acceptHandoff, heldRows } = require('./scm-handoff.cjs');
const { handoffRows, acceptChoices } = require('./ticket-ingestion.cjs');

function createGatewayRows() {
  let scm = { rows: [], at: 0 },
    trackers = [],
    choices = [];
  return {
    takeScm(rows) {
      scm = { rows: acceptHandoff({ connections: rows }), at: Date.now() };
      return scm.rows.length;
    },
    takeTrackers(rows, named) {
      trackers = handoffRows(rows);
      choices = acceptChoices(named);
      return trackers.length;
    },
    scm: () => heldRows(scm),
    trackers: () => trackers,
    choices: () => choices,
  };
}

module.exports = { createGatewayRows };
