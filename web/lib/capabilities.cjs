'use strict';

/**
 * What the app that this Workbench runs in can do. server.js asks once for each Workbench and passes each
 * service the one answer that it needs, so no service asks which app it is in.
 *
 *   hostCapabilities(env) -> { handOff, capabilities }   frozen
 *     handOff        a web gateway hands the connections over and calls /internal: this is one of its
 *                    profile workers. For server.js alone
 *     capabilities   what a person can do here:
 *       terminal     install the command line tools and sign in to them
 *
 * The desktop app, `npm start` and the stdio MCP server run on the person's own computer. Only the value '1'
 * of THREATLINT_PROFILE_WORKER makes a worker (profile-workers.cjs sets it).
 *
 * A service that is not told a capability takes it for false. A capability chooses an offer, a text or an
 * adapter and protects nothing: the guards of the process read the variable themselves
 * (docs/development.md, rule R4).
 */
const OWN_COMPUTER = Object.freeze({
  handOff: false,
  capabilities: Object.freeze({ terminal: true }),
});
const PROFILE_WORKER = Object.freeze({
  handOff: true,
  capabilities: Object.freeze({ terminal: false }),
});

function hostCapabilities(env = process.env) {
  return env.THREATLINT_PROFILE_WORKER === '1' ? PROFILE_WORKER : OWN_COMPUTER;
}

module.exports = { hostCapabilities };
