'use strict';

/**
 * A person of the web app in their organization at the team library's Supabase project, for the parts of the
 * gateway that ask that project for them (organization-models.cjs, organization-connections.cjs).
 *
 *   createOrganizationPlaces({ link, membership }) -> {
 *     placeOf(user, { fresh })   what the project says of the person there now: { number, id, name, role,
 *                 suspended }. The refusal of somebody who may not be there
 *     rpc(place, name, args, { token, signal, isHeld })   asks the project for that person, by the desktop's
 *                 name of the function without its prefix. The link decides which there are, and which need
 *                 token. signal ends the waiting for its turn; isHeld says that the caller holds a place that
 *                 all people share, so that no other call of the person holds it up
 *     invoke(place, service, json, { token })   asks one of the project's services in the same way
 *     toldOf(error, name)        the error that a person may read, for a failure of any kind. Too many
 *                 calls of their own are a 429, as nothing is wrong with the project }
 *   link is createProjectLink()'s, membership createMembership()'s. user is that of a verified session.
 */
const { HttpError } = require('../http.cjs');
const { SupabaseError } = require('../shared-library/client.cjs');
const { organizationFailure } = require('../shared-library/organizations.cjs');
const { pausedAccess } = require('./membership.cjs');

/** What the link refuses somebody for because of their own calls alone (project-link.cjs). */
const OWN_DOING = new Set(['busy', 'dropped']);
const tooMany = () =>
  Object.assign(
    new HttpError(
      'You have too many requests on their way. Wait until they are answered, then try again.',
      429,
    ),
    { code: 'too_many_requests' },
  );

function createOrganizationPlaces({ link, membership }) {
  async function placeOf(user, options) {
    const { organizationId: id, name: called } = user.company;
    const answer = await membership.ask(user.id, id, options);
    if (answer.access === 'paused') throw pausedAccess(called);
    if (answer.access !== 'member') {
      const code = answer.access === 'not_accepted' ? 'not_accepted' : 'not_member';
      throw organizationFailure(new SupabaseError('forbidden', code, ''), { name: called });
    }
    const { role, suspended, name } = answer;
    return { number: membership.numberOf(user.id), id, name, role, suspended };
  }

  return {
    placeOf,
    rpc: ({ number, id }, called, args = {}, options = {}) =>
      link.forPerson(number).rpc(`threatlint_${called}`, { p_org: id, ...args }, options),
    invoke: ({ number }, service, json, options) =>
      link.forPerson(number).invoke(service, json, options),
    toldOf: (error, name) =>
      error?.kind === 'unavailable' && OWN_DOING.has(error.code)
        ? tooMany()
        : organizationFailure(error, { name }),
  };
}

module.exports = { createOrganizationPlaces };
