'use strict';

/** What more than one part says of the open organization: its refusals, and why reports wait. */
const { HttpError } = require('../http.cjs');

/** The project's codes that say the person has no access to the organization (any more, or not yet). */
const NOT_A_MEMBER = new Set(['not_member', 'not_accepted']);

/**
 * What was asked for was for an organization that is not the one open now, if one is open at all. outcome is
 * a sentence about what was not done.
 */
const organizationChanged = (outcome = '') =>
  Object.assign(
    new HttpError(
      `The open organization has changed. ${outcome && `${outcome} `}Load the page again.`,
      409,
    ),
    { code: 'organization_changed' },
  );

/**
 * Why reports wait when more than the next pass is needed. A refused report is not among them: a list names
 * it, with its own reason, as unpublished.
 */
const REASONS = Object.freeze({
  viewer: () => 'you are a viewer there now',
  suspended: name => `${name} is suspended`,
  paused: name => `GitHub could not confirm that you are still a member of ${name}`,
  full: name => `the library of ${name} is full, or the limit of a day is reached`,
});

/** The notice in organization name while reports of the person wait ({ count, reason }), or ''. */
function waitingNotice(name, waiting, where = '') {
  if (!waiting?.count || !Object.hasOwn(REASONS, waiting.reason)) return '';
  const { count, reason } = waiting;
  const some = count === 1 ? '1 report waits' : `${count} reports wait`;
  return `${some}${where} to be delivered to ${name}: ${REASONS[reason](name)}.`;
}

module.exports = { NOT_A_MEMBER, organizationChanged, waitingNotice };
