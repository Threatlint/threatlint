'use strict';

/**
 * What an administrator changes in the web app, of a project with migration 0013, in memory: a part of
 * helpers/supabase-orgs-fake.cjs, whose operations it calls for the person that an Edge Function names. No
 * test reaches a real project.
 *
 * It copies deploy/supabase/migrations/0013_threatlint_web_changes.sql: each function below names the SQL
 * function it follows and keeps the order of its checks, its codes, texts, events and answer keys.
 * Change the two together; helpers/organizations-conformance.cjs runs both. The lists that 0013 replaces
 * are with those of 0005 and 0011 (supabase-orgs-data-fake.cjs, supabase-orgs-web-model-fake.cjs), and the
 * app of an event is logEvent()'s in supabase-orgs-fake.cjs.
 *
 * project.webChanges = false makes it a project without 0013: the functions are PGRST202, and nothing says
 * which app a change came from.
 */
const PERSON = Object.freeze({ p_actor: 'bigint', p_org: 'text' });
/** Those of the Edge Functions of the web app, for service_role alone: their arguments and types. */
const WEB_CHANGE_FUNCTIONS = Object.freeze({
  threatlint_svc_organization_state: PERSON,
  threatlint_svc_use_integration: { ...PERSON, p_integration: 'uuid', p_purpose: 'text' },
  threatlint_svc_save_integration: {
    ...PERSON,
    p_integration: 'uuid',
    p_revision: 'integer',
    p_connection: 'jsonb',
    p_secrets: 'jsonb',
  },
  threatlint_svc_remove_integration: { ...PERSON, p_integration: 'uuid' },
  threatlint_svc_set_default_integration: { ...PERSON, p_integration: 'uuid' },
  threatlint_svc_set_organization_model: { ...PERSON, p_integration: 'uuid', p_from: 'bigint' },
  threatlint_svc_allow_web_model: { ...PERSON, p_choice: 'bigint' },
  threatlint_svc_confirm_member: { ...PERSON, p_github_id: 'bigint', p_role: 'text' },
  threatlint_svc_add_member: {
    ...PERSON,
    p_github_id: 'bigint',
    p_login: 'text',
    p_name: 'text',
    p_role: 'text',
  },
  threatlint_svc_invite: { ...PERSON, p_login: 'text', p_role: 'text' },
  threatlint_svc_set_role: { ...PERSON, p_github_id: 'bigint', p_role: 'text' },
  threatlint_svc_set_github_role: { ...PERSON, p_role: 'text' },
  threatlint_svc_web_github_connect: {
    ...PERSON,
    p_app: 'bigint',
    p_installation: 'bigint',
    p_github_org: 'bigint',
    p_login: 'text',
    p_role: 'text',
  },
});

/** The service's operations of 0013; tools are the operations and helpers of the other migrations. */
function organizationWebChanges(project, tools) {
  const { refuse, checkActor, requireAdministrator, current, confirmation, github, data } = tools;
  const { operations } = tools;
  project.webChanges = true;

  /** svc_person: what is recorded from here on came from the web app */
  function person(context, actor) {
    checkActor(actor);
    return { ...context, actor, app: 'web' };
  }
  /** require_confirmed_configurator, of somebody who signed in themselves */
  function requireConfigurator(actor, orgId) {
    requireAdministrator(actor, orgId);
    confirmation.requireConfirmedRole(actor, orgId);
  }
  /** svc_administrator */
  function administrator(context, { p_actor: actor, p_org: orgId }) {
    const asked = person(context, actor);
    requireConfigurator(actor, orgId);
    return asked;
  }
  /** svc_confirm_grant */
  function confirmGrant({ actor, now }, orgId, role, grant) {
    if (!confirmation.hasConfirmedRole(orgId, actor)) return;
    requireConfigurator(actor, orgId);
    if (confirmation.confirmedRole(grant) !== role) confirmation.record(grant, role, actor, now);
  }

  /** What a confirmed administrator alone may do, by the operation that the desktop calls too. */
  const forAdministrator =
    operation =>
    (context, { p_actor, ...args }) =>
      operation(administrator(context, { p_actor, ...args }), args);

  /** threatlint_svc_confirm_member */
  function confirmMember(context, { p_actor, ...args }) {
    const asked = administrator(context, { p_actor, ...args });
    if (args.p_role === null) refuse('invalid', 'say which role is confirmed');
    return operations.threatlint_confirm_member(asked, args);
  }
  /** threatlint_svc_add_member */
  function addMember(context, { p_actor, ...args }) {
    const { p_org: orgId, p_github_id: githubId, p_role: role } = args;
    const asked = person(context, p_actor);
    const added = operations.threatlint_add_member(asked, args);
    confirmGrant(asked, orgId, role, current(orgId, githubId));
    return added;
  }
  /** threatlint_svc_invite */
  function invite(context, { p_actor, ...args }) {
    const asked = person(context, p_actor);
    const invited = operations.threatlint_invite(asked, args);
    confirmGrant(asked, args.p_org, args.p_role, project.invitations.get(invited.id));
    return invited;
  }
  /** threatlint_svc_set_role */
  function setRole(context, { p_actor, ...args }) {
    operations.threatlint_set_role(person(context, p_actor), args);
    return null;
  }
  /** threatlint_svc_set_github_role */
  function setGithubRole(context, { p_actor, ...args }) {
    const { p_org: orgId, p_role: role } = args;
    const asked = person(context, p_actor);
    const link = github.requireLink(p_actor, orgId);
    const [before, wasConfirmed] = [link.default_role, confirmation.confirmedRole(link) !== null];
    const answer = operations.threatlint_set_github_role(asked, args);
    if (confirmation.isHigher(role, before) && wasConfirmed) confirmGrant(asked, orgId, role, link);
    return answer;
  }
  /** threatlint_svc_web_github_connect */
  function connect(context, args) {
    const { p_actor: actor, p_org: orgId, p_role: role } = args;
    const asked = person(context, actor);
    const answer = operations.threatlint_svc_github_connect(asked, args);
    confirmGrant(asked, orgId, role, github.linkOf(orgId));
    return answer;
  }

  return {
    threatlint_svc_organization_state: forAdministrator(operations.threatlint_organization_state),
    threatlint_svc_use_integration: forAdministrator((context, args) =>
      data.useIntegration(context, args, { toComputer: false }),
    ),
    ...Object.fromEntries(
      ['save_integration', 'remove_integration', 'set_default_integration']
        .concat('set_organization_model')
        .map(name => [
          `threatlint_svc_${name}`,
          forAdministrator(operations[`threatlint_${name}`]),
        ]),
    ),
    threatlint_svc_allow_web_model: forAdministrator((context, args) =>
      confirmation.allowWebModel(context, args.p_org, args.p_choice),
    ),
    threatlint_svc_confirm_member: confirmMember,
    threatlint_svc_add_member: addMember,
    threatlint_svc_invite: invite,
    threatlint_svc_set_role: setRole,
    threatlint_svc_set_github_role: setGithubRole,
    threatlint_svc_web_github_connect: connect,
  };
}

module.exports = { organizationWebChanges, WEB_CHANGE_FUNCTIONS };
