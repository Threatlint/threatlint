'use strict';

/**
 * The organization's model in the web app and the confirmed roles, of a project with migration 0011, in
 * memory: a part of helpers/supabase-orgs-fake.cjs, whose people, organizations and events it uses. No
 * test reaches a real project.
 *
 * It copies deploy/supabase/migrations/0011_threatlint_web_model.sql, with who confirmed the members of
 * 0013_threatlint_web_changes.sql: each function below names the SQL function it follows and keeps the
 * order of its checks, its codes, texts, events and answer keys. Change them together;
 * helpers/organizations-conformance.cjs runs both.
 *
 * What a trigger does there is a call of confirmNew or confirmChanged here, by the functions that give a
 * role. A context has `session`: 'authenticated', 'threatlint_gateway' or 'service_role'. The helpers of
 * the fake give a role as the project's owner would, so theirs is confirmed.
 *
 * project.webModelPermissions = null makes it a project without 0011 and 0012: the functions are PGRST202,
 * every role opens what it did before, and every administrator changes the configuration.
 */
const crypto = require('node:crypto');

/** Times are whole microseconds, as in supabase-orgs-fake.cjs. */
const MINUTE = 60_000_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
/** The desktop functions of 0011: their named arguments and types; '?' marks one with a default. */
const WEB_MODEL_FUNCTIONS = Object.freeze({
  threatlint_web_model: { p_org: 'text' },
  threatlint_set_web_model: { p_org: 'text', p_choice: 'bigint' },
  threatlint_unconfirmed_members: { p_org: 'text' },
  threatlint_confirm_member: { p_org: 'text', p_github_id: 'bigint', p_role: 'text?' },
});
/** The gateway's that are no twin of one for the desktop. */
const WEB_MODEL_GATEWAY_FUNCTIONS = Object.freeze({
  threatlint_gw_end_web_model: { p_actor: 'bigint', p_org: 'text' },
  threatlint_gw_web_model_ticket: { p_actor: 'bigint', p_org: 'text' },
});
/** That of the Edge Function threatlint-credentials-web, for service_role alone. */
const WEB_MODEL_SERVICE_FUNCTIONS = Object.freeze({
  threatlint_svc_open_web_model: { p_ticket: 'text', p_purpose: 'text' },
});

/** role_rank */
const rankOf = role => ({ administrator: 2, analyst: 1 })[role] ?? 0;

/** The operations of 0011 on a fake project; tools are the helpers of the other migrations' SQL. */
function organizationWebModel(project, tools) {
  const { deny, refuse, memberRole, requireAdministrator, logEvent, personRef, timestamp } = tools;
  const { micros, current, currentOf, isAdministrator, isAutomatic, linkOf } = tools;
  const { requireLastingAdministrator, requireConfigurator, requireNotSuspended } = tools;
  const { newestModel, useIntegration, clock } = tools;
  /** web_model_tickets, by person and choice. */
  const tickets = new Map();
  /** confirmed_roles: { grant (the row of a membership, an invitation or a link), role, by, at } */
  const confirmedRoles = [];
  Object.assign(project, { webModelPermissions: [], webModelTickets: tickets, confirmedRoles });

  // ── Confirmed roles ──

  /** confirmed_role */
  const confirmedRole = grant =>
    confirmedRoles.findLast(each => each.grant === grant)?.role ?? null;
  const record = (grant, role, by = null, at = clock()) =>
    confirmedRoles.push({ grant, role, by, at });
  const covers = (grant, role) => rankOf(role) <= rankOf(confirmedRole(grant));
  const hasRow = grant => covers(grant, grant.role);
  /** has_confirmed_role */
  function hasConfirmedRole(orgId, githubId) {
    const row = current(orgId, githubId);
    return row !== null && row.accepted_at !== null && hasRow(row);
  }
  /** require_confirmed_role */
  function requireConfirmedRole(actor, orgId) {
    if (project.webModelPermissions !== null && !hasConfirmedRole(orgId, actor))
      deny(
        'forbidden',
        'your access has to be confirmed first: ask an administrator of this organization to confirm you in the Threatlint desktop app',
      );
  }
  /** confirming_person */
  const confirmingPerson = ({ session, actor }, orgId) =>
    session === 'authenticated' && isAdministrator(orgId, actor) && hasConfirmedRole(orgId, actor)
      ? actor
      : null;

  /** confirm_new_role, of a link; ticket is the last one that its maker had to connect on the web */
  function confirmNewLink({ session, now }, link, ticket) {
    const { org_id: orgId, linked_by: by } = link;
    const isFromWeb = Boolean(ticket) && ticket.issued_at > now - 5 * MINUTE;
    if (session !== 'service_role' || isFromWeb) return;
    if (isAdministrator(orgId, by) && hasConfirmedRole(orgId, by))
      record(link, link.default_role, by, now);
  }
  /** Whether somebody set a role for the person in an automatic membership of the organization. */
  const hadRoleSet = ({ org_id: orgId, github_id: githubId }) =>
    project.events.some(event => {
      const row = event.kind === 'role_set' && project.memberships.get(event.membership_id);
      return row && row.org_id === orgId && row.github_id === githubId && isAutomatic(row);
    });
  /** confirm_new_role, of an invitation or a membership */
  function confirmNew(context, row) {
    const { session, now } = context;
    const { via, org_id: orgId, role } = row;
    if (via === 'creator') record(row, role);
    else if (isAutomatic(row)) {
      if (session === 'service_role' && covers(linkOf(orgId), role) && !hadRoleSet(row))
        record(row, role, null, row.added_at);
    } else if (via === 'github_login') {
      if (session === 'authenticated' && covers(project.invitations.get(row.invitation_id), role))
        record(row, role, null, row.added_at);
    } else {
      const by = confirmingPerson(context, orgId);
      if (by !== null) record(row, role, by, now);
    }
  }
  /** confirm_changed_role: role is the new one of the grant, which had `before` */
  function confirmChanged(context, grant, role, before) {
    const confirmed = confirmedRole(grant);
    if (confirmed === null) return;
    if (rankOf(role) > rankOf(before)) {
      const by = grant === linkOf(grant.org_id) ? confirmingPerson(context, grant.org_id) : null;
      if (by !== null) record(grant, role, by, context.now);
    } else if (rankOf(role) < rankOf(confirmed)) record(grant, role);
  }

  /** last_confirmation: before is the place of a row */
  const lastConfirmation = (grant, before = Infinity) =>
    confirmedRoles
      .filter((each, n) => each.grant === grant && n < before)
      .findLast((each, n, rows) => n === 0 || rankOf(each.role) >= rankOf(rows[n - 1].role));

  /** The confirmed of op_unconfirmed_members */
  function confirmations(orgId) {
    /** Whose word the last confirmation is; of who was confirmed by joining, that for what they came with. */
    const latest = row => {
      const own = lastConfirmation(row);
      if (own.by !== null || own.at !== row.added_at) return own;
      const grant = isAutomatic(row) ? linkOf(orgId) : project.invitations.get(row.invitation_id);
      return lastConfirmation(grant, confirmedRoles.indexOf(own));
    };
    const isAbout = (event, grant) =>
      grant === linkOf(orgId)
        ? ['github_linked', 'github_role_set'].includes(event.kind)
        : [event.membership_id, event.invitation_id].includes(grant.id);
    const appOf = ({ grant, at }) =>
      project.events.find(
        event => event.org_id === orgId && micros(event) === at && isAbout(event, grant),
      )?.app ?? null;
    return currentOf(orgId)
      .filter(row => row.accepted_at !== null && hasRow(row) && confirmedRole(row) !== null)
      .map(row => ({ row, said: latest(row) }))
      .filter(({ said }) => said && said.by !== null)
      .sort((a, b) => b.said.at - a.said.at || Number(a.row.github_id) - Number(b.row.github_id))
      .map(({ row, said }) => ({
        ...{ person: personRef(row.github_id), by: personRef(said.by), at: timestamp(said.at) },
        app: appOf(said),
      }));
  }

  /** op_unconfirmed_members */
  function unconfirmedMembers({ actor }, { p_org: orgId }) {
    const role = memberRole(actor, orgId);
    const since = row =>
      project.events
        .filter(
          event =>
            event.kind === 'role_set' &&
            event.membership_id === row.id &&
            rankOf(event.role) > rankOf(event.reason),
        )
        .reduce((at, event) => Math.max(at, micros(event)), row.added_at);
    return {
      people: currentOf(orgId)
        .filter(row => role === 'administrator' || row.github_id === actor)
        .filter(row => row.accepted_at !== null && !hasRow(row))
        .sort((a, b) => since(a) - since(b) || Number(a.github_id) - Number(b.github_id))
        .map(row => ({
          person: personRef(row.github_id),
          role: row.role,
          since: timestamp(since(row)),
        })),
      ...(project.webChanges && role === 'administrator'
        ? { confirmed: confirmations(orgId) }
        : {}),
    };
  }

  /** op_confirm_member */
  function confirmMember(context, { p_org: orgId, p_github_id: githubId, p_role: role = null }) {
    const { actor } = context;
    requireLastingAdministrator(actor, orgId);
    requireConfirmedRole(actor, orgId);
    const row = current(orgId, githubId);
    if (!row || row.accepted_at === null)
      refuse('not_found', 'this organization has no such member');
    if (role !== null && role !== row.role)
      refuse('conflict', 'the role of this member was changed after you read it');
    if (!hasRow(row)) {
      record(row, row.role, actor, context.now);
      logEvent(context, orgId, 'member_confirmed', {
        subject_github_id: Number(githubId),
        membership_id: row.id,
        role: row.role,
      });
      project.recordChange(orgId, 'members');
    }
    return unconfirmedMembers(context, { p_org: orgId });
  }

  // ── The model in the web app ──

  /** web_model_permission */
  function permissionOf(orgId) {
    const newest = newestModel(orgId);
    if (!newest?.integration_id) return null;
    return project.webModelPermissions.findLast(row => row.model_id === newest.id) ?? null;
  }
  /** op_web_model */
  function readWebModel({ actor }, { p_org: orgId }) {
    memberRole(actor, orgId);
    const row = permissionOf(orgId);
    return {
      allowed: row?.allowed ?? false,
      setBy: row && personRef(row.set_by),
      setAt: row && timestamp(row.set_at),
    };
  }
  function addPermission(context, orgId, allowed) {
    const { id, integration_id: integration } = newestModel(orgId);
    project.webModelPermissions.push({
      ...{ model_id: id, allowed, set_by: context.actor, set_at: context.now },
    });
    logEvent(context, orgId, allowed ? 'web_model_allowed' : 'web_model_ended', {
      integration_id: integration,
    });
    project.recordChange(orgId, 'settings');
  }
  /** op_allow_web_model */
  function allow(context, orgId, choice) {
    const { actor, now } = context;
    requireConfigurator(context, orgId);
    requireConfirmedRole(actor, orgId);
    const { config_changes_per_org_per_day: daily } = project.settings;
    const today = project.events.filter(
      event =>
        event.org_id === orgId && event.kind === 'web_model_allowed' && micros(event) > now - DAY,
    );
    if (today.length >= daily)
      refuse(
        'limit',
        `this organization allowed its model in the web app ${daily} times in the last day; try again tomorrow`,
      );
    const newest = newestModel(orgId);
    if (!newest?.integration_id || String(newest.id) !== choice)
      refuse('conflict', 'the organization model was changed after you opened it');
    if (!permissionOf(orgId)?.allowed) addPermission(context, orgId, true);
    return readWebModel(context, { p_org: orgId });
  }
  /** op_end_web_model */
  function end(context, { p_org: orgId }) {
    requireAdministrator(context.actor, orgId);
    if (permissionOf(orgId)?.allowed) addPermission(context, orgId, false);
    return readWebModel(context, { p_org: orgId });
  }

  /** require_web_model */
  function requireWebModel(orgId, choice = null) {
    const row = permissionOf(orgId);
    if (!row?.allowed || (choice !== null && row.model_id !== choice))
      deny('forbidden', 'this organization does not allow its model in the web app');
    return row.model_id;
  }
  /** op_web_model_ticket */
  function ticketFor({ actor, now }, { p_org: orgId }) {
    if (memberRole(actor, orgId) === 'viewer')
      deny('forbidden', 'a viewer cannot use a connection');
    requireNotSuspended(orgId);
    requireConfirmedRole(actor, orgId);
    const choice = requireWebModel(orgId);
    const ticket = crypto.randomBytes(32).toString('hex');
    tickets.set(`${actor} ${choice}`, {
      ...{ github_id: actor, model_id: choice, ticket, issued_at: now, used_at: null },
    });
    return { ticket };
  }
  /** op_open_web_model */
  function open(caller, { p_ticket: ticket, p_purpose: purpose }) {
    const { now } = caller;
    if (!['review', 'chat'].includes(purpose))
      refuse('invalid', 'the model is used for a review or a chat');
    const row = [...tickets.values()].find(
      each => each.ticket === ticket && each.used_at === null && each.issued_at > now - MINUTE,
    );
    if (!row) deny('forbidden', 'this ticket is not valid; ask for a new one');
    const { github_id: actor, model_id: choice } = row;
    const { org_id: orgId, integration_id: integration } = project.organizationModels.find(
      each => each.id === choice,
    );
    memberRole(actor, orgId, { lock: true });
    requireWebModel(orgId, choice);
    const context = { ...caller, actor };
    const used = useIntegration(
      context,
      { p_org: orgId, p_integration: integration, p_purpose: purpose },
      { toComputer: false },
    );
    row.used_at = now;
    const lately = project.events.some(
      event =>
        event.integration_id === integration &&
        event.actor === Number(actor) &&
        event.kind === 'web_model_used' &&
        micros(event) > now - HOUR,
    );
    if (!lately)
      logEvent(context, orgId, 'web_model_used', { integration_id: integration, reason: purpose });
    return { ...used, organization: orgId };
  }

  return {
    ...{ confirmNew, confirmNewLink, confirmChanged, record, requireConfirmedRole },
    ...{ hasConfirmedRole, confirmedRole, allowWebModel: allow },
    isHigher: (role, before) => rankOf(role) > rankOf(before),
    operations: {
      threatlint_web_model: readWebModel,
      threatlint_set_web_model: (context, { p_org: orgId, p_choice: choice }) =>
        choice === null ? end(context, { p_org: orgId }) : allow(context, orgId, choice),
      threatlint_unconfirmed_members: unconfirmedMembers,
      threatlint_confirm_member: confirmMember,
      threatlint_gw_end_web_model: end,
      threatlint_gw_web_model_ticket: ticketFor,
      threatlint_svc_open_web_model: open,
    },
  };
}

module.exports = {
  organizationWebModel,
  WEB_MODEL_FUNCTIONS,
  WEB_MODEL_GATEWAY_FUNCTIONS,
  WEB_MODEL_SERVICE_FUNCTIONS,
};
