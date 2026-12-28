'use strict';

/**
 * The requests for a confirmation of a project with migration 0013, in memory: a part of
 * helpers/supabase-orgs-fake.cjs, whose people, organizations and connections it uses. No test reaches a
 * real project.
 *
 * It copies deploy/supabase/migrations/0013_threatlint_confirmations.sql: each function below names the
 * SQL function it follows and keeps the order of its checks, its codes, texts and answer keys. Change
 * the two together; helpers/organizations-conformance.cjs runs both.
 *
 *   threatlint_request_confirmation, _confirmation_state, _decline_confirmation   also as threatlint_gw_*
 *   threatlint_confirmation, _confirm, _confirmation_secrets                      a signed-in person only
 *
 * What an app sends is texts only ({ revision: '3', enabled: 'true', 'field.baseUrl': 'https://…' }).
 * asks.savedSecret and asks.newSecret of threatlint_confirmation are each
 *
 *   { typed: [name], required: [tick], offered: [tick], needsSecret, choosesModel }
 *     typed          what has to be entered whole: choices.typed is { <name>: <text> } with exactly these
 *     required       ticks without which it is refused
 *     offered        ticks that may be given as well. allowWeb only together with useForOrganization, or
 *                    for the connection that is the model already
 *     needsSecret    the saved secret ends with this save, so a new one has to be entered
 *     choosesModel   choices.model may say which model, as the app sent none
 *
 * A tick is replaceSecret, makeDefault, useForOrganization or allowWeb. A new secret for a connection that
 * keeps its own otherwise has replaceSecret in newSecret.required.
 *
 * project.confirmationRequests and .confirmationAnswers are the rows (Maps by the request's id).
 * project.confirmationRequests = null makes it a project without 0013: the functions are PGRST202.
 * project.ageConfirmations(ms) makes every request ms older, as if that time had passed.
 */
const crypto = require('node:crypto');
const {
  addressFields,
  boundFields,
  databaseKind,
  providerOf,
} = require('../../lib/organization-data/integration-providers.cjs');

/** confirmation_lasts, in microseconds, as in supabase-orgs-fake.cjs. */
const LASTS = 15 * 60_000_000;
const DAY = 24 * 60 * 60_000_000;
const MOST_WAITING = 20;
/** The desktop functions of 0013: their named arguments and types; '?' marks one with a default. */
const CONFIRMATION_FUNCTIONS = Object.freeze({
  threatlint_request_confirmation: { p_org: 'text', p_kind: 'text', p_values: 'jsonb' },
  threatlint_confirmation_state: { p_org: 'text', p_request: 'uuid' },
  threatlint_decline_confirmation: { p_org: 'text', p_request: 'uuid' },
  threatlint_confirmation: { p_request: 'uuid' },
  threatlint_confirm: { p_request: 'uuid', p_choices: 'jsonb?', p_secrets: 'jsonb?' },
  threatlint_confirmation_secrets: { p_request: 'uuid' },
});
/** Those of them that the web gateway has too. */
const CONFIRMATION_TWINS = Object.freeze([
  ...['request_confirmation', 'confirmation_state', 'decline_confirmation'],
]);

/** confirmation_kind */
const KINDS = Object.freeze({
  save_connection: {
    values: {
      ...{ integration: 'uuid', revision: 'integer', provider: 'text', name: 'text' },
      ...{ enabled: 'boolean', isDefault: 'boolean' },
    },
    hasFields: true,
    keeps: ['choice'],
    choices: [
      ...['typed', 'model', 'replaceSecret', 'makeDefault', 'useForOrganization', 'allowWeb'],
    ],
  },
  remove_connection: { values: { integration: 'uuid' }, keeps: ['revision'], choices: [] },
  default_connection: {
    ...{ values: { integration: 'uuid' }, keeps: ['revision'], choices: ['makeDefault'] },
  },
  choose_model: {
    ...{ values: { integration: 'uuid' }, optional: ['integration'] },
    ...{ keeps: ['choice', 'revision'], choices: ['useForOrganization', 'allowWeb'] },
  },
  allow_web_model: { values: {}, keeps: ['choice', 'revision'], choices: ['allowWeb'] },
  confirm_member: { values: { member: 'bigint', role: 'text' }, keeps: [], choices: ['typed'] },
});
/** confirmation_value_fits, but for a text */
const FORMS = Object.freeze({
  uuid: /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/,
  integer: /^(0|[1-9][0-9]{0,8})$/,
  bigint: /^[1-9][0-9]{0,17}$/,
  boolean: /^(true|false)$/,
  model: /^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,199}$/,
});
/** Letters, digits and signs of ASCII, as an address has them (confirmation_field_fits). */
const ASCII = /^[\x21-\x7e]*$/;
const ADDRESS = /^https?:\/\/([a-z0-9._-]+|\[[0-9a-f:.]+\])(:[0-9]+)?([/?#]|$)/i;

const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const differ = (names, before, after) => names.some(name => before[name] !== after[name]);
const sameText = (one, other) =>
  Object.keys(one).length === Object.keys(other).length &&
  Object.keys(one).every(name => Object.hasOwn(other, name) && one[name] === other[name]);
/** confirmation_seen */
const UNSEEN =
  /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\u{e0000}-\u{e0fff}]/gu;
const seen = text =>
  text.normalize('NFKC').replace(UNSEEN, '').replaceAll('\u3002', '.').toLowerCase();
/** The most other organizations in an answer, of those that there are and of the deleted ones. */
const MOST_OTHERS = 20;

/** The operations of 0013 on a fake project; tools are the helpers of the other migrations' SQL. */
function organizationConfirmations(project, tools) {
  const { refuse, memberRole, requireAdministrator, requireLastingAdministrator } = tools;
  const { requireConfirmedRole, signedInRef, timestamp, current, currentOf, operations } = tools;
  const { newestModel, useIntegration, grantedBy, cleanText } = tools;
  const answers = new Map();
  const memberships = () => project.memberships.values();
  Object.assign(project, { confirmationRequests: new Map(), confirmationAnswers: answers });

  /** confirmation_state_of */
  function stateOf(row, now) {
    const answer = answers.get(row.id);
    if (answer) return answer.confirmed ? 'confirmed' : 'declined';
    return row.asked_at + LASTS <= now ? 'expired' : 'waiting';
  }
  /** confirmation_entry */
  const entryOf = (row, now) => ({
    ...{ id: row.id, kind: row.kind, state: stateOf(row, now) },
    until: timestamp(row.asked_at + LASTS),
  });
  /** require_confirmation */
  function requireRequest(actor, id, orgId = null) {
    const row = project.confirmationRequests.get(id);
    if (!row || row.asked_by !== actor || (orgId !== null && row.org_id !== orgId))
      refuse('not_found', 'this request for a confirmation is not there');
    return row;
  }

  // ── Asking ──

  const isText = (value, most = 200) =>
    !/[\u2028\u2029]/.test(value) && cleanText(value, most) === value;
  /** confirmation_field_fits */
  function fieldFits({ name, type, options }, value) {
    if (options) return value !== '' && options.some(option => option.value === value);
    if (name === 'model') return FORMS.model.test(value);
    if (type === 'url') return value.length <= 1000 && ASCII.test(value) && ADDRESS.test(value);
    return isText(value, name === 'triageQuery' ? 1000 : 300);
  }

  /** The checks of op_request_confirmation on the values that were sent, in its order. */
  function checkValues(orgId, kind, values) {
    if (!isObject(values) || Object.values(values).some(value => typeof value !== 'string'))
      refuse('invalid', 'the values of this request are texts');
    const { hasFields = false, optional = [] } = kind;
    const provider = hasFields ? providerOf(values.provider) : null;
    if (hasFields && !provider) refuse('invalid', 'this provider is not known');
    const isField = name =>
      hasFields && provider.fields.some(field => `field.${field.name}` === name);
    if (Object.keys(values).some(name => !Object.hasOwn(kind.values, name) && !isField(name)))
      refuse(
        'invalid',
        'this request has no value of that name; a secret is entered on the confirmation page only',
      );
    const fits = ([name, form]) =>
      Object.hasOwn(values, name)
        ? (FORMS[form]?.test(values[name]) ?? isText(values[name]))
        : optional.includes(name);
    const saved = savedFieldsOf(orgId, values);
    const fields = (provider?.fields ?? []).filter(
      ({ name }) =>
        Object.hasOwn(values, `field.${name}`) && values[`field.${name}`] !== saved[name],
    );
    if (
      !Object.entries(kind.values).every(fits) ||
      !fields.every(field => fieldFits(field, values[`field.${field.name}`]))
    )
      refuse('invalid', 'a value of this request is missing or not in its form');
  }

  /** Whether a value that was sent for the page to show says the host of an address that is typed. */
  function saysAddress(orgId, values, typed) {
    const saved = savedFieldsOf(orgId, values);
    const isLeftOut = ([name, value]) =>
      name.startsWith('field.') &&
      (typed.includes(name.slice('field.'.length)) || value === saved[name.slice('field.'.length)]);
    const hosts = typed
      .map(name => /^https?:\/\/(\[[^\]]*\]|[^/?#:]+)/i.exec(values[`field.${name}`])?.[1])
      .filter(host => host && /[.:]/.test(host))
      .map(host => host.toLowerCase().replace(/^api\.(.+\.ghe\.com)$/, '$1'));
    return Object.entries(values).some(
      entry => !isLeftOut(entry) && hosts.some(host => seen(entry[1]).includes(host)),
    );
  }

  const liveConnection = (orgId, id) => {
    const row = project.integrations.get(id);
    return row?.org_id === orgId && row.deleted_at === null ? row : null;
  };

  /** The fields of the connection that a request saves again, as they are saved now. */
  const savedFieldsOf = (orgId, { integration }) => {
    const saved = liveConnection(orgId, integration);
    return saved ? revisionOf(saved).fields : {};
  };

  /** op_request_confirmation */
  function request({ actor, now, session }, { p_org: orgId, p_kind: name, p_values: sent }) {
    requireAdministrator(actor, orgId);
    requireConfirmedRole(actor, orgId);
    const kind = Object.hasOwn(KINDS, String(name)) ? KINDS[name] : null;
    if (!kind) refuse('invalid', 'this kind of confirmation is not known');
    if (name === 'confirm_member') requireLastingAdministrator(actor, orgId);
    checkValues(orgId, kind, sent);
    const onWeb = session !== 'authenticated';
    const newest = newestModel(orgId);
    const withdraws =
      !onWeb &&
      (name === 'remove_connection' ||
        (name === 'choose_model' &&
          !Object.hasOwn(sent, 'integration') &&
          Boolean(newest?.integration_id)));
    const asked = [...project.confirmationRequests.values()].filter(
      row => row.org_id === orgId && row.on_web === onWeb,
    );
    const { config_changes_per_org_per_day: daily } = project.settings;
    if (!withdraws && asked.filter(row => row.asked_at > now - DAY).length >= daily)
      refuse(
        'limit',
        `this organization asked for ${daily} confirmations in the last day; try again tomorrow`,
      );
    const waiting = asked.filter(
      row =>
        row.asked_by === actor &&
        row.asked_at + LASTS > now &&
        (withdraws ? !answers.get(row.id)?.confirmed : !answers.has(row.id)),
    );
    if (waiting.length >= MOST_WAITING)
      refuse(
        'limit',
        withdraws
          ? `you asked for ${MOST_WAITING} confirmations in the last 15 minutes and confirmed none of them; confirm one, or wait`
          : `you already have ${MOST_WAITING} requests waiting in this organization, the most there may be; confirm or cancel one first`,
      );
    const values = { ...sent };
    const integration = Object.hasOwn(kind.values, 'integration')
      ? values.integration
      : newest?.integration_id;
    if (
      name === 'save_connection' &&
      Number(values.revision) !== (liveConnection(orgId, integration)?.revision ?? 0)
    )
      refuse('conflict', 'this connection was changed after you opened it');
    if (kind.keeps.includes('revision') && integration) {
      const saved = liveConnection(orgId, integration);
      if (!saved) refuse('not_found', 'this connection is no longer there');
      values.revision = String(saved.revision);
    }
    if (kind.keeps.includes('choice') && newest) values.choice = String(newest.id);
    const row = {
      ...{ id: crypto.randomUUID(), org_id: orgId, kind: name, asked_by: actor },
      ...{ on_web: onWeb, asked_at: now, values },
    };
    if (name === 'save_connection' && saysAddress(orgId, values, asksOf(row, false).typed))
      refuse(
        'invalid',
        'a value of this request says the address that is entered on the confirmation page',
      );
    project.confirmationRequests.set(row.id, row);
    return entryOf(row, now);
  }

  /** op_confirmation_state */
  function readState({ actor, now }, { p_org: orgId, p_request: id }) {
    memberRole(actor, orgId);
    return entryOf(requireRequest(actor, id, orgId), now);
  }

  /** op_decline_confirmation */
  function decline({ actor, now }, { p_org: orgId, p_request: id }) {
    memberRole(actor, orgId, { lock: true });
    const row = requireRequest(actor, id, orgId);
    if (stateOf(row, now) === 'waiting')
      answers.set(id, { confirmed: false, answered_by: actor, answered_at: now });
    return entryOf(row, now);
  }

  // ── What the page shows and asks ──

  const revisionOf = row => row.revisions[row.revision - 1];
  const savedSecretsOf = row =>
    row.secrets
      .filter(secret => secret.ended_at === null)
      .map(secret => secret.name)
      .sort();
  /** web_model_permission, whether it allows */
  function isAllowedOnWeb(orgId) {
    const newest = newestModel(orgId);
    if (!newest?.integration_id) return false;
    const rows = project.webModelPermissions ?? [];
    return rows.findLast(row => row.model_id === newest.id)?.allowed ?? false;
  }
  /** confirmation_integration */
  const integrationOf = ({ org_id: orgId, kind, values }) =>
    kind === 'allow_web_model'
      ? (project.organizationModels.find(
          row => row.org_id === orgId && String(row.id) === values.choice,
        )?.integration_id ?? null)
      : (values.integration ?? null);

  /** confirmation_changed */
  function isChanged(row) {
    const { org_id: orgId, kind, values } = row;
    const revision = liveConnection(orgId, integrationOf(row))?.revision ?? 0;
    return (
      (KINDS[kind].keeps.includes('choice') &&
        String(newestModel(orgId)?.id) !== String(values.choice)) ||
      (Object.hasOwn(values, 'revision') && String(revision) !== values.revision)
    );
  }
  /** What op_confirmation says of the answer: when, and about which connection, also a removed one. */
  function answeredOf(row) {
    const answer = answers.get(row.id);
    if (!answer) return null;
    const about = project.integrations.get(integrationOf(row));
    const name = about?.org_id === row.org_id ? revisionOf(about).name : null;
    return { at: timestamp(answer.answered_at), connection: row.values.name ?? name };
  }

  /** confirmation_connection */
  function connectionOf(row) {
    const id = integrationOf(row);
    const saved = id === null ? null : liveConnection(row.org_id, id);
    const now = saved && {
      ...{ name: revisionOf(saved).name, enabled: revisionOf(saved).enabled },
      ...{ isDefault: saved.is_default, fields: { ...revisionOf(saved).fields } },
    };
    const common = {
      savedSecrets: saved ? savedSecretsOf(saved) : [],
      isModel: id !== null && newestModel(row.org_id)?.integration_id === id,
    };
    if (row.kind !== 'save_connection')
      return saved && { id, provider: saved.provider, ...now, before: null, ...common };
    const { values } = row;
    const fields = Object.entries(values)
      .filter(([name]) => name.startsWith('field.'))
      .map(([name, value]) => [name.slice('field.'.length), value]);
    return {
      ...{ id, provider: values.provider, name: values.name },
      ...{ enabled: values.enabled === 'true', isDefault: values.isDefault === 'true' },
      ...{ fields: Object.fromEntries(fields), before: now, ...common },
    };
  }

  /** confirmation_asks */
  function asksOf(row, hasNewSecret) {
    const asks = {
      ...{ typed: [], required: [], offered: [], needsSecret: false, choosesModel: false },
    };
    const { kind, values } = row;
    const connection = connectionOf(row);
    const isAllowed = isAllowedOnWeb(row.org_id);
    if (kind === 'confirm_member') asks.typed.push('member');
    if (kind === 'default_connection') asks.required.push('makeDefault');
    if (kind === 'allow_web_model') asks.required.push('allowWeb');
    if (kind === 'choose_model' && values.integration) {
      asks.required.push('useForOrganization');
      if (!connection?.isModel || !isAllowed) asks.offered.push('allowWeb');
    }
    if (kind !== 'save_connection') return asks;

    const { provider: id, fields, before, savedSecrets, enabled, isDefault, isModel } = connection;
    const provider = providerOf(id);
    const address = addressFields(id);
    const old = before?.fields ?? {};
    const isMoved = before !== null && differ(address, old, fields);
    const kept = savedSecrets.filter(name => {
      const isKnown = provider.secrets.some(secret => secret.name === name);
      return isKnown && !differ(boundFields(id, name), old, fields);
    });
    const isNew = hasNewSecret || isMoved;
    asks.typed = address.filter(name => name in fields && fields[name] !== old[name]);
    asks.needsSecret = !hasNewSecret && savedSecrets.length > 0 && kept.length === 0;
    asks.choosesModel =
      provider.fields.some(field => field.name === 'model') && !Object.hasOwn(fields, 'model');
    if (hasNewSecret && kept.length) asks.required.push('replaceSecret');
    if (enabled && isDefault && !before?.isDefault) asks.offered.push('makeDefault');
    if (enabled && databaseKind(provider) === 'model') {
      if (!isModel) asks.offered.push('useForOrganization');
      else if (isNew) asks.required.push('useForOrganization');
      if (!isModel || isNew || !isAllowed) asks.offered.push('allowWeb');
    }
    return asks;
  }

  /** What op_confirmation says of a member who is to be confirmed; null when they do not have the role. */
  function memberOf(context, { org_id: orgId, values }) {
    const row = current(orgId, values.member);
    if (!row || row.accepted_at === null || row.role !== values.role) return null;
    const { people } = operations.threatlint_unconfirmed_members(context, { p_org: orgId });
    const waiting = people.find(({ person }) => String(person.githubId) === values.member);
    return {
      ...{ role: values.role, since: waiting?.since ?? null },
      ...{ addedBy: signedInRef(grantedBy(row)), addedAt: timestamp(row.added_at) },
    };
  }

  /** op_confirmation */
  function read(context, { p_request: id }) {
    const { actor, now } = context;
    const row = requireRequest(actor, id);
    const { org_id: orgId, kind } = row;
    memberRole(actor, orgId);
    const organization = project.organizations.get(orgId);
    /** Since when the person is or was in each other organization that they accepted. */
    const sinces = new Map();
    for (const each of memberships())
      if (each.github_id === actor && each.org_id !== orgId && each.accepted_at !== null)
        sinces.set(each.org_id, Math.min(each.added_at, sinces.get(each.org_id) ?? Infinity));
    const others = [...sinces]
      .sort(([a, since], [b, before]) => since - before || (a < b ? -1 : 1))
      .map(([other]) => project.organizations.get(other));
    const isNamed = other =>
      others.filter(each => !each.deleted_at === !other.deleted_at).indexOf(other) < MOST_OTHERS;
    const chosen = newestModel(orgId)?.integration_id ?? null;
    const model = chosen === null ? null : liveConnection(orgId, chosen);
    return {
      ...entryOf(row, now),
      askedAt: timestamp(row.asked_at),
      onWeb: row.on_web,
      answered: answeredOf(row),
      changed: stateOf(row, now) === 'waiting' && isChanged(row),
      asks: { savedSecret: asksOf(row, false), newSecret: asksOf(row, true) },
      organization: {
        ...{ id: orgId, name: organization.name },
        createdBy: signedInRef(organization.created_by),
        createdAt: timestamp(organization.created_at),
        members: currentOf(orgId).filter(each => each.accepted_at !== null).length,
        first: ![...answers].some(
          ([about, answer]) =>
            answer.confirmed &&
            answer.answered_by === actor &&
            project.confirmationRequests.get(about).org_id === orgId,
        ),
        others: others.filter(isNamed).map(({ name, deleted_at: at }) => ({
          ...{ name, deletedAt: at ? timestamp(at) : null },
        })),
      },
      person: signedInRef(actor),
      connection: connectionOf(row),
      member: kind === 'confirm_member' ? memberOf(context, row) : null,
      model: model && {
        ...{ integration: model.id, provider: model.provider, name: revisionOf(model).name },
        ...{ fields: { ...revisionOf(model).fields }, allowedOnWeb: isAllowedOnWeb(orgId) },
      },
    };
  }

  // ── Confirming ──

  /** The checks of op_confirm on what the page sent, by what confirmation_asks asks for. */
  function checkAnswer(row, asks, choices, secrets) {
    if (!isObject(choices) || !isObject(secrets))
      refuse('invalid', 'the answer to this request is not complete');
    const known = KINDS[row.kind].choices;
    const { typed = {}, model, ...ticks } = choices;
    if (
      Object.keys(choices).some(name => !known.includes(name)) ||
      Object.values(ticks).some(tick => typeof tick !== 'boolean') ||
      !isObject(typed) ||
      (model !== undefined &&
        (typeof model !== 'string' || !asks.choosesModel || !isText(model))) ||
      (row.kind !== 'save_connection' && Object.keys(secrets).length > 0)
    )
      refuse('invalid', 'the answer has something that this request does not ask for');
    const wanted = Object.fromEntries(
      asks.typed.map(name => [name, row.values[name === 'member' ? name : `field.${name}`]]),
    );
    if (!sameText(typed, wanted))
      refuse('invalid', 'what was entered is not what this request says');
    const given = Object.keys(ticks).filter(name => ticks[name]);
    if (given.some(name => !asks.required.includes(name) && !asks.offered.includes(name)))
      refuse('invalid', 'the answer has something that this request does not ask for');
    if (asks.required.some(name => !given.includes(name)))
      refuse('invalid', 'this request is confirmed only with everything ticked that it needs');
    if (asks.needsSecret)
      refuse('invalid', 'the saved secret is not used at another address; enter it again');
    return new Set(given);
  }

  /** Runs work, and undoes what it changed when it is refused, as the transaction is. */
  function undoing(work) {
    const { integrations, organizationModels, webModelPermissions, events, changes } = project;
    const rows = structuredClone([...integrations]);
    const numbers = [...changes];
    const lists = [organizationModels, webModelPermissions, events];
    const lengths = lists.map(list => list.length);
    try {
      return work();
    } catch (error) {
      for (const [map, before] of [
        [integrations, rows],
        [changes, numbers],
      ]) {
        map.clear();
        for (const [key, value] of before) map.set(key, value);
      }
      for (const [at, list] of lists.entries()) list.length = lengths[at];
      throw error;
    }
  }

  /** What op_confirm runs for each kind before what the ticks add. */
  const RUNS = {
    save_connection(context, row, { choices, secrets, ticks }) {
      const { id, provider, name, enabled, isDefault, fields, before } = connectionOf(row);
      const { model } = choices;
      operations.threatlint_save_integration(context, {
        ...{ p_org: row.org_id, p_integration: id, p_revision: Number(row.values.revision) },
        p_connection: {
          ...{ provider, name, enabled },
          isDefault: isDefault && ((before?.isDefault ?? false) || ticks.has('makeDefault')),
          fields: { ...fields, ...(model === undefined ? {} : { model }) },
        },
        p_secrets: secrets,
      });
    },
    remove_connection: (context, { org_id, values }) =>
      operations.threatlint_remove_integration(context, {
        ...{ p_org: org_id, p_integration: values.integration },
      }),
    default_connection: (context, { org_id, values }) =>
      operations.threatlint_set_default_integration(context, {
        ...{ p_org: org_id, p_integration: values.integration },
      }),
    choose_model(context, { org_id, values }) {
      if (!values.integration) chooseModel(context, org_id, null);
    },
    allow_web_model() {},
    confirm_member: (context, { org_id, values }) =>
      operations.threatlint_confirm_member(context, {
        ...{ p_org: org_id, p_github_id: values.member, p_role: values.role },
      }),
  };
  const chooseModel = (context, orgId, integration) =>
    operations.threatlint_set_organization_model(context, {
      ...{ p_org: orgId, p_integration: integration, p_from: newestModel(orgId)?.id ?? null },
    });

  /** op_confirm */
  function confirm(context, { p_request: id, p_choices, p_secrets }) {
    const { actor, now } = context;
    const [choices, secrets] = [p_choices ?? {}, p_secrets ?? {}];
    const row = requireRequest(actor, id);
    const { org_id: orgId, kind } = row;
    // require_confirmed_configurator, of somebody who is signed in
    requireAdministrator(actor, orgId);
    requireConfirmedRole(actor, orgId);
    const state = stateOf(row, now);
    if (state === 'expired')
      refuse('conflict', 'this request is older than 15 minutes; ask for it again');
    if (state !== 'waiting') return entryOf(row, now);

    const integration = integrationOf(row);
    if (isChanged(row))
      refuse(
        'conflict',
        'this connection or the organization model was changed after this was asked for; ask for it again',
      );

    const hasNewSecret = !isObject(secrets) || Object.keys(secrets).length > 0;
    const asks = asksOf(row, hasNewSecret);
    const ticks = checkAnswer(row, asks, choices, secrets);
    undoing(() => {
      RUNS[kind](context, row, { choices, secrets, ticks });
      if (ticks.has('useForOrganization')) chooseModel(context, orgId, integration);
      const newest = newestModel(orgId);
      if (ticks.has('allowWeb')) {
        if ((newest?.integration_id ?? null) !== integration)
          refuse('invalid', 'the web app can be allowed only the organization model');
        operations.threatlint_set_web_model(context, {
          ...{ p_org: orgId, p_choice: String(newest?.id ?? 0) },
        });
      } else if (kind === 'save_connection' && asks.required.includes('useForOrganization'))
        operations.threatlint_set_web_model(context, { p_org: orgId, p_choice: null });
    });
    answers.set(id, { confirmed: true, answered_by: actor, answered_at: now });
    return entryOf(row, now);
  }

  /** op_confirmation_secrets */
  function secretsOf(context, { p_request: id }) {
    const { actor, now } = context;
    const row = requireRequest(actor, id);
    requireAdministrator(actor, row.org_id);
    requireConfirmedRole(actor, row.org_id);
    const connection = row.kind === 'save_connection' ? connectionOf(row) : null;
    const saved = connection && liveConnection(row.org_id, connection.id);
    if (
      stateOf(row, now) !== 'waiting' ||
      !saved ||
      saved.provider !== connection.provider ||
      databaseKind(providerOf(saved.provider)) !== 'model' ||
      !connection.savedSecrets.length ||
      asksOf(row, false).needsSecret
    )
      refuse('invalid', 'this request has no saved key to use; enter the key');
    return useIntegration(
      context,
      { p_org: row.org_id, p_integration: connection.id, p_purpose: 'test' },
      { toComputer: false },
    );
  }

  project.ageConfirmations = ms => {
    for (const row of project.confirmationRequests.values()) row.asked_at -= ms * 1000;
  };

  return {
    threatlint_request_confirmation: request,
    threatlint_confirmation_state: readState,
    threatlint_decline_confirmation: decline,
    threatlint_confirmation: read,
    threatlint_confirm: confirm,
    threatlint_confirmation_secrets: secretsOf,
  };
}

module.exports = {
  organizationConfirmations,
  CONFIRMATION_FUNCTIONS,
  CONFIRMATION_TWINS,
  CONFIRMATION_KINDS: KINDS,
};
