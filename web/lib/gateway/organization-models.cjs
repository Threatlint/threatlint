'use strict';

/**
 * The model of an organization of the team library's Supabase project in the web app, for the reviews and
 * conversations of its members. An administrator allows it in the desktop app; here it can only be ended.
 *
 *   createOrganizationModels({ link, membership, project, log, timings }) -> {
 *     serve(user, worker)   answers what that person's worker asks for (../model-questions.cjs), until it
 *                 ends. Call it once for each worker that has started
 *     status(user)          GET /api/organization-model: status() of ../organization-model.cjs, and
 *                 web: { allowed, canStop }, or null for a project without migration 0011
 *     stop(user, organization)   an administrator ends it for everybody, also while the organization is
 *                 suspended. organization is the one that the page shows. Answers status()
 *     close()               no further question is fetched or answered }
 *   link is createProjectLink()'s, membership createMembership()'s, project the host of the project.
 *
 * Who asks is what the gateway knows about the worker, from the verified session that started it: its
 * person, and the organization that this session had open. A worker runs what a person's repositories and
 * tools make it do, so its question names neither: it has an id, a kind and a purpose. Each question asks the
 * project again what the person may do, and for each key a new ticket is asked for, so an end of the
 * membership, the role, or the permission counts from the next question.
 *
 * The key is in this process only from the service's answer to the worker's. It is in no log line and no
 * error, and nothing here keeps an answer.
 */
const { setTimeout: pause } = require('node:timers/promises');
const { HttpError } = require('../http.cjs');
const { viewerText } = require('../permissions.cjs');
const { createOrganizationModel } = require('../organization-model.cjs');
const { createOrganizationIntegrations } = require('../organization-data/integrations.cjs');
const { SupabaseError } = require('../shared-library/client.cjs');
const { createOrganizationConnections } = require('../shared-library/organization-connections.cjs');
const { organizationFailure, suspendedText } = require('../shared-library/organizations.cjs');
const { pausedAccess } = require('./membership.cjs');
const { workerJson } = require('./worker-fetch.cjs');

const QUESTION = '/internal/organization-model/question';
const ANSWER = '/internal/organization-model/answer';
const TIMINGS = Object.freeze({
  /** Longer than a worker holds the request (../model-questions.cjs). */
  pollMs: 30_000,
  /** After a poll that brought no question. */
  restMs: 1000,
});
/** The connections of an organization are the desktop app's: the web app has others. */
const TEXTS = Object.freeze({
  changedIn: 'the Threatlint desktop app, in Settings → Integrations',
});
/** Questions of one worker that are answered at a time. */
const AT_ONCE = 4;
const MAX_QUESTION_BYTES = 4096;
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const KINDS = new Set(['chosen', 'settings']);
const PURPOSES = new Set(['review', 'chat']);

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });
const isFunctionMissing = error => error?.code === 'PGRST202';
const libraryTooOld = name =>
  refusal(
    `${name} cannot allow its model on the web yet: its team library is too old for this. The library owner has to update it. Set up your own model in Settings.`,
    409,
    'library_outdated',
  );
const notAllowed = name =>
  organizationFailure(
    new SupabaseError(
      'forbidden',
      'forbidden',
      'this organization does not allow its model in the web app',
    ),
    { name },
  );

/** The question of a worker's answer, or null for none and for one of another form. */
function questionOf(value) {
  const { id, kind, purpose } = value?.question ?? {};
  const isWhole = ID.test(id) && KINDS.has(kind) && PURPOSES.has(purpose);
  return isWhole ? { id, kind, purpose } : null;
}

function createOrganizationModels({
  link,
  membership,
  project,
  log = message => console.error(message),
  timings = {},
}) {
  const { pollMs, restMs } = { ...TIMINGS, ...timings };
  // For a run, which needs the opened model. The project opens only the one that is allowed on the web.
  const integrations = createOrganizationIntegrations({ can: { openSaved: true }, kinds: null });
  const shutdown = new AbortController();

  /** What the project says of the person in their organization now: { number, id, name, role, suspended }. */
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

  const rpc = ({ number, id }, called) =>
    link.forPerson(number).rpc(`threatlint_${called}`, { p_org: id });

  /** The team library of one person as createOrganizationModel() takes it, for this one organization. */
  function libraryOf(place) {
    const { number, id, name, role } = place;
    const own = integrations.of({
      ...{ org: id, name, role, reader: number },
      call: called => rpc(place, called),
      credentials: {
        /** The service opens the allowed model, whichever that is: it has to be the one that was read. */
        async open({ integration, purpose }) {
          const opened = await link
            .forPerson(number)
            .invoke('threatlint-credentials', { action: 'open', organization: id, purpose })
            .catch(error => Promise.reject(isFunctionMissing(error) ? libraryTooOld(name) : error));
          if (opened?.id !== integration)
            throw refusal(
              `The model of ${name} was changed just now. Try again.`,
              409,
              'changed_meanwhile',
            );
          return opened;
        },
      },
    });
    const organization = { id, name, role };
    const scope = () => ({ project, githubId: number, org: id });
    const configuration = {
      open: async () => organization,
      list: own.list,
      organizationModel: own.organizationModel,
      use: (_org, integration, purpose) => own.use(integration, purpose),
    };
    return {
      ...{ scope, configuration, webModel: own.webModel, openOrganization: () => organization },
      connections: createOrganizationConnections({
        ...{ configuration, scope, open: () => organization },
      }),
    };
  }

  /** The error that a person may read, for a failure of any kind. */
  function toldOf(error, name) {
    if (!(error instanceof HttpError) && !(error instanceof SupabaseError))
      log(`Organizations: the organization model could not be read (${error?.name ?? 'error'}).`);
    return organizationFailure(error, { name });
  }

  async function valueFor(user, { kind, purpose }) {
    // Without an organization the model itself says so.
    if (!user.company) return createOrganizationModel()[kind]({ purpose });
    const place = await placeOf(user, { fresh: true });
    const { name, role, suspended } = place;
    if (role === 'viewer') throw refusal(viewerText(name), 403, 'viewer');
    if (suspended) throw refusal(suspendedText(name), 409, 'suspended');
    const library = libraryOf(place);
    const model = createOrganizationModel(() => library, TEXTS);
    // For the settings the ticket decides, in the same moment as the key is opened.
    if (kind === 'settings') return model.settings({ purpose });
    const chosen = await model.chosen();
    const web = await library.webModel();
    if (!web) throw libraryTooOld(name);
    if (!web.allowed) throw notAllowed(name);
    return chosen;
  }

  async function reply(user, worker, { id, ...question }) {
    let json;
    try {
      json = { id, value: await valueFor(user, question) };
    } catch (error) {
      const { message, status, code } = toldOf(error, user.company?.name);
      json = { id, refusal: { message, status, code } };
    }
    const { signal } = shutdown;
    // The port of a worker that has ended may be another program's by now.
    if (signal.aborted || !worker.alive()) return;
    // One that cannot be delivered runs out in the worker.
    await workerJson(worker, ANSWER, { method: 'POST', json, signal }).catch(() => {});
  }

  async function serve(user, worker) {
    const { signal } = shutdown;
    const running = new Set();
    while (!signal.aborted && worker.alive()) {
      const options = { timeoutMs: pollMs, maxBytes: MAX_QUESTION_BYTES, signal };
      const question = await workerJson(worker, QUESTION, options).then(questionOf, () => null);
      if (!question) {
        await pause(restMs, undefined, { signal }).catch(() => {});
        continue;
      }
      const work = reply(user, worker, question).finally(() => running.delete(work));
      running.add(work);
      if (running.size >= AT_ONCE) await Promise.race(running);
    }
  }

  async function status(user) {
    try {
      const place = await placeOf(user);
      const library = libraryOf(place);
      const answer = await createOrganizationModel(() => library, TEXTS).status();
      const web = await library.webModel();
      const canStop = place.role === 'administrator';
      return { ...answer, web: web && { allowed: web.allowed, canStop } };
    } catch (error) {
      throw toldOf(error, user.company.name);
    }
  }

  async function stop(user, organization) {
    if (!user.company || organization !== user.company.organizationId)
      throw refusal(
        'Another organization is open now. Load the page again.',
        409,
        'organization_changed',
      );
    try {
      const place = await placeOf(user, { fresh: true });
      if (place.role !== 'administrator')
        throw refusal(`Only an administrator of ${place.name} can do this.`, 403, 'forbidden');
      await rpc(place, 'end_web_model').catch(error =>
        Promise.reject(isFunctionMissing(error) ? libraryTooOld(place.name) : error),
      );
    } catch (error) {
      throw toldOf(error, user.company.name);
    }
    return status(user).catch(() => {
      throw refusal(
        'The web app no longer uses this model, but that could not be read again. Load the page again shortly.',
        503,
        'list_not_read',
      );
    });
  }

  return { serve, status, stop, close: () => shutdown.abort() };
}

module.exports = { createOrganizationModels };
