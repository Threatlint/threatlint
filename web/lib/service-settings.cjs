'use strict';

/**
 * The saved connections to ServiceNow and Semgrep as one service that needs no server: what a page may see of them,
 * never a secret, and saving them. A secret is typed or read from one Parameter Store reference, and is proved before
 * anything is written.
 *
 * Where a ServiceNow secret may go: a saved one only to the instance that it was saved for; one from the environment
 * only to THREATLINT_SNOW_INSTANCE, or to any valid instance when that is not set. Anything else is refused before
 * any request to the instance. No permission is checked here: the caller has done that (permissions.cjs).
 */
const { HttpError } = require('./http.cjs');
const servicenow = require('./servicenow.cjs');
const threatlintConfig = require('./threatlint-config.cjs');
const { secretFromBody } = require('./secret-source.cjs');

function createServiceSettings({ integrations }) {
  // A hosted profile worker refuses Parameter Store references (secret-source.cjs).
  const secrets = { readParameters: integrations.readParameters };
  /** A client-credentials token from the instance, or a fixed error: no upstream text is echoed. */
  async function serviceNowAccepts(credentials) {
    try {
      await require('./servicenow-client.cjs').accessToken(
        credentials,
        integrations.fetchImpl || fetch,
      );
    } catch (error) {
      throw [400, 401, 403].includes(error.upstreamStatus) ||
        /did not issue an access token/.test(error.message)
        ? new HttpError(
            'ServiceNow did not accept the client ID and secret. Check them and that the OAuth client allows the client-credentials grant.',
          )
        : new HttpError(
            'ServiceNow could not be reached. Check the instance URL and try again.',
            502,
          );
    }
  }
  /** Whether a body instance is the one an environment ServiceNow secret was provided for. */
  function environmentInstanceMatches(instance) {
    const pinned = process.env.THREATLINT_SNOW_INSTANCE || '';
    if (!pinned) return true;
    try {
      return servicenow.validateInstanceUrl(pinned) === instance;
    } catch {
      return false;
    }
  }
  return {
    serviceNow: () => threatlintConfig.publicServiceNow(),
    /** Saves the instance, client ID and secret once the instance has issued a token for them; an empty body clears. */
    async saveServiceNow(body) {
      const instance = body.instance ? servicenow.validateInstanceUrl(body.instance) : '';
      const clientId = typeof body.clientId === 'string' ? body.clientId.trim() : '';
      const sent = await secretFromBody(body, 'clientSecret', secrets);
      // An omitted secret keeps the saved one, so the masked field can be left untouched, but only for
      // the instance it was saved for: a new instance needs the secret again, so a saved secret is never
      // sent somewhere new. A secret from the environment belongs to THREATLINT_SNOW_INSTANCE: it is
      // tested only against that instance (or any, when no instance is pinned).
      const typed = sent === null ? '' : sent.trim();
      const environmentSecret =
        !!process.env.THREATLINT_SNOW_CLIENT_SECRET && environmentInstanceMatches(instance);
      // Only the file's own secret is kept: a secret from the environment is used, never written.
      // The saved secret is opened only when it is kept or when it decides a refusal, and its instance is that of the
      // same read: another save, or the CLI, may change the file in between.
      const saved = threatlintConfig.readServiceNow({ environment: false, secret: false });
      const needed = !typed && !!instance && (!environmentSecret || instance === saved.instance);
      const own = needed ? threatlintConfig.readServiceNow({ environment: false }) : saved;
      const sameInstance = !!instance && instance === own.instance;
      if (!environmentSecret && instance && !sameInstance && own.clientSecret)
        throw new HttpError(
          'Enter the client secret again, or choose its Parameter Store reference, to connect to a new instance.',
        );
      const kept = sameInstance ? own.clientSecret : '';
      const clientSecret =
        typed || (environmentSecret ? threatlintConfig.readServiceNow().clientSecret : kept);
      if (clientId.length > 500 || clientSecret.length > 2000)
        throw new HttpError('ServiceNow client ID or secret is too long');
      if ((clientId || clientSecret) && !(instance && clientId && clientSecret))
        throw new HttpError(
          'ServiceNow needs the instance URL, client ID, and client secret together',
        );
      if (!instance && !clientId) {
        threatlintConfig.clearServiceNow();
        return threatlintConfig.publicServiceNow();
      }
      await serviceNowAccepts({ instance, clientId, clientSecret });
      threatlintConfig.writeServiceNow({
        instance,
        clientId,
        clientSecret: typed || kept,
      });
      return threatlintConfig.publicServiceNow();
    },
    /** Also reports a token the CLI saved in the OS credential store (`threatlint semgrep login`), by source only. */
    async semgrep() {
      const saved = threatlintConfig.publicSemgrep();
      if (saved.hasToken && !saved.inKeyring) return saved;
      try {
        const result = await (integrations.threatlintCli || require('./python-cli.cjs').runCli)([
          'semgrep',
          'status',
        ]);
        const source = /^Semgrep token: (.+)$/m.exec(result.stdout)?.[1] || null;
        return { ...saved, cliSource: source };
      } catch {
        return saved;
      }
    },
    /** Saves the token once Semgrep has accepted it; without one nothing changes. */
    async saveSemgrep(body) {
      // The token is typed or read from one Parameter Store reference (tokenParameter).
      const token = ((await secretFromBody(body, 'token', secrets)) || '').trim();
      const current = threatlintConfig.readSemgrep({ secret: false });
      if (!token) return threatlintConfig.publicSemgrep();
      if (!/^[A-Za-z0-9._~+/=-]{20,200}$/.test(token))
        throw new HttpError('That does not look like a Semgrep API token');
      const api = `${(process.env.THREATLINT_SEMGREP_API || 'https://semgrep.dev').replace(/\/$/, '')}/api/v1/deployments`;
      let response;
      try {
        response = await (integrations.fetchImpl || fetch)(api, {
          headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
          redirect: 'error',
          signal: AbortSignal.timeout(15_000),
        });
      } catch {
        throw new HttpError('Semgrep could not be reached. Check the network and try again.', 502);
      }
      if (!response.ok)
        throw new HttpError(`Semgrep rejected the token (HTTP ${response.status})`, 400);
      const deployments = (await response.json()).deployments || [];
      threatlintConfig.writeSemgrep({
        token,
        deployment: deployments.length === 1 ? deployments[0].slug : current.deployment,
      });
      return threatlintConfig.publicSemgrep();
    },
  };
}

module.exports = { createServiceSettings };
