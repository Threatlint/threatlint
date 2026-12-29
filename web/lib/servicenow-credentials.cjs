'use strict';

/**
 * ServiceNow credentials: the instance URL the client secret may be sent to, the client ID and
 * secret from the request or saved settings, which go only to their own instance, and the Parameter Store references named for help.
 * servicenow.cjs re-exports these functions and loads this file on first use.
 */

const { HttpError } = require('./http.cjs');
const {
  ServiceNowStepError,
  SETTINGS,
  webWorker,
  serverSetting,
  ATTACH_BY_HAND,
} = require('./servicenow-client.cjs');
const { readServiceNow, serviceNowClient, hostOf } = require('./threatlint-config.cjs');
const { orgValue } = require('./org-config.cjs');
const { awsRegion } = require('./parameter-store.cjs');

const SERVICENOW_DOMAINS = ['.service-now.com', '.servicenowservices.com'];

// Organization-specific values come from the environment or ~/.threatlint/org.json (see org-config.cjs); none are built in.
function access() {
  const region = awsRegion();
  return {
    ssoUrl: orgValue('ssoUrl'),
    parameterStoreUrl: `https://${region}.console.aws.amazon.com/systems-manager/parameters/?region=${region}&tab=Table`,
    region,
    clientIdParameter: orgValue('snowClientIdParameter'),
    clientSecretParameter: orgValue('snowClientSecretParameter'),
    semgrepTokenParameter: orgValue('semgrepTokenParameter'),
  };
}

/** HTTPS origin of a ServiceNow-hosted (or explicitly allowed) instance; the client secret is sent there. */
function validateInstanceUrl(value) {
  let url;
  try {
    url = new URL(String(value || '').trim());
  } catch {
    throw new HttpError('Enter the HTTPS ServiceNow instance URL in Settings');
  }
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !['', '/'].includes(url.pathname)
  ) {
    throw new HttpError(
      'Use the HTTPS ServiceNow instance URL, e.g. https://<instance>.service-now.com',
    );
  }
  const host = url.hostname.toLowerCase();
  const extra = new Set(
    (process.env.THREATLINT_SNOW_ALLOWED_HOSTS || '')
      .split(',')
      .map(item => item.trim().toLowerCase())
      .filter(Boolean),
  );
  if (!extra.has(host) && !SERVICENOW_DOMAINS.some(domain => host.endsWith(domain))) {
    throw new HttpError(
      webWorker()
        ? `${host} is not a ServiceNow host. Use the instance's https://<instance>.service-now.com URL, or ${serverSetting('THREATLINT_SNOW_ALLOWED_HOSTS', host, { add: true })}.`
        : `${host} is not a ServiceNow host. Add custom instance domains to THREATLINT_SNOW_ALLOWED_HOSTS.`,
    );
  }
  return url.origin;
}

/**
 * Where to add the client ID and secret, ending with its full stop; with `upload` (an upload to a
 * record), also when to retry. A web profile worker cannot sign in to AWS (aws-login.cjs refuses
 * it there), so it is not sent to Parameter Store. There the connection belongs to the member's own
 * profile and saving it needs the administrator role: no one can save it for another member, so a
 * member without that role (an analyst, the role that imports scans) is told to ask an administrator
 * of their company for the role, and for an upload also how to attach the report by hand meanwhile.
 */
function missingCredentialsRemedy({ upload = false } = {}) {
  const role =
    'Only a member with the administrator role can save it, and only for their own profile; without that role, ask a company administrator for it';
  if (webWorker())
    return upload
      ? `Connect ServiceNow for your profile in ${SETTINGS}, then retry. ${role}, or ${ATTACH_BY_HAND}.`
      : `Connect ServiceNow for your profile in ${SETTINGS}. ${role}.`;
  const remedy =
    'Add the ServiceNow client ID and secret in Settings → Integrations → ServiceNow AVR. The secret can come from AWS Parameter Store; sign in through SSO to request access.';
  return upload ? remedy.replace(/\.$/, ', then retry.') : remedy;
}

/** The credentials step of an upload to `record`: ServiceNow is not connected for this profile. */
function notConnected(record, remedy) {
  return new ServiceNowStepError({
    record,
    step: 'credentials',
    status: 400,
    what: 'ServiceNow is not connected for this profile',
    remedy,
  });
}

/** A string from a request without the space around it; anything else a request may hold there is ''. */
const typed = value => (typeof value === 'string' ? value.trim() : '');

/** The refusal to send the configured credentials to an instance that they are not for. */
function instanceMismatch(belongsTo, instance) {
  return Object.assign(
    new HttpError(
      `The saved ServiceNow credentials are for ${hostOf(belongsTo)}, not ${hostOf(instance)}. Enter the client ID and secret of ${hostOf(instance)}, or set ServiceNow to it in Settings.`,
      409,
    ),
    { code: 'instance_mismatch' },
  );
}

/**
 * The client ID and secret for an instance (its validated origin): the request's, with a field it leaves empty
 * from the configured client. That one goes only to its own instance; for another the request brings both
 * (409 instance_mismatch).
 */
function clientFor(instance, sent) {
  const clientId = typed(sent.clientId),
    clientSecret = typed(sent.clientSecret);
  if (clientId && clientSecret) return { clientId, clientSecret };
  const own = serviceNowClient(instance);
  if ('belongsTo' in own) throw instanceMismatch(own.belongsTo, instance);
  return {
    clientId: clientId || own.clientId.trim(),
    clientSecret: clientSecret || own.clientSecret.trim(),
  };
}

/**
 * Credentials from the request, with any field left empty taken from the saved Threatlint config (clientFor).
 * With options.record (the AVIT, ISST or SCTASK an upload is for), a missing or unusable connection is
 * a ServiceNowStepError of the credentials step that names that record.
 */
function validateCredentials(value, { record } = {}) {
  const sent = value && typeof value === 'object' ? value : {};
  const named =
    typed(sent.instance) ||
    readServiceNow({ secret: false }).instance ||
    orgValue('snowInstance') ||
    '';
  /** What the check answers; with a record, its refusal names that record. */
  const checked = check => {
    try {
      return check();
    } catch (error) {
      if (record && error instanceof HttpError)
        throw notConnected(record, `${error.message.replace(/\.?$/, '.')} Then retry.`);
      throw error;
    }
  };
  // Without any instance, a missing client is what the person is told first.
  const instance = named && checked(() => validateInstanceUrl(named));
  const { clientId, clientSecret } = checked(() => clientFor(instance, sent));
  if (!clientId || !clientSecret || clientId.length > 500 || clientSecret.length > 2000) {
    if (record)
      throw notConnected(
        record,
        `No client ID and secret are saved. ${missingCredentialsRemedy({ upload: true })}`,
      );
    throw new HttpError(missingCredentialsRemedy());
  }
  return {
    instance: instance || checked(() => validateInstanceUrl(named)),
    clientId,
    clientSecret,
  };
}

module.exports = { access, validateInstanceUrl, instanceMismatch, clientFor, validateCredentials };
