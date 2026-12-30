'use strict';

/**
 * Feature: a saved or provided ServiceNow secret goes only where it belongs.
 *
 * The settings as a service, without a server; servicenow-settings.test.cjs has them through the routes.
 */
const { beforeEach, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { createServiceSettings } = require('../lib/service-settings.cjs');
const threatlintConfig = require('../lib/threatlint-config.cjs');
const { temporaryDirectory, withEnvironment } = require('./helpers/fs-env.cjs');

const { configPath, readServiceNow, writeServiceNow } = threatlintConfig;

const instanceOf = name => `https://${name}-fixture.service-now.com`;

describe('Feature: a saved or provided ServiceNow secret goes only where it belongs', () => {
  /** What the instances were sent: [origin, client secret] of each token request. */
  let sent;
  let settings;
  beforeEach(t => {
    withEnvironment(t, {
      THREATLINT_HOME: temporaryDirectory(t, 'threatlint-home-'),
      THREATLINT_SNOW_INSTANCE: undefined,
      THREATLINT_SNOW_CLIENT_ID: undefined,
      THREATLINT_SNOW_CLIENT_SECRET: undefined,
    });
    sent = [];
    settings = createServiceSettings({
      integrations: {
        fetchImpl: async (url, options) => {
          sent.push([new URL(url).origin, new URLSearchParams(options.body).get('client_secret')]);
          return Response.json({ access_token: 'test-access-token' });
        },
      },
    });
  });
  const saveOwn = name =>
    writeServiceNow({
      instance: instanceOf(name),
      clientId: 'client-id',
      clientSecret: 'test-file-secret',
    });
  const fileText = () => fs.readFileSync(configPath(), 'utf8');

  it('Scenario: Given a saved client secret, when a masked save names another instance, then it is refused before any request, asks for the secret again and the file is unchanged', async () => {
    saveOwn('saved');
    const before = fileText();
    await assert.rejects(
      settings.saveServiceNow({ instance: instanceOf('other'), clientId: 'client-id' }),
      {
        status: 400,
        message:
          'Enter the client secret again, or choose its Parameter Store reference, to connect to a new instance.',
      },
    );
    assert.deepEqual(sent, []);
    assert.equal(fileText(), before);
  });

  for (const when of ['has begun', 'has read which instance is saved'])
    it(`Scenario: Given a masked save for the saved instance ${when}, when another save puts a new instance and its secret into the file, then the first is refused and that secret is sent nowhere`, async t => {
      saveOwn('first');
      if (when !== 'has begun')
        t.mock.method(
          threatlintConfig,
          'readServiceNow',
          options => {
            const read = readServiceNow(options);
            saveOwn('second');
            return read;
          },
          { times: 1 },
        );
      const masked = settings.saveServiceNow({
        instance: instanceOf('first'),
        clientId: 'client-id',
      });
      if (when === 'has begun') saveOwn('second');
      await assert.rejects(masked, { status: 400, message: /^Enter the client secret again/ });
      assert.deepEqual(sent, []);
      assert.equal(readServiceNow({ environment: false }).instance, instanceOf('second'));
    });

  for (const { pinned, to } of [
    { pinned: instanceOf('corp'), to: 'another instance' },
    { pinned: 'https://not-servicenow.example', to: 'an instance, but the pin is none' },
  ])
    it(`Scenario: Given a client secret of the environment pinned to ${pinned}, when a masked save names ${to}, then it is refused before any request and nothing is written`, async t => {
      withEnvironment(t, {
        THREATLINT_SNOW_INSTANCE: pinned,
        THREATLINT_SNOW_CLIENT_SECRET: 'test-environment-secret',
      });
      await assert.rejects(
        settings.saveServiceNow({ instance: instanceOf('other'), clientId: 'client-id' }),
        {
          status: 400,
          message: 'ServiceNow needs the instance URL, client ID, and client secret together',
        },
      );
      assert.deepEqual(sent, []);
      assert.equal(fs.existsSync(configPath()), false);
    });

  it('Scenario: Given a client secret of the environment pinned to its instance, when masked saves name that one and the instance of the file, then each is sent its own secret and that of the environment is never written', async t => {
    withEnvironment(t, {
      THREATLINT_SNOW_INSTANCE: instanceOf('corp'),
      THREATLINT_SNOW_CLIENT_SECRET: 'test-environment-secret',
    });
    await settings.saveServiceNow({ instance: instanceOf('corp'), clientId: 'client-id' });
    assert.doesNotMatch(fileText(), /secret/i);
    saveOwn('other');
    await settings.saveServiceNow({ instance: instanceOf('other'), clientId: 'client-id-2' });
    assert.deepEqual(sent, [
      [instanceOf('corp'), 'test-environment-secret'],
      [instanceOf('other'), 'test-file-secret'],
    ]);
    assert.deepEqual(readServiceNow({ environment: false }), {
      instance: instanceOf('other'),
      clientId: 'client-id-2',
      clientSecret: 'test-file-secret',
    });
  });

  it('Scenario: Given a client secret of the environment for no instance in particular and a saved one, when a masked save names a new instance, then that of the environment is sent there and the saved one is neither sent nor kept for it', async t => {
    withEnvironment(t, { THREATLINT_SNOW_CLIENT_SECRET: 'test-environment-secret' });
    saveOwn('saved');
    await settings.saveServiceNow({ instance: instanceOf('new'), clientId: 'client-id' });
    assert.deepEqual(sent, [[instanceOf('new'), 'test-environment-secret']]);
    assert.deepEqual(readServiceNow({ environment: false }), {
      instance: instanceOf('new'),
      clientId: 'client-id',
      clientSecret: '',
    });
  });
});
