// The web app's entrance of the credential service: callers show a ticket that the database gave the web
// gateway, or the token of the person's own sign-in to the web app, and no Supabase sign-in, so this
// function is deployed without the check of a JWT (deploy/supabase/README.md). What it does is in
// service.mjs, which the Workbench's tests run in Node (web/tests/credential-service.test.cjs).
import { createPersonCheck } from '../threatlint-github-web/person-token.mjs';
import { MAX_SIGN_IN_SECONDS, createWebCredentialService } from './service.mjs';

Deno.serve(
  createWebCredentialService({
    projectUrl: Deno.env.get('SUPABASE_URL') ?? '',
    secretKeys: Deno.env.get('SUPABASE_SECRET_KEYS') ?? '',
    serviceRoleKey: Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '',
    key: Deno.env.get('THREATLINT_CREDENTIALS_KEY') ?? '',
    previousKeys: Deno.env.get('THREATLINT_CREDENTIALS_PREVIOUS_KEYS') ?? '',
    person: createPersonCheck({
      issuer: Deno.env.get('THREATLINT_WEB_SIGN_IN_ISSUER') ?? '',
      audience: Deno.env.get('THREATLINT_WEB_SIGN_IN_AUDIENCE') ?? '',
      clientId: Deno.env.get('THREATLINT_WEB_SIGN_IN_CLIENT_ID') ?? '',
      maxAgeSeconds: MAX_SIGN_IN_SECONDS,
    }),
  }),
);
