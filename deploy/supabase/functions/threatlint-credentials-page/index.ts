// The confirmation page's entrance of the credential service: a browser asks it from one origin, and its
// preflight has no sign-in, so this function is deployed without the platform's check of a JWT
// (deploy/supabase/README.md). The database checks the sign-in on every call. What it does is in
// service.mjs, which the Workbench's tests run in Node (web/tests/credential-service.test.cjs).
import { createPageCredentialService } from './service.mjs';

Deno.serve(
  createPageCredentialService({
    projectUrl: Deno.env.get('SUPABASE_URL') ?? '',
    pageOrigin: Deno.env.get('THREATLINT_CONFIRM_ORIGIN') ?? '',
    key: Deno.env.get('THREATLINT_CREDENTIALS_KEY') ?? '',
    previousKeys: Deno.env.get('THREATLINT_CREDENTIALS_PREVIOUS_KEYS') ?? '',
  }),
);
