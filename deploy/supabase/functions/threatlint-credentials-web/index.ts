// The web app's entrance of the credential service: callers show a ticket that the database gave the web
// gateway, not a Supabase sign-in, so this function is deployed without the check of a JWT
// (deploy/supabase/README.md). What it does is in service.mjs, which the Workbench's tests run in Node
// (web/tests/credential-service.test.cjs).
import { createWebCredentialService } from './service.mjs';

Deno.serve(
  createWebCredentialService({
    projectUrl: Deno.env.get('SUPABASE_URL') ?? '',
    secretKeys: Deno.env.get('SUPABASE_SECRET_KEYS') ?? '',
    serviceRoleKey: Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '',
    key: Deno.env.get('THREATLINT_CREDENTIALS_KEY') ?? '',
    previousKeys: Deno.env.get('THREATLINT_CREDENTIALS_PREVIOUS_KEYS') ?? '',
  }),
);
