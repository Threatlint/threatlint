// The web app's entrance of the GitHub access service: callers show a ticket that the database gave the
// web gateway, not a Supabase sign-in, so this function is deployed without the check of a JWT
// (deploy/supabase/README.md). What it does is in ../threatlint-github/service.mjs, as for the desktop app.
import { createGithubService } from '../threatlint-github/service.mjs';
import { createPersonCheck } from './person-token.mjs';

Deno.serve(
  createGithubService({
    projectUrl: Deno.env.get('SUPABASE_URL') ?? '',
    secretKeys: Deno.env.get('SUPABASE_SECRET_KEYS') ?? '',
    serviceRoleKey: Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '',
    appId: Deno.env.get('THREATLINT_GITHUB_APP_ID') ?? '',
    privateKey: Deno.env.get('THREATLINT_GITHUB_APP_PRIVATE_KEY') ?? '',
    person: createPersonCheck({
      issuer: Deno.env.get('THREATLINT_WEB_SIGN_IN_ISSUER') ?? '',
      audience: Deno.env.get('THREATLINT_WEB_SIGN_IN_AUDIENCE') ?? '',
      clientId: Deno.env.get('THREATLINT_WEB_SIGN_IN_CLIENT_ID') ?? '',
    }),
  }),
);
