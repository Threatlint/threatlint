// The files of an organization's reports for the web app: callers show a ticket that the database gave the
// web gateway, and no Supabase sign-in, so this function is deployed without the check of a JWT
// (deploy/supabase/README.md). What it does is in service.mjs, which the Workbench's tests run in Node
// (web/tests/report-files-service.test.cjs).
import { createReportFilesService } from './service.mjs';

Deno.serve(
  createReportFilesService({
    projectUrl: Deno.env.get('SUPABASE_URL') ?? '',
    secretKeys: Deno.env.get('SUPABASE_SECRET_KEYS') ?? '',
    serviceRoleKey: Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '',
  }),
);
