# Supabase project for the team report library

Signed in, Threatlint Desktop (and the Workbench run with `npm start`) publishes each member's reports to one shared library in a Supabase project. Every member sees everyone's findings and reports and can download them as Markdown, PDF or Word. Only a report's owner can change or delete it. The member guide is [docs/shared-library.md](../../docs/shared-library.md). This page is for the **library owner**: the person who creates and runs the Supabase project.

How it works:

- Members sign in with an email one-time code (Supabase Auth), or with GitHub once you turn that on for the desktop releases ([step 9](#9-github-sign-in-in-the-desktop-releases)). Only the Workbench's local server talks to Supabase. The page never sees a token.
- Members read through row level security. Every write goes through a `security definer` function (an RPC), which checks the caller itself: a member, and the owner of the report. Members cannot add members, rename themselves, or write any table directly.
- Report files live in a private Storage bucket, `threatlint-reports`. Members read another member's files only for the current version of a live report.
- Threatlint hosts no server. There is no Threatlint backend between the Workbench and your project.

There are three migrations. Apply them in order:

- [migrations/0001_threatlint_shared_library.sql](migrations/0001_threatlint_shared_library.sql), the shared report library;
- [migrations/0002_threatlint_gateway_directory.sql](migrations/0002_threatlint_gateway_directory.sql), the organizations and member invitations of a Threatlint web gateway. Only the gateway reaches these, with the project's secret key ([docs/web-app.md](../../docs/web-app.md#invitations-and-organizations-in-supabase)). Apply it even if you run no gateway: it adds nothing members can reach.
- [migrations/0003_threatlint_list_reports_agent_aliases.sql](migrations/0003_threatlint_list_reports_agent_aliases.sql), which only replaces the report list function so its agent filter also lists reports published under an agent's retired id (`appsec-fp-reviewer`, now `appsec-findings-reviewer`). It changes no table, row, policy or grant. Until it is applied, the Workbench still works, but the agent filter does not list reports published before the rename.

The first two create:

| Object | Purpose |
|---|---|
| `public.threatlint_members` | Who may use the library. Only you add and remove rows. |
| `public.threatlint_reports`, `public.threatlint_findings` | The shared reports and their findings. A deleted report keeps a tombstone row, so no Workbench publishes it again. |
| `public.threatlint_*` functions | The RPCs the Workbench calls through the Data API. |
| `public.threatlint_organizations`, `public.threatlint_invitations`, `public.threatlint_invitation_tokens`, `public.threatlint_invitation_claims`, `public.threatlint_invitation_events` | The web gateway's organizations, its email invitations, each link sent (only a SHA-256 hash of its token), the accounts waiting for an administrator's approval, and the history of each invitation. Email addresses and names are encrypted by the gateway before they arrive. Rows are never deleted: an invitation ends with a status. |
| `public.threatlint_gateway_*` functions | The RPCs the web gateway calls with the secret key. Only `service_role` may run them, and from [migration 0010](#organizations-in-the-web-app-migration-0010) on also the gateway's own role. |
| schema `threatlint_private` | Helper functions. Never add it to Exposed schemas. |
| bucket `threatlint-reports` | Private. 32 MiB a file. Markdown, PDF and Word only. |

A fourth migration, [migrations/0004_threatlint_organizations.sql](migrations/0004_threatlint_organizations.sql), applied after the first three (it does not need 0003), replaces this library with GitHub sign-in and organizations; once it is applied, 0001 and 0003 refuse to run again. Do not apply it to a project members use until a Threatlint release supports it: see [step 8](#8-organizations-migration-0004). A fifth, [migrations/0005_threatlint_organization_data.sql](migrations/0005_threatlint_organization_data.sql), adds the organizations' connections and settings to it: see [Connections and settings](#connections-and-settings-migration-0005). A sixth, [migrations/0006_threatlint_organization_decisions.sql](migrations/0006_threatlint_organization_decisions.sql), adds their triage decisions: see [Triage decisions](#triage-decisions-migration-0006). A seventh, [migrations/0007_threatlint_found_counts.sql](migrations/0007_threatlint_found_counts.sql), counts how often each finding was found: see [Found counts](#found-counts-migration-0007). An eighth, [migrations/0008_threatlint_github_access.sql](migrations/0008_threatlint_github_access.sql), lets the members of a GitHub organization into the Threatlint organization it is connected to: see [Members of a GitHub organization](#members-of-a-github-organization-migration-0008). A ninth, [migrations/0009_threatlint_organization_model.sql](migrations/0009_threatlint_organization_model.sql), lets an administrator choose the organization's model: see [The organization's model](#the-organizations-model-migration-0009). A tenth, [migrations/0010_threatlint_web_organizations.sql](migrations/0010_threatlint_web_organizations.sql), is for a web app that uses the same organizations: see [Organizations in the web app](#organizations-in-the-web-app-migration-0010). An eleventh, [migrations/0011_threatlint_web_model.sql](migrations/0011_threatlint_web_model.sql), lets an administrator allow such a web app to use the organization's model, and lets only confirmed people open saved keys: see [The organization's model in the web app](#the-organizations-model-in-the-web-app-migration-0011). A twelfth, [migrations/0012_threatlint_confirmed_configuration.sql](migrations/0012_threatlint_confirmed_configuration.sql), lets only confirmed administrators in the desktop app change connections and the model: see [Who may change connections and the model](#who-may-change-connections-and-the-model-migration-0012). A thirteenth, [migrations/0013_threatlint_web_changes.sql](migrations/0013_threatlint_web_changes.sql), lets administrators make these changes in the web app too, with their own sign-in: see [An administrator's changes in the web app](#an-administrators-changes-in-the-web-app-migration-0013). A fourteenth, [migrations/0014_threatlint_sealed_reports.sql](migrations/0014_threatlint_sealed_reports.sql), encrypts the texts of the reports and ends the limits on their number: see [Sealed reports](#sealed-reports-migration-0014).

## 0. Before you start

Use a project for this library only, or one whose other users you trust with the project's Auth settings: the settings below apply to the whole project. Dashboard labels change from time to time; the paths below are the current ones.

| Setting | Where | Value |
|---|---|---|
| Data API | Project Settings → Data API | Enabled, with `public` in **Exposed schemas** |
| Sign-ups | Authentication → Sign In / Providers | **Allow new users to sign up** off |
| Anonymous sign-ins | Authentication → Sign In / Providers | **Allow anonymous sign-ins** off |
| Providers | Authentication → Sign In / Providers | Only **Email** enabled; every unused provider off |
| CAPTCHA | Authentication → Attack Protection | **Enable CAPTCHA protection** off (Threatlint cannot solve one) |
| Email sender | Authentication → Emails → SMTP Settings | Custom SMTP for a team |
| Site URL | Authentication → URL Configuration | The project's own address, and no Redirect URLs. Never the web app: [The Site URL](#the-site-url) |

The built-in email sender mails only the members of your Supabase organization's team, about 2 messages an hour. For any other address, set up custom SMTP and raise **Authentication → Rate Limits → emails sent per hour** to fit the team.

Check in the SQL editor that the project has no anonymous users and no password users:

```sql
select count(*) filter (where is_anonymous) as anonymous_users,
       count(*) filter (where coalesce(encrypted_password, '') <> '') as password_users
from auth.users;
```

Both counts should be 0. The member query in step 3 refuses such accounts anyway.

## 1. Apply the migration

Apply `0001_threatlint_shared_library.sql`, then `0002_threatlint_gateway_directory.sql`, then `0003_threatlint_list_reports_agent_aliases.sql`, as the project's `postgres` role, either way:

- **SQL editor:** open a new query, paste the whole file and run it. Then do the same with the next file.
- **Supabase MCP:** call `apply_migration` with the name `threatlint_shared_library` and the first file's content, then with `threatlint_gateway_directory` and the second's, then with `threatlint_list_reports_agent_aliases` and the third's. The MCP server must not be in read-only mode. It asks you to confirm "destructive operations" first. For the first file those are its `drop policy if exists` statements for its own policies, and the deletes and updates inside its functions; for the second, its `drop trigger if exists` statements for its own no-delete and append-only triggers, and the updates inside its functions (it has no deletes). None of them touches anything else. A client that runs without a window, such as `claude -p`, cancels that confirmation, so apply it from an interactive session. The client may also pass the `\uXXXX` escapes in the `display_name` check as the characters themselves. Both forms reject the same characters, but the recorded migration text then differs from the file by those bytes.

The migration stops with a clear error if the project has no `auth` or `storage` schema, or if it runs as a role that cannot bypass row level security. Its helper functions read `storage.objects`, so they need `postgres`. The second migration stops if the first is missing, or if the project has no `service_role` role.

You can apply each again at any time, until migration 0004 is applied ([step 8](#8-organizations-migration-0004)): from then on the first and third refuse to run. The third only replaces its function, which keeps its grants.

The repository's tests apply all three migrations, in order and twice, to a real PostgreSQL database with Supabase's API roles, `auth` and `storage` stubbed as a project has them ([web/tests/helpers/supabase-pg.cjs](../../web/tests/helpers/supabase-pg.cjs)), and check the row level security, the functions (the agent filter of the third included) and the Workbench against them. A separate suite ([web/tests/shared-library-orgs-rls.test.cjs](../../web/tests/shared-library-orgs-rls.test.cjs)) applies 0004 after them, twice, checks its organization rules and checks that the first and third then refuse. CI runs them on every pull request and on pushes to `main` and `feature/**` branches (the **PostgreSQL tests** job of [tests.yml](../../.github/workflows/tests.yml)). To run them yourself, set `THREATLINT_TEST_DATABASE_URL` to a superuser URL of a throwaway PostgreSQL on this machine (for example `postgres://postgres@127.0.0.1:5432/postgres`) and run `npm --prefix web test`; without it these tests are skipped.

The first two can be applied again too: they create only what is missing, replace their functions, drop and recreate their policies and triggers, and apply their grants again. The first also makes the bucket private again with its limits, even if someone changed them in the Dashboard.

The gateway tables of the second migration have row level security on and no policy, and every right on them is revoked from `anon`, `authenticated` and `service_role`. Not even the secret key reads or writes them through the Data API: the gateway goes through the `threatlint_gateway_*` functions, which only `service_role` may run, and from [migration 0010](#organizations-in-the-web-app-migration-0010) on also the gateway's own role. A trigger refuses every `delete` and `truncate` on them, also yours in the SQL editor, and any change to the invitation history.

Then check the result:

```sql
select public, file_size_limit, allowed_mime_types
from storage.buckets where id = 'threatlint-reports';
-- false | 33554432 | {text/markdown,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document}

select grantee, table_name, privilege_type
from information_schema.role_table_grants
where table_schema = 'public' and table_name like 'threatlint\_%'
  and grantee in ('anon', 'authenticated')
order by table_name;
-- exactly three rows: authenticated, SELECT, one for each of the three library tables (the gateway tables have none)
```

```sql
select p.proname,
       has_function_privilege('anon', p.oid, 'execute') as anon,
       has_function_privilege('authenticated', p.oid, 'execute') as authenticated,
       has_function_privilege('service_role', p.oid, 'execute') as service_role
from pg_proc p
where p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_gateway\_%'
order by p.proname;
-- one row for each threatlint_gateway function: false | false | true
```

## 2. Set up the sign-in email

Threatlint signs members in with the **code** from the email, never with a link. Corporate mail scanners such as Safe Links, Mimecast and Proofpoint open links in incoming mail. Opening the link uses up the same one-time token, and the member's code then fails.

1. **Authentication → Emails → Templates → Magic Link:** replace the whole body with a message that holds only the code. For example:

   ```html
   <h2>Your Threatlint sign-in code</h2>
   <p>Enter this code in Threatlint: <strong>{{ .Token }}</strong></p>
   <p>It expires in a few minutes. If you did not ask for it, ignore this email.</p>
   ```

   Remove every `{{ .ConfirmationURL }}` and `{{ .TokenHash }}`. Leave the Confirm signup and Invite templates alone: sign-ups are off, and you create members already confirmed.

2. **Authentication → Sign In / Providers → Email:** set **Email OTP Expiration** to between 300 and 600 seconds. Optionally, set **Email OTP Length** to 8. Threatlint accepts codes of 6 to 10 digits.

## 3. Add a member

1. Go to **Authentication → Users → Add user → Create new user**. Enter the member's email, check **Auto Confirm User**, and leave the password empty.

   Do not use **Invite**. An invited user stays unconfirmed until they open the invitation link. Until then, requesting a code fails with "Your account is not confirmed yet".

   If the member signs in to a Threatlint web gateway with GitHub, and that gateway has this project with `THREATLINT_SUPABASE_CREATE_USERS=1`, the gateway has already created this user for their verified email. Skip to the next step. See [Create Supabase users on sign-in](../../docs/web-app.md#create-supabase-users-on-sign-in).

2. In the SQL editor, give the member the name every member will see:

   ```sql
   insert into public.threatlint_members (user_id, display_name, email)
   select id, 'Alice', email from auth.users
   where email = 'alice@example.com' and email_confirmed_at is not null
     and not coalesce(is_anonymous, false) and coalesce(encrypted_password, '') = '';
   ```

3. Check that exactly **one** row was inserted. Zero rows means the account is missing, not confirmed, anonymous, or has a password. Fix the account and run the query again.

A display name has 1 to 80 characters, with no leading or trailing spaces and no control, bidirectional or invisible characters. It must also differ from every other member's name, ignoring case and full-width look-alikes. Members see each other's names and email addresses.

Rename a member, or list the members:

```sql
update public.threatlint_members set display_name = 'Alice Analyst' where email = 'alice@example.com';
select display_name, email, added_at from public.threatlint_members order by added_at;
```

## 4. Give members the project

Members need two values:

| Value | Where | Example |
|---|---|---|
| Project URL | Project Settings → Data API | `https://abcdefghijklmnopqrst.supabase.co` |
| Publishable key | Project Settings → API Keys | `sb_publishable_example` |

Neither value is a secret. The URL names the project, and the publishable key lets a client ask it for a sign-in code. Row level security and the functions protect the data. Never hand out a secret key (`sb_secret_…`) or the legacy `service_role` key. Threatlint refuses both, and either would bypass every rule above.

Distribute the values by any of these (the environment variables take precedence over `org.json`):

- the environment variables `THREATLINT_SUPABASE_URL` and `THREATLINT_SUPABASE_PUBLISHABLE_KEY`;
- `~/.threatlint/org.json`: `{"supabaseUrl": "https://abcdefghijklmnopqrst.supabase.co", "supabasePublishableKey": "sb_publishable_example"}`;
- the `org.json` bundled with a company installer;
- the organization parameter in AWS Parameter Store that setup imports with `--org-parameter` (the keys `supabaseUrl` and `supabasePublishableKey`).

An optional third value, `supabaseSignIn`, says how members sign in: `email` (the default, the email code of this library) or `github`. It is set the same ways: `THREATLINT_SUPABASE_SIGN_IN`, `"supabaseSignIn"` in `org.json`, or the organization parameter's `supabaseSignIn` key. Leave it out until GitHub sign-in is turned on ([section 9](#9-github-sign-in-in-the-desktop-releases)); members who run `npm start`, or who set this project's URL in a desktop release that carries another project, then set it to `github` themselves ([Email code or GitHub](../../docs/shared-library.md#email-code-or-github)).

A threatlint:// setup link cannot set or change these values. A project URL on a custom domain must be listed in `THREATLINT_SUPABASE_ALLOWED_HOSTS` (comma separated). Then members sign in on the desktop app's login page or, with `npm start`, from **Settings → General → Team library** ([docs/shared-library.md](../../docs/shared-library.md)).

## 5. Remove a member

Delete the membership. It takes effect on the member's very next request:

```sql
delete from public.threatlint_members where email = 'alice@example.com';
```

After that, the member reads nothing, publishes nothing, and downloads nothing through Threatlint or the API. Their Workbench may keep a refresh token, and Supabase refresh tokens never expire, but every table, function and file checks the membership on each request.

Threatlint itself never creates signed URLs; every download goes through the authenticated Storage endpoint, which applies the bucket's policies. A member can still create signed URLs by calling the Storage API directly with their own sign-in, for any file they can read. Such a URL works without a sign-in until it expires or the file is deleted, even after you remove them. It reaches only files they could already download. If that matters, delete those files, or have the reports republished so their old files are removed.

Their reports stay in the library under their name until you remove them. To remove the account and its reports as well:

1. Delete the member's files: **Storage → threatlint-reports →** the folder named after their user id → select everything → **Delete**. Or delete them through the Storage API. Never delete rows of `storage.objects` with SQL: that orphans the stored files, and Supabase refuses to delete a user who still owns Storage objects.
2. Delete the user (**Authentication → Users → … → Delete user**). This also deletes their membership, reports and findings.

To keep their reports but end every session instead, ban the user (**Authentication → Users → … → Ban user**).

## 6. Optional: refuse accounts outside your domain

Sign-ups are off, so only you create users. As defense in depth, a **Before User Created** auth hook can refuse any email outside your domain, even an account created by mistake. Replace `example\.com` with your domain:

```sql
create or replace function public.threatlint_before_user_created(event jsonb)
returns jsonb
language plpgsql
as $$
begin
  if coalesce(event -> 'user' ->> 'email', '') !~* '@example\.com$' then
    return jsonb_build_object('error', jsonb_build_object(
      'http_code', 403, 'message', 'This project accepts accounts of example.com only'));
  end if;
  return '{}'::jsonb;
end
$$;
grant execute on function public.threatlint_before_user_created(jsonb) to supabase_auth_admin;
revoke execute on function public.threatlint_before_user_created(jsonb) from public, anon, authenticated;
```

Then select it in **Authentication → Hooks → Before User Created** (Postgres function). Supabase's Auth Hooks documentation describes the current event format.

## 7. Keys, backups and limits

- **The gateway's encryption key** (`THREATLINT_SUPABASE_ENCRYPTION_KEY`, only in the gateway's `web.env`): it encrypts the invited email addresses, the names of inviters and of accounts waiting for approval, and the organization names before they reach this project. The project never holds it. Back it up with the gateway's other secrets: if it is lost, those columns cannot be read again, and the gateway answers that the invitation store is unavailable. To rotate it:
  1. Generate a new key (`openssl rand -base64 32`). Set it as `THREATLINT_SUPABASE_ENCRYPTION_KEY`, and move the old one to `THREATLINT_SUPABASE_PREVIOUS_ENCRYPTION_KEYS` (comma separated).
  2. Restart the gateway. It reads values under either key, finds an invited email under either, and seals every value again with the new key in the background.
  3. Once this query answers only the new key's id, for all five encrypted columns (the invited email and the inviter's name of each invitation, the email and name of each account that claimed one, and each organization's name), remove the old key and restart again. A rotation of many rows can take more than one start:

     ```sql
     select split_part(email_ciphertext, ':', 2) as key_id, count(*) from public.threatlint_invitations group by 1
     union all
     select split_part(invited_by_name_ciphertext, ':', 2), count(*) from public.threatlint_invitations group by 1
     union all
     select split_part(claimant_email_ciphertext, ':', 2), count(*) from public.threatlint_invitation_claims where claimant_email_ciphertext is not null group by 1
     union all
     select split_part(claimant_name_ciphertext, ':', 2), count(*) from public.threatlint_invitation_claims group by 1
     union all
     select split_part(name_ciphertext, ':', 2), count(*) from public.threatlint_organizations group by 1;
     ```
- **Invitations are never deleted.** An invitation that ends keeps its row with the status `accepted`, `revoked`, `declined`, `expired` or `withdrawn` (an email that could not be sent, with `deleted_at` set), and every link and claim with its own status. The trigger refuses a `delete` or `truncate` on these tables.

- **Publishable key:** to rotate it, create a new one in Project Settings → API Keys, distribute it, then delete the old one. Members stay signed in.
- **Project URL:** a change of project signs every Workbench out. A member's answer about sharing existing reports is asked again for the new project.
- **Refresh tokens:** they never expire. Deleting the membership (step 5) is the kill switch. Banning or deleting the user ends the session itself.
- **Backups:** deleting a report removes its findings, texts and files at once. The tombstone row keeps the id, owner, title, source kind, installation id, version, formats and times, so a republish of the same id is answered "deleted"; its label, source label, workspace and agent are cleared. Supabase's database backups (and point-in-time recovery, if enabled) still hold the deleted text for their retention period. Tell members so; the Workbench's Settings (**Settings → General → Team library**) and banner say it too.
- **Deleted reports:** tombstones stay until you purge them. They count against no quota but one: a member may have at most 20,000 rows, live and deleted, so a member who keeps publishing and deleting reports is eventually refused new ones, with a message that names their deleted reports. Purge tombstones older than 180 days (or remove one: add `and id = '<id>'`):

  ```sql
  delete from public.threatlint_reports
  where deleted_at < (extract(epoch from now() - interval '180 days') * 1000);
  ```

  A Workbench that still holds a purged report on its computer can publish it again, as a new report.
- **Time limits:** each function sets `statement_timeout = '25s'`. PostgREST 12 and later, as Supabase runs it, apply that to the request; called any other way, the caller's own timeout applies (Supabase's default for `authenticated` is 8 s). A member's publishes run one at a time: a publish that waits more than 3 s for the member's other publish (or for a report id another member is writing) stops with SQLSTATE 55P03, and one that runs past the time limit stops with 57014. Either is tried again on a later sync, never refused. To give every Data API request more time, set it on the role; this applies to the whole project:

  ```sql
  alter role authenticated set statement_timeout = '25s';
  notify pgrst, 'reload config';
  ```

- **Quotas** of this library ([migration 0004](#limits-and-organizations) has others):

  | Scope | Reports | Bytes (files plus report and finding text) | Findings |
  |---|---|---|---|
  | One member | 2,000 | 2 GiB | 100,000 |
  | The whole library | 20,000 | 20 GiB | 500,000 |

  A report has at most 5,000 findings and 32 MiB a file. A new version of a report already in the library is refused only if it grows past a quota. A member's own quotas are exact. The library's are approximate: two members publishing at the same moment are each checked without the other's report, so the library can pass a quota by about one report per member publishing at once. Your Supabase plan's database and storage limits apply as well. Find the largest owners with:

  ```sql
  select m.display_name, count(*) as reports, pg_size_pretty(sum(r.bytes)) as size
  from public.threatlint_reports r left join public.threatlint_members m on m.user_id = r.owner_id
  where r.deleted_at is null group by m.display_name order by sum(r.bytes) desc;
  ```

- **Storage:** the bucket checks its own caps, separately from the quotas above: each member's folder holds fewer than 6,100 files and less than 2 GiB + 128 MiB, counting replaced and refused files until a member's Workbench cleans them up, an hour or more after their upload. These caps are approximate under concurrent uploads: uploads of one member that run at the same moment are checked together and can pass a cap by their number times 32 MiB, after which further uploads are refused. Uploads still in progress (resumable or S3 multipart uploads) are not counted at all. A file with custom metadata (Storage's `x-metadata`) is refused, because nothing would count it. If you do not use Storage's S3 protocol, turn it off in the project's Storage settings (S3 connection).

## 8. Organizations (migration 0004)

Migration 0004 changes the library from one list of members to organizations. A person is their GitHub account. Anyone who signs in with GitHub can create an organization. Its administrators add people by GitHub account or invite them by GitHub username, and each person gets a role: administrator, analyst or viewer. Invitations by email address are sent from a Threatlint web gateway, which keeps the addresses encrypted in the tables of migration 0002; when the invited person accepts and signs in with GitHub, the gateway adds their account. Each organization has its own library. The database contract is [organizations-contract.md](organizations-contract.md).

Nothing in these tables is ever deleted. A membership, an invitation or a report ends with a status and a time and keeps its row, and a trigger refuses every `delete` and `truncate` on them, also yours in the SQL editor, even with `session_replication_role` set to `replica`. Once 0004 is applied, the introduction at the top of this page (how it works, and the table of what the migrations create), step 0's **Sign-ups** and **Providers** rows, steps 2, 3, 5 and 7 and the Troubleshooting table (but its rows that name migration 0004) describe the library it replaces, not the organizations. 0004 needs the GitHub provider instead, which is configured with the organizations release. Members sign in with GitHub only, not with an email code (see [Sign-in with GitHub only](#sign-in-with-github-only) below); administrators and analysts may delete any report of their organization, not only their own; deleting a Supabase user keeps their person, memberships and reports (only the links to the user are cleared: the person's Supabase user, and the uploader of each version they published, the one change the triggers let through on a version), the purge of deleted reports in step 7 is refused, and a deleted report keeps the texts, findings and file records of every version it had (see [Deleted reports](#deleted-reports) below).

**Do not apply it yet to a project members use.** It replaces this library's members table, reports, findings and functions. A Threatlint release without organization support can then neither sign in to the library nor publish. Apply it only when a Threatlint release whose notes say the team library uses organizations is out for the desktop app and for any web gateway that uses this project. Sign-in with GitHub is set up as part of that release.

### What happens to this library

Nothing needs emptying. On its first run, the migration moves this library's three tables into the private schema as `threatlint_private.archive_0001_members`, `archive_0001_reports` and `archive_0001_findings`, unchanged, where no member, key or function reaches them. [Migration 0014](#sealed-reports-migration-0014) encrypts their texts and email addresses. If you turned Realtime on for one of them (you added it to the `supabase_realtime` publication), it takes that table out of the publication first; a publication of every table, or of every table of schema `public`, is refused instead (see [Apply it](#apply-it)). Their files stay in the `threatlint-reports` bucket, where no policy reaches them either. Organizations start empty: nothing of this library is carried into them. Ask members to keep what they need; each Workbench keeps its own reports on its own computer.

### Apply it

Apply it after 0001, 0002 and 0003, as the project's `postgres` role, in one transaction. It does not need 0003: that one only replaces the report list of 0001, which 0004 replaces with its own (its agent filter lists reports published under an agent's retired id too).

- **SQL editor:** paste the whole file and run it. Copy it as UTF-8 text: its slug function (`threatlint_private.new_slug`) holds the range of combining accents U+0300 to U+036F, its two ends written as literal characters, which a copy in another encoding turns into other characters (on macOS, `LANG=en_US.UTF-8 pbcopy < 0004_threatlint_organizations.sql`). A wrong copy still ends in "Success", so afterwards run `select threatlint_private.new_slug('Café Müller');`: on a project with no organization of that name it must answer `cafe-muller`.
- **Supabase MCP:** call `apply_migration` with the name `threatlint_organizations` and the file's content, from an interactive session (see step 1).
- **psql:** `psql --single-transaction -v ON_ERROR_STOP=1 -f 0004_threatlint_organizations.sql`, connected as `postgres`.

None of its tables may be in Realtime's `supabase_realtime` publication. Of the tables you turned Realtime on for one by one, this library's three need nothing: the first application takes them out (see [What happens to this library](#what-happens-to-this-library)). Any other table of these migrations in the publication, such as one of 0002's invitation tables or a table of 0004 added after it was applied, stops the migration at its closing check, changing nothing, with `Verification failed: <table> is in the supabase_realtime publication`: take that table out (`alter publication supabase_realtime drop table <table>`) and apply 0004 again. A publication `FOR ALL TABLES`, or `FOR TABLES IN SCHEMA public`, would publish every table of this library and of 0002, and no table can be taken out of it, so the migration refuses it before changing anything, with a message naming the publication and what to do: for a schema, `alter publication supabase_realtime drop tables in schema public` and then `alter publication supabase_realtime add table <table>` for each table you stream; for all tables, `drop publication supabase_realtime; create publication supabase_realtime;` and then the same `add table` for each. Apply 0004 again afterwards.

It ends by checking its own grants, function settings, no-delete triggers and storage policies, and that none of its tables is in the `supabase_realtime` publication, and fails, changing nothing, if any of them is off. You can apply it again at any time until migration 0005 is applied, which it refuses to run after, and 0002 at any time. A project that took an earlier version of this file is brought up to date by applying it again. It also adds three triggers to Storage's `storage.objects`, which count uploads for the limits below: Supabase allows triggers on that table, and no index. Once it is applied, migrations 0001 and 0003 refuse to run. Check the result:

```sql
select version, applied_at from threatlint_private.schema_version;
-- 0004 | <when you applied it>
```

### Connections and settings (migration 0005)

Migration 0005 keeps what an organization has configured: its connections to GitHub, trackers, scanners and model providers, their saved secrets, and its settings. Administrators change the connections (with [migration 0012](#who-may-change-connections-and-the-model-migration-0012) only confirmed ones); analysts and viewers see them, and no page shows a secret. Threatlint no longer shows or changes the settings: what was saved stays in the database and is not used. When an administrator or analyst uses a connection, their computer receives its secrets ([Saved tokens](#saved-tokens-the-credential-service)). Apply it after 0004, as the `postgres` role, the same way: paste [0005_threatlint_organization_data.sql](migrations/0005_threatlint_organization_data.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0005_threatlint_organization_data.sql`. Without 0004 it refuses and changes nothing. It ends with the same checks as 0004, and you can apply it again at any time until migration [0009](#the-organizations-model-migration-0009) is applied, which it refuses to run after. A project that took an earlier version of this file is brought up to date by applying it again; do that, and then apply [0006](#triage-decisions-migration-0006), before the Threatlint release that needs them is out. Until then, administrators of such a project see no list of the tokens to replace after someone leaves, or one without the people who were made a viewer. Once it is applied, 0004 refuses to run, and `schema_version` has a second row, `0005`.

The database holds no key. It accepts a secret only already encrypted, and keeps nothing of one that was replaced or removed, or whose organization was deleted, but who set it and when. A database backup made before that still holds the encrypted secret, so revoke a leaked secret at the service it belongs to.

After you remove someone or make them a viewer, or someone who joined through GitHub leaves the GitHub organization, **Settings → Integrations** lists for administrators the secrets that person's computer received and that are still in use. Create a new one at the service and revoke the old one there, then save the new one in Threatlint. Removing a connection in Threatlint does not revoke its token. The list leaves out what was replaced or removed since; to see everything a person's computer received, also for an address that changed:

```sql
select p.login, r.name as connection, s.name as secret, c.received_at, s.ended_at
from threatlint_private.integration_secret_receipts c
  join threatlint_private.integration_secrets s on s.id = c.secret_id
  join threatlint_private.integrations i on i.id = s.integration_id
  join threatlint_private.integration_revisions r
    on r.integration_id = i.id and r.revision = i.revision
  join threatlint_private.people p on p.github_id = c.github_id
where p.login = 'octocat'
order by c.received_at;
```

### Saved tokens: the credential service

Until this is set up, an organization can save its connections but no tokens, passwords or keys. The credential service is one Edge Function, `threatlint-credentials`. It holds the key that encrypts them, and the database holds only the encrypted text, so neither is enough alone. You need the [Supabase CLI](https://supabase.com/docs/guides/local-development/cli/getting-started), signed in (`supabase login`) as someone who may deploy to the project, and this repository.

1. Apply migration 0005, as above.
2. Make a key: 32 random bytes, in base64. Write it to a file outside the repository, so that it stays out of your shell history:

   ```sh
   node -e "require('node:fs').writeFileSync(process.argv[1], 'THREATLINT_CREDENTIALS_KEY=' + require('node:crypto').randomBytes(32).toString('base64') + '\n', { flag: 'wx', mode: 0o600 })" ../threatlint-credentials.env
   ```

3. Store it in the project, then deploy the function, both from the root of this repository, with your project's reference for `<ref>`:

   ```sh
   supabase secrets set --env-file ../threatlint-credentials.env --remote=<ref>
   supabase functions deploy threatlint-credentials --remote=<ref> --workdir deploy --use-api
   ```

   Each command names the project and asks before it changes anything: answer `y`, as Enter alone means no. Go on only when both have reported success.

   `--use-api` bundles the function at Supabase, so you need no Docker. These are the options of CLI 3.8; an older CLI without `--remote` takes `--project-ref <ref>` instead.

4. Keep the key in your password manager and delete the file. Without the key, every saved token has to be entered again.

Leave the function's JWT verification on, which is the default. In Threatlint, load **Settings → Integrations** again: the token fields can be filled in now.

**Change the key.** Put the new one in `THREATLINT_CREDENTIALS_KEY` and the old one in `THREATLINT_CREDENTIALS_PREVIOUS_KEYS` (several are separated by commas), and set both. New tokens use the new key; older ones stay readable while their key is listed. After a leak, revoke the tokens at their services too: a new key does not protect a copy that somebody already has.

If someone put a token or password into a field that is no secret, such as the username, or into the connection's name, every member can read it, also after the field was corrected or the connection removed: **History** keeps what it was. Revoke it at the service it belongs to first; removing it here does not make it safe again. Then have an administrator correct the field, or remove the connection, and find the connection's id and the field:

```sql
select i.id, r.name as connection, f.name as field, i.deleted_at
from threatlint_private.integrations i
  join threatlint_private.organizations o on o.id = i.org_id
  join threatlint_private.integration_revisions r
    on r.integration_id = i.id and r.revision = i.revision
  join threatlint_private.integration_fields f on f.integration_id = i.id
where o.slug = 'acme'
group by i.id, r.name, f.name
order by r.name, f.name;
```

Run this in the SQL editor, with `<connection id>` and `<field>` replaced (`name` for the connection's name), in one transaction. It turns the triggers that keep earlier values unchanged off and on again, and changes what that field was before; every row stays. What a connection has now stays too, unless it was removed:

```sql
begin;
alter table threatlint_private.integration_fields disable trigger integration_fields_append_only;
alter table threatlint_private.integration_revisions disable trigger integration_revisions_append_only;
update threatlint_private.integration_fields f set value = 'Redacted'
from threatlint_private.integrations i
where i.id = '<connection id>' and f.integration_id = i.id and f.name = '<field>'
  and (f.revision < i.revision or i.deleted_at is not null);
update threatlint_private.integration_revisions r set name = 'Redacted'
from threatlint_private.integrations i
where i.id = '<connection id>' and r.integration_id = i.id and '<field>' = 'name'
  and (r.revision < i.revision or i.deleted_at is not null);
alter table threatlint_private.integration_revisions enable always trigger integration_revisions_append_only;
alter table threatlint_private.integration_fields enable always trigger integration_fields_append_only;
commit;
```

Database backups made before still hold the text for their retention period.

### Triage decisions (migration 0006)

Migration 0006 keeps what an organization decided about the findings of its reports: the decision, who made it and when, the reason and the evidence. Administrators and analysts decide; viewers read. Apply it after 0005, as the `postgres` role, the same way: paste [0006_threatlint_organization_decisions.sql](migrations/0006_threatlint_organization_decisions.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0006_threatlint_organization_decisions.sql`. Without 0005 it refuses and changes nothing. It ends with the same checks, and `schema_version` then has a row `0006`. You can apply it again at any time, and 0005 until [0009](#the-organizations-model-migration-0009) is applied, and a project that took an earlier version of either is brought up to date by that. Once [0014](#sealed-reports-migration-0014) is applied, apply 0006 only [together with it](#applying-older-migrations-again).

Reasons and quotes of evidence may hold source code. They are stored as they are, also with [migration 0014](#sealed-reports-migration-0014) ([why](organizations-contract.md#what-is-stored-as-it-is)), and a decision is never changed or deleted. Someone who writes a secret into one has to revoke it at the service it belongs to.

### Found counts (migration 0007)

Migration 0007 counts in how many reports of an organization a finding was found: `found_count`, a column of `threatlint_private.found_findings`. It is 1 the first time and goes up by one for each other report that has the finding again. Publishing a report again does not count twice, and deleting a report takes its findings back. Members see it as **Times found** in **Findings** and as metrics in **Metrics**. [The contract](organizations-contract.md#13-found-counts-migration-0007) says which finding is the same one.

Apply it after 0006, as the `postgres` role, the same way: paste [0007_threatlint_found_counts.sql](migrations/0007_threatlint_found_counts.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0007_threatlint_found_counts.sql`. Without 0006 it refuses and changes nothing. It counts the reports that are there already, and nobody can publish or delete a report while it runs. `schema_version` then has a row `0007`. You can apply it and 0006 again at any time, and 0005 until [0009](#the-organizations-model-migration-0009) is applied; it then works every count out again. Once [0014](#sealed-reports-migration-0014) is applied, apply 0006 and 0007 only [together with it](#applying-older-migrations-again).

It keeps a SHA-256 hash of each finding's workspace, rule (or title) and file, which no API role can read. A hash can confirm a guess of what it was made from. After you removed the texts of a deleted report [as below](#deleted-reports), replace its hashes too, in one transaction, with `<org_id>` and `<report id>` replaced. Every row stays:

```sql
begin;
alter table threatlint_private.finding_keys disable trigger finding_keys_append_only;
update threatlint_private.found_findings c
set finding_key = encode(sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 'hex')
where c.org_id = '<org_id>' and c.found_count = 0 and c.finding_key in (
  select k.finding_key from threatlint_private.finding_keys k
  where k.org_id = c.org_id and k.report_id = '<report id>'
);
update threatlint_private.finding_keys k
set finding_key = encode(sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 'hex')
where (k.org_id, k.report_id) in (
  select r.org_id, r.id from public.threatlint_reports r
  where r.org_id = '<org_id>' and r.id = '<report id>' and r.deleted_at is not null
);
alter table threatlint_private.finding_keys enable always trigger finding_keys_append_only;
commit;
```

### Members of a GitHub organization (migration 0008)

With this, an organization in Threatlint can be connected to one GitHub organization. Everybody who is a member there gets in when they sign in to the desktop app, without an invitation, as an administrator unless the person who connects it chooses a lower role. Somebody who leaves the GitHub organization loses the access again. The web app keeps its own organizations by default. It can [use these instead](../../docs/web-app.md#organizations-in-supabase), with [migration 0010](#organizations-in-the-web-app-migration-0010).

It has three parts: migration 0008, a GitHub App that you register once for the whole project, and the Edge Function `threatlint-github`, which holds the App's private key. The other functions of this project can read that key too, as Supabase gives a project's secrets to all of them; only `threatlint-github-web` ([migration 0010](#organizations-in-the-web-app-migration-0010)) uses it. The App can read who is a member of an organization that installed it, and nothing else: no code, no repository. It is neither the OAuth App of [GitHub sign-in](#9-github-sign-in-in-the-desktop-releases) nor the App that connects repositories ([docs/github-app.md](../../docs/github-app.md)); do not reuse either.

**Apply the migration.** Apply it after 0007, as the `postgres` role, the same way: paste [0008_threatlint_github_access.sql](migrations/0008_threatlint_github_access.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0008_threatlint_github_access.sql`. Without 0007 it refuses and changes nothing, and so it does after 5 seconds when the project is too busy: apply it again. `schema_version` then has a row `0008`. Use 0005, 0006 and 0007 from the same version of this repository when you apply them again: earlier copies refuse to run after 0008. 0005 can be applied again until [0009](#the-organizations-model-migration-0009) is. Once [0014](#sealed-reports-migration-0014) is applied, apply 0006, 0007 and 0008 only [together with it](#applying-older-migrations-again). Until the function below is set up too, members notice nothing.

**Register the App.** On GitHub, as an owner of the organization that is to own the App. Choose one without an IP allow list (see **IP allow lists** below):

1. Click your profile picture, **Your organizations**, then **Settings** next to that organization, and in the sidebar **Developer settings → GitHub Apps → New GitHub App**.
2. Fill in the form:

   | Field | Enter |
   |---|---|
   | GitHub App name | A name of at most 34 characters that no other App has, such as `Threatlint for Acme`. The owners who install it see it. |
   | Homepage URL | The address of your Threatlint page or repository |
   | Callback URL, Setup URL | Leave empty |
   | Request user authorization (OAuth) during installation, Enable Device Flow | Off |
   | Webhook → Active | Off |
   | Permissions → Organization permissions → Members | **Read-only** |
   | Every other permission | **No access** |
   | Where can this GitHub App be installed? | **Any account**, so that other organizations can install it. **Only on this account** is enough if only the organization that owns the App will use it. |

3. Click **Create GitHub App** and note the **App ID**, a number, on the page that opens. The Client ID does not work here.
4. Open **Credentials → Key pairs** in the App's sidebar and click **New key** (in older versions of the page: **Private keys → Generate a private key**). The browser downloads a `.pem` file. Move it out of any repository.

**Store the App's ID and key, and deploy the function.** You need the Supabase CLI, signed in, as for the [credential service](#saved-tokens-the-credential-service). Run all of it from the root of this repository.

1. Write both values to a file outside the repository, with your App ID and the path of the `.pem` file in place of the two in angle brackets. The command puts the key on one line, in base64:

   ```sh
   node -e "const fs = require('node:fs'); const [id, pem, out] = process.argv.slice(1); fs.writeFileSync(out, 'THREATLINT_GITHUB_APP_ID=' + id + '\nTHREATLINT_GITHUB_APP_PRIVATE_KEY=' + fs.readFileSync(pem).toString('base64') + '\n', { flag: 'wx', mode: 0o600 })" "<App ID>" "<path of the .pem file>" ../threatlint-github.env
   ```

2. Store them in the project, then deploy the function, with your project's reference for `<ref>`:

   ```sh
   supabase secrets set --env-file ../threatlint-github.env --remote=<ref>
   supabase functions deploy threatlint-github --remote=<ref> --workdir deploy --use-api
   ```

   Each command names the project and asks before it changes anything: answer `y`, as Enter alone means no. Go on only when both have reported success.

3. Delete `threatlint-github.env` and the `.pem` file. You need no copy: if the key is ever lost, make a new one.

Leave the function's JWT verification on, which is the default. The function takes the project's address and secret key from Supabase itself; you set neither.

**Check it.** In the desktop app, signed in as an administrator of an organization who did not join it through GitHub, open **Settings → Access**. The block **GitHub organization** appears, and its install link opens the page of your App on GitHub. Then connect an organization you own: install the App there, enter its name and connect it. Let another member of it sign in, and look at what was recorded:

```sql
select at, actor, org_id, kind, subject_github_id, role, reason
from threatlint_private.events
where kind like 'github\_%' or kind in ('member_joined', 'member_left_github')
order by id desc limit 50;
```

If the block does not appear, the function or the migration is missing, or the function cannot use its settings: an App ID that is not a number, a key that is not a whole PEM file, or a key that GitHub no longer takes. What the function itself writes to its log (**Edge Functions → threatlint-github → Logs**) names no person, token or key, so it does not say which of these it is.

The repository's tests run the function against a GitHub and a database in memory. What cannot be tested there was checked on 27 December 2026 on the project of the desktop releases, with a GitHub organization made for it and two people: registering and installing the App, `supabase secrets set`, the deployment, JWT verification in front of the function (someone signed out gets a 401), and the answers of the real GitHub. As this section says:

- The second person got in as an administrator without an invitation, and saw the connection without **Disconnect**.
- A second Threatlint organization could not be connected to the same GitHub organization, but could once the first had disconnected.
- Removed from the GitHub organization, the person was out within 8 minutes. As a member there again, they got back in.
- With the App suspended, the person was out within 8 minutes, and the administrator's settings said why. After the suspension ended, they were back within about 6 minutes.
- Removed in Threatlint, the person stayed out after another check, although still a member on GitHub.
- Invited after that as a viewer, the person stayed a member when the organization was disconnected.

Not checked on a real project yet: uninstalling the App, a pause because GitHub does not answer, more than one connected GitHub organization at a time, and an IP allow list. If one of your organizations has an IP allow list, try it on a throwaway project first, beside one without: install the App in both and see that the members of the other one still get in.

**What members notice.**

- They are matched by their GitHub account number. Outside collaborators, people whose invitation on GitHub is still open and billing managers do not get in.
- Who joined through GitHub as an administrator can do what administrators do, except delete the organization, change the connection to GitHub, or make somebody an administrator who did not join through GitHub. At least one administrator who was added or invited, or who created the organization, always stays.
- Somebody whom an administrator removed, or who left or declined, is not let in again by signing in; an administrator can invite them. A role that an administrator set stays, too.
- Memberships are checked while members use the desktop app. An organization's people who left GitHub are found within minutes while somebody there is online. Access that nobody confirmed for an hour pauses until GitHub confirms it again; when GitHub was asked and does not answer, it goes on for up to 24 hours. A pause removes nobody.
- When an owner uninstalls or suspends the App on GitHub (**organization Settings → GitHub Apps → Configure**), everybody who joined through it loses the access. After a suspension ends they get in again at their next check, which can take a few minutes as the function keeps GitHub's answer about the App for up to 5; after an uninstall the organization has to be connected again. The people who were added or invited stay.
- When somebody left, **Settings → Integrations** lists the tokens their computer received, as after a removal ([Connections and settings](#connections-and-settings-migration-0005)).

**A GitHub organization that is connected elsewhere.** A GitHub organization is connected to one Threatlint organization at a time. If somebody connected yours to another one, uninstall the App on GitHub, install it again and connect: that ends the other connection and the access of everybody who joined through it.

**IP allow lists.** An organization on GitHub that has an IP allow list refuses requests from other addresses, also those of an installed App. Supabase Edge Functions have no fixed addresses by default, so such an organization cannot be connected, and one that turns the list on later has its automatic memberships paused. **Settings → Access** then says that GitHub does not let Threatlint read the members. Invite the people of such an organization instead; do not ask its owners to open the list for all addresses.

The organization that owns the App should have no IP allow list either: GitHub can then refuse the list of the App's installations, for which the function asks as the App. The function asks for each connected organization's installation alone in that case, at most once in 5 minutes for each running copy of the function, or again when GitHub refuses a question about its members. That takes more requests; when less than half of the App's are left, they are kept for the organizations with members to check. The members of an organization whose own installation GitHub refuses too are paused after a while, and its administrators see that GitHub does not let Threatlint read the members.

**Change the key.** Do this after a leak at once, and whenever you like: GitHub's keys do not expire, and an App can have several.

1. Make a new key on the App's page, as above, and leave the old one there.
2. Write the file again with the new key and run the `supabase secrets set` command above. Answer `y` when it asks, as Enter alone means no, and go on only when it has reported success. The function needs no new deployment.
3. After a few minutes, check that **Settings → Access** still shows the block, and that **Check for invitations** in the organization's menu finishes without a message that GitHub could not be asked. Then delete the old key on the App's page, and the two files.

After a leak, delete the old key right after step 1 (GitHub does not delete an App's only key). Until the new one is stored, nobody new gets in and nobody is removed.

**Another App.** Keep the App you have. A connection belongs to the App it was made with: if you set the ID of another one, the function no longer asks about the connections made before, the memberships they gave pause, and each organization has to disconnect and connect again.

**Turn it off.** For one organization, an administrator who did not join through GitHub disconnects it in **Settings → Access**, or an owner on GitHub uninstalls the App. For the whole project, delete the function in the Dashboard (**Edge Functions → threatlint-github**), then remove the stored values: `supabase secrets unset THREATLINT_GITHUB_APP_ID THREATLINT_GITHUB_APP_PRIVATE_KEY --remote=<ref>`. GitHub does not delete an App's only key: to make it useless, make a new one there, delete the old one, and delete the downloaded file. From then on nobody joins through GitHub, and within an hour the memberships that came from it pause. Nobody is removed, and people who were added or invited notice nothing. The connections stay recorded: deploy the function again with a new key, and the memberships continue. Leave migration 0008 applied. Do not delete the App itself on GitHub unless this is to end for good, as a new App means connecting every organization again.

### The organization's model (migration 0009)

Migration 0009 lets an administrator choose which model an organization reviews with: in **Settings → Integrations**, a connection to a model service names its model, and one of these connections is the organization's choice. Every member sees it. Each person can still use a model of their own.

Apply it after 0008, as the `postgres` role, the same way: paste [0009_threatlint_organization_model.sql](migrations/0009_threatlint_organization_model.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0009_threatlint_organization_model.sql`. Without 0008 it refuses and changes nothing. If the project took an earlier version of 0005, apply the current 0005 first: 0005 refuses to run once 0009 is applied, because it would bring back functions that 0009 replaced. It ends with the same checks, and `schema_version` then has a row `0009`. You can apply it, 0006, 0007 and 0008 again at any time. With [0014](#applying-older-migrations-again) applied, 0006, 0007 and 0008 only together with it. It changes no connection and chooses nothing.

Until it is applied, no model can be chosen for the organization, and everything else works as before. The choice ends when its connection is removed, is turned off, or loses its model or its key, and no other connection takes its place. Threatlint releases from before 0009 do not know the model of a connection: when an administrator saves a model connection with one, its model is lost, and so is the choice. Update every administrator's app first.

To see who chose what, and when:

```sql
select m.set_at, p.login, r.name as connection, f.value as current_model
from threatlint_private.organization_models m
  join threatlint_private.people p on p.github_id = m.set_by
  left join threatlint_private.integrations i on i.id = m.integration_id
  left join threatlint_private.integration_revisions r
    on r.integration_id = i.id and r.revision = i.revision
  left join threatlint_private.integration_fields f
    on f.integration_id = i.id and f.revision = i.revision and f.name = 'model'
where m.org_id = '<org_id>'
order by m.id desc;
```

### Organizations in the web app (migration 0010)

Migration 0010 is the database's part of using these organizations in the web app too: one list of organizations for both apps. Apply it if your web app [uses these organizations](../../docs/web-app.md#organizations-in-supabase); nothing else needs it. It changes nothing for the desktop app.

It adds what the web gateway may ask: what somebody's access to an organization is at this moment, the connection with a GitHub organization, and **tickets**. The web app has no Supabase sign-in of a person, so the [function of 0008](#members-of-a-github-organization-migration-0008) could not know who asks. A ticket of the database tells it: good once, for a minute, for one person and one action. The migration also lets the role `threatlint_gateway` call the functions for invitations by email, so that a gateway needs no secret key of the project for them.

**Apply the migration.** Apply it after 0009, as the `postgres` role, the same way: paste [0010_threatlint_web_organizations.sql](migrations/0010_threatlint_web_organizations.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0010_threatlint_web_organizations.sql`. Without 0009 it refuses and changes nothing. It ends with the same checks, and `schema_version` then has a row `0010`. You can apply it again at any time, and 0002 and 0006 to 0009 after it. With [0014](#applying-older-migrations-again) applied, 0006, 0007 and 0008 only together with it.

**Deploy the web app's function.** `threatlint-github-web` does the same as `threatlint-github`, with the same App and key, which it finds in the project's secrets. Set up [that one](#members-of-a-github-organization-migration-0008) first.

1. To connect a GitHub organization, the person has to be there: the function wants a sign-in to the web app from the last five minutes, and checks it with the web app's Auth0 tenant. Tell it which tenant, API and application that is. They are the values the gateway has as `AUTH0_DOMAIN`, `AUTH0_AUDIENCE` and `AUTH0_CLIENT_ID`, and no secrets. The issuer is the domain with `https://` before it and a slash at the end:

   ```sh
   supabase secrets set THREATLINT_WEB_SIGN_IN_ISSUER=https://<domain>/ THREATLINT_WEB_SIGN_IN_AUDIENCE=<audience> THREATLINT_WEB_SIGN_IN_CLIENT_ID=<client ID> --remote=<ref>
   ```

   Without them the function still checks who is a member, but connects nothing.

2. Deploy it, from the root of this repository:

   ```sh
   supabase functions deploy threatlint-github-web --no-verify-jwt --remote=<ref> --workdir deploy --use-api
   ```

   Both commands name the project and ask before they change anything: answer `y`, as Enter alone means no. Go on only when each has reported success.

`--no-verify-jwt` is right for this function, for `threatlint-credentials-web` ([migration 0011](#the-organizations-model-in-the-web-app-migration-0011)) and for `threatlint-report-files-web` ([migration 0015](#reports-in-the-web-app-migration-0015)) only: their callers have a ticket, or the person's own sign-in to the web app, and no JWT of Supabase. This one refuses whatever comes without a valid ticket before it asks GitHub anything. Never use the option for `threatlint-github` or `threatlint-credentials`.

The repository's tests run the function against a GitHub, a database and a sign-in service in memory, so try it once in your project: connect a GitHub organization made for that, let a second account that is a member of it sign in to the web app, and take that account out of the GitHub organization again.

**Turn it off.** Delete the function in the Dashboard (**Edge Functions → threatlint-github-web**). The desktop app and the connections do not notice. Leave the migration applied.

### The organization's model in the web app (migration 0011)

Migration 0011 does two things:

- **An administrator can allow the web app to use the organization's model.** It is off until they do, for each organization. The web app's server then receives the key of that one connection for each review. It gets no other saved key.
- **Only a confirmed role opens saved keys**, in both apps. Until now, whoever had the web gateway's login could make themselves an administrator and then open every saved key in the desktop app. A role of administrator or analyst that is given in the web app, or made higher in either app, now has to be confirmed by an administrator first: in the desktop app, or with [migration 0013](#an-administrators-changes-in-the-web-app-migration-0013) in the web app too. Until then the person can do everything else that the role allows, except, with [migration 0012](#who-may-change-connections-and-the-model-migration-0012), change connections and the model.

Apply it to every project that has migration 0010, also when no organization will use its model on the web: the second part closes a gap.

**First set the [Site URL](#the-site-url).** Both parts take a Supabase sign-in as proof that the person is in the desktop app. While the Site URL is the web app, whoever breaks into its server can get such a sign-in of a member who opens the web app, and then neither part holds.

**Before you apply it**, let the administrators update the desktop app to a release that has this. An older one shows no **Confirm** button, and tells people who are not confirmed only that their role does not allow it.

**Apply the migration.** Apply it after 0010, as the `postgres` role, the same way: paste [0011_threatlint_web_model.sql](migrations/0011_threatlint_web_model.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0011_threatlint_web_model.sql`. Without 0010 it refuses and changes nothing, and so it does after 5 seconds when the project is too busy: apply it again. It ends with the same checks, and `schema_version` then has a row `0011`. You can apply it again at any time, and 0002 and 0006 to 0010 after it. With [0014](#applying-older-migrations-again) applied, 0006, 0007 and 0008 only together with it. Use 0009 from the same version of this repository: an earlier copy can refuse to run after 0011.

**Confirm people.** Nothing recorded through which app a role was given. So administrators and analysts who were added, invited or given a higher role since you applied 0010 start as not confirmed, those of the desktop app too. So do those who joined through a GitHub organization that was connected since then. They cannot use saved connections until somebody confirms them. This lists them. It only reads:

```sql
select o.slug, p.login, m.github_id, m.role, m.added_at
from threatlint_private.memberships m
  join threatlint_private.organizations o on o.id = m.org_id
  left join threatlint_private.people p on p.github_id = m.github_id
where o.deleted_at is null and m.ended_at is null and m.accepted_at is not null
  and not threatlint_private.has_confirmed_role(m.org_id, m.github_id)
order by o.slug, m.added_at;
```

An administrator of the organization confirms them in the desktop app, or with [migration 0013](#an-administrators-changes-in-the-web-app-migration-0013) in the web app too, under **Settings → Access**. They have to be confirmed themselves, and not be in only through GitHub. Tell them to ask each person for the number of their GitHub account and to compare it with the one in the question, without reading that one out: the name and username may be only what the web app said. The person sees their number in both apps at their own name under **Settings → Access**, in the desktop app also at the top right when they point at their name, and as `id` at `api.github.com/users/<username>`. When an organization has no such administrator, you confirm one with the statement in the contract, [When nobody can confirm](organizations-contract.md#17-the-organizations-model-on-the-web-and-confirmed-roles-migration-0011).

People who join through a GitHub organization are confirmed without anybody's step only when a confirmed administrator connected it in the desktop app, or in the web app since [migration 0013](#an-administrators-changes-in-the-web-app-migration-0013). Two cases need more:

- **It was connected in the web app before migration 0013, by somebody who was not confirmed, or since you applied 0010.** Confirm each person who joins, or have a confirmed administrator disconnect it and connect it again in the desktop app: that counts for those who join from then on. Everybody who is in only through GitHub is out in between.
- **Its role was made higher in the web app before migration 0013, or by somebody who was not confirmed.** Confirm each person who joins, or have a confirmed administrator lower that role and raise it again in the desktop app.

Somebody whose role an administrator had set by hand, and who leaves the GitHub organization and comes back, keeps that role and has to be confirmed again.

**Deploy the web app's function.** Only organizations that use their model on the web need it. `threatlint-credentials-web` opens the key of an allowed model for the web gateway, which shows a ticket of the database: good once, for a minute, for one person and one model. It uses the key of the [credential service](#saved-tokens-the-credential-service), which it finds in the project's secrets, so set up that one first. There is nothing to set for this. The version of this repository also makes the [changes of administrators](#an-administrators-changes-in-the-web-app-migration-0013): deploy it only in the order given there. From the root of this repository:

```sh
supabase functions deploy threatlint-credentials-web --no-verify-jwt --remote=<ref> --workdir deploy --use-api
```

The command names the project and asks before it changes anything: answer `y`, as Enter alone means no. `--no-verify-jwt` is right here, as for `threatlint-github-web`: the function refuses whatever comes without a valid ticket or sign-in.

**Update the web server** to this release. First set `THREATLINT_SUPABASE_SECRET_KEY` to nothing and `THREATLINT_SUPABASE_CREATE_USERS=0` in its settings, or it does not start. Until it is updated, the web app shows neither the model nor who is not confirmed.

The repository's tests run the migration on PostgreSQL and the function in Node, not on Supabase. So try it once in your project, with an organization and a model key made for that: allow the model in the desktop app under **Settings → Integrations**, run a small review in the web app, choose **Stop using it on the web** there, and see that the next review is refused.

**Turn it off.**

- For one organization: an administrator chooses **Stop using it on the web** in the web app under **Settings → General**, or clears **Also use it on the web** in the desktop app. That works while the organization is suspended too.
- For the whole project: delete the function in the Dashboard (**Edge Functions → threatlint-credentials-web**). No new review on the web gets a key then. The desktop app does not notice.

A set of reviews that runs has the key already and keeps it in memory until it ends. Restart the web gateway to end those as well. Leave the migration applied: without it, roles given in the web app would open saved keys again.

**After a leak** of the gateway's login or its server, every key that was allowed on the web counts as leaked, whether it was used or not: see [Connect the web gateway](#connect-the-web-gateway), steps 7 and 8.

### Who may change connections and the model (migration 0012)

Members' desktop apps send source code and findings where the organization's connections say. Until migration 0012, whoever had the web gateway's login could change these connections, in the name of any administrator or with an account that they made one. Then members' apps would send their work to an address or an account of that person. **Apply it to every project that has migration 0010.**

Since 0012 only an administrator whose role is [confirmed](#the-organizations-model-in-the-web-app-migration-0011) changes connections, their default, the organization's model and settings, and only in the desktop app. That includes removing a connection. Any administrator can still end the model on the web. [Migration 0013](#an-administrators-changes-in-the-web-app-migration-0013) then opens the same changes in the web app, but not to the gateway's login: apply 0012 first.

On a computer where somebody has not used the desktop app yet, it opens the organization that they opened last. Since 0012 only their own desktop app sets that, not the web app: otherwise the gateway's login could make it an organization of a stranger, with the same name and a model of the stranger.

**Apply the migration.** Apply it after 0011, as the `postgres` role, the same way: paste [0012_threatlint_confirmed_configuration.sql](migrations/0012_threatlint_confirmed_configuration.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0012_threatlint_confirmed_configuration.sql`. Without 0011 it refuses and changes nothing. You can apply it while people work: it waits for the requests that have begun, and new ones wait for it. When one takes longer than 5 seconds, or somebody is signing in at that moment, it fails (`lock timeout` or `could not obtain lock`) and changes nothing: apply it again. It ends with a check of its functions, and `schema_version` then has a row `0012`. The first time, it also forgets which organization each person opened last, because the gateway could set that too: a desktop app on a new computer then asks once which one to open. You can apply it again at any time, and 0002 and 0006 to 0011 after it. With [0014](#applying-older-migrations-again) applied, 0006, 0007 and 0008 only together with it. No app and no function has to be updated for it. **Once you have applied 0013, applying 0012 again stops the changes in the web app**: that is the way to turn them off, and 0013 again turns them on.

**If it fails again and again**, a connection of the web gateway may hold a transaction open. End its connections, and apply the migration right after. The web gateway connects again by itself:

```sql
select pg_terminate_backend(pid) from pg_stat_activity where usename = 'threatlint_gateway';
```

If it still fails, cut the gateway off first, with steps 2 and 3 under [Connect the web gateway](#connect-the-web-gateway).

An administrator who is not confirmed is told so when they change a connection. When an organization has no confirmed administrator, nobody there can change one: [confirm people](#the-organizations-model-in-the-web-app-migration-0011) first.

**Look at what was changed before.** The migration changes no connection, choice or setting, so a connection that a stranger saved stays in use until you find it. Look after you applied it: then no change made without its rule can still be on its way. This lists every change since you applied 0010, the newest first. It only reads:

```sql
select e.at, o.slug, e.kind, p.login as by_name, e.actor as github_number,
  i.provider, r.name as connection, e.reason as setting_or_secret,
  i.deleted_at is null and r.enabled as in_use,
  (select string_agg(f.name || ' = ' || f.value, ', ' order by f.name)
    from threatlint_private.integration_fields f
    where f.integration_id = i.id and f.revision = i.revision) as goes_to_now
from threatlint_private.events e
  join threatlint_private.organizations o on o.id = e.org_id
  left join threatlint_private.people p on p.github_id = e.actor
  left join threatlint_private.integrations i on i.id = e.integration_id
  left join threatlint_private.integration_revisions r
    on r.integration_id = i.id and r.revision = i.revision
where o.deleted_at is null
  and e.kind in ('integration_saved', 'integration_secret_set', 'integration_default_set',
    'integration_removed', 'organization_model_set', 'organization_model_cleared', 'setting_set')
  and e.at >= (select v.applied_at from threatlint_private.schema_version v where v.version = '0010')
order by e.id desc;
```

`goes_to_now` is what the connection says today, and `in_use` whether it is there and turned on; both are empty for a setting. A name in `by_name` proves nothing: the gateway could name any administrator. So ask each of them, in person or by phone, whether they made these changes, and compare the address and the account with what they expect. A new key (`integration_secret_set`) matters as much as a new address: with somebody else's key, the work goes to that person's account.

**When nobody knows a change:**

1. Have a confirmed administrator remove that connection in the desktop app, under **Settings → Integrations**, and create it anew with a new key. Correcting only its address is not enough. Then have them choose the default and the organization's model again. For a change of the default or the model alone, choosing again is enough.
2. Count what was sent there since as disclosed: source code for a model service, findings for a tracker. This lists who used a connection with a saved key since then, at most once an hour for each person. For one without a key nothing is recorded:

   ```sql
   select e.at, p.login, r.name as connection, e.reason as used_for
   from threatlint_private.events e
     join threatlint_private.integrations i on i.id = e.integration_id
     join threatlint_private.integration_revisions r
       on r.integration_id = i.id and r.revision = i.revision
     left join threatlint_private.people p on p.github_id = e.actor
   where e.kind = 'credential_used' and r.name = '<connection>'
   order by e.id desc;
   ```

3. A setting (`setting_set`) is not used by a current release. Have everybody update who still has one from before the [organization's model](#the-organizations-model-migration-0009).
4. Somebody had the gateway's login, or the account of an administrator. Cut the gateway off as in [Connect the web gateway](#connect-the-web-gateway), and look there at who was added.

Leave the migration applied.

### An administrator's changes in the web app (migration 0013)

With migration 0013 a confirmed administrator can do in the web app what they do in the desktop app: change connections and the organization's model, allow that model on the web, add, invite and confirm people, and connect a GitHub organization so that its members are confirmed. Both apps show in which of them a change was made, who removed a connection and who confirmed whom.

The gateway's database login still can do none of this. The web server sends the administrator's own sign-in along with a change. The Edge Function `threatlint-credentials-web` checks that sign-in with the web app's Auth0 tenant and takes it for at most eight hours. After that the person signs in again. `threatlint-github-web` still wants one of the last five minutes.

**What you accept with it:** whoever breaks into the web server can use the sign-ins of the administrators who signed in during the last eight hours, or sign in while they are there. In their names they can point connections at an address of their own and confirm an account of their own. If you do not want that, do not apply 0013 and leave the function as it is. The web app then says that these changes are not set up.

**Turn it on.** Both apps keep working after each step. Between steps 3 and 5 the web app shows the buttons and refuses the changes, so do these in one go. Deploy the functions last: from then on a sign-in alone counts, and by then no page may come from the old web server.

1. Take a release that has this and in which the web server delivers the page itself: it has the file `web/lib/routes/page-files.cjs`. Without that file the process that runs a person's reviews delivers the page and can redirect its requests, so it could make changes in an administrator's name: do not go on with such a release. When the release goes to `main`, it also publishes the desktop app, which works with the project as it is.
2. In the Dashboard, look under **Edge Functions → Secrets** that `THREATLINT_WEB_SIGN_IN_ISSUER`, `THREATLINT_WEB_SIGN_IN_AUDIENCE` and `THREATLINT_WEB_SIGN_IN_CLIENT_ID` are there. Connecting a GitHub organization in the web app needs them already. If one is missing, set it as under [Organizations in the web app](#organizations-in-the-web-app-migration-0010).
3. Update the web server as usual ([web deployment](../../docs/web-vps-deployment.md)). **If that fails or rolls back, stop here.** The update script also installs the unit file of the release. `systemctl show threatlint-web -p LimitCORE` has to answer `LimitCORE=0`: a crash must not write the sign-ins in its memory to the disk. `ls /opt/threatlint/current/web/lib/routes/page-files.cjs` has to find the file of step 1. **If it does not, stop here.**
4. Apply the migration after 0012, as the `postgres` role, the same way: paste [0013_threatlint_web_changes.sql](migrations/0013_threatlint_web_changes.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0013_threatlint_web_changes.sql`. Without 0012 it refuses and changes nothing. You can apply it while people work. If it says `lock timeout`, nothing was changed: apply it again. It ends with the same checks, and `schema_version` then has a row `0013`.
5. Deploy both functions, from the root of this repository. Each command names the project and asks: answer `y`. Go on only when each has reported success:

   ```sh
   supabase functions deploy threatlint-github-web --no-verify-jwt --remote=<ref> --workdir deploy --use-api
   supabase functions deploy threatlint-credentials-web --no-verify-jwt --remote=<ref> --workdir deploy --use-api
   ```

   `threatlint-github-web` of this release needs 0013: without it nobody can connect a GitHub organization in the web app, which then says that the project is not set up to change organizations on the web.
6. Try it with an organization and a model key made for that, as the repository's tests run neither on Supabase nor with a real Auth0 tenant. In the web app add a connection, load its models, choose one, allow it on the web and run a small review. Look at the connection's history in both apps. Then remove it, and find it among the removed ones.

**Stop the changes in the web app at once:** apply [0012](migrations/0012_threatlint_confirmed_configuration.sql) again. Then only the desktop app changes connections and the model. In the web app a confirmed administrator is also refused when they add, invite or connect somebody, because that would confirm them. The web app then says that the project is not set up to change organizations on the web. Everything can still be read there, reviews go on, and any administrator can end the model on the web. Nothing that was changed before is undone. Apply 0013 again to turn them on again.

**After you apply 0011 or 0012 again for any other reason, apply 0013 again.** After 0002, 0009 and 0010 nothing is needed, and after 0006, 0007 and 0008 only what [0014](#applying-older-migrations-again) needs, once that is applied.

**Go back to a release of the web server from before this one:** apply 0012 again **first**, then update the server. The old server lets the process that runs reviews also deliver the page, and the function would take a sign-in from such a page. The rollback that the update in step 3 makes by itself needs nothing, because the function is not there yet.

**Look at what was changed in the web app.** This lists it, the newest first. It only reads:

```sql
select e.at, o.slug, e.kind, p.login as by_name, e.actor as github_number,
  r.name as connection, e.subject_github_id as about_github_number, e.role
from threatlint_private.events e
  join threatlint_private.organizations o on o.id = e.org_id
  left join threatlint_private.people p on p.github_id = e.actor
  left join threatlint_private.integrations i on i.id = e.integration_id
  left join threatlint_private.integration_revisions r
    on r.integration_id = i.id and r.revision = i.revision
where e.app = 'web' and e.kind not in ('credential_used', 'web_model_used')
order by e.id desc;
```

A web server from before this release writes the same mark, for what it still can do.

### Sealed reports (migration 0014)

With migration 0014 the database holds the texts of the reports encrypted: title, workspace, source label, summary, quality notes, conversion note and upload record of every version, and title, rule, location, body and evidence of every finding. So does the archive of the first library, with its members' email addresses. A copy of the database opens none of them without the key. The apps go on as before, in every release that works with 0013.

It also ends the limits on how many reports, findings and versions are kept. What is left is a limit for each day: see [Limits and organizations](#limits-and-organizations).

**What it does not protect.** Whoever may run SQL in the project as `postgres`, and whoever has the gateway's login or a member's sign-in, still reads what they could read before. Not encrypted are:

- the files of the reports (Markdown, PDF and Word), which stay in the bucket as they were uploaded and say the same as the texts;
- what filters, order and counts need: ids, times, severity, confidence, disposition, CWE, scanner, fingerprint, label and agent;
- triage decisions, with their reasons and quotes;
- what the project's own log keeps of requests. If you let it write statements with their parameters, a report that is published is in it, but never the key.

**Before you start:**

1. Make a backup. Nothing undoes this migration, and no older function reads the encrypted texts. With a plan that has daily backups, look under **Database → Backups** that the last one is from after the last report that matters. The free plan has none: make a dump with `pg_dump` of the project's PostgreSQL version or newer, and check that it holds the reports. It asks for the database password; do not write that into the command. The dump holds the plain texts, so keep it encrypted:

   ```sh
   pg_dump "<direct connection string without the password>" -n public -n threatlint_private -Fc -f before-0014.dump
   pg_restore --list before-0014.dump | grep "TABLE DATA.*threatlint_findings"
   ```

2. Look under **Database → Extensions** that `pgcrypto` (in the schema `extensions`) and `supabase_vault` are on. Without them it refuses and changes nothing.
3. Look at how much room the project has: until the last step below, the texts take their room twice. Compare it with your plan too: from now on that is all that bounds the library, together with the limit for each day. **What the database may grow in a day is about a tenth of `daily_upload_bytes`, and some 20% more with its indexes, so about 2.4 GiB with the default. On a small plan, lower it first** ([Limits and organizations](#limits-and-organizations)).
4. If you gave organizations a `byte_quota`, look who is near it: `select slug, byte_quota from threatlint_private.organizations where byte_quota is not null`. From now on texts count as they are stored encrypted, so many short ones count for several times what they did, and long ones for less. Raise it where it is nearly full, or the next report there is refused.
5. If you turned on `auto_explain.log_nested_statements`, turn it off until the migration has run: the log would hold the key while Vault stores it.

**Apply the migration** after 0013, as the `postgres` role, the same way: paste [0014_threatlint_sealed_reports.sql](migrations/0014_threatlint_sealed_reports.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0014_threatlint_sealed_reports.sql`. Without 0013 it refuses and changes nothing. While it runs nobody can read or publish a report: about 7 seconds for 20,000 findings. For a large library use `psql`, as the SQL editor stops after some time. If it says `lock timeout`, nothing was changed: apply it again. It compares every encrypted text of a report and a finding with what it was before it empties a column, and fails and changes nothing if one differs. (The archive of the first library is not compared.) `schema_version` then has a row `0014`.

A report that somebody published in just those seconds can show as not accepted by the library. Nothing of it was stored. The app sends it again after it is restarted.

**Check it.** This opens every title. Both pairs have to be equal, and `plain` has to be 0:

```sql
select
  (select count(*) from public.threatlint_report_versions) as versions,
  (select count(*) from threatlint_private.opened_versions where title <> '') as versions_opened,
  (select count(*) from public.threatlint_findings) as findings,
  (select count(*) from threatlint_private.finding_texts) as findings_sealed,
  (select count(*) from public.threatlint_findings where title <> '' or body <> '') as plain;
```

Then open a report from before in the desktop app, also in the oldest release that somebody still uses.

**Keep a copy of the key, now.** The migration made it, and it is only in Supabase Vault, as the secret `threatlint_report_texts`. **Without it the texts are lost**: Vault encrypts it with a key that Supabase keeps outside the database, so a dump that you restore into another project does not open it. In the Dashboard, open **Integrations → Vault**, show that secret and save it in a password manager, outside Supabase and away from the backups. Never send it by email or chat.

Then check the copy, as a wrong one shows only when it is too late. The project keeps the SHA-256 of the key, which gives nothing away:

```sql
select encode(text_key_sha256, 'hex') from threatlint_private.settings;
```

It has to be the same as that of your copy. In Git Bash or a Linux shell, run this, paste the copy from the password manager and press Enter. It shows no key and leaves none in the history (on a Mac, `shasum -a 256` in place of `sha256sum`):

```sh
read -rs KEY; printf %s "$KEY" | sha256sum; unset KEY
```

**Remove what is left of the plain texts.** PostgreSQL keeps emptied rows and samples of them until this ran. Run each line by itself, as none can run in a transaction. Each locks its table and needs room for a copy of it, so do it when nobody works.

First note the numbers that this shows, one for each table's file:

```sql
select oid::regclass as table_name, relfilenode from pg_class
where oid in ('public.threatlint_findings'::regclass, 'public.threatlint_report_versions'::regclass,
  'threatlint_private.archive_0001_members'::regclass,
  'threatlint_private.archive_0001_reports'::regclass,
  'threatlint_private.archive_0001_findings'::regclass)
order by 1;
```

Then run the lines:

```sql
vacuum (full, analyze) public.threatlint_findings;
vacuum (full, analyze) public.threatlint_report_versions;
vacuum (full, analyze) threatlint_private.archive_0001_members;
vacuum (full, analyze) threatlint_private.archive_0001_reports;
vacuum (full, analyze) threatlint_private.archive_0001_findings;
```

Then run the first query again: every number has to be another one. Where it is the same, the table still has its old file: run its line again. Look at the samples of these columns too. This has to answer no row. If it names a table, run its line again:

```sql
select tablename, attname from pg_stats
where schemaname in ('public', 'threatlint_private')
  and tablename in ('threatlint_findings', 'threatlint_report_versions', 'archive_0001_members',
    'archive_0001_reports', 'archive_0001_findings')
  and attname in ('title', 'rule', 'location', 'body', 'evidence', 'workspace', 'source_label',
    'summary', 'quality', 'conversion_note', 'upload', 'email')
  and (histogram_bounds is not null
    or most_common_vals::text not in ('{""}', '{-}', '{---}', '{{}}', '{"{}"}', '{[]}'));
```

A copy of the database's files, which only Supabase has, can still hold some of the samples until PostgreSQL writes over them. A dump does not.

Backups from before still hold the plain texts until they expire. Delete the one that you made yourself once you are sure that you do not need it.

#### If the key is missing

Then no report can be read or published, and the project's log says `the key of the sealed texts, threatlint_report_texts, is missing in Vault or is not the right one`. Nothing is stored unencrypted or with another key instead, and the apps try again by themselves. Put your copy back: **Integrations → Vault**, a new secret with the name `threatlint_report_texts` and the copy as its value, without a space or a line break before or after it. If there is one of that name already, change its value. Do not do that with SQL: statements are logged. As long as it is not the right key, the message stays; 0014 never makes a second one.

The same is needed after you restore a dump into another project. A backup that Supabase restores in the same project keeps Vault as it was.

If you go back to your own dump from before 0014 in the same project, Vault still has the key of the texts encrypted since then, and 0014 refuses: `Vault already has a secret threatlint_report_texts`. In **Integrations → Vault** give that secret another name and keep it for as long as you keep a later backup. Then apply 0014 again. It makes a new key, so store a copy of that one too.

Do not change the key: the texts that are there open with that one only.

#### Applying older migrations again

You can apply 0014 again at any time: it encrypts only what is not encrypted yet. 0002, 0009 to 0013 and 0015 can be applied again after it, alone.

**Apply 0006, 0007 and 0008 only together with 0014, in one transaction.** Each brings back functions that look for the texts where they no longer are. With one of them alone, every report that is published gets wrong keys for [Times found](#found-counts-migration-0007), and every decision a wrong digest. Neither can be corrected afterwards. In the SQL editor paste both files, one after the other, and run them at once. With `psql`:

```sh
psql --single-transaction -v ON_ERROR_STOP=1 -f 0007_threatlint_found_counts.sql -f 0014_threatlint_sealed_reports.sql
```

### Reports in the web app (migration 0015)

With migration 0015 an organization has one report library for both apps. What a member publishes in the web app shows in the desktop app and the other way round, with the same owner, files and counts, and the same people may delete it. Until then the web app keeps the reports of organizations in a library of its own.

The web server gets no key of the project's Storage. For each report the database gives it a ticket, good once and for a minute, and the Edge Function `threatlint-report-files-web` answers for it with an address for each file ([the contract](organizations-contract.md#21-reports-in-the-web-app-migration-0015)).

**What you accept with it:** whoever has the web gateway's login can read, publish and delete the reports of every organization, in the name of its members. Until then that login reached only the figures for Metrics.

**Turn it on**, in this order. The desktop app and a web server from before this release do not notice steps 1 to 3.

1. Apply the migration after 0014, as the `postgres` role, the same way: paste [0015_threatlint_web_reports.sql](migrations/0015_threatlint_web_reports.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0015_threatlint_web_reports.sql`. Without 0014 it refuses and changes nothing. If it says `lock timeout`, nothing was changed: apply it again. `schema_version` then has a row `0015`. You can apply it again at any time.
2. Deploy the function, from the root of this repository. It uses the project's own secret key, so there is nothing to set. The command names the project and asks: answer `y`. Go on only when it has reported success:

   ```sh
   supabase functions deploy threatlint-report-files-web --no-verify-jwt --remote=<ref> --workdir deploy --use-api
   ```

   `--no-verify-jwt` is right here, as for the other two functions of the web app: this one refuses whatever comes without a valid ticket.

3. [Check the function and the Storage](#check-the-files-of-the-web-app). **If an answer is another one, stop here**, delete the function and tell the developers. Nothing is lost: the web server is not updated yet.
4. Look what the web app's own library has of organizations: run [`organizations-count.cjs`](../../docs/web-app.md#count-the-organizations) of this release on the server. An older one does not count them, so run it from the folder of the new release, or right after step 5: it only reads, and nothing is lost in between. The line `Shared reports of organizations that are not in the list` has their number. These reports stay on the server, but the web app does not show them any more. What a member's own Workbench still has is published to the project when that member opens the web app the next time, but nothing that was deleted in the web app before. So if the number is not 0, ask the members to open the web app once. Write down the time: you need it if you go back.
5. Update the web server as usual ([web deployment](../../docs/web-vps-deployment.md)). If its nginx does not have the block for [binary uploads](../../docs/web-vps-deployment.md#binary-uploads) yet, install that first: the same release brings binary analysis.
6. Try it with an organization made for that:

   | Do this | Expect |
   |---|---|
   | Finish a small review in the web app and open **Findings** in both apps | The report is in both, with you as the owner, and its files open |
   | Publish a report from the desktop app and open **Findings** in the web app | It is there, as one of yours |
   | Open the web app as a viewer of that organization | They see both and have no **Delete…** |
   | Open another organization | Neither is there |
   | Delete the first report in the desktop app | It is gone from both and does not come back |

If you update the web server before steps 1 and 2, it goes on with its own library and writes `the project has no report library for the web app yet` to its log. It asks the project again every five minutes. With the migration but without the function, the lists show, a file cannot be opened, and new reports wait in the members' Workbenches, whose owners are told so.

#### Check the files of the web app

The repository's tests run the function against a Storage in memory. So look once whether yours does the same. The first request has a ticket that nobody gave out:

```sh
curl -s -X POST https://<ref>.supabase.co/functions/v1/threatlint-report-files-web \
  -H 'Content-Type: application/json' -d "{\"ticket\":\"$(printf '0%.0s' {1..64})\"}"
```

It has to answer `forbidden: this ticket is not valid; ask for a new one`. With `not_configured` the function has no key of the project.

Then upload a file as the web server does. Connect with `psql` and the [gateway's connection string](#connect-the-web-gateway) without the password, which `psql` asks for. Take the number of your own GitHub account and an organization in which you are an administrator:

```sql
select public.threatlint_gw_report_file_ticket(<GitHub number>, '<org_id>', 'upload', 'storage-check',
  repeat('a', 24), '00000000-0000-4000-8000-000000000015', '{"md": 6}');
```

Within a minute, send the ticket from its answer as above. The answer has one address, under `md`. Whoever has it can write this one file for two hours, so do not pass it on. Use it twice, and both have to succeed:

```sh
curl -s -X PUT '<address>' -H 'Content-Type: text/markdown' --data-binary 'one'
curl -s -X PUT '<address>' -H 'Content-Type: text/markdown' --data-binary 'second'
```

In the SQL editor:

```sql
select name, owner_id, metadata ->> 'size' as size from storage.objects
where bucket_id = 'threatlint-reports' and name like '%/storage-check/%';
```

This has to be one row, with `owner_id` null and the size 6. With an owner, the database would take none of the web app's files. With the size 3, a report whose first try failed could not be published. The file belongs to no report, so nobody sees it, and the web app removes it with others after an hour or more.

#### Turn it off again

Delete the function in the Dashboard (**Edge Functions → threatlint-report-files-web**). The web app still lists the reports and deletes them, but opens no file and publishes nothing. New reports wait in the members' Workbenches and are published once the function is back, within an hour while a Workbench runs. The desktop app does not notice. Leave the migration applied.

**Go back to a release of the web server from before this one:** it uses its own library again, with what was in it. The reports in the project stay there. What the members' Workbenches still have goes into that library when they open the web app, also reports that somebody deleted since. This lists those, with the time from step 4. It only reads. Have an administrator delete them again in the web app:

```sql
select to_timestamp(r.deleted_at / 1000) as deleted, o.slug, v.title, p.login as owner
from public.threatlint_reports r
  join threatlint_private.opened_versions v
    on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
  join threatlint_private.organizations o on o.id = r.org_id
  left join threatlint_private.people p on p.github_id = r.owner_github_id
where to_timestamp(r.deleted_at / 1000) > '<time, such as 2027-01-31 18:00+00>'
order by r.deleted_at desc;
```

What somebody deletes in the web app while the older release runs stays in the project, and the desktop app goes on showing it, as the web app does after the next update. Have it deleted in the desktop app too.

#### Files that no report uses

When a report is replaced or deleted in the web app, the project removes files that the web app stored, that no report shows and that are older than an hour. A younger one goes with a later change in the same organization, so the files of the last deleted report can stay until then. Nobody can open them. Files that a desktop app stored are removed by the app of whoever uploaded them. To remove one at once, delete it in **Storage** ([Deleted reports](#deleted-reports)).

### Sign-in with GitHub only

A person is their GitHub account, and an account that can also sign in another way is refused (`not_signed_in`). Supabase links a GitHub sign-in to an existing user with the same verified email address, so a member of this library who signs in with GitHub keeps their email sign-in too. A web gateway with `THREATLINT_SUPABASE_CREATE_USERS=1` also makes users with an email sign-in; leave that setting off for this project.

Count the accounts first. This reads only, and shows numbers, never a person. `refused_now` can sign in with GitHub and in another way; `refused_later` has no GitHub sign-in yet and is refused once Supabase links one:

```sql
select
  (select count(*) from (select user_id from auth.identities group by user_id
    having bool_or(provider = 'github') and bool_or(provider <> 'github')) a) as refused_now,
  (select count(*) from (select user_id from auth.identities group by user_id
    having not bool_or(provider = 'github')) b) as refused_later;
```

If `refused_now` is not 0, remove the other sign-in methods of every user who has GitHub; the users and everything else stay:

```sql
delete from auth.identities i
where i.provider <> 'github'
  and exists (select 1 from auth.identities g where g.user_id = i.user_id and g.provider = 'github');
```

A GitHub name that holds an at sign (`@`, or its full-width or small form), such as an email address or a handle like `Jane (@jane.doe)`, is never stored: the member keeps the name stored before, if any, or is shown by their GitHub login.

### Deleted reports

A report deleted in Threatlint keeps its row, so a Workbench never publishes it again, and nothing of it is cleared: every version it had keeps its texts (title, label, source label, workspace, summary, quality notes, conversion note, upload record and local record), its findings and its file records, and the report keeps the time of its last publish. What a published version says never changes, so no publish rewrites an earlier version. No member reads a deleted report's texts: the library answers it only as a deleted id. Supabase's database backups also hold these texts for their retention period.

To remove the texts of one deleted report, for example one published with a secret in it, find its organization's id and its id:

```sql
select r.org_id, r.id, v.title from public.threatlint_reports r
  join threatlint_private.opened_versions v
    on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
  join threatlint_private.organizations o on o.id = r.org_id
where o.slug = 'acme' and r.deleted_at is not null;
```

Then run this in the SQL editor, with `<org_id>` and `<report id>` replaced, in one transaction. It turns the triggers that keep versions, findings and their texts unchanged off and on again, and changes those of a deleted report only; every row stays. It needs [migration 0014](#sealed-reports-migration-0014):

```sql
begin;
alter table public.threatlint_report_versions disable trigger threatlint_report_versions_append_only;
alter table public.threatlint_findings disable trigger threatlint_findings_append_only;
alter table threatlint_private.report_texts disable trigger report_texts_append_only;
alter table threatlint_private.finding_texts disable trigger finding_texts_append_only;
update threatlint_private.report_texts t
set title = threatlint_private.seal_text('Deleted report'),
  workspace = null, source_label = null, summary = null, quality = null, conversion_note = null,
  upload = null
where (t.org_id, t.report_id) in (
  select r.org_id, r.id from public.threatlint_reports r
  where r.org_id = '<org_id>' and r.id = '<report id>' and r.deleted_at is not null
);
update public.threatlint_report_versions v
set label = '', local = null
where (v.org_id, v.report_id) in (
  select r.org_id, r.id from public.threatlint_reports r
  where r.org_id = '<org_id>' and r.id = '<report id>' and r.deleted_at is not null
);
update threatlint_private.finding_texts t
set title = null, rule = null, location = null, body = null, evidence = null
where (t.org_id, t.report_id) in (
  select r.org_id, r.id from public.threatlint_reports r
  where r.org_id = '<org_id>' and r.id = '<report id>' and r.deleted_at is not null
);
update public.threatlint_findings f
set cwe = '', scanner = '', fingerprint = '', disposition = ''
where (f.org_id, f.report_id) in (
  select r.org_id, r.id from public.threatlint_reports r
  where r.org_id = '<org_id>' and r.id = '<report id>' and r.deleted_at is not null
);
alter table threatlint_private.finding_texts enable always trigger finding_texts_append_only;
alter table threatlint_private.report_texts enable always trigger report_texts_append_only;
alter table public.threatlint_findings enable always trigger threatlint_findings_append_only;
alter table public.threatlint_report_versions enable always trigger threatlint_report_versions_append_only;
commit;
```

Its files are under `<org_id>/<report id>/` in the `threatlint-reports` bucket: delete any left there in **Storage**.

### The Site URL

The web app's server must never receive a Supabase sign-in: with one, it is that person in the desktop app. Supabase sends a finished sign-in to the project's **Site URL** when the address that was asked for is not allowed, and it allows every address on the Site URL's host. So whoever has that host can start a sign-in that only they can finish and send a member's browser through it. GitHub asks nothing when the member has approved it before (checks 3 and 21 of [Phase 0](#phase-0-results)). With such a sign-in they open every saved key that the member can, confirm people as that administrator, and allow models on the web. No migration can tell it from the desktop app.

Set this in every project that a web app or its gateway uses, before you rely on [migration 0011](#the-organizations-model-in-the-web-app-migration-0011):

1. **Authentication → URL Configuration → Site URL:** the project's own address, `https://<ref>.supabase.co`. Threatlint needs no page there. Only a sign-in that failed or took too long ends there, and the person starts again in the desktop app. Take another address only when all of this holds: neither the web app nor anything else on its server answers on that host, nobody but you can put pages there, and no page there sends a visitor on to another address. Another path or port on the web app's host is not enough.
2. **Redirect URLs:** none. Remove the web app, `localhost`, `**` and every other entry. Threatlint's loopback address needs none.
3. Check it, with GitHub sign-in on. This starts two sign-ins and finishes neither: one names no address, the other the web app's. Each has to print `302`:

   ```sh
   start='https://<ref>.supabase.co/auth/v1/authorize?provider=github&code_challenge_method=s256&code_challenge=check-of-the-site-url-check-of-the-site-url'
   curl -sS -o /dev/null -w '%{http_code}\n' "$start"
   curl -sS -o /dev/null -w '%{http_code}\n' "$start&redirect_to=https://<host of the web app>/"
   ```

   Then look where Supabase would have sent them. Both rows have to show the Site URL of step 1, and none the web app:

   ```sql
   select created_at, referrer from auth.flow_state order by created_at desc limit 2;
   ```

If the Site URL was the web app until now, change it at once. Nobody has to sign in again for that. If somebody may have had the web app's server in that time, follow [Connect the web gateway](#connect-the-web-gateway), step 8.

### Connect the web gateway

Set [the Site URL](#the-site-url) first: it must not be the web app.

The migration creates the Postgres role `threatlint_gateway` without a login. A web gateway connects as this role. It can call the gateway functions (`public.threatlint_gw_*`, and from [migration 0010](#organizations-in-the-web-app-migration-0010) on also `public.threatlint_gateway_*`) and nothing else: no table, no file, and no bypass of row level security. The desktop app never uses it.

1. Connect with psql as `postgres` and set the role's password:

   ```text
   \password threatlint_gateway
   ```

   psql asks for the password twice and sends only its hash. Use a long random value, such as the output of `openssl rand -hex 32`: it has no character that the connection string of step 3 would need encoded. Avoid `alter role … password '…'` in the SQL editor: the editor keeps the statement, password included, in its history.

2. Allow it to log in:

   ```sql
   alter role threatlint_gateway login connection limit 20;
   ```

3. Give the gateway the **Session pooler** connection string from the project's **Connect** dialog, with the user `postgres.<project ref>` changed to `threatlint_gateway.<project ref>` and your password in place of `[YOUR-PASSWORD]`:

   ```text
   postgresql://threatlint_gateway.abcdefghijklmnopqrst:<password>@<pooler host>:5432/postgres?sslmode=verify-full&sslrootcert=<path of the certificate>
   ```

   Download the certificate in the Dashboard's database settings (**SSL Configuration**) and put it on the gateway's server. Do not leave `sslmode=verify-full` out: without it, somebody between the two could pose as the database. The string is a secret. Keep it only in the gateway server's environment.

4. Set the string as `THREATLINT_ORGANIZATIONS_DATABASE_URL`, with `THREATLINT_WEB_ORGANIZATIONS=supabase`, as in [Organizations in Supabase](../../docs/web-app.md#organizations-in-supabase). Give this gateway no secret key of the project: it does not start with one.

Whoever has this string can act in every organization as any of its members, so treat a leak as an emergency. With [migration 0015](#reports-in-the-web-app-migration-0015) they can also read every report and its files, and publish and delete reports: after a leak count all of them as disclosed. With [migration 0011](#the-organizations-model-in-the-web-app-migration-0011) they open only the keys of models that an administrator allowed on the web; without it, every saved key. With [migration 0012](#who-may-change-connections-and-the-model-migration-0012) they can neither change the connections and the model of your organizations nor choose which organization a member's desktop app opens; without it, they can do both. [Migration 0013](#an-administrators-changes-in-the-web-app-migration-0013) gives this string nothing more, and takes the sealed keys from it. They can still make an organization of their own with the same name as yours and put your members in it. A member who chooses that one sends code and findings where its connections say, so look for it in step 7. Whoever has the server too gets every saved key when the [Site URL](#the-site-url) is the web app. Since 0013, whoever has the server can also change connections and confirm people with the sign-ins of administrators that it holds: apply 0012 again at once, which stops that, before the steps below. **To cut the gateway off**, also when its server is no longer yours, do all of this:

1. If the gateway also had the project's secret key (`THREATLINT_SUPABASE_SECRET_KEY`), as before it shared the organizations or in a copy of its settings, replace that first: it can do more than this role, and the other steps do not touch it. A gateway may have, or keep in a copy of its settings, the key of another project, the one of its invitations by email: then do steps 2 and 3 first, and replace the key in that project, not in this one. If it was the key of this project, every saved key counts as leaked: see step 7. Create a new secret key in Project Settings → API Keys, then delete the old one. If it was the older `service_role` key, turn the legacy keys off there. Afterwards check that the project's Edge Functions still answer, and deploy them again if not.

2. Refuse new connections of the role:

   ```sql
   alter role threatlint_gateway nologin;
   ```

3. End those that are open. They would go on otherwise, whatever the password is:

   ```sql
   select pg_terminate_backend(pid) from pg_stat_activity where usename = 'threatlint_gateway';
   ```

   Then look whether any is left. If one is, or the statement is refused, restart the database in the Dashboard's project settings, which ends every connection:

   ```sql
   select count(*) from pg_stat_activity where usename = 'threatlint_gateway';
   ```

4. Set a new password (step 1 of the setup above) before you ever allow the login again.
5. If it was the server and not only the string, replace every other secret in its environment, and in every copy of its settings on that server, too: the secrets of Auth0 and of the mail service, and the password of the gateway's own database if it has one. Rotate `THREATLINT_SUPABASE_ENCRYPTION_KEY` only as in [step 7](#7-keys-backups-and-limits), with the old key as a previous one: what it sealed cannot be read without it. Whoever had this key could read the invited email addresses and names, so find out whether you have to report that.
6. Look at what was changed since: `threatlint_private.events` lists it ([Limits and organizations](#limits-and-organizations)), and `public.threatlint_invitation_events` does for the invitations by email (in the project of those invitations, if that is another one). A change made with a stolen login has the name of the member it was made for, so ask the administrators about members added, roles changed, and GitHub organizations connected or disconnected. Revoke the invitations nobody made.
7. Count every key that was allowed on the web as leaked, and look for people whom the gateway added. Do both before you connect a gateway again:

   - This lists each decision about a model on the web, the newest first: `allowed = false` ended it, and `holds_now` says whether it counts now. For each that was allowed while the login was out, have an administrator end it, create a new key at the model service, revoke the old one there, and save the new one in Threatlint:

     ```sql
     select o.slug, r.name as connection, w.allowed,
       coalesce(w.id = (threatlint_private.web_model_permission(o.id)).id and w.allowed, false) as holds_now,
       w.set_at, p.login as set_by
     from threatlint_private.web_model_permissions w
       join threatlint_private.organization_models m on m.id = w.model_id
       join threatlint_private.organizations o on o.id = m.org_id
       left join threatlint_private.integrations i on i.id = m.integration_id
       left join threatlint_private.integration_revisions r
         on r.integration_id = i.id and r.revision = i.revision
       left join threatlint_private.people p on p.github_id = w.set_by
     order by w.id desc;
     ```

   - The query under **Confirm people** ([migration 0011](#the-organizations-model-in-the-web-app-migration-0011)) lists the administrators and analysts who accepted and are not confirmed. Have the administrators remove whom they do not know, and confirm nobody before they have asked them. It leaves out viewers, who can read every report, and people who have not accepted yet. Find those in the events of step 6 (`member_added`, `invitation_created`, `role_set`), and have the administrators remove or revoke whom they do not know. Look at the administrators and analysts that were added before you applied 0011 too.
   - This lists the organizations made since you applied 0010, the newest first, and who is in them. Look for one that nobody knows, above all one with the name of another. It has a different `slug`:

     ```sql
     select o.created_at, o.slug, o.name, p.login as made_by, e.actor as github_number,
       (select string_agg(coalesce(q.login, m.github_id::text), ', ' order by q.login)
         from threatlint_private.memberships m
           left join threatlint_private.people q on q.github_id = m.github_id
         where m.org_id = o.id and m.ended_at is null) as members
     from threatlint_private.events e
       join threatlint_private.organizations o on o.id = e.org_id
       left join threatlint_private.people p on p.github_id = e.actor
     where e.kind = 'organization_created' and o.deleted_at is null
       and e.at >= (select v.applied_at from threatlint_private.schema_version v where v.version = '0010')
     order by e.id desc;
     ```

     Have its members choose the right organization in the desktop app and leave that one. Ask them whether they worked in it: count what they reviewed there as disclosed.
   - If the project did not have 0011 at that time, or if you find that a stranger was confirmed, count every saved key of that organization as leaked, not only those of models.
   - If the project did not have 0012 at that time, if a stranger was confirmed, or if somebody had the server and the project had [0013](#an-administrators-changes-in-the-web-app-migration-0013), look at every change of connections and models with the query of [migration 0012](#who-may-change-connections-and-the-model-migration-0012), and do what it says there about an unknown one.
   - If the gateway, or a copy of its settings, had the secret key of this project (step 1), count every saved key of every organization in the project as leaked, whatever the queries show: with that key somebody can act as the service.
8. If it was the server, look at the project's [Site URL](#the-site-url) and Redirect URLs. If one of them was the web app while somebody else had the server, that server could get Supabase sign-ins of whoever opened the web app:

   - Set both as described there. Only then end every sign-in, also those that have only begun. Everybody signs in again:

     ```sql
     delete from auth.flow_state;
     delete from auth.sessions;
     ```

     An access token that was given out before works until it expires, after an hour unless you changed that. So do the rest of this step again after that time.
   - Count every saved key of every organization in the project as leaked: the sign-in of an analyst is enough to open those of their organizations.
   - What was done with such a sign-in looks as if the member did it in the desktop app, so the query of step 7 for people who are not confirmed does not show whom it confirmed. This lists every role that an administrator's word confirmed, the newest first (without migration 0011 there is no such list: go by the events of step 6). Ask each administrator about theirs, and about the models they allowed (the first query of step 7). Have them remove the members, revoke the invitations and disconnect the GitHub organizations that they do not know:

     ```sql
     select c.confirmed_at, o.slug, p.login as confirmed_by, c.role,
       case when m.id is not null then 'member' when i.id is not null then 'invitation'
         else 'GitHub organization' end as what,
       coalesce(m.github_id::text, i.login, l.login) as whom
     from threatlint_private.confirmed_roles c
       left join threatlint_private.memberships m on m.id = c.membership_id
       left join threatlint_private.invitations i on i.id = c.invitation_id
       left join threatlint_private.github_links l on l.id = c.link_id
       join threatlint_private.organizations o on o.id = coalesce(m.org_id, i.org_id, l.org_id)
       left join threatlint_private.people p on p.github_id = c.confirmed_by
     where c.confirmed_by is not null
     order by c.id desc;
     ```

To change the password without a leak, set a new one, update the gateway, then restart it.

### Limits and organizations

The limits live in one row of `threatlint_private.settings`. The defaults: 10 organizations per creator (3 a day), 500 members and 200 pending invitations per organization, 100 additions per organization an hour, 500 new organizations and 5,000 new people a day across the project, and 20 GiB a day for reports. The 10 organizations count deleted ones that ever held a report. Change one with, for example:

```sql
update threatlint_private.settings set members_per_org = 1000;
```

Migration 0005 adds three to the same row: `integrations_per_org` (50 connections), `config_changes_per_org_per_day` (200 changes of connections and settings, and choices of the organization's model; with migration 0011 an organization can also allow its model on the web that many times a day) and `changes_per_group` (100,000 such changes in all, as each keeps a row). Migration 0006 adds `decisions_per_org_per_day` (5,000 triage decisions), and `changes_per_group` bounds all decisions of an organization too; one person may record a third of either. It also limits the room that decisions take, as none is ever deleted: `decision_bytes_per_org` (500 MiB), `decision_bytes_per_person` (100 MiB in all organizations together) and `decision_bytes_per_report` (48 MiB, of which one person may use a third). A usual decision counts 3 to 5 KiB: its bytes, and 512 for each row it may add, two for each finding. Nothing frees this room, so raise a limit when somebody who triages a lot reaches it. A decision that the first form of 0006 recorded, before these limits, counts nothing. Migration 0008 adds `github_links_per_project` (200 connected GitHub organizations), `github_links_per_person` (3 made by one person) and `daily_new_github_links` (20 new ones a day across the project, of which one person may make a third; those disconnected again count too).

To stop people creating organizations, set `organizations_enabled = false`. Existing organizations keep working.

With [migration 0014](#sealed-reports-migration-0014) there is no limit on how many reports, findings or versions anybody keeps, and nothing that was published is ever deleted. So **the size of the project is yours to watch**: your plan's room for the database and for files. What slows down somebody who fills it is a limit for each day, `daily_upload_bytes`:

- It counts the files that are uploaded, those of the web app from the start of the upload, also when it fails, and ten times what a report takes in the database (its encrypted texts, and 1 KiB for the report and for each finding and file). So the database can grow by about a tenth of it in a day, and some 20% more with its indexes.
- One person may publish a quarter of it, in all their organizations together: 5 GiB with the default.
- An organization stops when the project has taken three quarters of it. The last quarter is for organizations with a `byte_quota` above `org_byte_quota` (500 MiB).
- The day is the last 24 hours. What does not fit waits on the member's computer and is published later by itself.
- Files that were uploaded and that no report shows, those of replaced versions and deleted reports too until they are removed: 1,000 for each person, and `person_byte_quota` (2 GiB).

```sql
update threatlint_private.settings set daily_upload_bytes = 2147483648;
```

An organization has a limit of its own only where you set one, before 0014 or after. It counts the current versions of the reports that are not deleted. A value above 500 MiB also gives the organization the last quarter of the day:

```sql
update threatlint_private.organizations set byte_quota = 5368709120 where slug = 'acme';
```

`org_report_quota`, `person_report_quota` and `person_history_rows` in the settings, and `report_quota` of an organization, are not used any more. A project without 0014 still has these limits, 200 reports for each organization among them.

Suspend an organization so that nobody can publish to it (members still read; `suspended_at = null` ends it):

```sql
update threatlint_private.organizations set suspended_at = now() where slug = 'acme';
```

The uploads are counted as files come and go. After a restore, or anything else that changed `storage.objects` with triggers off, count them again:

```sql
select threatlint_private.recount_uploads();
```

`minimum_client` will name the oldest desktop release that may open organizations (null: any version). The database answers it to clients, but **no release enforces it yet**, so setting it has no effect today:

```sql
update threatlint_private.settings set minimum_client = '1.4.0';
```

Every change made through the desktop app or the web gateway (to organizations, members, invitations, reports, connections and settings) is recorded in `threatlint_private.events`; changes you make in the SQL editor (settings, quotas, suspensions, a redaction) are not:

```sql
select at, actor, org_id, kind, subject_github_id, role, reason
from threatlint_private.events order by id desc limit 50;
```

## 9. GitHub sign-in in the desktop releases

Threatlint Desktop requires a sign-in, and carries this project so that members need no `org.json` of their own and sign in with GitHub. Each push to `main` that changes something under `web/` publishes a desktop build that every self-updating install takes at its next launch. The project comes from the repository's Actions settings ([Turn it on](#turn-it-on)). Until they are set, the release fails and installs keep the build they have: an app without a project could not be used by anybody. The member guide is [docs/shared-library.md](../../docs/shared-library.md).

How the release does it: the step **Team library project (org.json)** of `desktop-installers.yml`, which `desktop-release.yml` and `desktop-release-mac.yml` call (and of `desktop-build.yml`, which never runs it for a pull request) runs `web/scripts/write-bundled-org.cjs`. Only while the repository variable `THREATLINT_SUPABASE_SIGN_IN` is `github` does it write `build-assets/org.json`, with `supabaseUrl`, `supabasePublishableKey` and `"supabaseSignIn": "github"`. The release runs it with `--require`, so it fails while the variable is unset; `desktop-build.yml`, whose builds are not published, then goes on without a project. It refuses a URL that is not a `https://<project>.supabase.co` origin and a key that is not a publishable key (`sb_publishable_…`), and fails the build rather than ship either. The release then runs `web/scripts/check-bundled-org.cjs`, which asks the project for its public sign-in settings and fails unless the project answers, takes the key, has GitHub sign-in on and takes new people. For a library of members that keeps sign-ups off, set the repository variable `THREATLINT_SUPABASE_MEMBERS_ONLY` to `1`: the check then accepts that. Releases publish only from `main` of this repository.

### Phase 0 results

Before the switch, the checks of the GitHub sign-in run against a throwaway project, never this one, with fresh local folders and a local build (no release is dispatched for them, and no `THREATLINT_SUPABASE_*` repository variable or secret is set). Record each result in the last column; where the expected result says "Record", write down what happened.

| # | Check | Expected result | Result |
|---|---|---|---|
| 1 | `GET /auth/v1/health` | `version` is v2.171.0 or later (the loopback redirect rule) | Passed: v2.200.0 |
| 2 | Open `/authorize?provider=github&redirect_to=http://127.0.0.1:<port>/auth/github/callback/<22 characters>&code_challenge=<43 characters>&code_challenge_method=s256` with Redirect URLs empty, without `apikey` | 302 to `github.com/login/oauth/authorize`; after consent, 302 to exactly `http://127.0.0.1:<port>/auth/github/callback/<nonce>?code=<uuid>` | Passed: 302 to GitHub; after the approval, 302 to exactly the listener's callback with `?code=<uuid>` and nothing else. The last redirect reached `127.0.0.1` when a click on a page started the sign-in; see 15 |
| 3 | The same with `http://localhost:<port>/…` | Lands on the Site URL (Supabase's silent fallback), not on `localhost` | Passed, from the stored redirect: Supabase kept the Site URL as the sign-in's redirect (`auth.flow_state.referrer`), not `localhost`. Not followed in a browser, so the landing itself was not seen |
| 4 | `POST /auth/v1/token?grant_type=pkce` without, then with, `apikey` | Without: 401 from the gateway. With: 200 with `access_token`, `refresh_token`, `expires_at`, `user.identities[0].provider` = `github`, `user.identities[0].id` = the numeric GitHub account number, and `provider_token` present | Passed: without, 401 "No API key found in request"; with, 200 with every listed field, `identities[0].id` the GitHub account number, `provider_token` present (and `provider_refresh_token`, as the OAuth app expires user tokens by default) |
| 5 | The exchange again with the same code; then with a wrong verifier; then with a code older than 5 minutes | 404 `flow_state_not_found`; 400 `bad_code_verifier`; 422 `flow_state_expired` | Passed: 404 `flow_state_not_found`; 400 `bad_code_verifier`, after which the same code was still redeemed with the right verifier; 422 `flow_state_expired` for a code 6 minutes 50 seconds old |
| 6 | Cancel on GitHub's consent page | `?error=access_denied&error_description=…` with no `error_code` | Passed: `?error=access_denied&error_description=The+user+has+denied+your+application+access.`, no `error_code` |
| 7 | A GitHub account whose primary email is unverified | `?error=access_denied&error_code=provider_email_needs_verification` (or `server_error` or `over_email_send_rate_limit`). Record whether `auth.users` and `auth.identities` rows remain | Passed, with a company-managed GitHub account whose email GitHub reports as unverified: `?error=access_denied&error_code=provider_email_needs_verification&error_description=Unverified+email+with+github.+A+confirmation+email+has+been+sent+to+your+github+email`. A user remains, with its GitHub identity, unconfirmed and never signed in, and Supabase sent that address a confirmation email. Once the link in that email had been opened, the same account signed in (23), although GitHub still reported its email as unverified (see the note after the table) |
| 8 | Sign-ups off, a new GitHub user | `?error=access_denied&error_code=signup_disabled` | Passed: `?error=access_denied&error_code=signup_disabled&error_description=Signups+not+allowed+for+this+instance` (repeated in the fragment, with `sb=`), and no user was created: the project's first user dates from the next sign-in, with sign-ups on |
| 9 | Wait more than 5 minutes at GitHub, then approve | The browser lands on the Site URL with `error_code=bad_oauth_state`; Threatlint is not reached | Passed: the Site URL with `?error=invalid_request&error_code=bad_oauth_state&error_description=OAuth+state+has+expired`; the listener received nothing |
| 10 | `threatlint_sync_me` for a GitHub-only user; for a user with email and GitHub; on a project without 0004 | `{person:{githubId,…},organizations,canCreate,lastOrgId,retrySoon}`; 403 `{code:'42501', message:'not_signed_in: …'}`; 404 `PGRST202` | Passed: GitHub only, 200 `{person:{githubId,login,name},organizations:[],canCreate:true,lastOrgId:null,retrySoon:false}`; the same user with an email identity added in SQL (then removed), 403 `{code:'42501', message:'not_signed_in: sign in to Threatlint with GitHub'}`; without 0004 (before any migration, and after 0001 to 0003), 404 `PGRST202` |
| 11 | `GET /auth/v1/settings` with `apikey` | `external.github` is true when GitHub is on, and false otherwise | Passed: with GitHub on, `external.github` true; with GitHub turned off and saved, false, and `GET /auth/v1/authorize?provider=github` answered 400 JSON, `validation_failed` "Unsupported provider: provider is not enabled", with no redirect. Turned on again (the client ID and secret stay stored), true, and `/authorize` again answered 302 to GitHub; a sign-in completed after that (15: Safari launched by the link, the code redeemed) |
| 12 | Sign in twice a few minutes apart, then refresh. Record `identities.last_sign_in_at`, `identities.updated_at`, `users.last_sign_in_at` and the JWT's `amr` | `last_sign_in_at` unchanged after the second sign-in; `updated_at` moves at the second sign-in and not at the refresh | Passed: through three sign-ins, the identity's `last_sign_in_at` kept the first one's time; `updated_at` moved at each sign-in (at the callback) and not at a refresh; `users.last_sign_in_at` moved at the code exchange only; `amr` is `[{method:'oauth', timestamp:<exchange>}]`, unchanged by a refresh |
| 13 | `prompt=select_account` on `/authorize` | GitHub shows its account picker | Passed: GitHub's account choice ("Signed in as …" or "Use a different account"); after Continue the code reached the callback. Supabase passes `prompt` on to GitHub |
| 14 | Reuse the previous refresh token more than 10 seconds after a rotation | 400 `refresh_token_already_used`, and the session ends | **Differs.** The previous refresh token, reused 12 and 23 seconds after its rotation (past the 10-second reuse interval): 200 both times; at 12 seconds it was answered with the current refresh token, which went on working. A token two rotations old: 400 `refresh_token_already_used`, but the session does not end: the current refresh token and the first access token go on working. ("Detect and revoke potentially compromised refresh tokens" on, reuse interval 10 seconds; this version issues 12-character refresh tokens.) A sign-out does end it for every copy: after `logout?scope=local`, the refresh token gets 400 `refresh_token_not_found` and the access token 403 `session_not_found`. Threatlint never reuses a token of its own: its session module alone holds it, runs one refresh at a time and saves each rotated pair before using it. Its Sign out ends the session at the project (`logout?scope=local`), but on `refresh_token_already_used` it signs out on this computer only (it does not call `logout`), so another holder of the session keeps it; and a copy that rotated only once is never noticed, because the previous token is answered with the current one. The owner accepted this on 22 December 2026 (see the note after the table) |
| 15 | Chrome, Edge, Firefox and Safari follow the local start link's 302 to https, and the redirect from https back to `http://127.0.0.1` | The callback page loads with no block or prompt (Chrome's Local Network Access is not yet known to allow it for a top-level navigation) | Partly run, on a Mac: passed in Chrome 159, Edge 149, Safari 27.3 and Dia (Chromium 159, the Mac's default browser) when the link reached a running browser, and in Safari, Chrome 159 and Edge 159 when the link launched it (below; Edge at the third try); Dia was not tried that way. Firefox was not installed, and the owner chose to skip it. In each, a sign-in started by a click (a local page's link, GitHub's sign-in where it asked, then Authorize) reached `http://127.0.0.1:<port>/auth/github/callback/…`. Then, with the app already approved there and the browser running, the operating system opened a local start link in that browser (`open -a <browser>`; the desktop app's `shell.openExternal` hands its link to the default browser the same way, but the desktop app itself was not used here; in 18 it opened its own link in Dia, running, and the sign-in came back). The link answered as the Workbench's does: a 302 to the authorize URL as the Workbench builds it before this computer has had a sign-in (after one it adds `prompt=select_account`, and GitHub shows its account choice, 13). With no click, the browser ran through Supabase and GitHub and reached the callback in 2 to 7 seconds, and each code redeemed (200). So these browsers do not stop it; whether the stop seen earlier in the test tool's embedded Chromium was the tool's or that Chromium's is not known, and a member's sign-in never runs there. In the click case, Edge was not running, and the `open -a` that launched it came up without the local page; opened again while running, it loaded it. When a member's browser drops the link this way, the desktop app now offers **Open it again** in its waiting dialog once the link has gone unused for 10 seconds (added after this run, not tried in that Edge). Later Safari and Edge were quit and the start link launched each, with no click: Safari reached the callback in 6 seconds and the code redeemed; Edge loaded the link this time, but GitHub showed its Reauthorization required page (see the note after the table), so it did not come back. Later that day the start link launched Chrome and Edge (by then 159), both closed before: Edge reached the callback in 3 seconds, Chrome in 45 (what it showed meanwhile was not seen, so a click cannot be ruled out), and both codes redeemed |
| 16 | Threatlint Desktop: quit after a launch | `<userData>/Cookies` holds no `threatlint_launch` row | Passed: `npm --prefix web run test:desktop` checks it: after the quit, `Cookies` and `Cookies-journal` hold no `threatlint_launch` row |
| 17 | A fresh install, and an install updated from an 18 December build, both taking a local build pointed at the throwaway: run `web/scripts/write-bundled-org.cjs` with `SIGN_IN=github` and the throwaway's URL and key, then `electron-builder`; put the archive and a hand-made `desktop-latest.json` on a private https mirror; point each test install at it with `THREATLINT_UPDATE_URL`, on a test machine or operating-system account | Both installs show the welcome dialog once, and the 18 December install's account folder is moved back or kept, as [Profiles and saved settings](../../docs/profiles.md) describes | As expected on 22 December in what was tried, on one Mac (Apple silicon) and one macOS account. Unsigned arm64 zips of `e1a29fab` and `a1b2cb33` were built there with the release's stamp, `org.json` and `electron-builder` steps (dependencies installed without their install scripts), and the mirror ran on `localhost`. Each install had its own home folder and was started with switches that set its data folder, accept the mirror's self-made certificate and use Chromium's mock keychain. The accounts' data was made by the older build's own code, not by signing in. **Fresh:** the welcome dialog showed; after **Continue without signing in** it did not show at the next launch. **Updated, one account:** the older build downloaded the new one, replaced itself and restarted; the welcome dialog showed once; the account's folder became the app's folder again, the one from before the sign-in was kept beside it, and both reports opened. **Updated, two accounts:** the same update, and the welcome dialog showed once; the app stayed on the folder from before the sign-in and listed only its report; both account folders stayed unchanged where they were, and a message window opened over the app, whose text was not read or answered. Not tried: the installer and macOS's prompt for a downloaded app, clearing a saved team library sign-in when folders are kept, signing in from these builds, Windows and Linux |
| 18 | `npm start` on the same computer as the desktop app | Both sign in independently; neither uses the other's sign-in file | Passed, on a Mac, with one GitHub account: `npm start` and the desktop app (run from source, with Chromium's mock keychain) signed in beside each other, each in the folder it uses by default, but under a fresh test folder in place of the home folder. The desktop app started signed out while `npm start` was signed in, and each kept its sign-in in its own `shared-library.json` (mode 0600; `npm start`'s sealed with the `secrets.key` beside it, the desktop's through Electron's `safeStorage`). `npm start`'s file did not change when the desktop app signed in, nor the desktop's when `npm start` signed out; after that sign-out the desktop app was still signed in, also after a restart |
| 19 | `/authorize` with no challenge and `redirect_to=threatlint://127.0.0.1/x` | Record whether Supabase redirects there with `#access_token=…` (the loopback residual) | Recorded: accepted. Supabase kept `threatlint://127.0.0.1/x` as the sign-in's redirect (`auth.flow_state.referrer`), so a finished sign-in would be sent there; whether with `#access_token=…` was not seen. Not followed in a browser, which would hand the address to the operating system |
| 20 | `/authorize` with no challenge and `redirect_to=http://127.0.0.2:<port>/`, and again with `http://[::1]:<port>/` | Record whether both are accepted (the loopback residual) | Recorded: both accepted, kept as the redirect (`auth.flow_state.referrer`), as is `http://127.0.0.1:<port>/auth/github/callback/…` with no challenge. Not followed in a browser |
| 21 | Start `/authorize` in browser 1 with challenge X and a listener's `redirect_to`; open the resulting GitHub authorize URL in browser 2, where the app is already authorized | Record whether it completes without a prompt, the code reaches the listener, and X's verifier redeems it (the loopback residual) | Recorded: it completes with no prompt, the code reaches the listener, and X's verifier redeems it (200) |
| 22 | Sign-ups off, Email on: an existing email user signs in with a GitHub account whose verified primary email matches | Record whether the GitHub account is linked to the same user, with no `signup_disabled` | Not run: needed only for a library that keeps the email code beside GitHub (0001 with Email on; see [Turn it on](#turn-it-on), step 2) |
| 23 | Through the local stub, then the throwaway: another GitHub account mints a code with a member's challenge and delivers it to that member's callback | Threatlint shows `Continue as @<other>?`, and nothing is stored until Continue | Passed. With the member's own account, through the throwaway, `npm start` asked `Continue as @<login>?` with the name and account number, and stored nothing (no `shared-library.json`) until Continue. With a second GitHub account, signed in to another browser, which opened the start link of a sign-in that `npm start` had begun: it asked `Continue as GitHub account <number>?` with that account's name, stored nothing before the answer, and after Not me stayed signed out with nothing stored. It showed the number, not `@<other>`, because Threatlint did not accept that account's username then (see the note after the table). Against the local stub, `web/tests/github-sign-in-browser-smoke.cjs` (run by CI's browser smoke tests) checks the question, Not me and Continue for the stub's own account |

These results come from a throwaway project on Supabase Auth v2.200.0 (read on 21 December, not again on the 22nd) on 21 and 22 December 2026: GitHub on with its own OAuth App, sign-ups on (off for check 8), Site URL set and no Redirect URLs, migrations 0001 to 0003 and then 0004 applied in the SQL editor. The PKCE checks used a local listener at a loopback callback; 16 used `npm --prefix web run test:desktop`; 18 and 23 used `npm start` with fresh folders, and 18 the desktop app from source too; 17 used packaged builds of the desktop app; 15 used the browsers installed on a Mac. On 14 (the previous refresh token still works after the 10-second reuse interval and is answered with the current one; an older one gets 400 but ends nothing; of what was tried, only a sign-out ended the session, and the session time-box and inactivity timeout of step 3 of [Turn it on](#turn-it-on) were not tried, as they need a paid plan), the owner decided on 22 December 2026 to accept that a copied refresh token keeps its session until it is signed out or the member is removed. Limiting sessions as step 3 describes stays recommended where the plan offers it. Still to run before the switch: only 22, if the library keeps the email code. 15 is done, without Firefox.

Checks 7 and 23 used a company-managed GitHub account (Enterprise Managed Users), which showed two things:

- **Usernames with an underscore.** A managed account's username ends in an underscore and its company's short code, such as `mona-cat_octo`. Threatlint and migration 0004 refused it then, so 23 showed the account number instead. They accept it since; a project that took 0004 before that takes the change when you apply 0004 again.
- **Unverified email.** GitHub reported the managed account's email as unverified, so Supabase refused its first sign-in and sent it a confirmation email; opening that email's link was enough, although GitHub went on reporting the email as unverified. Threatlint now says so, instead of only asking the person to verify the address on GitHub. The library must be able to send that email: see step 2 of [Turn it on](#turn-it-on).

After repeated sign-ins with the same OAuth App during this run, GitHub showed "Reauthorization required" for the OAuth App ("an unusually high number of requests"); approving it again carried on with the sign-in. It showed again on the 22nd, in Edge, after nine sign-ins between 07:26 and 07:49 UTC.

### Move to the permanent project

**The desktop releases use the project of these checks.** On 24 December 2026 the owner chose it for them: 0004 was applied again and 0005 for the first time, both as they were on `main`, and Email was turned off. On 25 December, before the release that uses them, 0005 was applied again (it had changed: the tokens to replace after someone leaves), then 0006 for the first time ([Connections and settings](#connections-and-settings-migration-0005), [Triage decisions](#triage-decisions-migration-0006)), and the [credential service](#saved-tokens-the-credential-service) was set up; 0006 and the service were brought up to date once more before the release, as the review of that release had changed them. On 26 December 0007 was applied ([Found counts](#found-counts-migration-0007)), and later that day 0008 and 0009 ([Members of a GitHub organization](#members-of-a-github-organization-migration-0008), [The organization's model](#the-organizations-model-migration-0009)); the GitHub App and the function of 0008 followed on 27 December, and were checked there with two people. Another project needs the same before you merge a commit under `web/` that ships them, as installed apps take the release at their next launch. Without 0006 nobody can record a decision on a finding while an organization is open, and without the service no token can be saved for an organization. So do not delete it, pause it or turn GitHub off there: nobody could sign in to the desktop app. It still holds the two users of the checks. On Supabase's free plan a project with little activity is paused, so move it to a paid plan before people depend on it.

To move to another project later (such as the one that already holds your library and the web gateway's organizations and invitations), set that one up the same way. No data moves: members sign in again, and their organizations and shared reports stay in the project of the checks.

1. Wait for the release that supports organizations, for the desktop app and for any web gateway that uses the project: 0004 replaces the library that earlier releases use (see [Organizations](#8-organizations-migration-0004)).
2. Back up the permanent project's database.
3. Follow [Turn it on](#turn-it-on), steps 1 to 3, on the permanent project, with a GitHub OAuth App of its own: an OAuth App has one callback URL, so the throwaway's cannot serve both.
4. Apply 0004 there ([Apply it](#apply-it)), then [0005](#connections-and-settings-migration-0005), [0006](#triage-decisions-migration-0006), [0007](#found-counts-migration-0007), [0008](#members-of-a-github-organization-migration-0008) and [0009](#the-organizations-model-migration-0009), and set up the [credential service](#saved-tokens-the-credential-service) with a key of its own. If organizations let in the members of a GitHub organization, deploy the function of 0008 too; both projects can use the same Threatlint GitHub App, and each organization connects again. Check that `schema_version` says 0004 to 0009, that the `new_slug` query answers as described, and that the web gateway's organizations and invitations are still there.
5. Read `GET /auth/v1/settings` with the publishable key: `external.github` true, `external.email` false and `disable_signup` false. Do the check of [The Site URL](#the-site-url) too.
6. Sign in once from the desktop app against the permanent project before the switch (step 4 of [Turn it on](#turn-it-on)), then make the switch.
7. Only once every install has taken that release, delete the throwaway project and its GitHub OAuth App, and any local file that holds the throwaway's URL or key.

### Turn it on

Only after the release with GitHub sign-in is out, every Phase 0 check passed, except 19 to 22, whose expected result is only a record (22 only for a library that keeps the email code), and 14, which differs and which the owner accepted (see the note after the table):

1. Create a GitHub OAuth App for this project: Authorization callback URL `https://<project>.supabase.co/auth/v1/callback`, Device Flow off. Keep its client secret in your team's password manager.
2. **Authentication → Sign In / Providers:** GitHub on, with that app's client ID and secret; **Confirm email** on; anonymous sign-ins and manual linking off. For this library of members (0001), keep **Allow new users to sign up** off, so only existing members can sign in (Supabase links a GitHub account to the user whose email is its verified primary email), and keep Email on for members who keep the email code. With migration 0004, sign-ups on and Email off, and run the clean-up of [Sign-in with GitHub only](#sign-in-with-github-only) before you apply 0004.
   **Authentication → Emails → SMTP Settings:** with migration 0004 (sign-ups on), set up your own mail server if anyone signs in with an account whose email GitHub reports as unverified, as it did for the company-managed account of check 7. Supabase then lets the person in only once they open the link of a confirmation email, and its built-in mail server [sends only to members of your Supabase organization, two messages an hour](https://supabase.com/docs/guides/auth/auth-smtp). Anyone else is refused (`email_address_not_authorized`). In the source of Supabase Auth v2.200.0, sending this email does not depend on the Email provider, so it also goes out with Email off, as a trial on 25 December 2026 showed. Try one such account before the switch. A mail server does not help in two cases, by the same source: with sign-ups off (0001), a GitHub account that has no user here yet is refused with `signup_disabled` and no email is sent; and when another user of the project already has the address, such as one made by the email code or by a web gateway, Supabase sends nothing and the person must verify the address at GitHub. (That refusal saves a second user, without an email, for the GitHub account, so removing only the first user does not bring the email.) Before the switch, look in **Authentication → Users** for such users.
3. **Authentication → URL Configuration:** the project's own address as the Site URL, never the web app's, and no Redirect URLs. Set and check both as in [The Site URL](#the-site-url).
   **Authentication → Sessions**, where your Supabase plan offers it: time-box user sessions and set an inactivity timeout. A sign-in that another program on a member's computer catches through the loopback address ([Limits](../../docs/shared-library.md#limits)) otherwise lasts until it is signed out or the member is removed.
4. In the repository, **Settings → Secrets and variables → Actions:** the variable `THREATLINT_SUPABASE_URL` (the project URL) and the secret `THREATLINT_SUPABASE_PUBLISHABLE_KEY` (the publishable key: a secret only so it is masked in the public build logs). For this library of members (0001, sign-ups off), also the variable `THREATLINT_SUPABASE_MEMBERS_ONLY` set to `1`; with migration 0004, leave it out. Then, last, the variable `THREATLINT_SUPABASE_SIGN_IN` set to `github`. The release fails until the URL, the key and the method are set and the project takes sign-ins as step 2 says, so set them before you merge a commit under `web/`.
5. Merge a commit that changes something under `web/`. An installed app updates only to a build of a different commit, so running the workflow again on the same commit reaches nobody. With migration 0004, make it the commit that changes the default sign-in method (`DEFAULT_SIGN_IN` in `web/lib/shared-library/config.cjs`) from `email` to `github`: `npm start` and other runs from a source checkout never read the release's `org.json`, and the email code cannot work once Email is off.
6. Check that the `desktop-latest` release has new assets, and that an installed app offers **Continue with GitHub** on its login page at its next launch.

`.deb` installs and company builds that do not update themselves keep their build until they are reinstalled.

### Turn it off

The desktop app cannot be used without a sign-in, so there is no setting that turns this off. Deleting the variable `THREATLINT_SUPABASE_SIGN_IN` only makes the next release fail: nothing is published, and installs keep the build and the project they have.

To go back to an app that works without a sign-in, change the code first: publish a build that does not require one (`requireSignIn` in `web/desktop/main.cjs`, the login page in `web/public/shared-library.js`, and `--require` in `desktop-installers.yml`), and delete the variable in the same step. If you turn GitHub sign-in off at the project, or delete the project, before that build is out, people who are signed in go on until their sign-in ends, and nobody can sign in after that. So keep the project running, with GitHub on, until that build has reached everybody. With that build, members' GitHub sign-ins stay on their computers, unused, until the project is configured again. Never revert the GitHub sign-in change itself to turn it off: a build from before it does not know a stored GitHub sign-in, and when a later build takes it up again, it can share reports saved meanwhile.

### Keys in repository settings

Only the publishable key belongs in the repository, and only as the Actions secret above. A secret key (`sb_secret_…`) or service-role key that was ever placed in a repository variable must be rotated: create a new one in **Project Settings → API Keys**, revoke the old one, and delete the variable. The release step refuses both, but a variable is not masked: its value is printed in the log of every workflow run that passes it to a step.

## Troubleshooting

| A member sees | Cause and fix |
|---|---|
| "… has no account in this library" | No user with that email: step 3. |
| "Your account is not confirmed yet" | The user was invited, or created without Auto Confirm: delete and recreate it, step 3. |
| "The code is wrong or has expired, or a mail link scanner used it" | The template still has a link (step 2), or the code expired: request a new one. |
| "Too many requests" | Supabase's Auth rate limits: wait, or raise the email limit with custom SMTP (step 0). |
| "… you are not a member of this library yet" | The user exists but has no `threatlint_members` row: step 3, item 2. |
| A report stays unpublished with a quota message | The member or library is at a quota (step 7): delete reports that are no longer needed. |
| "… counting the … you deleted" | The member has 20,000 rows with their deleted reports: purge old deleted reports (step 7, Deleted reports). |
| "… it would be more than one person may publish in a day, in all organizations together" (migration 0004) | The member published a quarter of `daily_upload_bytes` in the last 24 hours (step 8, [Limits and organizations](#limits-and-organizations)). It is published later by itself. If this happens in normal work, raise `daily_upload_bytes`. |
| "… has taken as much as it may in a day" (migration 0004), or "… storage refused its files" | The whole project took three quarters of `daily_upload_bytes` in the last 24 hours, or all of it (step 8, [Limits and organizations](#limits-and-organizations)). The storage also refuses files when the person has reached one of their own limits. Look who published so much, before you raise it: `select github_id, sum(file_bytes + 10 * row_bytes) from threatlint_private.publish_hours where hour > now() - interval '1 day' group by 1 order by 2 desc`. |
| "… it would take the library of … past the space it may use" (migration 0004) | You gave the organization a `byte_quota`, and its reports take that much (step 8, [Limits and organizations](#limits-and-organizations)): members delete reports they no longer need, or you raise it. |
| "… or your reports, past a limit" (migration 0004) | The project does not have [migration 0014](#sealed-reports-migration-0014) yet, which ends the limits on a number of reports, findings and files: apply it. |
| "The report files service of the project did not do what was asked" in the web server's log, and in the web app a file does not open while the lists show (migration 0015) | The function `threatlint-report-files-web` is missing or fails: deploy it ([Reports in the web app](#reports-in-the-web-app-migration-0015)) and look at its log in the Dashboard. The reports wait in the members' Workbenches and are published later by themselves. |
| "the key of the sealed texts, threatlint_report_texts, is missing in Vault or is not the right one" in the project's log (migration 0004), while no report can be read or published | Put your copy of the key back ([If the key is missing](#if-the-key-is-missing)). |
| "Your access to … has to be confirmed first", or "Your role in … does not allow this" from an older release (migrations 0011 and 0012), also when an administrator changes a connection | The person's role was given in the web app, made higher, or given since 0010 was applied, or they were invited by username and signed in to the web app before the desktop app, and nobody has confirmed it: an administrator does that in the desktop app, or in the web app with migration 0013 ([Confirm people](#the-organizations-model-in-the-web-app-migration-0011)). |
| "Verification failed: … is in the supabase_realtime publication" (migration 0004) | A table of 0002 or 0004 is in Realtime's publication: take it out (`alter publication supabase_realtime drop table <table>`) and apply 0004 again (step 8, [Apply it](#apply-it)). |
