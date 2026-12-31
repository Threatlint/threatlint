# Organizations in Supabase: the database contract (migrations 0004 to 0015)

This is the interface the desktop app (directly, with the person's own session) and the web gateway (through its own Postgres role) build on. Migration `0004_threatlint_organizations.sql` implements it, and the real-Postgres suite `web/tests/shared-library-orgs-rls.test.cjs` checks it. Change the three together. Section 11 is the same for `0005_threatlint_organization_data.sql` (connections and settings), which `web/tests/shared-library-org-data-rls.test.cjs` checks, section 12 for `0006_threatlint_organization_decisions.sql` (triage decisions), section 13 for `0007_threatlint_found_counts.sql` (found counts), section 14 for `0008_threatlint_github_access.sql` (access through a GitHub organization), which `web/tests/shared-library-org-github-rls.test.cjs` checks, and section 15 for `0009_threatlint_organization_model.sql` (the organization's model), which `web/tests/shared-library-org-model-rls.test.cjs` checks, and section 16 for `0010_threatlint_web_organizations.sql` (the web app's entrances), which the suite of section 14 checks, and section 17 for `0011_threatlint_web_model.sql` (the organization's model on the web, and confirmed roles), which `web/tests/shared-library-org-web-model-rls.test.cjs` checks, and section 18 for `0012_threatlint_confirmed_configuration.sql` (who may change the configuration), which the suite of section 17 checks, and section 19 for `0013_threatlint_web_changes.sql` (an administrator's changes in the web app), which `web/tests/shared-library-org-web-changes-rls.test.cjs` checks, and section 20 for `0014_threatlint_sealed_reports.sql` (the texts of reports encrypted, and no limit on their number), which the suites of sections 1 and 12 check, and section 21 for `0015_threatlint_web_reports.sql` (the reports in the web app), which `web/tests/shared-library-org-web-reports-rls.test.cjs` checks. 0014 changes what sections 1 to 13 say of texts and limits; they describe a project that has it. 0008 also replaces the functions of 0004 whose rules it changes; sections 1 to 13 describe a project that has it.

It comes after `0001_threatlint_shared_library.sql` (the shared library it replaces) and `0002_threatlint_gateway_directory.sql` (the web gateway's invitation directory, which it leaves as it is).

Examples are neutral: Acme, octocat (GitHub account 583231), alice@example.com.

## 1. Principles

- **A person is their GitHub account number** (`github_id bigint`). GitHub logins, Supabase user ids and `user_metadata` never decide access.
- **Each rule is implemented once**, as `threatlint_private.op_*(p_actor bigint, …)`. There are three thin wrapper families:
  - **Desktop:** `public.threatlint_*`, EXECUTE for `authenticated` only. The actor is `caller_github_id()`.
  - **Gateway:** `public.threatlint_gw_*`, EXECUTE for `threatlint_gateway` only. The actor is `p_actor`. Each wrapper also refuses (`forbidden`) unless `pg_has_role(session_user, 'threatlint_gateway', 'member')`, so a stray grant still can't open it to PostgREST, whose session user is `authenticator`.
  - **Service:** `public.threatlint_svc_*`, EXECUTE for `service_role` only, for the Edge Functions `threatlint-github` (§14), `threatlint-github-web` (§16), `threatlint-credentials-web` (§17, §19) and `threatlint-report-files-web` (§21). The actor is `p_actor`, which the function has proved, or whom a ticket was made for. Each wrapper also refuses (`forbidden`) unless the request runs as `service_role` (the setting `role`, which PostgREST sets for each request), so a stray grant still can't open it.
- **Access is read from tables on every call.** Nothing is cached in tokens.
- **Nothing is deleted.** No function deletes a row of a table this migration creates, no foreign key cascades, and a trigger refuses `DELETE` and `TRUNCATE` on every one of them, also for the project owner in the SQL editor (`hard_delete_refused`, §2). A row ends with a status and a time (`ended_at`, `status`, `deleted_at`) and stays. The audit trail (`events`) and what every published version says, its texts, findings and files (`threatlint_report_versions`, `threatlint_findings`, `threatlint_report_files`, `report_texts`, `finding_texts`), also refuse `UPDATE` (`append_only`), so nothing rewrites what was recorded or published. One update passes them: a version's `uploader_id` set to null with nothing else changed, only once that `auth.users` row no longer exists. It is the update the column's `on delete set null` key makes when Supabase Auth deletes the user, so deleting a user who published versions succeeds and leaves those versions otherwise as they were. Any other update of a version is refused, also one that sets `uploader_id` alone to null while the user still exists, changes it to another user, or nulls it together with any other column. The row is compared as text, not as `jsonb`, so a number of `quality`, `upload` or `local` written in another form of the same value (`1` as `1.0`) is a change too. These triggers, and the last-administrator backstop (§4), fire always (`ENABLE ALWAYS`), also with `session_replication_role = replica`. The project owner may redact a deleted report's texts by the procedure of the README (section 8), which turns the triggers of the versions, the findings and their texts off and on again in one transaction. Files in Storage are not rows of these tables: replaced and unpublished files are still removed from the bucket (§9), as Storage counts their bytes.
- **The tables are in third normal form.** No column holds a list or a group that other rows or rules read (such lists are rows of their own table), and no column holds a value another column or other rows already determine: copies, counts, sums and values computed from another column (a rank from a severity, a sort key from an id) are computed when read, with an index on the expression where a query needs one. A JSON document the Workbench sends and gets back whole, which no rule, filter or quota reads inside (a report's `quality`, `upload` and `local`, a finding's `evidence`; a publish of a version again only compares the `agentId` of `local` with the one sent, §6), is one value. Deliberate exceptions, each a fact of its own moment rather than a copy kept in step: an event's columns (what was true when it happened), an invitation's `expires_at` (the expiry it was made with), an organization's `created_by` (who created it, which the creator limits and the creation request read, also after that membership ends), and `people.user_id` and a version's `uploader_id` (the Supabase user of the last sign-in, and of the version's upload). A link's `app_id` and `github_org_id` (§14) are what its installation is at GitHub: the database cannot look that up, GitHub no longer answers for one that is gone, and the second is what has to be unique. In one table two columns depend on a part of the key: `finding_decision_findings.org_id` (the decision gives it) and `.version` (the decision and the report give it). They are there for its foreign keys: a finding's own key has both, and `org_id` in both keys is what keeps a decision from naming a finding of another organization. No row of these tables ever changes, so they stay the same. `publish_hours` (§20) is a kept sum: a publish adds up a day with it and never everything that was published before. One table pair is a kept count, on purpose: `upload_totals` and `upload_hours` (§4) repeat what `storage.objects` determines, because that table is Supabase's, which allows policies and triggers on it but no index ([its change of April 2025](https://supabase.com/changelog/34270-restricting-access-on-auth-storage-and-realtime-schemas-on-april-21-2025), [Storage schema](https://supabase.com/docs/guides/storage/schema/design)), and without one every upload would read every file of the project (§9).
- **No email address is stored** (0001's archived members keep the addresses 0001 stored, §4, encrypted by 0014; nothing reads them). A GitHub profile name that holds an at sign is not stored as a name (§4). Desktop administrators add people by GitHub account or invite them by GitHub login, which are public. Invitations by email address are the web gateway's: it keeps them encrypted in 0002's tables, and when the invited person accepts the emailed link and signs in with GitHub, it adds that GitHub account here (§7). What a report says is encrypted in the database with a key that the project keeps (§20), and opened by the functions that answer it. Organization names, GitHub logins and display names, and triage decisions ([§12](#what-is-stored-as-it-is)) are stored as they are.
- **`threatlint_private` is not exposed.** Its tables have RLS on and no grants. Every function this migration creates in it, and every `public.threatlint_*` wrapper, is `security definer`, has `set search_path = pg_catalog, pg_temp` and is owned by the migration's role. The temporary schema comes last on purpose: with an empty `search_path`, PostgreSQL still searches the caller's temporary schema first for type names, so a caller's `pg_temp.text` domain would run its check as the owner.
- **Supabase grants every new public function and table to `anon`, `authenticated` and `service_role` by default.** Every grant here is therefore revoked and then granted explicitly. A closing block asserts the result.

## 2. Errors

Every refusal is raised with a message of the form `'<code>: <text>'`. Clients branch on the code, not the text.

| SQLSTATE | Codes |
|---|---|
| `42501` | `not_signed_in` (no valid GitHub caller), `not_member` (no current membership, one that is paused (§14), a deleted organization, or no such organization: these are deliberately indistinguishable, also in timing: a caller without a membership is refused before any wait for the organization's row), `not_accepted`, `forbidden` (the role doesn't allow it) |
| `P0001` | `invalid`, `not_found` (an invitation, report or member inside an organization the caller is in), `conflict`, `limit`, `last_admin`, `suspended`, `removed`, `hard_delete_refused`, `append_only` |

- `removed` is reserved and not raised: a removed person has no current membership, so their calls refuse `not_member`.
- `hard_delete_refused` and `append_only` come from the triggers (§1), never from an RPC.
- The library RPCs (§6) keep 0001's `P0001` codes for the data they are given: `library_invalid_report`, `library_artifact_missing` (a declared file not in storage, or not of its declared size), `library_owner_conflict` and `library_quota_exceeded:<quota>`, where the quota is `ownerDay`, `libraryDay` or `scopeBytes` (§20). A project without 0014 has 0001's names (`ownerReports`, `ownerBytes`, `ownerFindings`, `scopeReports`, `scopeBytes`, `scopeFindings`) and `ownerRows` and `scopeRows`. Their role and state refusals use the codes above (`not_accepted`, `forbidden`, `suspended`).
- `threatlint_private.refuse(p_code text, p_text text)` raises these. It keeps 0001's signature and behaviour, because 0002's functions call it.

## 3. Identity helpers (`threatlint_private`)

- **`caller_github_id() returns bigint`.** NULL unless all of these hold:
  - `auth.jwt()->>'role' = 'authenticated'`, and `is_anonymous` is not true;
  - `auth.uid()` has exactly one `auth.identities` row;
  - that row has `provider = 'github'` and `provider_id ~ '^[1-9][0-9]{0,18}$'`.
- **`caller_github_claims() returns table(github_id bigint, login text, display_name text, fresh_at timestamptz)`**, from the same row:
  - `login` = `lower(coalesce(identity_data->>'preferred_username', identity_data->>'user_name'))`;
  - `display_name` = `coalesce(identity_data->>'full_name', identity_data->>'name')`;
  - `fresh_at` = `updated_at`: Supabase Auth rewrites `identity_data` from GitHub at every GitHub sign-in in a statement that moves `updated_at`; the identity's `last_sign_in_at` keeps its first sign-in and is not read. A token refresh moves neither.
  It reads no email.
- **Policy helpers** keep EXECUTE for `authenticated`, because Postgres checks EXECUTE for functions called inside policies:
  - `caller_github_id()` (the reports' select policy, §5);
  - `my_org_ids() returns setof text`: organizations where the caller has a **current accepted** membership that is not paused (§14) and the organization is not deleted;
  - `may_read_object(name text)`, `may_upload_object(name text)`, `may_change_object(name text)`, `is_pending_object(name text)` (§9).

## 4. Tables (`threatlint_private`)

Every table here has the no-delete triggers (§1). Foreign keys never cascade.

- **`organizations`**
  - `id text pk` (`^org_[A-Za-z0-9]{1,128}$`; new ones are `'org_' ||` 32 lower-case hex);
  - `slug text unique not null`, generated once on the server from the name using the gateway's grammar: 2–48 chars, `^[a-z0-9]+(-[a-z0-9]+)*$`, not in the reserved list (`admin api app assets auth c login logout management new settings static www`). Collisions get `-2`, `-3`, …;
  - `name text not null`: 1–80 chars after trimming, no control or bidi characters;
  - `created_by bigint`, `creation_request uuid`, `unique(created_by, creation_request)`;
  - `created_at`, `suspended_at`, `deleted_at`, `deleted_by`;
  - `byte_quota bigint`: the limit that the project owner gave this organization (§20), null for none. `report_quota int` is not read any more.
- **`people`**: `github_id bigint pk`, `user_id uuid unique null` (→ `auth.users`, on delete set null), `login text`, `display_name text`, `login_seen_at timestamptz`, `last_org_id text null` (→ `organizations`), `created_at`. No email column, and no at sign in `display_name`: a GitHub name that holds `@`, or a character whose NFKC form holds one (U+FF20, U+FE6B), is not stored (`person_name` answers null: the person keeps an earlier name, or has none and is shown by login), and a check refuses one, so a name with a handle (`Jane (@jane.doe)`) is dropped too.
- **`memberships`**: one row per membership, current or ended.
  - `id uuid pk`, `org_id`, `github_id`;
  - **at most one current membership** (`ended_at is null`) per `(org_id, github_id)`: a unique index on those where `ended_at is null`;
  - `role text` (`administrator | analyst | viewer`; roles are matched exactly, so `Analyst` is `invalid`);
  - `via text` (`creator | github_account | github_login | email_invitation | github_organization`). A membership `via 'github_organization'` is **automatic** (§14); every other one is **lasting**;
  - `invitation_id uuid null`: the login invitation a binding came from, of the same organization (`(invitation_id, org_id)` → `invitations (id, org_id)`). What the administrator typed for it is that invitation's `login`, and whose grant it is that invitation's `invited_by`; neither is copied here;
  - `pinned_login text null`: for a pin (`via 'github_account'` or `'email_invitation'`), the login the administrator's lookup returned when they added the account, shown until the person accepts;
  - `added_by bigint null`: whose grant a pin is; set for a pin only (`github_account`, `email_invitation`), null for a creator, a binding and an automatic membership; `added_at`, `accepted_at null`, `opened_at null` (when the person first opened it; each open is an event);
  - `ended_at null`, `ended_by bigint null`, `end_reason text null` (`removed | left | declined | revoked | dropped | github`), all three set together, but `ended_by` is null for `github`: an automatic membership that ended because of GitHub or the link, not by a person's removal. `dropped` is an unaccepted membership that ended with the administrator who granted it (below); `revoked` an unaccepted binding an administrator revoked.
  - A creator's membership is accepted at creation, and so is an automatic one.
  - An unaccepted membership is the grant of the administrator who made it, or who last set its role (a pin's `added_by`; `set_role` on a pin not accepted yet makes it theirs), or of a binding's invitation's `invited_by`: it ends (`dropped`) when that administrator is demoted, removed or leaves, and accepting it refuses `forbidden` unless they are still a current accepted administrator. The answers' `addedBy` names them likewise.
  - Only **current accepted lasting** administrators count for `last_admin`; a pinned or bound administrator who has not accepted does not, nor does an automatic one. So an organization always keeps an administrator who does not depend on GitHub.
  - **A removal is an ended membership.** A membership that ended `removed`, `left` or `declined` blocks every login invitation for that person made at or before its `ended_at` (§8); a newer one binds. A person pinned or bound again gets a new row; the ended one stays.
- **`invitations`**: login invitations.
  - `id uuid pk`, `org_id`, `login text` (lower-case, `^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$`), `role`, `invited_by bigint`, `created_at`, `expires_at` (7 days);
  - `status text` (`pending | used | revoked | superseded | dropped`), `status_at` and `status_by bigint`: when and by whom it ended, both null while it is `pending` (`created_at` and `invited_by` say when and by whom it was made);
  - `unique (id, org_id)`, which a binding's `(invitation_id, org_id)` references;
  - **at most one pending invitation** per `(org_id, login)`: a unique index on those where `status = 'pending'`.
  - An invitation is **open** while it is `pending` and `expires_at > now()`. Expiry is read, not written: an expired invitation keeps `pending`, every rule treats it as closed, and no job is needed. Inviting the same login again marks the pending one (open or expired) `superseded` and inserts a new row (new inviter, role, `created_at` and expiry). Only open invitations count toward `pending_per_org`. A binding marks it `used` (the membership's `invitation_id` names it). Revoking marks it `revoked`; its inviter losing the administrator role marks it `dropped`.
- **`events`**: the audit trail, append-only. `id bigint` identity pk, `at`, `actor bigint null`, `org_id text null`, `kind text` (a fixed list), and typed columns for what the kind is about: `subject_github_id bigint null`, `membership_id uuid null`, `invitation_id uuid null`, `report_id text null`, `role text null`, `reason text null` (a short code, such as why an invitation was skipped), `count integer null`. No JSON column. Every operation below that changes something writes at least one (an invitation skipped or deferred at binding too), and reads (`members`, the library's reads, `gw_membership`, `gw_organization`) write none.
- **`settings`**: one row (`id = true`) holding limits and flags, with these defaults:

  | Setting | Default |
  |---|---|
  | `org_report_quota` | 200 (not read any more, §20) |
  | `org_byte_quota` | 500 MiB: an organization with a `byte_quota` above it may use the last quarter of a day (§20) |
  | `person_report_quota` | 2000 (not read any more, §20) |
  | `person_byte_quota` | 2 GiB: the files of one person that no live report shows (§9) |
  | `person_history_rows` | 1,000,000 (not read any more, §20) |
  | `orgs_per_creator` | 10 |
  | `orgs_per_creator_per_day` | 3 |
  | `members_per_org` | 500 |
  | `pending_per_org` | 200 |
  | `adds_per_org_per_hour` | 100 |
  | `daily_new_orgs` | 500 |
  | `daily_new_people` | 5000 |
  | `daily_upload_bytes` | 20 GiB: what the project takes in a day (§20) |
  | `organizations_enabled` | true |
  | `text_key_sha256` | the SHA-256 of the key of the sealed texts, which 0014 writes (§20) |
  | `minimum_client` | null (any): the oldest desktop version that may open organizations, `<major>.<minor>.<patch>`. The database only answers it (`minimumClient`) and refuses nothing by it. **Not enforced yet:** no client reads it so far, so setting it has no effect; the desktop will refuse to open an organization and ask for an update before organizations are turned on |

- **`organization_changes(org_id, change_group, number)`**, pk `(org_id, change_group)`: a number for each group of an organization's data: `library`, `members`, `decisions`, `trackers`, `settings`, `team` and `work`. Every function that changes such data adds one (`record_change`) as the last step of its transaction, so a number that grew says that change is committed. An event's id would not do: it is given when the event is written, so a client could miss a change that commits late. No row reads as 0. 0004 writes `library` (a publish that changes the current version, and a delete) and `members` (every change of the list of members and invitations: an addition, invitation, binding, acceptance, decline, role, removal, leaving, revocation or drop, and the events of §14; one operation may add more than one). `members` is written with the event of the change (`log_event`), under the organization's row lock that each such operation holds. It does not count a new GitHub username or name of a member, nor an invitation that expires: the next read of the list shows those. 0005 writes `settings` (§11), 0006 `decisions` (§12). The other groups are written by nothing yet.
- **`upload_totals(owner_id, org_id, objects, bytes)`**, pk `(owner_id, org_id)`, and **`upload_hours(hour, shard, bytes)`**, pk `(hour, shard)`: what the bucket holds by uploader and organization, and the bytes it took in each hour of the last two days, for the caps of §9. Three triggers on `storage.objects` (`threatlint_uploads_added`, `_changed`, `_removed`) keep them in the transaction that changes the objects, whoever changes them; they never refuse anything. `threatlint_private.recount_uploads()` counts the bucket again and corrects them: the migration runs it, and the project owner does after changing `storage.objects` with triggers off (a restore with `session_replication_role = replica`; a trigger on Supabase's table cannot be `ENABLE ALWAYS`).
- **`schema_version(version text pk, applied_at)`**: holds the row `'0004'`, and `'0005'` once that is applied; 0004 then refuses to run. `'0006'` follows with section 12, `'0007'` with section 13, `'0008'` with section 14, `'0009'` with section 15, after which 0005 refuses to run, `'0010'` with section 16, `'0011'` with section 17, `'0012'` with section 18, `'0013'` with section 19, `'0014'` with section 20, and `'0015'` with section 21.
- **`archive_0001_members`, `archive_0001_reports`, `archive_0001_findings`**: 0001's library tables, moved here unchanged on the first application (§10). Nothing reads them; they keep 0001's rows. 0014 moves their texts, and the members' email addresses, into a column `sealed` (§20).

## 5. Library tables (`public`)

These have the no-delete triggers (§1) too.

- **`threatlint_reports`**: one row per report: whose it is, which version is current, and whether it is deleted. `org_id text not null` (→ `organizations`), `id` (0001's check), `owner_github_id bigint not null`, `version` (the current version, 24 hex; → `threatlint_report_versions` by `(org_id, id, version)`, deferrable initially deferred, as the report row comes first: a transaction that runs `SET CONSTRAINTS ALL IMMEDIATE`, or sets this key immediate, cannot publish a new report in it (`23503`); PostgREST runs each call in a transaction of its own that sets no such mode, so only a direct connection, such as the gateway's own, could), `updated_at bigint` (when the current version became current: the last publish), `deleted_at`, `deleted_by bigint`; **primary key `(org_id, id)`**. The owner for "yours" and quotas is `owner_github_id`. 0001's other columns are what a version says, below; `published_at` (the first publish) is the earliest version's, computed when read. Nothing here is a count or a copy: `formats`, `has_pdf`, `has_docx` (the current version's files), `finding_count`, `severity_counts` (its findings) and `bytes` (its texts, findings and files) are computed when read. The answers still carry those 0001's answers carried (all but `bytes`, which only an organization's `byte_quota` reads), in 0001's shapes.
- **`threatlint_report_versions`**: one row per published version, `(org_id, report_id, version)` pk (→ `threatlint_reports` by `(org_id, report_id)`): what that version says, 0001's report columns `origin`, `agent_id`, `label`, `title`, `source_kind`, `source_label`, `workspace`, `created_at`, `summary`, `quality`, `conversion_note`, `upload` and `local` with 0001's checks (`source_kind` is one of `agent-review`, `scan-import`, `scanner-review`, `mcp-client-review`, `runtime-scan`, `security-scan` and `other`; 0001 had neither `runtime-scan` nor `security-scan`), and who published it first and when: `uploader_id uuid null` (→ `auth.users`, on delete set null, the one update the triggers let through, §1; it takes the place of 0001's `owner_id`) and `published_at bigint`. A report's texts are those of its current `version`. What `title`, `source_label`, `workspace`, `summary`, `quality`, `conversion_note` and `upload` say is in `report_texts` (§20); the columns themselves are empty, `title` is `-`, and a check keeps them so. A republish adds the new version's row and keeps the earlier ones, and no row changes (`append_only`), so what an earlier version said is never rewritten.
- **`threatlint_report_files`**: one row per file of a published version: `(org_id, report_id, version, format)` pk (→ `threatlint_report_versions` by `(org_id, report_id, version)`), `format` (`md | pdf | docx`), `sha256` (64 lower-case hex), `size bigint`. A version's files are recorded at publish and must match the uploaded objects' `metadata.size`. Files of earlier versions stay as rows, and no row changes (`append_only`).
- **`threatlint_findings`**: 0001's columns plus `org_id` and `version`, less `owner_id` and `created_at` (copies of its report's, read from the report), keyed `(org_id, report_id, version, position)` (→ `threatlint_report_versions` by `(org_id, report_id, version)`). What `title`, `rule`, `location`, `body` and `evidence` say is in `finding_texts` (§20), and a check keeps the columns themselves empty. A report's findings are those of its current `version`; a republish adds the new version's rows and keeps the earlier ones, and no row changes (`append_only`). `severity_rank` and `id_key` are not columns: they are computed (`threatlint_private.severity_rank(severity)`, `threatlint_private.finding_id_key(finding_id)`, both immutable), with expression indexes where the list and sort queries need them.
- **RLS:** `select` for `authenticated` where `org_id in (select threatlint_private.my_org_ids())`, and a deleted report (a tombstone) only by its owner (`owner_github_id = caller_github_id()`); versions, findings and files only of a live report's current version. Reads normally go through the RPCs, which answer tombstones only as `deleted` ids.

## 6. Desktop RPCs (`public`, EXECUTE `authenticated`)

Every RPC raises `not_signed_in` when `caller_github_id()` is NULL. Arguments are named, as PostgREST calls them. "Member" means a current membership (`ended_at is null`) throughout.

**Shared shapes**
- **The organization entry:** `{ id, slug, name, role, accepted, opened, suspended, addedBy: { githubId, login } | null, addedAt, createdAt, via, lasting }`. `lasting` is false for an automatic membership (§14). `suspended` is a boolean: members read a suspended organization, and nobody publishes to it.
- **The sync answer:** `{ person: { githubId, login, name }, organizations: [entry…], canCreate, lastOrgId, minimumClient, retrySoon, paused: [{ id, name }] }`. `paused` names the live organizations where the caller is an automatic member whom GitHub does not confirm now (§14); they are not in `organizations`, nor is one the `lastOrgId`. `minimumClient` is `settings.minimum_client` (a text, or null). `canCreate` is false when a creator limit is reached or `organizations_enabled` is off. `retrySoon` is true when this sync left at least one organization for a later sign-in (§8 step 2: it was busy, or past the 50 one sync binds); it never says which. While it is true, the desktop app and the gateway sync again after a short back-off (a few seconds, growing), a few times at most, and the person's next sign-in tries again anyway.

**People and organizations**

| Function | Who | What it does |
|---|---|---|
| `threatlint_sync_me() → jsonb` | anyone signed in | Runs `op_sync_person` with the caller's claims (binding, §8), then answers the sync answer |
| `threatlint_create_organization(p_name text, p_request uuid) → jsonb` | anyone signed in | Creates the organization with the caller as an accepted administrator and answers its entry. The same `p_request` answers the same organization. Limits apply (the creator limits, where `orgs_per_creator` counts the caller's live organizations and their deleted ones that ever held a report, `daily_new_orgs`, and `daily_new_people` for a person not yet recorded), and with `organizations_enabled` off it refuses `limit` too |
| `threatlint_accept_organization(p_org text) → jsonb` | the invited person | Sets `accepted_at` and answers the entry. Refuses `forbidden` when the administrator who made the membership (`added_by`) no longer is one, and `limit` for a person not yet recorded once the day's budget of new people is spent (a pinned person may accept before any sync) |
| `threatlint_decline_organization(p_org text) → void` | the invited person | Ends the unaccepted membership (`declined`), so an older invitation never binds afterwards. An accepted membership refuses `conflict` (leave it instead) |
| `threatlint_open_organization(p_org text) → jsonb` | an accepted member | Sets `opened_at` the first time, and `people.last_org_id` (not through the gateway, §18); each open is an event. Refuses `not_accepted`, and `limit` for a person not yet recorded once the day's budget of new people is spent |
| `threatlint_leave_organization(p_org text) → void` | a member | Ends the membership (`left`); refuses `last_admin` to the last lasting administrator. Marks the leaver's pending invitations there `dropped` and ends the unaccepted memberships they granted there (`dropped`) |
| `threatlint_delete_organization(p_org text) → void` | a lasting administrator | Sets `deleted_at` and `deleted_by` and tombstones the organization's reports. It ends the link to a GitHub organization and the automatic memberships (§14); the others stay as they are |

**Members and invitations** (administrators only, unless stated)

| Function | What it does |
|---|---|
| `threatlint_members(p_org text) → jsonb` | Any accepted member may call it. Answers `{ members: [{ githubId, login, name, role, via, invitedAs, invitation, addedBy, addedAt, accepted, paused }], invitations: [{ id, login, role, invitedBy, createdAt, expiresAt }] }` for current memberships and open invitations. `invitations` is present for administrators only (others get no such key). For an **unaccepted** membership, `githubId` and `name` are null, and `login` is what the administrator chose: a binding's invitation `login`, or a pin's `pinned_login` (`invitedAs` is the same value, kept for the clients). `invitation` (an unaccepted binding's invitation id) is shown to administrators only; others get null. `paused` tells administrators that GitHub does not confirm an automatic member now, so they have no access (§14); others get null |
| `threatlint_add_member(p_org text, p_github_id bigint, p_login text, p_name text, p_role text) → jsonb` | Pins a membership (`via 'github_account'`, `accepted_at` null, `pinned_login` = `p_login`; `p_name` is not stored). Ended memberships of that person stay. Checks `adds_per_org_per_hour` and `members_per_org` (`limit`) before it refuses `conflict` for a current member. An automatic member is no conflict: the lasting membership replaces theirs and is accepted already (§14). The role administrator is `forbidden` to an automatic administrator |
| `threatlint_invite(p_org text, p_login text, p_role text) → jsonb` | `p_login` must match `^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$` after lower-casing. Inviting a login with an open invitation supersedes it with a new one (its inviter, role, `created_at` and expiry are the new ones; §8 compares them). Counts toward the pending and hourly limits. There is no email kind. The role administrator is `forbidden` to an automatic administrator (§14) |
| `threatlint_revoke_invitation(p_org text, p_invitation uuid) → void` | Marks the open invitation `revoked`, or else ends the unaccepted binding made from it (`revoked`; the member's `invitation`); `not_found` when neither is there |
| `threatlint_set_role(p_org text, p_github_id bigint, p_role text) → void` | Refuses `last_admin`. Demoting an administrator marks their pending invitations there `dropped` and ends the unaccepted memberships they granted there (`dropped`). On a pin not accepted yet it also sets `added_by` (and `added_at`) to the administrator who set the role, so the pin goes with them as their own pins do. An automatic administrator sets any role of an automatic member, but making a lasting one an administrator is `forbidden` (§14) |
| `threatlint_remove_member(p_org text, p_github_id bigint) → void` | Refuses `last_admin` and ends the membership (`removed`). Marks the removed person's pending invitations there `dropped`, ends the unaccepted memberships they granted there (`dropped`), and marks the open invitations of their login there `revoked` |

`set_role` and `remove_member` find a member by GitHub number only when the membership is accepted or was pinned by number (`creator`, `github_account`, `email_invitation`): an unaccepted binding of a login invitation refuses `not_found`. An administrator revokes such a binding by its `invitation` id. A login invitation names a public GitHub account, so a binding's number reveals nothing the administrator could not look up; the rule only keeps the two ways of addressing a member apart.

**Library.** These are 0001's functions, ported with `p_org text` as the first argument. Each first requires a current **accepted** membership in a non-deleted organization (an unaccepted one refuses `not_accepted`, as `members` and `open` do), except `threatlint_stale_objects`:
- `threatlint_publish_report(p_org text, p_report jsonb, p_findings jsonb)`: `p_report` may also carry `agents`, the agent's current and retired ids (as `list_reports` takes `p.agents`), which only the comparison with a version published before reads (below) and which is not stored
- `threatlint_delete_report(p_org text, p_id text)`
- `threatlint_my_versions(p_org text)`: the caller's own reports there, `{ "<report id>": "<version>" | "deleted" }`
- `threatlint_id_taken(p_org text, p_id text)`
- `threatlint_list_reports(p_org text, p jsonb default '{}')`: `p` is 0003's (`q`, `source`, `agent`, `agents`, `mine`, `limit`, `offset`): `agents`, when an array, lists every stored id of one agent (its current id and its retired ids) and replaces `agent`
- `threatlint_list_findings(p_org text, p jsonb default '{}')`; with 0007 each item also has `found_count` (§13)
- `threatlint_facets(p_org text)`
- `threatlint_get_report(p_org text, p_id text)`
- `threatlint_stale_objects(p_org text, p_limit integer default 1000)`: needs no membership. It lists only the caller's own objects (`owner_id = auth.uid()`) under `<p_org>/` that are not published files and were last written more than an hour ago, as the storage policies let an uploader see and delete them (§9): an uploader removed from the organization, or whose organization was deleted, finds their stranded files there. It never lists anyone else's object, and answers `[]` for an organization where the caller has none.
- `threatlint_organization_state(p_org text)`: `{ role, suspended, name, minimumClient, changes: { library, members, decisions, trackers, settings, team, work } }`. What a client asks every minute, and before it sends work it kept. `changes` holds the numbers of `organization_changes` (§4); a client reads again only the groups whose number changed
- `threatlint_metric_reports(p_org text, p_after text default null)`: `{ change, reports: [{ id, version, agent_id, label, source_kind, workspace, created_at }], next }`, the live reports by `id` (byte order), 5,000 a page. `next` is the `p_after` of the next page, null on the last. `change` is the `library` number: a client that reads several pages starts again when it differs between them
- `threatlint_metric_facts(p_org text, p_reports jsonb)`: `p_reports` is `[{ id, version }]`, 1 to 5,000 of them (else `invalid`). `{ reports: [{ id, version, findings: [{ finding_id, title, severity, confidence, disposition, rule, cwe, fingerprint, has_evidence }] }], left: [id] }`, and with 0007 `finding_key` in each finding (§13): whole reports in the order asked for, until the next one would take the answer past 5,000 findings; `left` names that one and the rest, to ask for again. A version that is no longer the current one of a live report is in neither list. It answers no finding's text and no evidence

The last three write no event.

Ported from 0001 unchanged: validation, the per-publisher advisory lock, the timeouts, tombstones and the answer shapes (with the removed columns computed, §5). What changes:
- **Publishing** needs the administrator or analyst role and an organization that isn't suspended. It records the version's texts in `threatlint_report_versions`, its files in `threatlint_report_files` (sha256 and size, matching the uploaded objects' `metadata.size`) and its findings under the new `version`, keeping the earlier versions' rows, and points the report at it (`version`, `updated_at`). It stores the texts encrypted, and refuses what the day or the organization's own `byte_quota` has no room for (§20).
- **A version published before** (a report changed back to it) keeps its rows: the publish must carry exactly its texts (every column of its `threatlint_report_versions` row but `origin`, `uploader_id` and `published_at`, which say who published it first, where and when), files (format, sha256, size) and findings (every column, by position), and writes none of them again; it only points the report at that version again (`version`, `updated_at`). Anything else, a finding more or fewer included, is `library_invalid_report` (publish it as a new version). Files are compared as recorded (format, sha256, size): the database cannot read a file's bytes, and the sha256 is the uploader's own, at a first publish as at a change back. A change back points again at the object in storage then, which only the report's owner (its uploader) can have written: once a report moves on from a version, its files are no longer published, and the owner may replace or remove them (§9), as the Workbench removes a replaced version's files. One exception, for an agent renamed since: the Workbench hashes a version's agent id as the agent's first retired id, so after a rename it sends the same version under the current id. The version's `agent_id`, and the `agentId` of its `local` (the Workbench's `{ sessionId, agentId, timestamp }`), each match the one sent when they are equal, or when the stored id and the sent id are both strings of `p_report.agents`. The stored row keeps the ids it was first published with; nothing is rewritten. Only the string elements of `agents` count; without `agents`, or with one that is not an array, the comparison is exact. A `local` `agentId` sent but not stored, or stored but not sent, never matches, nor does one that is not a string unless it is equal. Every other key of `local` is compared exactly. A new version stores the agent ids it is sent with.
- **Deleting** sets the tombstone (`deleted_at`, `deleted_by`) and changes nothing else: every version's texts, findings and file rows stay as they were published, and so does the time of its last publish (`updated_at`). (0001 cleared the label, source label, workspace and agent, and removed the findings, summary and other texts; 0004 keeps them, as nothing is deleted. A deleted report is answered only as a deleted id, so no answer shows them.) The project owner may redact a deleted report's texts (README, section 8). A report belongs to its organization: any current accepted administrator or analyst deletes it, whoever published it; a viewer deletes none, their own included (`forbidden`, whatever the id); nobody without an accepted membership does. Who may delete is decided once the organization's row is held, so a removal that commits while the call waits refuses it. The tombstone makes the files pending: their uploader removes them from the bucket (§9), also after leaving. It answers `{ id, version, formats: { md, pdf, docx } }`, or null for a report that is missing or deleted.
- **Numbers** in `p_report` (`createdAt`, `artifacts.<format>.size`) may be written with a zero fraction (`90.0`); other fractions are `library_invalid_report`. `p_report.artifacts` keeps its 0001 shape; it is stored as rows of `threatlint_report_files`.

## 7. Gateway RPCs (`public`, EXECUTE `threatlint_gateway` only)

Each one takes `p_actor bigint` as its first argument (the verified GitHub number), refuses a value that isn't positive (or is null) with `not_signed_in`, and does exactly what its desktop twin does:
- `threatlint_gw_sync_person(p_actor, p_login text, p_name text, p_fresh_at timestamptz)`: the gateway passes the **current** login from GitHub's API. No email.
- `threatlint_gw_create_organization`, `threatlint_gw_accept_organization`, `threatlint_gw_decline_organization`, `threatlint_gw_open_organization`, `threatlint_gw_leave_organization`, `threatlint_gw_delete_organization`
- `threatlint_gw_members`, `threatlint_gw_invite`, `threatlint_gw_revoke_invitation`, `threatlint_gw_set_role`, `threatlint_gw_remove_member`
- `threatlint_gw_organization_state(p_actor, p_org)`, `threatlint_gw_metric_reports(p_actor, p_org, p_after default null)`, `threatlint_gw_metric_facts(p_actor, p_org, p_reports)`
- `threatlint_gw_add_member(p_actor, p_org, p_github_id, p_login, p_name, p_role, p_via text default 'github_account', p_invited_at timestamptz default null)`: as its twin, and `p_via` may also be `'email_invitation'`, which needs `p_invited_at`, the time the emailed invitation was made (0002's `created_at`; not in the future), and is the only way that takes one (else `invalid`). As a login invitation (§8), an emailed one made at or before a membership of that person ended `removed`, `left` or `declined` there is refused `forbidden`: a new invitation is needed. That is how an emailed invitation (0002's directory) ends here: when the invited person accepts the link and signs in with GitHub, the gateway adds their account on behalf of the administrator who sent it (`p_actor` = that administrator, who must still be a current accepted administrator: else `forbidden`, or `not_member` once they have no current membership), then accepts it as the person (`threatlint_gw_accept_organization`). The email address never reaches these tables.

Two are gateway-only:
- `threatlint_gw_membership(p_actor bigint, p_org text) → jsonb | null`: `{ role, accepted, slug, name, suspended }` for a current membership that is not paused (§14) in a non-deleted organization, else null. It never raises for a non-member.
- `threatlint_gw_organization(p_id text default null, p_slug text default null) → jsonb | null`: `{ id, slug, name, createdAt, suspended, deleted }`. Given both, both must name the same organization (else null); given neither, null. This replaces the gateway's company registry.

Section 16 has five more, and section 21 those for the reports. A gateway asks `threatlint_gw_access` for what somebody may do, not `threatlint_gw_membership`, whose null does not say why.

## 8. Binding (`op_sync_person`)

`op_sync_person(p_actor, p_user_id uuid null, p_login, p_name, p_fresh_at)` runs in one transaction. It never waits for an organization, so nobody can hold up someone else's sign-in by keeping an organization busy (a publish holds its row for the whole publish). What it leaves for later, it says (`retrySoon`).

1. **Check the login.** The login counts only when it is current: it is ignored when the person's own recorded login is another one seen after `p_fresh_at`, or another person holds it with a `login_seen_at` after `p_fresh_at`. Syncs that claim the same login take a lock of that login in turn, so each checks what the one before it wrote. A stale identity never takes a login back from its fresh holder.
2. **Lock the organizations, then the invitations.** An invitation is a candidate when **all** of these hold:
   - it is open (`pending`, not expired);
   - its `login` is the current login;
   - `created_at <= p_fresh_at`;
   - its inviter is **currently an accepted administrator** of the organization;
   - no membership of (organization, caller) ended `removed`, `left` or `declined` at or after its `created_at`;
   - the organization isn't deleted, and has fewer than `members_per_org` current members or the caller is one of them.

   This is read without locks. A matching invitation that fails one of the last three is skipped and recorded in `events` (at most 50 a sync). The organizations of the candidates are then locked in id order, `for update skip locked`, **at most 50 locked** (as every membership change locks the organization first). The 50 count only organizations actually locked: an organization another transaction holds (a publish, a membership change, another sync) is skipped and takes no other's place, and an invitation that cannot bind takes none either. An organization skipped, or past the 50, is **left for a later sign-in**: none of its invitations is read, bound or used, an `invitation_deferred` event is written (for the first 50; `person_synced` records how many) and the answer says `retrySoon`. Then the matching invitations of the locked organizations are locked (`for update`, never `skip locked`) and checked again under the lock: one that fails a condition now is skipped and recorded.
3. **Create memberships.** Insert one per organization where the caller has no current membership (`via 'github_login'`, `invitation_id`, `added_by` null: the grant is the invitation's inviter's, `accepted_at` null), while the organization has fewer than `members_per_org` (else the invitation is skipped and recorded). When several invitations of one organization match **this sign-in**, the **least-privileged** role wins. The rule holds within one sign-in only: any sign-in after one that left the organization for later binds the least-privileged role of those it matches then, and the person's later sign-ins mark the others `used` without changing the role. Ended memberships stay. Where the caller's current membership is automatic, an invitation someone else made replaces it with a lasting one, accepted already (§14).
4. **Finish.** Mark the used invitations `used`, lock the people rows it writes (the person's, the login's stale holder's and the Supabase user's former person's) in `github_id` order, as `delete_organization` locks the rows it changes, so two such writers never wait for each other in a cycle. Record the person (within `daily_new_people`, else `limit`, which undoes the whole sync), update them (the login moves from its stale holder, `login_seen_at` only forward, and a login of their own seen after `p_fresh_at` is kept) and write events.

The day's budget of new people is checked under one project-wide lock, held to the end of the transaction. Every operation that records a person (sync, create, accept, open) takes it last, after its organization locks and anything else it may wait for, so one new person whose call waits never holds up the others.

## 9. Storage (bucket `threatlint-reports`)

Object names are `<org_id>/<report_id>/<version 24 hex>/report.<md|pdf|docx>`. The bucket keeps 0001's 32 MiB file limit and three MIME types. Objects 0001 stored (named `<user id>/…`) stay in the bucket; no policy reaches them and no cap counts them.

Each operation has a permissive policy for `authenticated` and a **restrictive** one of the same condition for objects of this bucket (`bucket_id is distinct from 'threatlint-reports' or …`), and `anon` has a restrictive policy that reaches no object of the bucket. Postgres ORs permissive policies, so a policy added to `storage.objects` later (for another bucket, or a Dashboard template without a bucket filter) still cannot open this bucket.

| Policy | Allowed when |
|---|---|
| **Select** | An accepted member of segment 1 (tested once per statement against `my_org_ids()`) and `may_read_object(name)`: the object is a file of the current version of a live report there (`threatlint_report_files`), or the caller's own upload. Or the caller's own object (`owner_id = auth.uid()::text`) with `is_pending_object(name)` (a well-formed name that is not a published file; it takes no lock): an uploader sees, and so may delete, their own files that are not published, also once removed or once the organization is deleted |
| **Insert** | `owner_id = auth.uid()::text` and `may_upload_object(name)`: an accepted administrator or analyst in segment 1; the organization isn't suspended; the report id isn't owned by another person in that organization; under the caps below; no custom `user_metadata` |
| **Update** | `owner_id = auth.uid()::text`, `may_change_object(name)` (a well-formed name that is not a file of the current version of a live report), and the new row passes `may_upload_object` |
| **Delete** | `owner_id = auth.uid()::text`, plus `may_change_object(name)` |

The caps of `may_upload_object` count only well-formed names (`<org_id>/…`):
- **The uploader's**, bucket-wide by `owner_id`: fewer than 1,000 objects, and fewer bytes than `person_byte_quota`, that are not files of the current version of a live report of theirs. So nobody fills the bucket without publishing. The files of a replaced version count until they are removed: their uploader may replace them, and each time takes room of the project's day.
- **The day's**: `day_room` (§20) has room for the person and for the project.

The uploader's and the day's are read from `upload_totals` and `upload_hours` (§4), so an upload costs the same however many files the organization or the project has. Those totals count published files too. So once a person's own reach one of the two bounds, which is normal from some 330 reports with three files each, every upload looks up the files of their live reports by name, and takes longer the more they have (measured: about 0.3 s with 60,000 files).

`may_change_object` **tries** the uploader's publish lock in share mode (a publish holds it exclusively) and never waits for it. While a publish of that uploader is in progress, a replacement or delete of their file is refused at once (an upsert with `42501`; an update or delete changes nothing) and is tried again later, except an upsert of a file that publish has already checked: the publish holds that object's row (`FOR SHARE`) to its end, and an upsert locks the existing row before its policy runs, so it waits until the publish ends, and is then refused (`42501`) as a published file, or goes ahead if the publish was refused and rolled back (the publish never waits for it, so there is no deadlock); otherwise the change holds the lock to its end, and a publish waits for it and then checks the file as committed. Waiting would deadlock: Storage may lock the object row before the policy runs (an upsert locks the existing row first), while a publish holds the lock and waits for that row. Reads (`is_pending_object`) take no lock.

## 10. Migration 0004 behaviour

- **Run as the project owner** (`postgres`), in one transaction (the SQL editor does; with psql, `--single-transaction -v ON_ERROR_STOP=1`). It is **idempotent**: applying it twice changes nothing. A project that took an earlier text of 0004 ends as a fresh one: what that text lacked (columns, tables, the checks of usernames and of `source_kind`) is added or replaced.
- **It refuses to run once 0005 is recorded** in `schema_version`, in its first statement: it revokes every grant on the `threatlint_*` functions and asserts an exact list, which would undo 0005.
- **Preconditions:** a Supabase project (the `auth` and `storage` schemas, `auth.identities`, the roles `anon`, `authenticated` and `service_role`), run as a role that bypasses row level security, and 0001 and 0002 applied (0002's `public.threatlint_invitations` exists). The `supabase_realtime` publication, when it exists, is neither `FOR ALL TABLES` nor `FOR TABLES IN SCHEMA` `public` or `threatlint_private`: such a publication publishes every table of 0004 and 0002 and cannot leave one out, so the closing assertion (below) could never pass. 0004 refuses it in its first statement, before any change, with a message naming the publication and what to do (take the schema out, or create the publication again, and add back one by one the tables Realtime streams). Of tables added one by one, 0001's three are taken out on first application (below); any other table of 0002 or 0004 added one by one fails the closing assertion, which names it, and nothing changes. 0003 (the report list's agent aliases) is not required: it only replaced 0001's report list, which 0004 drops, and 0004's own list takes its `agents`.
- **On first application** it keeps 0001's library: it moves `public.threatlint_members`, `public.threatlint_reports` and `public.threatlint_findings` into `threatlint_private` as `archive_0001_members`, `archive_0001_reports` and `archive_0001_findings` (rows unchanged, RLS on, no grants, the no-delete triggers; their foreign keys to `auth.users` are dropped and the one between them no longer cascades, so deleting a Supabase user never reaches them), takes any of them the project owner added to the `supabase_realtime` publication one by one (`pg_publication_rel`) out of it first, and leaves 0001's files in the bucket. Organizations start empty: nothing of 0001 is carried into them. Then it drops 0001's storage policies (by their exact names), RPCs and helpers, except `threatlint_private.refuse(text, text)`, which it replaces with the same signature and behaviour.
- **On every application** it drops 0001's storage policies, RPCs and helpers again, so a 0001 applied over it statement by statement (past its own refusal) leaves nothing of 0001's rules behind once 0004 is applied again. A table such a run created again is left as it is.
- **It leaves 0002 as it is:** its tables, functions, triggers and grants. 0002 can be applied again after 0004 and still works.
- **0001 and 0003 gain a first statement** that raises when `threatlint_private.schema_version` holds `'0004'`, so neither can be re-applied over 0004 (0001 would bring back its tables and storage policies, 0003 a report list over tables 0004 replaced).
- **It creates the role `threatlint_gateway NOLOGIN`** when missing. The owner later gives it LOGIN and a password; see the README.
- **A closing DO block asserts:**
  - no API role has USAGE on `threatlint_private`;
  - `anon` can execute no `threatlint` function;
  - `authenticated` can execute exactly the desktop wrappers and the policy helpers;
  - `threatlint_gateway` can execute exactly the gateway wrappers;
  - `service_role` can execute exactly 0002's `public.threatlint_gateway_*` functions and none of 0004's;
  - (the project owner's optional Before User Created hook, `public.threatlint_before_user_created`, README step 6, is left out of the revokes and of these function assertions: Supabase Auth calls it, and it keeps the grants and settings the owner gave it);
  - no API role holds a write grant on a `threatlint_` table, nor any grant on a table of `threatlint_private`, a column grant included (one another role made keeps the migration failing until it is revoked);
  - no `threatlint_` table is in the `supabase_realtime` publication (when it exists);
  - every function 0004 creates in `threatlint_private`, and every `public.threatlint_*` wrapper of 0004, is `security definer` with `search_path = pg_catalog, pg_temp` and owned by the migration's role (0002's functions keep their own settings);
  - every table 0004 creates (and the archive tables) has row level security on and both no-delete triggers, `events`, `threatlint_report_versions`, `threatlint_findings` and `threatlint_report_files` also their `append_only` trigger, and `memberships` its last-administrator trigger, each enabled always;
  - no foreign key of those tables cascades;
  - the three triggers on `storage.objects` that count uploads are there and enabled;
  - the policies on `storage.objects` that name the bucket are exactly 0004's nine (four permissive, five restrictive).

## 11. Connections and settings (migration 0005)

What an organization has configured: its connections to code hosts, trackers, scanners, model providers and records, with their saved secrets, and its settings. Every accepted member reads all of it but the secrets; only administrators change it, and since 0012 only confirmed ones in the desktop app (§18). Everything of §1 and §2 holds here too. Where this section says "the usual refusals", they are `not_signed_in`, `not_member` and `not_accepted`.

### Tables (`threatlint_private`)

All have row level security, no grants and the no-delete triggers; the ones marked append-only refuse `UPDATE` too.

- **`integrations`**: `id uuid pk` (chosen by the client, as a secret is sealed to it before it is saved), `org_id`, `provider`, `revision int` (the current one), `is_default`, `created_by`, `created_at`, `deleted_at`, `deleted_by`. At most one live default per organization and provider. The provider never changes. Its kind (`tracker | source | scanner | model | records`) is not stored: the provider determines it (`integration_provider`).
- **`integration_revisions(integration_id, revision, name, enabled, moved, changed_by, changed_at)`** and **`integration_fields(integration_id, revision, name, value)`**, append-only: each save is a whole new revision. `moved` says that an address field (below) differs from the revision before. The fields are those the provider has; the table itself refuses the name of a secret, in any case. A value is 1 byte to 8 KiB. A `baseUrl`, `instance` or `repositoryUrl` starts with `https://` or `http://`. An address in any field holds no username or password.
- **`integration_secrets`**: a row for each secret ever saved: `name`, `ciphertext`, `set_by`, `set_at`, `ended_at`, `ended_by`, `end_reason` (`replaced | destination | removed`). A secret that ends loses its ciphertext and keeps its row. Deleting the organization ends all of them (`removed`), by a trigger on `organizations`: nobody could do it afterwards. The trigger refuses `deleted_at` without `deleted_by` while there are any.
- **`integration_secret_receipts(secret_id, github_id, received_at)`**, append-only: the first time a person's own computer received a secret (the desktop entrance of `use_integration`; the service's leaves none). `received_secrets` answers it for the people who left or are viewers now.
- **`organization_settings(id, org_id, name, value, set_by, set_at)`** and **`organization_setting_items(setting_id, item)`**, append-only: the newest row of a name is the setting; one without a value or items is cleared. Items are the texts of `allowed_models`, the only list.
- **`events`** gains `integration_id uuid null` and the kinds `integration_saved` (`count` is the revision), `integration_default_set`, `integration_default_cleared`, `integration_removed`, `integration_secret_set` and `integration_secret_ended` (`reason` is the secret's name), `credential_used` (`reason` is the purpose) and `setting_set` (`reason` is the setting's name).
- **`settings`** gains three limits: `integrations_per_org` (50), `config_changes_per_org_per_day` (200: saves, defaults, removals and settings) and `changes_per_group` (100,000 for an organization's `settings` number).

### Secrets

- The database accepts only a **sealed** secret: `v1:<8 hex>:<base64>`, the format of `web/lib/organization-records/codec.cjs`. It holds no key and cannot check more than the form.
- A secret is **bound** to its organization, connection, provider, kind and name, and to the fields that say where it is sent and as whom. `web/lib/organization-data/integration-providers.cjs` is the list; `threatlint_private.integration_provider(p_provider)` is the database's copy (the kind, all fields, the address fields and the fields of each secret). 0009 has its current form (§15), and the suite of 0009 compares the two. A save that changes one of those fields without a new secret **ends the saved secret** (`destination`).
- No answer, event or refusal holds a ciphertext but the answer of `use_integration`.
- For the desktop app, the key is in one place: the Edge Function `threatlint-credentials` (`functions/threatlint-credentials/`), as the project secret `THREATLINT_CREDENTIALS_KEY`. It decides nothing about people. It asks this database with the caller's own sign-in: `organization_state` before it seals (administrators, not while suspended) and `use_integration` to open, whose refusals it passes on. A computer sends it what was typed and saves the sealed answer itself; what it opens goes to the computer of the person who may use it, so a receipt is written.

| Action | Body | Answer |
|---|---|---|
| `status` | `{ action }` | `{ ready: true }` |
| `seal` | `{ action, organization, integration, provider, fields, secrets: { <name>: <typed> } }` | `{ secrets: { <name>: <sealed> } }` |
| `open` | `{ action, organization, integration, purpose }` | the answer of `use_integration`, its secrets opened |

  Its own refusals have the form of the database's: `not_configured` (503, no key), `unreadable` (409, a secret that this key and binding do not open) and `unavailable` (503).

### Functions

Desktop wrappers are named below; the web gateway has the same as `threatlint_gw_*` with `p_actor` first. Those that change something refuse there since 0012 (§18), and `threatlint_gw_use_integration` is gone since 0013. §19 says what 0013 adds to the answers of `threatlint_integrations` and `threatlint_integration_history`.

- **`threatlint_integrations(p_org)`** → `{ change, memberSince, integrations: [entry] }`, by name. `change` is the `settings` number; `memberSince` is when the caller accepted. An **entry** is `{ id, provider, kind, name, enabled, isDefault, revision, fields: { <name>: <text> }, secrets: { <name>: { setBy, setAt } }, createdBy, createdAt, changedBy, changedAt, destinationChangedBy, destinationChangedAt }`. A person is `{ githubId, login }`. The last two are of the newest `moved` revision, null without one: a changed account (a username, an app id, a sign-in type) ends a secret but is no new destination. A client tells members of a connection by `createdBy` and `createdAt` until it was moved.
- **`threatlint_save_integration(p_org, p_integration, p_revision, p_connection, p_secrets = null)`** → entry. `p_connection` is exactly `{ provider, name, enabled, isDefault, fields }`, with no field the provider does not have; `p_secrets` is `{ <name>: <sealed> }` for the ones that change. `p_revision` is the revision it started from, 0 for a new connection. A stale one is `conflict: @login changed this connection after you opened it`. A connection that is off is never the default.
- **`threatlint_remove_integration(p_org, p_integration)`** → `{ id }`. It ends the secrets. It is allowed while the organization is suspended and past every limit, so a confirmed administrator can always withdraw a secret.
- **`threatlint_set_default_integration(p_org, p_integration)`** → entry. Nothing changes when it already is the default.
- **`threatlint_integration_history(p_org, p_integration)`** → `{ id, provider, name, entries }`, the newest 200 first, also after a removal. An entry is `{ at, by, kind }` and: for `saved`, `revision` and `changes: [{ field, from, to }]` (`name` and `enabled` among them); for `secret_set`, `secret` and `replaced`; for `secret_ended`, `secret` and `reason`; nothing more for `default_set`, `default_cleared` and `removed`.
- **`threatlint_use_integration(p_org, p_integration, p_purpose)`** → `{ id, provider, kind, name, revision, fields, secrets: { <name>: <sealed> } }`, for administrators and analysts; a viewer is `forbidden`, and so is, for a connection with a secret, a person whose role is not confirmed (§17). A connection that is off answers only the purpose `test`, for which the credential service opens it to an administrator alone. It writes `credential_used` at most once an hour for each person and connection, and the receipts.
- **`threatlint_received_secrets(p_org)`** → `{ people: [{ person, role, endedAt, secrets: [{ integration, name, provider, secret, receivedAt }] }] }`, for administrators, also while the organization is suspended: the people who may no longer use a connection, and the secrets their computers received that are still in use. `role` is `viewer` for a member who is one now, null for someone who is no longer an accepted member; `endedAt` is when they left or were made a viewer, whichever is later. A secret leaves the list when it is replaced or removed, and a person when they are an analyst or administrator again. Someone whose automatic membership ended is listed as anyone who left; one who is paused (§14) is not, as they are still a member.
- **`threatlint_organization_settings(p_org)`** → `{ change, settings: { <name>: { id, value, setBy, setAt } } }`: the settings ever set, `value` null for a cleared one.
- **`threatlint_set_setting(p_org, p_name, p_value, p_from = null)`** → the setting's entry. `p_value` null clears it. `p_from` is the `id` it started from, null when it was never set; a stale one is a `conflict`. Names (`threatlint_private.organization_setting_names()`): `scan_model`, `general_model`, `allowed_models`, `aws_start_url`, `aws_sso_region`, `aws_region`, `aws_account_id`, `aws_role`, `sso_url`, `report_footer`, `email_domain`, `secret_validation`. The database checks the size and the type; what a value means is the Workbench's to check. Threatlint releases from 0009 on call neither of these two functions: the saved rows stay and are not used.

Besides the usual refusals: a change by anyone but a confirmed administrator with their own sign-in is `forbidden` (§18); `suspended` for every change but a removal, and for a use; `limit` past one of the three limits; `invalid` for anything not as above; `not_found` for a connection of another organization, a removed one or none (the three alike).

### Behaviour of the migration

It refuses to run without 0004 and records `'0005'`. It can be applied again, also after 0006, 0007 and 0008 (its list of event kinds has those of 0008), until 0009 is recorded, which replaces functions of it: then it refuses in its first statement. The owner's limits stay. 0004 can no longer be applied after it. Its closing block asserts the grants, function settings, row level security, triggers and foreign keys of what it creates, and that none of its tables is in the `supabase_realtime` publication.

## 12. Triage decisions (migration 0006)

What the administrators and analysts of an organization decided about the findings of its reports: TRUE POSITIVE, FALSE POSITIVE or REMEDIATED, who and when, and on what evidence. Every accepted member reads all of it. Everything of §1 and §2 holds here too, and "the usual refusals" are those of §11.

A decision is a row that is only added. The newest one of a finding is its current decision, computed when it is read.

### Which finding is the same

A decision is recorded about one finding of one published version of a report: `(org_id, report_id, version, position)`. It applies to a finding of the report's **current** version only if

- the organization and the report's id are the same, and
- every published field of the two is the same: finding id, fingerprint, title, severity, confidence, disposition, unverified, rule, CWE, scanner, location, evidence and body. Only its place in the report may differ.

`threatlint_private.finding_words`, a digest of all of them, is the only place that says so. Two reports never share a decision, not even two reports on the same repository: nothing in a published report shows which repository and which revision it was made from. Its workspace is a name that two repositories can have, and the fingerprint is made of the reviewer, the finding id, the title and the evidence, so different weaknesses can have the same one. When it is not sure, findings are kept apart, because a decision on the wrong one would hide a vulnerability. The price:

- The same weakness in two reports, or found again by a new review, has to be decided again.
- A version that words a finding differently, moves it to another line or rates it differently shows it undecided. The earlier decision stays in the tables, and applies again if a version says exactly the same again.
- Two findings of one version that are the same word for word share their decisions.
- A decision is about what the report says, not about the code as it is today: a weakness that came back in the code shows only in a new report.

On a computer, the Workbench finds the row of a finding by the report's id, the finding id and the fingerprint. If several rows match and their decisions differ, it shows each different history with the number of findings that have it, and a decision is recorded for the findings of the one the person chose. A working copy of another version than the current one shows none, and nothing can be decided on it.

When the project cannot be read, the evidence pages still show what the computer holds, with the last known decisions and their time, or a sentence that they could not be read: never as undecided. Metrics counts without the decisions and says so. Nothing is recorded, and an MCP tool whose answer states a decision refuses.

A client says with `from` which decision it read. The Workbench never fills it in: a review that names none counts as made without seeing one.

### What is stored as it is

Reasons, claims and quotes may hold source code. They are stored as they are: 0014 encrypts the texts of the reports only (§20). They have the same protection otherwise: no grants, row level security, and functions that answer accepted members only.

### Tables (`threatlint_private`)

All have row level security, no grants, and triggers that refuse `DELETE`, `TRUNCATE` and `UPDATE`.

- **`finding_decisions`**: `id bigint pk`, `org_id`, `disposition`, `reason`, `safe_behavior` (never empty for a FALSE POSITIVE), `decided_by` (a GitHub number), `decided_at` (the database's clock), `bytes` (what it counts toward the limits: the decision as `jsonb` writes it, and 512 for each row it may add to these tables, where a finding counts as two: its own and its digest's). The ids of one finding's decisions go up in the order they were made.
- **`finding_decision_findings(decision_id, org_id, report_id, version, position)`**: the findings it is about, as the version that was current then says them.
- **`finding_decision_words(org_id, report_id, version, position, words)`**: the `finding_words` of each finding that has a decision, kept from its first one on, so reading decisions reads the texts of at most the report's current version, however many versions were decided. Every row of `finding_decision_findings` needs one. A later migration that changes `finding_words`, or adds a column to `threatlint_findings`, has to work them out again. 0014 replaces it with one that opens the texts and answers the same digest (§20).
- **`finding_decision_basis(decision_id, position, claim)`**: the claims it rests on.
- **`finding_decision_evidence`**: the evidence it added: `path`, `line`, `reference`, `quote`, `kind`, `verified`, `verification_method`, and the earlier claim it refutes (`refutes_decision_id`, `refutes_position`).
- **`finding_decision_citations`**: which evidence, of this decision or an earlier one, each claim rests on.
- **`settings`** gains four limits: `decisions_per_org_per_day` (5,000), `decision_bytes_per_org` (500 MiB), `decision_bytes_per_person` (100 MiB, in all organizations together) and `decision_bytes_per_report` (48 MiB, of which one person may use a third). They hold exactly: a person records one decision at a time, and an organization counts one at a time. A person's decisions wait for each other before they hold the organization, so a change of the members waits for one of them at most. `changes_per_group` (§11) bounds the `decisions` number too. One person may record a third of the decisions of a day and of all.

A decision writes no event: its own row, which never changes, says who and when.

### Functions

Desktop wrappers are named below; the web gateway has the same as `threatlint_gw_*` with `p_actor` first.

- **`threatlint_decisions(p_org, p_after = null)`** → `{ change, reports: [{ id, version, findings: [{ position, findingId, fingerprint, decision, disposition, by, at }] }], next }`: the current decision of every decided finding of the live reports. Pages hold whole reports, up to about 5,000 findings or 5 seconds of work, so a page may be short or empty; `next` is the `p_after` of the next page, null on the last. `change` is the `decisions` number: a client starts again when it differs between pages.
- **`threatlint_report_decisions(p_org, p_report)`** → `{ change, report, version, findings: [{ positions: [position], findingId, title, fingerprint, alike, decisions: [id] }], decisions: [entry] }`, oldest first, or null without that report. Findings that are the same are one row, with all their positions. `alike` counts the findings of the version with this id and fingerprint. An **entry** is `{ id, disposition, reason, safeBehavior, by, at, evidence, basis }`; `by` is `{ githubId, login }`.
- **`threatlint_record_decision(p_org, p_findings, p_decision)`** → entry, for administrators and analysts. `p_findings` is 1 to 100 of `{ report, version, position, from }`: all are decided, or none. `from` is the id of the newest decision the person saw, null for none. `p_decision` is `{ disposition, reason, safeBehavior, evidence, basis }`, at most 512 KiB, with up to 100 pieces of evidence and 1 to 30 claims.

`record_decision` applies the rules of the Workbench's evidence ledger against the organization's newest decision of each finding, whatever the client checked:

- a FALSE POSITIVE says what safe behaviour was verified, and rests on verified evidence;
- a closed finding (FALSE POSITIVE or REMEDIATED) changes only with new verified evidence that refutes a claim it was closed on;
- REMEDIATED needs new verified evidence of the fix.

Whether evidence was verified is what the person attests: the database cannot check it.

Besides the usual refusals: a viewer is `forbidden`; `suspended`; `limit` past a limit; `not_found` for a report or finding that is not there; `invalid` for anything not as above; and two conflicts, after which nothing was recorded: `conflict: @login decided this after you opened it` and `conflict: this report was published again after you opened it`.

### Behaviour of the migration

It refuses to run without 0005 and records `'0006'`. It can be applied again, and so can 0005 after it, until 0009: 0005 changes and asserts nothing of 0006. With 0014, 0006 only together with it (§20). Its closing block asserts for what it creates what that of 0005 does. A project without it answers no decisions, and the apps then say that the library has to be updated.

The suite is `web/tests/shared-library-org-decisions-rls.test.cjs`.

## 13. Found counts (migration 0007)

`0007_threatlint_found_counts.sql` counts in how many live reports of an organization a finding is. It only counts: no finding is hidden, joined with another or decided by it.

**Which finding is the same one** is decided by `known_finding`, alike in `web/lib/data/library-model.cjs` (`knownFindingsOf`): the report's workspace, the finding's rule (its title without a rule) and its file without the line, so a finding whose line moved is known again. An address (`https://…`) is kept whole. A second match of a rule in one file is a finding of its own. Its `finding_key` is the SHA-256 of these.

- **`finding_keys(org_id, report_id, version, position, finding_key)`**: the key of each finding of each published version (→ `threatlint_findings`), written by a trigger when the findings are. No row changes (`append_only`).
- **`found_findings(org_id, finding_key, found_count)`**, pk `(org_id, finding_key)`: a count kept in a column, unlike the counts §1 describes, because the owner asked for one. Only a deferred trigger on `threatlint_reports` changes it, in the transaction that publishes or deletes the report: one more for a finding that the report did not have, one less for one it no longer has or when it is deleted. Publishing a version again changes nothing. The organization's change number, which every publish and delete takes, puts them one after the other. A row stays at 0.

`threatlint_list_findings` answers `found_count`, and `threatlint_metric_facts` answers `finding_key`; `threatlint_metric_facts` also as `threatlint_gw_metric_facts`. There is no new function to call. A client without a count, in a project without 0007, says **Not counted**.

It refuses to run without 0006 and records `'0007'`. It can be applied again, and so can 0006 after it, and 0005 until 0009: it then counts everything again. With 0014, 0006 and 0007 only together with it (§20). Reports from before it are counted when it is applied. The suite is `web/tests/shared-library-org-found-counts-rls.test.cjs`, with the scenario about found counts in `web/tests/helpers/organizations-conformance.cjs`.

## 14. Access through a GitHub organization (migration 0008)

An organization can be linked to one GitHub organization whose owners installed the project's Threatlint GitHub App. Its members then get into the organization without an invitation, and lose that access when they leave the GitHub organization. The desktop app and the web app show and change the link; the web gateway's entrances to it are in §16. Its functions follow the same rules, as those are in `op_*`.

The database never asks GitHub. The Edge Function `threatlint-github` (`functions/threatlint-github/`) holds the App's private key, asks, and records the answers through `threatlint_svc_*`. It decides nothing about rights here.

To connect, the function has GitHub say that the caller is an owner. Whoever is not proven one gets one refusal (`forbidden`), whatever the reason, so its code and text do not tell a stranger whether the App is installed in a GitHub organization they name. While the App cannot ask at all, the answer is `unavailable` or `not_configured` for every name. How long an answer takes can tell: where the App is installed, GitHub is asked more questions. Only the 10 tries an hour of `threatlint_github_caller` bound that.

### Automatic memberships

A membership `via 'github_organization'` is **automatic**, every other one is **lasting**. A person is matched by GitHub account number only. A lasting membership, accepted or not, is changed by nothing GitHub answers.

- **It joins** when GitHub says that someone without a current membership is a member, the organization has room (`members_per_org`), and the day's budget of new people allows it. The role is the newest one an administrator set for an automatic membership of that person there, else the link's. It is accepted at once.
- **Kept out** is everyone with a membership of that organization, automatic or lasting, that ever ended `removed`, `left` or `declined`. Nothing later changes that. An administrator can still add or invite them, which gives a lasting membership.
- **An invitation comes first.** Who has an open login invitation there that can bind them does not join: the sync binds it, and they accept or decline.
- **It counts only while GitHub confirms it** (`threatlint_private.is_confirmed`): the organization's live link is not suspended, GitHub's last answer about the person is yes, and that answer is less than an hour old, or less than 24 hours while GitHub was asked within the last hour, after that answer, and gave none. Otherwise it is **paused**: the person is refused as a stranger is (`not_member`), also by the storage policies and direct reads, the sync answer names the organization in `paused`, and nothing ends. The next confirmation ends the pause. A no takes the access away at once, even before the row is ended; that is not a pause.
- **It ends** (`end_reason 'github'`) when GitHub says that the person is no member, when the App is suspended or uninstalled, when the link is disconnected and when the organization is deleted. What the person had granted there and nobody took up is dropped, as for an administrator who leaves, and their `last_org_id` is cleared if it was this organization. They may join again.
- **It becomes lasting** when an administrator adds the account (`add_member`) or the person signs in with an open invitation of someone else: the automatic membership ends, and a lasting one with the chosen role, accepted already, takes its place in the same transaction. `opened` stays. Nobody does that for themselves (`conflict`).

An **automatic administrator** has every right of an administrator but three, each `forbidden`: deleting the organization, everything about the link, and making a lasting administrator (`add_member` or `invite` with that role, or `set_role` of a lasting member to it). The last one is what keeps a second account from outliving the first.

### Tables (`threatlint_private`)

All have row level security, no grants and the no-delete triggers.

- **`github_links`**: one row per link, live or ended. `id uuid pk`, `org_id`, `github_org_id`, `app_id`, `installation_id`, `login` (the GitHub organization's name as GitHub last gave it, to show), `default_role`, `linked_by`, `linked_at`, `looked_at` (the time of the newest answer about the installation), `suspended_at`, `refused_since` (since when GitHub does not let the App read the members), `ended_at`, `ended_by`, `end_reason` (`disconnected | uninstalled | organization_deleted`). A GitHub organization has at most one live link, and so has an organization: two unique indexes on those where `ended_at is null`.
- **`github_checks(link_id, github_id, is_member, checked_at, unanswered_at, asked_at)`**: GitHub's last answer about a person, when it was last asked without an answer, and when the person was last handed out to be asked about. Only for people who are or were automatic members through the link: nobody else leaves a row. The times are those of the question.
- **`github_scans`**: per person, how far their look at all links has come, and their tries to connect. It holds the limits below.
- **`settings`** gains `github_links_per_project` (200 live links), `github_links_per_person` (3 live links one person made) and `daily_new_github_links` (20 across the project, ended ones counted, of which one person may make a third).
- **`events`** gains `github_linked` (`role`), `github_unlinked` (`reason` is the link's end reason), `github_link_suspended`, `github_link_resumed`, `github_role_set` (`role`, and `reason` is the former one), `member_joined` (`role`) and `member_left_github` (`reason`: `not_a_member`, `disconnected`, `uninstalled`, `suspended`, `organization_deleted`, or null when a lasting membership took its place). A confirmation writes none. All of them move the `members` number.
- A trigger on `organizations` ends the link and the automatic memberships when `deleted_at` is set, also in the SQL editor.

### Desktop functions

EXECUTE for `authenticated`. The **link answer** is `{ link, mayChange }`: `link` is null, or `{ githubOrganization: { id, login }, defaultRole, linkedBy: { githubId, login }, linkedAt, suspended, refusedSince }`, where `refusedSince` is null for everyone but administrators. `mayChange` says that the caller is a lasting administrator.

- **`threatlint_github_link(p_org)`** → the link answer, for every accepted member.
- **`threatlint_set_github_role(p_org, p_role)`** → the link answer. The role of those who join from now on. `not_found` without a link.
- **`threatlint_unlink_github(p_org)`** → the link answer. Ends the link and every automatic membership there. `not_found` without a link.
- **`threatlint_github_caller(p_org = null)`** → `{ githubId }`: who calls, for the Edge Function. With `p_org` it is a try to connect that organization: `forbidden` for anyone but a lasting administrator, `suspended`, `conflict` while it has a live link, and `limit` within 5 seconds of the last try or after 10 tries in an hour.

### Service functions

EXECUTE for `service_role`, the project's secret key, and refused (`forbidden`) in any other session. `p_actor` is what `threatlint_github_caller` answered for the caller's own sign-in, or, for the web app's function, what `threatlint_svc_github_ticket` answered for the ticket (§16).

- **`threatlint_svc_github_candidates(p_actor, p_scope)`** → `{ asOf, throttled, more, position, links: [{ id, appId, installationId, githubOrgId, people: [githubId], join }] }`: what to ask GitHub about. `asOf` goes back with the answers.
  - `mine`: the links of the organizations where the actor is an accepted member, a paused one included. `people` holds the actor, when their membership is automatic and their last answer is older than 5 minutes, missing or a no, and up to 20 other automatic members not looked at for 10 minutes, the longest first. So whoever is online keeps the list right for everyone. Who is handed out is not handed out again for 5 minutes. A link with nobody due is there only when it is suspended or was not looked at for 5 minutes.
  - `all`: also the links through which the actor may join, with the actor alone and `join: true`, 25 a call in id order. The service asks about these only while at least half of the App's and of the installation's requests to GitHub are left, and does not look again when the actor is not found, so that people who are no members cannot use up what the members' checks need. When GitHub refuses the list of the App's installations, the service keeps that refusal for 5 minutes, as it keeps a list, and what it reads of a single installation too; with less than half of the App's requests left it reads single installations only for links with people to ask about. `more` says that this pass is not finished and `position` is its last link here, null without one. The pass goes on 2 seconds after a batch was handed out and reported (`scanned`); a batch that is not reported is handed out again after 15 seconds. The next pass may begin 5 minutes after the last was finished, or at once when a link was made since that one began. Too early is `throttled`, with the links of `mine` only.
- **`threatlint_svc_github_scanned(p_actor, p_position, p_done)`** → void: the batch up to `p_position` was asked about; `p_done` finishes the pass if no link is left.
- **`threatlint_svc_github_record(p_link, p_app, p_as_of, p_installation, p_checks)`** → `{ joined: [githubId], ended: [githubId], refused: [{ githubId, reason }], busy }`: what GitHub answered about one link, in one transaction.
  - `p_as_of` is not in the future and at most 10 minutes old (`invalid`).
  - `p_installation` is `{ state: 'active' | 'suspended' | 'gone', login, refused }`. `suspended` ends the automatic memberships, `gone` the link too. `refused: true` says that GitHub did not let the App read the members. When the state is not known, it is null, or `{ state: null, login: null, refused: true }` for a refusal; then `p_checks` holds only people without an answer. A refusal without a state sets `refused_since` if it is not set, unless the link is suspended or the answer is older than `looked_at`, and changes nothing else of the link. A suspension sets it back to null, as it explains the refusal. The service sends `active` with a refusal only when it read the installation as active after it, as GitHub refuses a suspended App too.
  - `p_checks` is at most 50 of `{ githubId, member, login }`: true confirms or joins (and needs the login), false ends, null notes that GitHub was asked and gave no answer. A person who was not asked about is left out, never sent as null.
  - An answer about a link that has ended, or from another App than the link's, changes nothing. An answer older than `looked_at` changes nothing of the link; `suspended` and `gone` then change nothing at all. About people it still counts while the link is not suspended, as their answers are ordered by `checked_at`: two checks at the same time both count, whichever is recorded first. While the link is suspended, also when that was recorded with `busy`, only an answer newer than the suspension counts, except that an older no is kept: it can only take access away. An answer older than a person's last one changes nothing of theirs.
  - `refused` reasons: `invited` (an open invitation comes first), `full`, `limit`.
  - Confirmations do not wait for the organization's row. A join, an end and a change of the link's state take it. When another transaction holds it for 3 seconds, `busy` is true: the answers are kept, so a no and a suspension take the access away at once, and the next call ends the memberships.
- **`threatlint_svc_github_connect(p_actor, p_org, p_app, p_installation, p_github_org, p_login, p_role)`** → the link answer. It checks all that `threatlint_github_caller(p_org)` does again under the lock, but the spacing, and then the limits (`limit`). A GitHub organization with a live link is a `conflict`, which names no organization. Only when that link has another installation of the same App does it end (`uninstalled`), as GitHub has one installation per account: so the owners of a GitHub organization get it back by uninstalling the App and installing it again.

### Locks

One order everywhere: organizations by id, the lock `threatlint_github_link` (a new link only), the link, `github_checks`, memberships and people by person, and last the lock for new people (§8).

### Behaviour of the migration

It refuses to run without 0007 and records `'0008'`. It can be applied again, and so can 0005, 0006 and 0007 after it, alone or in order (0005 until 0009). With 0014, 0006, 0007 and 0008 only together with it (§20). It waits at most 5 seconds for `organizations`, `memberships` and `events`, and otherwise fails with nothing changed. It replaces 19 functions of 0004, whose file stays as it is, and none of 0005 to 0007; a comment above each says what differs. In a project without a link, only the new keys of the answers are new. Its closing block asserts for all functions who may execute them, and for what it creates what that of 0005 does.

## 15. The organization's model (migration 0009)

`0009_threatlint_organization_model.sql` lets an administrator choose the model an organization reviews with. The choice names a **connection** to a model service; the model is a field of that connection, so it is stored once.

**Fields.** Every model service (`claude`, `bedrock`, `foundry`, `openai`, `gemini`, `grok`) has the fields `model` and `effort`, and `foundry` also `family` (`claude` or `other`; the Workbench checks what a field means, the database its name and size). They are not address fields, and no secret is bound to them: changing one ends no secret and sets no `moved`.

- **`organization_models(id, org_id, integration_id, set_by, set_at)`**, append-only: the newest row of an organization is its choice, and one without `integration_id` says that none is chosen. Row level security, no grants and the no-delete triggers, as in §11.
- **`events`** gains the kinds `organization_model_set` and `organization_model_cleared`. `integration_id` is the connection that was chosen, or was the choice until then. `integration_history` does not list them.

**When a choice ends.** The chosen connection must be live, turned on, and have a model and a saved `apiKey`. A save or a removal after which it has not adds a row without a connection, in the same transaction and by the same person. No other connection takes its place, and it does not come back by itself when the connection can be used again. Deleting the organization adds no row: nobody can read it afterwards.

### Functions

Also as `threatlint_gw_*` with `p_actor` first; there a choice is refused since 0012 (§18, §19).

- **`threatlint_organization_model(p_org)`** → `{ change, model }`, for every accepted member. `change` is the `settings` number. `model` is `{ id, integration, setBy, setAt }`, or null when none is chosen. What it runs is in the `fields` of that connection (`threatlint_integrations`).
- **`threatlint_set_organization_model(p_org, p_integration, p_from = null)`** → the same, after the change. `p_integration` null chooses none. `p_from` is the `id` of the choice it started from, null when there was none; when another one counts now it is `conflict: @login changed the organization model after you opened it`. The same choice again changes nothing. A change moves the `settings` number.

Besides the usual refusals: a choice by anyone but a confirmed administrator with their own sign-in is `forbidden` (§18); `suspended`; `limit` past `config_changes_per_org_per_day` (a choice that is made counts, one that ends does not) or `changes_per_group`; `not_found` for a connection of another organization, a removed one or none; `invalid` when the connection is not a model service, is turned off, or has no model or no API key, and the text says which.

### Behaviour of the migration

It refuses to run without 0008 and records `'0009'`. It replaces four functions of 0005: `integration_provider`, `require_configurator`, `op_save_integration` and `op_remove_integration`. So 0005 refuses to run after it, and a later correction of 0005 belongs in a new migration. It can be applied again, and so can 0006, 0007 and 0008 after it. With 0014, 0006 to 0008 only together with it (§20). Its closing block asserts for what it creates what that of 0005 does. Nothing is chosen by applying it, and the connections stay as they are.

A project without it answers `PGRST202` for its two functions and refuses the new fields as `invalid`. An app from before it does not know the fields: a connection that such an app saves loses its model, and with it the choice.

The suite is `web/tests/shared-library-org-model-rls.test.cjs`, with the scenarios about the organization's model in `web/tests/helpers/organizations-conformance.cjs`.

## 16. The web app's entrances (migration 0010)

`0010_threatlint_web_organizations.sql` is for a web gateway that uses these organizations. It adds no rule about them: the gateway gets what the desktop has in §14, an answer that says why somebody has no access, and a way to ask the GitHub access service.

### Gateway functions

EXECUTE for `threatlint_gateway`, `p_actor` first, as in §7.

- **`threatlint_gw_access(p_actor, p_org)`** → what the person may do there right now, never null. It never raises for a person without access:
  - `{ access: 'member', role, suspended, slug, name }`
  - `{ access: 'not_accepted', slug, name }`: added or invited, and not accepted yet.
  - `{ access: 'paused', slug, name }`: GitHub does not confirm an automatic membership now (§14). It may again.
  - `{ access: 'lost' }`: everything else: no membership, a deleted organization, and one that does not exist, which are not told apart.

  A failed call is no answer. The gateway must not take it for `lost`.
- **`threatlint_gw_github_link(p_actor, p_org)`**, **`threatlint_gw_set_github_role(p_actor, p_org, p_role)`** and **`threatlint_gw_unlink_github(p_actor, p_org)`** do what their desktop twins do (§14).
- **`threatlint_gw_github_ticket(p_actor, p_action, p_org = null)`** → `{ ticket }`, 64 hexadecimal characters. `p_action` is `status`, `check` or `connect`; `connect` needs `p_org`, the others take none (`invalid`). It does what `threatlint_github_caller` does, so one to connect is a try, with the same refusals, and the tries of both apps count together.
- The fifteen functions `threatlint_gateway_*` of 0002 (invitations by email) may be executed by `threatlint_gateway` too, besides `service_role`.

### Tickets

**`web_tickets(github_id, action, org_id, ticket_hash, issued_at, used_at)`** holds the last ticket of each person for each action: a new one replaces it. The person need not be in `people` yet. The database makes the ticket from 244 random bits and keeps only its SHA-256. Row level security, no grants and the no-delete triggers, as everywhere.

- **`threatlint_svc_github_ticket(p_ticket)`** → `{ githubId, action, organization }`, for `service_role` only. It uses the ticket up. A ticket that is wrong, used, replaced or 60 seconds old gets one refusal, `forbidden`; of two uses at the same time one gets the answer.

### The Edge Function `threatlint-github-web`

`functions/threatlint-github-web/` is the service of §14 with another way to know who calls. Each request has a `ticket` in its body and no token of Supabase, so Supabase's own check of a JWT is off for it. The ticket's action, and for `connect` its organization, must be those of the request.

To connect, a ticket is not enough: it proves that the gateway asks, not that the person is there. The request also has `personToken`, the access token of the person's own sign-in to the web app. The function checks its signature with the keys of the Auth0 tenant, its issuer, audience, application and times, that it was given at most five minutes ago, and that its subject is `github|<number>` with the ticket's number. Otherwise the answer is `sign_in_again`, and the ticket is used up. Without the settings of the sign-in `connect` answers `not_configured`; `status` and `check` need none. The gateway checks the token first, with one minute less for its age, so that a wrong one uses up no ticket (`web/lib/gateway/organization-routes.cjs`). The function records the connection with `threatlint_svc_web_github_connect` (§19), so an administrator who is confirmed confirms the link's role with it, as in the desktop app. In a project without 0013 the answer is `PGRST202`, and the web app says that the project is not set up for it.

### What a gateway's login can do

It speaks for every person, so whoever has it can read and change what any member can, through `threatlint_gw_*`, except the configuration: connections, their default, the organization's model and settings (§18). It also reads and changes the invitations by email and the organization records of 0002, through `threatlint_gateway_*`: these check no person, and their limits are values the caller gives. Email addresses and names stay encrypted for it.

It can fill tables whose rows cannot be deleted. With made-up GitHub numbers it can also use up the requests to GitHub that the App has to spare: until they are given back, nobody new joins through GitHub and no organization can be connected, in the desktop app too. Members who are in already keep their half.

It cannot read a table, record an answer of GitHub, use a ticket up, or connect a GitHub organization whose owner did not sign in to the web app within the last five minutes. It can give anybody a role, but such a role opens no saved key and changes no configuration, and no function of it allows the organization's model on the web or confirms a member (§17). Since 0013 it gets no saved secret, not even sealed (§19). The one it can have opened is that of a model an administrator allowed on the web, with a ticket (§17). How to cut it off is in the [README](README.md#connect-the-web-gateway).

### Behaviour of the migration

It refuses to run without 0009 and records `'0010'`. It replaces no function. It can be applied again, and so can 0002 and 0006 to 0009 after it. With 0014, 0006 to 0008 only together with it (§20). Its closing block asserts for what it creates what that of 0005 does, and that 0002's functions are the gateway's and `service_role`'s alone. Nothing changes for the desktop app.

The suites are `web/tests/shared-library-org-github-rls.test.cjs` for the database and `web/tests/github-access-web.test.cjs` for the function.

## 17. The organization's model on the web, and confirmed roles (migration 0011)

`0011_threatlint_web_model.sql` lets an administrator allow the web app to use the model that the organization chose (§15). It also closes a gap: whoever had the web gateway's login could make themselves an administrator and then open every saved key in the desktop app. Since 0011 only a **confirmed** role opens saved keys.

### Confirmed roles

A viewer needs no confirmation. The role of an administrator or analyst is confirmed when a confirmed administrator gave it who was there themselves, and knew to which GitHub account. When in doubt it is not. Without that, the person can do everything their role allows but four things: open a saved secret, change the configuration (since 0012, §18), allow the model on the web, and confirm somebody. A person's own keys and connections without a secret are not concerned.

**`confirmed_roles(id, membership_id, invitation_id, link_id, role, confirmed_by, confirmed_at)`**, append-only: up to which role a membership, an open invitation, or the role that a link gives, is confirmed. Exactly one of the three is set, and the newest row of each counts. A grant is confirmed when its own role is no higher; without a row it is not. A new grant is confirmed for its whole role or not at all. `confirmed_by` is null when nobody's word was needed.

Triggers on `memberships`, `invitations` and `github_links` write the rows, so every way to give a role is covered, and one that they do not know is not confirmed:

| What happens | Confirmed |
|---|---|
| A person makes an organization | their own first membership |
| A person is added or invited on the desktop | when the administrator who does it is confirmed |
| The same through the gateway | never. Through the service, for somebody who signed in to the web app themselves, as on the desktop (§19) |
| A member's role is made higher, in either app | never by that alone: the name and username beside the member may be what the gateway said. `threatlint_confirm_member` comes after it |
| An invited person signs in | in the desktop app, when the invitation is. In a session of the gateway never, as only the gateway says whose the username is |
| A GitHub organization is connected | in the desktop app, when the administrator who connects it is confirmed. By these triggers never through the web app: a connection counts as the web app's when the person got a ticket for one in the last 5 minutes. Since 0013 `threatlint_svc_web_github_connect` confirms it after them (§19) |
| The role that a link gives is made higher | on the desktop, and since 0013 through the service, when the administrator who does it is confirmed, and the link was from the start |
| GitHub confirms a member, who joins | when the link's role is. Never when a role was set for them in an earlier membership of this kind: they keep that role, and are confirmed anew |
| A role is made lower | up to the lower role. The way back up needs a new confirmation |
| Somebody is removed, or leaves, and is added again | as for anybody who is new |

Whose session it is, is the setting `role` that PostgREST sets for each request; the gateway's login cannot set it to `authenticated` or `service_role`. Claims in a session of the gateway are not looked at. `authenticated` is anybody with a Supabase sign-in of the person. That it is the desktop app is not the database's to see: it holds only while the project sends no sign-in to the web app's server (below).

- **`threatlint_unconfirmed_members(p_org)`** (also `threatlint_gw_unconfirmed_members`) → `{ people: [{ person: { githubId, login }, role, since }] }`, the longest first. An administrator reads all of them, anybody else only whether they are one themselves. `since` is when they got the role. **Show the number too:** the login and the name may be what the gateway said, so a question about the person starts with the number and leaves the name out. Since 0013 an administrator also reads by whom the others were confirmed (§19).
- **`threatlint_confirm_member(p_org, p_github_id, p_role = null)`** → the same list, after it. For a confirmed administrator who does not depend on GitHub, else `forbidden`. `not_found` for anybody but a current member who accepted. `p_role` is the role the administrator saw: when the member has another one by now it is `conflict`. Send it always. Again changes nothing. There is no gateway function that confirms; the service has one (§19).

`threatlint_use_integration` refuses a person who is not confirmed with `forbidden: your access has to be confirmed first: …`, only when the connection has a secret. No event and no receipt is written then.

**When nobody can confirm.** An organization may have no confirmed administrator who does not depend on GitHub, for example when the only one left. The project's owner then makes sure who the person is, and confirms them in the SQL editor:

```sql
insert into threatlint_private.confirmed_roles (membership_id, role)
select m.id, m.role from threatlint_private.memberships m
  join threatlint_private.organizations o on o.id = m.org_id
where o.slug = '<slug>' and m.github_id = <GitHub number>
  and m.ended_at is null and m.accepted_at is not null;
```

### The permission

**`web_model_permissions(id, model_id, allowed, set_by, set_at)`**, append-only. It names the **choice** (`organization_models.id`), and the newest row of the choice that counts now decides. So every new choice needs a new permission, also one that names the same connection again. A new key for the same connection does not.

- **`threatlint_web_model(p_org)`** (also `threatlint_gw_web_model`) → `{ allowed, setBy, setAt }`, for every accepted member. `setBy` and `setAt` say who allowed it or ended that, and are null while nobody decided about this choice.
- **`threatlint_set_web_model(p_org, p_choice)`** → the same, after the change; for the desktop app. The web app has `threatlint_svc_allow_web_model` (§19).
  - `p_choice` is the `id` of the choice the administrator read (`threatlint_organization_model`). When another one or none counts now it is `conflict`. Only for a confirmed administrator (`forbidden`), not in a suspended organization (`suspended`), and `config_changes_per_org_per_day` times a day (`limit`; these count for themselves).
  - `p_choice` null ends it: for every administrator, always.
- **`threatlint_gw_end_web_model(p_actor, p_org)`** → the same; the web app can end it. No gateway function allows it.

Repeating either changes nothing. A change moves the `settings` number.

### Tickets and `threatlint-credentials-web`

**`web_model_tickets(github_id, model_id, ticket_hash, issued_at, used_at)`** holds the last ticket of each person for each choice, made and kept as in §16.

- **`threatlint_gw_web_model_ticket(p_actor, p_org)`** → `{ ticket }`. For an administrator or analyst who is confirmed, while the model is allowed and the organization is not suspended; everybody else is `forbidden`, `suspended` or `not_member`.
- **`threatlint_svc_open_web_model(p_ticket, p_purpose)`** → what `threatlint_use_integration` answers, and `organization`; for `service_role` only. `p_purpose` is `review` or `chat` (`invalid`). It uses the ticket up and decides everything again under the lock of the organization's row. A ticket that is wrong, used, replaced or 60 seconds old gets one refusal, `forbidden`. A ticket gives at most one key: a refusal does not use it up. No receipt is written, as no person's computer gets the key.

For a run, the function `functions/threatlint-credentials-web/` takes POST `{ action: 'open', ticket, purpose }` and answers what `open` of `threatlint-credentials` does (§11). Only a ticket opens a key: Supabase's own check of a JWT is off for the function, `status` does not exist, and a request that names an organization or a connection changes nothing. It asks the database with the project's secret key and opens the secret with the binding of the database's answer. It uses the settings `THREATLINT_CREDENTIALS_KEY` and `THREATLINT_CREDENTIALS_PREVIOUS_KEYS` of `threatlint-credentials`. Without them it answers `not_configured` before a ticket is used up. What it does for an administrator is in §19.

**`events`** gains `web_model_allowed` and `web_model_ended` (`integration_id`), `web_model_used` (`integration_id`, `reason` is the purpose; at most one an hour for each person and connection, beside `credential_used`) and `member_confirmed` (`role`).

### What is left to somebody who has the gateway

**This holds only when neither the project's Site URL nor one of its Redirect URLs is an address of the web app, or of anything else on its server** ([README](README.md#the-site-url)). Supabase sends a sign-in there that somebody else began. The server would then have a real sign-in of whoever opens the web app: it opens every key that person can, and with that of an administrator confirms people and allows the model. No function can tell it from the desktop app.

With the gateway's login alone they open no key that is not allowed, give or move no permission, and change neither an organization's connections and model nor which organization a member's desktop app opens (§18). They can get tickets, and so the key of an **allowed** model, for as long as it is allowed, in the name of any confirmed administrator or analyst. That is what an administrator accepts by allowing it. After such an incident end the permission, and replace the key at the model service.

Somebody who has the whole server also sees the web app's own sign-in, that of Auth0, of whoever uses it at that time. Since 0013, with that of a confirmed administrator, they can do what this person can in the web app: change connections and the model, allow it, add and confirm people, and connect a GitHub organization that the person owns (§16, §19). The gateway must not hold the project's secret key: with that key it is the service, and every saved key counts as leaked.

### Behaviour of the migration

It refuses to run without 0010 and records `'0011'`. It replaces one function of 0005, `op_use_integration`, with one line more. It can be applied again, and so can 0002 and 0006 to 0010 after it, in any order. With 0014, 0006 to 0008 only together with it (§20). It waits at most 5 seconds for the tables it adds triggers to, in the order in which requests take them, and otherwise fails with nothing changed.

The first time, it decides who starts as confirmed. No row says through which app a role was given, so each role is confirmed up to the lowest one the person had **since 0010 was applied**:

- confirmed: who made the organization; members, open invitations and links from before 0010; members who joined since then through such a link, up to what its role is confirmed for.
- not confirmed: administrators and analysts who were added, invited or made higher since then, on the desktop too, and members through a GitHub organization that was connected since then.

A confirmed administrator confirms them in the desktop app, or since 0013 in the web app (§19). A project without this migration answers `PGRST202` for its functions.

The suites are `web/tests/shared-library-org-web-model-rls.test.cjs` for the database and `web/tests/credential-service.test.cjs` for the function.

## 18. Who may change the configuration (migration 0012)

Members' desktop apps send source code to the organization's model, and findings to its trackers. So whoever changes a connection decides where these go. Until 0012 every administrator could, also one who is not confirmed, and the web gateway in the name of any.

`0012_threatlint_confirmed_configuration.sql` refuses every change of the configuration unless both hold, with `forbidden`:

- **The person is there themselves:** the request runs as `authenticated`, the desktop app (§17), or since 0013 as `service_role`, for an Edge Function that checked their sign-in to the web app (§19). In a session of the gateway: `this is changed only with the administrator's own sign-in`. Until 0013 only the desktop app, with the text `the connections, model and settings of an organization are changed only in the Threatlint desktop app`.
- **They are an administrator whose role is confirmed** (§17). Otherwise: `your access has to be confirmed first: …`, the text of `threatlint_use_integration`, which the desktop app shows in its own words.

| Action | Not confirmed, or through the gateway | Why |
|---|---|---|
| Save a connection, also one that is turned off; replace a secret | refused | It says where code and findings go, and with whose account |
| Make a connection the default; choose the organization's model | refused | The same |
| Remove a connection; choose no model | refused | Without the default an app takes another connection of the same provider, and without the choice each person's own model. A confirmed administrator can remove one always, also in a suspended organization |
| Set or clear a setting | refused | Older apps take the model and the sign-in address from there |
| End the model on the web (`threatlint_set_web_model` with null, `threatlint_gw_end_web_model`) | allowed to every administrator | It takes a permission away, and no saved connection changes |
| Delete the organization, which ends its secrets | allowed as before (§14) | Nothing can be sent there afterwards |

**Where the rule is.** `threatlint_private.require_confirmed_configurator(p_actor, p_org)`, which `log_configuration_event` asks before it writes the event of a change. Every operation that changes the configuration writes one in its own transaction, so a refusal undoes the change. **A new operation has to do the same.** 0013 replaces this function, and 0012 applied again brings its own form back (§19). A kind of event counts as a change until that function lists it as none. The rule is not in `require_configurator`, because 0009 has that function and takes the rule away when it is applied again. The check comes after the others, so a request that is also `invalid`, `conflict`, `limit` or `suspended` gets that refusal. A request that changes nothing, such as the same choice again, is answered as before.

**The gateway's functions stay.** `threatlint_gw_save_integration`, `threatlint_gw_remove_integration`, `threatlint_gw_set_default_integration`, `threatlint_gw_set_setting` and `threatlint_gw_set_organization_model` refuse every change. Their EXECUTE is not revoked: the closing blocks of 0006 to 0011 want every `threatlint_gw_*` to be the gateway's, and would fail when they are applied again. The web app calls none of them (`FUNCTIONS` and `CHANGES` in `web/lib/web-organizations/project-link.cjs`).

**The organization opened last.** `people.last_org_id` is set by `threatlint_open_organization` alone. `threatlint_gw_open_organization` checks, sets `opened_at`, records the event and answers as before, and leaves `last_org_id` as it is: there `p_actor` is only a name. The web app does not read it, because its own session says which organization is open. The rule is a trigger on the column, `people_keep_last_organization`: unless the request runs as `authenticated`, a new value is not taken. Clearing it always works.

### What is left to somebody who has the gateway

They can still make an organization of their own, with any name, add members to it and accept for them. Its connections are theirs. Work goes there only when a person opens that organization in the desktop app, which lists it and shows which one is open, both by name. The gateway cannot open it for them: an app without a record of its own on that computer opens `lastOrgId`, or shows the chooser when it is null. The [README](README.md#connect-the-web-gateway) has a query that finds such an organization.

They can also take roles away, remove members and delete the organization. That stops work, and sends it nowhere. All of §17 holds here too, above all what it says about the Site URL.

### Behaviour of the migration

It refuses to run without 0011 and records `'0012'`. It creates two functions, `require_confirmed_configurator` and `keep_last_organization`, and the trigger of the second, and replaces `log_configuration_event` of 0005. The first time, it sets every `last_org_id` to null, because no row says which app set it: an app without a record then shows the chooser once. It changes no connection, choice or setting: **what was saved before stays in use**, whoever saved it. The [README](README.md#who-may-change-connections-and-the-model-migration-0012) has a query that lists it. It can be applied again, and so can 0002 and 0006 to 0011 after it, in any order. With 0014, 0006 to 0008 only together with it (§20). An app from before it works as before. It shows the refusal as one of an unconfirmed role, or, before the release that knows these, as a role that does not allow it.

**It waits for what has begun.** It locks `memberships` against everybody, for which it waits up to 5 seconds, then `people` against writers, for which it does not wait. Every operation on an organization reads `memberships` before it writes. So a transaction that changed a connection, or opened an organization, without the rules has ended before the migration does, and the README's query shows what it did. A call that waits meanwhile goes on with the new rules. A sign-in may write `people` before it reads `memberships`, and would wait for the migration while the migration waits for it: that is why it does not wait there. When it does not get a lock in time it fails, and nothing was changed.

The suite is `web/tests/shared-library-org-web-model-rls.test.cjs`.

## 19. An administrator's changes in the web app (migration 0013)

An administrator can do in the web app what they can in the desktop app: change connections and the organization's model, allow that model on the web, add, invite and confirm people, and connect a GitHub organization. The gateway's login still can do none of the parts that §17 and §18 keep from it. It only names a person. So these changes take another way: an Edge Function that checks the person's own sign-in to the web app, and `0013_threatlint_web_changes.sql`, which gives the service the functions for them.

### Who may, and how it is proved

1. The person signs in to the web app. The gateway keeps the access token that Auth0 gave them, in memory only, and sends it with a change.
2. `threatlint-credentials-web` checks the token by itself: signature, issuer, audience, application, times, a subject `github|<number>`, and that it was given at most **eight hours** ago. It takes the person from the token, never from the request. Without a usable token: 403 `sign_in_again`, and nothing was done.
3. It calls a function `threatlint_svc_*` with the project's secret key and that number as `p_actor`. The database decides everything again, with the same `op_*` as for the desktop app.

**The door** is `threatlint_private.svc_administrator(p_actor, p_org)`: the request runs as `service_role`, the number is one, and `require_confirmed_configurator` (§18) lets them. Everything that only a confirmed administrator may do goes through it, also where the operation does not ask by itself. What an unconfirmed administrator may do too goes through `svc_person(p_actor)`, which checks the first two.

### Functions

All for `service_role` only, with `p_actor bigint, p_org text` first. The refusals are those of the desktop functions of the same name.

| `threatlint_svc_…` | More arguments | Answer |
|---|---|---|
| **Through `svc_administrator`** | | |
| `organization_state` | | of `threatlint_organization_state` |
| `use_integration` | `p_integration, p_purpose` | the connection with its secrets sealed; `credential_used` is written and no receipt |
| `save_integration` | `p_integration, p_revision, p_connection, p_secrets` | the entry |
| `remove_integration` | `p_integration` | `{ id }` |
| `set_default_integration` | `p_integration` | the entry |
| `set_organization_model` | `p_integration, p_from` | of `threatlint_set_organization_model` |
| `allow_web_model` | `p_choice` | of `threatlint_set_web_model` |
| `confirm_member` | `p_github_id, p_role` | of `threatlint_confirm_member`; `p_role` null is `invalid` |
| **Through `svc_person`** | | |
| `add_member` | `p_github_id, p_login, p_name, p_role` | of `threatlint_add_member` |
| `invite` | `p_login, p_role` | of `threatlint_invite` |
| `set_role` | `p_github_id, p_role` | null |
| `set_github_role` | `p_role` | of `threatlint_set_github_role` |
| `web_github_connect` | those of `threatlint_svc_github_connect` (§14) | the same; for `threatlint-github-web` |

**What these confirm** is what the triggers of 0011 confirm for the desktop app (§17), no more: whom a confirmed administrator adds or invites, up to that role; the role of a GitHub organization that they connect; and that role made higher, when the link was confirmed before. `set_role` confirms nobody: `confirm_member` comes after it, as on the desktop. An administrator who is not confirmed can do these five, and confirms nobody by it. The triggers stay as they are, so nothing is confirmed through `threatlint_gw_*`.

`threatlint_gw_use_integration` is dropped. It gave the gateway's login every saved secret, sealed, and no release of the web app calls it. The other `threatlint_gw_*` stay for a web server that is not updated yet: they do what they did, and confirm nobody.

### Which app a change came from

**`events.app`** is `web`, or null for everything else: the desktop app, what GitHub answered, the project's owner, and every event from before 0013. A trigger sets it, whatever the insert says: `web` in a session of the gateway, and for the service in an event of a connection or after `svc_person`. These answers have it as `app`, for both apps:

- **`threatlint_integration_history`**: each entry has `app`, and what one change did is in its order, the last first. There are also entries of the kinds `organization_model_set`, `organization_model_cleared`, `web_model_allowed` and `web_model_ended`.
- **`threatlint_integrations`** has `removed: [{ id, provider, name, by, at, app }]`: the last 20 connections that were removed in 90 days, the newest first. `threatlint_integration_history` answers for them too.
- **`threatlint_unconfirmed_members`** has, for an administrator, `confirmed: [{ person, by, at, app }]`, the newest first: the members whose role is confirmed now by somebody's word, and whose. What counts is their last confirmation; a role that became lower is none. When that was their joining, it is the word for the invitation they came with, or for the role of the GitHub organization that they joined through, as it was then. When it is the project's owner's (§17), nobody is named. `at` and `app` are those of that word.

An app from before 0013 does not look at any of these.

### `threatlint-credentials-web` for an administrator

POST, each with `personToken` and `organization`. An `Origin` header is refused: the gateway asks, never a page.

| Action | Body | Answer |
|---|---|---|
| `seal` | `{ integration, provider, fields, secrets: { <name>: <typed> } }` | `{ secrets: { <name>: <sealed> } }`, as `seal` of §11 |
| `models` | `{ integration, provider, fields, secrets: { apiKey } or {} }` | `{ models: [{ id, name }], manual }`: what the typed key can use, or without one the saved key |
| `change` | `{ change, values }` | what `threatlint_svc_<change>` answers |

- `change` is one of the functions above but `organization_state`, `use_integration` and `web_github_connect`. `values` has its arguments by their SQL names, without `p_actor` and `p_org`: with one of these, or any other name, it is `invalid`. One that is missing is null.
- For `models`, `integration` is null for a connection that is not saved yet. The saved key goes only to the address it was saved for: `provider` and the fields it is bound to have to be those of the saved connection, else it is `invalid`. An address that somebody typed has to be `https` with a public name, and no redirect is followed. Whatever fails there is `not_listed` (422) in one sentence.
- The form of a request is checked first, then the keys of `seal`, then the sign-in, then the database. Its own refusals are those of §11, `sign_in_again` (403) and `sign_in_not_configured` (503, one of the three settings of §16 is missing). The web app says the same as for the last one when the project has no 0013.
- No answer but that of `open` holds an opened key, and that wants a ticket. No error and no log line holds a token, a secret or a key.

### What is left to somebody who has the gateway

With its login alone, nothing more than §16 to §18 say, and less than before: no sealed secret.

With the whole server they have the tokens in its memory, those of everybody who signed in to the web app in the last eight hours, and of whoever signs in while they are there. In the name of a confirmed administrator among them they can do all of this section: send an organization's work to an address of theirs, and confirm an account of theirs, which then opens every saved key in the desktop app. That is what the owner of the project accepts with this function. The [README](README.md#an-administrators-changes-in-the-web-app-migration-0013) says how to stop it and what to look at. The page must never come from a process that runs reviews: from there a sign-in could be read. So a web server from before that is not to be used while the function and 0013 are there.

### Behaviour of the migration

It refuses to run without 0012 and records `'0013'`. It can be applied again, and so can 0002 and 0006 to 0012 after it. With 0014, 0006 to 0008 only together with it (§20). **After 0011 or 0012, apply it again:**

- **0012** brings back that only the desktop app changes the configuration. Every function of `svc_administrator` then refuses, and so do the others where they would confirm somebody: a confirmed administrator adds nobody unconfirmed without a word. The desktop app goes on, and the web app still reads everything and can end the model on the web. It tells these refusals as `sign_in_not_configured`. This is the way to stop the web app's changes at once.
- **0011** only takes `confirmed` out of `threatlint_unconfirmed_members`.

It locks `events` alone, waits up to 5 seconds for it, and otherwise fails with nothing changed. It changes no row but its own in `schema_version`. Desktop apps and web servers from before it work as before. A project without it answers `PGRST202` for its functions.

The suites are `web/tests/shared-library-org-web-changes-rls.test.cjs` for the database, `web/tests/credential-service.test.cjs` for the function, and `web/tests/organization-changes-e2e.test.cjs` for both apps over all of it.

## 20. Sealed reports (migration 0014)

The texts of the reports are encrypted in the database, and nobody is limited any more in how many reports, findings or versions they keep. What is left is a limit for each day. No answer changes, so every app that works with 0013 goes on.

### What is sealed, and what is not

A copy of the database opens no text: Vault encrypts the key with one that Supabase keeps outside the database. It does not protect from somebody who runs SQL in the project, from the gateway's login, or from a member's sign-in: the functions open for them what they may read.

- **Sealed:** what a version says in `title`, `source_label`, `workspace`, `summary`, `quality`, `conversion_note` and `upload`, a finding in `title`, `rule`, `location`, `body` and `evidence`, and the same texts and the members' `email` in the archive of 0001.
- **Not sealed:** what filters, order and counts run on (ids, times, `severity`, `confidence`, `disposition`, `cwe`, `scanner`, `fingerprint`, `label`, the agent ids and `local`), triage decisions ([§12](#what-is-stored-as-it-is)), and the files in the bucket.

### Tables and views (`threatlint_private`)

The tables have row level security, no grants, and triggers that refuse `DELETE` and `TRUNCATE`, and for the two of texts `UPDATE`. The views have no grants.

- **`report_texts`**, pk `(org_id, report_id, version)` (→ `threatlint_report_versions`), and **`finding_texts`**, pk `(org_id, report_id, version, position)` (→ `threatlint_findings`): one row for each row there, with one `bytea` for each text. Null is the empty value of the column. A trigger or a policy that reads the public columns finds nothing: read the views.
- **`opened_versions`** and **`opened_findings`**: the two public tables as they were, with the same columns and types. Only the texts that a query names are opened. A migration that adds a column to one of the tables has to add it to its view: `finding_words` covers every column, and the closing block of 0014 compares them.
- **`publish_hours(github_id, hour, file_bytes, row_bytes)`**, pk `(github_id, hour)`: what each person published in each hour.
- `threatlint_report_versions_sealed` and `threatlint_findings_sealed` are checks that keep the public columns empty, whatever function writes them.

### The key

The secret `threatlint_report_texts` of Supabase Vault, 32 random bytes that the migration makes once, in the statement itself, so that the statement does not show it. `settings.text_key_sha256` keeps its SHA-256, which gives nothing away of a random key and tells it from any other. `text_key()` reads the key and compares it, and `seal_text(p_text)` encrypts with it (OpenPGP of `pgcrypto`, AES-256, with a check that finds any change). No API role may execute either. The key is never a parameter of a function or a statement, so a log of nested statements does not hold it.

Without the key, or with another one, nothing is stored and nothing opened: SQLSTATE `55000`, which is a fault of the project and no refusal, so the apps try again. The migration makes no second key. The project owner keeps a copy outside the project ([README](README.md#sealed-reports-migration-0014)).

### Limits

`day_room(p_actor, p_org)` answers the room that is left of the last day, counted in whole hours, the one it began in included. `daily_upload_bytes` is what the project takes in a day: the bytes of the files that were uploaded (`upload_hours`, §4), and ten times the bytes that were stored in the database (`publish_hours`), as there is far less room for these. A publish stores its sealed texts, and counts 1 KiB for itself and for each version, finding and file it adds; a version that was published before counts 1 KiB in all.

| Refusal `library_quota_exceeded:` | When |
|---|---|
| `ownerDay` | The person would publish more than a quarter of `daily_upload_bytes` in a day, in all organizations together. Exact: one person publishes one report at a time. |
| `libraryDay` | The project has taken three quarters of it, or all of it for an organization with a `byte_quota` above `org_byte_quota`. Approximate: publishes of different people are not counted against each other. |
| `scopeBytes` | The organization has a `byte_quota`, and the current versions of its live reports would take more (`report_totals`: files, sealed texts, and the other texts of a version and its findings). Only growth is refused. A new version with no more findings and at most 64 KiB more may use a sixteenth more. Approximate, as the one above. |

The quality notes, the upload record and the evidence of a finding may nest 20 levels at most (`library_invalid_report`), as every read parses them again. A refused publish writes nothing. An app may send the report again later: the first two end by themselves.

### Behaviour of the migration

It refuses to run without 0013, without `pgcrypto` in the schema `extensions` and without Vault, and records `'0014'`. It waits up to 5 seconds for the three tables of reports, versions and findings, holds them against everybody until it ends, and otherwise fails with nothing changed. It empties a version or a finding only when its sealed texts open to exactly what it said; the checks then fail for any other, and everything is undone. A publish that began before and goes on after it is refused by the same checks (`library_invalid_report`), and the app sends that version again only when it is started anew. Finding keys (§13), digests and decisions (§12) and every answer stay as they were.

It can be applied again, and then seals only what is not sealed yet. 0002 and 0009 to 0013 can be applied again after it, alone. **0006, 0007 and 0008 only in one transaction with 0014 after them:** they bring back `finding_words`, `write_finding_keys`, `may_upload_object` and functions that read the emptied columns, and a finding key or a digest that is written wrong is never corrected.

It replaces `report_totals`, `op_publish_report`, `op_list_reports`, `op_get_report` and `op_metric_reports` of 0004, `finding_words` and `op_report_decisions` of 0006, `write_finding_keys`, `op_list_findings` and `op_metric_facts` of 0007, and `may_upload_object` of 0008. Nothing calls `cannot_delete_in` (0004, 0008) any more. Its closing block asserts for what it creates what that of 0005 does, and that the views have every column of their tables.

The scenarios are in `web/tests/shared-library-orgs-rls.test.cjs`, with what it does to decisions and found counts in `web/tests/shared-library-org-decisions-rls.test.cjs`.

## 21. Reports in the web app (migration 0015)

`0015_threatlint_web_reports.sql` gives the web gateway the report library of an organization, so that both apps have the same one. It adds no rule about who may read, publish or delete: these are the operations of §6. New are the files, because the gateway has no Supabase session of a person and no key of the project.

### Functions

| Function | Who | Answers |
|---|---|---|
| `threatlint_report_state(p_org, p_id)` | desktop | `{ id, version, title, has_pdf, has_docx, artifacts }` of a live report as in `threatlint_get_report`, without opening its findings: what a download needs. Null when it is missing or deleted. For a member, else `not_member`, or `not_accepted` |
| `threatlint_gw_report_state` | gateway | the same |
| `threatlint_gw_delete_report`, `threatlint_gw_my_versions`, `threatlint_gw_list_reports`, `threatlint_gw_list_findings`, `threatlint_gw_facets`, `threatlint_gw_get_report` | gateway | what their desktop twins do (§6, §13), with `p_actor` first |
| `threatlint_gw_publish_report(p_actor, p_org, p_report, p_findings)` | gateway | what its desktop twin does, for files that came through a ticket. A file that a desktop app uploaded is `library_artifact_missing` here |
| `threatlint_gw_report_file_ticket(p_actor, p_org, p_action, p_id, p_version, p_origin, p_sizes)` | gateway | `{ ticket }`, or `{ status }` (below) |
| `threatlint_svc_report_files(p_ticket)` | service | the names of the files that the ticket is for. For the Edge Function alone |

**One report, one place it comes from.** `origin` is the installation that published a version: a computer, or a person's profile in the web app, which the gateway sets and no worker can. In the web app a report is replaced only from where its current version came from, else `library_owner_conflict`. So a worker that a repository misled cannot replace what the same person published from their computer.

### Tickets for files

A ticket is 64 hexadecimal characters, good once and for 60 seconds, for one person, one action and one organization. Only its SHA-256 is kept, in **`report_file_tickets`**, pk `(github_id, action)`: a new one takes the place of the one before.

| `p_action` | For whom | Also given |
|---|---|---|
| `upload` | an administrator or analyst, for their own report in an organization that is not suspended | `p_id`, `p_version`, `p_origin`, and `p_sizes` with the bytes of `md` and, when there are any, `pdf` and `docx` |
| `download` | a member, for the current version of a live report, else `not_found` | `p_id`, `p_version` |
| `remove` | an administrator or analyst | nothing |

- An upload with nothing to do answers `{ status: "unchanged" }` or `{ status: "deleted" }`, as a publish would.
- The bytes of an upload count for the person's day (§20) once its ticket is used, whether the report is published or not. So unpublished uploads use up the person's quarter and nobody else's, and a ticket that nobody uses, as while the function is missing, costs nothing. A ticket is given only when the day, and an organization with a `byte_quota`, have room for them. The refusals are `library_quota_exceeded:ownerDay`, `libraryDay` and `scopeBytes`. A ticket is no promise: what the findings take is asked by the publish, which can still refuse, and then the bytes of the files have counted.
- When the ticket is used, everything is decided again, as access may have ended in between.
- `remove` is for files that came from the web app, are over an hour old and belong to no published report. Nobody names a file. The gateway asks for it only while nobody publishes to that organization through it, as a file of a slow upload may be over an hour old. The gateway waits longer for a removal than the function waits for the database and for Storage. Should Storage still be at it after that, a publish of just such an old version in those seconds could lose its file, and opening it then says that it is missing. `op_stale_objects` (§6) lists them: without an uploader. The desktop app never gets those, and the web app never those of a desktop app.

### `threatlint-report-files-web`

POST `{ ticket }`, from the gateway only: an `Origin` header is refused. It uses the ticket up in the database and asks Storage with the project's secret key, for exactly the names that the database answered.

| Ticket | Answer |
|---|---|
| `upload` | `{ files: { md, pdf, docx } }`: for each file an address to `PUT` it to. Storage takes it for two hours |
| `download` | the same to `GET`, good for 60 seconds. A file that is not in Storage has none |
| `remove` | `{ removed }`, at most 1000 |

An address opens its file for whoever has it. The gateway sends and fetches the bytes itself: no page, worker, log or error gets an address. It sends them only to the project's own Storage, and hands a downloaded file on only when its size and SHA-256 are those of the published report. Such an upload has no `owner_id` in `storage.objects`, by which `op_publish_report` tells it from the file of a desktop app. That and the replacing of a file are Storage's to keep, so the [README](README.md#reports-in-the-web-app-migration-0015) has them checked in the project. If Storage did it otherwise, no report could be published from the web, and nothing else would change.

### What a gateway's login can do with it

It speaks for every person (§16), so whoever has it can read, publish and delete reports in every organization, and fetch and add files. Until 0015 it reached only what Metrics needs of the reports (§7). It still reads no table and names no file. A copy of the database alone still opens no text (§20).

### Behaviour of the migration

It refuses to run without 0014 and records `'0015'`. It can be applied again, and what could be applied again after 0014 still can after it. It creates `report_file_tickets` and replaces `op_stale_objects` of 0004, which now lists files without an uploader when it is asked for them. It waits up to 5 seconds for `organizations`, and otherwise fails with nothing changed. Its closing block asserts for what it creates what that of 0005 does.

A project without it answers `PGRST202` for its functions. The desktop app then reads the whole report to learn its version, and the web app keeps the reports of organizations in its own library.
