-- The texts of reports sealed, and no limit on their number, in a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md).
--
-- Apply it as the project's postgres role, after 0013 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again: it then seals only what is not sealed yet. 0002 and 0009 to 0013 can still be
-- applied again after it. AFTER 0006, 0007 OR 0008, APPLY THIS ONE AGAIN IN THE SAME TRANSACTION
-- (psql --single-transaction -f 0007… -f 0014…): they put back functions that read the emptied columns.
-- With those alone, what is published gets the wrong finding keys, and what is decided the wrong
-- digests, and neither row ever changes again.
--
-- It needs two extensions that a Supabase project has: pgcrypto in the schema extensions, and Vault. The
-- key of the texts is a secret of Vault, threatlint_report_texts, which this migration makes. Vault keeps
-- its own key outside the database, so a copy of the database opens no text. WITHOUT THIS KEY THE TEXTS
-- ARE LOST: keep a copy of it somewhere safe.
--
-- What a report says is in finding_texts and report_texts, one sealed row for each row of
-- public.threatlint_findings and public.threatlint_report_versions, whose own columns for it are empty and
-- have to be (…_sealed). Not sealed is what filters, order and counts run on: ids, times, severity, CWE,
-- scanner, disposition, fingerprint, label and agent. The functions read both through the views
-- opened_findings and opened_versions and answer what they did, so every release of the apps goes on.
-- What of the first library is in the archives of 0004 is sealed in a column of their own.
--
-- Sealing empties columns, and nothing undoes it. For reports and findings it is checked before: a row
-- whose sealed texts do not open to exactly what it said keeps its texts, and then the migration fails and
-- changes nothing. Plain texts stay in dead rows and in the planner's samples until VACUUM (FULL,
-- ANALYZE), and in backups until they expire.
--
-- Nobody is limited any more in how many reports, findings or versions they keep: not read any more are
-- org_report_quota, person_report_quota and person_history_rows (settings) and report_quota (organizations),
-- and nothing calls cannot_delete_in (0004, 0008). byte_quota counts where the owner set it for an
-- organization. What is left is a brake for each day (day_room): a person may take a quarter of
-- daily_upload_bytes.
--
-- It follows the rules of 0004 to 0013. It creates finding_texts, report_texts, publish_hours, the two
-- views, text_key, seal_text, sealed_bytes and day_room, and adds a column to the three archives and to
-- settings. It replaces report_totals, op_publish_report, op_list_reports, op_get_report and
-- op_metric_reports (0004), finding_words and op_report_decisions (0006), write_finding_keys,
-- op_list_findings and op_metric_facts (0007) and may_upload_object (0008).

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_ready boolean := false;
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    select exists (select 1 from threatlint_private.schema_version v where v.version = '0013')
      into v_ready;
  end if;
  if not v_ready then
    raise exception 'Apply 0013_threatlint_web_changes.sql first. Nothing was changed';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
  if to_regprocedure('extensions.pgp_sym_encrypt(text, text, text)') is null then
    raise exception 'This migration needs the extension pgcrypto in the schema extensions (Dashboard, Database, Extensions). Nothing was changed';
  end if;
  if to_regclass('vault.decrypted_secrets') is null then
    raise exception 'This migration needs Supabase Vault (Dashboard, Database, Extensions, supabase_vault). Nothing was changed';
  end if;
  -- It waits up to 5 seconds for the requests that have begun; while the project is busy this fails and
  -- nothing was changed. A publish that began before and goes on afterwards with the function as it was is
  -- refused by the …_sealed checks below, so it stores nothing plain. The app takes that for a refusal of
  -- the report, and sends it again when it is started anew or the report changes.
  perform set_config('lock_timeout', '5s', true);
  lock table public.threatlint_reports, public.threatlint_report_versions, public.threatlint_findings
    in access exclusive mode;
end
$$;

-- ── Tables ───────────────────────────────────────────────────────────────────

-- What a finding says, sealed (seal_text). Null: the column's empty value ('', [] or, for the location,
-- none). Every finding has a row.
create table if not exists threatlint_private.finding_texts (
  org_id text not null,
  report_id text not null,
  version text not null,
  position integer not null,
  title bytea,
  rule bytea,
  location bytea,
  body bytea,
  evidence bytea,
  constraint finding_texts_pkey primary key (org_id, report_id, version, position),
  constraint finding_texts_finding_fkey foreign key (org_id, report_id, version, position)
    references public.threatlint_findings (org_id, report_id, version, position)
);

-- What a version says, sealed in the same way. Every version has a row.
create table if not exists threatlint_private.report_texts (
  org_id text not null,
  report_id text not null,
  version text not null,
  title bytea not null,
  workspace bytea,
  source_label bytea,
  summary bytea,
  quality bytea,
  conversion_note bytea,
  upload bytea,
  constraint report_texts_pkey primary key (org_id, report_id, version),
  constraint report_texts_version_fkey foreign key (org_id, report_id, version)
    references public.threatlint_report_versions (org_id, report_id, version)
);

-- What each person published in each hour, for the brake of a day (day_room): the bytes of the files, and
-- the bytes that the rows and the sealed texts take. Other tables determine both; they are kept so that a
-- publish adds up a day and never what was published before, as upload_hours (0004).
create table if not exists threatlint_private.publish_hours (
  github_id bigint not null check (github_id > 0),
  hour timestamptz not null,
  file_bytes bigint not null check (file_bytes >= 0),
  row_bytes bigint not null check (row_bytes >= 0),
  constraint publish_hours_pkey primary key (github_id, hour)
);
create index if not exists publish_hours_hour_idx on threatlint_private.publish_hours (hour);

-- As in 0004: row level security on, without a policy, and triggers that refuse DELETE and TRUNCATE, and
-- for the texts UPDATE too, and that fire always.
do $$
declare
  v_table text;
begin
  foreach v_table in array array['finding_texts', 'report_texts', 'publish_hours'] loop
    execute format('alter table threatlint_private.%I enable row level security', v_table);
    execute format(
      'create or replace trigger %I before delete on threatlint_private.%I for each row execute function threatlint_private.no_delete()',
      v_table || '_no_delete', v_table
    );
    execute format(
      'alter table threatlint_private.%I enable always trigger %I', v_table, v_table || '_no_delete'
    );
    execute format(
      'create or replace trigger %I before truncate on threatlint_private.%I for each statement execute function threatlint_private.no_delete()',
      v_table || '_no_truncate', v_table
    );
    execute format(
      'alter table threatlint_private.%I enable always trigger %I', v_table, v_table || '_no_truncate'
    );
    continue when v_table = 'publish_hours';
    execute format(
      'create or replace trigger %I before update on threatlint_private.%I for each row execute function threatlint_private.no_delete()',
      v_table || '_append_only', v_table
    );
    execute format(
      'alter table threatlint_private.%I enable always trigger %I', v_table, v_table || '_append_only'
    );
  end loop;
end
$$;

-- ── The key ──────────────────────────────────────────────────────────────────

-- The key is made once, in the statement itself, so that the statement does not show it. Its SHA-256 stays in
-- settings: it gives nothing away, as the key is 32 random bytes, and it tells the right key from any other.
-- So texts are never joined by texts of another key, and a lost key is only ever put back.
alter table threatlint_private.settings add column if not exists text_key_sha256 bytea;
do $$
begin
  if exists (
    select 1 from threatlint_private.settings s where s.id and s.text_key_sha256 is null
  ) then
    -- A backup from before this migration was put back: the texts sealed since then need that secret.
    if exists (select 1 from vault.decrypted_secrets k where k.name = 'threatlint_report_texts') then
      raise exception 'Vault already has a secret threatlint_report_texts, which this library does not know. Rename it there, keep it for as long as a backup may need it, and apply this again. Nothing was changed';
    end if;
    perform vault.create_secret(
      encode(extensions.gen_random_bytes(32), 'hex'), 'threatlint_report_texts',
      'Opens the texts of the reports (migration 0014). Without it they are lost.'
    );
    update threatlint_private.settings set text_key_sha256 = (
      select sha256(convert_to(k.decrypted_secret, 'UTF8'))
      from vault.decrypted_secrets k where k.name = 'threatlint_report_texts'
    ) where id;
  end if;
end
$$;

-- The key of the texts, from the one place that has it. Without the right one nothing is sealed and nothing
-- is opened: no text is ever stored plain instead, or with a key that is not kept. (55000 is a fault of the
-- project and no refusal of the report, so the apps try again later.) It is compared where it is read: as a
-- parameter of a statement of its own, a log of nested statements would show it.
create or replace function threatlint_private.text_key()
returns text
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_key text;
begin
  select k.decrypted_secret into v_key
    from vault.decrypted_secrets k
      join threatlint_private.settings s
        on s.id and s.text_key_sha256 = sha256(convert_to(k.decrypted_secret, 'UTF8'))
    where k.name = 'threatlint_report_texts';
  if v_key is null then
    raise exception using errcode = '55000',
      message = 'the key of the sealed texts, threatlint_report_texts, is missing in Vault or is not the '
        || 'right one: put your copy of it back';
  end if;
  return v_key;
end
$$;

-- Applied again without the right key, this fails here.
do $$
begin
  perform threatlint_private.text_key();
end
$$;

-- A text sealed with the key: encrypted, compressed, and with a check that finds any change. Null stays null.
-- The key is random already, so it is hashed once and not many times. It is read here and is no parameter,
-- for the reason above.
create or replace function threatlint_private.seal_text(p_text text)
returns bytea
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select extensions.pgp_sym_encrypt(p_text, (select threatlint_private.text_key()),
    'cipher-algo=aes256, s2k-mode=1, s2k-digest-algo=sha256, compress-algo=1')
$$;

-- ── The opened rows ──────────────────────────────────────────────────────────

-- public.threatlint_findings and public.threatlint_report_versions as they were before the texts were
-- sealed: the same columns with the same types. Only what a query names is opened, and one that names no
-- text does not read the sealed table at all.
create or replace view threatlint_private.opened_findings as
select f.org_id, f.report_id, f.version, f.position, f.finding_id,
  coalesce(extensions.pgp_sym_decrypt(t.title, (select threatlint_private.text_key())), '') as title,
  f.severity, f.confidence, f.disposition, f.unverified,
  coalesce(extensions.pgp_sym_decrypt(t.rule, (select threatlint_private.text_key())), '') as rule,
  f.cwe, f.scanner,
  extensions.pgp_sym_decrypt(t.location, (select threatlint_private.text_key())) as location,
  f.fingerprint,
  coalesce(extensions.pgp_sym_decrypt(t.body, (select threatlint_private.text_key())), '') as body,
  coalesce(
    extensions.pgp_sym_decrypt(t.evidence, (select threatlint_private.text_key()))::jsonb, '[]'::jsonb
  ) as evidence,
  f.located
from public.threatlint_findings f
  left join threatlint_private.finding_texts t
    on t.org_id = f.org_id and t.report_id = f.report_id and t.version = f.version
      and t.position = f.position;

create or replace view threatlint_private.opened_versions as
select v.org_id, v.report_id, v.version, v.origin, v.agent_id, v.label,
  extensions.pgp_sym_decrypt(t.title, (select threatlint_private.text_key())) as title,
  v.source_kind,
  coalesce(
    extensions.pgp_sym_decrypt(t.source_label, (select threatlint_private.text_key())), ''
  ) as source_label,
  coalesce(
    extensions.pgp_sym_decrypt(t.workspace, (select threatlint_private.text_key())), ''
  ) as workspace,
  v.created_at,
  coalesce(
    extensions.pgp_sym_decrypt(t.summary, (select threatlint_private.text_key())), ''
  ) as summary,
  coalesce(
    extensions.pgp_sym_decrypt(t.quality, (select threatlint_private.text_key()))::jsonb, '{}'::jsonb
  ) as quality,
  coalesce(
    extensions.pgp_sym_decrypt(t.conversion_note, (select threatlint_private.text_key())), ''
  ) as conversion_note,
  extensions.pgp_sym_decrypt(t.upload, (select threatlint_private.text_key()))::jsonb as upload,
  v.local, v.uploader_id, v.published_at
from public.threatlint_report_versions v
  left join threatlint_private.report_texts t
    on t.org_id = v.org_id and t.report_id = v.report_id and t.version = v.version;

-- ── Sealing what is there ────────────────────────────────────────────────────

alter table public.threatlint_report_versions disable trigger threatlint_report_versions_append_only;
alter table public.threatlint_findings disable trigger threatlint_findings_append_only;

insert into threatlint_private.report_texts (
  org_id, report_id, version, title, workspace, source_label, summary, quality, conversion_note, upload
)
select v.org_id, v.report_id, v.version,
    threatlint_private.seal_text(v.title),
    threatlint_private.seal_text(nullif(v.workspace, '')),
    threatlint_private.seal_text(nullif(v.source_label, '')),
    threatlint_private.seal_text(nullif(v.summary, '')),
    threatlint_private.seal_text(nullif(v.quality, '{}')::text),
    threatlint_private.seal_text(nullif(v.conversion_note, '')),
    threatlint_private.seal_text(v.upload::text)
  from public.threatlint_report_versions v
  where not exists (
    select 1 from threatlint_private.report_texts t
    where t.org_id = v.org_id and t.report_id = v.report_id and t.version = v.version
  );
insert into threatlint_private.finding_texts (
  org_id, report_id, version, position, title, rule, location, body, evidence
)
select f.org_id, f.report_id, f.version, f.position,
    threatlint_private.seal_text(nullif(f.title, '')),
    threatlint_private.seal_text(nullif(f.rule, '')),
    threatlint_private.seal_text(f.location),
    threatlint_private.seal_text(nullif(f.body, '')),
    threatlint_private.seal_text(nullif(f.evidence, '[]')::text)
  from public.threatlint_findings f
  where not exists (
    select 1 from threatlint_private.finding_texts t
    where t.org_id = f.org_id and t.report_id = f.report_id and t.version = f.version
      and t.position = f.position
  );

-- Only a row whose sealed texts open to what it says is emptied (compared as text, which keeps the form
-- of a number in JSON). Any other fails the checks that follow.
update public.threatlint_report_versions v
  set title = '-', workspace = '', source_label = '', summary = '', quality = '{}',
    conversion_note = '', upload = null
  from threatlint_private.opened_versions o
  where o.org_id = v.org_id and o.report_id = v.report_id and o.version = v.version
    and to_jsonb(o)::text = to_jsonb(v)::text;
update public.threatlint_findings f
  set title = '', rule = '', location = null, body = '', evidence = '[]'
  from threatlint_private.opened_findings o
  where o.org_id = f.org_id and o.report_id = f.report_id and o.version = f.version
    and o.position = f.position and to_jsonb(o)::text = to_jsonb(f)::text;

alter table public.threatlint_findings enable always trigger threatlint_findings_append_only;
alter table public.threatlint_report_versions
  enable always trigger threatlint_report_versions_append_only;

-- No text is ever plain again in the tables that members' apps may read, whatever function writes them.
do $$
begin
  if not exists (
    select 1 from pg_constraint c
    where c.conrelid = 'public.threatlint_report_versions'::regclass
      and c.conname = 'threatlint_report_versions_sealed'
  ) then
    alter table public.threatlint_report_versions add constraint threatlint_report_versions_sealed
      check (title = '-' and workspace = '' and source_label = '' and summary = ''
        and quality = '{}' and conversion_note = '' and upload is null);
  end if;
  if not exists (
    select 1 from pg_constraint c
    where c.conrelid = 'public.threatlint_findings'::regclass
      and c.conname = 'threatlint_findings_sealed'
  ) then
    alter table public.threatlint_findings add constraint threatlint_findings_sealed
      check (title = '' and rule = '' and location is null and body = '' and evidence = '[]');
  end if;
end
$$;

-- The first library, which 0004 keeps in three tables that no function reads: the same texts of a row, and
-- the email address of a member, as one sealed object. (A check wants 3 characters of an address.)
alter table threatlint_private.archive_0001_members add column if not exists sealed bytea;
alter table threatlint_private.archive_0001_reports add column if not exists sealed bytea;
alter table threatlint_private.archive_0001_findings add column if not exists sealed bytea;
update threatlint_private.archive_0001_members m
  set sealed = threatlint_private.seal_text(jsonb_build_object('email', m.email)::text),
    email = '---'
  where m.sealed is null;
update threatlint_private.archive_0001_reports r
  set sealed = threatlint_private.seal_text(jsonb_build_object(
      'title', r.title, 'workspace', r.workspace, 'source_label', r.source_label,
      'summary', r.summary, 'quality', r.quality, 'conversion_note', r.conversion_note,
      'upload', r.upload
    )::text),
    title = '-', workspace = '', source_label = '', summary = '', quality = '{}',
    conversion_note = '', upload = null
  where r.sealed is null;
update threatlint_private.archive_0001_findings f
  set sealed = threatlint_private.seal_text(jsonb_build_object(
      'title', f.title, 'rule', f.rule, 'location', f.location, 'body', f.body,
      'evidence', f.evidence
    )::text),
    title = '', rule = '', location = null, body = '', evidence = '[]'
  where f.sealed is null;

-- ── What a day may take ──────────────────────────────────────────────────────

-- The bytes that the sealed texts of a version and of its findings take. octet_length reads the size of a
-- value without fetching it.
create or replace function threatlint_private.sealed_bytes(p_org text, p_id text, p_version text)
returns bigint
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce((
      select octet_length(t.title) + coalesce(octet_length(t.workspace), 0)
        + coalesce(octet_length(t.source_label), 0) + coalesce(octet_length(t.summary), 0)
        + coalesce(octet_length(t.quality), 0) + coalesce(octet_length(t.conversion_note), 0)
        + coalesce(octet_length(t.upload), 0)
      from threatlint_private.report_texts t
      where t.org_id = p_org and t.report_id = p_id and t.version = p_version
    ), 0) + coalesce((
      select sum(coalesce(octet_length(t.title), 0) + coalesce(octet_length(t.rule), 0)
        + coalesce(octet_length(t.location), 0) + coalesce(octet_length(t.body), 0)
        + coalesce(octet_length(t.evidence), 0))
      from threatlint_private.finding_texts t
      where t.org_id = p_org and t.report_id = p_id and t.version = p_version
    ), 0)
$$;

-- The room that is left of the last day, in bytes: for the person in all organizations together, a quarter
-- of daily_upload_bytes, and for everybody in p_org. An organization stops at three quarters of the
-- project's day unless the owner gave it a byte_quota above the default, so those that the owner trusts
-- keep a quarter that the others cannot use up. What is stored in the database counts ten times, as there
-- is far less room for it than for files. A file counts for the project when it is uploaded
-- (upload_hours, 0004) and for the person when it is published. The day is counted in whole hours, the one
-- that began it included. The brake slows down whoever fills the project and gives its owner time to act:
-- nothing that was published is ever deleted.
create or replace function threatlint_private.day_room(p_actor bigint, p_org text)
returns table (person numeric, project numeric)
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select floor(s.daily_upload_bytes / 4.0) - d.mine,
    s.daily_upload_bytes - d.everybody
      - case when o.byte_quota > s.org_byte_quota then 0 else floor(s.daily_upload_bytes / 4.0) end
  from threatlint_private.settings s
    join threatlint_private.organizations o on o.id = p_org
    cross join (
      select coalesce(sum(h.file_bytes + 10 * h.row_bytes) filter (where h.github_id = p_actor), 0)
          as mine,
        coalesce(sum(10 * h.row_bytes), 0) + (
          select coalesce(sum(u.bytes), 0) from threatlint_private.upload_hours u
          where u.hour >= date_trunc('hour', now() - interval '1 day', 'UTC')
        ) as everybody
      from threatlint_private.publish_hours h
      where h.hour >= date_trunc('hour', now() - interval '1 day', 'UTC')
    ) d
  where s.id
$$;

-- The finding count and the bytes of report p_id of p_org as it is now (its current version): what an
-- organization's own byte_quota counts. Its bytes are its files' sizes, the UTF-8 bytes of its label and of
-- each finding's id, disposition, CWE, scanner and fingerprint, and what its sealed texts take. (0004's,
-- with the sealed texts.)
create or replace function threatlint_private.report_totals(p_org text, p_id text)
returns table (finding_count bigint, bytes numeric)
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select f.finding_count,
    octet_length(v.label) + threatlint_private.sealed_bytes(p_org, p_id, r.version) + f.bytes + d.bytes
  from public.threatlint_reports r
    join public.threatlint_report_versions v
      on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
    cross join lateral (
      select count(*) as finding_count, coalesce(sum(
        octet_length(x.finding_id) + octet_length(x.disposition) + octet_length(x.cwe)
          + octet_length(x.scanner) + octet_length(x.fingerprint)
      ), 0) as bytes
      from public.threatlint_findings x
      where x.org_id = r.org_id and x.report_id = r.id and x.version = r.version
    ) f
    cross join lateral (
      select coalesce(sum(y.size), 0) as bytes
      from public.threatlint_report_files y
      where y.org_id = r.org_id and y.report_id = r.id and y.version = r.version
    ) d
  where r.org_id = p_org and r.id = p_id
$$;

-- Whether the caller may write object p_name: a current accepted administrator or analyst of its
-- organization (segment 1), confirmed where the membership is automatic, which is not suspended, for a
-- report id no other person owns there, while
-- * the caller's own files that no live report of theirs shows take less than person_byte_quota, and are
--   fewer than 1000, so that nobody fills the bucket without publishing. A file of a replaced version counts
--   until it is removed, as its uploader may replace it, and that takes room of the project's day;
-- * the day has room (day_room).
-- Both are read from kept counts, and are approximate: uploads at the same moment are each checked against
-- the same snapshot. The policies also refuse custom metadata. (0008's, without the caps on the number of
-- reports and on what an organization holds.)
create or replace function threatlint_private.may_upload_object(p_name text)
returns boolean
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  -- The files that nobody published yet, of one person: three hundred reports with all their files.
  c_objects constant bigint := 1000;
  v_actor bigint := threatlint_private.caller_github_id();
  v_uid uuid := auth.uid();
  v_parts text[] := threatlint_private.object_parts(p_name);
  v_settings threatlint_private.settings;
  v_objects bigint;
  v_bytes numeric;
begin
  if v_actor is null or v_uid is null or v_parts is null then
    return false;
  end if;
  select * into v_settings from threatlint_private.settings s where s.id;
  if not found then
    return false;
  end if;
  if not exists (
    select 1 from threatlint_private.memberships m
      join threatlint_private.organizations o on o.id = m.org_id
    where o.deleted_at is null and o.suspended_at is null
      and m.org_id = v_parts[1] and m.github_id = v_actor and m.ended_at is null
      and m.accepted_at is not null and m.role in ('administrator', 'analyst')
      and threatlint_private.is_confirmed(m.org_id, m.github_id, m.via)
  ) then
    return false;
  end if;
  if exists (
    select 1 from public.threatlint_reports r
    where r.org_id = v_parts[1] and r.id = v_parts[2] and r.owner_github_id <> v_actor
  ) then
    return false;
  end if;

  select coalesce(sum(t.objects), 0), coalesce(sum(t.bytes), 0) into v_objects, v_bytes
    from threatlint_private.upload_totals t
    where t.owner_id = v_uid::text;
  if v_objects >= c_objects or v_bytes >= v_settings.person_byte_quota then
    -- Without the files that are published now, each at the size it was published with. Whoever keeps some
    -- hundred reports comes here with every file, and it takes longer the more they keep.
    select v_objects - count(*),
        v_bytes - coalesce(sum(least(threatlint_private.object_size(o.metadata), f.size)), 0)
      into v_objects, v_bytes
      from public.threatlint_reports r
        join public.threatlint_report_files f
          on f.org_id = r.org_id and f.report_id = r.id and f.version = r.version
        join storage.objects o
          on o.bucket_id = 'threatlint-reports'
            and o.name = f.org_id || '/' || f.report_id || '/' || f.version || '/report.' || f.format
      where r.owner_github_id = v_actor and r.deleted_at is null and o.owner_id = v_uid::text;
    if v_objects >= c_objects or v_bytes >= v_settings.person_byte_quota then
      return false;
    end if;
  end if;

  return coalesce((
    select least(d.person, d.project) > 0 from threatlint_private.day_room(v_actor, v_parts[1]) d
  ), false);
end
$$;

-- ── What tells findings apart ────────────────────────────────────────────────

-- What a finding says: a digest of every word of it (0006 says what for). p_finding is a row of the table:
-- its texts are opened here, so the digest is the one it had before they were sealed.
create or replace function threatlint_private.finding_words(p_finding public.threatlint_findings)
returns bytea
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select sha256(convert_to((to_jsonb(o) - array['version', 'position', 'located'])::text, 'UTF8'))
  from threatlint_private.opened_findings o
  where o.org_id = (p_finding).org_id and o.report_id = (p_finding).report_id
    and o.version = (p_finding).version and o.position = (p_finding).position
$$;

-- Writes the keys of the findings of one published version that have none yet. A second match of a rule
-- in one file is a finding of its own: the key also says which one it is, in the report's order.
-- (0007's, over the opened texts.)
create or replace function threatlint_private.write_finding_keys(
  p_org text,
  p_report text,
  p_version text
)
returns void
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  insert into threatlint_private.finding_keys (org_id, report_id, version, position, finding_key)
  select p_org, p_report, p_version, n.position,
      encode(sha256(convert_to(n.known || E'\n' || (
        row_number() over (partition by n.known order by n.position)
      )::text, 'UTF8')), 'hex')
    from (
      select f.position,
        threatlint_private.known_finding(v.workspace, f.rule, f.title, f.location) as known
      from threatlint_private.opened_findings f
        join threatlint_private.opened_versions v
          on v.org_id = f.org_id and v.report_id = f.report_id and v.version = f.version
      where f.org_id = p_org and f.report_id = p_report and f.version = p_version
    ) n
  on conflict (org_id, report_id, version, position) do nothing
$$;

-- ── Publishing ───────────────────────────────────────────────────────────────

-- Publishes one report version of the actor in p_org: p_report holds the report columns (snake_case
-- column names; the camelCase keys of library-model.cjs normalizePublishedReport are accepted too)
-- with id, version, origin, formats {md, pdf, docx} and artifacts {<format>: {sha256, size}} for each
-- declared file; p_findings is the array of its findings in position order. Every declared file must
-- already be in the bucket, uploaded by p_uploader (owner_id; null for one without a Supabase user),
-- at <org_id>/<id>/<version>/report.<format>, with the size artifacts declares. The version's texts
-- are recorded in threatlint_report_versions (with the uploader, the origin and the time of this
-- first publish), its files in threatlint_report_files and its findings under the version, and the
-- report points at it (version, updated_at); the rows of earlier versions stay and never change. A
-- version published before (a report changed back) keeps its rows, which must then be exactly this
-- publish's texts (all but origin, uploader and publish time, which say who published it first,
-- where and when), files and findings, and the report only points at it again; any other content is
-- refused (library_invalid_report: publish it as a new version), so no publish rewrites an earlier
-- version. Its agent id, and the agentId of its local record, also match through the agent's ids the
-- publish lists in p_report.agents (an array of the agent's current and retired ids, not stored): a
-- stored id and a sent id that are both listed name the same agent (same_agent). Needs an
-- administrator or analyst of an organization that is not suspended. Answers
-- {status: 'published', id, version, previous_version}, {status: 'unchanged', id, version} for the
-- version the library holds, or {status: 'deleted', id} for a deleted report.
-- (0004's: the texts are sealed before they are stored, and the limits on a number of reports, findings and
-- rows, on what one person keeps and on what earlier versions take are gone. What is left is the day
-- (day_room) and an organization's own byte_quota.)
create or replace function threatlint_private.op_publish_report(
  p_actor bigint,
  p_uploader uuid,
  p_org text,
  p_report jsonb,
  p_findings jsonb
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_deep constant jsonpath := '$.**{20 to last}';
  v_org threatlint_private.organizations%rowtype;
  v_role text;
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
  v_id text;
  v_version text;
  v_origin text;
  v_formats jsonb;
  v_pdf boolean;
  v_docx boolean;
  v_value jsonb;
  v_created_at bigint;
  v_agent_id text;
  v_label text;
  v_title text;
  v_source_kind text;
  v_source_label text;
  v_workspace text;
  v_summary text;
  v_conversion_note text;
  v_quality jsonb;
  v_upload jsonb;
  v_local jsonb;
  v_agents text[];
  v_count integer;
  v_bad record;
  v_existing public.threatlint_reports%rowtype;
  v_held boolean := false;
  v_declared text[];
  v_artifacts jsonb;
  v_entry jsonb;
  v_format text;
  v_what text;
  v_size bigint;
  v_sizes bigint[] := array[]::bigint[];
  v_old_findings bigint := 0;
  v_old_bytes numeric := 0;
  v_bytes numeric;
  v_most numeric;
  v_republished boolean;
  v_room record;
  v_rows integer;
  v_constraint text;
  v_message text;
begin
  perform threatlint_private.check_actor(p_actor);
  -- First without a lock, as member_role: a caller with no current membership of the organization is
  -- refused at once, so only its members wait for the locks below.
  if not exists (
    select 1 from threatlint_private.memberships m
      join threatlint_private.organizations o on o.id = m.org_id
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
      and o.deleted_at is null
  ) then
    perform threatlint_private.deny('not_member', 'you are not a member of this organization');
  end if;

  -- One publish at a time per person (across their organizations), so their own part of the day is
  -- exact; the organization's quota and the project's day are approximate, as publishes of different
  -- people run side by side. A wait for a lock (this person's other publish, the organization's row while
  -- a membership change holds it, or the row of an id another person is writing) ends after 3 s with
  -- SQLSTATE 55P03, which the Workbench retries on a later pass. This lock is taken before the
  -- organization's row, and nothing that holds an organization's row waits for it (a publish takes it
  -- first, and may_change_object only tries it), so the two never wait for each other in a cycle.
  perform set_config('lock_timeout', '3s', true);
  perform pg_advisory_xact_lock(hashtext('threatlint_publish'), hashtext(p_actor::text));

  -- The organization row is held (FOR SHARE) to the end: a membership change waits for this publish,
  -- and a publish after the change sees it. A sign-in does not wait: it leaves the organization's
  -- invitations for a later sign-in (op_sync_person).
  v_role := threatlint_private.member_role(p_actor, p_org, 'share');
  if v_role not in ('administrator', 'analyst') then
    perform threatlint_private.deny('forbidden', 'a viewer cannot publish to this organization');
  end if;
  select * into v_org from threatlint_private.organizations o where o.id = p_org;
  if v_org.suspended_at is not null then
    perform threatlint_private.refuse(
      'suspended', 'this organization is suspended: nothing can be published to it'
    );
  end if;
  -- The shape: a report object and at most 5000 finding objects.
  if p_report is null or jsonb_typeof(p_report) <> 'object' then
    perform threatlint_private.refuse('library_invalid_report', 'the report is not an object');
  end if;
  if p_findings is null or jsonb_typeof(p_findings) <> 'array' then
    perform threatlint_private.refuse('library_invalid_report', 'the findings are not a list');
  end if;
  v_count := jsonb_array_length(p_findings);
  if v_count > 5000 then
    perform threatlint_private.refuse(
      'library_invalid_report',
      'the report has ' || v_count || ' findings; the library accepts at most 5000'
    );
  end if;
  v_id := threatlint_private.text_field(p_report -> 'id', 128, 'id', true);
  if v_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$' then
    perform threatlint_private.refuse('library_invalid_report', 'the report id is malformed');
  end if;
  v_version := threatlint_private.text_field(p_report -> 'version', 24, 'version', true);
  if v_version !~ '^[0-9a-f]{24}$' then
    perform threatlint_private.refuse(
      'library_invalid_report', 'the version is not 24 hexadecimal digits'
    );
  end if;
  v_origin := threatlint_private.text_field(p_report -> 'origin', 36, 'origin', true);
  if v_origin !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then
    perform threatlint_private.refuse('library_invalid_report', 'the origin is not a UUID');
  end if;
  v_formats := coalesce(nullif(p_report -> 'formats', 'null'::jsonb), '{"md": true}'::jsonb);
  if jsonb_typeof(v_formats) <> 'object' or exists (
    select 1 from jsonb_each(v_formats) e
    where e.key not in ('md', 'pdf', 'docx') or jsonb_typeof(e.value) <> 'boolean'
  ) then
    perform threatlint_private.refuse(
      'library_invalid_report', 'formats is not an object of md, pdf and docx flags'
    );
  end if;
  if v_formats -> 'md' = 'false'::jsonb then
    perform threatlint_private.refuse('library_invalid_report', 'the Markdown file is required');
  end if;
  v_pdf := coalesce((v_formats ->> 'pdf')::boolean, false);
  v_docx := coalesce((v_formats ->> 'docx')::boolean, false);
  v_agent_id := threatlint_private.text_field(
    coalesce(p_report -> 'agent_id', p_report -> 'agentId'), 80, 'agent_id', true
  );
  if v_agent_id !~ '^[a-z0-9][a-z0-9-]{0,79}$' then
    perform threatlint_private.refuse('library_invalid_report', 'agent_id is malformed');
  end if;
  v_label := threatlint_private.text_field(p_report -> 'label', 200, 'label');
  v_title := threatlint_private.text_field(p_report -> 'title', 500, 'title', true);
  v_source_kind := coalesce(nullif(threatlint_private.text_field(
    coalesce(p_report -> 'source_kind', p_report -> 'sourceKind'), 40, 'source_kind'
  ), ''), 'other');
  if v_source_kind not in (
    'agent-review', 'scan-import', 'scanner-review', 'mcp-client-review', 'runtime-scan',
    'security-scan', 'other'
  ) then
    perform threatlint_private.refuse('library_invalid_report', 'source_kind is unknown');
  end if;
  v_source_label := threatlint_private.text_field(
    coalesce(p_report -> 'source_label', p_report -> 'sourceLabel'), 200, 'source_label'
  );
  v_workspace := threatlint_private.text_field(p_report -> 'workspace', 200, 'workspace');
  v_summary := threatlint_private.text_field(p_report -> 'summary', 8000, 'summary');
  v_conversion_note := threatlint_private.text_field(
    coalesce(p_report -> 'conversion_note', p_report -> 'conversionNote'), 2000, 'conversion_note'
  );
  v_value := coalesce(p_report -> 'created_at', p_report -> 'createdAt');
  if jsonb_typeof(v_value) is distinct from 'number'
      or (v_value #>> '{}')::numeric <> trunc((v_value #>> '{}')::numeric)
      or (v_value #>> '{}')::numeric < 0
      or (v_value #>> '{}')::numeric > v_now + 86400000 then
    perform threatlint_private.refuse(
      'library_invalid_report', 'created_at is not a time in epoch milliseconds'
    );
  end if;
  -- Through numeric: a JSON number such as 1700000000000.0 is a whole number too.
  v_created_at := (v_value #>> '{}')::numeric::bigint;
  v_quality := coalesce(
    nullif(p_report -> 'quality', 'null'::jsonb), '{"status": "unknown", "issues": []}'::jsonb
  );
  v_upload := nullif(p_report -> 'upload', 'null'::jsonb);
  v_local := nullif(p_report -> 'local', 'null'::jsonb);
  if jsonb_typeof(v_quality) <> 'object'
      or coalesce(jsonb_typeof(v_upload), 'object') <> 'object'
      or coalesce(jsonb_typeof(v_local), 'object') <> 'object' then
    perform threatlint_private.refuse(
      'library_invalid_report', 'quality, upload or local is not an object'
    );
  end if;
  -- Measured here, as the table sees them only sealed.
  if octet_length(v_quality::text) > 1048576 then
    perform threatlint_private.refuse('library_invalid_report',
      'its quality notes are larger than the shared library accepts (1 MiB)');
  end if;
  if octet_length(v_upload::text) > 65536 then
    perform threatlint_private.refuse('library_invalid_report',
      'its upload record is larger than the shared library accepts (64 KiB)');
  end if;
  -- The agent's current and retired ids (as list_reports takes them), which only the comparison with
  -- a version published before reads; not stored. Absent or not an array, that comparison is exact.
  if jsonb_typeof(p_report -> 'agents') = 'array' then
    v_agents := array(
      select e #>> '{}' from jsonb_array_elements(p_report -> 'agents') e
      where jsonb_typeof(e) = 'string'
    );
  end if;
  select e.ord, case
      when jsonb_typeof(e.f) <> 'object' then 'is not an object'
      when coalesce(e.f ->> 'severity', '') not in
        ('', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED') then 'has an unknown severity'
      when coalesce(e.f ->> 'confidence', '') not in
        ('', 'CONFIRMED', 'PLAUSIBLE', 'THEORETICAL', 'UNSPECIFIED') then 'has an unknown confidence'
      when coalesce(jsonb_typeof(e.f -> 'unverified'), 'null') not in ('boolean', 'null')
        or coalesce(jsonb_typeof(e.f -> 'located'), 'null') not in ('boolean', 'null')
        then 'has a flag that is not true or false'
      when coalesce(jsonb_typeof(e.f -> 'evidence'), 'null') not in ('array', 'null')
        then 'has evidence that is not a list'
    end as reason
    into v_bad
    from jsonb_array_elements(p_findings) with ordinality as e(f, ord)
    where jsonb_typeof(e.f) <> 'object'
      or coalesce(e.f ->> 'severity', '') not in
        ('', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED')
      or coalesce(e.f ->> 'confidence', '') not in
        ('', 'CONFIRMED', 'PLAUSIBLE', 'THEORETICAL', 'UNSPECIFIED')
      or coalesce(jsonb_typeof(e.f -> 'unverified'), 'null') not in ('boolean', 'null')
      or coalesce(jsonb_typeof(e.f -> 'located'), 'null') not in ('boolean', 'null')
      or coalesce(jsonb_typeof(e.f -> 'evidence'), 'null') not in ('array', 'null')
    order by e.ord
    limit 1;
  if found then
    perform threatlint_private.refuse(
      'library_invalid_report', 'finding ' || (v_bad.ord - 1) || ' ' || v_bad.reason
    );
  end if;
  if exists (
    select 1 from jsonb_array_elements(p_findings) e(f)
    where octet_length((e.f -> 'evidence')::text) > 131072
  ) then
    perform threatlint_private.refuse('library_invalid_report',
      'the evidence of one of its findings is larger than the shared library accepts (128 KiB)');
  end if;
  -- Each is parsed again whenever it is read, with less of the stack left than here: one that nests too
  -- deep would be published and then fail every list that it is in. The apps send four levels at most.
  if jsonb_path_exists(v_quality, c_deep) or jsonb_path_exists(v_upload, c_deep) or exists (
    select 1 from jsonb_array_elements(p_findings) e(f)
    where jsonb_path_exists(e.f -> 'evidence', c_deep)
  ) then
    perform threatlint_private.refuse('library_invalid_report',
      'its quality notes, upload record or evidence nest deeper than the shared library accepts (20 levels)');
  end if;

  -- The artifacts: exactly the declared files, each {sha256: 64 lower-case hex digits, size: the
  -- bytes, at most the bucket's 32 MiB}.
  v_declared := array['md']
    || case when v_pdf then array['pdf'] else array[]::text[] end
    || case when v_docx then array['docx'] else array[]::text[] end;
  v_artifacts := p_report -> 'artifacts';
  if v_artifacts is null or jsonb_typeof(v_artifacts) <> 'object' then
    perform threatlint_private.refuse(
      'library_invalid_report', 'artifacts is not an object of each file''s sha256 and size'
    );
  end if;
  if exists (select 1 from jsonb_object_keys(v_artifacts) k where k <> all (v_declared))
      or exists (select 1 from unnest(v_declared) f where not v_artifacts ? f) then
    perform threatlint_private.refuse(
      'library_invalid_report', 'artifacts does not name exactly the files formats declares'
    );
  end if;
  foreach v_format in array v_declared loop
    v_entry := v_artifacts -> v_format;
    if jsonb_typeof(v_entry) <> 'object'
        or exists (select 1 from jsonb_object_keys(v_entry) k where k not in ('sha256', 'size'))
        or jsonb_typeof(v_entry -> 'sha256') is distinct from 'string'
        or (v_entry ->> 'sha256') !~ '^[0-9a-f]{64}$'
        or jsonb_typeof(v_entry -> 'size') is distinct from 'number'
        or (v_entry ->> 'size')::numeric <> trunc((v_entry ->> 'size')::numeric)
        or (v_entry ->> 'size')::numeric not between 0 and 33554432 then
      perform threatlint_private.refuse(
        'library_invalid_report',
        'the artifacts entry of ' || v_format || ' is not {sha256: 64 hexadecimal digits, size: bytes}'
      );
    end if;
  end loop;

  -- The report's row, when the library holds it, is held (FOR UPDATE) to the end.
  select * into v_existing from public.threatlint_reports r
    where r.org_id = p_org and r.id = v_id for update;
  if found then
    if v_existing.owner_github_id <> p_actor then
      perform threatlint_private.refuse(
        'library_owner_conflict',
        'Report ' || v_id || ' belongs to another member of this organization; it was not replaced'
      );
    end if;
    if v_existing.deleted_at is not null then
      return jsonb_build_object('status', 'deleted', 'id', v_id);
    end if;
    if v_existing.version = v_version then
      return jsonb_build_object('status', 'unchanged', 'id', v_id, 'version', v_version);
    end if;
    v_held := true;
    if v_org.byte_quota is not null then
      select t.finding_count, t.bytes into v_old_findings, v_old_bytes
        from threatlint_private.report_totals(p_org, v_id) t;
    end if;
  end if;

  -- The files, uploaded by the caller for this version, with the sizes artifacts declares; their
  -- sizes count against the day. The publish lock above also refuses the uploader's own upserts
  -- and deletes until this publish ends (may_change_object tries it in share mode), and each file
  -- is held (FOR SHARE) to the end against any other writer.
  foreach v_format in array v_declared loop
    v_what := case v_format when 'md' then 'Markdown' when 'pdf' then 'PDF' else 'Word' end;
    select case
        when char_length(o.metadata ->> 'size') between 1 and 15
          and (o.metadata ->> 'size') !~ '[^0-9]'
          then (o.metadata ->> 'size')::bigint
      end
      into v_size
      from storage.objects o
      where o.bucket_id = 'threatlint-reports'
        and o.name = p_org || '/' || v_id || '/' || v_version || '/report.' || v_format
        and o.owner_id is not distinct from p_uploader::text
      for share of o;
    if not found then
      perform threatlint_private.refuse(
        'library_artifact_missing',
        'the ' || v_what || ' file of report ' || v_id || ' version ' || v_version
          || ' is not in storage'
      );
    end if;
    if v_size is distinct from (v_artifacts -> v_format ->> 'size')::numeric::bigint then
      perform threatlint_private.refuse(
        'library_artifact_missing',
        'the ' || v_what || ' file of report ' || v_id || ' version ' || v_version
          || ' in storage is not the ' || (v_artifacts -> v_format ->> 'size')
          || ' bytes the report declares; upload it again'
      );
    end if;
    v_sizes := v_sizes || v_size;
  end loop;

  -- A version published before (a report changed back to it) has its row, files and findings
  -- already. They never change (append_only): this publish's must then be exactly those, and none is
  -- written again.
  v_republished := exists (
    select 1 from public.threatlint_report_versions v
    where v.org_id = p_org and v.report_id = v_id and v.version = v_version
  );
  -- The version is written, then measured, and the limits checked: a refusal undoes it all. The
  -- report row comes first (the version's row names it), pointing at the version, whose row follows
  -- in this transaction (threatlint_reports_version_fkey is checked at its end).
  begin
    insert into public.threatlint_reports as r (org_id, id, owner_github_id, version, updated_at)
    values (p_org, v_id, p_actor, v_version, v_now)
    on conflict (org_id, id) do update set version = excluded.version, updated_at = excluded.updated_at
    where r.owner_github_id = p_actor and r.deleted_at is null;
    get diagnostics v_rows = row_count;
    if v_rows = 0 then
      perform threatlint_private.refuse(
        'library_owner_conflict',
        'Report ' || v_id || ' belongs to another member of this organization; it was not replaced'
      );
    end if;

    if v_republished then
      -- Compared column by column, by format and by position, both ways: a text, file or finding
      -- more, fewer or different is refused, so no publish rewrites what an earlier version said. The
      -- version's origin, uploader and publish time say who published it first, where and when, and
      -- are not compared. Its agent id, and its local record's agentId, match when equal or when both
      -- are ids of the agent this publish lists (same_agent); the stored ones stay as they are.
      if exists (
        select 1 from threatlint_private.opened_versions v
        where v.org_id = p_org and v.report_id = v_id and v.version = v_version
          and ((v.label, v.title, v.source_kind, v.source_label, v.workspace, v.created_at,
                v.summary, v.quality, v.conversion_note, v.upload, v.local - 'agentId')
              is distinct from (v_label, v_title, v_source_kind, v_source_label, v_workspace,
                v_created_at, v_summary, v_quality, v_conversion_note, v_upload,
                v_local - 'agentId')
            or not threatlint_private.same_agent(
              to_jsonb(v.agent_id), to_jsonb(v_agent_id), v_agents
            )
            or not threatlint_private.same_agent(
              v.local -> 'agentId', v_local -> 'agentId', v_agents
            ))
      ) or exists (
        select 1
        from (
          select y.format, y.sha256, y.size from public.threatlint_report_files y
          where y.org_id = p_org and y.report_id = v_id and y.version = v_version
        ) k
          full join (
            select d.format, v_artifacts -> d.format ->> 'sha256' as sha256, d.size
            from unnest(v_declared, v_sizes) as d(format, size)
          ) n on n.format = k.format
        where (k.format, k.sha256, k.size) is distinct from (n.format, n.sha256, n.size)
      ) or exists (
        select 1
        from (
          select * from threatlint_private.opened_findings f
          where f.org_id = p_org and f.report_id = v_id and f.version = v_version
        ) k
          full join threatlint_private.submitted_findings(p_findings) n on n.position = k.position
        where (k.position, k.finding_id, k.title, k.severity, k.confidence, k.disposition,
            k.unverified, k.rule, k.cwe, k.scanner, k.location, k.fingerprint, k.body, k.evidence,
            k.located)
          is distinct from (n.position, n.finding_id, n.title, n.severity, n.confidence,
            n.disposition, n.unverified, n.rule, n.cwe, n.scanner, n.location, n.fingerprint,
            n.body, n.evidence, n.located)
      ) then
        perform threatlint_private.refuse('library_invalid_report',
          'version ' || v_version || ' of report ' || v_id || ' was published before with other '
            || 'texts, files or findings; publish it as a new version');
      end if;
    else
      insert into public.threatlint_report_versions (
        org_id, report_id, version, origin, agent_id, label, title, source_kind, created_at, local,
        uploader_id, published_at
      ) values (
        p_org, v_id, v_version, v_origin, v_agent_id, v_label, '-', v_source_kind, v_created_at,
        v_local, p_uploader, v_now
      );
      insert into threatlint_private.report_texts (
        org_id, report_id, version, title, workspace, source_label, summary, quality,
        conversion_note, upload
      ) values (
        p_org, v_id, v_version,
        threatlint_private.seal_text(v_title),
        threatlint_private.seal_text(nullif(v_workspace, '')),
        threatlint_private.seal_text(nullif(v_source_label, '')),
        threatlint_private.seal_text(nullif(v_summary, '')),
        threatlint_private.seal_text(nullif(v_quality, '{}')::text),
        threatlint_private.seal_text(nullif(v_conversion_note, '')),
        threatlint_private.seal_text(v_upload::text)
      );

      insert into public.threatlint_report_files (org_id, report_id, version, format, sha256, size)
      select p_org, v_id, v_version, d.format, v_artifacts -> d.format ->> 'sha256', d.size
        from unnest(v_declared, v_sizes) as d(format, size);

      -- In one statement, at whose end the keys of both tables are checked and the findings' own keys are
      -- worked out from their texts (key_new_findings, 0007).
      with sent as materialized (
        select * from threatlint_private.submitted_findings(p_findings)
      ), texts as (
        insert into threatlint_private.finding_texts (
          org_id, report_id, version, position, title, rule, location, body, evidence
        )
        select p_org, v_id, v_version, n.position,
            threatlint_private.seal_text(nullif(n.title, '')),
            threatlint_private.seal_text(nullif(n.rule, '')),
            threatlint_private.seal_text(n.location),
            threatlint_private.seal_text(nullif(n.body, '')),
            threatlint_private.seal_text(nullif(n.evidence, '[]')::text)
          from sent n
      )
      insert into public.threatlint_findings (
        org_id, report_id, version, position, finding_id, severity, confidence, disposition,
        unverified, cwe, scanner, fingerprint, located
      )
      select p_org, v_id, v_version, n.position, n.finding_id, n.severity, n.confidence,
          n.disposition, n.unverified, n.cwe, n.scanner, n.fingerprint, n.located
        from sent n;
    end if;
  exception
    when check_violation or not_null_violation or data_exception then
      get stacked diagnostics v_constraint = constraint_name, v_message = message_text;
      perform threatlint_private.refuse('library_invalid_report',
        coalesce('it breaks the library rule ' || nullif(v_constraint, ''), v_message));
  end;

  -- What this publish takes of the day: its files, unless they came without an uploader, and in the
  -- database 1 KiB for the publish itself and for each row of a new version, and its sealed texts. Rows
  -- count too, as findings without any text take room as well.
  insert into threatlint_private.publish_hours as h (github_id, hour, file_bytes, row_bytes)
  values (
    p_actor, date_trunc('hour', now(), 'UTC'),
    case when p_uploader is null then 0 else (select sum(s.size) from unnest(v_sizes) as s(size)) end,
    1024 + case when v_republished then 0 else 1024 * (1 + v_count + cardinality(v_declared))
      + threatlint_private.sealed_bytes(p_org, v_id, v_version) end
  )
  on conflict (github_id, hour) do update
    set file_bytes = h.file_bytes + excluded.file_bytes, row_bytes = h.row_bytes + excluded.row_bytes;
  select * into v_room from threatlint_private.day_room(p_actor, p_org);
  if v_room.person < 0 then
    perform threatlint_private.refuse('library_quota_exceeded:ownerDay',
      'Not published: with it you would publish more than one person may in a day. '
        || 'Try again in some hours.');
  end if;
  if v_room.project < 0 then
    perform threatlint_private.refuse('library_quota_exceeded:libraryDay',
      'Not published: the library has taken as much as it may in a day. Try again in some hours.');
  end if;

  -- An organization has a limit of its own only where the project's owner set its byte_quota. It counts
  -- the current versions of its live reports, and only growth is refused. A minor update (no new
  -- findings, at most 64 KiB more) may use a sixteenth more.
  if v_org.byte_quota is not null then
    select t.bytes into v_bytes from threatlint_private.report_totals(p_org, v_id) t;
    v_most := v_org.byte_quota;
    if v_held and v_count <= v_old_findings and v_bytes - v_old_bytes <= 65536 then
      v_most := v_most + floor(v_org.byte_quota / 16.0);
    end if;
    if (not v_held or v_bytes > v_old_bytes) and v_most < (
      select sum(t.bytes) from public.threatlint_reports r
        cross join lateral threatlint_private.report_totals(r.org_id, r.id) t
      where r.org_id = p_org and r.deleted_at is null
    ) then
      perform threatlint_private.refuse('library_quota_exceeded:scopeBytes',
        'Not published: its files and findings (' || threatlint_private.size_text(v_bytes)
          || ') would take this organization past the '
          || threatlint_private.size_text(v_org.byte_quota)
          || ' it keeps. Ask members to delete reports they no longer need.');
    end if;
  end if;

  perform threatlint_private.log_event(
    p_actor, p_org, 'report_published', p_report => v_id, p_count => v_count
  );
  perform threatlint_private.record_change(p_org, 'library');
  return jsonb_build_object(
    'status', 'published',
    'id', v_id,
    'version', v_version,
    'previous_version', case when v_held then v_existing.version end
  );
end
$$;

-- ── Answers ──────────────────────────────────────────────────────────────────

-- The report list of p_org: p = {q, source, agent, agents, mine, limit, offset} as 0003 takes it,
-- filtered and ordered as report-library-pg.cjs list() (newest first, then id), over the current
-- versions of its live reports. Answers {total, items: [row]}; owner_id is the owner's GitHub number
-- (as owner_github_id), owner_name their name or @login.
-- (0004's: the texts are opened for the page alone, and for every report only when there is a text to search for.)
create or replace function threatlint_private.op_list_reports(p_actor bigint, p_org text, p jsonb)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return (
    with args as (
      select lower(coalesce(p ->> 'q', '')) as q,
        coalesce(p ->> 'source', '') as source,
        -- agents (as 0003 has it) lists every stored id of one agent: its current id and its retired
        -- ids. A caller that sends only agent matches that id alone.
        case when jsonb_typeof(p -> 'agents') = 'array'
          then array(select jsonb_array_elements_text(p -> 'agents'))
          else array_remove(array[coalesce(p ->> 'agent', '')], '')
        end as agents,
        coalesce((p ->> 'mine')::boolean, false) as mine,
        least(greatest(coalesce((p ->> 'limit')::numeric, 50), 1), 200)::integer as lim,
        least(greatest(coalesce((p ->> 'offset')::numeric, 0), 0), 1000000)::integer as off
    ), matched as (
      select r.org_id, r.id, r.owner_github_id, r.version, v.created_at
      from public.threatlint_reports r
        join public.threatlint_report_versions v
          on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
        cross join args a
      where r.org_id = p_org
        and r.deleted_at is null
        and (not a.mine or r.owner_github_id = p_actor)
        and (a.source = '' or v.source_kind = a.source)
        and (cardinality(a.agents) = 0 or v.agent_id = any(a.agents))
        and (a.q = ''
          or strpos(lower(v.label), a.q) > 0
          or exists (
            select 1 from threatlint_private.opened_versions o
            where o.org_id = v.org_id and o.report_id = v.report_id and o.version = v.version
              and (strpos(lower(o.title), a.q) > 0
                or strpos(lower(o.workspace), a.q) > 0
                or strpos(lower(o.source_label), a.q) > 0)
          ))
    ), page as (
      select m.*
      from matched m
      order by m.created_at desc, m.id collate "C"
      limit (select lim from args) offset (select off from args)
    )
    select jsonb_build_object(
      'total', (select count(*) from matched),
      'items', coalesce((
        select jsonb_agg(jsonb_build_object(
          'id', g.id,
          'owner_id', g.owner_github_id,
          'owner_github_id', g.owner_github_id,
          'owner_login', pe.login,
          'owner_name', coalesce(pe.display_name, '@' || pe.login, ''),
          'origin', v.origin,
          'agent_id', v.agent_id,
          'label', v.label,
          'title', v.title,
          'source_kind', v.source_kind,
          'source_label', v.source_label,
          'workspace', v.workspace,
          'created_at', g.created_at,
          'finding_count', s.finding_count,
          'severity_counts', s.severity_counts,
          'upload', v.upload,
          'local', v.local,
          'quality_status', q.quality ->> 'status',
          'quality_issue_count', jsonb_array_length(case when jsonb_typeof(q.quality -> 'issues') = 'array'
            then q.quality -> 'issues' else '[]'::jsonb end),
          'has_pdf', s.has_pdf,
          'has_docx', s.has_docx,
          'version', g.version,
          'artifacts', s.artifacts
        ) order by g.created_at desc, g.id collate "C")
        from page g
          join threatlint_private.opened_versions v
            on v.org_id = g.org_id and v.report_id = g.id and v.version = g.version
          -- (offset 0: opened once for each row, and not again wherever it is named.)
          cross join lateral (select v.quality offset 0) q
          cross join lateral threatlint_private.version_summary(g.org_id, g.id, g.version) s
          left join threatlint_private.people pe on pe.github_id = g.owner_github_id
      ), '[]'::jsonb)
    )
  );
end
$$;

-- The findings list of p_org: p = {q, severity, disposition, source, report, mine, limit, offset},
-- filtered and ordered as report-library-pg.cjs findings() (severity, newest report, natural finding
-- id), over the current versions of its live reports. Answers {total, items: [row]}; rows carry no
-- body or evidence. found_count is in how many live reports of p_org the finding is, 1 the first time.
-- (0007's: the texts are opened for the page alone, and for every finding only when there is a text to search for.)
create or replace function threatlint_private.op_list_findings(p_actor bigint, p_org text, p jsonb)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return (
    with args as (
      select lower(coalesce(p ->> 'q', '')) as q,
        coalesce(p ->> 'severity', '') as severity,
        coalesce(p ->> 'disposition', '') as disposition,
        coalesce(p ->> 'source', '') as source,
        coalesce(p ->> 'report', '') as report,
        coalesce((p ->> 'mine')::boolean, false) as mine,
        least(greatest(coalesce((p ->> 'limit')::numeric, 50), 1), 200)::integer as lim,
        least(greatest(coalesce((p ->> 'offset')::numeric, 0), 0), 1000000)::integer as off
    ), titled as materialized (
      select r.id as report_id, r.version
      from public.threatlint_reports r
        join threatlint_private.opened_versions o
          on o.org_id = r.org_id and o.report_id = r.id and o.version = r.version
        cross join args a
      where r.org_id = p_org and r.deleted_at is null and (a.report = '' or r.id = a.report)
        and a.q <> '' and strpos(lower(o.title), a.q) > 0
    ), matched as (
      select f.report_id, f.position, f.finding_id, f.version,
        threatlint_private.severity_rank(f.severity) as severity_rank,
        threatlint_private.finding_id_key(f.finding_id) as id_key, v.created_at,
        r.owner_github_id
      from public.threatlint_findings f
        join public.threatlint_reports r
          on r.org_id = f.org_id and r.id = f.report_id and r.version = f.version
        join public.threatlint_report_versions v
          on v.org_id = f.org_id and v.report_id = f.report_id and v.version = f.version
        cross join args a
      where f.org_id = p_org
        and r.deleted_at is null
        and (not a.mine or r.owner_github_id = p_actor)
        and (a.source = '' or v.source_kind = a.source)
        and (a.report = '' or f.report_id = a.report)
        and (a.severity = '' or f.severity = a.severity)
        and case
          when a.disposition = '' then true
          when a.disposition = 'UNVERIFIED' then f.unverified and f.disposition = 'TRUE POSITIVE'
          when a.disposition = 'NONE' then f.disposition = ''
          else f.disposition = a.disposition
        end
        and (a.q = ''
          or strpos(lower(f.finding_id), a.q) > 0
          or (f.report_id, f.version) in (select t.report_id, t.version from titled t)
          or exists (
            select 1 from threatlint_private.opened_findings o
            where o.org_id = f.org_id and o.report_id = f.report_id and o.version = f.version
              and o.position = f.position
              and (strpos(lower(o.title), a.q) > 0
                or strpos(lower(o.rule), a.q) > 0
                or strpos(lower(coalesce(o.location, '')), a.q) > 0)
          ))
    ), page as (
      select m.*
      from matched m
      order by m.severity_rank, m.created_at desc, m.id_key collate "C",
        m.finding_id collate "C", m.report_id collate "C", m.position
      limit (select lim from args) offset (select off from args)
    )
    select jsonb_build_object(
      'total', (select count(*) from matched),
      'items', coalesce((
        select jsonb_agg(jsonb_build_object(
          'report_id', g.report_id,
          'position', g.position,
          'finding_id', g.finding_id,
          'title', f.title,
          'severity', f.severity,
          'confidence', f.confidence,
          'disposition', f.disposition,
          'unverified', f.unverified,
          'rule', f.rule,
          'cwe', f.cwe,
          'scanner', f.scanner,
          'location', f.location,
          'fingerprint', f.fingerprint,
          'found_count', c.found_count,
          'id', g.report_id,
          'report_title', v.title,
          'source_kind', v.source_kind,
          'source_label', v.source_label,
          'created_at', g.created_at,
          'owner_id', g.owner_github_id,
          'owner_github_id', g.owner_github_id,
          'owner_login', pe.login,
          'owner_name', coalesce(pe.display_name, '@' || pe.login, ''),
          'local', v.local,
          'origin', v.origin
        ) order by g.severity_rank, g.created_at desc, g.id_key collate "C",
          g.finding_id collate "C", g.report_id collate "C", g.position)
        from page g
          join threatlint_private.opened_findings f
            on f.org_id = p_org and f.report_id = g.report_id and f.version = g.version
              and f.position = g.position
          join threatlint_private.opened_versions v
            on v.org_id = p_org and v.report_id = g.report_id and v.version = g.version
          left join threatlint_private.people pe on pe.github_id = g.owner_github_id
          left join threatlint_private.finding_keys k
            on k.org_id = p_org and k.report_id = g.report_id and k.version = g.version
              and k.position = g.position
          left join threatlint_private.found_findings c
            on c.org_id = k.org_id and c.finding_key = k.finding_key
      ), '[]'::jsonb)
    )
  );
end
$$;

-- One live report of p_org: {report: row, findings: [row in position order]} of its current
-- version, or null. The report row carries artifacts, which every download checks; its published_at
-- is its first publish (its earliest version's), and updated_at its last.
-- (0004's, over the opened texts.)
create or replace function threatlint_private.op_get_report(p_actor bigint, p_org text, p_id text)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return (
    select jsonb_build_object(
      'report', jsonb_build_object(
        'id', r.id,
        'owner_id', r.owner_github_id,
        'owner_github_id', r.owner_github_id,
        'owner_login', pe.login,
        'owner_name', coalesce(pe.display_name, '@' || pe.login, ''),
        'origin', v.origin,
        'agent_id', v.agent_id,
        'label', v.label,
        'title', v.title,
        'source_kind', v.source_kind,
        'source_label', v.source_label,
        'workspace', v.workspace,
        'created_at', v.created_at,
        'finding_count', s.finding_count,
        'severity_counts', s.severity_counts,
        'upload', v.upload,
        'local', v.local,
        'quality', q.quality,
        'quality_status', q.quality ->> 'status',
        'quality_issue_count', jsonb_array_length(case when jsonb_typeof(q.quality -> 'issues') = 'array'
          then q.quality -> 'issues' else '[]'::jsonb end),
        'summary', v.summary,
        'conversion_note', v.conversion_note,
        'has_pdf', s.has_pdf,
        'has_docx', s.has_docx,
        'formats', s.formats,
        'version', r.version,
        'artifacts', s.artifacts,
        'published_at', (
          select min(w.published_at) from public.threatlint_report_versions w
          where w.org_id = r.org_id and w.report_id = r.id
        ),
        'updated_at', r.updated_at
      ),
      'findings', coalesce((
        select jsonb_agg(jsonb_build_object(
          'position', f.position,
          'finding_id', f.finding_id,
          'title', f.title,
          'severity', f.severity,
          'confidence', f.confidence,
          'disposition', f.disposition,
          'unverified', f.unverified,
          'rule', f.rule,
          'cwe', f.cwe,
          'scanner', f.scanner,
          'location', f.location,
          'fingerprint', f.fingerprint,
          'body', f.body,
          'evidence', f.evidence,
          'located', f.located
        ) order by f.position)
        from threatlint_private.opened_findings f
        where f.org_id = r.org_id and f.report_id = r.id and f.version = r.version
      ), '[]'::jsonb)
    )
    from public.threatlint_reports r
      join threatlint_private.opened_versions v
        on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
      cross join lateral (select v.quality offset 0) q
      cross join lateral threatlint_private.version_summary(r.org_id, r.id, r.version) s
      left join threatlint_private.people pe on pe.github_id = r.owner_github_id
    where r.org_id = p_org and r.id = p_id and r.deleted_at is null
  );
end
$$;

-- What the metrics count reports by: {change, reports: [{id, version, agent_id, label, source_kind,
-- workspace, created_at}], next}, the live reports of p_org by id, 5000 a page. next is the id to
-- pass as p_after for the next page, null on the last one. change is the organization's 'library'
-- number: a client that reads several pages starts again when it differs between them.
-- (0004's, over the opened texts.)
create or replace function threatlint_private.op_metric_reports(
  p_actor bigint,
  p_org text,
  p_after text
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_page constant integer := 5000;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return (
    select jsonb_build_object(
      'change', coalesce((
        select c.number from threatlint_private.organization_changes c
        where c.org_id = p_org and c.change_group = 'library'
      ), 0),
      'reports', coalesce(jsonb_agg(jsonb_build_object(
        'id', x.id, 'version', x.version, 'agent_id', x.agent_id, 'label', x.label,
        'source_kind', x.source_kind, 'workspace', x.workspace, 'created_at', x.created_at
      ) order by x.n) filter (where x.n <= c_page), '[]'::jsonb),
      'next', case when count(*) > c_page then max(x.id) filter (where x.n = c_page) end
    )
    from (
      select r.id, r.version, v.agent_id, v.label, v.source_kind, v.workspace, v.created_at,
        row_number() over (order by r.id collate "C") as n
      from public.threatlint_reports r
        join threatlint_private.opened_versions v
          on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
      where r.org_id = p_org and r.deleted_at is null
        and (p_after is null or r.id collate "C" > p_after)
      order by r.id collate "C"
      limit c_page + 1
    ) x
  );
end
$$;

-- What the metrics count of the findings of versions p_reports = [{id, version}] (1 to 5000 of them,
-- as op_metric_reports names them): {reports: [{id, version, findings: [{finding_id, title, severity,
-- confidence, disposition, rule, cwe, fingerprint, has_evidence, finding_key}]}], left: [id]}. Whole
-- reports, in the order asked for, until the next one would take the answer past 5000 findings; left
-- names that one and the rest, to ask for again. A version that is no longer the current one of a live
-- report is in neither. No finding's text, and no evidence: has_evidence asks whether there is a sealed
-- list, which opens none. finding_key is the same for the same finding of another report: a version's
-- facts never change, so the client that keeps them counts by it in how many of the live reports each
-- finding is. (0007's, over the opened titles and rules.)
create or replace function threatlint_private.op_metric_facts(
  p_actor bigint,
  p_org text,
  p_reports jsonb
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_findings constant bigint := 5000;
  v_total bigint := 0;
  v_count bigint;
  v_full boolean := false;
  v_taken text[] := array[]::text[];
  v_left text[] := array[]::text[];
  v_row record;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  if jsonb_typeof(p_reports) is distinct from 'array'
      or jsonb_array_length(p_reports) not between 1 and 5000
      or exists (
        select 1 from jsonb_array_elements(p_reports) e
        where jsonb_typeof(e) <> 'object' or jsonb_typeof(e -> 'id') is distinct from 'string'
          or jsonb_typeof(e -> 'version') is distinct from 'string'
      ) then
    perform threatlint_private.refuse(
      'invalid', 'name the reports as a list of 1 to 5000 {id, version}'
    );
  end if;
  for v_row in
    select r.id, r.version
      from (
        select e ->> 'id' as id, e ->> 'version' as version, min(x.n) as n
        from jsonb_array_elements(p_reports) with ordinality as x(e, n)
        group by 1, 2
      ) a
        join public.threatlint_reports r
          on r.org_id = p_org and r.id = a.id and r.version = a.version and r.deleted_at is null
      order by a.n
  loop
    if not v_full then
      select count(*) into v_count from public.threatlint_findings f
        where f.org_id = p_org and f.report_id = v_row.id and f.version = v_row.version;
      v_full := v_total + v_count > c_findings;
    end if;
    if v_full then
      v_left := v_left || v_row.id;
    else
      v_total := v_total + v_count;
      v_taken := v_taken || v_row.id;
    end if;
  end loop;
  return jsonb_build_object(
    'reports', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'id', r.id, 'version', r.version, 'findings', f.findings
      ) order by t.n), '[]'::jsonb)
      from unnest(v_taken) with ordinality as t(id, n)
        join public.threatlint_reports r on r.org_id = p_org and r.id = t.id
        cross join lateral (
          select coalesce(jsonb_agg(jsonb_build_object(
            'finding_id', x.finding_id, 'title', x.title, 'severity', x.severity,
            'confidence', x.confidence, 'disposition', x.disposition, 'rule', x.rule, 'cwe', x.cwe,
            'fingerprint', x.fingerprint, 'has_evidence', t.evidence is not null,
            'finding_key', k.finding_key
          ) order by x.position), '[]'::jsonb) as findings
          from threatlint_private.opened_findings x
            left join threatlint_private.finding_texts t
              on t.org_id = x.org_id and t.report_id = x.report_id and t.version = x.version
                and t.position = x.position
            left join threatlint_private.finding_keys k
              on k.org_id = x.org_id and k.report_id = x.report_id and k.version = x.version
                and k.position = x.position
          where x.org_id = p_org and x.report_id = r.id and x.version = r.version
        ) f
    ),
    'left', to_jsonb(v_left)
  );
end
$$;

-- Every decision about the findings of live report p_report as its current version says them, for every
-- member: {change, report, version, findings: [{position, findingId, title, fingerprint, alike,
-- decisions: [id]}], decisions: [decision_entry]}, the ids and the entries oldest first; or null
-- without that report. alike counts the findings of that version with this id and fingerprint: more
-- than one, and only their position tells them apart.
-- (0006's, over the opened titles.)
create or replace function threatlint_private.op_report_decisions(
  p_actor bigint,
  p_org text,
  p_report text
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return (
    with decided as materialized (
      select f.positions, f.decisions
      from threatlint_private.decided_findings(p_org, p_report) f
    )
    select jsonb_build_object(
      'change', coalesce((
        select c.number from threatlint_private.organization_changes c
        where c.org_id = p_org and c.change_group = 'decisions'
      ), 0),
      'report', r.id,
      'version', r.version,
      'findings', (
        select coalesce(jsonb_agg(jsonb_build_object(
          'positions', to_jsonb(d.positions),
          'findingId', f.finding_id,
          'title', f.title,
          'fingerprint', f.fingerprint,
          'alike', (
            select count(*) from public.threatlint_findings a
            where a.org_id = p_org and a.report_id = p_report and a.version = r.version
              and a.finding_id = f.finding_id and a.fingerprint = f.fingerprint
          ),
          'decisions', to_jsonb(d.decisions)
        ) order by f.position), '[]'::jsonb)
        from decided d
          join threatlint_private.opened_findings f
            on f.org_id = p_org and f.report_id = p_report and f.version = r.version
              and f.position = d.positions[1]
      ),
      'decisions', (
        select coalesce(
          jsonb_agg(threatlint_private.decision_entry(i.id) order by i.id), '[]'::jsonb)
        from (select distinct unnest(d.decisions) as id from decided d) i
      )
    )
    from public.threatlint_reports r
    where r.org_id = p_org and r.id = p_report and r.deleted_at is null
  );
end
$$;

-- ── Grants ───────────────────────────────────────────────────────────────────
--
-- Supabase and PostgreSQL grant every new table and function to the API roles and to PUBLIC, so what this
-- migration made is revoked. A replaced function keeps its grants: may_upload_object, which the policies of
-- the bucket call, stays the members'.

do $$
declare
  v_roles text := 'public, anon, authenticated, service_role, threatlint_gateway';
  v_name text;
begin
  for v_name in
    select p.oid::regprocedure::text from pg_proc p
    where p.pronamespace = 'threatlint_private'::regnamespace
      and p.proname in ('text_key', 'seal_text', 'sealed_bytes', 'day_room')
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  foreach v_name in array array[
    'finding_texts', 'report_texts', 'publish_hours', 'opened_findings', 'opened_versions'
  ] loop
    execute format('revoke all on table threatlint_private.%I from %s', v_name, v_roles);
  end loop;
end
$$;

insert into threatlint_private.schema_version (version) values ('0014')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 to 0013 assert of their own functions and tables
-- also holds with those of this migration: who may execute what, no grant on a private table, security
-- definer with a fixed search_path, and the triggers. And unless the views say what the tables did.

do $$
declare
  v_role text;
  v_bad text;
  v_no_delete oid := 'threatlint_private.no_delete()'::regprocedure;
  v_tables regclass[] := array[
    'threatlint_private.finding_texts', 'threatlint_private.report_texts',
    'threatlint_private.publish_hours'
  ]::regclass[];
  v_views regclass[] := array[
    'threatlint_private.opened_findings', 'threatlint_private.opened_versions'
  ]::regclass[];
  -- Every function of threatlint_private that an API role may execute is one of 0004's policy
  -- helpers; of the public ones, the desktop's are authenticated's, and the gateway's and the
  -- service's (threatlint_svc_*, made by 0008) their own.
  v_helpers oid[] := array[
    'threatlint_private.caller_github_id()'::regprocedure,
    'threatlint_private.my_org_ids()'::regprocedure,
    'threatlint_private.may_read_object(text)'::regprocedure,
    'threatlint_private.may_upload_object(text)'::regprocedure,
    'threatlint_private.may_change_object(text)'::regprocedure,
    'threatlint_private.is_pending_object(text)'::regprocedure
  ]::oid[];
begin
  foreach v_role in array array['anon', 'authenticated', 'service_role', 'threatlint_gateway'] loop
    if has_schema_privilege(v_role, 'threatlint_private', 'USAGE') then
      raise exception 'Verification failed: % has USAGE on the schema threatlint_private', v_role;
    end if;
    select string_agg(p.oid::regprocedure::text, ', ' order by p.oid::regprocedure::text)
      into v_bad
      from pg_proc p
      where ((p.pronamespace = 'threatlint_private'::regnamespace)
          or (p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_%'
            and p.proname <> 'threatlint_before_user_created'
            and p.proname not like 'threatlint\_gateway\_%'))
        and has_function_privilege(v_role, p.oid, 'EXECUTE') <> (case
          when v_role = 'authenticated' then p.oid = any (v_helpers)
            or (p.pronamespace = 'public'::regnamespace
              and p.proname not like 'threatlint\_gw\_%' and p.proname not like 'threatlint\_svc\_%')
          when v_role = 'threatlint_gateway'
            then p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_gw\_%'
          when v_role = 'service_role'
            then p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_svc\_%'
          else false
        end);
    if v_bad is not null then
      raise exception 'Verification failed: % must execute exactly its own functions; these differ: %', v_role, v_bad;
    end if;
    select string_agg(t::text, ', ' order by t::text) into v_bad from unnest(v_tables || v_views) t
      where has_table_privilege(
          v_role, t, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
        or has_any_column_privilege(v_role, t, 'SELECT, INSERT, UPDATE, REFERENCES');
    if v_bad is not null then
      raise exception 'Verification failed: % holds a grant on %', v_role, v_bad;
    end if;
  end loop;

  select string_agg(p.oid::regprocedure::text, ', ' order by p.oid::regprocedure::text)
    into v_bad
    from pg_proc p
    where ((p.pronamespace = 'threatlint_private'::regnamespace
          and p.proname not like 'gateway\_%' and p.proname <> 'refuse_hard_delete')
        or (p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_%'
          and p.proname not like 'threatlint\_gateway\_%'
          and p.proname <> 'threatlint_before_user_created'))
      and not (p.prosecdef
        and 'search_path=pg_catalog, pg_temp' = any (coalesce(p.proconfig, array[]::text[]))
        and p.proowner = (select r.oid from pg_roles r where r.rolname = current_user));
  if v_bad is not null then
    raise exception 'Verification failed: these functions are not security definer with search_path pg_catalog, pg_temp owned by %: %', current_user, v_bad;
  end if;

  -- (pg_trigger.tgtype: 1 row, 2 before, 8 delete, 16 update, 32 truncate; tgenabled 'A': always.)
  select string_agg(t::text, ', ' order by t::text)
    into v_bad
    from unnest(v_tables || array[
      'public.threatlint_findings', 'public.threatlint_report_versions'
    ]::regclass[]) t
    where not (select c.relrowsecurity from pg_class c where c.oid = t)
      or exists (
        select 1 from unnest(case when t = 'threatlint_private.publish_hours'::regclass
          then array[1 | 2 | 8, 2 | 32] else array[1 | 2 | 8, 2 | 32, 1 | 2 | 16] end) as wanted(bits)
        where not exists (
          select 1 from pg_trigger g
          where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
            and g.tgtype::integer & wanted.bits = wanted.bits
        )
      );
  if v_bad is not null then
    raise exception 'Verification failed: these tables lack row level security or a trigger refusing DELETE, TRUNCATE or, for the texts, UPDATE that fires always: %', v_bad;
  end if;

  -- A digest of a finding (finding_words) covers every column, so the view has to have them all.
  select string_agg(x.name, ', ' order by x.name) into v_bad
    from (
      select w.opened::text || '.' || a.attname as name
      from (values
          ('threatlint_private.opened_findings'::regclass, 'public.threatlint_findings'::regclass),
          ('threatlint_private.opened_versions', 'public.threatlint_report_versions')
        ) w (opened, stored)
        join pg_attribute a on a.attrelid in (w.opened, w.stored) and a.attnum > 0
          and not a.attisdropped
      group by w.opened, a.attname, a.atttypid
      having count(*) <> 2
    ) x;
  if v_bad is not null then
    raise exception 'Verification failed: these columns differ between a view and its table: %', v_bad;
  end if;

  if exists (
    select 1 from pg_publication_tables t
    where t.pubname = 'supabase_realtime' and t.schemaname = 'threatlint_private'
  ) then
    raise exception 'Verification failed: a table of threatlint_private is in the supabase_realtime publication';
  end if;
end
$$;
