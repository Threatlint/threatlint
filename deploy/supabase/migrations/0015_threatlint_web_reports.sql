-- The reports of an organization in the web app: the entrances of the web gateway to the report library
-- of a Supabase project, and the tickets with which it stores, opens and removes the files (the contract:
-- deploy/supabase/organizations-contract.md).
--
-- Apply it as the project's postgres role, after 0014 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again, and what could be applied again after 0014 still can after this one.
--
-- It follows the rules of 0004 to 0014: a person is their GitHub number; every rule is written once as
-- threatlint_private.op_*(p_actor bigint, ...), with one public.threatlint_* for the desktop app, one
-- public.threatlint_gw_* for the web gateway and one public.threatlint_svc_* for the service; no API role
-- reads a table; nothing is deleted; a refusal is raised as '<code>: <text>' with 0004's codes.
--
-- The files. The gateway has no Supabase session of a person, so no policy of the bucket can decide for
-- it. It gets a ticket here, as in 0010: 32 random bytes, good once, for 60 seconds, for one person, one
-- action and one organization. The Edge Function threatlint-report-files-web uses it up, and only with the
-- names that the database answers for it does it ask Storage. Nobody can name an object. A file that came
-- this way has no uploader (owner_id), which is how op_publish_report (0014) and the clean-up tell it from
-- the file of a member's desktop app.
--
-- It creates report_file_tickets, and replaces op_stale_objects (0004).

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_ready boolean := false;
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    select exists (select 1 from threatlint_private.schema_version v where v.version = '0014')
      into v_ready;
  end if;
  if not v_ready then
    raise exception 'Apply 0014_threatlint_sealed_reports.sql first. Nothing was changed';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
  -- The new table refers to the organizations: it waits up to 5 seconds for requests that write there, and
  -- otherwise fails with nothing changed.
  perform set_config('lock_timeout', '5s', true);
end
$$;

-- ── The tickets ──────────────────────────────────────────────────────────────

-- The last ticket of each person for each action: a new one takes the place of the one before, so there are
-- at most three rows for a person. report_id refers to nothing: a report's files come before its row.
create table if not exists threatlint_private.report_file_tickets (
  github_id bigint not null check (github_id > 0),
  action text not null check (action in ('upload', 'download', 'remove')),
  org_id text not null references threatlint_private.organizations (id),
  report_id text,
  version text,
  origin text,
  has_pdf boolean,
  has_docx boolean,
  bytes bigint,
  ticket_hash bytea not null unique check (octet_length(ticket_hash) = 32),
  issued_at timestamptz not null default now(),
  used_at timestamptz,
  constraint report_file_tickets_pkey primary key (github_id, action),
  constraint report_file_tickets_report_check
    check (num_nonnulls(report_id, version) = case when action = 'remove' then 0 else 2 end),
  constraint report_file_tickets_upload_check
    check (num_nonnulls(origin, has_pdf, has_docx, bytes) = case when action = 'upload' then 4 else 0 end)
);
create index if not exists report_file_tickets_org_idx on threatlint_private.report_file_tickets (org_id);

-- As in 0004: row level security on (no policy: only the functions below read this table), and triggers
-- that refuse DELETE and TRUNCATE. Each fires always.
alter table threatlint_private.report_file_tickets enable row level security;
drop trigger if exists report_file_tickets_no_delete on threatlint_private.report_file_tickets;
create trigger report_file_tickets_no_delete before delete on threatlint_private.report_file_tickets
  for each row execute function threatlint_private.no_delete();
alter table threatlint_private.report_file_tickets enable always trigger report_file_tickets_no_delete;
drop trigger if exists report_file_tickets_no_truncate on threatlint_private.report_file_tickets;
create trigger report_file_tickets_no_truncate before truncate on threatlint_private.report_file_tickets
  for each statement execute function threatlint_private.no_delete();
alter table threatlint_private.report_file_tickets enable always trigger report_file_tickets_no_truncate;

-- ── Reports ──────────────────────────────────────────────────────────────────

-- The version that report p_id of p_org has now, with what a download needs: {id, version, title, has_pdf,
-- has_docx, artifacts}, or null for one that is missing or deleted. For whoever needs no more than that, as
-- op_get_report opens every text of the report.
create or replace function threatlint_private.op_report_state(p_actor bigint, p_org text, p_id text)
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
    select jsonb_build_object('id', r.id, 'version', r.version, 'title', v.title, 'has_pdf', s.has_pdf,
      'has_docx', s.has_docx, 'artifacts', s.artifacts)
    from public.threatlint_reports r
      join threatlint_private.opened_versions v
        on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
      cross join lateral threatlint_private.version_summary(r.org_id, r.id, r.version) s
    where r.org_id = p_org and r.id = p_id and r.deleted_at is null
  );
end
$$;

-- Refuses to replace version p_version of a report from another place than the one it came from. In the web
-- app a person's worker publishes, and a worker that runs a prompt may be made to name a report that the
-- same person published from their desktop app: op_publish_report compares the person alone. p_origin is
-- set by the gateway, never by the worker.
create or replace function threatlint_private.require_own_origin(
  p_org text,
  p_id text,
  p_version text,
  p_origin text
)
returns void
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if p_origin is distinct from (
    select v.origin from public.threatlint_report_versions v
    where v.org_id = p_org and v.report_id = p_id and v.version = p_version
  ) then
    perform threatlint_private.refuse(
      'library_owner_conflict',
      'Report ' || p_id || ' was published from another installation; it was not replaced'
    );
  end if;
end
$$;

-- op_publish_report for the web app, whose files have no uploader. A refusal here undoes the publish.
create or replace function threatlint_private.op_publish_web_report(
  p_actor bigint,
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
  v_answer jsonb := threatlint_private.op_publish_report(p_actor, null, p_org, p_report, p_findings);
begin
  if v_answer ->> 'previous_version' is not null then
    perform threatlint_private.require_own_origin(
      p_org, v_answer ->> 'id', v_answer ->> 'previous_version', p_report ->> 'origin'
    );
  end if;
  return v_answer;
end
$$;

-- ── Files ────────────────────────────────────────────────────────────────────

-- {<format>: <object name>} of these files of a version.
create or replace function threatlint_private.file_names(
  p_org text,
  p_id text,
  p_version text,
  p_formats text[]
)
returns jsonb
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_object_agg(f, p_org || '/' || p_id || '/' || p_version || '/report.' || f)
  from unnest(p_formats) f
$$;

-- What op_publish_report would refuse before it looks for the files, asked before they are sent: 'unchanged'
-- or 'deleted' as it answers that, and null when the files of the version may be stored. A file at one of
-- their names that a member's desktop app uploaded is never replaced.
create or replace function threatlint_private.file_upload_state(
  p_actor bigint,
  p_org text,
  p_id text,
  p_version text,
  p_origin text
)
returns text
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_row public.threatlint_reports%rowtype;
begin
  if threatlint_private.member_role(p_actor, p_org, 'share') not in ('administrator', 'analyst') then
    perform threatlint_private.deny('forbidden', 'a viewer cannot publish to this organization');
  end if;
  if exists (
    select 1 from threatlint_private.organizations o
    where o.id = p_org and o.suspended_at is not null
  ) then
    perform threatlint_private.refuse(
      'suspended', 'this organization is suspended: nothing can be published to it'
    );
  end if;
  select * into v_row from public.threatlint_reports r where r.org_id = p_org and r.id = p_id;
  if found then
    if v_row.owner_github_id <> p_actor then
      perform threatlint_private.refuse(
        'library_owner_conflict',
        'Report ' || p_id || ' belongs to another member of this organization; it was not replaced'
      );
    end if;
    if v_row.deleted_at is not null then
      return 'deleted';
    end if;
    if v_row.version = p_version then
      return 'unchanged';
    end if;
    perform threatlint_private.require_own_origin(p_org, p_id, v_row.version, p_origin);
  end if;
  if exists (
    select 1
    from jsonb_each_text(
        threatlint_private.file_names(p_org, p_id, p_version, array['md', 'pdf', 'docx'])
      ) f
      join storage.objects o on o.bucket_id = 'threatlint-reports' and o.name = f.value
    where o.owner_id is not null
  ) then
    perform threatlint_private.refuse(
      'library_owner_conflict',
      'The files of report ' || p_id || ' were uploaded by a desktop app; they were not replaced'
    );
  end if;
  return null;
end
$$;

-- {<format>: <object name>} of every file of version p_version of a report, for a member: it has to be the
-- current version of a live report.
create or replace function threatlint_private.published_file_names(
  p_actor bigint,
  p_org text,
  p_id text,
  p_version text
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_formats text[];
begin
  perform threatlint_private.member_role(p_actor, p_org);
  select array_agg(f.format) into v_formats
    from public.threatlint_reports r
      join public.threatlint_report_files f
        on f.org_id = r.org_id and f.report_id = r.id and f.version = r.version
    where r.org_id = p_org and r.id = p_id and r.version = p_version and r.deleted_at is null;
  if v_formats is null then
    perform threatlint_private.refuse(
      'not_found', 'the library does not have this version of the report any more'
    );
  end if;
  return threatlint_private.file_names(p_org, p_id, p_version, v_formats);
end
$$;

-- Refuses anyone but a member who may delete reports, whose app also removes the files that are left over.
create or replace function threatlint_private.require_file_remover(p_actor bigint, p_org text)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if threatlint_private.member_role(p_actor, p_org, 'share') not in ('administrator', 'analyst') then
    perform threatlint_private.deny(
      'forbidden', 'only an administrator or an analyst of this organization can remove files'
    );
  end if;
end
$$;

-- A ticket for files of p_org, {ticket}: 64 hexadecimal characters. p_action is
-- * 'upload': the files of version p_version of the actor's report p_id, from p_origin. p_sizes has the
--   bytes of each, {md, pdf, docx}, the Markdown always. The actor's day has to have room for them (day_room,
--   0014), and so has an organization with a limit of its own. What the findings take is asked by the publish. It answers {status: 'unchanged'} or {status: 'deleted'} instead when op_publish_report would, so
--   that nothing is sent for nothing.
-- * 'download': the files of version p_version of p_id, while that is what the library shows.
-- * 'remove': the files that no uploader has and no report shows (op_stale_objects).
create or replace function threatlint_private.op_report_file_ticket(
  p_actor bigint,
  p_org text,
  p_action text,
  p_id text,
  p_version text,
  p_origin text,
  p_sizes jsonb
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  -- Two random UUIDs: 244 random bits.
  v_ticket bytea := sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()));
  v_is_upload boolean := coalesce(p_action = 'upload', false);
  v_status text;
  v_bytes bigint;
  v_room record;
  v_quota bigint;
  v_kept record;
begin
  perform threatlint_private.check_actor(p_actor);
  if p_action is null or p_action not in ('upload', 'download', 'remove')
      or num_nonnulls(p_id, p_version) <> (case when p_action = 'remove' then 0 else 2 end)
      or num_nonnulls(p_origin, p_sizes) <> (case when v_is_upload then 2 else 0 end)
      or p_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$'
      or p_version !~ '^[0-9a-f]{24}$'
      or p_origin !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then
    perform threatlint_private.refuse('invalid',
      'a ticket is to upload a version of a report, to download one, or to remove files');
  end if;

  if v_is_upload then
    if jsonb_typeof(p_sizes) <> 'object' then
      perform threatlint_private.refuse('invalid', 'the sizes are not an object');
    end if;
    if not p_sizes ? 'md' or exists (
      select 1 from jsonb_each(p_sizes) e
      where e.key not in ('md', 'pdf', 'docx') or case
        when jsonb_typeof(e.value) = 'number' then (e.value #>> '{}')::numeric not between 0 and 33554432
          or (e.value #>> '{}')::numeric <> trunc((e.value #>> '{}')::numeric)
        else true
      end
    ) then
      perform threatlint_private.refuse('invalid',
        'the sizes are the bytes of the Markdown, PDF and Word files, at most 32 MiB each');
    end if;
    -- The lock of a publish (op_publish_report), taken first as there: one that runs is in the day read here.
    perform set_config('lock_timeout', '3s', true);
    perform pg_advisory_xact_lock(hashtext('threatlint_publish'), hashtext(p_actor::text));
    v_status := threatlint_private.file_upload_state(p_actor, p_org, p_id, p_version, p_origin);
    if v_status is not null then
      return jsonb_build_object('status', v_status);
    end if;
    select sum(e.value::numeric) into v_bytes from jsonb_each_text(p_sizes) e;
    select * into v_room from threatlint_private.day_room(p_actor, p_org);
    if v_room.person < v_bytes then
      perform threatlint_private.refuse('library_quota_exceeded:ownerDay',
        'Not uploaded: with it you would publish more than one person may in a day. '
          || 'Try again in some hours.');
    end if;
    -- For the project a file counts once it is stored.
    if v_room.project < v_bytes then
      perform threatlint_private.refuse('library_quota_exceeded:libraryDay',
        'Not uploaded: the library has taken as much as it may in a day. Try again in some hours.');
    end if;
    -- What op_publish_report would refuse for the files alone, so that a report that waits for room in its
    -- organization does not use up the person's day with each try. The sixteenth is for a new version that adds
    -- little, as there.
    select o.byte_quota into v_quota from threatlint_private.organizations o where o.id = p_org;
    if v_quota is not null then
      select coalesce(sum(t.bytes) filter (where r.id <> p_id), 0) as others,
          coalesce(sum(t.bytes) filter (where r.id = p_id), 0) as this_one
        into v_kept
        from public.threatlint_reports r
          cross join lateral threatlint_private.report_totals(r.org_id, r.id) t
        where r.org_id = p_org and r.deleted_at is null;
      if v_bytes > v_kept.this_one
          and v_kept.others + v_bytes > v_quota + (case
            when v_kept.this_one > 0 and v_bytes - v_kept.this_one <= 65536 then floor(v_quota / 16.0)
            else 0 end) then
        perform threatlint_private.refuse('library_quota_exceeded:scopeBytes',
          'Not uploaded: its files would take this organization past the '
            || threatlint_private.size_text(v_quota)
            || ' it keeps. Ask members to delete reports they no longer need.');
      end if;
    end if;
  elsif p_action = 'download' then
    perform threatlint_private.published_file_names(p_actor, p_org, p_id, p_version);
  else
    perform threatlint_private.require_file_remover(p_actor, p_org);
  end if;

  insert into threatlint_private.report_file_tickets as t (
    github_id, action, org_id, report_id, version, origin, has_pdf, has_docx, bytes, ticket_hash
  )
  values (
    p_actor, p_action, p_org, p_id, p_version, p_origin, p_sizes ? 'pdf', p_sizes ? 'docx', v_bytes,
    sha256(v_ticket)
  )
  on conflict (github_id, action) do update set
    org_id = excluded.org_id,
    report_id = excluded.report_id,
    version = excluded.version,
    origin = excluded.origin,
    has_pdf = excluded.has_pdf,
    has_docx = excluded.has_docx,
    bytes = excluded.bytes,
    ticket_hash = excluded.ticket_hash,
    issued_at = now(),
    used_at = null;
  return jsonb_build_object('ticket', encode(v_ticket, 'hex'));
end
$$;

-- Uses a ticket up and decides again, as access may have ended in between: {action, files: {<format>:
-- <object name>}} for an upload and a download, and {action, names: [<object name>, ...]} for a removal, at
-- most 1000. One refusal for a wrong, old, used or replaced ticket. Of two uses at once, one gets the row and
-- the other finds it used. The bytes of an upload count for the person's day from here on, published or not, as
-- nobody else's day may pay for files that are never published. A ticket that nobody uses costs nothing.
create or replace function threatlint_private.op_use_report_file_ticket(p_ticket text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_used threatlint_private.report_file_tickets;
begin
  if p_ticket ~ '^[0-9a-f]{64}$' then
    update threatlint_private.report_file_tickets t set used_at = now()
      where t.ticket_hash = sha256(decode(p_ticket, 'hex')) and t.used_at is null
        and t.issued_at > now() - interval '60 seconds'
      returning * into v_used;
  end if;
  if v_used.github_id is null then
    perform threatlint_private.deny('forbidden', 'this ticket is not valid; ask for a new one');
  end if;

  if v_used.action = 'upload' then
    -- A version that was published since keeps its files as they are.
    if threatlint_private.file_upload_state(
      v_used.github_id, v_used.org_id, v_used.report_id, v_used.version, v_used.origin
    ) is not null then
      perform threatlint_private.refuse(
        'conflict', 'this report was published or deleted in the meantime; ask for a new ticket'
      );
    end if;
    insert into threatlint_private.publish_hours as h (github_id, hour, file_bytes, row_bytes)
    values (v_used.github_id, date_trunc('hour', now(), 'UTC'), v_used.bytes, 0)
    on conflict (github_id, hour) do update set file_bytes = h.file_bytes + excluded.file_bytes;
    return jsonb_build_object('action', v_used.action, 'files', threatlint_private.file_names(
      v_used.org_id, v_used.report_id, v_used.version,
      array['md'] || case when v_used.has_pdf then array['pdf'] else array[]::text[] end
        || case when v_used.has_docx then array['docx'] else array[]::text[] end
    ));
  elsif v_used.action = 'download' then
    return jsonb_build_object('action', v_used.action, 'files', threatlint_private.published_file_names(
      v_used.github_id, v_used.org_id, v_used.report_id, v_used.version
    ));
  end if;
  perform threatlint_private.require_file_remover(v_used.github_id, v_used.org_id);
  return jsonb_build_object('action', v_used.action, 'names', threatlint_private.op_stale_objects(
    v_used.github_id, null, v_used.org_id, 1000
  ));
end
$$;

-- 0004's, for files without an uploader too: with p_uploader null it lists those, which came from the web
-- app. The desktop's wrapper never passes null, as a caller without a Supabase user is nobody
-- (desktop_actor).
create or replace function threatlint_private.op_stale_objects(
  p_actor bigint,
  p_uploader uuid,
  p_org text,
  p_limit integer
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_names jsonb;
begin
  perform threatlint_private.check_actor(p_actor);
  select coalesce(jsonb_agg(s.name order by s.name collate "C"), '[]'::jsonb) into v_names
  from (
    select o.name
    from storage.objects o
    where o.bucket_id = 'threatlint-reports'
      and starts_with(o.name, p_org || '/')
      and o.owner_id is not distinct from p_uploader::text
      and greatest(o.created_at, o.updated_at) < now() - interval '1 hour'
      and threatlint_private.object_parts(o.name) is not null
      and not threatlint_private.is_published_object(threatlint_private.object_parts(o.name))
    order by o.name collate "C"
    limit least(greatest(coalesce(p_limit, 1000), 1), 1000)
  ) s;
  return v_names;
end
$$;

-- ── Desktop wrapper ──────────────────────────────────────────────────────────

create or replace function public.threatlint_report_state(p_org text, p_id text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_report_state(threatlint_private.desktop_actor(), p_org, p_id)
$$;

-- ── Gateway wrappers ─────────────────────────────────────────────────────────

create or replace function public.threatlint_gw_publish_report(
  p_actor bigint,
  p_org text,
  p_report jsonb,
  p_findings jsonb
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_publish_web_report(
    threatlint_private.gw_actor(p_actor), p_org, p_report, p_findings
  )
$$;

create or replace function public.threatlint_gw_delete_report(p_actor bigint, p_org text, p_id text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_delete_report(threatlint_private.gw_actor(p_actor), p_org, p_id)
$$;

create or replace function public.threatlint_gw_my_versions(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_my_versions(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_list_reports(
  p_actor bigint,
  p_org text,
  p jsonb default '{}'::jsonb
)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_list_reports(threatlint_private.gw_actor(p_actor), p_org, p)
$$;

create or replace function public.threatlint_gw_list_findings(
  p_actor bigint,
  p_org text,
  p jsonb default '{}'::jsonb
)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_list_findings(threatlint_private.gw_actor(p_actor), p_org, p)
$$;

create or replace function public.threatlint_gw_facets(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_facets(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_get_report(p_actor bigint, p_org text, p_id text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_get_report(threatlint_private.gw_actor(p_actor), p_org, p_id)
$$;

create or replace function public.threatlint_gw_report_state(p_actor bigint, p_org text, p_id text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_report_state(threatlint_private.gw_actor(p_actor), p_org, p_id)
$$;

create or replace function public.threatlint_gw_report_file_ticket(
  p_actor bigint,
  p_org text,
  p_action text,
  p_id text default null,
  p_version text default null,
  p_origin text default null,
  p_sizes jsonb default null
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_report_file_ticket(
    threatlint_private.gw_actor(p_actor), p_org, p_action, p_id, p_version, p_origin, p_sizes
  )
$$;

-- ── Service wrapper ──────────────────────────────────────────────────────────

-- For the Edge Function threatlint-report-files-web, which calls with the project's secret key.
create or replace function public.threatlint_svc_report_files(p_ticket text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
begin
  perform threatlint_private.svc_session();
  return threatlint_private.op_use_report_file_ticket(p_ticket);
end
$$;

-- ── Grants ───────────────────────────────────────────────────────────────────
--
-- Supabase and PostgreSQL grant every new table and function to the API roles and to PUBLIC, so what
-- this migration made is revoked here and then granted explicitly. The other grants stay as they are.

do $$
declare
  v_roles text := 'public, anon, authenticated, service_role, threatlint_gateway';
  v_name text;
begin
  for v_name in
    select p.oid::regprocedure::text from pg_proc p
    where (p.pronamespace = 'threatlint_private'::regnamespace
        and p.proname in ('op_report_state', 'require_own_origin', 'op_publish_web_report', 'file_names',
          'file_upload_state', 'published_file_names', 'require_file_remover', 'op_report_file_ticket',
          'op_use_report_file_ticket', 'op_stale_objects'))
      or (p.pronamespace = 'public'::regnamespace
        and p.proname ~ '^threatlint_(report_state|gw_(publish_report|delete_report|my_versions|list_reports|list_findings|facets|get_report|report_state|report_file_ticket)|svc_report_files)$')
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  execute format('revoke all on table threatlint_private.report_file_tickets from %s', v_roles);
end
$$;

grant execute on function public.threatlint_report_state(text, text) to authenticated;

grant execute on function public.threatlint_gw_publish_report(bigint, text, jsonb, jsonb),
  public.threatlint_gw_delete_report(bigint, text, text),
  public.threatlint_gw_my_versions(bigint, text),
  public.threatlint_gw_list_reports(bigint, text, jsonb),
  public.threatlint_gw_list_findings(bigint, text, jsonb),
  public.threatlint_gw_facets(bigint, text),
  public.threatlint_gw_get_report(bigint, text, text),
  public.threatlint_gw_report_state(bigint, text, text),
  public.threatlint_gw_report_file_ticket(bigint, text, text, text, text, text, jsonb)
  to threatlint_gateway;

-- Never to the gateway: whoever uses a ticket up speaks as the service.
grant execute on function public.threatlint_svc_report_files(text) to service_role;

insert into threatlint_private.schema_version (version) values ('0015')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 to 0014 assert of their own functions and
-- tables also holds with those of this migration: who may execute what, no grant on a private table,
-- security definer with a fixed search_path, the triggers, and no foreign key that cascades.

do $$
declare
  v_role text;
  v_bad text;
  v_no_delete oid := 'threatlint_private.no_delete()'::regprocedure;
  v_tables regclass[] := array['threatlint_private.report_file_tickets']::regclass[];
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
    select string_agg(t::text, ', ' order by t::text) into v_bad from unnest(v_tables) t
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

  -- (pg_trigger.tgtype: 1 row, 2 before, 8 delete, 32 truncate; tgenabled 'A': always.)
  select string_agg(t::text, ', ' order by t::text)
    into v_bad
    from unnest(v_tables) t
    where not (select c.relrowsecurity from pg_class c where c.oid = t)
      or exists (
        select 1 from unnest(array[1 | 2 | 8, 2 | 32]) as wanted(bits)
        where not exists (
          select 1 from pg_trigger g
          where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
            and g.tgtype::integer & wanted.bits = wanted.bits
        )
      );
  if v_bad is not null then
    raise exception 'Verification failed: these tables lack row level security or a trigger refusing DELETE and TRUNCATE that fires always: %', v_bad;
  end if;

  select string_agg(format('%s on %s', c.conname, c.conrelid::regclass), ', ' order by c.conname)
    into v_bad
    from pg_constraint c
    where c.contype = 'f' and c.conrelid = any (v_tables)
      and (c.confdeltype not in ('a', 'r') or c.confupdtype not in ('a', 'r'));
  if v_bad is not null then
    raise exception 'Verification failed: these foreign keys change rows: %', v_bad;
  end if;

  if exists (
    select 1 from pg_publication_tables t
    where t.pubname = 'supabase_realtime' and t.schemaname = 'threatlint_private'
  ) then
    raise exception 'Verification failed: a table of threatlint_private is in the supabase_realtime publication';
  end if;
end
$$;
