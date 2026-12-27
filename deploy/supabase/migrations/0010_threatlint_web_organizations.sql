-- The entrances of the web app to the organizations of a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md, section 16): what a person's access is right now, the
-- connection with a GitHub organization, and tickets with which the web gateway asks the GitHub access
-- service for a person.
--
-- Apply it as the project's postgres role, after 0009 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again: the table is created only when missing, functions are replaced, triggers
-- are dropped and created again, and the grants are applied again. 0002 and 0006 to 0009 can still be
-- applied again after it.
--
-- It follows the rules of 0004 to 0009: a person is their GitHub number; every rule is written once as
-- threatlint_private.op_*(p_actor bigint, ...), with one public.threatlint_gw_* for the web gateway
-- (EXECUTE for threatlint_gateway) and one public.threatlint_svc_* for the service (EXECUTE for
-- service_role); no API role reads a table; nothing is deleted; a refusal is raised as
-- '<code>: <text>' with 0004's codes.
--
-- The web gateway has no Supabase session of a person, so the service cannot learn from a token who
-- asks. The database knows the gateway by its Postgres role, and gives it a ticket: 32 random bytes,
-- good once, for 60 seconds, for one person, one action and, to connect, one organization. Only its
-- SHA-256 is kept.
--
-- What it creates, all in threatlint_private: web_tickets. It also lets threatlint_gateway execute
-- 0002's threatlint_gateway_* functions, so that a gateway needs no secret key for its invitations.

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_ready boolean := false;
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    select exists (select 1 from threatlint_private.schema_version v where v.version = '0009')
      into v_ready;
  end if;
  if not v_ready then
    raise exception 'Apply 0009_threatlint_organization_model.sql first. Nothing was changed';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
end
$$;

-- ── The tickets ──────────────────────────────────────────────────────────────

-- The last ticket of each person for each action: a new one takes the place of the one before, so there
-- are at most three rows for a GitHub number. No foreign key to people: a person's first check comes
-- before their first sync. So the numbers are the gateway's word, and no budget of new people counts them.
create table if not exists threatlint_private.web_tickets (
  github_id bigint not null check (github_id > 0),
  action text not null check (action in ('status', 'check', 'connect')),
  org_id text references threatlint_private.organizations (id),
  ticket_hash bytea not null unique check (octet_length(ticket_hash) = 32),
  issued_at timestamptz not null default now(),
  used_at timestamptz,
  primary key (github_id, action),
  constraint web_tickets_organization_check check ((action = 'connect') = (org_id is not null))
);

create index if not exists web_tickets_org on threatlint_private.web_tickets (org_id)
  where org_id is not null;

-- ── No deletes ───────────────────────────────────────────────────────────────

-- As in 0004: row level security on (no policy: only the functions below read this table), and
-- triggers that refuse DELETE and TRUNCATE. Each fires always.
alter table threatlint_private.web_tickets enable row level security;
drop trigger if exists web_tickets_no_delete on threatlint_private.web_tickets;
create trigger web_tickets_no_delete before delete on threatlint_private.web_tickets
  for each row execute function threatlint_private.no_delete();
alter table threatlint_private.web_tickets enable always trigger web_tickets_no_delete;
drop trigger if exists web_tickets_no_truncate on threatlint_private.web_tickets;
create trigger web_tickets_no_truncate before truncate on threatlint_private.web_tickets
  for each statement execute function threatlint_private.no_delete();
alter table threatlint_private.web_tickets enable always trigger web_tickets_no_truncate;

-- ── Operations ───────────────────────────────────────────────────────────────

-- What p_actor may do in p_org right now, never null: {access: 'member', role, suspended, slug, name};
-- {access: 'not_accepted' or 'paused', slug, name}; or {access: 'lost'}, which is also the answer for
-- an organization that does not exist. paused and lost are told apart as in sync_answer (0008): a
-- membership that GitHub does not confirm now is paused, and one GitHub's last answer said no to is
-- over, and only its row has still to be ended.
create or replace function threatlint_private.op_access(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce((
    select case
      when m.accepted_at is null then
        jsonb_build_object('access', 'not_accepted', 'slug', o.slug, 'name', o.name)
      when threatlint_private.is_confirmed(m.org_id, m.github_id, m.via) then
        jsonb_build_object(
          'access', 'member',
          'role', m.role,
          'suspended', o.suspended_at is not null,
          'slug', o.slug,
          'name', o.name
        )
      when not exists (
        select 1
        from threatlint_private.github_links l
          join threatlint_private.github_checks c on c.link_id = l.id and c.github_id = m.github_id
        where l.org_id = m.org_id and l.ended_at is null and not c.is_member
      ) then
        jsonb_build_object('access', 'paused', 'slug', o.slug, 'name', o.name)
    end
    from threatlint_private.memberships m
      join threatlint_private.organizations o on o.id = m.org_id
    where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
      and o.deleted_at is null
  ), jsonb_build_object('access', 'lost'))
$$;

-- A ticket with which the web gateway asks the GitHub access service for p_actor: {ticket}, 64
-- hexadecimal characters. Asking for one to connect p_org is the try that op_github_caller (0008)
-- checks and counts.
create or replace function threatlint_private.op_github_ticket(
  p_actor bigint,
  p_action text,
  p_org text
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
begin
  if p_action is null or p_action not in ('status', 'check', 'connect')
      or (p_action = 'connect') <> (p_org is not null) then
    perform threatlint_private.refuse(
      'invalid', 'a ticket is for status, for check, or for connect with an organization'
    );
  end if;
  perform threatlint_private.op_github_caller(p_actor, p_org);
  insert into threatlint_private.web_tickets as t (github_id, action, org_id, ticket_hash)
    values (p_actor, p_action, p_org, sha256(v_ticket))
  on conflict (github_id, action) do update set
    org_id = excluded.org_id,
    ticket_hash = excluded.ticket_hash,
    issued_at = now(),
    used_at = null;
  return jsonb_build_object('ticket', encode(v_ticket, 'hex'));
end
$$;

-- Uses a ticket up: {githubId, action, organization}, organization being null unless it is to
-- connect. One refusal for a wrong, old, used or replaced one. Of two at once, one gets the row and
-- the other finds it used.
create or replace function threatlint_private.op_use_github_ticket(p_ticket text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_used threatlint_private.web_tickets;
begin
  if p_ticket ~ '^[0-9a-f]{64}$' then
    update threatlint_private.web_tickets t set used_at = now()
      where t.ticket_hash = sha256(decode(p_ticket, 'hex')) and t.used_at is null
        and t.issued_at > now() - interval '60 seconds'
      returning * into v_used;
  end if;
  if v_used.github_id is null then
    perform threatlint_private.deny('forbidden', 'this ticket is not valid; ask for a new one');
  end if;
  return jsonb_build_object(
    'githubId', v_used.github_id, 'action', v_used.action, 'organization', v_used.org_id
  );
end
$$;

-- ── Gateway wrappers ─────────────────────────────────────────────────────────

create or replace function public.threatlint_gw_access(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_access(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_github_link(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_github_link(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_set_github_role(
  p_actor bigint,
  p_org text,
  p_role text
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_set_github_role(threatlint_private.gw_actor(p_actor), p_org, p_role)
$$;

create or replace function public.threatlint_gw_unlink_github(p_actor bigint, p_org text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_unlink_github(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_github_ticket(
  p_actor bigint,
  p_action text,
  p_org text default null
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_github_ticket(threatlint_private.gw_actor(p_actor), p_action, p_org)
$$;

-- ── Service wrapper ──────────────────────────────────────────────────────────

-- For the Edge Function threatlint-github-web, which calls with the project's secret key.
create or replace function public.threatlint_svc_github_ticket(p_ticket text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
begin
  perform threatlint_private.svc_session();
  return threatlint_private.op_use_github_ticket(p_ticket);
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
        and p.proname in ('op_access', 'op_github_ticket', 'op_use_github_ticket'))
      or (p.pronamespace = 'public'::regnamespace
        and p.proname ~ '^threatlint_(gw_(access|github_link|set_github_role|unlink_github|github_ticket)|svc_github_ticket)$')
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  execute format('revoke all on table threatlint_private.web_tickets from %s', v_roles);

  -- 0002's functions for invitations by email, which so far only the secret key may call. Applying
  -- 0002 again leaves this grant as it is.
  for v_name in
    select p.oid::regprocedure::text from pg_proc p
    where p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_gateway\_%'
  loop
    execute format('grant execute on function %s to threatlint_gateway', v_name);
  end loop;
end
$$;

grant execute on function public.threatlint_gw_access(bigint, text),
  public.threatlint_gw_github_link(bigint, text),
  public.threatlint_gw_set_github_role(bigint, text, text),
  public.threatlint_gw_unlink_github(bigint, text),
  public.threatlint_gw_github_ticket(bigint, text, text)
  to threatlint_gateway;

-- Never to the gateway: whoever uses a ticket up speaks as the service.
grant execute on function public.threatlint_svc_github_ticket(text) to service_role;

insert into threatlint_private.schema_version (version) values ('0010')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 to 0009 assert of their own functions and
-- tables also holds with those of this migration: who may execute what, no grant on a private table,
-- security definer with a fixed search_path, the triggers, and no foreign key that cascades.

do $$
declare
  v_role text;
  v_bad text;
  v_no_delete oid := 'threatlint_private.no_delete()'::regprocedure;
  v_tables regclass[] := array['threatlint_private.web_tickets']::regclass[];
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

  -- 0002's functions: the gateway's and the secret key's, and nobody else's.
  select string_agg(p.oid::regprocedure::text, ', ' order by p.oid::regprocedure::text)
    into v_bad
    from pg_proc p
    where p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_gateway\_%'
      and not (has_function_privilege('threatlint_gateway', p.oid, 'EXECUTE')
        and has_function_privilege('service_role', p.oid, 'EXECUTE')
        and not has_function_privilege('anon', p.oid, 'EXECUTE')
        and not has_function_privilege('authenticated', p.oid, 'EXECUTE'));
  if v_bad is not null then
    raise exception 'Verification failed: these functions of 0002 must be the gateway''s and service_role''s alone: %', v_bad;
  end if;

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
