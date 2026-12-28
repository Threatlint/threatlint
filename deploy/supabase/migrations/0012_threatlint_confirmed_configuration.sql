-- Who may change what an organization has configured, in a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md, section 18).
--
-- Apply it as the project's postgres role, after 0011 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again, and 0002 and 0006 to 0011 can still be applied again after it. It waits up to
-- 5 seconds for the requests that have begun, and changes nothing of an organization. The first time, it
-- forgets which one each person opened last (below).
--
-- Members' desktop apps send source code and findings where the organization's connections say. Until now
-- every administrator could change those, and the web gateway names any person it likes, or makes an
-- account of its own an administrator, whose role 0011 does not confirm. Now a change of connections,
-- their default, the organization's model and settings needs an administrator whose role is confirmed
-- (0011) and who is signed in to the desktop app. This includes removing a connection and choosing no
-- model: without the default, an app takes another connection of the same provider, and without the
-- organization's model each person's own. Ending the model on the web (op_end_web_model) stays open to
-- every administrator, in both apps: it sends nothing anywhere else.
--
-- Each of these operations records its change with log_configuration_event, in the same transaction, so the
-- rule is there, once. It is not in require_configurator: 0009 has that function, and applied again it
-- would take the rule away. 0005, which has this one, refuses to run since 0009.
--
-- Where work goes also depends on which organization is open. A desktop app without a record of its own
-- on that computer opens people.last_org_id, and the gateway could set that to an organization of somebody
-- else, with the same name and its own model. Now only the person's own desktop app sets it.
--
-- It creates threatlint_private.require_confirmed_configurator, and keep_last_organization with its trigger
-- on people, and replaces log_configuration_event (0005).

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_ready boolean := false;
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    select exists (select 1 from threatlint_private.schema_version v where v.version = '0011')
      into v_ready;
  end if;
  if not v_ready then
    raise exception 'Apply 0011_threatlint_web_model.sql first. Nothing was changed';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
  -- What a request did before this migration ends before it does, however long somebody leaves its
  -- transaction open: afterwards the rules hold, and the owner sees every change made without them. Each
  -- operation on an organization reads memberships before it writes, so one that waits here goes on with
  -- the new rules. A sign-in may write people before it reads memberships, so this never waits for people
  -- while it holds memberships. While the project is busy this fails and nothing was changed.
  perform set_config('lock_timeout', '5s', true);
  lock table threatlint_private.memberships in access exclusive mode;
  lock table threatlint_private.people in exclusive mode nowait;
end
$$;

-- ── The rule ─────────────────────────────────────────────────────────────────

-- Refuses whoever may not change the configuration of p_org: anybody but a confirmed administrator who is
-- signed in to the desktop app. In a session of the web gateway (request_role) p_actor is only a name.
-- (has_confirmed_role alone is true of a viewer too.) The second text is require_confirmed_role's: the
-- desktop app says it in its own words.
create or replace function threatlint_private.require_confirmed_configurator(p_actor bigint, p_org text)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if threatlint_private.request_role() <> 'authenticated' then
    perform threatlint_private.deny('forbidden',
      'the connections, model and settings of an organization are changed only in the Threatlint desktop app');
  end if;
  perform threatlint_private.require_administrator(p_actor, p_org);
  perform threatlint_private.require_confirmed_role(p_actor, p_org);
end
$$;

-- Writes one event about the configuration of p_org, as log_event does for its members, and refuses the
-- change it is about, which is undone with it, unless p_actor may make it. A new kind is a change until it
-- is listed here. Not changes: the use of a connection, and the end of the model on the web. A secret ends
-- with a save or a removal, which have an event of their own, or because the organization was deleted,
-- which the web app can do too. (0005's, with that check.)
create or replace function threatlint_private.log_configuration_event(
  p_actor bigint,
  p_org text,
  p_kind text,
  p_integration uuid default null,
  p_reason text default null,
  p_count integer default null
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if p_kind not in (
    'credential_used', 'web_model_used', 'web_model_ended', 'integration_secret_ended'
  ) then
    perform threatlint_private.require_confirmed_configurator(p_actor, p_org);
  end if;
  insert into threatlint_private.events (actor, org_id, kind, integration_id, reason, count)
  values (p_actor, p_org, p_kind, p_integration, p_reason, p_count);
end
$$;

-- ── The organization opened last ─────────────────────────────────────────────

-- people.last_org_id is set in the desktop app only: in a session of the web gateway the person is only a
-- name, and the web app keeps in its own session which organization is open. The rule is on the column and
-- not in op_open_organization (0004), because a call that waits while this migration is applied goes on
-- with the function as it was. Anybody may clear it.
create or replace function threatlint_private.keep_last_organization()
returns trigger
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if new.last_org_id is not null and threatlint_private.request_role() <> 'authenticated' then
    new.last_org_id := old.last_org_id;
  end if;
  return new;
end
$$;

-- (Replaced and not dropped first: a drop would wait for whoever reads people.)
create or replace trigger people_keep_last_organization
  before update of last_org_id on threatlint_private.people
  for each row execute function threatlint_private.keep_last_organization();
alter table threatlint_private.people enable always trigger people_keep_last_organization;

-- No row says which app set the values there are, so the first time all go: a desktop app without a record
-- then asks which organization to open.
update threatlint_private.people p set last_org_id = null
  where p.last_org_id is not null
    and not exists (select 1 from threatlint_private.schema_version v where v.version = '0012');

-- ── Grants ───────────────────────────────────────────────────────────────────
--
-- Supabase and PostgreSQL grant every new function to the API roles and to PUBLIC, so that is revoked.
-- The gateway keeps EXECUTE on its functions that change the configuration, which now refuse: 0006 to 0011
-- fail when they are applied again and one of its functions is not granted to it.

revoke all on function threatlint_private.require_confirmed_configurator(bigint, text),
  threatlint_private.log_configuration_event(bigint, text, text, uuid, text, integer),
  threatlint_private.keep_last_organization()
  from public, anon, authenticated, service_role, threatlint_gateway;

insert into threatlint_private.schema_version (version) values ('0012')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 to 0011 assert of their own functions also holds
-- with those of this migration: who may execute what, security definer with a fixed search_path, and a
-- trigger that fires always.

do $$
declare
  v_role text;
  v_bad text;
  v_functions regprocedure[] := array[
    'threatlint_private.require_confirmed_configurator(bigint, text)',
    'threatlint_private.log_configuration_event(bigint, text, text, uuid, text, integer)',
    'threatlint_private.keep_last_organization()'
  ]::regprocedure[];
begin
  foreach v_role in array array['anon', 'authenticated', 'service_role', 'threatlint_gateway'] loop
    select string_agg(f::text, ', ' order by f::text) into v_bad from unnest(v_functions) f
      where has_function_privilege(v_role, f, 'EXECUTE');
    if v_bad is not null then
      raise exception 'Verification failed: % may execute %', v_role, v_bad;
    end if;
  end loop;

  select string_agg(p.oid::regprocedure::text, ', ' order by p.oid::regprocedure::text)
    into v_bad
    from pg_proc p
    where p.oid = any (v_functions)
      and not (p.prosecdef
        and 'search_path=pg_catalog, pg_temp' = any (coalesce(p.proconfig, array[]::text[]))
        and p.proowner = (select r.oid from pg_roles r where r.rolname = current_user));
  if v_bad is not null then
    raise exception 'Verification failed: these functions are not security definer with search_path pg_catalog, pg_temp owned by %: %', current_user, v_bad;
  end if;

  -- (pg_trigger.tgtype: 1 row, 2 before, 16 update; tgenabled 'A': always.)
  if not exists (
    select 1 from pg_trigger g
    where g.tgrelid = 'threatlint_private.people'::regclass
      and g.tgfoid = 'threatlint_private.keep_last_organization()'::regprocedure
      and g.tgenabled = 'A' and g.tgtype::integer = 1 | 2 | 16
  ) then
    raise exception 'Verification failed: the trigger that keeps people.last_org_id is missing';
  end if;
end
$$;
