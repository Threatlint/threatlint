-- The organization's model in the web app, and who may open an organization's saved secrets, in a
-- Supabase project (the contract: deploy/supabase/organizations-contract.md, section 17).
--
-- Apply it as the project's postgres role, after 0010 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again: tables and indexes are created only when missing, functions are replaced,
-- triggers are dropped and created again, the grants are applied again, and who starts as confirmed is
-- worked out only the first time. 0002 and 0006 to 0010 can still be applied again after it.
--
-- 1. An administrator may allow the web server to use the model that the organization chose (0009). The
-- permission names the choice, not the connection, so whoever changes the choice ends it. Only the
-- desktop app can give it; the web app can only take it away. For each run the gateway gets a ticket,
-- good once, for 60 seconds, for one person and one choice, and the Edge Function
-- threatlint-credentials-web opens that one connection with it.
--
-- 2. A role of administrator or analyst opens saved secrets only when it is confirmed: a confirmed
-- administrator gave it who was there themselves, and knew to which GitHub account. The web gateway
-- names the person it acts for, and says which username and name an account has; nothing proves either to
-- the database. So any other role allows everything it did before but three things: to open a saved
-- secret, to allow the model on the web, and to confirm somebody. A confirmed administrator who does not
-- depend on GitHub confirms the person in the desktop app, by the number of their account. Triggers
-- record it, so no way to give a role is missed: what they do not know to be confirmed is not.
--
-- "In the desktop app" means a request with a Supabase sign-in of the person (request_role). So the web
-- app's server must never get one: the project's Site URL and Redirect URLs may not name an address of it
-- (README, "The Site URL"). Nothing in this file can tell.
--
-- It follows the rules of 0004 to 0010: a person is their GitHub number; every rule is written once as
-- threatlint_private.op_*(p_actor bigint, ...), with a wrapper public.threatlint_* for the desktop
-- (EXECUTE for authenticated), public.threatlint_gw_* for the web gateway (EXECUTE for
-- threatlint_gateway) and public.threatlint_svc_* for the service (EXECUTE for service_role); no API
-- role reads a table; nothing is deleted; a refusal is raised as '<code>: <text>' with 0004's codes.
--
-- What it creates, all in threatlint_private: web_model_permissions, web_model_tickets, confirmed_roles.
-- It adds four kinds of events and triggers to memberships, invitations and github_links, and replaces
-- one function of 0005, op_use_integration (0005 refuses to run since 0009).

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_ready boolean := false;
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    select exists (select 1 from threatlint_private.schema_version v where v.version = '0010')
      into v_ready;
  end if;
  if not v_ready then
    raise exception 'Apply 0010_threatlint_web_organizations.sql first. Nothing was changed';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
  -- No role is given between the look at those there are and the triggers that go on with it. Taken in
  -- the order in which requests take them (member_role reads memberships, then organizations), or the two
  -- would wait for each other. The wait is short: while the project is busy this fails and nothing was
  -- changed.
  perform set_config('lock_timeout', '5s', true);
  lock table threatlint_private.memberships, threatlint_private.organizations,
    threatlint_private.github_links, threatlint_private.invitations, threatlint_private.events
    in access exclusive mode;
end
$$;

-- ── Tables ───────────────────────────────────────────────────────────────────

-- (The list of 0009, which has the four kinds of this migration too.)
alter table threatlint_private.events drop constraint if exists events_kind_check;
alter table threatlint_private.events add constraint events_kind_check check (kind in (
  'person_synced', 'membership_bound', 'invitation_used', 'invitation_skipped',
  'invitation_deferred', 'organization_created', 'membership_accepted', 'membership_declined',
  'organization_opened', 'member_left', 'organization_deleted', 'member_added',
  'invitation_created', 'invitation_superseded', 'invitation_revoked', 'membership_revoked',
  'role_set', 'member_removed', 'invitation_dropped', 'membership_dropped', 'report_published',
  'report_deleted',
  'integration_saved', 'integration_default_set', 'integration_default_cleared',
  'integration_removed', 'integration_secret_set', 'integration_secret_ended', 'credential_used',
  'setting_set',
  'github_linked', 'github_unlinked', 'github_link_suspended', 'github_link_resumed',
  'github_role_set', 'member_joined', 'member_left_github',
  'organization_model_set', 'organization_model_cleared',
  'web_model_allowed', 'web_model_ended', 'web_model_used', 'member_confirmed'
));

-- Whether the web server may use a choice of organization_models. The newest row of a choice counts (the
-- largest id, given under the lock of the organization's row); without one it may not. Another choice
-- has no row yet, also when it names the same connection again.
create table if not exists threatlint_private.web_model_permissions (
  id bigint generated always as identity primary key,
  model_id bigint not null references threatlint_private.organization_models (id),
  allowed boolean not null,
  set_by bigint not null check (set_by > 0),
  set_at timestamptz not null default now()
);
create index if not exists web_model_permissions_newest_idx
  on threatlint_private.web_model_permissions (model_id, id desc);

-- The last ticket of each person for each choice: a new one takes the place of the one before.
create table if not exists threatlint_private.web_model_tickets (
  github_id bigint not null check (github_id > 0),
  model_id bigint not null references threatlint_private.organization_models (id),
  ticket_hash bytea not null unique check (octet_length(ticket_hash) = 32),
  issued_at timestamptz not null default now(),
  used_at timestamptz,
  primary key (github_id, model_id)
);
create index if not exists web_model_tickets_model_idx
  on threatlint_private.web_model_tickets (model_id);

-- Up to which role a grant is confirmed: that of a membership, of an open invitation, or the one that a
-- link to a GitHub organization gives. The newest row counts; without one nothing is confirmed, and a
-- viewer needs none. A grant is confirmed when its own role is no higher. confirmed_by is the GitHub number of the administrator
-- whose word it is; null when it needed nobody's (who made the organization, whom GitHub confirmed, a
-- role that became lower, those from before this migration) or the project's owner wrote the row.
create table if not exists threatlint_private.confirmed_roles (
  id bigint generated always as identity primary key,
  membership_id uuid references threatlint_private.memberships (id),
  invitation_id uuid references threatlint_private.invitations (id),
  link_id uuid references threatlint_private.github_links (id),
  role text not null check (role in ('administrator', 'analyst', 'viewer')),
  confirmed_by bigint check (confirmed_by > 0),
  confirmed_at timestamptz not null default now(),
  constraint confirmed_roles_grant_check check (num_nonnulls(membership_id, invitation_id, link_id) = 1)
);
create index if not exists confirmed_roles_membership_idx
  on threatlint_private.confirmed_roles (membership_id, id desc) where membership_id is not null;
create index if not exists confirmed_roles_invitation_idx
  on threatlint_private.confirmed_roles (invitation_id, id desc) where invitation_id is not null;
create index if not exists confirmed_roles_link_idx
  on threatlint_private.confirmed_roles (link_id, id desc) where link_id is not null;

-- ── No deletes ───────────────────────────────────────────────────────────────

-- As in 0004: row level security on (no policy: only the functions below read these tables), and triggers
-- that refuse DELETE and TRUNCATE, and UPDATE where no row ever changes. Each fires always.
do $$
declare
  v_guard record;
begin
  for v_guard in
    select t.name as tbl, t.name || g.suffix as trg, g.fires
    from (values ('web_model_permissions', true), ('web_model_tickets', false), ('confirmed_roles', true))
        as t(name, append_only)
      cross join (values
        ('_no_delete', 'before delete on %s for each row', false),
        ('_no_truncate', 'before truncate on %s for each statement', false),
        ('_append_only', 'before update on %s for each row', true)
      ) as g(suffix, fires, only_append)
    where t.append_only or not g.only_append
  loop
    execute format('alter table threatlint_private.%I enable row level security', v_guard.tbl);
    execute format('drop trigger if exists %I on threatlint_private.%I', v_guard.trg, v_guard.tbl);
    execute format('create trigger %I %s execute function threatlint_private.no_delete()',
      v_guard.trg, format(v_guard.fires, format('threatlint_private.%I', v_guard.tbl)));
    execute format('alter table threatlint_private.%I enable always trigger %I',
      v_guard.tbl, v_guard.trg);
  end loop;
end
$$;

-- ── Helpers: confirmed roles ─────────────────────────────────────────────────

-- How much a role allows: 2 administrator, 1 analyst, 0 viewer or none.
create or replace function threatlint_private.role_rank(p_role text)
returns integer
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case p_role when 'administrator' then 2 when 'analyst' then 1 else 0 end
$$;

-- The role a request runs as: PostgREST sets it for each request, and a security definer function does
-- not change that setting (svc_session). It can only be set to a role that the login is a member of, so
-- it is never 'authenticated' or 'service_role' in a session of the web gateway. 'authenticated' is whoever
-- has a Supabase sign-in: the desktop app, as long as the project sends none to the web app (above).
create or replace function threatlint_private.request_role()
returns text
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce(nullif(current_setting('role', true), 'none'), session_user::text)
$$;

-- Up to which role a grant is confirmed (confirmed_roles), named by one of the three; null: not at all.
create or replace function threatlint_private.confirmed_role(
  p_membership uuid default null,
  p_invitation uuid default null,
  p_link uuid default null
)
returns text
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select g.role
  from (
    select c.id, c.role from threatlint_private.confirmed_roles c where c.membership_id = p_membership
    union all
    select c.id, c.role from threatlint_private.confirmed_roles c where c.invitation_id = p_invitation
    union all
    select c.id, c.role from threatlint_private.confirmed_roles c where c.link_id = p_link
  ) g
  order by g.id desc
  limit 1
$$;

-- Whether p_github_id is a current accepted member of p_org whose role is confirmed.
create or replace function threatlint_private.has_confirmed_role(p_org text, p_github_id bigint)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select exists (
    select 1 from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id and m.ended_at is null
      and m.accepted_at is not null
      and threatlint_private.role_rank(m.role)
        <= threatlint_private.role_rank(threatlint_private.confirmed_role(m.id))
  )
$$;

-- Refuses a member whose role is not confirmed.
create or replace function threatlint_private.require_confirmed_role(p_actor bigint, p_org text)
returns void
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if not threatlint_private.has_confirmed_role(p_org, p_actor) then
    perform threatlint_private.deny('forbidden',
      'your access has to be confirmed first: ask an administrator of this organization to confirm you in the Threatlint desktop app');
  end if;
end
$$;

-- Whose word confirms a grant that is made in p_org now: the person who asks, when they are signed in to
-- the desktop app and a confirmed administrator there; else null. The gateway only names a person, and
-- so do the claims of a session that is not PostgREST's: neither is looked at.
create or replace function threatlint_private.confirming_person(p_org text)
returns bigint
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_person bigint;
begin
  if threatlint_private.request_role() = 'authenticated' then
    v_person := threatlint_private.caller_github_id();
    if threatlint_private.is_administrator(p_org, v_person)
        and threatlint_private.has_confirmed_role(p_org, v_person) then
      return v_person;
    end if;
  end if;
  return null;
end
$$;

-- Records that a new membership, invitation or link is confirmed, with its whole role, or nothing:
--   creator               who makes an organization, in that transaction
--   github_organization   GitHub says whose the account is, and the link is confirmed for this role. Never
--                         when somebody set a role for this person before (join_github_member): that was
--                         about them, and they are confirmed anew, as whoever is removed and added again
--   github_login          the invitation is confirmed, and the invited person signs in to the desktop app:
--                         through the gateway only its word says whose the username is
--   any other, and an invitation   a confirmed administrator makes it in the desktop app, for the account
--                         or the username that they looked up or typed there
--   a link                a confirmed administrator connected it in the desktop app. Through the web app
--                         the server chooses the role, and has the sign-in of whoever just signed in. The
--                         service connects for both apps, but for the web only with a ticket of the last
--                         minute: 5 minutes are longer than it can take, and a newer ticket hides none
create or replace function threatlint_private.confirm_new_role()
returns trigger
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_by bigint;
  v_confirmed boolean := false;
begin
  if tg_table_name = 'github_links' then
    insert into threatlint_private.confirmed_roles (link_id, role, confirmed_by)
    select new.id, new.default_role, new.linked_by
    where threatlint_private.request_role() = 'service_role'
      and threatlint_private.is_administrator(new.org_id, new.linked_by)
      and threatlint_private.has_confirmed_role(new.org_id, new.linked_by)
      and not exists (
        select 1 from threatlint_private.web_tickets t
        where t.github_id = new.linked_by and t.action = 'connect'
          and t.issued_at > now() - interval '5 minutes'
      );
    return null;
  end if;

  if tg_table_name = 'invitations' then
    v_by := threatlint_private.confirming_person(new.org_id);
    insert into threatlint_private.confirmed_roles (invitation_id, role, confirmed_by)
    select new.id, new.role, v_by where v_by is not null;
    return null;
  end if;

  if new.via = 'creator' then
    v_confirmed := exists (
      select 1 from threatlint_private.organizations o
      where o.id = new.org_id and o.created_by = new.github_id and o.created_at = now()
    );
  elsif new.via = 'github_organization' then
    v_confirmed := threatlint_private.request_role() = 'service_role'
      and exists (
        select 1 from threatlint_private.github_links l
        where l.org_id = new.org_id and l.ended_at is null
          and threatlint_private.role_rank(new.role)
            <= threatlint_private.role_rank(threatlint_private.confirmed_role(p_link => l.id))
      )
      and not exists (
        select 1 from threatlint_private.memberships b
          join threatlint_private.events e on e.membership_id = b.id and e.kind = 'role_set'
        where b.org_id = new.org_id and b.github_id = new.github_id
          and b.via = 'github_organization'
      );
  elsif new.via = 'github_login' then
    v_confirmed := threatlint_private.request_role() = 'authenticated'
      and threatlint_private.role_rank(new.role) <= threatlint_private.role_rank(
        threatlint_private.confirmed_role(p_invitation => new.invitation_id)
      );
  else
    v_by := threatlint_private.confirming_person(new.org_id);
    v_confirmed := v_by is not null;
  end if;
  insert into threatlint_private.confirmed_roles (membership_id, role, confirmed_by)
  select new.id, new.role, v_by where v_confirmed;
  return null;
end
$$;

-- Goes on with it when the role of a membership, invitation or link changes. A lower role needs nobody,
-- and what was confirmed above it is no longer. A higher one is not confirmed by whoever gives it: the
-- name and username beside the old role may be the gateway's word, so op_confirm_member comes after it,
-- by the number of the account. Only for a link, whose GitHub organization the service names, the word of
-- a confirmed administrator in the desktop app is enough, when the link itself was confirmed.
create or replace function threatlint_private.confirm_changed_role()
returns trigger
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_grant threatlint_private.confirmed_roles;
  v_before text;
  v_confirmed text;
begin
  if tg_table_name = 'github_links' then
    v_grant.link_id := new.id;
    v_grant.role := new.default_role;
    v_before := old.default_role;
  else
    v_grant.role := new.role;
    v_before := old.role;
    if tg_table_name = 'invitations' then
      v_grant.invitation_id := new.id;
    else
      v_grant.membership_id := new.id;
    end if;
  end if;
  v_confirmed := threatlint_private.confirmed_role(
    v_grant.membership_id, v_grant.invitation_id, v_grant.link_id
  );
  if v_confirmed is null then
    return null;
  end if;
  if threatlint_private.role_rank(v_grant.role) > threatlint_private.role_rank(v_before) then
    if v_grant.link_id is not null then
      v_grant.confirmed_by := threatlint_private.confirming_person(new.org_id);
    end if;
    if v_grant.confirmed_by is null then
      return null;
    end if;
  elsif threatlint_private.role_rank(v_grant.role) >= threatlint_private.role_rank(v_confirmed) then
    return null;
  end if;
  insert into threatlint_private.confirmed_roles (
    membership_id, invitation_id, link_id, role, confirmed_by
  ) values (
    v_grant.membership_id, v_grant.invitation_id, v_grant.link_id, v_grant.role, v_grant.confirmed_by
  );
  return null;
end
$$;

do $$
declare
  v_on record;
begin
  for v_on in
    select * from (values
      ('memberships', 'role'), ('invitations', 'role'), ('github_links', 'default_role')
    ) as t(tbl, col)
  loop
    execute format('drop trigger if exists %I on threatlint_private.%I',
      v_on.tbl || '_confirm_new_role', v_on.tbl);
    execute format(
      'create trigger %I after insert on threatlint_private.%I for each row execute function threatlint_private.confirm_new_role()',
      v_on.tbl || '_confirm_new_role', v_on.tbl);
    execute format('alter table threatlint_private.%I enable always trigger %I',
      v_on.tbl, v_on.tbl || '_confirm_new_role');
    execute format('drop trigger if exists %I on threatlint_private.%I',
      v_on.tbl || '_confirm_changed_role', v_on.tbl);
    execute format(
      'create trigger %I after update of %I on threatlint_private.%I for each row execute function threatlint_private.confirm_changed_role()',
      v_on.tbl || '_confirm_changed_role', v_on.col, v_on.tbl);
    execute format('alter table threatlint_private.%I enable always trigger %I',
      v_on.tbl, v_on.tbl || '_confirm_changed_role');
  end loop;
end
$$;

-- ── Who is confirmed from the start ──────────────────────────────────────────

-- The first time only. Nothing says through which app a role was given, and since 0010 it may have been
-- the web app. So only what is from before 0010 is confirmed, up to the lowest role that the person, or
-- the link, had since then:
--   links, open invitations and memberships from before 0010, and who made their organization
--   who joined through GitHub since then   when the link is from before 0010, up to its confirmed role
do $$
declare
  v_roles constant text[] := array['viewer', 'analyst', 'administrator'];
  v_since timestamptz;
begin
  if exists (select 1 from threatlint_private.schema_version v where v.version = '0011') then
    return;
  end if;
  select v.applied_at into strict v_since
    from threatlint_private.schema_version v where v.version = '0010';

  -- (An event's role is the new one, and its reason the one before.)
  create temporary table lowest_role on commit drop as
    select e.org_id, e.subject_github_id as github_id,
      min(least(threatlint_private.role_rank(e.role), threatlint_private.role_rank(e.reason))) as rank
    from threatlint_private.events e
    where e.kind in ('role_set', 'github_role_set') and e.at >= v_since
    group by e.org_id, e.subject_github_id;

  insert into threatlint_private.confirmed_roles (invitation_id, role)
  select i.id, i.role from threatlint_private.invitations i
    where i.status = 'pending' and i.expires_at > now() and i.created_at < v_since;

  insert into threatlint_private.confirmed_roles (link_id, role)
  select l.id, v_roles[1 + least(threatlint_private.role_rank(l.default_role), w.rank)]
    from threatlint_private.github_links l
      left join lowest_role w on w.org_id = l.org_id and w.github_id is null
    where l.ended_at is null and l.linked_at < v_since;

  insert into threatlint_private.confirmed_roles (membership_id, role)
  select m.id, v_roles[1 + least(
      threatlint_private.role_rank(m.role), w.rank,
      case when m.via = 'github_organization' and m.added_at >= v_since then
        threatlint_private.role_rank((
          select threatlint_private.confirmed_role(p_link => l.id)
          from threatlint_private.github_links l
          where l.org_id = m.org_id and l.ended_at is null
        ))
      end
    )]
    from threatlint_private.memberships m
      left join lowest_role w on w.org_id = m.org_id and w.github_id = m.github_id
    where m.ended_at is null
      and (m.added_at < v_since or m.via in ('creator', 'github_organization'));
  drop table lowest_role;
end
$$;

-- ── The function of 0005 whose rule changes ──────────────────────────────────

-- What a run needs of a connection: {id, provider, kind, name, revision, fields, secrets: {<name>:
-- <sealed value>}}. Administrators and analysts; a viewer never causes a secret to be handed out.
-- p_purpose is a short word that says what for ('test' also reads a connection that is turned off).
-- Writes a credential_used event, at most one an hour for each person and connection, and, when
-- p_to_computer (the desktop), that the person's computer received these secrets. A connection without
-- a secret answers its fields and records nothing. (0005's, with require_confirmed_role.)
create or replace function threatlint_private.op_use_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_purpose text,
  p_to_computer boolean
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_current threatlint_private.integrations;
  v_revision threatlint_private.integration_revisions;
  v_secrets jsonb;
begin
  perform threatlint_private.check_actor(p_actor);
  -- The lock keeps a removal of the person, or of the connection, from passing in between.
  if threatlint_private.member_role(p_actor, p_org, 'share') not in ('administrator', 'analyst') then
    perform threatlint_private.deny('forbidden', 'a viewer cannot use a connection');
  end if;
  perform threatlint_private.require_not_suspended(p_org);
  if p_purpose is null or p_purpose !~ '^[a-z][a-z-]{0,39}$' then
    perform threatlint_private.refuse('invalid', 'say what the connection is used for');
  end if;
  v_current := threatlint_private.require_integration(p_org, p_integration);
  select * into v_revision from threatlint_private.integration_revisions r
    where r.integration_id = v_current.id and r.revision = v_current.revision;
  if not v_revision.enabled and p_purpose <> 'test' then
    perform threatlint_private.refuse('invalid', 'this connection is turned off');
  end if;
  select coalesce(jsonb_object_agg(s.name, s.ciphertext), '{}'::jsonb) into v_secrets
    from threatlint_private.integration_secrets s
    where s.integration_id = v_current.id and s.ended_at is null;

  if v_secrets <> '{}'::jsonb then
    perform threatlint_private.require_confirmed_role(p_actor, p_org);
    if p_to_computer then
      insert into threatlint_private.integration_secret_receipts (secret_id, github_id)
      select s.id, p_actor from threatlint_private.integration_secrets s
        where s.integration_id = v_current.id and s.ended_at is null
      on conflict (secret_id, github_id) do nothing;
    end if;
    -- One use of a person and connection at a time, so two of them write one event.
    perform pg_advisory_xact_lock(
      hashtext('threatlint_use_integration'), hashtext(p_actor::text || ' ' || v_current.id::text)
    );
    if not exists (
      select 1 from threatlint_private.events e
      where e.integration_id = v_current.id and e.actor = p_actor and e.kind = 'credential_used'
        and e.at > now() - interval '1 hour'
    ) then
      perform threatlint_private.log_configuration_event(
        p_actor, p_org, 'credential_used', v_current.id, p_purpose
      );
    end if;
  end if;
  return jsonb_build_object(
    'id', v_current.id,
    'provider', v_current.provider,
    'kind', threatlint_private.integration_provider(v_current.provider) -> 'kind',
    'name', v_revision.name,
    'revision', v_current.revision,
    'fields', threatlint_private.integration_field_values(v_current.id, v_current.revision),
    'secrets', v_secrets
  );
end
$$;

-- ── Operations: the model in the web app ─────────────────────────────────────

-- The newest permission of the choice that counts in p_org now, all null when there is none.
create or replace function threatlint_private.web_model_permission(p_org text)
returns threatlint_private.web_model_permissions
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select p.* from threatlint_private.newest_organization_model(p_org) m
    join threatlint_private.web_model_permissions p on p.model_id = m.id
  where m.integration_id is not null
  order by p.id desc
  limit 1
$$;

-- Whether the web app may use the model of p_org, for every member: {allowed, setBy, setAt}, who allowed
-- it or ended that; both null while nobody decided about the choice that counts now.
create or replace function threatlint_private.op_web_model(p_actor bigint, p_org text)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_permission threatlint_private.web_model_permissions;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  v_permission := threatlint_private.web_model_permission(p_org);
  return jsonb_build_object(
    'allowed', coalesce(v_permission.allowed, false),
    'setBy', threatlint_private.person_ref(v_permission.set_by),
    'setAt', v_permission.set_at
  );
end
$$;

-- Allows the web app to use the model of p_org: a confirmed administrator, within the limits of a change
-- of configuration, of which these count for themselves. p_choice is the id of the choice they read
-- (op_organization_model); when it does not count any more: conflict. Again changes nothing.
create or replace function threatlint_private.op_allow_web_model(
  p_actor bigint,
  p_org text,
  p_choice bigint
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_daily integer;
  v_newest threatlint_private.organization_models;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_configurator(p_actor, p_org);
  perform threatlint_private.require_confirmed_role(p_actor, p_org);
  v_daily := (threatlint_private.settings_row()).config_changes_per_org_per_day;
  if (select count(*) from threatlint_private.events e
      where e.org_id = p_org and e.at > now() - interval '1 day' and e.kind = 'web_model_allowed')
      >= v_daily then
    perform threatlint_private.refuse('limit',
      'this organization allowed its model in the web app ' || v_daily
        || ' times in the last day; try again tomorrow');
  end if;
  v_newest := threatlint_private.newest_organization_model(p_org);
  if v_newest.id is distinct from p_choice or v_newest.integration_id is null then
    perform threatlint_private.refuse('conflict',
      'the organization model was changed after you opened it');
  end if;
  if not coalesce((threatlint_private.web_model_permission(p_org)).allowed, false) then
    insert into threatlint_private.web_model_permissions (model_id, allowed, set_by)
    values (v_newest.id, true, p_actor);
    perform threatlint_private.log_configuration_event(
      p_actor, p_org, 'web_model_allowed', v_newest.integration_id
    );
    perform threatlint_private.record_change(p_org, 'settings');
  end if;
  return threatlint_private.op_web_model(p_actor, p_org);
end
$$;

-- Ends that: every administrator, also in a suspended organization and past the limits. Changes nothing
-- while it is not allowed.
create or replace function threatlint_private.op_end_web_model(p_actor bigint, p_org text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_permission threatlint_private.web_model_permissions;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_administrator(p_actor, p_org);
  v_permission := threatlint_private.web_model_permission(p_org);
  if v_permission.allowed then
    insert into threatlint_private.web_model_permissions (model_id, allowed, set_by)
    values (v_permission.model_id, false, p_actor);
    perform threatlint_private.log_configuration_event(
      p_actor, p_org, 'web_model_ended',
      (threatlint_private.newest_organization_model(p_org)).integration_id
    );
    perform threatlint_private.record_change(p_org, 'settings');
  end if;
  return threatlint_private.op_web_model(p_actor, p_org);
end
$$;

-- Refuses unless the web app may use choice p_choice of p_org now, or, without one, whichever counts:
-- answers its id.
create or replace function threatlint_private.require_web_model(p_org text, p_choice bigint default null)
returns bigint
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_permission threatlint_private.web_model_permissions
    := threatlint_private.web_model_permission(p_org);
begin
  if v_permission.allowed is not true
      or v_permission.model_id <> coalesce(p_choice, v_permission.model_id) then
    perform threatlint_private.deny(
      'forbidden', 'this organization does not allow its model in the web app'
    );
  end if;
  return v_permission.model_id;
end
$$;

-- A ticket with which the web gateway has the model of p_org opened for p_actor: {ticket}, 64
-- hexadecimal characters. It refuses whom op_open_web_model would, which decides again. It waits for no
-- lock of the organization: one who holds a ticket's row waits for that.
create or replace function threatlint_private.op_web_model_ticket(p_actor bigint, p_org text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_choice bigint;
  -- Two random UUIDs: 244 random bits.
  v_ticket bytea := sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()));
begin
  perform threatlint_private.check_actor(p_actor);
  if threatlint_private.member_role(p_actor, p_org) not in ('administrator', 'analyst') then
    perform threatlint_private.deny('forbidden', 'a viewer cannot use a connection');
  end if;
  perform threatlint_private.require_not_suspended(p_org);
  perform threatlint_private.require_confirmed_role(p_actor, p_org);
  v_choice := threatlint_private.require_web_model(p_org);
  insert into threatlint_private.web_model_tickets as t (github_id, model_id, ticket_hash)
    values (p_actor, v_choice, sha256(v_ticket))
  on conflict (github_id, model_id) do update set
    ticket_hash = excluded.ticket_hash,
    issued_at = now(),
    used_at = null;
  return jsonb_build_object('ticket', encode(v_ticket, 'hex'));
end
$$;

-- Uses a ticket up and answers what op_use_integration does of the connection it is for, and its
-- organization, which the secret is bound to: {organization, id, provider, ..., secrets}. p_purpose is
-- 'review' or 'chat'. One refusal for a wrong, old, used or replaced ticket; of two uses at once, one
-- gets the row and the other finds it used. Everything is decided again under the lock of the
-- organization's row, which every change of a member, the choice and the permission takes. A ticket gives
-- at most one key: a refusal leaves it as it was, for what is left of its minute. Writes a
-- web_model_used event, at most one an hour for each person and connection.
create or replace function threatlint_private.op_open_web_model(p_ticket text, p_purpose text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_used threatlint_private.web_model_tickets;
  v_choice threatlint_private.organization_models;
  v_answer jsonb;
begin
  if p_purpose is null or p_purpose not in ('review', 'chat') then
    perform threatlint_private.refuse('invalid', 'the model is used for a review or a chat');
  end if;
  if p_ticket ~ '^[0-9a-f]{64}$' then
    update threatlint_private.web_model_tickets t set used_at = now()
      where t.ticket_hash = sha256(decode(p_ticket, 'hex')) and t.used_at is null
        and t.issued_at > now() - interval '60 seconds'
      returning * into v_used;
  end if;
  if v_used.github_id is null then
    perform threatlint_private.deny('forbidden', 'this ticket is not valid; ask for a new one');
  end if;
  select * into strict v_choice from threatlint_private.organization_models m
    where m.id = v_used.model_id;
  perform threatlint_private.member_role(v_used.github_id, v_choice.org_id, 'share');
  perform threatlint_private.require_web_model(v_choice.org_id, v_choice.id);
  v_answer := threatlint_private.op_use_integration(
    v_used.github_id, v_choice.org_id, v_choice.integration_id, p_purpose, false
  );
  -- op_use_integration holds the lock of this person and connection, so two uses write one event.
  if not exists (
    select 1 from threatlint_private.events e
    where e.integration_id = v_choice.integration_id and e.actor = v_used.github_id
      and e.kind = 'web_model_used' and e.at > now() - interval '1 hour'
  ) then
    perform threatlint_private.log_configuration_event(
      v_used.github_id, v_choice.org_id, 'web_model_used', v_choice.integration_id, p_purpose
    );
  end if;
  return v_answer || jsonb_build_object('organization', v_choice.org_id);
end
$$;

-- ── Operations: confirming a member ──────────────────────────────────────────

-- The members whose role is not confirmed: {people: [{person: {githubId, login}, role, since}]}, the
-- longest first; since is when they got that role. An administrator reads all, anybody else only whether
-- they are one themselves. A login may be the gateway's word: the number says who it is.
create or replace function threatlint_private.op_unconfirmed_members(p_actor bigint, p_org text)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_role text;
begin
  perform threatlint_private.check_actor(p_actor);
  v_role := threatlint_private.member_role(p_actor, p_org);
  return jsonb_build_object('people', (
    select coalesce(jsonb_agg(jsonb_build_object(
        'person', threatlint_private.person_ref(u.github_id),
        'role', u.role,
        'since', u.since
      ) order by u.since, u.github_id), '[]'::jsonb)
    from (
      select m.github_id, m.role, greatest(m.added_at, (
          select max(e.at) from threatlint_private.events e
          where e.membership_id = m.id and e.kind = 'role_set'
            and threatlint_private.role_rank(e.role) > threatlint_private.role_rank(e.reason)
        )) as since
      from threatlint_private.memberships m
      where m.org_id = p_org and m.ended_at is null and m.accepted_at is not null
        and (v_role = 'administrator' or m.github_id = p_actor)
        and not threatlint_private.has_confirmed_role(m.org_id, m.github_id)
    ) u
  ));
end
$$;

-- Confirms the role that member p_github_id has: an administrator who is confirmed and does not depend on
-- GitHub. p_role is the role they read; when the member has another one by now: conflict, so that nobody
-- confirms a role they did not see. Again changes nothing. Answers op_unconfirmed_members.
create or replace function threatlint_private.op_confirm_member(
  p_actor bigint,
  p_org text,
  p_github_id bigint,
  p_role text
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_member threatlint_private.memberships;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.require_lasting_administrator(p_actor, p_org);
  perform threatlint_private.require_confirmed_role(p_actor, p_org);
  select * into v_member from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id and m.ended_at is null
      and m.accepted_at is not null;
  if not found then
    perform threatlint_private.refuse('not_found', 'this organization has no such member');
  end if;
  if p_role <> v_member.role then
    perform threatlint_private.refuse('conflict', 'the role of this member was changed after you read it');
  end if;
  if not threatlint_private.has_confirmed_role(p_org, p_github_id) then
    insert into threatlint_private.confirmed_roles (membership_id, role, confirmed_by)
    values (v_member.id, v_member.role, p_actor);
    perform threatlint_private.log_event(
      p_actor, p_org, 'member_confirmed', p_subject => p_github_id, p_membership => v_member.id,
      p_role => v_member.role
    );
    -- log_event (0008) does not know this kind as a change of the members.
    perform threatlint_private.record_change(p_org, 'members');
  end if;
  return threatlint_private.op_unconfirmed_members(p_actor, p_org);
end
$$;

-- ── Desktop wrappers ─────────────────────────────────────────────────────────

create or replace function public.threatlint_web_model(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_web_model(threatlint_private.desktop_actor(), p_org)
$$;

-- p_choice null: not allowed any more.
create or replace function public.threatlint_set_web_model(p_org text, p_choice bigint)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select case
    when p_choice is null
      then threatlint_private.op_end_web_model(threatlint_private.desktop_actor(), p_org)
    else threatlint_private.op_allow_web_model(threatlint_private.desktop_actor(), p_org, p_choice)
  end
$$;

create or replace function public.threatlint_unconfirmed_members(p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_unconfirmed_members(threatlint_private.desktop_actor(), p_org)
$$;

create or replace function public.threatlint_confirm_member(
  p_org text,
  p_github_id bigint,
  p_role text default null
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_confirm_member(
    threatlint_private.desktop_actor(), p_org, p_github_id, p_role
  )
$$;

-- ── Gateway wrappers ─────────────────────────────────────────────────────────
--
-- None allows the model in the web app and none confirms a member: the gateway only names a person.

create or replace function public.threatlint_gw_web_model(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_web_model(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_end_web_model(p_actor bigint, p_org text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_end_web_model(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_web_model_ticket(p_actor bigint, p_org text)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_web_model_ticket(threatlint_private.gw_actor(p_actor), p_org)
$$;

create or replace function public.threatlint_gw_unconfirmed_members(p_actor bigint, p_org text)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_unconfirmed_members(threatlint_private.gw_actor(p_actor), p_org)
$$;

-- ── Service wrapper ──────────────────────────────────────────────────────────

-- For the Edge Function threatlint-credentials-web, which calls with the project's secret key.
create or replace function public.threatlint_svc_open_web_model(p_ticket text, p_purpose text)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
begin
  perform threatlint_private.svc_session();
  return threatlint_private.op_open_web_model(p_ticket, p_purpose);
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
    where (p.pronamespace = 'threatlint_private'::regnamespace and p.proname in (
        'role_rank', 'request_role', 'confirmed_role', 'has_confirmed_role',
        'require_confirmed_role', 'confirming_person', 'confirm_new_role', 'confirm_changed_role',
        'op_use_integration', 'web_model_permission', 'op_web_model', 'op_allow_web_model',
        'op_end_web_model', 'require_web_model', 'op_web_model_ticket', 'op_open_web_model',
        'op_unconfirmed_members', 'op_confirm_member'
      ))
      or (p.pronamespace = 'public'::regnamespace and p.proname in (
        'threatlint_web_model', 'threatlint_set_web_model', 'threatlint_unconfirmed_members',
        'threatlint_confirm_member', 'threatlint_gw_web_model', 'threatlint_gw_end_web_model',
        'threatlint_gw_web_model_ticket', 'threatlint_gw_unconfirmed_members',
        'threatlint_svc_open_web_model'
      ))
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  foreach v_name in array array['web_model_permissions', 'web_model_tickets', 'confirmed_roles'] loop
    execute format('revoke all on table threatlint_private.%I from %s', v_name, v_roles);
  end loop;
  foreach v_name in array array['web_model_permissions', 'confirmed_roles'] loop
    execute format('revoke all on sequence %s from %s',
      pg_get_serial_sequence('threatlint_private.' || v_name, 'id'), v_roles);
  end loop;
end
$$;

grant execute on function public.threatlint_web_model(text),
  public.threatlint_set_web_model(text, bigint),
  public.threatlint_unconfirmed_members(text),
  public.threatlint_confirm_member(text, bigint, text)
  to authenticated;

grant execute on function public.threatlint_gw_web_model(bigint, text),
  public.threatlint_gw_end_web_model(bigint, text),
  public.threatlint_gw_web_model_ticket(bigint, text),
  public.threatlint_gw_unconfirmed_members(bigint, text)
  to threatlint_gateway;

-- Never to the gateway: whoever uses a ticket up gets the sealed key of the organization.
grant execute on function public.threatlint_svc_open_web_model(text, text) to service_role;

insert into threatlint_private.schema_version (version) values ('0011')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 to 0010 assert of their own functions and
-- tables also holds with those of this migration: who may execute what, no grant on a private table,
-- security definer with a fixed search_path, the triggers, and no foreign key that cascades.

do $$
declare
  v_role text;
  v_table text;
  v_bad text;
  v_no_delete oid := 'threatlint_private.no_delete()'::regprocedure;
  v_tables regclass[] := array[
    'threatlint_private.web_model_permissions', 'threatlint_private.web_model_tickets',
    'threatlint_private.confirmed_roles'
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
    select string_agg(t::text, ', ' order by t::text) into v_bad from unnest(v_tables) t
      where has_table_privilege(
          v_role, t, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
        or has_any_column_privilege(v_role, t, 'SELECT, INSERT, UPDATE, REFERENCES');
    if v_bad is not null then
      raise exception 'Verification failed: % holds a grant on %', v_role, v_bad;
    end if;
    foreach v_table in array array['web_model_permissions', 'confirmed_roles'] loop
      if has_sequence_privilege(v_role,
          pg_get_serial_sequence('threatlint_private.' || v_table, 'id'), 'USAGE, SELECT, UPDATE') then
        raise exception 'Verification failed: % holds a grant on the sequence of %', v_role, v_table;
      end if;
    end loop;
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

  -- (pg_trigger.tgtype: 1 row, 2 before, 4 insert, 8 delete, 16 update, 32 truncate; tgenabled 'A':
  -- always. The rows of web_model_tickets change.)
  select string_agg(t::text, ', ' order by t::text)
    into v_bad
    from unnest(v_tables) t
    where not (select c.relrowsecurity from pg_class c where c.oid = t)
      or exists (
        select 1 from unnest(array[1 | 2 | 8, 2 | 32, 1 | 2 | 16]) as wanted(bits)
        where (wanted.bits & 16 = 0 or t <> 'threatlint_private.web_model_tickets'::regclass)
          and not exists (
            select 1 from pg_trigger g
            where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
              and g.tgtype::integer & wanted.bits = wanted.bits
          )
      );
  if v_bad is not null then
    raise exception 'Verification failed: these tables lack row level security or a trigger refusing DELETE, TRUNCATE or UPDATE that fires always: %', v_bad;
  end if;

  select string_agg(format('%s on %s', wanted.fn, t), ', ' order by t::text, wanted.fn::text)
    into v_bad
    from unnest(array['threatlint_private.memberships', 'threatlint_private.invitations',
        'threatlint_private.github_links']::regclass[]) t
      cross join (values
        ('threatlint_private.confirm_new_role()'::regprocedure, 1 | 4),
        ('threatlint_private.confirm_changed_role()'::regprocedure, 1 | 16)
      ) as wanted(fn, bits)
    where not exists (
      select 1 from pg_trigger g
      where g.tgrelid = t and g.tgfoid = wanted.fn and g.tgenabled = 'A'
        and g.tgtype::integer = wanted.bits
    );
  if v_bad is not null then
    raise exception 'Verification failed: these triggers that record which roles are confirmed are missing: %', v_bad;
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
