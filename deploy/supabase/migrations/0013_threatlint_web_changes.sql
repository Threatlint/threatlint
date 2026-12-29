-- What an administrator changes in the web app, in a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md, section 19).
--
-- Apply it as the project's postgres role, after 0012 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again, and 0002 and 0006 to 0012 can still be applied again after it. AFTER 0011 OR
-- 0012, APPLY THIS ONE AGAIN: 0012 takes back that the web app changes anything, which is also the way to
-- stop it at once, and 0011 that the list of members says who confirmed them. It changes nothing of an
-- organization.
--
-- Until now only the desktop app changed connections and the organization's model, allowed that model on
-- the web and confirmed a member (0011, 0012), because the web gateway only names the person it acts for.
-- Now the web app does all this too, but not with the gateway's login, which still can do none of it. The
-- Edge Functions threatlint-credentials-web and threatlint-github-web check the access token of the
-- person's own sign-in to the web app by themselves, take the GitHub number from it, and call the functions
-- public.threatlint_svc_* below with the project's secret key. These decide everything again with the
-- operations there are, as for the desktop app. One door is before all that only a confirmed administrator
-- may do (svc_administrator), and it asks the rule of 0012.
--
-- A member that a confirmed administrator adds or invites this way is confirmed at once, and so is the role
-- of a GitHub organization that they connect or make higher: exactly what 0011's triggers do for the
-- desktop app. Those triggers do not change, so nothing that comes through the gateway's login is confirmed.
--
-- Every event says whether it came from the web app (events.app), and the lists of connections, of their
-- changes and of members tell it to both apps.
--
-- It follows the rules of 0004 to 0012. It creates a column and a trigger of events, six functions in
-- threatlint_private and thirteen for the service. It replaces require_confirmed_configurator (0012),
-- op_integrations and op_integration_history (0005) and op_unconfirmed_members (0011), and drops
-- threatlint_gw_use_integration (0005).

-- ── Preconditions ────────────────────────────────────────────────────────────

do $$
declare
  v_ready boolean := false;
begin
  if to_regclass('threatlint_private.schema_version') is not null then
    select exists (select 1 from threatlint_private.schema_version v where v.version = '0012')
      into v_ready;
  end if;
  if not v_ready then
    raise exception 'Apply 0012_threatlint_confirmed_configuration.sql first. Nothing was changed';
  end if;
  if not exists (
    select 1 from pg_roles where rolname = current_user and (rolsuper or rolbypassrls)
  ) then
    raise exception 'Apply this migration as the postgres role (it must bypass row level security), not as %', current_user;
  end if;
  -- The only table it changes. It waits up to 5 seconds for the requests that have begun; while the
  -- project is busy this fails and nothing was changed.
  perform set_config('lock_timeout', '5s', true);
  lock table threatlint_private.events in access exclusive mode;
end
$$;

-- ── Which app an event came from ─────────────────────────────────────────────

-- 'web' for what the web app did. Null is everything else: the desktop app, GitHub's answers, the project's
-- owner, and every row from before this migration.
alter table threatlint_private.events
  add column if not exists app text constraint events_app_check check (app = 'web');

-- Sets events.app, whatever the insert says: 'web' in a session of the web gateway, and for the service
-- when an Edge Function of the web app calls. It serves the web app alone where a connection is concerned;
-- for the rest svc_person says so, as the GitHub access service records for both apps. (That setting counts
-- only for the service: a request cannot run as it without the project's secret key.)
create or replace function threatlint_private.set_event_app()
returns trigger
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_role constant text := threatlint_private.request_role();
begin
  new.app := case
    when v_role = 'threatlint_gateway' then 'web'
    when v_role = 'service_role' and (
      new.integration_id is not null
      or current_setting('threatlint.app', true) is not distinct from 'web'
    ) then 'web'
  end;
  return new;
end
$$;
create or replace trigger events_set_app
  before insert on threatlint_private.events
  for each row execute function threatlint_private.set_event_app();
alter table threatlint_private.events enable always trigger events_set_app;

-- The app of what was done to a connection at p_at: every row that a change writes has the time of its
-- transaction, and each change has an event.
create or replace function threatlint_private.integration_change_app(
  p_integration uuid,
  p_at timestamptz
)
returns text
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select e.app from threatlint_private.events e
  where e.integration_id = p_integration and e.at = p_at
  order by e.id
  limit 1
$$;

-- ── The rule ─────────────────────────────────────────────────────────────────

-- Refuses whoever may not change the configuration of p_org: anybody but a confirmed administrator who is
-- there themselves, signed in to the desktop app (authenticated) or, as an Edge Function checked, to the web
-- app (service_role). In a session of the web gateway p_actor is only a name. (0012's, with service_role.)
create or replace function threatlint_private.require_confirmed_configurator(p_actor bigint, p_org text)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if threatlint_private.request_role() not in ('authenticated', 'service_role') then
    perform threatlint_private.deny('forbidden',
      'this is changed only with the administrator''s own sign-in');
  end if;
  perform threatlint_private.require_administrator(p_actor, p_org);
  perform threatlint_private.require_confirmed_role(p_actor, p_org);
end
$$;

-- ── Helpers: the service, for a person in the web app ────────────────────────

-- The person whose sign-in to the web app an Edge Function has checked. What is recorded from here on, in
-- this transaction, came from the web app.
create or replace function threatlint_private.svc_person(p_actor bigint)
returns bigint
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.svc_session();
  perform threatlint_private.check_actor(p_actor);
  perform set_config('threatlint.app', 'web', true);
  return p_actor;
end
$$;

-- The same person, who has to be a confirmed administrator of p_org: the door of everything that nobody
-- else may do, also where the operation behind it does not ask the rule itself.
create or replace function threatlint_private.svc_administrator(p_actor bigint, p_org text)
returns bigint
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.svc_person(p_actor);
  perform threatlint_private.require_confirmed_configurator(p_actor, p_org);
  return p_actor;
end
$$;

-- Records that a grant p_actor has just made, named by one of the three, is confirmed for its role p_role:
-- when they are a confirmed administrator, else nothing, as confirming_person (0011) decides for the
-- desktop app. The caller holds the organization's row. A confirmed administrator is refused, and the grant
-- undone, while the rule is 0012's: nobody is added unconfirmed without a word.
create or replace function threatlint_private.svc_confirm_grant(
  p_actor bigint,
  p_org text,
  p_role text,
  p_membership uuid default null,
  p_invitation uuid default null,
  p_link uuid default null
)
returns void
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if not threatlint_private.has_confirmed_role(p_org, p_actor) then
    return;
  end if;
  perform threatlint_private.require_confirmed_configurator(p_actor, p_org);
  insert into threatlint_private.confirmed_roles (
    membership_id, invitation_id, link_id, role, confirmed_by
  )
  select p_membership, p_invitation, p_link, p_role, p_actor
  where threatlint_private.confirmed_role(p_membership, p_invitation, p_link)
    is distinct from p_role;
end
$$;

-- ── Operations: what an administrator can look up ────────────────────────────

-- The row that confirmed a grant for the role it is confirmed for, named by one of the three: the newest one
-- that did not only follow a role that became lower. With p_before: as it was before that row. The order is
-- that of the rows: a time is when its transaction began.
create or replace function threatlint_private.last_confirmation(
  p_membership uuid default null,
  p_invitation uuid default null,
  p_link uuid default null,
  p_before bigint default null
)
returns setof threatlint_private.confirmed_roles
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select (g.c).*
  from (
    select c, lag(c.role) over (order by c.id) as role_before
    from threatlint_private.confirmed_roles c
    where (c.membership_id = p_membership or c.invitation_id = p_invitation or c.link_id = p_link)
      and (p_before is null or c.id < p_before)
  ) g
  where g.role_before is null
    or threatlint_private.role_rank((g.c).role) >= threatlint_private.role_rank(g.role_before)
  order by (g.c).id desc
  limit 1
$$;

-- The connections of p_org, for every member: {change, memberSince, integrations: [entry], removed: [{id,
-- provider, name, by, at, app}]}. The connections go by name. removed are the last 20 that were removed in
-- 90 days, the newest first. change is the organization's 'settings' number and memberSince when the actor
-- joined, so a client announces no change of a destination that is older than that. (0005's, with removed.)
create or replace function threatlint_private.op_integrations(p_actor bigint, p_org text)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return jsonb_build_object(
    'change', coalesce((
      select c.number from threatlint_private.organization_changes c
      where c.org_id = p_org and c.change_group = 'settings'
    ), 0),
    'memberSince', (
      select m.accepted_at from threatlint_private.memberships m
      where m.org_id = p_org and m.github_id = p_actor and m.ended_at is null
    ),
    'integrations', (
      select coalesce(jsonb_agg(e.entry order by lower(e.entry ->> 'name') collate "C", i.id),
        '[]'::jsonb)
      from threatlint_private.integrations i
        cross join lateral (select threatlint_private.integration_entry(i.id) as entry) e
      where i.org_id = p_org and i.deleted_at is null
    ),
    'removed', (
      select coalesce(jsonb_agg(jsonb_build_object(
          'id', d.id,
          'provider', d.provider,
          'name', d.name,
          'by', threatlint_private.person_ref(d.deleted_by),
          'at', d.deleted_at,
          'app', threatlint_private.integration_change_app(d.id, d.deleted_at)
        ) order by d.deleted_at desc, d.id), '[]'::jsonb)
      from (
        select i.id, i.provider, r.name, i.deleted_by, i.deleted_at
        from threatlint_private.integrations i
          join threatlint_private.integration_revisions r
            on r.integration_id = i.id and r.revision = i.revision
        where i.org_id = p_org and i.deleted_at > now() - interval '90 days'
        order by i.deleted_at desc, i.id
        limit 20
      ) d
    )
  );
end
$$;

-- Who changed what in a connection, newest first, at most 200 entries, for every member and also
-- after it was removed: {id, provider, name, entries: [{at, by, kind, app, ...}]}. app is 'web' for a change
-- in the web app, else null. The kinds:
--   saved        {revision, changes: [{field, from, to}]}: the fields that differ from the revision
--                before, and the pseudo-fields name and enabled; from is null in the first one
--   secret_set   {secret, replaced}; never a value
--   secret_ended {secret, reason: 'destination' or 'removed'}
--   default_set, default_cleared, removed
--   organization_model_set, organization_model_cleared, web_model_allowed, web_model_ended
-- (0005's, with app, the last four kinds, and the events of one change in their order.)
create or replace function threatlint_private.op_integration_history(
  p_actor bigint,
  p_org text,
  p_integration uuid
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_entries constant integer := 200;
  v_provider text;
  v_name text;
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  select i.provider, r.name into v_provider, v_name
    from threatlint_private.integrations i
      join threatlint_private.integration_revisions r
        on r.integration_id = i.id and r.revision = i.revision
    where i.id = p_integration and i.org_id = p_org;
  if not found then
    perform threatlint_private.refuse('not_found', 'this connection is no longer there');
  end if;
  return jsonb_build_object('id', p_integration, 'provider', v_provider, 'name', v_name, 'entries', (
    select coalesce(jsonb_agg(
      jsonb_build_object('at', h.at, 'by', threatlint_private.person_ref(h.by), 'kind', h.kind,
          'app', threatlint_private.integration_change_app(p_integration, h.at))
        || h.detail
        -- Only for the entries that are answered: a connection can have many thousand revisions.
        || case when h.kind = 'saved' then jsonb_build_object('changes',
            threatlint_private.integration_changes(p_integration, (h.detail ->> 'revision')::integer))
          else '{}'::jsonb end
      order by h.at desc, h.step desc, h.detail ->> 'secret', h.event desc
    ), '[]'::jsonb)
    from (
      select * from (
        select r.changed_at as at, r.changed_by as by, 'saved' as kind, 1 as step,
          jsonb_build_object('revision', r.revision) as detail, 0::bigint as event
        from threatlint_private.integration_revisions r
        where r.integration_id = p_integration
        union all
        select s.set_at, s.set_by, 'secret_set', 2,
          jsonb_build_object('secret', s.name, 'replaced', (s.name, s.set_at) in (
            select b.name, b.ended_at from threatlint_private.integration_secrets b
            where b.integration_id = p_integration and b.end_reason = 'replaced'
          )), 0
        from threatlint_private.integration_secrets s
        where s.integration_id = p_integration
        union all
        select s.ended_at, s.ended_by, 'secret_ended', 2,
          jsonb_build_object('secret', s.name, 'reason', s.end_reason), 0
        from threatlint_private.integration_secrets s
        where s.integration_id = p_integration and s.end_reason <> 'replaced'
        union all
        select e.at, e.actor, replace(e.kind, 'integration_', ''), 3, '{}'::jsonb, e.id
        from threatlint_private.events e
        where e.integration_id = p_integration and e.org_id = p_org and e.kind in (
          'integration_default_set', 'integration_default_cleared', 'integration_removed',
          'organization_model_set', 'organization_model_cleared', 'web_model_allowed',
          'web_model_ended'
        )
      ) every_entry
      order by every_entry.at desc, every_entry.step desc, every_entry.event desc
      limit c_entries
    ) h
  ));
end
$$;

-- The members whose role is not confirmed: {people: [{person: {githubId, login}, role, since}]}, the
-- longest first; since is when they got that role. An administrator reads all, anybody else only whether
-- they are one themselves. A login may be the gateway's word: the number says who it is. For an
-- administrator also confirmed: [{person, by, at, app}], by whose word the others are, the newest first:
-- whose word their last confirmation is. When that was their joining, it is the word for the invitation or
-- the GitHub organization's role that they came with, as it was then. Who needed nobody's, or whom the
-- project's owner confirmed, is not there. (0011's, with confirmed.)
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
  )) || case when v_role = 'administrator' then jsonb_build_object('confirmed', (
    select coalesce(jsonb_agg(jsonb_build_object(
        'person', threatlint_private.person_ref(m.github_id),
        'by', threatlint_private.person_ref(c.confirmed_by),
        'at', c.confirmed_at,
        'app', (
          select e.app from threatlint_private.events e
          where e.org_id = p_org and e.at = c.confirmed_at and (
            e.membership_id = c.membership_id or e.invitation_id = c.invitation_id
            or c.link_id is not null and e.kind in ('github_linked', 'github_role_set')
          )
          order by e.id
          limit 1
        )
      ) order by c.confirmed_at desc, m.github_id), '[]'::jsonb)
    from threatlint_private.memberships m
      left join threatlint_private.github_links l
        on l.org_id = m.org_id and l.ended_at is null and m.via = 'github_organization'
      cross join lateral threatlint_private.last_confirmation(m.id) own
      cross join lateral (
        select own.*
        union all
        select g.*
        from threatlint_private.last_confirmation(null, m.invitation_id, l.id, own.id) g
        where own.confirmed_by is null and own.confirmed_at = m.added_at
      ) c
    where m.org_id = p_org and m.ended_at is null and m.accepted_at is not null
      and threatlint_private.has_confirmed_role(m.org_id, m.github_id)
      and c.confirmed_by is not null
  )) else '{}'::jsonb end;
end
$$;

-- ── Service wrappers ─────────────────────────────────────────────────────────

-- For the Edge Function threatlint-credentials-web, which calls with the project's secret key. p_actor is
-- the GitHub number in the token of the person's own sign-in, which the function has checked, never one
-- from a request.

create or replace function public.threatlint_svc_organization_state(
  p_actor bigint,
  p_org text
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_organization_state(
    threatlint_private.svc_administrator(p_actor, p_org), p_org
  )
$$;

-- The secrets stay sealed, and no person's computer gets them, so there is no receipt.
create or replace function public.threatlint_svc_use_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_purpose text
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_use_integration(
    threatlint_private.svc_administrator(p_actor, p_org), p_org, p_integration, p_purpose, false
  )
$$;

create or replace function public.threatlint_svc_save_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_revision integer,
  p_connection jsonb,
  p_secrets jsonb
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_save_integration(
    threatlint_private.svc_administrator(p_actor, p_org), p_org, p_integration, p_revision, p_connection, p_secrets
  )
$$;

create or replace function public.threatlint_svc_remove_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_remove_integration(
    threatlint_private.svc_administrator(p_actor, p_org), p_org, p_integration
  )
$$;

create or replace function public.threatlint_svc_set_default_integration(
  p_actor bigint,
  p_org text,
  p_integration uuid
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_set_default_integration(
    threatlint_private.svc_administrator(p_actor, p_org), p_org, p_integration
  )
$$;

create or replace function public.threatlint_svc_set_organization_model(
  p_actor bigint,
  p_org text,
  p_integration uuid,
  p_from bigint
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_set_organization_model(
    threatlint_private.svc_administrator(p_actor, p_org), p_org, p_integration, p_from
  )
$$;

create or replace function public.threatlint_svc_allow_web_model(
  p_actor bigint,
  p_org text,
  p_choice bigint
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_allow_web_model(
    threatlint_private.svc_administrator(p_actor, p_org), p_org, p_choice
  )
$$;

-- p_role is the role that the administrator saw, and has to be there: op_confirm_member takes null for any.
create or replace function public.threatlint_svc_confirm_member(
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
set statement_timeout = '25s'
as $$
begin
  perform threatlint_private.svc_administrator(p_actor, p_org);
  if p_role is null then
    perform threatlint_private.refuse('invalid', 'say which role is confirmed');
  end if;
  return threatlint_private.op_confirm_member(p_actor, p_org, p_github_id, p_role);
end
$$;

-- The next five also work for an administrator who is not confirmed, as on the desktop, and then confirm
-- nobody. The operation comes first: it checks the administrator and locks the organization's row.

create or replace function public.threatlint_svc_add_member(
  p_actor bigint,
  p_org text,
  p_github_id bigint,
  p_login text,
  p_name text,
  p_role text
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
declare
  v_added jsonb;
begin
  v_added := threatlint_private.op_add_member(
    threatlint_private.svc_person(p_actor), p_org, p_github_id, p_login, p_name, p_role,
    'github_account'
  );
  perform threatlint_private.svc_confirm_grant(p_actor, p_org, p_role, p_membership => m.id)
    from threatlint_private.memberships m
    where m.org_id = p_org and m.github_id = p_github_id and m.ended_at is null;
  return v_added;
end
$$;

create or replace function public.threatlint_svc_invite(
  p_actor bigint,
  p_org text,
  p_login text,
  p_role text
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
declare
  v_invited jsonb;
begin
  v_invited := threatlint_private.op_invite(
    threatlint_private.svc_person(p_actor), p_org, p_login, p_role
  );
  perform threatlint_private.svc_confirm_grant(
    p_actor, p_org, p_role, p_invitation => (v_invited ->> 'id')::uuid
  );
  return v_invited;
end
$$;

-- A higher role is confirmed by threatlint_svc_confirm_member after it, as on the desktop. Answers null, in
-- place of nothing: the Edge Function takes an empty answer for one that was cut off.
create or replace function public.threatlint_svc_set_role(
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
set statement_timeout = '25s'
as $$
begin
  perform threatlint_private.op_set_role(
    threatlint_private.svc_person(p_actor), p_org, p_github_id, p_role
  );
  return null;
end
$$;

-- A higher role is confirmed only for a link that was confirmed before, as in confirm_changed_role (0011).
create or replace function public.threatlint_svc_set_github_role(
  p_actor bigint,
  p_org text,
  p_role text
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
declare
  v_before threatlint_private.github_links;
  v_link jsonb;
begin
  perform threatlint_private.svc_person(p_actor);
  v_before := threatlint_private.require_github_link(p_actor, p_org);
  v_link := threatlint_private.op_set_github_role(p_actor, p_org, p_role);
  if threatlint_private.role_rank(p_role) > threatlint_private.role_rank(v_before.default_role)
      and threatlint_private.confirmed_role(p_link => v_before.id) is not null then
    perform threatlint_private.svc_confirm_grant(p_actor, p_org, p_role, p_link => v_before.id);
  end if;
  return v_link;
end
$$;

-- For the Edge Function threatlint-github-web, after GitHub said that p_actor owns the GitHub organization:
-- threatlint_svc_github_connect (0008), which confirms no link that began with a ticket of the web gateway,
-- for whom that function has checked the person's own sign-in as well.
create or replace function public.threatlint_svc_web_github_connect(
  p_actor bigint,
  p_org text,
  p_app bigint,
  p_installation bigint,
  p_github_org bigint,
  p_login text,
  p_role text
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
declare
  v_link jsonb;
begin
  v_link := threatlint_private.op_github_connect(
    threatlint_private.svc_person(p_actor), p_org, p_app, p_installation, p_github_org, p_login, p_role
  );
  perform threatlint_private.svc_confirm_grant(p_actor, p_org, p_role, p_link => l.id)
    from threatlint_private.github_links l
    where l.org_id = p_org and l.ended_at is null;
  return v_link;
end
$$;

-- ── A function that nobody needs ─────────────────────────────────────────────

-- It gave the web gateway's login every saved secret, sealed. No release of the web app calls it, and only
-- 0005 creates it, which refuses to run since 0009.
drop function if exists public.threatlint_gw_use_integration(bigint, text, uuid, text);

-- ── Grants ───────────────────────────────────────────────────────────────────
--
-- Supabase and PostgreSQL grant every new function to the API roles and to PUBLIC, so that is revoked and
-- the service's are then granted explicitly. The other grants stay as they are.

revoke all on function
  threatlint_private.set_event_app(),
  threatlint_private.integration_change_app(uuid, timestamptz),
  threatlint_private.svc_person(bigint),
  threatlint_private.svc_administrator(bigint, text),
  threatlint_private.svc_confirm_grant(bigint, text, text, uuid, uuid, uuid),
  threatlint_private.last_confirmation(uuid, uuid, uuid, bigint),
  threatlint_private.require_confirmed_configurator(bigint, text),
  threatlint_private.op_integration_history(bigint, text, uuid),
  threatlint_private.op_integrations(bigint, text),
  threatlint_private.op_unconfirmed_members(bigint, text),
  public.threatlint_svc_organization_state(bigint, text),
  public.threatlint_svc_use_integration(bigint, text, uuid, text),
  public.threatlint_svc_save_integration(bigint, text, uuid, integer, jsonb, jsonb),
  public.threatlint_svc_remove_integration(bigint, text, uuid),
  public.threatlint_svc_set_default_integration(bigint, text, uuid),
  public.threatlint_svc_set_organization_model(bigint, text, uuid, bigint),
  public.threatlint_svc_allow_web_model(bigint, text, bigint),
  public.threatlint_svc_confirm_member(bigint, text, bigint, text),
  public.threatlint_svc_add_member(bigint, text, bigint, text, text, text),
  public.threatlint_svc_invite(bigint, text, text, text),
  public.threatlint_svc_set_role(bigint, text, bigint, text),
  public.threatlint_svc_set_github_role(bigint, text, text),
  public.threatlint_svc_web_github_connect(bigint, text, bigint, bigint, bigint, text, text)
  from public, anon, authenticated, service_role, threatlint_gateway;

-- Never to the gateway: p_actor would be only a name.
grant execute on function
  public.threatlint_svc_organization_state(bigint, text),
  public.threatlint_svc_use_integration(bigint, text, uuid, text),
  public.threatlint_svc_save_integration(bigint, text, uuid, integer, jsonb, jsonb),
  public.threatlint_svc_remove_integration(bigint, text, uuid),
  public.threatlint_svc_set_default_integration(bigint, text, uuid),
  public.threatlint_svc_set_organization_model(bigint, text, uuid, bigint),
  public.threatlint_svc_allow_web_model(bigint, text, bigint),
  public.threatlint_svc_confirm_member(bigint, text, bigint, text),
  public.threatlint_svc_add_member(bigint, text, bigint, text, text, text),
  public.threatlint_svc_invite(bigint, text, text, text),
  public.threatlint_svc_set_role(bigint, text, bigint, text),
  public.threatlint_svc_set_github_role(bigint, text, text),
  public.threatlint_svc_web_github_connect(bigint, text, bigint, bigint, bigint, text, text)
  to service_role;

insert into threatlint_private.schema_version (version) values ('0013')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 to 0012 assert of their own functions also holds
-- with those of this migration: who may execute what, security definer with a fixed search_path, and a
-- trigger that fires always. And no function of the gateway may lead to what only the person's own sign-in
-- opens.

do $$
declare
  v_role text;
  v_bad text;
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

  select string_agg(p.proname, ', ' order by p.proname) into v_bad
    from pg_proc p
    where p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_gw\_%'
      and p.prosrc ~ '(op_allow_web_model|op_confirm_member|svc_\w+)';
  if v_bad is not null then
    raise exception 'Verification failed: the web gateway may allow a model or confirm somebody with %', v_bad;
  end if;

  -- (pg_trigger.tgtype: 1 row, 2 before, 4 insert; tgenabled 'A': always.)
  if not exists (
    select 1 from pg_trigger g
    where g.tgrelid = 'threatlint_private.events'::regclass
      and g.tgfoid = 'threatlint_private.set_event_app()'::regprocedure
      and g.tgenabled = 'A' and g.tgtype::integer = 1 | 2 | 4
  ) then
    raise exception 'Verification failed: the trigger that says which app an event came from is missing';
  end if;
end
$$;
