-- Requests for a confirmation, in a Supabase project (the contract:
-- deploy/supabase/organizations-contract.md, section 19).
--
-- Apply it as the project's postgres role, after 0012 and in the same way: in the Dashboard SQL
-- editor, or with the Supabase MCP apply_migration (each runs it as one transaction). With psql, run
-- it as one transaction that stops at the first error:
-- psql --single-transaction -v ON_ERROR_STOP=1 -f <file>.
-- It can be applied again, and 0002 and 0006 to 0012 can still be applied again after it. It replaces no
-- function and changes no saved row. Its tables refer to organizations, so the first time it waits for a
-- request that is changing one.
--
-- Since 0011 and 0012 a change of an organization's connections or model, and the confirmation of a
-- member, need a person who is signed in to this project. The web app's server is not. With this
-- migration it can ask: it keeps a request here, and the person answers it on the confirmation page, a
-- page on a host of its own (web/confirm) where they sign in themselves. Both apps ask in this way.
--
-- 1. The gateway may ask, read how a request stands, and take it back. Nothing else: only a signed-in
-- person reads what a request says and confirms it, and only the one who asked. What runs then is the
-- operation that there was before (0005, 0009, 0011), with the rule of 0012.
--
-- 2. Whoever asks may have been changed by somebody who took over the server. So the page and the
-- database want more than a yes (confirmation_asks): what decides where something goes is typed again,
-- whole, and what widens something is ticked. op_confirm refuses without it, whatever the page does.
--
-- What the page shows of a request is written by whoever asked, too. So a value has the form that the
-- app's own form gives it (confirmation_field_fits), and none may say the host that is to be typed. The
-- page takes out the rest, and other spellings (confirmation-words.js).
--
-- 3. A secret is never part of a request. It is typed on the page, sealed by the Edge Function
-- threatlint-credentials-page, and handed over together with the answer.
--
-- It follows the rules of 0004 to 0012: a person is their GitHub number; every rule is written once as
-- threatlint_private.op_*(p_actor bigint, ...), with a wrapper public.threatlint_* for a signed-in person
-- (EXECUTE for authenticated) and public.threatlint_gw_* for the web gateway (EXECUTE for
-- threatlint_gateway); no API role reads a table; nothing is deleted; a refusal is raised as
-- '<code>: <text>' with 0004's codes.
--
-- What it creates, all in threatlint_private: confirmation_requests, confirmation_request_values,
-- confirmation_answers.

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
  -- While the project is busy this fails, and nothing was changed.
  perform set_config('lock_timeout', '5s', true);
end
$$;

-- ── Tables ───────────────────────────────────────────────────────────────────

-- What a person asked to have confirmed. on_web says that the web gateway asked in their name. How long
-- a request counts is a rule (confirmation_lasts).
create table if not exists threatlint_private.confirmation_requests (
  id uuid primary key default gen_random_uuid(),
  org_id text not null references threatlint_private.organizations (id),
  kind text not null,
  asked_by bigint not null check (asked_by > 0),
  on_web boolean not null,
  asked_at timestamptz not null default now()
);
create index if not exists confirmation_requests_recent_idx
  on threatlint_private.confirmation_requests (org_id, asked_at desc);

-- The values of a request, one row for each (confirmation_kind names them).
create table if not exists threatlint_private.confirmation_request_values (
  request_id uuid not null references threatlint_private.confirmation_requests (id),
  name text not null,
  value text not null,
  primary key (request_id, name)
);

-- The one answer that a request gets. Without a row it waits, or is too old.
create table if not exists threatlint_private.confirmation_answers (
  request_id uuid primary key references threatlint_private.confirmation_requests (id),
  confirmed boolean not null,
  answered_by bigint not null check (answered_by > 0),
  answered_at timestamptz not null default now()
);

-- ── No deletes ───────────────────────────────────────────────────────────────

-- As in 0004: row level security on (no policy: only the functions below read these tables), and triggers
-- that refuse DELETE, TRUNCATE and UPDATE, as no row of them ever changes. Each fires always.
do $$
declare
  v_guard record;
begin
  for v_guard in
    select t.name as tbl, t.name || g.suffix as trg, g.fires
    from (values ('confirmation_requests'), ('confirmation_request_values'), ('confirmation_answers'))
        as t(name)
      cross join (values
        ('_no_delete', 'before delete on %s for each row'),
        ('_no_truncate', 'before truncate on %s for each statement'),
        ('_append_only', 'before update on %s for each row')
      ) as g(suffix, fires)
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

-- ── What can be asked ────────────────────────────────────────────────────────

-- How long a request can be confirmed.
create or replace function threatlint_private.confirmation_lasts()
returns interval
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select interval '15 minutes'
$$;

-- Everything that can be confirmed, in one place; null for a kind that is not known.
--   values    what an app sends, each a text in the form named here (confirmation_value_fits)
--   optional  those of them that may be missing
--   fields    whether 'field.<name>' may be sent too, for each field of the provider
--   keeps     what the database adds as the request is made: choice, the id of the organization's newest
--             choice of a model, and revision, that of the connection it names, or else of that choice.
--             When either is another one at the answer, the request is not confirmed. Without one, no
--             value is kept
--   choices   what the page may send with the answer
create or replace function threatlint_private.confirmation_kind(p_kind text)
returns jsonb
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select v.shape from (values
    ('save_connection', '{
      "values": {"integration": "uuid", "revision": "integer", "provider": "text", "name": "text",
        "enabled": "boolean", "isDefault": "boolean"},
      "optional": [], "fields": true, "keeps": ["choice"],
      "choices": ["typed", "model", "replaceSecret", "makeDefault", "useForOrganization",
        "allowWeb"]}'::jsonb),
    ('remove_connection', '{
      "values": {"integration": "uuid"},
      "optional": [], "fields": false, "keeps": ["revision"],
      "choices": []}'::jsonb),
    ('default_connection', '{
      "values": {"integration": "uuid"},
      "optional": [], "fields": false, "keeps": ["revision"],
      "choices": ["makeDefault"]}'::jsonb),
    ('choose_model', '{
      "values": {"integration": "uuid"},
      "optional": ["integration"], "fields": false, "keeps": ["choice", "revision"],
      "choices": ["useForOrganization", "allowWeb"]}'::jsonb),
    ('allow_web_model', '{
      "values": {},
      "optional": [], "fields": false, "keeps": ["choice", "revision"],
      "choices": ["allowWeb"]}'::jsonb),
    ('confirm_member', '{
      "values": {"member": "bigint", "role": "text"},
      "optional": [], "fields": false, "keeps": [],
      "choices": ["typed"]}'::jsonb)
  ) as v(kind, shape)
  where v.kind = p_kind
$$;

-- Whether a value has the form that confirmation_kind or confirmation_field_fits names. A text is one line
-- without hidden characters, as clean_text leaves it, of at most 200 characters unless p_most says more, so
-- a request stays small. Whether it can be done is judged by the operation that runs later.
create or replace function threatlint_private.confirmation_value_fits(
  p_form text,
  p_value text,
  p_most integer default 200
)
returns boolean
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case p_form
    when 'uuid' then p_value ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
    when 'integer' then p_value ~ '^(0|[1-9][0-9]{0,8})$'
    when 'bigint' then p_value ~ '^[1-9][0-9]{0,17}$'
    when 'boolean' then p_value in ('true', 'false')
    when 'model' then p_value ~ '^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,199}$'
    else p_value !~ '[\u2028\u2029]'
      and threatlint_private.clean_text(p_value, p_most) is not distinct from p_value
  end
$$;

-- Whether the app's form could send this value for a field of a provider: one of its choices
-- (integration-providers.cjs has the same), the ID of a model, an address as a browser writes it (no
-- letter beyond ASCII, and a host of letters, digits, '.', '-' and '_' or a number in brackets, so a host
-- has one spelling and is one word), or a text. The page takes any text as the ID of a model: there a
-- person chooses it, and here whoever has the gateway may write it.
create or replace function threatlint_private.confirmation_field_fits(
  p_provider text,
  p_field text,
  p_value text
)
returns boolean
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case p_field
    when 'effort' then p_value = any (case p_provider
      when 'gemini' then array['low', 'medium', 'high']
      when 'openai' then array['low', 'medium', 'high', 'xhigh']
      when 'grok' then array['low', 'medium', 'high', 'xhigh']
      else array['low', 'medium', 'high', 'xhigh', 'max']
    end)
    when 'family' then p_value in ('claude', 'other')
    when 'signIn' then p_value in ('pat', 'entra-password')
    when 'model' then threatlint_private.confirmation_value_fits('model', p_value)
    when 'triageQuery' then threatlint_private.confirmation_value_fits('text', p_value, 1000)
    else case when p_field in ('baseUrl', 'instance', 'repositoryUrl')
      then char_length(p_value) <= 1000 and p_value !~ '[^\x21-\x7e]'
        and p_value ~* '^https?://([a-z0-9._-]+|\[[0-9a-f:.]+\])(:[0-9]+)?([/?#]|$)'
      else threatlint_private.confirmation_value_fits('text', p_value, 300)
    end
  end
$$;

-- A text as somebody reads it who looks for a host in it: other forms of a letter or a full stop are
-- that one, and what cannot be seen is not there.
create or replace function threatlint_private.confirmation_seen(p_value text)
returns text
language sql
immutable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select lower(regexp_replace(regexp_replace(
    normalize(p_value, nfkc),
    '[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e0fff]',
    '', 'g'
  ), '\u3002', '.', 'g'))
$$;

-- ── Helpers: one request ─────────────────────────────────────────────────────

-- The request, for the person who asked (in p_org, when it is given). Anybody else, and another
-- organization, is told what is told of one that does not exist.
create or replace function threatlint_private.require_confirmation(
  p_actor bigint,
  p_request uuid,
  p_org text default null
)
returns threatlint_private.confirmation_requests
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_row threatlint_private.confirmation_requests;
begin
  select * into v_row from threatlint_private.confirmation_requests r
    where r.id = p_request and r.asked_by = p_actor and (p_org is null or r.org_id = p_org);
  if not found then
    perform threatlint_private.refuse('not_found', 'this request for a confirmation is not there');
  end if;
  return v_row;
end
$$;

-- How a request stands: 'waiting', 'confirmed', 'declined' or 'expired'.
create or replace function threatlint_private.confirmation_state_of(p_request uuid)
returns text
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case
    when a.confirmed then 'confirmed'
    when not a.confirmed then 'declined'
    when r.asked_at + threatlint_private.confirmation_lasts() <= now() then 'expired'
    else 'waiting'
  end
  from threatlint_private.confirmation_requests r
    left join threatlint_private.confirmation_answers a on a.request_id = r.id
  where r.id = p_request
$$;

-- What everybody who asks about a request gets: {id, kind, state, until}.
create or replace function threatlint_private.confirmation_entry(p_request uuid)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'id', r.id,
    'kind', r.kind,
    'state', threatlint_private.confirmation_state_of(r.id),
    'until', r.asked_at + threatlint_private.confirmation_lasts()
  )
  from threatlint_private.confirmation_requests r
  where r.id = p_request
$$;

-- The values of a request: {<name>: <text>}.
create or replace function threatlint_private.confirmation_values(p_request uuid)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select coalesce(jsonb_object_agg(v.name, v.value), '{}'::jsonb)
  from threatlint_private.confirmation_request_values v
  where v.request_id = p_request
$$;

-- The connection that a request is about: the one it names, or that of the choice that was the
-- organization's model when it was made; null when it is about none.
create or replace function threatlint_private.confirmation_integration(p_request uuid)
returns uuid
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case
    when r.kind = 'allow_web_model' then (
      select m.integration_id from threatlint_private.organization_models m
      where m.org_id = r.org_id and m.id = (v.kept ->> 'choice')::bigint
    )
    else (v.kept ->> 'integration')::uuid
  end
  from threatlint_private.confirmation_requests r
    cross join lateral (select threatlint_private.confirmation_values(r.id) as kept) v
  where r.id = p_request
$$;

-- Whether what a request keeps (confirmation_kind) is another one by now. Then it is not confirmed.
create or replace function threatlint_private.confirmation_changed(p_request uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select (
      threatlint_private.confirmation_kind(r.kind) -> 'keeps' ? 'choice'
      and (threatlint_private.newest_organization_model(r.org_id)).id::text
        is distinct from (v.kept ->> 'choice')
    ) or (
      v.kept ? 'revision'
      and coalesce((
        select i.revision from threatlint_private.integrations i
        where i.id = threatlint_private.confirmation_integration(r.id)
          and i.org_id = r.org_id and i.deleted_at is null
      ), 0)::text <> v.kept ->> 'revision'
    )
  from threatlint_private.confirmation_requests r
    cross join lateral (select threatlint_private.confirmation_values(r.id) as kept) v
  where r.id = p_request
$$;

-- A person as the page names them: {githubId, login}. The username is the one that GitHub gave when they
-- signed in to this project. That of people may come from the gateway, for any account (op_sync_person).
-- null for somebody who never signed in here.
create or replace function threatlint_private.confirmation_person(p_github_id bigint)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
  select case when p_github_id is not null then jsonb_build_object(
    'githubId', p_github_id,
    'login', (
      select lower(coalesce(
        i.identity_data ->> 'preferred_username', i.identity_data ->> 'user_name'
      ))
      from auth.identities i
      where i.provider = 'github' and i.provider_id = p_github_id::text
      order by i.updated_at desc
      limit 1
    )
  ) end
$$;

-- What a request does to its connection: {id, provider, name, enabled, isDefault, fields, before,
-- savedSecrets, isModel}, or null when it has none. Of a save, before is what is saved now ({name,
-- enabled, isDefault, fields}, null for a new connection) and the rest what it will be. Of anything else
-- it is the connection as it is saved, and before is null. savedSecrets are the names of the secrets it
-- has, and isModel says that it is the organization's model.
create or replace function threatlint_private.confirmation_connection(p_request uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_request threatlint_private.confirmation_requests;
  v_values jsonb := threatlint_private.confirmation_values(p_request);
  v_integration uuid := threatlint_private.confirmation_integration(p_request);
  v_saved jsonb;
  v_now jsonb;
  v_common jsonb;
begin
  select * into strict v_request from threatlint_private.confirmation_requests r
    where r.id = p_request;
  select threatlint_private.integration_entry(i.id) into v_saved
    from threatlint_private.integrations i
    where i.id = v_integration and i.org_id = v_request.org_id and i.deleted_at is null;
  if v_saved is not null then
    v_now := jsonb_build_object(
      'name', v_saved -> 'name', 'enabled', v_saved -> 'enabled',
      'isDefault', v_saved -> 'isDefault', 'fields', v_saved -> 'fields'
    );
  end if;
  v_common := jsonb_build_object(
    'savedSecrets', (
      select coalesce(jsonb_agg(s.name order by s.name collate "C"), '[]'::jsonb)
      from jsonb_object_keys(coalesce(v_saved -> 'secrets', '{}'::jsonb)) s(name)
    ),
    'isModel', coalesce(
      (threatlint_private.newest_organization_model(v_request.org_id)).integration_id = v_integration,
      false
    )
  );
  if v_request.kind = 'save_connection' then
    return jsonb_build_object(
      'id', v_integration,
      'provider', v_values -> 'provider',
      'name', v_values -> 'name',
      'enabled', (v_values ->> 'enabled')::boolean,
      'isDefault', (v_values ->> 'isDefault')::boolean,
      'fields', (
        select coalesce(jsonb_object_agg(substr(f.key, 7), f.value), '{}'::jsonb)
        from jsonb_each(v_values) f where f.key like 'field.%'
      ),
      'before', v_now
    ) || v_common;
  end if;
  if v_saved is null then
    return null;
  end if;
  return jsonb_build_object(
    'id', v_integration, 'provider', v_saved -> 'provider', 'before', null
  ) || v_now || v_common;
end
$$;

-- What the page has to ask before a request is confirmed, and op_confirm refuses it without:
--   typed         what is entered whole, and has to be what the request says: each part of an address
--                 that is new or changed, or the account of a member
--   required      ticks without which it is refused. Everything that widens something has one
--   offered       ticks that may be given too. allowWeb only for the connection that is the
--                 organization's model afterwards
--   needsSecret   the saved secret ends with this save (its address changed), so it is entered again
--   choosesModel  the page may choose the model, as the app sent none
-- p_new_secret says that a secret was entered. Then replaceSecret is required when the connection would
-- keep the one it has.
create or replace function threatlint_private.confirmation_asks(p_request uuid, p_new_secret boolean)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_request threatlint_private.confirmation_requests;
  v_connection jsonb := threatlint_private.confirmation_connection(p_request);
  v_provider jsonb;
  v_before jsonb;
  v_fields jsonb;
  v_allowed boolean;
  v_is_model boolean := coalesce((v_connection -> 'isModel')::boolean, false);
  v_is_new boolean;
  v_kept integer;
  v_typed jsonb := '[]'::jsonb;
  v_required text[] := array[]::text[];
  v_offered text[] := array[]::text[];
  v_needs_secret boolean := false;
  v_chooses_model boolean := false;
begin
  select * into strict v_request from threatlint_private.confirmation_requests r
    where r.id = p_request;
  v_allowed := coalesce(
    (threatlint_private.web_model_permission(v_request.org_id)).allowed, false
  );
  case v_request.kind
    when 'confirm_member' then
      v_typed := '["member"]'::jsonb;
    when 'default_connection' then
      v_required := array['makeDefault'];
    when 'allow_web_model' then
      v_required := array['allowWeb'];
    when 'choose_model' then
      if threatlint_private.confirmation_values(p_request) ? 'integration' then
        v_required := array['useForOrganization'];
        if not (v_is_model and v_allowed) then
          v_offered := array['allowWeb'];
        end if;
      end if;
    when 'save_connection' then
      v_provider := threatlint_private.integration_provider(v_connection ->> 'provider');
      v_before := coalesce(v_connection #> '{before,fields}', '{}'::jsonb);
      v_fields := v_connection -> 'fields';
      select coalesce(jsonb_agg(a.name order by a.position), '[]'::jsonb) into v_typed
        from jsonb_array_elements_text(v_provider -> 'address') with ordinality a(name, position)
        where v_fields ? a.name and (v_before ->> a.name) is distinct from (v_fields ->> a.name);
      select count(*) into v_kept
        from jsonb_array_elements_text(v_connection -> 'savedSecrets') s(name)
        where v_provider -> 'secrets' ? s.name
          and not threatlint_private.integration_fields_differ(
            v_provider -> 'secrets' -> s.name, v_before, v_fields
          );
      v_is_new := p_new_secret or (
        v_connection #> '{before,fields}' is not null
        and threatlint_private.integration_fields_differ(v_provider -> 'address', v_before, v_fields)
      );
      v_needs_secret := not p_new_secret and v_kept = 0
        and jsonb_array_length(v_connection -> 'savedSecrets') > 0;
      v_chooses_model := v_provider -> 'fields' ? 'model' and not v_fields ? 'model';
      if p_new_secret and v_kept > 0 then
        v_required := v_required || 'replaceSecret'::text;
      end if;
      if (v_connection -> 'enabled')::boolean then
        if (v_connection -> 'isDefault')::boolean
            and not coalesce((v_connection #> '{before,isDefault}')::boolean, false) then
          v_offered := v_offered || 'makeDefault'::text;
        end if;
        if v_provider ->> 'kind' = 'model' then
          if not v_is_model then
            v_offered := v_offered || 'useForOrganization'::text;
          elsif v_is_new then
            v_required := v_required || 'useForOrganization'::text;
          end if;
          if not v_is_model or v_is_new or not v_allowed then
            v_offered := v_offered || 'allowWeb'::text;
          end if;
        end if;
      end if;
    else
      null;
  end case;
  return jsonb_build_object(
    'typed', v_typed,
    'required', to_jsonb(v_required),
    'offered', to_jsonb(v_offered),
    'needsSecret', v_needs_secret,
    'choosesModel', v_chooses_model
  );
end
$$;

-- ── Operations: asking ───────────────────────────────────────────────────────

-- Keeps a request of p_actor about p_org, for 15 minutes: {id, kind, state, until}. A confirmed
-- administrator, and one who does not depend on GitHub for a member, as for what runs later. p_values are
-- texts ({<name>: <text>}). A name that the kind does not have is refused, so no secret is ever kept here,
-- and no refusal repeats what was sent. A save has to start from the connection as it is now: the page
-- describes the change from that one. A field that stays as it is saved is not judged again.
--
-- As the rows stay for good, an organization gets as many requests in a day, answered or not, as it may
-- make changes of its configuration (0005). What the gateway asked for counts apart from what people asked
-- for who are signed in, so it uses up nobody's share but its own. And a removal, or the choice of no
-- model while there is one, is never refused to a signed-in person for the day, so a secret can always be
-- withdrawn (0005): they get 20 in 15 minutes that they do not confirm, and what they confirm is there
-- only once. Without a model there is none to withdraw, and that choice counts like any other request.
create or replace function threatlint_private.op_request_confirmation(
  p_actor bigint,
  p_org text,
  p_kind text,
  p_values jsonb
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  c_most constant integer := 20;
  v_kind jsonb := threatlint_private.confirmation_kind(p_kind);
  v_values jsonb := p_values;
  v_provider jsonb;
  v_on_web constant boolean := threatlint_private.request_role() <> 'authenticated';
  v_withdraws boolean;
  v_daily integer;
  v_newest threatlint_private.organization_models;
  v_integration uuid;
  v_id uuid;
  v_saved jsonb;
  v_typed jsonb;
begin
  perform threatlint_private.check_actor(p_actor);
  -- It locks the organization's row, so requests follow each other and their number is exact.
  perform threatlint_private.require_administrator(p_actor, p_org);
  perform threatlint_private.require_confirmed_role(p_actor, p_org);
  if v_kind is null then
    perform threatlint_private.refuse('invalid', 'this kind of confirmation is not known');
  end if;
  if p_kind = 'confirm_member' then
    perform threatlint_private.require_lasting_administrator(p_actor, p_org);
  end if;

  if jsonb_typeof(p_values) is distinct from 'object' then
    perform threatlint_private.refuse('invalid', 'the values of this request are texts');
  end if;
  if exists (select 1 from jsonb_each(p_values) v where jsonb_typeof(v.value) <> 'string') then
    perform threatlint_private.refuse('invalid', 'the values of this request are texts');
  end if;
  if (v_kind -> 'fields')::boolean then
    v_provider := threatlint_private.integration_provider(p_values ->> 'provider');
    if v_provider is null then
      perform threatlint_private.refuse('invalid', 'this provider is not known');
    end if;
  end if;
  if exists (
    select 1 from jsonb_object_keys(p_values) k(name)
    where not v_kind -> 'values' ? k.name
      and not (
        (v_kind -> 'fields')::boolean and k.name like 'field.%'
        and v_provider -> 'fields' ? substr(k.name, 7)
      )
  ) then
    perform threatlint_private.refuse('invalid',
      'this request has no value of that name; a secret is entered on the confirmation page only');
  end if;
  if exists (
    select 1 from jsonb_each_text(v_kind -> 'values') w(name, form)
    where case when p_values ? w.name
      then not threatlint_private.confirmation_value_fits(w.form, p_values ->> w.name)
      else not v_kind -> 'optional' ? w.name
    end
  ) then
    perform threatlint_private.refuse('invalid',
      'a value of this request is missing or not in its form');
  end if;
  select threatlint_private.integration_field_values(i.id, i.revision) into v_saved
    from threatlint_private.integrations i
    where i.id = (p_values ->> 'integration')::uuid and i.org_id = p_org and i.deleted_at is null;
  if exists (
    select 1 from jsonb_each_text(p_values) f
    where f.key like 'field.%' and f.value is distinct from (v_saved ->> substr(f.key, 7))
      and not threatlint_private.confirmation_field_fits(
        p_values ->> 'provider', substr(f.key, 7), f.value
      )
  ) then
    perform threatlint_private.refuse('invalid',
      'a value of this request is missing or not in its form');
  end if;

  v_newest := threatlint_private.newest_organization_model(p_org);
  v_withdraws := not v_on_web and (
    p_kind = 'remove_connection' or (
      p_kind = 'choose_model' and not p_values ? 'integration'
      and v_newest.integration_id is not null
    )
  );
  v_daily := (threatlint_private.settings_row()).config_changes_per_org_per_day;
  if not v_withdraws and (
    select count(*) from threatlint_private.confirmation_requests r
    where r.org_id = p_org and r.on_web = v_on_web and r.asked_at > now() - interval '1 day'
  ) >= v_daily then
    perform threatlint_private.refuse('limit',
      'this organization asked for ' || v_daily
        || ' confirmations in the last day; try again tomorrow');
  end if;
  if (
    select count(*) from threatlint_private.confirmation_requests r
    where r.org_id = p_org and r.asked_by = p_actor and r.on_web = v_on_web
      and r.asked_at > now() - threatlint_private.confirmation_lasts()
      and not exists (
        select 1 from threatlint_private.confirmation_answers a
        where a.request_id = r.id and (a.confirmed or not v_withdraws)
      )
  ) >= c_most then
    perform threatlint_private.refuse('limit', case when v_withdraws
      then 'you asked for ' || c_most
        || ' confirmations in the last 15 minutes and confirmed none of them; confirm one, or wait'
      else 'you already have ' || c_most
        || ' requests waiting in this organization, the most there may be; confirm or cancel one first'
    end);
  end if;

  v_integration := case when v_kind -> 'values' ? 'integration'
    then (p_values ->> 'integration')::uuid else v_newest.integration_id end;
  if p_kind = 'save_connection' and (p_values ->> 'revision')::integer <> coalesce((
    select i.revision from threatlint_private.integrations i
    where i.id = v_integration and i.org_id = p_org and i.deleted_at is null
  ), 0) then
    perform threatlint_private.refuse('conflict', 'this connection was changed after you opened it');
  end if;
  if v_kind -> 'keeps' ? 'revision' and v_integration is not null then
    v_values := v_values || jsonb_build_object('revision', (
      threatlint_private.require_integration(p_org, v_integration)
    ).revision::text);
  end if;
  if v_kind -> 'keeps' ? 'choice' and v_newest.id is not null then
    v_values := v_values || jsonb_build_object('choice', v_newest.id::text);
  end if;
  insert into threatlint_private.confirmation_requests (org_id, kind, asked_by, on_web)
    values (p_org, p_kind, p_actor, v_on_web)
    returning id into v_id;
  insert into threatlint_private.confirmation_request_values (request_id, name, value)
    select v_id, v.key, v.value from jsonb_each_text(v_values) v;

  -- The host of an address that has to be typed is in no value that was sent for the page to show. One
  -- without a dot or colon is a plain word, and the page hides that itself, as it does the other parts of
  -- an address, and a host that is spelled in a way that only a browser reads. The API of a GHE.com is
  -- typed as its web address too, so that one, without 'api.', is looked for. A field that stays as it is
  -- saved is the library's own: SonarQube and its repositories may well be on one host.
  if p_kind = 'save_connection' then
    v_typed := threatlint_private.confirmation_asks(v_id, false) -> 'typed';
    if exists (
      select 1
      from jsonb_array_elements_text(v_typed) t(name)
        cross join lateral (
          select regexp_replace(lower(substring(p_values ->> ('field.' || t.name)
            from '(?i)^https?://(\[[^]]*\]|[^/?#:]+)')), '^api\.(.+\.ghe\.com)$', '\1') as host
        ) h
        cross join jsonb_each_text(p_values) v
      where h.host ~ '[.:]'
        and strpos(threatlint_private.confirmation_seen(v.value), h.host) > 0
        and not (v.key like 'field.%' and (
          v_typed ? substr(v.key, 7)
          or v.value is not distinct from (v_saved ->> substr(v.key, 7))
        ))
    ) then
      perform threatlint_private.refuse('invalid',
        'a value of this request says the address that is entered on the confirmation page');
    end if;
  end if;
  return threatlint_private.confirmation_entry(v_id);
end
$$;

-- How a request stands, for the member of p_org who asked: {id, kind, state, until}.
create or replace function threatlint_private.op_confirmation_state(
  p_actor bigint,
  p_org text,
  p_request uuid
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  perform threatlint_private.check_actor(p_actor);
  perform threatlint_private.member_role(p_actor, p_org);
  return threatlint_private.confirmation_entry(
    (threatlint_private.require_confirmation(p_actor, p_request, p_org)).id
  );
end
$$;

-- Takes a request back, for whoever asked, and answers how it stands then. One that has its answer, or is
-- too old, stays as it is.
create or replace function threatlint_private.op_decline_confirmation(
  p_actor bigint,
  p_org text,
  p_request uuid
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_id uuid;
begin
  perform threatlint_private.check_actor(p_actor);
  -- It waits for an answer that is being given (op_confirm).
  perform threatlint_private.member_role(p_actor, p_org, 'share');
  v_id := (threatlint_private.require_confirmation(p_actor, p_request, p_org)).id;
  if threatlint_private.confirmation_state_of(v_id) = 'waiting' then
    insert into threatlint_private.confirmation_answers (request_id, confirmed, answered_by)
      values (v_id, false, p_actor)
      on conflict (request_id) do nothing;
  end if;
  return threatlint_private.confirmation_entry(v_id);
end
$$;

-- ── Operations: the confirmation page ────────────────────────────────────────

-- What the page shows of a request, for the person who asked:
--   {id, kind, state, until, askedAt, onWeb, answered, changed, asks: {savedSecret, newSecret},
--    organization, person, connection, member, model}
-- answered is {at, connection} of a request that has its answer, with the name of the connection it was
-- about or null, and else null. changed says that a waiting one cannot be confirmed any more
-- (confirmation_changed). asks is confirmation_asks for an answer without a new secret and for one with
-- it. A person is confirmation_person. organization is {id, name, createdBy, createdAt, members, first,
-- others}: first, that this person never confirmed anything there, and others, {name, deletedAt} of the
-- other organizations that they are or were in, the earliest first, with at most 20 that there are and 20
-- that were deleted. The gateway can make an organization, add the person to it, and take them out of
-- their own or delete that, so all of them are named, and the page says which look like this one. One
-- that they never accepted is not theirs: anybody could name it like this one. member is {role, since,
-- addedBy, addedAt} of the member to confirm, without the account, which is typed. role is the one that
-- this request confirms, and member is null when the person does not have it now: whoever asks could
-- change the role after it was read. since is null when the role is confirmed already. model is the
-- organization's model now: {integration, provider, name, fields, allowedOnWeb}, or null.
create or replace function threatlint_private.op_confirmation(p_actor bigint, p_request uuid)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_request threatlint_private.confirmation_requests;
  v_values jsonb;
  v_account bigint;
  v_member jsonb;
  v_model jsonb;
begin
  perform threatlint_private.check_actor(p_actor);
  v_request := threatlint_private.require_confirmation(p_actor, p_request);
  perform threatlint_private.member_role(p_actor, v_request.org_id);

  v_values := threatlint_private.confirmation_values(v_request.id);
  if v_request.kind = 'confirm_member' then
    v_account := (v_values ->> 'member')::bigint;
    select jsonb_build_object(
        'role', v_values -> 'role',
        'since', (
          select u.value -> 'since' from jsonb_array_elements(
            threatlint_private.op_unconfirmed_members(p_actor, v_request.org_id) -> 'people'
          ) u
          where (u.value #>> '{person,githubId}')::bigint = v_account
        ),
        'addedBy', threatlint_private.confirmation_person(coalesce(m.added_by, i.invited_by)),
        'addedAt', m.added_at
      ) into v_member
      from threatlint_private.memberships m
        left join threatlint_private.invitations i on i.id = m.invitation_id
      where m.org_id = v_request.org_id and m.github_id = v_account
        and m.role = v_values ->> 'role'
        and m.ended_at is null and m.accepted_at is not null;
  end if;

  select jsonb_build_object(
      'integration', c.saved -> 'id',
      'provider', c.saved -> 'provider',
      'name', c.saved -> 'name',
      'fields', c.saved -> 'fields',
      'allowedOnWeb', coalesce(
        (threatlint_private.web_model_permission(v_request.org_id)).allowed, false
      )
    ) into v_model
    from (
      select threatlint_private.integration_entry(n.integration_id) as saved
      from threatlint_private.newest_organization_model(v_request.org_id) n
    ) c
    where c.saved is not null;

  return threatlint_private.confirmation_entry(v_request.id) || (
    select jsonb_build_object(
      'askedAt', v_request.asked_at,
      'onWeb', v_request.on_web,
      'answered', (
        select jsonb_build_object('at', a.answered_at, 'connection', coalesce(
          v_values ->> 'name',
          (
            select n.name from threatlint_private.integrations i
              join threatlint_private.integration_revisions n
                on n.integration_id = i.id and n.revision = i.revision
            where i.id = threatlint_private.confirmation_integration(v_request.id)
              and i.org_id = v_request.org_id
          )
        ))
        from threatlint_private.confirmation_answers a where a.request_id = v_request.id
      ),
      'changed', threatlint_private.confirmation_state_of(v_request.id) = 'waiting'
        and threatlint_private.confirmation_changed(v_request.id),
      'asks', jsonb_build_object(
        'savedSecret', threatlint_private.confirmation_asks(v_request.id, false),
        'newSecret', threatlint_private.confirmation_asks(v_request.id, true)
      ),
      'organization', jsonb_build_object(
        'id', o.id,
        'name', o.name,
        'createdBy', threatlint_private.confirmation_person(o.created_by),
        'createdAt', o.created_at,
        'members', (
          select count(*) from threatlint_private.memberships m
          where m.org_id = o.id and m.ended_at is null and m.accepted_at is not null
        ),
        'first', not exists (
          select 1 from threatlint_private.confirmation_answers a
            join threatlint_private.confirmation_requests r on r.id = a.request_id
          where r.org_id = o.id and a.confirmed and a.answered_by = p_actor
        ),
        'others', (
          select coalesce(jsonb_agg(
            jsonb_build_object('name', b.name, 'deletedAt', b.deleted_at) order by b.since, b.id
          ), '[]'::jsonb)
          from (
            select e.id, e.name, e.deleted_at, min(m.added_at) as since,
              row_number() over (
                partition by e.deleted_at is null order by min(m.added_at), e.id
              ) as place
            from threatlint_private.memberships m
              join threatlint_private.organizations e on e.id = m.org_id
            where m.github_id = p_actor and m.accepted_at is not null and e.id <> o.id
            group by e.id, e.name, e.deleted_at
          ) b
          where b.place <= 20
        )
      ),
      'person', threatlint_private.confirmation_person(p_actor),
      'connection', threatlint_private.confirmation_connection(v_request.id),
      'member', v_member,
      'model', v_model
    )
    from threatlint_private.organizations o
    where o.id = v_request.org_id
  );
end
$$;

-- Confirms a request and does what it says, all or nothing: the state. The person who asked, signed in,
-- with a confirmed role as administrator (0012). p_choices holds what the page asked for
-- (confirmation_asks): {typed: {<name>: <text>}, model: <text>, <tick>: <boolean>}; p_secrets {<name>:
-- <sealed value>}, for a connection that is saved. What is missing, wrong or was not asked for is invalid.
-- A request that has its answer is not confirmed again, and one that is too old, or whose connection or
-- choice of a model was changed since, is a conflict.
create or replace function threatlint_private.op_confirm(
  p_actor bigint,
  p_request uuid,
  p_choices jsonb,
  p_secrets jsonb
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_request threatlint_private.confirmation_requests;
  v_kind jsonb;
  v_values jsonb;
  v_state text;
  v_choices jsonb := coalesce(p_choices, '{}'::jsonb);
  v_secrets jsonb := coalesce(p_secrets, '{}'::jsonb);
  v_integration uuid;
  v_connection jsonb;
  v_asks jsonb;
  v_wanted jsonb;
  v_ticks text[];
  v_newest threatlint_private.organization_models;
begin
  perform threatlint_private.check_actor(p_actor);
  v_request := threatlint_private.require_confirmation(p_actor, p_request);
  -- It locks the organization's row, so what is read from here on stays as it is.
  perform threatlint_private.require_confirmed_configurator(p_actor, v_request.org_id);
  v_state := threatlint_private.confirmation_state_of(v_request.id);
  if v_state = 'expired' then
    perform threatlint_private.refuse('conflict',
      'this request is older than 15 minutes; ask for it again');
  end if;
  if v_state <> 'waiting' then
    return threatlint_private.confirmation_entry(v_request.id);
  end if;

  v_kind := threatlint_private.confirmation_kind(v_request.kind);
  v_values := threatlint_private.confirmation_values(v_request.id);
  v_integration := threatlint_private.confirmation_integration(v_request.id);
  v_newest := threatlint_private.newest_organization_model(v_request.org_id);
  if threatlint_private.confirmation_changed(v_request.id) then
    perform threatlint_private.refuse('conflict',
      'this connection or the organization model was changed after this was asked for; ask for it again');
  end if;

  if jsonb_typeof(v_choices) <> 'object' or jsonb_typeof(v_secrets) <> 'object' then
    perform threatlint_private.refuse('invalid', 'the answer to this request is not complete');
  end if;
  v_asks := threatlint_private.confirmation_asks(v_request.id, v_secrets <> '{}'::jsonb);
  if exists (
        select 1 from jsonb_each(v_choices) c
        where not v_kind -> 'choices' ? c.key
          or jsonb_typeof(c.value) <> case c.key
            when 'typed' then 'object' when 'model' then 'string' else 'boolean' end
      )
      or (v_choices ? 'model' and not (
        (v_asks -> 'choosesModel')::boolean
        and threatlint_private.confirmation_value_fits('text', v_choices ->> 'model')
      ))
      or (v_request.kind <> 'save_connection' and v_secrets <> '{}'::jsonb) then
    perform threatlint_private.refuse('invalid',
      'the answer has something that this request does not ask for');
  end if;
  select coalesce(jsonb_object_agg(
      t.name, v_values -> (case when t.name = 'member' then t.name else 'field.' || t.name end)
    ), '{}'::jsonb) into v_wanted
    from jsonb_array_elements_text(v_asks -> 'typed') t(name);
  if coalesce(v_choices -> 'typed', '{}'::jsonb) <> v_wanted then
    perform threatlint_private.refuse('invalid', 'what was entered is not what this request says');
  end if;
  select coalesce(array_agg(c.key), array[]::text[]) into v_ticks
    from jsonb_each(v_choices) c where c.value = 'true'::jsonb;
  if exists (
    select 1 from unnest(v_ticks) k(name)
    where not v_asks -> 'required' ? k.name and not v_asks -> 'offered' ? k.name
  ) then
    perform threatlint_private.refuse('invalid',
      'the answer has something that this request does not ask for');
  end if;
  if exists (
    select 1 from jsonb_array_elements_text(v_asks -> 'required') n(name)
    where n.name <> all (v_ticks)
  ) then
    perform threatlint_private.refuse('invalid',
      'this request is confirmed only with everything ticked that it needs');
  end if;
  if (v_asks -> 'needsSecret')::boolean then
    perform threatlint_private.refuse('invalid',
      'the saved secret is not used at another address; enter it again');
  end if;

  case v_request.kind
    when 'save_connection' then
      v_connection := threatlint_private.confirmation_connection(v_request.id);
      perform threatlint_private.op_save_integration(
        p_actor, v_request.org_id, v_integration, (v_values ->> 'revision')::integer,
        jsonb_build_object(
          'provider', v_connection -> 'provider',
          'name', v_connection -> 'name',
          'enabled', v_connection -> 'enabled',
          'isDefault', (v_connection -> 'isDefault')::boolean and (
            coalesce((v_connection #> '{before,isDefault}')::boolean, false)
            or 'makeDefault' = any (v_ticks)
          ),
          'fields', (v_connection -> 'fields') || case when v_choices ? 'model'
            then jsonb_build_object('model', v_choices -> 'model') else '{}'::jsonb end
        ),
        v_secrets
      );
    when 'remove_connection' then
      perform threatlint_private.op_remove_integration(p_actor, v_request.org_id, v_integration);
    when 'default_connection' then
      perform threatlint_private.op_set_default_integration(
        p_actor, v_request.org_id, v_integration
      );
    when 'choose_model' then
      -- None. A connection is chosen below, by its tick.
      if v_integration is null then
        perform threatlint_private.op_set_organization_model(
          p_actor, v_request.org_id, null, v_newest.id
        );
      end if;
    when 'allow_web_model' then
      null;
    when 'confirm_member' then
      perform threatlint_private.op_confirm_member(
        p_actor, v_request.org_id, (v_values ->> 'member')::bigint, v_values ->> 'role'
      );
  end case;

  if 'useForOrganization' = any (v_ticks) then
    perform threatlint_private.op_set_organization_model(
      p_actor, v_request.org_id, v_integration,
      (threatlint_private.newest_organization_model(v_request.org_id)).id
    );
  end if;
  if 'allowWeb' = any (v_ticks) then
    -- op_allow_web_model takes a choice and no connection: it would open the key of another one.
    v_newest := threatlint_private.newest_organization_model(v_request.org_id);
    if v_newest.integration_id is distinct from v_integration then
      perform threatlint_private.refuse('invalid',
        'the web app can be allowed only the organization model');
    end if;
    perform threatlint_private.op_allow_web_model(p_actor, v_request.org_id, v_newest.id);
  elsif v_request.kind = 'save_connection' and v_asks -> 'required' ? 'useForOrganization' then
    -- The model everybody uses has a new key or address. The permission belongs to the choice, which
    -- stays, and would open the new key to the web app.
    perform threatlint_private.op_end_web_model(p_actor, v_request.org_id);
  end if;

  insert into threatlint_private.confirmation_answers (request_id, confirmed, answered_by)
    values (v_request.id, true, p_actor);
  return threatlint_private.confirmation_entry(v_request.id);
end
$$;

-- The saved key of the model service that a waiting request saves again, sealed, so that the page can load
-- the models it can use: what op_use_integration answers for a test, and no computer is recorded as having
-- received it. Only while the address stays the one the key is saved for.
create or replace function threatlint_private.op_confirmation_secrets(p_actor bigint, p_request uuid)
returns jsonb
language plpgsql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_request threatlint_private.confirmation_requests;
  v_connection jsonb;
  v_provider text;
begin
  perform threatlint_private.check_actor(p_actor);
  v_request := threatlint_private.require_confirmation(p_actor, p_request);
  perform threatlint_private.require_confirmed_configurator(p_actor, v_request.org_id);
  if v_request.kind = 'save_connection' then
    v_connection := threatlint_private.confirmation_connection(v_request.id);
    select i.provider into v_provider from threatlint_private.integrations i
      where i.id = (v_connection ->> 'id')::uuid and i.org_id = v_request.org_id
        and i.deleted_at is null;
  end if;
  if threatlint_private.confirmation_state_of(v_request.id) <> 'waiting'
      or v_provider is null
      or v_provider <> v_connection ->> 'provider'
      or threatlint_private.integration_provider(v_provider) ->> 'kind' <> 'model'
      or v_connection -> 'savedSecrets' = '[]'::jsonb
      or (threatlint_private.confirmation_asks(v_request.id, false) -> 'needsSecret')::boolean then
    perform threatlint_private.refuse('invalid',
      'this request has no saved key to use; enter the key');
  end if;
  return threatlint_private.op_use_integration(
    p_actor, v_request.org_id, (v_connection ->> 'id')::uuid, 'test', false
  );
end
$$;

-- ── Wrappers for a signed-in person ──────────────────────────────────────────

create or replace function public.threatlint_request_confirmation(
  p_org text,
  p_kind text,
  p_values jsonb
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_request_confirmation(
    threatlint_private.desktop_actor(), p_org, p_kind, p_values
  )
$$;

create or replace function public.threatlint_confirmation_state(p_org text, p_request uuid)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_confirmation_state(
    threatlint_private.desktop_actor(), p_org, p_request
  )
$$;

create or replace function public.threatlint_decline_confirmation(p_org text, p_request uuid)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_decline_confirmation(
    threatlint_private.desktop_actor(), p_org, p_request
  )
$$;

create or replace function public.threatlint_confirmation(p_request uuid)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_confirmation(threatlint_private.desktop_actor(), p_request)
$$;

create or replace function public.threatlint_confirm(
  p_request uuid,
  p_choices jsonb default '{}'::jsonb,
  p_secrets jsonb default '{}'::jsonb
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_confirm(
    threatlint_private.desktop_actor(), p_request, p_choices, p_secrets
  )
$$;

create or replace function public.threatlint_confirmation_secrets(p_request uuid)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
set statement_timeout = '25s'
as $$
  select threatlint_private.op_confirmation_secrets(threatlint_private.desktop_actor(), p_request)
$$;

-- ── Gateway wrappers ─────────────────────────────────────────────────────────
--
-- Asking, the state, and taking a request back. None says what a request is about, confirms one or gives
-- a secret: the gateway only names a person.

create or replace function public.threatlint_gw_request_confirmation(
  p_actor bigint,
  p_org text,
  p_kind text,
  p_values jsonb
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_request_confirmation(
    threatlint_private.gw_actor(p_actor), p_org, p_kind, p_values
  )
$$;

create or replace function public.threatlint_gw_confirmation_state(
  p_actor bigint,
  p_org text,
  p_request uuid
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_confirmation_state(
    threatlint_private.gw_actor(p_actor), p_org, p_request
  )
$$;

create or replace function public.threatlint_gw_decline_confirmation(
  p_actor bigint,
  p_org text,
  p_request uuid
)
returns jsonb
language sql
volatile
security definer
set search_path = pg_catalog, pg_temp
as $$
  select threatlint_private.op_decline_confirmation(
    threatlint_private.gw_actor(p_actor), p_org, p_request
  )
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
        'confirmation_lasts', 'confirmation_kind', 'confirmation_value_fits', 'confirmation_field_fits',
        'confirmation_seen', 'confirmation_changed', 'confirmation_person', 'require_confirmation',
        'confirmation_state_of', 'confirmation_entry', 'confirmation_values',
        'confirmation_integration', 'confirmation_connection', 'confirmation_asks',
        'op_request_confirmation', 'op_confirmation_state', 'op_decline_confirmation',
        'op_confirmation', 'op_confirm', 'op_confirmation_secrets'
      ))
      or (p.pronamespace = 'public'::regnamespace and p.proname in (
        'threatlint_request_confirmation', 'threatlint_confirmation_state',
        'threatlint_decline_confirmation', 'threatlint_confirmation', 'threatlint_confirm',
        'threatlint_confirmation_secrets', 'threatlint_gw_request_confirmation',
        'threatlint_gw_confirmation_state', 'threatlint_gw_decline_confirmation'
      ))
  loop
    execute format('revoke all on function %s from %s', v_name, v_roles);
  end loop;
  foreach v_name in array array[
    'confirmation_requests', 'confirmation_request_values', 'confirmation_answers'
  ] loop
    execute format('revoke all on table threatlint_private.%I from %s', v_name, v_roles);
  end loop;
end
$$;

grant execute on function public.threatlint_request_confirmation(text, text, jsonb),
  public.threatlint_confirmation_state(text, uuid),
  public.threatlint_decline_confirmation(text, uuid),
  public.threatlint_confirmation(uuid),
  public.threatlint_confirm(uuid, jsonb, jsonb),
  public.threatlint_confirmation_secrets(uuid)
  to authenticated;

grant execute on function public.threatlint_gw_request_confirmation(bigint, text, text, jsonb),
  public.threatlint_gw_confirmation_state(bigint, text, uuid),
  public.threatlint_gw_decline_confirmation(bigint, text, uuid)
  to threatlint_gateway;

insert into threatlint_private.schema_version (version) values ('0013')
on conflict (version) do nothing;

-- ── Verification ─────────────────────────────────────────────────────────────
--
-- Fails the migration (and so undoes it) unless what 0004 to 0012 assert of their own functions and
-- tables also holds with those of this migration: who may execute what, no grant on a private table,
-- security definer with a fixed search_path, the triggers, and no foreign key that cascades. And the
-- gateway has exactly three functions about confirmations.

do $$
declare
  v_role text;
  v_bad text;
  v_no_delete oid := 'threatlint_private.no_delete()'::regprocedure;
  v_tables regclass[] := array[
    'threatlint_private.confirmation_requests', 'threatlint_private.confirmation_request_values',
    'threatlint_private.confirmation_answers'
  ]::regclass[];
  v_of_gateway regprocedure[] := array[
    'public.threatlint_gw_request_confirmation(bigint, text, text, jsonb)',
    'public.threatlint_gw_confirmation_state(bigint, text, uuid)',
    'public.threatlint_gw_decline_confirmation(bigint, text, uuid)'
  ]::regprocedure[];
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
    where p.pronamespace = 'public'::regnamespace
      and p.proname ~ '^threatlint_(gw|svc)_.*confirm(ation|ations|ation_.*)?$'
      and not (p.oid = any (v_of_gateway));
  if v_bad is not null then
    raise exception 'Verification failed: only a signed-in person reads or confirms a request, not %', v_bad;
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

  -- (pg_trigger.tgtype: 1 row, 2 before, 8 delete, 16 update, 32 truncate; tgenabled 'A': always.)
  select string_agg(t::text, ', ' order by t::text)
    into v_bad
    from unnest(v_tables) t
    where not (select c.relrowsecurity from pg_class c where c.oid = t)
      or exists (
        select 1 from unnest(array[1 | 2 | 8, 2 | 32, 1 | 2 | 16]) as wanted(bits)
        where not exists (
          select 1 from pg_trigger g
          where g.tgrelid = t and g.tgfoid = v_no_delete and g.tgenabled = 'A'
            and g.tgtype::integer & wanted.bits = wanted.bits
        )
      );
  if v_bad is not null then
    raise exception 'Verification failed: these tables lack row level security or a trigger refusing DELETE, TRUNCATE or UPDATE that fires always: %', v_bad;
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
