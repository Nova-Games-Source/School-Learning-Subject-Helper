-- Nova Games: shared accounts, sign-in tracking, delete, lockdown.
-- Paste this whole file into Supabase > SQL Editor > New query > Run.
-- Passwords are hashed on the server (bcrypt). Tables are locked; the website can only use the functions below.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.app_users (
  username text primary key,
  pw_hash text not null,
  rec_hash text,
  is_admin boolean not null default false,
  deleted boolean not null default false,
  lockdown_exempt boolean not null default false,
  created_at timestamptz not null default now(),
  last_login timestamptz,
  sign_in_count int not null default 0,
  fail_count int not null default 0,
  locked_until timestamptz
);
create table if not exists public.app_sessions (
  token uuid primary key default gen_random_uuid(),
  username text not null references public.app_users(username) on delete cascade,
  created_at timestamptz not null default now()
);
create table if not exists public.app_config (key text primary key, value text not null);
insert into public.app_config values ('locked', 'false') on conflict do nothing;

alter table public.app_users add column if not exists lockdown_exempt boolean not null default false;
alter table public.app_users enable row level security;
alter table public.app_sessions enable row level security;
alter table public.app_config enable row level security;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'revoke all on public.app_users, public.app_sessions, public.app_config from anon';
  end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    execute 'revoke all on public.app_users, public.app_sessions, public.app_config from authenticated';
  end if;
end $$;

create or replace function public.nova_is_locked() returns boolean
language sql security definer set search_path = public as $$
  select coalesce((select value = 'true' from app_config where key = 'locked'), false)
$$;

create or replace function public.nova_status() returns jsonb
language sql security definer set search_path = public as $$
  select jsonb_build_object('locked', nova_is_locked())
$$;

create or replace function public.nova_signup(p_user text, p_pass text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(coalesce(p_user, ''))); code text; tok uuid;
begin
  if u !~ '^[a-z0-9_]{3,20}$' then return jsonb_build_object('ok', false, 'error', 'badname'); end if;
  if length(coalesce(p_pass, '')) < 6 or length(p_pass) > 72 then return jsonb_build_object('ok', false, 'error', 'badpass'); end if;
  if nova_is_locked() then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  if exists (select 1 from app_users where username = u) then return jsonb_build_object('ok', false, 'error', 'taken'); end if;
  code := upper(encode(gen_random_bytes(8), 'hex'));
  insert into app_users (username, pw_hash, rec_hash, last_login, sign_in_count)
    values (u, crypt(p_pass, gen_salt('bf')), crypt(code, gen_salt('bf')), now(), 1);
  insert into app_sessions (username) values (u) returning token into tok;
  return jsonb_build_object('ok', true, 'token', tok, 'recovery', regexp_replace(code, '(.{4})(?=.)', '\1-', 'g'));
exception when unique_violation then
  return jsonb_build_object('ok', false, 'error', 'taken');
end $$;

create or replace function public.nova_login(p_user text, p_pass text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(coalesce(p_user, ''))); r app_users%rowtype; tok uuid;
begin
  select * into r from app_users where username = u;
  if not found then perform pg_sleep(0.3); return jsonb_build_object('ok', false, 'error', 'bad'); end if;
  if r.locked_until is not null and r.locked_until > now() then return jsonb_build_object('ok', false, 'error', 'wait'); end if;
  if r.pw_hash <> crypt(coalesce(p_pass, ''), r.pw_hash) then
    update app_users set
      fail_count = case when fail_count + 1 >= 5 then 0 else fail_count + 1 end,
      locked_until = case when fail_count + 1 >= 5 then now() + interval '5 minutes' else locked_until end
      where username = u;
    return jsonb_build_object('ok', false, 'error', 'bad');
  end if;
  if r.deleted then return jsonb_build_object('ok', false, 'error', 'deleted'); end if;
  if nova_is_locked() and not r.is_admin and not r.lockdown_exempt then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  update app_users set last_login = now(), sign_in_count = sign_in_count + 1, fail_count = 0, locked_until = null where username = u;
  delete from app_sessions where created_at < now() - interval '7 days';
  insert into app_sessions (username) values (u) returning token into tok;
  return jsonb_build_object('ok', true, 'token', tok);
end $$;

create or replace function public.nova_recover(p_user text, p_code text, p_pass text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(coalesce(p_user, ''))); r app_users%rowtype; tok uuid; c text;
begin
  c := upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'));
  if length(coalesce(p_pass, '')) < 6 or length(p_pass) > 72 then return jsonb_build_object('ok', false, 'error', 'badpass'); end if;
  select * into r from app_users where username = u;
  if not found or r.rec_hash is null then perform pg_sleep(0.3); return jsonb_build_object('ok', false, 'error', 'badcode'); end if;
  if r.locked_until is not null and r.locked_until > now() then return jsonb_build_object('ok', false, 'error', 'wait'); end if;
  if r.rec_hash <> crypt(c, r.rec_hash) then
    update app_users set
      fail_count = case when fail_count + 1 >= 5 then 0 else fail_count + 1 end,
      locked_until = case when fail_count + 1 >= 5 then now() + interval '5 minutes' else locked_until end
      where username = u;
    return jsonb_build_object('ok', false, 'error', 'badcode');
  end if;
  if r.deleted then return jsonb_build_object('ok', false, 'error', 'deleted'); end if;
  if nova_is_locked() and not r.is_admin and not r.lockdown_exempt then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  update app_users set pw_hash = crypt(p_pass, gen_salt('bf')), last_login = now(), sign_in_count = sign_in_count + 1, fail_count = 0, locked_until = null where username = u;
  insert into app_sessions (username) values (u) returning token into tok;
  return jsonb_build_object('ok', true, 'token', tok);
end $$;

create or replace function public.nova_check(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select u.username, u.is_admin, u.deleted, u.lockdown_exempt into r
    from app_sessions s join app_users u on u.username = s.username
    where s.token = p_token and s.created_at > now() - interval '7 days';
  if not found then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  if r.deleted then return jsonb_build_object('ok', false, 'error', 'deleted'); end if;
  if nova_is_locked() and not r.is_admin and not r.lockdown_exempt then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  return jsonb_build_object('ok', true, 'admin', r.is_admin, 'user', r.username, 'locked', nova_is_locked());
end $$;

create or replace function public.nova_admin_ok(p_token uuid) returns boolean
language sql security definer set search_path = public as $$
  select exists (
    select 1 from app_sessions s join app_users u on u.username = s.username
    where s.token = p_token and s.created_at > now() - interval '7 days' and u.is_admin and not u.deleted)
$$;

create or replace function public.nova_admin_users(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  return jsonb_build_object('ok', true, 'users', coalesce((
    select jsonb_agg(jsonb_build_object('username', username, 'created', created_at, 'last', last_login,
      'count', sign_in_count, 'deleted', deleted, 'admin', is_admin, 'exempt', lockdown_exempt) order by last_login desc nulls last)
    from app_users), '[]'::jsonb));
end $$;

create or replace function public.nova_admin_set_deleted(p_token uuid, p_user text, p_deleted boolean) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := lower(trim(coalesce(p_user, '')));
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  if exists (select 1 from app_users where username = u and is_admin) then return jsonb_build_object('ok', false, 'error', 'admin'); end if;
  update app_users set deleted = p_deleted where username = u;
  if p_deleted then delete from app_sessions where username = u; end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_admin_set_lock(p_token uuid, p_locked boolean) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  update app_config set value = case when p_locked then 'true' else 'false' end where key = 'locked';
  return jsonb_build_object('ok', true, 'locked', p_locked);
end $$;

create or replace function public.nova_admin_set_exempt(p_token uuid, p_user text, p_exempt boolean) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := lower(trim(coalesce(p_user, '')));
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  update app_users set lockdown_exempt = p_exempt where username = u and not is_admin;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_admin_purge(p_token uuid, p_user text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := lower(trim(coalesce(p_user, '')));
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  if not exists (select 1 from app_users where username = u and deleted and not is_admin) then
    return jsonb_build_object('ok', false, 'error', 'notdeleted');
  end if;
  delete from app_users where username = u;
  return jsonb_build_object('ok', true);
end $$;

-- Only the functions are reachable from the website.
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'grant execute on all functions in schema public to anon';
  end if;
end $$;

-- Let a signed-in user delete their own account (asks for their password).
create or replace function public.nova_delete_self(p_token uuid, p_pass text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare r app_users%rowtype;
begin
  select u.* into r from app_sessions s join app_users u on u.username = s.username
    where s.token = p_token and s.created_at > now() - interval '7 days';
  if not found then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  if r.is_admin then return jsonb_build_object('ok', false, 'error', 'admin'); end if;
  if r.locked_until is not null and r.locked_until > now() then return jsonb_build_object('ok', false, 'error', 'wait'); end if;
  if r.pw_hash <> crypt(coalesce(p_pass, ''), r.pw_hash) then
    update app_users set
      fail_count = case when fail_count + 1 >= 5 then 0 else fail_count + 1 end,
      locked_until = case when fail_count + 1 >= 5 then now() + interval '5 minutes' else locked_until end
      where username = r.username;
    return jsonb_build_object('ok', false, 'error', 'bad');
  end if;
  delete from app_users where username = r.username;
  return jsonb_build_object('ok', true);
end $$;
grant execute on function public.nova_delete_self(uuid, text) to anon;

grant execute on all functions in schema public to anon;

-- ===== Update 2 (banner, hidden games, play counts, requests, history, profile) =====
-- Nova Games update 2: announcement banner, hidden games, play counts, game requests, sign-in history, profile.
-- Safe to run more than once.

insert into public.app_config values ('banner', ''), ('hidden_games', '') on conflict do nothing;

create table if not exists public.app_plays (slug text primary key, plays bigint not null default 0);
create table if not exists public.app_user_plays (username text not null, slug text not null, last_at timestamptz not null default now(), primary key (username, slug));
create table if not exists public.app_requests (id bigserial primary key, username text not null, body text not null, created_at timestamptz not null default now());
create table if not exists public.app_logins (id bigserial primary key, username text not null, at timestamptz not null default now(), kind text not null default 'login');
create index if not exists app_logins_at_idx on public.app_logins (at desc);

alter table public.app_plays enable row level security;
alter table public.app_user_plays enable row level security;
alter table public.app_requests enable row level security;
alter table public.app_logins enable row level security;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'revoke all on public.app_plays, public.app_user_plays, public.app_requests, public.app_logins from anon';
  end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    execute 'revoke all on public.app_plays, public.app_user_plays, public.app_requests, public.app_logins from authenticated';
  end if;
end $$;

create or replace function public.nova_who(p_token uuid) returns text
language sql security definer set search_path = public as $$
  select u.username from app_sessions s join app_users u on u.username = s.username
  where s.token = p_token and s.created_at > now() - interval '7 days' and not u.deleted
$$;

-- sign-in functions, now also recording sign-in history
create or replace function public.nova_signup(p_user text, p_pass text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(coalesce(p_user, ''))); code text; tok uuid;
begin
  if u !~ '^[a-z0-9_]{3,20}$' then return jsonb_build_object('ok', false, 'error', 'badname'); end if;
  if length(coalesce(p_pass, '')) < 6 or length(p_pass) > 72 then return jsonb_build_object('ok', false, 'error', 'badpass'); end if;
  if nova_is_locked() then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  if exists (select 1 from app_users where username = u) then return jsonb_build_object('ok', false, 'error', 'taken'); end if;
  code := upper(encode(gen_random_bytes(8), 'hex'));
  insert into app_users (username, pw_hash, rec_hash, last_login, sign_in_count)
    values (u, crypt(p_pass, gen_salt('bf')), crypt(code, gen_salt('bf')), now(), 1);
  insert into app_logins (username, kind) values (u, 'signup');
  insert into app_sessions (username) values (u) returning token into tok;
  return jsonb_build_object('ok', true, 'token', tok, 'recovery', regexp_replace(code, '(.{4})(?=.)', '\1-', 'g'));
exception when unique_violation then
  return jsonb_build_object('ok', false, 'error', 'taken');
end $$;

create or replace function public.nova_login(p_user text, p_pass text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(coalesce(p_user, ''))); r app_users%rowtype; tok uuid;
begin
  select * into r from app_users where username = u;
  if not found then perform pg_sleep(0.3); return jsonb_build_object('ok', false, 'error', 'bad'); end if;
  if r.locked_until is not null and r.locked_until > now() then return jsonb_build_object('ok', false, 'error', 'wait'); end if;
  if r.pw_hash <> crypt(coalesce(p_pass, ''), r.pw_hash) then
    update app_users set
      fail_count = case when fail_count + 1 >= 5 then 0 else fail_count + 1 end,
      locked_until = case when fail_count + 1 >= 5 then now() + interval '5 minutes' else locked_until end
      where username = u;
    return jsonb_build_object('ok', false, 'error', 'bad');
  end if;
  if r.deleted then return jsonb_build_object('ok', false, 'error', 'deleted'); end if;
  if nova_is_locked() and not r.is_admin and not r.lockdown_exempt then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  update app_users set last_login = now(), sign_in_count = sign_in_count + 1, fail_count = 0, locked_until = null where username = u;
  delete from app_sessions where created_at < now() - interval '7 days';
  delete from app_logins where at < now() - interval '90 days';
  insert into app_logins (username, kind) values (u, 'login');
  insert into app_sessions (username) values (u) returning token into tok;
  return jsonb_build_object('ok', true, 'token', tok);
end $$;

create or replace function public.nova_recover(p_user text, p_code text, p_pass text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(coalesce(p_user, ''))); r app_users%rowtype; tok uuid; c text;
begin
  c := upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'));
  if length(coalesce(p_pass, '')) < 6 or length(p_pass) > 72 then return jsonb_build_object('ok', false, 'error', 'badpass'); end if;
  select * into r from app_users where username = u;
  if not found or r.rec_hash is null then perform pg_sleep(0.3); return jsonb_build_object('ok', false, 'error', 'badcode'); end if;
  if r.locked_until is not null and r.locked_until > now() then return jsonb_build_object('ok', false, 'error', 'wait'); end if;
  if r.rec_hash <> crypt(c, r.rec_hash) then
    update app_users set
      fail_count = case when fail_count + 1 >= 5 then 0 else fail_count + 1 end,
      locked_until = case when fail_count + 1 >= 5 then now() + interval '5 minutes' else locked_until end
      where username = u;
    return jsonb_build_object('ok', false, 'error', 'badcode');
  end if;
  if r.deleted then return jsonb_build_object('ok', false, 'error', 'deleted'); end if;
  if nova_is_locked() and not r.is_admin and not r.lockdown_exempt then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  update app_users set pw_hash = crypt(p_pass, gen_salt('bf')), last_login = now(), sign_in_count = sign_in_count + 1, fail_count = 0, locked_until = null where username = u;
  insert into app_logins (username, kind) values (u, 'recover');
  insert into app_sessions (username) values (u) returning token into tok;
  return jsonb_build_object('ok', true, 'token', tok);
end $$;

-- session check now also returns the banner and the hidden-games list
create or replace function public.nova_check(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select u.username, u.is_admin, u.deleted, u.lockdown_exempt into r
    from app_sessions s join app_users u on u.username = s.username
    where s.token = p_token and s.created_at > now() - interval '7 days';
  if not found then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  if r.deleted then return jsonb_build_object('ok', false, 'error', 'deleted'); end if;
  if nova_is_locked() and not r.is_admin and not r.lockdown_exempt then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  return jsonb_build_object('ok', true, 'admin', r.is_admin, 'user', r.username, 'locked', nova_is_locked(),
    'banner', coalesce((select value from app_config where key = 'banner'), ''),
    'hidden', coalesce((select value from app_config where key = 'hidden_games'), ''));
end $$;

create or replace function public.nova_admin_set_banner(p_token uuid, p_text text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  update app_config set value = left(trim(coalesce(p_text, '')), 300) where key = 'banner';
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_admin_set_hidden(p_token uuid, p_slug text, p_hidden boolean) returns jsonb
language plpgsql security definer set search_path = public as $$
declare s text := lower(trim(coalesce(p_slug, ''))); cur text[]; 
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  if s !~ '^[a-z0-9_-]{1,40}$' then return jsonb_build_object('ok', false, 'error', 'badslug'); end if;
  cur := coalesce(string_to_array((select value from app_config where key = 'hidden_games'), ','), '{}');
  cur := array_remove(cur, s);
  cur := array_remove(cur, '');
  if p_hidden then cur := cur || s; end if;
  update app_config set value = array_to_string(cur, ',') where key = 'hidden_games';
  return jsonb_build_object('ok', true, 'hidden', array_to_string(cur, ','));
end $$;

create or replace function public.nova_admin_history(p_token uuid, p_limit int default 100) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  return jsonb_build_object('ok', true, 'rows', coalesce((
    select jsonb_agg(jsonb_build_object('username', username, 'at', at, 'kind', kind) order by at desc)
    from (select * from app_logins order by at desc limit least(greatest(coalesce(p_limit, 100), 1), 300)) x), '[]'::jsonb));
end $$;

create or replace function public.nova_play(p_token uuid, p_slug text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare w text := nova_who(p_token); s text := lower(trim(coalesce(p_slug, ''))); last timestamptz;
begin
  if w is null then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  if s !~ '^[a-z0-9_-]{1,40}$' then return jsonb_build_object('ok', false, 'error', 'badslug'); end if;
  select last_at into last from app_user_plays where username = w and slug = s;
  if last is not null and last > now() - interval '10 minutes' then return jsonb_build_object('ok', true, 'counted', false); end if;
  insert into app_user_plays (username, slug, last_at) values (w, s, now())
    on conflict (username, slug) do update set last_at = now();
  insert into app_plays (slug, plays) values (s, 1) on conflict (slug) do update set plays = app_plays.plays + 1;
  return jsonb_build_object('ok', true, 'counted', true);
end $$;

create or replace function public.nova_popular(p_token uuid, p_limit int default 12) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if nova_who(p_token) is null then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  return jsonb_build_object('ok', true, 'rows', coalesce((
    select jsonb_agg(jsonb_build_object('slug', slug, 'plays', plays) order by plays desc)
    from (select * from app_plays order by plays desc limit least(greatest(coalesce(p_limit, 12), 1), 50)) x), '[]'::jsonb));
end $$;

create or replace function public.nova_request_game(p_token uuid, p_text text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare w text := nova_who(p_token); t text := trim(coalesce(p_text, ''));
begin
  if w is null then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  if length(t) < 3 or length(t) > 200 then return jsonb_build_object('ok', false, 'error', 'badtext'); end if;
  if (select count(*) from app_requests where username = w and created_at > now() - interval '1 day') >= 5 then
    return jsonb_build_object('ok', false, 'error', 'limit');
  end if;
  if (select count(*) from app_requests) >= 500 then return jsonb_build_object('ok', false, 'error', 'full'); end if;
  insert into app_requests (username, body) values (w, t);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_admin_requests(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  return jsonb_build_object('ok', true, 'rows', coalesce((
    select jsonb_agg(jsonb_build_object('id', id, 'username', username, 'text', body, 'at', created_at) order by created_at desc)
    from (select * from app_requests order by created_at desc limit 200) x), '[]'::jsonb));
end $$;

create or replace function public.nova_admin_clear_request(p_token uuid, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  delete from app_requests where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_profile(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select u.username, u.created_at, u.last_login, u.sign_in_count, u.is_admin into r
    from app_sessions s join app_users u on u.username = s.username
    where s.token = p_token and s.created_at > now() - interval '7 days' and not u.deleted;
  if not found then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  return jsonb_build_object('ok', true, 'username', r.username, 'created', r.created_at, 'last', r.last_login, 'count', r.sign_in_count, 'admin', r.is_admin);
end $$;

grant execute on all functions in schema public to anon;
-- Update 3: ad board (requests with a photo + website link, admin approves)
create table if not exists public.app_ads (
  id bigserial primary key,
  username text not null,
  site_name text not null,
  link text not null,
  image text not null,
  status text not null default 'pending',
  created_at timestamptz not null default now()
);
alter table public.app_ads enable row level security;
revoke all on public.app_ads from anon, authenticated;
revoke all on sequence public.app_ads_id_seq from anon, authenticated;

create or replace function public.nova_user_of(p_token uuid) returns text
language sql security definer set search_path = public as $$
  select s.username from app_sessions s join app_users u on u.username = s.username
  where s.token = p_token and s.created_at > now() - interval '7 days' and not u.deleted limit 1
$$;

create or replace function public.nova_ad_request(p_token uuid, p_site text, p_link text, p_image text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token); s text := btrim(coalesce(p_site,'')); l text := btrim(coalesce(p_link,''));
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  if length(s) < 1 or length(s) > 60 then return jsonb_build_object('ok', false, 'error', 'name'); end if;
  if l !~* '^https?://[^[:space:]<>"'']+$' or length(l) > 300 then return jsonb_build_object('ok', false, 'error', 'link'); end if;
  if p_image is null or p_image !~ '^data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$' or length(p_image) > 600000 then
    return jsonb_build_object('ok', false, 'error', 'image'); end if;
  if (select count(*) from app_ads where username = u and status = 'pending') >= 3 then
    return jsonb_build_object('ok', false, 'error', 'toomany'); end if;
  if (select count(*) from app_ads where status = 'pending') >= 200 then
    return jsonb_build_object('ok', false, 'error', 'full'); end if;
  insert into app_ads(username, site_name, link, image) values (u, s, l, p_image);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_ads(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if nova_user_of(p_token) is null then return jsonb_build_object('ok', false); end if;
  return jsonb_build_object('ok', true, 'ads', coalesce((
    select jsonb_agg(jsonb_build_object('id', id, 'site', site_name, 'link', link, 'image', image) order by id)
    from app_ads where status = 'approved'), '[]'::jsonb));
end $$;

create or replace function public.nova_admin_ads(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  return jsonb_build_object('ok', true, 'ads', coalesce((
    select jsonb_agg(jsonb_build_object('id', id, 'user', username, 'site', site_name, 'link', link, 'image', image,
      'status', status, 'at', created_at) order by (status = 'pending') desc, id desc)
    from (select * from app_ads order by (status = 'pending') desc, id desc limit 100) x), '[]'::jsonb));
end $$;

create or replace function public.nova_admin_ad_set(p_token uuid, p_id bigint, p_status text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  if p_status = 'deleted' then delete from app_ads where id = p_id;
  elsif p_status in ('approved','rejected','pending') then update app_ads set status = p_status where id = p_id;
  else return jsonb_build_object('ok', false, 'error', 'status'); end if;
  return jsonb_build_object('ok', true);
end $$;

revoke execute on function public.nova_user_of(uuid) from public, anon, authenticated;
grant execute on function public.nova_ad_request(uuid,text,text,text), public.nova_ads(uuid),
  public.nova_admin_ads(uuid), public.nova_admin_ad_set(uuid,bigint,text) to anon;
-- Update 4: online dot (last seen) and admin "ping" sound
alter table public.app_users add column if not exists last_seen timestamptz;
alter table public.app_users add column if not exists ping_at timestamptz;

create or replace function public.nova_check(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select u.username, u.is_admin, u.deleted, u.lockdown_exempt, u.last_seen, u.ping_at into r
    from app_sessions s join app_users u on u.username = s.username
    where s.token = p_token and s.created_at > now() - interval '7 days';
  if not found then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  if r.deleted then return jsonb_build_object('ok', false, 'error', 'deleted'); end if;
  if nova_is_locked() and not r.is_admin and not r.lockdown_exempt then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  if r.last_seen is null or r.last_seen < now() - interval '10 seconds' then
    update app_users set last_seen = now() where username = r.username;
  end if;
  return jsonb_build_object('ok', true, 'admin', r.is_admin, 'user', r.username, 'locked', nova_is_locked(),
    'ping', coalesce((extract(epoch from r.ping_at) * 1000)::bigint, 0));
end $$;

create or replace function public.nova_admin_users(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  return jsonb_build_object('ok', true, 'users', coalesce((
    select jsonb_agg(jsonb_build_object('username', username, 'created', created_at, 'last', last_login,
      'count', sign_in_count, 'deleted', deleted, 'admin', is_admin, 'exempt', lockdown_exempt,
      'seen', last_seen, 'online', (last_seen is not null and last_seen > now() - interval '45 seconds'))
      order by last_login desc nulls last)
    from app_users), '[]'::jsonb));
end $$;

create or replace function public.nova_admin_ping(p_token uuid, p_user text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  update app_users set ping_at = clock_timestamp() where username = lower(btrim(p_user)) and not deleted and not is_admin;
  return jsonb_build_object('ok', found);
end $$;
grant execute on function public.nova_admin_ping(uuid, text) to anon;
-- Update 5: announcement banner, hide/show games, sign-in history, play counts, game requests, messages, profile
insert into public.app_config values ('banner', ''), ('hidden_games', '') on conflict do nothing;
alter table public.app_users add column if not exists msg text;
alter table public.app_users add column if not exists msg_at timestamptz;

create table if not exists public.app_plays (slug text primary key, plays bigint not null default 0);
create table if not exists public.app_user_plays (username text not null, slug text not null, last_at timestamptz not null default now(), primary key (username, slug));
create table if not exists public.app_requests (id bigserial primary key, username text not null, body text not null, created_at timestamptz not null default now());
create table if not exists public.app_logins (id bigserial primary key, username text not null, at timestamptz not null default now(), kind text not null default 'login');
create index if not exists app_logins_at_idx on public.app_logins (at desc);
alter table public.app_plays enable row level security;
alter table public.app_user_plays enable row level security;
alter table public.app_requests enable row level security;
alter table public.app_logins enable row level security;
revoke all on public.app_plays, public.app_user_plays, public.app_requests, public.app_logins from anon, authenticated;
revoke all on sequence public.app_requests_id_seq, public.app_logins_id_seq from anon, authenticated;

-- sign-in history is recorded by a trigger, so the sign-in functions stay unchanged
create or replace function public.nova_log_login() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then insert into app_logins(username, kind) values (new.username, 'signup');
  elsif new.last_login is distinct from old.last_login and new.last_login is not null then insert into app_logins(username, kind) values (new.username, 'login'); end if;
  delete from app_logins where at < now() - interval '90 days';
  return null;
end $$;
drop trigger if exists nova_log_login_t on public.app_users;
create trigger nova_log_login_t after insert or update of last_login on public.app_users for each row execute function public.nova_log_login();

create or replace function public.nova_who(p_token uuid) returns text
language sql security definer set search_path = public as $$
  select public.nova_user_of(p_token)
$$;
revoke execute on function public.nova_who(uuid) from public, anon, authenticated;
revoke execute on function public.nova_log_login() from public, anon, authenticated;

create or replace function public.nova_check(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select u.username, u.is_admin, u.deleted, u.lockdown_exempt, u.last_seen, u.ping_at, u.msg, u.msg_at into r
    from app_sessions s join app_users u on u.username = s.username
    where s.token = p_token and s.created_at > now() - interval '7 days';
  if not found then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  if r.deleted then return jsonb_build_object('ok', false, 'error', 'deleted'); end if;
  if nova_is_locked() and not r.is_admin and not r.lockdown_exempt then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  if r.last_seen is null or r.last_seen < now() - interval '10 seconds' then
    update app_users set last_seen = now() where username = r.username;
  end if;
  return jsonb_build_object('ok', true, 'admin', r.is_admin, 'user', r.username, 'locked', nova_is_locked(),
    'ping', coalesce((extract(epoch from r.ping_at) * 1000)::bigint, 0),
    'banner', coalesce((select value from app_config where key = 'banner'), ''),
    'hidden', coalesce((select value from app_config where key = 'hidden_games'), ''),
    'msg', coalesce(r.msg, ''), 'msg_at', coalesce((extract(epoch from r.msg_at) * 1000)::bigint, 0));
end $$;

create or replace function public.nova_admin_send(p_token uuid, p_user text, p_text text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  if length(btrim(coalesce(p_text, ''))) < 1 then return jsonb_build_object('ok', false, 'error', 'empty'); end if;
  update app_users set msg = left(btrim(p_text), 200), msg_at = clock_timestamp()
    where username = lower(btrim(p_user)) and not deleted and not is_admin;
  return jsonb_build_object('ok', found);
end $$;

create or replace function public.nova_admin_set_banner(p_token uuid, p_text text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  update app_config set value = left(trim(coalesce(p_text, '')), 300) where key = 'banner';
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_admin_set_hidden(p_token uuid, p_slug text, p_hidden boolean) returns jsonb
language plpgsql security definer set search_path = public as $$
declare s text := lower(trim(coalesce(p_slug, ''))); cur text[]; 
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  if s !~ '^[a-z0-9_-]{1,40}$' then return jsonb_build_object('ok', false, 'error', 'badslug'); end if;
  cur := coalesce(string_to_array((select value from app_config where key = 'hidden_games'), ','), '{}');
  cur := array_remove(cur, s);
  cur := array_remove(cur, '');
  if p_hidden then cur := cur || s; end if;
  update app_config set value = array_to_string(cur, ',') where key = 'hidden_games';
  return jsonb_build_object('ok', true, 'hidden', array_to_string(cur, ','));
end $$;

create or replace function public.nova_admin_history(p_token uuid, p_limit int default 100) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  return jsonb_build_object('ok', true, 'rows', coalesce((
    select jsonb_agg(jsonb_build_object('username', username, 'at', at, 'kind', kind) order by at desc)
    from (select * from app_logins order by at desc limit least(greatest(coalesce(p_limit, 100), 1), 300)) x), '[]'::jsonb));
end $$;

create or replace function public.nova_play(p_token uuid, p_slug text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare w text := nova_who(p_token); s text := lower(trim(coalesce(p_slug, ''))); last timestamptz;
begin
  if w is null then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  if s !~ '^[a-z0-9_-]{1,40}$' then return jsonb_build_object('ok', false, 'error', 'badslug'); end if;
  select last_at into last from app_user_plays where username = w and slug = s;
  if last is not null and last > now() - interval '10 minutes' then return jsonb_build_object('ok', true, 'counted', false); end if;
  insert into app_user_plays (username, slug, last_at) values (w, s, now())
    on conflict (username, slug) do update set last_at = now();
  insert into app_plays (slug, plays) values (s, 1) on conflict (slug) do update set plays = app_plays.plays + 1;
  return jsonb_build_object('ok', true, 'counted', true);
end $$;

create or replace function public.nova_popular(p_token uuid, p_limit int default 12) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if nova_who(p_token) is null then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  return jsonb_build_object('ok', true, 'rows', coalesce((
    select jsonb_agg(jsonb_build_object('slug', slug, 'plays', plays) order by plays desc)
    from (select * from app_plays order by plays desc limit least(greatest(coalesce(p_limit, 12), 1), 50)) x), '[]'::jsonb));
end $$;

create or replace function public.nova_request_game(p_token uuid, p_text text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare w text := nova_who(p_token); t text := trim(coalesce(p_text, ''));
begin
  if w is null then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  if length(t) < 3 or length(t) > 200 then return jsonb_build_object('ok', false, 'error', 'badtext'); end if;
  if (select count(*) from app_requests where username = w and created_at > now() - interval '1 day') >= 5 then
    return jsonb_build_object('ok', false, 'error', 'limit');
  end if;
  if (select count(*) from app_requests) >= 500 then return jsonb_build_object('ok', false, 'error', 'full'); end if;
  insert into app_requests (username, body) values (w, t);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_admin_requests(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  return jsonb_build_object('ok', true, 'rows', coalesce((
    select jsonb_agg(jsonb_build_object('id', id, 'username', username, 'text', body, 'at', created_at) order by created_at desc)
    from (select * from app_requests order by created_at desc limit 200) x), '[]'::jsonb));
end $$;

create or replace function public.nova_admin_clear_request(p_token uuid, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  delete from app_requests where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_profile(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select u.username, u.created_at, u.last_login, u.sign_in_count, u.is_admin into r
    from app_sessions s join app_users u on u.username = s.username
    where s.token = p_token and s.created_at > now() - interval '7 days' and not u.deleted;
  if not found then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  return jsonb_build_object('ok', true, 'username', r.username, 'created', r.created_at, 'last', r.last_login, 'count', r.sign_in_count, 'admin', r.is_admin);
end $$;

grant execute on function
  public.nova_check(uuid), public.nova_admin_send(uuid,text,text), public.nova_admin_set_banner(uuid,text),
  public.nova_admin_set_hidden(uuid,text,boolean), public.nova_admin_history(uuid,int), public.nova_play(uuid,text),
  public.nova_popular(uuid,int), public.nova_request_game(uuid,text), public.nova_admin_requests(uuid),
  public.nova_admin_clear_request(uuid,bigint), public.nova_profile(uuid) to anon;
-- Update 6: profile photo, rename, friends, invite-code chats
alter table public.app_users add column if not exists avatar text;
alter table public.app_users add column if not exists renamed_at timestamptz;
alter table public.app_sessions drop constraint if exists app_sessions_username_fkey;
alter table public.app_sessions add constraint app_sessions_username_fkey foreign key (username) references public.app_users(username) on delete cascade on update cascade;

create table if not exists public.app_friends (
  requester text not null, target text not null, status text not null default 'pending', created_at timestamptz not null default now(),
  primary key (requester, target));
create unique index if not exists app_friends_pair on public.app_friends (least(requester, target), greatest(requester, target));
create table if not exists public.app_chats (code text primary key, name text not null, owner text not null, created_at timestamptz not null default now());
create table if not exists public.app_chat_members (code text not null references public.app_chats(code) on delete cascade, username text not null, joined_at timestamptz not null default now(), primary key (code, username));
create table if not exists public.app_messages (id bigserial primary key, code text not null references public.app_chats(code) on delete cascade, username text not null, body text not null, created_at timestamptz not null default now());
create index if not exists app_messages_code_id on public.app_messages (code, id);
alter table public.app_friends enable row level security;
alter table public.app_chats enable row level security;
alter table public.app_chat_members enable row level security;
alter table public.app_messages enable row level security;
revoke all on public.app_friends, public.app_chats, public.app_chat_members, public.app_messages from anon, authenticated;
revoke all on sequence public.app_messages_id_seq from anon, authenticated;

create or replace function public.nova_set_avatar(p_token uuid, p_image text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token);
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  if p_image is null or p_image = '' then update app_users set avatar = null where username = u; return jsonb_build_object('ok', true); end if;
  if p_image !~ '^data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$' or length(p_image) > 90000 then return jsonb_build_object('ok', false, 'error', 'image'); end if;
  update app_users set avatar = p_image where username = u;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_rename(p_token uuid, p_new text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token); n text := lower(btrim(coalesce(p_new, ''))); r record;
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  select is_admin, renamed_at into r from app_users where username = u;
  if r.is_admin then return jsonb_build_object('ok', false, 'error', 'admin'); end if;
  if n !~ '^[a-z0-9_]{3,20}$' then return jsonb_build_object('ok', false, 'error', 'badname'); end if;
  if n = u then return jsonb_build_object('ok', true, 'user', u); end if;
  if r.renamed_at is not null and r.renamed_at > now() - interval '1 day' then return jsonb_build_object('ok', false, 'error', 'wait'); end if;
  if exists (select 1 from app_users where username = n) then return jsonb_build_object('ok', false, 'error', 'taken'); end if;
  update app_users set username = n, renamed_at = now() where username = u;
  update app_user_plays set username = n where username = u;
  update app_logins set username = n where username = u;
  update app_requests set username = n where username = u;
  update app_ads set username = n where username = u;
  update app_friends set requester = n where requester = u;
  update app_friends set target = n where target = u;
  update app_chat_members set username = n where username = u;
  update app_messages set username = n where username = u;
  update app_chats set owner = n where owner = u;
  return jsonb_build_object('ok', true, 'user', n);
end $$;

create or replace function public.nova_friends(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token);
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  return jsonb_build_object('ok', true, 'rows', coalesce((
    select jsonb_agg(jsonb_build_object('username', o.username, 'avatar', o.avatar,
      'state', case when f.status = 'accepted' then 'friend' when f.requester = u then 'outgoing' else 'incoming' end,
      'online', (o.last_seen is not null and o.last_seen > now() - interval '45 seconds')) order by f.status, o.username)
    from app_friends f join app_users o on o.username = case when f.requester = u then f.target else f.requester end
    where (f.requester = u or f.target = u) and not o.deleted), '[]'::jsonb));
end $$;

create or replace function public.nova_friend_request(p_token uuid, p_user text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token); t text := lower(btrim(coalesce(p_user, '')));
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  if t = u or not exists (select 1 from app_users where username = t and not deleted) then return jsonb_build_object('ok', false, 'error', 'nouser'); end if;
  if (select count(*) from app_friends where requester = u or target = u) >= 60 then return jsonb_build_object('ok', false, 'error', 'full'); end if;
  if exists (select 1 from app_friends where requester = t and target = u) then
    update app_friends set status = 'accepted' where requester = t and target = u; return jsonb_build_object('ok', true, 'state', 'friend'); end if;
  insert into app_friends (requester, target) values (u, t) on conflict do nothing;
  return jsonb_build_object('ok', true, 'state', 'outgoing');
end $$;

create or replace function public.nova_friend_respond(p_token uuid, p_user text, p_accept boolean) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token); t text := lower(btrim(coalesce(p_user, '')));
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  if p_accept then update app_friends set status = 'accepted' where requester = t and target = u;
  else delete from app_friends where (requester = t and target = u) or (requester = u and target = t); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_chat_code() returns text language plpgsql as $$
declare c text := ''; i int; chars text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
begin for i in 1..10 loop c := c || substr(chars, 1 + floor(random() * 32)::int, 1); end loop; return c; end $$;

create or replace function public.nova_chat_create(p_token uuid, p_name text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token); n text := left(btrim(coalesce(p_name, '')), 40); c text;
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  if length(n) < 1 then return jsonb_build_object('ok', false, 'error', 'name'); end if;
  if (select count(*) from app_chat_members where username = u) >= 15 then return jsonb_build_object('ok', false, 'error', 'toomany'); end if;
  c := nova_chat_code();
  insert into app_chats (code, name, owner) values (c, n, u);
  insert into app_chat_members (code, username) values (c, u);
  return jsonb_build_object('ok', true, 'code', c);
end $$;

create or replace function public.nova_chat_join(p_token uuid, p_code text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token); c text := upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'));
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  if not exists (select 1 from app_chats where code = c) then return jsonb_build_object('ok', false, 'error', 'nochat'); end if;
  if (select count(*) from app_chat_members where code = c) >= 30 and not exists (select 1 from app_chat_members where code = c and username = u) then
    return jsonb_build_object('ok', false, 'error', 'full'); end if;
  if (select count(*) from app_chat_members where username = u) >= 15 and not exists (select 1 from app_chat_members where code = c and username = u) then
    return jsonb_build_object('ok', false, 'error', 'toomany'); end if;
  insert into app_chat_members (code, username) values (c, u) on conflict do nothing;
  return jsonb_build_object('ok', true, 'code', c);
end $$;

create or replace function public.nova_chat_leave(p_token uuid, p_code text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token); c text := upper(coalesce(p_code, ''));
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  delete from app_chat_members where code = c and username = u;
  delete from app_chats where code = c and not exists (select 1 from app_chat_members where code = c);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_chats(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token);
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  return jsonb_build_object('ok', true, 'rows', coalesce((
    select jsonb_agg(jsonb_build_object('code', c.code, 'name', c.name, 'owner', c.owner,
      'members', (select count(*) from app_chat_members m2 where m2.code = c.code),
      'last_id', coalesce((select max(id) from app_messages x where x.code = c.code), 0)) order by c.created_at desc)
    from app_chats c join app_chat_members m on m.code = c.code and m.username = u), '[]'::jsonb));
end $$;

create or replace function public.nova_chat_msgs(p_token uuid, p_code text, p_after bigint default 0) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token); c text := upper(coalesce(p_code, ''));
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  if not exists (select 1 from app_chat_members where code = c and username = u) then return jsonb_build_object('ok', false, 'error', 'notmember'); end if;
  return jsonb_build_object('ok', true,
    'members', (select coalesce(jsonb_agg(jsonb_build_object('username', m.username, 'avatar', o.avatar,
        'online', (o.last_seen is not null and o.last_seen > now() - interval '45 seconds')) order by m.joined_at), '[]'::jsonb)
      from app_chat_members m join app_users o on o.username = m.username where m.code = c),
    'rows', (select coalesce(jsonb_agg(jsonb_build_object('id', id, 'username', username, 'body', body, 'at', created_at) order by id), '[]'::jsonb)
      from (select * from app_messages where code = c and id > coalesce(p_after, 0) order by id desc limit 100) x));
end $$;

create or replace function public.nova_chat_send(p_token uuid, p_code text, p_body text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token); c text := upper(coalesce(p_code, '')); b text := left(btrim(coalesce(p_body, '')), 500);
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'signin'); end if;
  if length(b) < 1 then return jsonb_build_object('ok', false, 'error', 'empty'); end if;
  if not exists (select 1 from app_chat_members where code = c and username = u) then return jsonb_build_object('ok', false, 'error', 'notmember'); end if;
  if (select count(*) from app_messages where username = u and created_at > now() - interval '1 minute') >= 20 then return jsonb_build_object('ok', false, 'error', 'slow'); end if;
  insert into app_messages (code, username, body) values (c, u, b);
  delete from app_messages where code = c and id < (select coalesce(max(id), 0) - 500 from app_messages where code = c);
  delete from app_messages where created_at < now() - interval '30 days';
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_admin_chats(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  return jsonb_build_object('ok', true, 'rows', coalesce((
    select jsonb_agg(jsonb_build_object('code', c.code, 'name', c.name, 'owner', c.owner,
      'members', (select string_agg(username, ', ') from app_chat_members m where m.code = c.code),
      'count', (select count(*) from app_messages x where x.code = c.code)) order by c.created_at desc)
    from app_chats c), '[]'::jsonb));
end $$;

create or replace function public.nova_admin_chat_msgs(p_token uuid, p_code text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  return jsonb_build_object('ok', true, 'rows', coalesce((
    select jsonb_agg(jsonb_build_object('id', id, 'username', username, 'body', body, 'at', created_at) order by id)
    from (select * from app_messages where code = upper(p_code) order by id desc limit 200) x), '[]'::jsonb));
end $$;

create or replace function public.nova_admin_chat_delete(p_token uuid, p_code text, p_msg bigint default null) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not nova_admin_ok(p_token) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  if p_msg is not null then delete from app_messages where id = p_msg and code = upper(p_code);
  else delete from app_chats where code = upper(p_code); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.nova_profile(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select u.username, u.created_at, u.last_login, u.sign_in_count, u.is_admin, u.avatar into r
    from app_sessions s join app_users u on u.username = s.username
    where s.token = p_token and s.created_at > now() - interval '7 days' and not u.deleted;
  if not found then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  return jsonb_build_object('ok', true, 'username', r.username, 'created', r.created_at, 'last', r.last_login,
    'count', r.sign_in_count, 'admin', r.is_admin, 'avatar', r.avatar);
end $$;

revoke execute on function public.nova_chat_code() from public, anon, authenticated;
grant execute on function public.nova_set_avatar(uuid,text), public.nova_rename(uuid,text), public.nova_friends(uuid),
  public.nova_friend_request(uuid,text), public.nova_friend_respond(uuid,text,boolean), public.nova_chat_create(uuid,text),
  public.nova_chat_join(uuid,text), public.nova_chat_leave(uuid,text), public.nova_chats(uuid), public.nova_chat_msgs(uuid,text,bigint),
  public.nova_chat_send(uuid,text,text), public.nova_admin_chats(uuid), public.nova_admin_chat_msgs(uuid,text),
  public.nova_admin_chat_delete(uuid,text,bigint), public.nova_profile(uuid) to anon;
