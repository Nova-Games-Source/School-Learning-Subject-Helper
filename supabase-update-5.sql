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
