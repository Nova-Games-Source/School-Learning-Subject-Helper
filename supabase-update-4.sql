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
