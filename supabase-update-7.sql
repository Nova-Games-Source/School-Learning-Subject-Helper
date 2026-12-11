create table if not exists public.app_ai_usage (username text not null, day date not null default current_date, n int not null default 0, primary key (username, day));
alter table public.app_ai_usage enable row level security;
revoke all on public.app_ai_usage from anon, authenticated;
create or replace function public.nova_ai_take(p_token uuid) returns jsonb language plpgsql security definer set search_path = public as $$
declare u text := nova_user_of(p_token); c int; lim int := 40;
begin
  if u is null then return jsonb_build_object('ok', false, 'error', 'invalid'); end if;
  insert into app_ai_usage (username, day, n) values (u, current_date, 1)
    on conflict (username, day) do update set n = app_ai_usage.n + 1 where app_ai_usage.n < lim returning n into c;
  if c is null then return jsonb_build_object('ok', false, 'error', 'limit'); end if;
  delete from app_ai_usage where day < current_date - 7;
  return jsonb_build_object('ok', true, 'left', lim - c);
end $$;
grant execute on function public.nova_ai_take(uuid) to anon;
