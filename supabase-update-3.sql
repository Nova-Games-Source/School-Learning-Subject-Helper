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
