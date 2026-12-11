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
