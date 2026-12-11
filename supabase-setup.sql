-- Fee register access codes. Paste this whole file into Supabase > SQL Editor and press Run.
-- BEFORE running: change CHANGE-THIS-TO-A-LONG-SECRET below to your own long secret
-- (for example 4 or 5 random words with numbers). This is your admin password. Keep it private.

create table if not exists public.access_codes (
  code        text primary key,
  label       text,
  device_id   text,
  active      boolean not null default true,
  expires_at  date not null,
  created_at  timestamptz not null default now(),
  claimed_at  timestamptz
);

create table if not exists public.admin_settings (
  id     int primary key default 1,
  secret text not null
);

-- Lock both tables so nobody can read or change them directly. Only the functions below can.
alter table public.access_codes   enable row level security;
alter table public.admin_settings enable row level security;

insert into public.admin_settings (id, secret)
values (1, 'CHANGE-THIS-TO-A-LONG-SECRET')
on conflict (id) do nothing;

-- Used inside the admin functions only.
create or replace function public.admin_ok(p_admin text)
returns boolean language sql security definer set search_path = public as $$
  select exists (select 1 from admin_settings where id = 1 and secret = p_admin)
$$;

-- Called by the app. Links a code to the first phone that uses it.
create or replace function public.check_access(p_code text, p_device text)
returns json language plpgsql security definer set search_path = public as $$
declare
  r public.access_codes%rowtype;
  c text := upper(trim(p_code));
begin
  select * into r from access_codes where code = c for update;
  if not found then
    return json_build_object('ok', false, 'reason', 'invalid');
  end if;
  if not r.active then
    return json_build_object('ok', false, 'reason', 'disabled');
  end if;
  if r.expires_at < current_date then
    return json_build_object('ok', false, 'reason', 'expired', 'expires_at', r.expires_at);
  end if;
  if r.device_id is null then
    update access_codes set device_id = p_device, claimed_at = now() where code = c;
  elsif r.device_id <> p_device then
    return json_build_object('ok', false, 'reason', 'other_device');
  end if;
  return json_build_object('ok', true, 'expires_at', r.expires_at);
end $$;

-- Admin: list all codes.
create or replace function public.admin_list(p_admin text)
returns setof public.access_codes language plpgsql security definer set search_path = public as $$
begin
  if not admin_ok(p_admin) then raise exception 'not allowed'; end if;
  return query select * from access_codes order by created_at desc;
end $$;

-- Admin: make a new code that lasts p_days days.
create or replace function public.admin_create(p_admin text, p_label text, p_days int)
returns text language plpgsql security definer set search_path = public as $$
declare v text;
begin
  if not admin_ok(p_admin) then raise exception 'not allowed'; end if;
  v := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 10));
  v := substr(v, 1, 5) || '-' || substr(v, 6, 5);
  insert into access_codes (code, label, expires_at)
  values (v, p_label, current_date + greatest(coalesce(p_days, 30), 1));
  return v;
end $$;

-- Admin: switch on/off, free the phone slot, or add days.
create or replace function public.admin_update(p_admin text, p_code text, p_active boolean, p_reset boolean, p_extend int)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not admin_ok(p_admin) then raise exception 'not allowed'; end if;
  update access_codes set
    active     = coalesce(p_active, active),
    device_id  = case when coalesce(p_reset, false) then null else device_id end,
    expires_at = case when coalesce(p_extend, 0) > 0
                      then greatest(expires_at, current_date) + p_extend
                      else expires_at end
  where code = p_code;
end $$;

revoke all on function public.admin_ok(text) from public, anon, authenticated;
grant execute on function public.check_access(text, text) to anon, authenticated;
grant execute on function public.admin_list(text) to anon, authenticated;
grant execute on function public.admin_create(text, text, int) to anon, authenticated;
grant execute on function public.admin_update(text, text, boolean, boolean, int) to anon, authenticated;
