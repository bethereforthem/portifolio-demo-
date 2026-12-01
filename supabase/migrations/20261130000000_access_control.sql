-- =============================================================================
-- ThinkBig Lin Cyber: URL access control (IP / CIDR, country, devices,
-- sessions, host allowlist) and access logging.
--
-- Every table here is server-only: RLS is on with NO policies and anon /
-- authenticated get no privileges, so only the server's secret key
-- (service_role) can read or write them. The browser never talks to them.
-- =============================================================================

-- 1. Policy (a single row, id = 1) --------------------------------------------
create table if not exists public.security_policy (
  id                   smallint primary key default 1 check (id = 1),
  force_https          boolean  not null default true,
  hsts                 boolean  not null default true,
  -- 'open': everyone except blocked IPs; 'allowlist': only allowed IPs / ranges
  ip_mode              text     not null default 'open' check (ip_mode in ('open', 'allowlist')),
  geo_enabled          boolean  not null default false,
  -- 'allow': only the listed countries; 'block': everyone except the listed countries
  geo_mode             text     not null default 'allow' check (geo_mode in ('allow', 'block')),
  countries            text[]   not null default '{}',
  -- what to do when the country cannot be determined
  unknown_country      text     not null default 'allow' check (unknown_country in ('allow', 'deny')),
  -- which visitors must use an approved device
  device_mode          text     not null default 'off' check (device_mode in ('off', 'admins', 'members', 'all')),
  -- extra host names allowed besides SITE_URL's host
  allowed_hosts        text[]   not null default '{}',
  session_max_hours    integer  not null default 168 check (session_max_hours between 1 and 720),
  session_idle_minutes integer  not null default 0   check (session_idle_minutes between 0 and 10080),
  login_alerts         boolean  not null default true,
  updated_at           timestamptz not null default now(),
  updated_by           uuid references auth.users (id) on delete set null
);
insert into public.security_policy (id) values (1) on conflict (id) do nothing;

-- 2. IP rules (single addresses or CIDR ranges, IPv4 and IPv6) ----------------
create table if not exists public.access_ip_rules (
  id          uuid primary key default gen_random_uuid(),
  cidr        text not null check (length(cidr) between 3 and 64),
  action      text not null check (action in ('allow', 'block')),
  note        text check (length(note) <= 200),
  expires_at  timestamptz,               -- null = permanent
  created_at  timestamptz not null default now(),
  created_by  uuid references auth.users (id) on delete set null,
  unique (cidr, action)
);

-- 3. Users allowed in despite the IP allowlist / country rules ----------------
create table if not exists public.access_exempt_users (
  user_id     uuid primary key references auth.users (id) on delete cascade,
  note        text check (length(note) <= 200),
  created_at  timestamptz not null default now(),
  created_by  uuid references auth.users (id) on delete set null
);

-- 4. Devices (a random HttpOnly cookie per browser; only its hash is stored) --
create table if not exists public.access_devices (
  id            uuid primary key default gen_random_uuid(),
  token_hash    text not null unique,
  code          text not null,            -- short code shown to the visitor
  user_id       uuid references auth.users (id) on delete set null,
  label         text check (length(label) <= 80),
  user_agent    text,
  status        text not null default 'registered' check (status in ('registered', 'approved', 'revoked')),
  first_ip      text,
  last_ip       text,
  last_country  text,
  created_at    timestamptz not null default now(),
  last_seen_at  timestamptz not null default now(),
  approved_at   timestamptz,
  approved_by   uuid references auth.users (id) on delete set null
);
create index if not exists access_devices_user_idx on public.access_devices (user_id);
create index if not exists access_devices_code_idx on public.access_devices (code);

-- 5. Login sessions with their device and location ----------------------------
create table if not exists public.access_sessions (
  session_id    uuid primary key,          -- Supabase auth session id (JWT "session_id")
  user_id       uuid not null references auth.users (id) on delete cascade,
  device_id     uuid references public.access_devices (id) on delete set null,
  ip            text,
  country       text,
  user_agent    text,
  created_at    timestamptz not null default now(),
  last_seen_at  timestamptz not null default now(),
  revoked_at    timestamptz,
  revoke_reason text
);
create index if not exists access_sessions_user_idx on public.access_sessions (user_id, created_at desc);

-- 6. Access log (no query strings, tokens or passwords are ever stored) -------
create table if not exists public.access_logs (
  id           bigint generated always as identity primary key,
  created_at   timestamptz not null default now(),
  ip           text,
  country      text,
  method       text,
  host         text,
  path         text,
  user_agent   text,
  device_code  text,
  user_id      uuid,
  decision     text not null check (decision in ('allowed', 'denied')),
  reason       text,
  status       integer
);
create index if not exists access_logs_created_idx  on public.access_logs (created_at desc);
create index if not exists access_logs_decision_idx on public.access_logs (decision, created_at desc);
create index if not exists access_logs_ip_idx       on public.access_logs (ip, created_at desc);

-- 7. Lock the tables down: server (service_role) only -------------------------
alter table public.security_policy     enable row level security;
alter table public.access_ip_rules     enable row level security;
alter table public.access_exempt_users enable row level security;
alter table public.access_devices      enable row level security;
alter table public.access_sessions     enable row level security;
alter table public.access_logs         enable row level security;

revoke all on public.security_policy, public.access_ip_rules, public.access_exempt_users,
  public.access_devices, public.access_sessions, public.access_logs from anon, authenticated;
grant all on public.security_policy, public.access_ip_rules, public.access_exempt_users,
  public.access_devices, public.access_sessions, public.access_logs to service_role;
grant usage, select on all sequences in schema public to service_role;

-- 8. Supabase Auth sessions: list and revoke (server only) --------------------
-- Returned as JSON so the function keeps working if Supabase adds columns.
create or replace function public.admin_list_auth_sessions(p_limit integer default 200)
returns setof jsonb
language sql
security definer
set search_path = ''
as $$
  select to_jsonb(s) || jsonb_build_object('email', u.email)
  from auth.sessions s
  join auth.users u on u.id = s.user_id
  order by s.created_at desc
  limit least(greatest(p_limit, 1), 500);
$$;

-- Deleting the session also deletes its refresh tokens, so it cannot be renewed.
create or replace function public.admin_revoke_auth_session(p_session uuid)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  delete from auth.sessions where id = p_session;
  return found;
end;
$$;

create or replace function public.admin_revoke_user_sessions(p_user uuid)
returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare n integer;
begin
  delete from auth.sessions where user_id = p_user;
  get diagnostics n = row_count;
  return n;
end;
$$;

revoke execute on function public.admin_list_auth_sessions(integer) from public, anon, authenticated;
revoke execute on function public.admin_revoke_auth_session(uuid)    from public, anon, authenticated;
revoke execute on function public.admin_revoke_user_sessions(uuid)   from public, anon, authenticated;
grant  execute on function public.admin_list_auth_sessions(integer) to service_role;
grant  execute on function public.admin_revoke_auth_session(uuid)    to service_role;
grant  execute on function public.admin_revoke_user_sessions(uuid)   to service_role;
