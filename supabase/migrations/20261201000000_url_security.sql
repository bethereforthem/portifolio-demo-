-- =============================================================================
-- ThinkBig Lin Cyber: advanced URL security
--   - mechanism switches and link-expiry limits (security_policy)
--   - per-URL access policies (url_policies)
--   - HMAC-signed links with expiry, one-time use and revocation (signed_links)
--   - client-certificate (mTLS) identity for devices (access_devices)
--   - richer access log: mechanism, policy, link, country source (access_logs)
--
-- Run AFTER 20261130000000_access_control.sql. Safe to run again.
-- Like the access-control tables, everything here is server-only: RLS on, no
-- policies, no privileges for anon / authenticated. Encryption and signing keys
-- are NOT stored in the database (they live in the server's environment).
-- =============================================================================

-- 1. Mechanism switches -------------------------------------------------------
alter table public.security_policy
  add column if not exists url_policies_enabled     boolean not null default true,
  add column if not exists signed_urls_enabled      boolean not null default true,
  add column if not exists param_encryption_enabled boolean not null default true,
  add column if not exists geo_lookup_enabled       boolean not null default true,
  add column if not exists device_binding           boolean not null default false,
  add column if not exists link_default_minutes     integer not null default 60,
  add column if not exists link_max_minutes         integer not null default 43200;

do $$ begin
  alter table public.security_policy add constraint security_policy_link_minutes_check
    check (link_default_minutes between 1 and 525600 and link_max_minutes between 1 and 525600
           and link_default_minutes <= link_max_minutes);
exception when duplicate_object then null; end $$;

-- 2. Per-URL policies -----------------------------------------------------------
-- pattern: "/services.html" (exact) or "/api/reports/*" (prefix); lower case.
-- The most specific enabled policy for a path applies (exact beats prefix).
create table if not exists public.url_policies (
  id                uuid primary key default gen_random_uuid(),
  name              text not null check (length(name) between 1 and 80),
  pattern           text not null unique check (pattern ~ '^/[a-z0-9._~/-]*\*?$' and length(pattern) <= 200),
  enabled           boolean not null default true,
  require_login     boolean not null default false,
  require_signature boolean not null default false,
  encrypted_params  text[]  not null default '{}',
  -- 'inherit': only the site-wide IP rules; 'allowlist': only allow_cidrs may open it.
  -- block_cidrs are refused in both modes.
  ip_mode           text    not null default 'inherit' check (ip_mode in ('inherit', 'allowlist')),
  allow_cidrs       text[]  not null default '{}',
  block_cidrs       text[]  not null default '{}',
  -- 'inherit': only the site-wide country rule; 'allow': only listed; 'block': all but listed
  geo_mode          text    not null default 'inherit' check (geo_mode in ('inherit', 'allow', 'block')),
  countries         text[]  not null default '{}',
  unknown_country   text    not null default 'deny' check (unknown_country in ('allow', 'deny')),
  -- 'approved': an approved device key; 'certificate': a verified client certificate
  -- registered to an approved device (mTLS)
  device_mode       text    not null default 'inherit' check (device_mode in ('inherit', 'approved', 'certificate')),
  note              text check (length(note) <= 200),
  created_at        timestamptz not null default now(),
  created_by        uuid references auth.users (id) on delete set null,
  updated_at        timestamptz not null default now(),
  updated_by        uuid references auth.users (id) on delete set null
);

-- 3. Signed links ------------------------------------------------------------------
-- The full URL (its signature) is shown to the admin once and never stored:
-- only a SHA-256 hash of the signature, to bind this row to that exact URL.
-- Parameter VALUES are never stored either, only their names.
create table if not exists public.signed_links (
  id             uuid primary key,
  kind           text not null default 'path' check (kind in ('path', 'report')),
  path           text not null check (length(path) between 1 and 300),
  target         text check (length(target) <= 100),
  param_keys     text[] not null default '{}',
  encrypted_keys text[] not null default '{}',
  sig_hash       text not null check (sig_hash ~ '^[0-9a-f]{64}$'),
  expires_at     timestamptz not null,
  max_uses       integer check (max_uses is null or max_uses between 1 and 100000),
  use_count      integer not null default 0,
  note           text check (length(note) <= 200),
  created_at     timestamptz not null default now(),
  created_by     uuid references auth.users (id) on delete set null,
  revoked_at     timestamptz,
  revoked_by     uuid references auth.users (id) on delete set null,
  last_used_at   timestamptz,
  last_used_ip   text
);
create index if not exists signed_links_created_idx on public.signed_links (created_at desc);

-- Atomic check-and-use, so a one-time link cannot be used twice even by two
-- requests arriving at the same moment.
create or replace function public.consume_signed_link(p_id uuid, p_sig_hash text, p_path text, p_ip text)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare l public.signed_links%rowtype;
begin
  select * into l from public.signed_links where id = p_id for update;
  if not found or l.sig_hash <> p_sig_hash or l.path <> p_path then return 'not_found'; end if;
  if l.revoked_at is not null then return 'revoked'; end if;
  if l.expires_at <= now() then return 'expired'; end if;
  if l.max_uses is not null and l.use_count >= l.max_uses then return 'used'; end if;
  update public.signed_links
     set use_count = use_count + 1, last_used_at = now(), last_used_ip = left(p_ip, 64)
   where id = p_id;
  return 'ok';
end;
$$;

-- 4. Device certificates (mTLS) ------------------------------------------------------
alter table public.access_devices
  add column if not exists cert_fingerprint text check (cert_fingerprint ~ '^[0-9a-f]{64}$'),
  add column if not exists cert_subject     text check (length(cert_subject) <= 300),
  add column if not exists cert_expires_at  timestamptz;
create unique index if not exists access_devices_cert_idx on public.access_devices (cert_fingerprint) where cert_fingerprint is not null;

-- 5. Access log: which mechanism decided, and for which policy / link ------------------
alter table public.access_logs
  add column if not exists mechanism      text,
  add column if not exists policy_id      uuid,
  add column if not exists link_id        uuid,
  add column if not exists country_source text;
create index if not exists access_logs_mechanism_idx on public.access_logs (mechanism, created_at desc);
create index if not exists access_logs_device_idx    on public.access_logs (device_code, created_at desc);

-- 6. MAC address rules (enforced for visitors on the server's own LAN, via ARP) ---
create table if not exists public.access_mac_rules (
  id          uuid primary key default gen_random_uuid(),
  mac         text not null unique check (mac ~ '^([0-9a-f]{2}:){5}[0-9a-f]{2}$'),
  note        text check (length(note) <= 200),
  expires_at  timestamptz,               -- null = permanent
  created_at  timestamptz not null default now(),
  created_by  uuid references auth.users (id) on delete set null
);
alter table public.access_logs add column if not exists mac text;

-- 7. Lock down: server (service_role) only ----------------------------------------------
alter table public.url_policies     enable row level security;
alter table public.signed_links     enable row level security;
alter table public.access_mac_rules enable row level security;
revoke all on public.url_policies, public.signed_links, public.access_mac_rules from anon, authenticated;
grant all on public.url_policies, public.signed_links, public.access_mac_rules to service_role;

revoke execute on function public.consume_signed_link(uuid, text, text, text) from public, anon, authenticated;
grant  execute on function public.consume_signed_link(uuid, text, text, text) to service_role;
