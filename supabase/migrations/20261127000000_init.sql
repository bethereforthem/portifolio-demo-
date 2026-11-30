-- =============================================================================
-- ThinkBig Lin Cyber – database schema for Supabase (PostgreSQL)
-- Safe to run again: it skips what already exists and creates what is missing.
-- Run on your Supabase project:
--   Dashboard → SQL Editor → New query → paste this whole file → Run
-- (or with the Supabase CLI: `supabase db push`)
--
-- Security model
--   * Row Level Security (RLS) is enabled on every table.
--   * Users get column-level grants only, so they can never change their own
--     role, verification flags, course progress, certificates or statuses.
--     Those fields are written by the Node.js server with the secret key.
--   * Users who turned on MFA must be at aal2 to read sensitive tables.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. Tables
-- -----------------------------------------------------------------------------

create table if not exists public.organizations (
  id          uuid primary key default gen_random_uuid(),
  name        text not null check (char_length(name) between 2 and 120),
  sector      text check (char_length(sector) <= 80),
  country     text check (char_length(country) <= 80),
  created_at  timestamptz not null default now()
);

create table if not exists public.profiles (
  id               uuid primary key references auth.users (id) on delete cascade,
  full_name        text not null check (char_length(full_name) between 1 and 120),
  phone            text check (char_length(phone) <= 30),
  role             text not null default 'learner'
                   check (role in ('learner', 'client', 'expert', 'trainer', 'admin')),
  organization_id  uuid references public.organizations (id) on delete set null,
  created_at       timestamptz not null default now()
);

create table if not exists public.expert_profiles (
  user_id      uuid primary key references public.profiles (id) on delete cascade,
  skills       text[] not null default '{}',
  bio          text check (char_length(bio) <= 2000),
  is_verified  boolean not null default false,
  rating       numeric(2, 1) check (rating between 0 and 5),
  created_at   timestamptz not null default now()
);

create table if not exists public.learning_articles (
  id            uuid primary key default gen_random_uuid(),
  author_id     uuid references public.profiles (id) on delete set null,
  title         text not null check (char_length(title) between 3 and 200),
  topic         text not null check (char_length(topic) <= 80),
  level         text not null default 'beginner'
                check (level in ('beginner', 'intermediate', 'advanced')),
  body          text not null check (char_length(body) <= 50000),
  is_published  boolean not null default false,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);

create table if not exists public.courses (
  id              uuid primary key default gen_random_uuid(),
  trainer_id      uuid references public.profiles (id) on delete set null,
  title           text not null check (char_length(title) between 3 and 200),
  description     text check (char_length(description) <= 5000),
  level           text not null default 'beginner'
                  check (level in ('beginner', 'intermediate', 'advanced')),
  duration_hours  int not null check (duration_hours between 1 and 500),
  mode            text not null default 'online' check (mode in ('online', 'classroom')),
  is_published    boolean not null default false,
  created_at      timestamptz not null default now()
);

create table if not exists public.lessons (
  id          uuid primary key default gen_random_uuid(),
  course_id   uuid not null references public.courses (id) on delete cascade,
  title       text not null check (char_length(title) between 3 and 200),
  content     text check (char_length(content) <= 50000),
  file_path   text,                       -- object in the private "course-files" bucket
  position    int not null check (position > 0),
  created_at  timestamptz not null default now(),
  unique (course_id, position)
);

create table if not exists public.enrollments (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null references public.profiles (id) on delete cascade,
  course_id    uuid not null references public.courses (id) on delete cascade,
  progress     int not null default 0 check (progress between 0 and 100),
  status       text not null default 'active' check (status in ('active', 'completed')),
  enrolled_at  timestamptz not null default now(),
  unique (user_id, course_id)
);

create table if not exists public.certificates (
  id             uuid primary key default gen_random_uuid(),
  enrollment_id  uuid not null unique references public.enrollments (id) on delete cascade,
  code           text not null unique
                 default upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 12)),
  issued_at      timestamptz not null default now()
);

create table if not exists public.issues (
  id             uuid primary key default gen_random_uuid(),
  reporter_id    uuid not null references public.profiles (id) on delete cascade,
  expert_id      uuid references public.expert_profiles (user_id) on delete set null,
  title          text not null check (char_length(title) between 5 and 150),
  description    text not null check (char_length(description) between 10 and 5000),
  category       text not null default 'other'
                 check (category in ('account_hacked', 'phishing', 'malware', 'data_leak',
                                     'network', 'fraud', 'other')),
  severity       text not null default 'medium' check (severity in ('low', 'medium', 'high')),
  visibility     text not null default 'private' check (visibility in ('public', 'private')),
  status         text not null default 'open' check (status in ('open', 'assigned', 'solved')),
  evidence_path  text,                    -- object in the private "evidence" bucket
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now()
);

create table if not exists public.issue_replies (
  id          uuid primary key default gen_random_uuid(),
  issue_id    uuid not null references public.issues (id) on delete cascade,
  author_id   uuid not null references public.profiles (id) on delete cascade,
  body        text not null check (char_length(body) between 1 and 5000),
  created_at  timestamptz not null default now()
);

create table if not exists public.services (
  id           int generated always as identity primary key,
  slug         text not null unique,
  name         text not null,
  description  text,
  is_active    boolean not null default true
);

create table if not exists public.service_requests (
  id               uuid primary key default gen_random_uuid(),
  organization_id  uuid not null references public.organizations (id) on delete cascade,
  requested_by     uuid references public.profiles (id) on delete set null,
  service_id       int not null references public.services (id),
  scope            text check (char_length(scope) <= 5000),
  status           text not null default 'new'
                   check (status in ('new', 'quoted', 'in_progress', 'done')),
  assigned_to      uuid references public.profiles (id) on delete set null,
  created_at       timestamptz not null default now()
);

create table if not exists public.reports (
  id           uuid primary key default gen_random_uuid(),
  request_id   uuid not null references public.service_requests (id) on delete cascade,
  file_path    text not null,             -- object in the private "reports" bucket
  uploaded_by  uuid references public.profiles (id) on delete set null,
  created_at   timestamptz not null default now()
);

create table if not exists public.security_logs (
  id          bigint generated always as identity primary key,
  user_id     uuid references auth.users (id) on delete set null,
  event       text not null check (char_length(event) <= 60),
  ip_address  inet,
  details     text check (char_length(details) <= 500),
  created_at  timestamptz not null default now()
);

create table if not exists public.threat_alerts (
  id            bigint generated always as identity primary key,
  title         text not null check (char_length(title) <= 200),
  severity      text not null default 'medium' check (severity in ('low', 'medium', 'high')),
  summary       text check (char_length(summary) <= 2000),
  source_url    text,
  published_at  timestamptz not null default now()
);

create table if not exists public.newsletter_subscribers (
  id             bigint generated always as identity primary key,
  email          text not null unique
                 check (char_length(email) <= 254 and email ~ '^[^\s@]+@[^\s@]+\.[^\s@]+$'),
  subscribed_at  timestamptz not null default now()
);

-- Indexes for the foreign keys used in RLS rules and lookups
create index if not exists profiles_organization_id_idx on public.profiles (organization_id);
create index if not exists courses_trainer_id_idx on public.courses (trainer_id);
create index if not exists lessons_course_id_idx on public.lessons (course_id);
create index if not exists enrollments_course_id_idx on public.enrollments (course_id);
create index if not exists issues_reporter_id_idx on public.issues (reporter_id);
create index if not exists issues_expert_id_idx on public.issues (expert_id);
create index if not exists issue_replies_issue_id_idx on public.issue_replies (issue_id);
create index if not exists service_requests_organization_id_idx on public.service_requests (organization_id);
create index if not exists service_requests_assigned_to_idx on public.service_requests (assigned_to);
create index if not exists reports_request_id_idx on public.reports (request_id);
create index if not exists security_logs_user_id_idx on public.security_logs (user_id);

-- -----------------------------------------------------------------------------
-- 2. Helper functions (security definer: they read tables without being
--    blocked by RLS, so policies do not call themselves in a loop)
-- -----------------------------------------------------------------------------

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.profiles where id = (select auth.uid()) and role = 'admin'
  );
$$;

create or replace function public.my_role()
returns text language sql stable security definer set search_path = '' as $$
  select role from public.profiles where id = (select auth.uid());
$$;

create or replace function public.my_org_id()
returns uuid language sql stable security definer set search_path = '' as $$
  select organization_id from public.profiles where id = (select auth.uid());
$$;

-- True when the session is at aal2, or when the user has not turned on MFA yet.
-- Once a user verifies an MFA factor, sensitive rows need aal2 (Supabase pattern
-- "enforce MFA for users who opted in").
create or replace function public.mfa_ok()
returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select auth.jwt() ->> 'aal'), 'aal1') = 'aal2'
      or not exists (
        select 1 from auth.mfa_factors f
        where f.user_id = (select auth.uid()) and f.status = 'verified'
      );
$$;

-- Public certificate check: anyone with the code sees name, course and date only.
create or replace function public.verify_certificate(p_code text)
returns table (full_name text, course_title text, issued_at timestamptz)
language sql stable security definer set search_path = '' as $$
  select p.full_name, c.title, ce.issued_at
  from public.certificates ce
  join public.enrollments e on e.id = ce.enrollment_id
  join public.profiles p on p.id = e.user_id
  join public.courses c on c.id = e.course_id
  where ce.code = upper(trim(p_code));
$$;

revoke execute on function public.verify_certificate(text) from public;
grant execute on function public.verify_certificate(text) to anon, authenticated;

create or replace function public.set_updated_at()
returns trigger language plpgsql set search_path = '' as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists issues_updated_at on public.issues;
create trigger issues_updated_at before update on public.issues
  for each row execute function public.set_updated_at();
drop trigger if exists articles_updated_at on public.learning_articles;
create trigger articles_updated_at before update on public.learning_articles
  for each row execute function public.set_updated_at();

-- -----------------------------------------------------------------------------
-- 3. New user → profile (+ organization and first service request)
--    The role is ALWAYS 'learner' (or 'client' with an organization);
--    it is never taken from user-supplied metadata.
-- -----------------------------------------------------------------------------

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  meta      jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb);
  org_name  text  := left(nullif(trim(meta ->> 'organization'), ''), 120);
  org_id    uuid;
  svc_id    int;
begin
  if org_name is not null and char_length(org_name) >= 2 then
    insert into public.organizations (name) values (org_name) returning id into org_id;
  end if;

  insert into public.profiles (id, full_name, phone, role, organization_id)
  values (
    new.id,
    coalesce(left(nullif(trim(meta ->> 'full_name'), ''), 120), 'Member'),
    left(nullif(trim(meta ->> 'phone'), ''), 30),
    case when org_id is null then 'learner' else 'client' end,
    org_id
  );

  if org_id is not null then
    select id into svc_id from public.services
    where slug = meta ->> 'service' and is_active;
    if svc_id is not null then
      insert into public.service_requests (organization_id, requested_by, service_id, scope)
      values (org_id, new.id, svc_id, 'Selected at registration');
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- -----------------------------------------------------------------------------
-- 4. Privileges: start from nothing, then grant only what each role needs.
--    (RLS policies below decide WHICH rows; grants decide WHICH columns.)
-- -----------------------------------------------------------------------------

revoke all on all tables in schema public from anon, authenticated;

-- Explicit base privileges (do not rely on Supabase's default privileges).
-- The server's secret key (service_role) needs full access; RLS does not apply to it.
grant usage on schema public to anon, authenticated, service_role;
grant all on all tables in schema public to service_role;
grant all on all sequences in schema public to service_role;
grant usage on all sequences in schema public to anon, authenticated;
grant execute on all functions in schema public to service_role;

-- profiles: users may edit only their name and phone
grant select on public.profiles to authenticated;
grant update (full_name, phone) on public.profiles to authenticated;

grant select on public.organizations to authenticated;

-- expert applications: users write skills and bio; only admins verify (server)
grant select on public.expert_profiles to anon, authenticated;
grant insert (user_id, skills, bio), update (skills, bio) on public.expert_profiles to authenticated;

-- learning content: authors/trainers write text; admins publish (server)
grant select on public.learning_articles to anon, authenticated;
grant insert (author_id, title, topic, level, body),
      update (title, topic, level, body) on public.learning_articles to authenticated;

grant select on public.courses to anon, authenticated;
grant insert (trainer_id, title, description, level, duration_hours, mode),
      update (title, description, level, duration_hours, mode) on public.courses to authenticated;

grant select, delete on public.lessons to authenticated;
grant insert (course_id, title, content, file_path, position),
      update (title, content, file_path, position) on public.lessons to authenticated;

-- enrollments: users join or leave; progress and status are written by the server
grant select, delete on public.enrollments to authenticated;
grant insert (user_id, course_id) on public.enrollments to authenticated;

grant select on public.certificates to authenticated;

-- support: users post; assignment of an expert is done by the server
grant select on public.issues to authenticated;
grant insert (reporter_id, title, description, category, severity, visibility, evidence_path),
      update (title, description, category, severity, visibility, status) on public.issues to authenticated;

grant select on public.issue_replies to authenticated;
grant insert (issue_id, author_id, body) on public.issue_replies to authenticated;

grant select on public.services to anon, authenticated;

-- company services: clients create requests; status and team are set by the server
grant select on public.service_requests to authenticated;
grant insert (organization_id, requested_by, service_id, scope) on public.service_requests to authenticated;

grant select on public.reports to authenticated;

grant select on public.security_logs to authenticated;

grant select on public.threat_alerts to anon, authenticated;

grant insert (email) on public.newsletter_subscribers to anon, authenticated;

-- -----------------------------------------------------------------------------
-- 5. Row Level Security
-- -----------------------------------------------------------------------------

alter table public.organizations          enable row level security;
alter table public.profiles               enable row level security;
alter table public.expert_profiles        enable row level security;
alter table public.learning_articles      enable row level security;
alter table public.courses                enable row level security;
alter table public.lessons                enable row level security;
alter table public.enrollments            enable row level security;
alter table public.certificates           enable row level security;
alter table public.issues                 enable row level security;
alter table public.issue_replies          enable row level security;
alter table public.services               enable row level security;
alter table public.service_requests       enable row level security;
alter table public.reports                enable row level security;
alter table public.security_logs          enable row level security;
alter table public.threat_alerts          enable row level security;
alter table public.newsletter_subscribers enable row level security;

-- MFA guard on sensitive tables (restrictive = must ALSO pass)
drop policy if exists "mfa required when enabled" on public.profiles;
create policy "mfa required when enabled" on public.profiles
  as restrictive to authenticated using ((select public.mfa_ok()));
drop policy if exists "mfa required when enabled" on public.organizations;
create policy "mfa required when enabled" on public.organizations
  as restrictive to authenticated using ((select public.mfa_ok()));
drop policy if exists "mfa required when enabled" on public.enrollments;
create policy "mfa required when enabled" on public.enrollments
  as restrictive to authenticated using ((select public.mfa_ok()));
drop policy if exists "mfa required when enabled" on public.certificates;
create policy "mfa required when enabled" on public.certificates
  as restrictive to authenticated using ((select public.mfa_ok()));
drop policy if exists "mfa required when enabled" on public.issues;
create policy "mfa required when enabled" on public.issues
  as restrictive to authenticated using ((select public.mfa_ok()));
drop policy if exists "mfa required when enabled" on public.issue_replies;
create policy "mfa required when enabled" on public.issue_replies
  as restrictive to authenticated using ((select public.mfa_ok()));
drop policy if exists "mfa required when enabled" on public.service_requests;
create policy "mfa required when enabled" on public.service_requests
  as restrictive to authenticated using ((select public.mfa_ok()));
drop policy if exists "mfa required when enabled" on public.reports;
create policy "mfa required when enabled" on public.reports
  as restrictive to authenticated using ((select public.mfa_ok()));

-- profiles
drop policy if exists "own profile or admin" on public.profiles;
create policy "own profile or admin" on public.profiles
  for select to authenticated
  using (id = (select auth.uid()) or (select public.is_admin()));
drop policy if exists "update own profile" on public.profiles;
create policy "update own profile" on public.profiles
  for update to authenticated
  using (id = (select auth.uid())) with check (id = (select auth.uid()));

-- organizations
drop policy if exists "own organization or admin" on public.organizations;
create policy "own organization or admin" on public.organizations
  for select to authenticated
  using (id = (select public.my_org_id()) or (select public.is_admin()));

-- expert_profiles
drop policy if exists "verified experts are public" on public.expert_profiles;
create policy "verified experts are public" on public.expert_profiles
  for select to anon, authenticated
  using (is_verified or user_id = (select auth.uid()) or (select public.is_admin()));
drop policy if exists "apply as expert" on public.expert_profiles;
create policy "apply as expert" on public.expert_profiles
  for insert to authenticated with check (user_id = (select auth.uid()));
drop policy if exists "edit own expert profile" on public.expert_profiles;
create policy "edit own expert profile" on public.expert_profiles
  for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

-- learning_articles
drop policy if exists "published articles are public" on public.learning_articles;
create policy "published articles are public" on public.learning_articles
  for select to anon, authenticated
  using (is_published or author_id = (select auth.uid()) or (select public.is_admin()));
drop policy if exists "experts and trainers write articles" on public.learning_articles;
create policy "experts and trainers write articles" on public.learning_articles
  for insert to authenticated
  with check (author_id = (select auth.uid())
              and (select public.my_role()) in ('expert', 'trainer', 'admin'));
drop policy if exists "authors edit own articles" on public.learning_articles;
create policy "authors edit own articles" on public.learning_articles
  for update to authenticated
  using (author_id = (select auth.uid())) with check (author_id = (select auth.uid()));

-- courses
drop policy if exists "published courses are public" on public.courses;
create policy "published courses are public" on public.courses
  for select to anon, authenticated
  using (is_published or trainer_id = (select auth.uid()) or (select public.is_admin()));
drop policy if exists "trainers create courses" on public.courses;
create policy "trainers create courses" on public.courses
  for insert to authenticated
  with check (trainer_id = (select auth.uid())
              and (select public.my_role()) in ('trainer', 'admin'));
drop policy if exists "trainers edit own courses" on public.courses;
create policy "trainers edit own courses" on public.courses
  for update to authenticated
  using (trainer_id = (select auth.uid())) with check (trainer_id = (select auth.uid()));

-- lessons: enrolled learners, the course trainer and admins
drop policy if exists "lessons for enrolled learners and trainer" on public.lessons;
create policy "lessons for enrolled learners and trainer" on public.lessons
  for select to authenticated
  using (
    exists (select 1 from public.enrollments e
            where e.course_id = lessons.course_id and e.user_id = (select auth.uid()))
    or exists (select 1 from public.courses c
               where c.id = lessons.course_id and c.trainer_id = (select auth.uid()))
    or (select public.is_admin())
  );
drop policy if exists "trainer manages lessons" on public.lessons;
create policy "trainer manages lessons" on public.lessons
  for all to authenticated
  using (exists (select 1 from public.courses c
                 where c.id = lessons.course_id and c.trainer_id = (select auth.uid())))
  with check (exists (select 1 from public.courses c
                      where c.id = lessons.course_id and c.trainer_id = (select auth.uid())));

-- enrollments
drop policy if exists "own enrollments, trainer or admin" on public.enrollments;
create policy "own enrollments, trainer or admin" on public.enrollments
  for select to authenticated
  using (
    user_id = (select auth.uid())
    or exists (select 1 from public.courses c
               where c.id = enrollments.course_id and c.trainer_id = (select auth.uid()))
    or (select public.is_admin())
  );
drop policy if exists "join a published course" on public.enrollments;
create policy "join a published course" on public.enrollments
  for insert to authenticated
  with check (
    user_id = (select auth.uid())
    and exists (select 1 from public.courses c
                where c.id = enrollments.course_id and c.is_published)
  );
drop policy if exists "leave own course" on public.enrollments;
create policy "leave own course" on public.enrollments
  for delete to authenticated using (user_id = (select auth.uid()));

-- certificates (inserted only by the server)
drop policy if exists "own certificates or admin" on public.certificates;
create policy "own certificates or admin" on public.certificates
  for select to authenticated
  using (
    exists (select 1 from public.enrollments e
            where e.id = certificates.enrollment_id and e.user_id = (select auth.uid()))
    or (select public.is_admin())
  );

-- issues: public issues for signed-in users; private ones for reporter, expert, admin
drop policy if exists "see public or own issues" on public.issues;
create policy "see public or own issues" on public.issues
  for select to authenticated
  using (
    visibility = 'public'
    or reporter_id = (select auth.uid())
    or expert_id = (select auth.uid())
    or (select public.is_admin())
  );
drop policy if exists "post an issue" on public.issues;
create policy "post an issue" on public.issues
  for insert to authenticated
  with check (reporter_id = (select auth.uid()));
drop policy if exists "reporter or assigned expert updates" on public.issues;
create policy "reporter or assigned expert updates" on public.issues
  for update to authenticated
  using (reporter_id = (select auth.uid()) or expert_id = (select auth.uid()))
  with check (reporter_id = (select auth.uid()) or expert_id = (select auth.uid()));

-- issue_replies: whoever can see the issue can read and reply
drop policy if exists "replies on visible issues" on public.issue_replies;
create policy "replies on visible issues" on public.issue_replies
  for select to authenticated
  using (exists (select 1 from public.issues i where i.id = issue_replies.issue_id));
drop policy if exists "reply on visible issues" on public.issue_replies;
create policy "reply on visible issues" on public.issue_replies
  for insert to authenticated
  with check (author_id = (select auth.uid())
              and exists (select 1 from public.issues i where i.id = issue_replies.issue_id));

-- services
drop policy if exists "active services are public" on public.services;
create policy "active services are public" on public.services
  for select to anon, authenticated using (is_active or (select public.is_admin()));

-- service_requests: members of the company, the assigned person, admins
drop policy if exists "company members, assignee or admin" on public.service_requests;
create policy "company members, assignee or admin" on public.service_requests
  for select to authenticated
  using (
    organization_id = (select public.my_org_id())
    or assigned_to = (select auth.uid())
    or (select public.is_admin())
  );
drop policy if exists "company members create requests" on public.service_requests;
create policy "company members create requests" on public.service_requests
  for insert to authenticated
  with check (organization_id = (select public.my_org_id())
              and requested_by = (select auth.uid()));

-- reports: same people as the request (files are opened through server-made signed links)
drop policy if exists "reports of visible requests" on public.reports;
create policy "reports of visible requests" on public.reports
  for select to authenticated
  using (exists (select 1 from public.service_requests r where r.id = reports.request_id));

-- security_logs (written only by the server)
drop policy if exists "own security log" on public.security_logs;
create policy "own security log" on public.security_logs
  for select to authenticated
  using (user_id = (select auth.uid()) or (select public.is_admin()));

-- threat_alerts
drop policy if exists "alerts are public" on public.threat_alerts;
create policy "alerts are public" on public.threat_alerts
  for select to anon, authenticated using (true);

-- newsletter: anyone can subscribe, nobody can read the list from the client
drop policy if exists "anyone can subscribe" on public.newsletter_subscribers;
create policy "anyone can subscribe" on public.newsletter_subscribers
  for insert to anon, authenticated with check (true);

-- -----------------------------------------------------------------------------
-- 6. Storage: three PRIVATE buckets
--    evidence/<user_id>/<file>      – issue evidence (uploader can read own)
--    course-files/<user_id>/<file>  – trainer uploads (trainer can read own)
--    reports/<request_id>/<file>    – pen-test reports (server only; clients get
--                                      a short-lived signed link from the API)
-- -----------------------------------------------------------------------------

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values
  ('evidence',     'evidence',     false, 10485760, array['image/png', 'image/jpeg', 'application/pdf', 'text/plain']),
  ('course-files', 'course-files', false, 52428800, array['application/pdf', 'video/mp4', 'image/png', 'image/jpeg']),
  ('reports',      'reports',      false, 20971520, array['application/pdf'])
on conflict (id) do nothing;

drop policy if exists "upload own evidence" on storage.objects;
create policy "upload own evidence" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'evidence' and (storage.foldername(name))[1] = (select auth.uid())::text);
drop policy if exists "read own evidence" on storage.objects;
create policy "read own evidence" on storage.objects
  for select to authenticated
  using (bucket_id = 'evidence' and (storage.foldername(name))[1] = (select auth.uid())::text);

drop policy if exists "trainers upload course files" on storage.objects;
create policy "trainers upload course files" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'course-files'
              and (storage.foldername(name))[1] = (select auth.uid())::text
              and (select public.my_role()) in ('trainer', 'admin'));
drop policy if exists "trainers read own course files" on storage.objects;
create policy "trainers read own course files" on storage.objects
  for select to authenticated
  using (bucket_id = 'course-files' and (storage.foldername(name))[1] = (select auth.uid())::text);
-- No policies for "reports": only the server (secret key) can read or write it.
