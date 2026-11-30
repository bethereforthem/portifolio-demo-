-- =============================================================================
-- ThinkBig Lin Cyber – platform content and features (run AFTER the 27 and 28 files)
-- Safe to run again: it skips what already exists and creates what is missing.
--
-- Adds: website content (settings, testimonials, FAQ), richer services,
-- contact inbox, notifications, course quizzes, events and registrations,
-- plus database functions and triggers that hold the business rules.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. Tables
-- -----------------------------------------------------------------------------

-- Services shown on the landing page
alter table public.services add column if not exists image_url text;
alter table public.services add column if not exists sort_order int not null default 100;
alter table public.services add column if not exists features text[] not null default '{}';

-- Website settings (contact details, hero words, statistics, "why us" points…)
create table if not exists public.site_settings (
  key         text primary key check (key ~ '^[a-z_]{2,40}$'),
  value       jsonb not null,
  updated_at  timestamptz not null default now()
);

create table if not exists public.testimonials (
  id            uuid primary key default gen_random_uuid(),
  author_name   text not null check (char_length(author_name) between 2 and 80),
  author_title  text check (char_length(author_title) <= 120),
  quote         text not null check (char_length(quote) between 10 and 600),
  rating        smallint not null default 5 check (rating between 1 and 5),
  sort_order    int not null default 100,
  is_published  boolean not null default true,
  created_at    timestamptz not null default now()
);

create table if not exists public.faqs (
  id            uuid primary key default gen_random_uuid(),
  question      text not null check (char_length(question) between 5 and 300),
  answer        text not null check (char_length(answer) between 5 and 3000),
  category      text not null default 'General' check (char_length(category) <= 40),
  sort_order    int not null default 100,
  is_published  boolean not null default true,
  created_at    timestamptz not null default now()
);

-- Messages from the public contact form (read only by admins, through the server)
create table if not exists public.contact_messages (
  id          uuid primary key default gen_random_uuid(),
  name        text not null check (char_length(name) between 2 and 120),
  email       text not null check (char_length(email) <= 254 and email ~ '^[^\s@]+@[^\s@]+\.[^\s@]+$'),
  phone       text check (char_length(phone) <= 30),
  subject     text not null check (char_length(subject) between 3 and 150),
  message     text not null check (char_length(message) between 10 and 5000),
  status      text not null default 'new' check (status in ('new', 'read', 'replied')),
  created_at  timestamptz not null default now()
);

-- In-app notifications (created by triggers below)
create table if not exists public.notifications (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references public.profiles (id) on delete cascade,
  title       text not null check (char_length(title) <= 150),
  body        text check (char_length(body) <= 500),
  link        text check (char_length(link) <= 200),
  is_read     boolean not null default false,
  created_at  timestamptz not null default now()
);

-- Course quizzes. Learners can never read correct_index or explanation directly;
-- answers are graded by the submit_quiz() database function.
create table if not exists public.quiz_questions (
  id             uuid primary key default gen_random_uuid(),
  course_id      uuid not null references public.courses (id) on delete cascade,
  question       text not null check (char_length(question) between 5 and 500),
  options        text[] not null check (array_length(options, 1) between 2 and 6),
  correct_index  smallint not null check (correct_index >= 0),
  explanation    text check (char_length(explanation) <= 1000),
  position       int not null default 1,
  created_at     timestamptz not null default now(),
  check (correct_index < array_length(options, 1))
);

create table if not exists public.quiz_attempts (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references public.profiles (id) on delete cascade,
  course_id   uuid not null references public.courses (id) on delete cascade,
  score       int not null,
  total       int not null,
  passed      boolean not null,
  answers     smallint[] not null,
  created_at  timestamptz not null default now()
);

-- Events: webinars, workshops and trainings
create table if not exists public.events (
  id                uuid primary key default gen_random_uuid(),
  title             text not null check (char_length(title) between 3 and 200),
  description       text check (char_length(description) <= 5000),
  kind              text not null default 'webinar' check (kind in ('webinar', 'workshop', 'training', 'conference')),
  starts_at         timestamptz not null,
  duration_minutes  int not null default 60 check (duration_minutes between 15 and 1440),
  location          text not null default 'Online' check (char_length(location) <= 200),
  capacity          int not null default 100 check (capacity between 1 and 10000),
  is_published      boolean not null default true,
  created_by        uuid references public.profiles (id) on delete set null,
  created_at        timestamptz not null default now()
);

create table if not exists public.event_registrations (
  event_id    uuid not null references public.events (id) on delete cascade,
  user_id     uuid not null references public.profiles (id) on delete cascade,
  created_at  timestamptz not null default now(),
  primary key (event_id, user_id)
);

create index if not exists notifications_user_id_idx on public.notifications (user_id, created_at desc);
create index if not exists quiz_questions_course_id_idx on public.quiz_questions (course_id);
create index if not exists quiz_attempts_user_id_idx on public.quiz_attempts (user_id);
create index if not exists events_starts_at_idx on public.events (starts_at);
create index if not exists event_registrations_user_id_idx on public.event_registrations (user_id);

-- -----------------------------------------------------------------------------
-- 2. Business rules as database functions (callable with supabase.rpc)
-- -----------------------------------------------------------------------------

-- Grades a quiz on the server side. The learner must be enrolled.
-- Returns score, total, passed (70% or more) and, per question, the right answer.
create or replace function public.submit_quiz(p_course_id uuid, p_answers smallint[])
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  uid      uuid := (select auth.uid());
  q        record;
  i        int := 0;
  score    int := 0;
  total    int := 0;
  results  jsonb := '[]'::jsonb;
  passed   boolean;
begin
  if uid is null then raise exception 'Not signed in' using errcode = '42501'; end if;
  if not exists (select 1 from public.enrollments where user_id = uid and course_id = p_course_id) then
    raise exception 'Join the course first' using errcode = '42501';
  end if;
  for q in select id, correct_index, explanation from public.quiz_questions
           where course_id = p_course_id order by position, created_at loop
    i := i + 1;
    total := total + 1;
    if p_answers[i] is not null and p_answers[i] = q.correct_index then score := score + 1; end if;
    results := results || jsonb_build_object(
      'question_id', q.id, 'chosen', p_answers[i], 'correct', q.correct_index,
      'is_correct', p_answers[i] = q.correct_index, 'explanation', q.explanation);
  end loop;
  if total = 0 then raise exception 'This course has no quiz yet' using errcode = 'P0002'; end if;
  passed := score * 100 >= total * 70;
  insert into public.quiz_attempts (user_id, course_id, score, total, passed, answers)
  values (uid, p_course_id, score, total, passed, coalesce(p_answers, '{}'));
  return jsonb_build_object('score', score, 'total', total, 'passed', passed, 'results', results);
end;
$$;

-- Registers the signed-in user for an event, respecting the capacity.
create or replace function public.register_for_event(p_event_id uuid)
returns text language plpgsql security definer set search_path = '' as $$
declare
  uid  uuid := (select auth.uid());
  ev   public.events;
  used int;
begin
  if uid is null then raise exception 'Not signed in' using errcode = '42501'; end if;
  select * into ev from public.events where id = p_event_id and is_published for update;
  if not found then raise exception 'Event not found' using errcode = 'P0002'; end if;
  if ev.starts_at < now() then raise exception 'This event has already started' using errcode = 'P0001'; end if;
  if exists (select 1 from public.event_registrations where event_id = p_event_id and user_id = uid) then
    return 'already_registered';
  end if;
  select count(*) into used from public.event_registrations where event_id = p_event_id;
  if used >= ev.capacity then raise exception 'This event is full' using errcode = 'P0001'; end if;
  insert into public.event_registrations (event_id, user_id) values (p_event_id, uid);
  return 'registered';
end;
$$;

-- Seats left for each published upcoming event (public)
create or replace function public.event_seats()
returns table (event_id uuid, registered bigint, seats_left bigint)
language sql stable security definer set search_path = '' as $$
  select e.id, count(r.user_id), greatest(e.capacity - count(r.user_id), 0)
  from public.events e
  left join public.event_registrations r on r.event_id = e.id
  where e.is_published
  group by e.id, e.capacity;
$$;

-- Live numbers for the landing page (public, counts only)
create or replace function public.platform_stats()
returns jsonb language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'members',       (select count(*) from public.profiles),
    'courses',       (select count(*) from public.courses where is_published),
    'articles',      (select count(*) from public.learning_articles where is_published),
    'experts',       (select count(*) from public.expert_profiles where is_verified),
    'issues_solved', (select count(*) from public.issues where status = 'solved'),
    'certificates',  (select count(*) from public.certificates)
  );
$$;

create or replace function public.mark_notifications_read(p_id uuid default null)
returns void language sql security definer set search_path = '' as $$
  update public.notifications set is_read = true
  where user_id = (select auth.uid()) and (p_id is null or id = p_id);
$$;

revoke execute on function public.submit_quiz(uuid, smallint[]) from public, anon;
revoke execute on function public.register_for_event(uuid) from public, anon;
revoke execute on function public.mark_notifications_read(uuid) from public, anon;
grant execute on function public.submit_quiz(uuid, smallint[]) to authenticated;
grant execute on function public.register_for_event(uuid) to authenticated;
grant execute on function public.mark_notifications_read(uuid) to authenticated;
grant execute on function public.event_seats() to anon, authenticated;
grant execute on function public.platform_stats() to anon, authenticated;

-- -----------------------------------------------------------------------------
-- 3. Notifications created by triggers
-- -----------------------------------------------------------------------------

create or replace function public.notify(p_user uuid, p_title text, p_body text, p_link text)
returns void language sql security definer set search_path = '' as $$
  insert into public.notifications (user_id, title, body, link)
  select p_user, left(p_title, 150), left(p_body, 500), left(p_link, 200)
  where p_user is not null;
$$;
revoke execute on function public.notify(uuid, text, text, text) from public, anon, authenticated;

create or replace function public.on_issue_reply()
returns trigger language plpgsql security definer set search_path = '' as $$
declare i public.issues;
begin
  select * into i from public.issues where id = new.issue_id;
  if i.reporter_id <> new.author_id then
    perform public.notify(i.reporter_id, 'New reply on your issue', i.title, 'support.html');
  end if;
  if i.expert_id is not null and i.expert_id <> new.author_id then
    perform public.notify(i.expert_id, 'New reply on your case', i.title, 'support.html');
  end if;
  return new;
end;
$$;
drop trigger if exists issue_reply_notify on public.issue_replies;
create trigger issue_reply_notify after insert on public.issue_replies
  for each row execute function public.on_issue_reply();

create or replace function public.on_issue_change()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if new.expert_id is not null and new.expert_id is distinct from old.expert_id then
    perform public.notify(new.expert_id, 'A case was assigned to you', new.title, 'support.html');
    perform public.notify(new.reporter_id, 'An expert is now working on your issue', new.title, 'support.html');
  end if;
  if new.status = 'solved' and old.status <> 'solved' then
    perform public.notify(new.reporter_id, 'Your issue was marked as solved', new.title, 'support.html');
  end if;
  return new;
end;
$$;
drop trigger if exists issue_change_notify on public.issues;
create trigger issue_change_notify after update of expert_id, status on public.issues
  for each row execute function public.on_issue_change();

create or replace function public.on_request_change()
returns trigger language plpgsql security definer set search_path = '' as $$
declare svc text;
begin
  if new.status is distinct from old.status then
    select name into svc from public.services where id = new.service_id;
    perform public.notify(new.requested_by, 'Service request update: ' || replace(new.status, '_', ' '), svc, 'services.html');
  end if;
  return new;
end;
$$;
drop trigger if exists request_change_notify on public.service_requests;
create trigger request_change_notify after update of status on public.service_requests
  for each row execute function public.on_request_change();

create or replace function public.on_report_added()
returns trigger language plpgsql security definer set search_path = '' as $$
declare r public.service_requests;
begin
  select * into r from public.service_requests where id = new.request_id;
  perform public.notify(r.requested_by, 'Your security report is ready', 'Download it from Company services.', 'services.html');
  return new;
end;
$$;
drop trigger if exists report_added_notify on public.reports;
create trigger report_added_notify after insert on public.reports
  for each row execute function public.on_report_added();

create or replace function public.on_certificate_issued()
returns trigger language plpgsql security definer set search_path = '' as $$
declare e record;
begin
  select en.user_id, c.title, c.id as course_id into e
  from public.enrollments en join public.courses c on c.id = en.course_id where en.id = new.enrollment_id;
  perform public.notify(e.user_id, 'Certificate earned 🎉', e.title || ' · code ' || new.code, 'course.html?id=' || e.course_id);
  return new;
end;
$$;
drop trigger if exists certificate_notify on public.certificates;
create trigger certificate_notify after insert on public.certificates
  for each row execute function public.on_certificate_issued();

create or replace function public.on_expert_verified()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if new.is_verified and not old.is_verified then
    perform public.notify(new.user_id, 'You are now a verified expert', 'You can take community cases and receive private cases.', 'support.html');
  end if;
  return new;
end;
$$;
drop trigger if exists expert_verified_notify on public.expert_profiles;
create trigger expert_verified_notify after update of is_verified on public.expert_profiles
  for each row execute function public.on_expert_verified();

create or replace function public.on_event_registration()
returns trigger language plpgsql security definer set search_path = '' as $$
declare ev public.events;
begin
  select * into ev from public.events where id = new.event_id;
  perform public.notify(new.user_id, 'You are registered: ' || ev.title,
    to_char(ev.starts_at at time zone 'Africa/Kigali', 'DD Mon YYYY, HH24:MI') || ' (Kigali) · ' || ev.location, 'events.html');
  return new;
end;
$$;
drop trigger if exists event_registration_notify on public.event_registrations;
create trigger event_registration_notify after insert on public.event_registrations
  for each row execute function public.on_event_registration();

-- -----------------------------------------------------------------------------
-- 4. Privileges (columns) and Row Level Security
-- -----------------------------------------------------------------------------

grant all on public.site_settings, public.testimonials, public.faqs, public.contact_messages,
  public.notifications, public.quiz_questions, public.quiz_attempts, public.events,
  public.event_registrations to service_role;

revoke all on public.site_settings, public.testimonials, public.faqs, public.contact_messages,
  public.notifications, public.quiz_questions, public.quiz_attempts, public.events,
  public.event_registrations from anon, authenticated;

grant select on public.site_settings, public.testimonials, public.faqs, public.events to anon, authenticated;
grant insert (name, email, phone, subject, message) on public.contact_messages to anon, authenticated;
grant select, delete on public.notifications to authenticated;
grant update (is_read) on public.notifications to authenticated;
-- No correct_index / explanation for learners:
grant select (id, course_id, question, options, position) on public.quiz_questions to authenticated;
grant insert (course_id, question, options, correct_index, explanation, position) on public.quiz_questions to authenticated;
grant select on public.quiz_attempts to authenticated;
grant select, delete on public.event_registrations to authenticated;

alter table public.site_settings        enable row level security;
alter table public.testimonials         enable row level security;
alter table public.faqs                 enable row level security;
alter table public.contact_messages     enable row level security;
alter table public.notifications        enable row level security;
alter table public.quiz_questions       enable row level security;
alter table public.quiz_attempts        enable row level security;
alter table public.events               enable row level security;
alter table public.event_registrations  enable row level security;

drop policy if exists "settings are public" on public.site_settings;
create policy "settings are public" on public.site_settings
  for select to anon, authenticated using (true);

drop policy if exists "published testimonials are public" on public.testimonials;
create policy "published testimonials are public" on public.testimonials
  for select to anon, authenticated using (is_published);

drop policy if exists "published faqs are public" on public.faqs;
create policy "published faqs are public" on public.faqs
  for select to anon, authenticated using (is_published);

drop policy if exists "anyone can send a contact message" on public.contact_messages;
create policy "anyone can send a contact message" on public.contact_messages
  for insert to anon, authenticated with check (true);

drop policy if exists "own notifications" on public.notifications;
create policy "own notifications" on public.notifications
  for select to authenticated using (user_id = (select auth.uid()));
drop policy if exists "mark own notifications read" on public.notifications;
create policy "mark own notifications read" on public.notifications
  for update to authenticated using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
drop policy if exists "delete own notifications" on public.notifications;
create policy "delete own notifications" on public.notifications
  for delete to authenticated using (user_id = (select auth.uid()));

drop policy if exists "quiz for enrolled learners and trainer" on public.quiz_questions;
create policy "quiz for enrolled learners and trainer" on public.quiz_questions
  for select to authenticated
  using (
    exists (select 1 from public.enrollments e where e.course_id = quiz_questions.course_id and e.user_id = (select auth.uid()))
    or exists (select 1 from public.courses c where c.id = quiz_questions.course_id and c.trainer_id = (select auth.uid()))
    or (select public.is_admin())
  );
drop policy if exists "trainer adds quiz questions" on public.quiz_questions;
create policy "trainer adds quiz questions" on public.quiz_questions
  for insert to authenticated
  with check (exists (select 1 from public.courses c where c.id = quiz_questions.course_id and c.trainer_id = (select auth.uid())));

drop policy if exists "own quiz attempts" on public.quiz_attempts;
create policy "own quiz attempts" on public.quiz_attempts
  for select to authenticated using (user_id = (select auth.uid()) or (select public.is_admin()));

drop policy if exists "published events are public" on public.events;
create policy "published events are public" on public.events
  for select to anon, authenticated using (is_published or (select public.is_admin()));

drop policy if exists "own event registrations" on public.event_registrations;
create policy "own event registrations" on public.event_registrations
  for select to authenticated using (user_id = (select auth.uid()) or (select public.is_admin()));
drop policy if exists "cancel own registration" on public.event_registrations;
create policy "cancel own registration" on public.event_registrations
  for delete to authenticated using (user_id = (select auth.uid()));

-- MFA guard (same rule as the other sensitive tables)
drop policy if exists "mfa required when enabled" on public.notifications;
create policy "mfa required when enabled" on public.notifications
  as restrictive to authenticated using ((select public.mfa_ok()));
drop policy if exists "mfa required when enabled" on public.quiz_attempts;
create policy "mfa required when enabled" on public.quiz_attempts
  as restrictive to authenticated using ((select public.mfa_ok()));
drop policy if exists "mfa required when enabled" on public.event_registrations;
create policy "mfa required when enabled" on public.event_registrations
  as restrictive to authenticated using ((select public.mfa_ok()));
