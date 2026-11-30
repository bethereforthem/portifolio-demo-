-- =============================================================================
-- ThinkBig Lin Cyber – feature update (run AFTER 20261127000000_init.sql)
-- SQL Editor → New query → paste this file → Run
-- =============================================================================

-- Reporter's rating (1–5) of the expert who solved an issue.
-- Written only by the server (users have no column grant), after checks.
alter table public.issues
  add column if not exists rating smallint check (rating between 1 and 5);

-- Keep each expert's average rating up to date.
create or replace function public.refresh_expert_rating()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if new.expert_id is not null then
    update public.expert_profiles ep
    set rating = (
      select round(avg(i.rating)::numeric, 1)
      from public.issues i
      where i.expert_id = new.expert_id and i.rating is not null
    )
    where ep.user_id = new.expert_id;
  end if;
  return new;
end;
$$;

drop trigger if exists issues_refresh_expert_rating on public.issues;
create trigger issues_refresh_expert_rating
  after update of rating on public.issues
  for each row execute function public.refresh_expert_rating();

-- Verified experts may write learning articles even when their main role is
-- "client" (a company member who is also an expert).
create or replace function public.is_verified_expert()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.expert_profiles
    where user_id = (select auth.uid()) and is_verified
  );
$$;

drop policy if exists "experts and trainers write articles" on public.learning_articles;
create policy "experts and trainers write articles" on public.learning_articles
  for insert to authenticated
  with check (author_id = (select auth.uid())
              and ((select public.my_role()) in ('expert', 'trainer', 'admin')
                   or (select public.is_verified_expert())));
