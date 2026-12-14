-- ELECTRONIC ENGINEERING SERVICES - Supabase setup (v2, safe to run more than once)
-- Supabase Dashboard -> SQL Editor -> New query -> paste everything -> Run.
-- Also: Authentication -> Sign In / Providers -> turn OFF "Allow new users to sign up".
-- Owner account: shivaji.ees@gmail.com. Everyone else becomes a founder.

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text, email text,
  role text not null default 'founder' check (role in ('owner','founder')),
  created_at timestamptz default now()
);

create table if not exists public.projects (
  id uuid primary key default gen_random_uuid(),
  name text not null, description text, customer text, discipline text,
  status text not null default 'New' check (status in ('New','Planning','In Progress','Testing','Completed','Delivered')),
  start_date date, expected_completion date, actual_completion date, completed_on date,
  technologies text[] default '{}', components text[] default '{}',
  testing_details text, results text, image_url text, video_url text,
  assigned_to uuid references public.profiles(id),
  created_by uuid references public.profiles(id) default auth.uid(),
  submitted boolean not null default false,
  published boolean not null default false,
  created_at timestamptz default now()
);

create table if not exists public.enquiries (
  id uuid primary key default gen_random_uuid(),
  customer_name text not null, organization text, email text not null, phone text,
  project_title text, discipline text, description text, budget text, delivery_date date,
  attachment_path text,
  status text not null default 'New' check (status in ('New','In Review','Quoted','Confirmed','Closed')),
  assigned_to uuid references public.profiles(id),
  created_at timestamptz default now()
);

create table if not exists public.activity_log (
  id bigint generated always as identity primary key,
  user_id uuid default auth.uid(), action text, table_name text, record_id text,
  created_at timestamptz default now()
);

-- Helper functions
create or replace function public.is_owner() returns boolean language sql stable security definer set search_path = public
as $$ select exists (select 1 from profiles where id = auth.uid() and role = 'owner') $$;
create or replace function public.is_team() returns boolean language sql stable security definer set search_path = public
as $$ select exists (select 1 from profiles where id = auth.uid()) $$;

-- Profile is created automatically for every new user, in any order.
-- To make another email an owner too, add it to the list: lower(new.email) in ('shivaji.ees@gmail.com','other@example.com')
create or replace function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public
as $$ begin
  insert into profiles (id, email, full_name, role)
  values (new.id, new.email, coalesce(new.raw_user_meta_data->>'full_name', split_part(new.email,'@',1)),
          case when lower(new.email) in ('shivaji.ees@gmail.com') then 'owner' else 'founder' end)
  on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();

-- Fix users that already exist (created before this script ran, in any order)
insert into public.profiles (id, email, full_name, role)
select id, email, split_part(email,'@',1), case when lower(email) in ('shivaji.ees@gmail.com') then 'owner' else 'founder' end
from auth.users on conflict (id) do nothing;
update public.profiles set role = 'owner' where lower(email) in ('shivaji.ees@gmail.com');

-- Founders cannot publish projects, reassign enquiries, or change roles
create or replace function public.guard_projects() returns trigger language plpgsql security definer set search_path = public
as $$ begin
  if not is_owner() and (new.published is distinct from old.published or new.assigned_to is distinct from old.assigned_to) then
    raise exception 'Only the owner can publish projects or change assignment'; end if;
  return new; end $$;
drop trigger if exists t_guard_projects on public.projects;
create trigger t_guard_projects before update on public.projects for each row execute function public.guard_projects();

create or replace function public.guard_enquiries() returns trigger language plpgsql security definer set search_path = public
as $$ begin
  if not is_owner() and new.assigned_to is distinct from old.assigned_to then
    raise exception 'Only the owner can assign enquiries'; end if;
  return new; end $$;
drop trigger if exists t_guard_enquiries on public.enquiries;
create trigger t_guard_enquiries before update on public.enquiries for each row execute function public.guard_enquiries();

create or replace function public.guard_profiles() returns trigger language plpgsql security definer set search_path = public
as $$ begin
  if not is_owner() and new.role is distinct from old.role then raise exception 'Only the owner can change roles'; end if;
  return new; end $$;
drop trigger if exists t_guard_profiles on public.profiles;
create trigger t_guard_profiles before update on public.profiles for each row execute function public.guard_profiles();

-- Activity log
create or replace function public.log_activity() returns trigger language plpgsql security definer set search_path = public
as $$ begin
  insert into activity_log(user_id, action, table_name, record_id)
  values (auth.uid(), tg_op, tg_table_name, coalesce(new.id::text, old.id::text));
  return coalesce(new, old); end $$;
drop trigger if exists t_log_projects on public.projects;
create trigger t_log_projects after insert or update or delete on public.projects for each row execute function public.log_activity();
drop trigger if exists t_log_enquiries on public.enquiries;
create trigger t_log_enquiries after update or delete on public.enquiries for each row execute function public.log_activity();

-- Row Level Security: remove our old policies first so this script can be re-run
do $$ declare r record; begin
  for r in select schemaname, tablename, policyname from pg_policies
    where (schemaname = 'public' and tablename in ('profiles','projects','enquiries','activity_log'))
       or (schemaname = 'storage' and tablename = 'objects' and policyname in ('files_anon_upload','files_team_read','media_public_read','media_team_write'))
  loop execute format('drop policy %I on %I.%I', r.policyname, r.schemaname, r.tablename); end loop;
end $$;

alter table public.profiles enable row level security;
alter table public.projects enable row level security;
alter table public.enquiries enable row level security;
alter table public.activity_log enable row level security;

create policy profiles_read on public.profiles for select to authenticated using (id = auth.uid() or is_owner() or is_team());
create policy profiles_owner_write on public.profiles for all to authenticated using (is_owner()) with check (is_owner());

create policy projects_public on public.projects for select to anon, authenticated using (published = true);
create policy projects_team_read on public.projects for select to authenticated
  using (is_owner() or created_by = auth.uid() or assigned_to = auth.uid());
create policy projects_team_insert on public.projects for insert to authenticated
  with check (is_team() and (is_owner() or (published = false and created_by = auth.uid())));
create policy projects_team_update on public.projects for update to authenticated
  using (is_owner() or created_by = auth.uid() or assigned_to = auth.uid());
create policy projects_owner_delete on public.projects for delete to authenticated using (is_owner());

create policy enquiries_public_insert on public.enquiries for insert to anon, authenticated
  with check (status = 'New' and assigned_to is null);
create policy enquiries_team_read on public.enquiries for select to authenticated using (is_owner() or assigned_to = auth.uid());
create policy enquiries_team_update on public.enquiries for update to authenticated using (is_owner() or assigned_to = auth.uid());
create policy enquiries_owner_delete on public.enquiries for delete to authenticated using (is_owner());

create policy log_owner_read on public.activity_log for select to authenticated using (is_owner());

grant select on public.projects to anon;
grant insert on public.enquiries to anon;

-- Storage: private bucket for customer attachments, public bucket for approved project media
insert into storage.buckets (id, name, public) values ('enquiry-files','enquiry-files',false), ('project-media','project-media',true)
  on conflict do nothing;
create policy files_anon_upload on storage.objects for insert to anon, authenticated
  with check (bucket_id = 'enquiry-files' and octet_length(name) < 300);
create policy files_team_read on storage.objects for select to authenticated using (bucket_id = 'enquiry-files' and is_team());
create policy media_public_read on storage.objects for select to anon, authenticated using (bucket_id = 'project-media');
create policy media_team_write on storage.objects for insert to authenticated with check (bucket_id = 'project-media' and is_team());

-- DONE. Now create users in Authentication -> Users -> Add user -> Create new user (Auto Confirm on):
--   shivaji.ees@gmail.com (owner), karthik.ees@gmail.com, sahil.ees@gmail.com,
--   and optionally electronengineeringservices1@gmail.com (founder access only).
