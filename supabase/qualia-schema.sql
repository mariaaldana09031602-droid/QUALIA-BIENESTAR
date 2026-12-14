-- QUALIA: esquema inicial seguro para Supabase
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  area text not null default '',
  job_title text not null default '',
  access_role text not null default 'worker' check (access_role in ('worker','admin')),
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

create or replace function public.create_qualia_profile()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, area, job_title)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'full_name', ''),
    coalesce(new.raw_user_meta_data ->> 'area', ''),
    coalesce(new.raw_user_meta_data ->> 'job_title', '')
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_qualia on auth.users;
create trigger on_auth_user_created_qualia
after insert on auth.users
for each row execute procedure public.create_qualia_profile();

create or replace function public.qualia_is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles
    where id = (select auth.uid()) and access_role = 'admin'
  );
$$;

drop policy if exists "Workers can read own profile" on public.profiles;
create policy "Workers can read own profile"
on public.profiles for select
to authenticated
using (id = (select auth.uid()) or public.qualia_is_admin());

drop policy if exists "Admins can read all profiles" on public.profiles;
create policy "Admins can read all profiles"
on public.profiles for select
to authenticated
using (public.qualia_is_admin());

-- No se permite que los usuarios se asignen a sí mismos el rol admin.
-- La promoción de la cuenta administradora se hace desde el SQL Editor, manualmente.
