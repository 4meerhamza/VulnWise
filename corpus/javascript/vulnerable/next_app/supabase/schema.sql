create table public.notes ( -- EXPECT: rls
  id uuid primary key,
  user_id uuid references auth.users,
  body text
);

create table profiles (id uuid primary key, role text);
alter table profiles enable row level security;
create policy "update profiles" on profiles for update using (true); -- EXPECT: rls
