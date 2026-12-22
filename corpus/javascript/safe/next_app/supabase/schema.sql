create table public.notes (id uuid primary key, user_id uuid references auth.users, body text);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for all using (auth.uid() = user_id);
create policy "public list" on public.notes for select using (true);
