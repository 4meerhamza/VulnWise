create table orders (
  id uuid primary key,
  customer_email text,
  total numeric
);

create table reviews (id uuid primary key, user_id uuid references auth.users, body text);
alter table reviews enable row level security;
create policy "own reviews" on reviews for all using (auth.uid() = user_id);
