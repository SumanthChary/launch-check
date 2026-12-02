# Supabase security for people who didn't write the SQL

## The one idea to understand

Your Supabase **anon key is public** — it ships in your frontend and anyone can copy it. That's by design. What protects your data is **Row Level Security (RLS)**: rules on each table saying who can read and write which rows.

- RLS **off** on a table = anyone with your anon key can read and change **every row** in it.
- RLS **on with no policies** = nobody (except the service role) can read it. Safe but may break your app.
- RLS **on with good policies** = what you want.

The **service_role key bypasses RLS completely**. It must only live on servers/edge functions, never in frontend code, never in git.

## SQL to run in the Supabase SQL editor (read-only)

**Tables without RLS:**
```sql
select schemaname, tablename
from pg_tables
where schemaname = 'public' and rowsecurity = false;
```
Every row returned is a 🔴 Critical finding (unless it is truly public, read-only reference data — and even then, enable RLS with a select-only policy).

**All policies, to review who can do what:**
```sql
select tablename, policyname, cmd, roles, qual, with_check
from pg_policies
where schemaname = 'public'
order by tablename, cmd;
```
Red flags:
- `cmd` is `INSERT`, `UPDATE`, `DELETE` or `ALL` and `qual` / `with_check` is `true` → anyone (or any logged-in user) can write anything.
- `roles` includes `anon` on a write policy.
- `SELECT` with `qual = true` on a table with personal data (emails, phone numbers, orders).

**Public storage buckets:**
```sql
select id, name, public from storage.buckets;
```
`public = true` is fine for logos and product images, not for user uploads, invoices or documents.

## Good default policies (owner-only)

For a table with a `user_id uuid references auth.users` column:

```sql
alter table public.notes enable row level security;

create policy "Users read own notes" on public.notes
  for select to authenticated using ((select auth.uid()) = user_id);

create policy "Users insert own notes" on public.notes
  for insert to authenticated with check ((select auth.uid()) = user_id);

create policy "Users update own notes" on public.notes
  for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

create policy "Users delete own notes" on public.notes
  for delete to authenticated using ((select auth.uid()) = user_id);
```

Public read, owner write (e.g. published blog posts):
```sql
create policy "Anyone can read published posts" on public.posts
  for select using (published = true);
```

## Other Supabase gotchas

- **Views** bypass RLS by default unless created with `security_invoker = true` (Postgres 15+).
- **`security definer` functions** run with the creator's rights — make sure they check `auth.uid()` themselves and set `search_path`.
- **Edge functions**: read secrets from `Deno.env.get(...)`, set them with `supabase secrets set`, never hardcode.
- **Auth settings**: turn on email confirmation, set the Site URL and restrict redirect URLs to your domains.
- **Supabase's own Security Advisor** (Dashboard → Advisors) flags many of these — tell the user to open it.

## Firebase equivalent

Firestore/Storage rules like `allow read, write: if true;` or rules that expired test mode are the Firebase version of "RLS off". Check `firestore.rules` and `storage.rules`.
