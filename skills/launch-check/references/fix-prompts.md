# Copy-paste fix prompts

Give the user these, adapted to their stack (Lovable, Bolt, v0, Replit, Cursor, Claude Code). Each is written so an AI builder can act on it without more context. Replace `<…>` placeholders.

## Secrets

**Leaked secret key (rotate first!)**
> First, I'll rotate my `<OpenAI/Stripe/…>` key myself in the provider dashboard. Then: remove the key from `<file>`, move every call that uses it into a server-side function (Supabase Edge Function / API route), read the key from a server environment variable/secret, and make the frontend call that function instead. Make sure no secret key appears anywhere in the frontend code or in variables starting with `VITE_` or `NEXT_PUBLIC_`.

**service_role key in frontend**
> Remove the Supabase service_role key from all frontend code and env vars. The frontend must only use the anon key. Any operation that truly needs admin rights should move into a Supabase Edge Function that checks the caller is allowed to do it. I will rotate the service_role key (JWT secret) in Supabase settings after this change.

**`.env` committed**
> Add `.env`, `.env.local` and `.env.*.local` to `.gitignore`, remove `.env` from git tracking with `git rm --cached .env`, and create a `.env.example` with the variable names but no values.

## Database

**Tables without RLS**
> Enable Row Level Security on these tables: `<table list>`. For each table that belongs to a user (has a `user_id` column), add policies so authenticated users can only select, insert, update and delete rows where `user_id = auth.uid()`. For `<public table>`, allow everyone to select but only `<admins/owners>` to write. Show me the SQL migration before applying it, and make sure the app still works.

**Over-permissive policy**
> The policy `<policy name>` on `<table>` allows `<insert/update/delete>` with `true`. Replace it with a policy that only allows users to change their own rows (`auth.uid() = user_id`). Don't allow the `anon` role to write to this table.

**Public bucket with private files**
> Make the `<bucket>` storage bucket private. Store each user's files under a folder named with their user ID and add storage policies so users can only upload, read and delete files in their own folder. Use signed URLs to show files in the app.

## Payments

**Webhook without signature verification**
> In the `<Stripe/Razorpay/Dodo/Lemon Squeezy>` webhook handler, verify the webhook signature using the official method (`<stripe.webhooks.constructEvent / Razorpay validateWebhookSignature / Standard Webhooks verify / HMAC of the raw body with the signing secret>`) on the **raw request body** before doing anything. Reject requests with a missing or invalid signature with HTTP 400. Store the webhook secret as a server-side secret. Make the handler idempotent so the same event processed twice doesn't grant access twice.

**Access granted on the success page**
> Don't unlock paid features when the user lands on the success/thank-you page. Only mark a user as paid inside the verified payment webhook (server side), save it in the database, and have the frontend read the user's plan from the database.

## AI endpoints

**AI API called from the browser**
> Move all `<OpenAI/Anthropic/Gemini>` API calls out of the frontend into a server-side function. The function must: require a logged-in user, limit each user to `<N>` requests per `<hour/day>`, cap max tokens, and return a friendly error when the limit is hit. The API key must only exist as a server secret.

## SEO and trust

**Default title / missing meta**
> Update `index.html` (or the root layout): set the title to "<Product> — <what it does in 5 words>", add a meta description of about 150 characters, add Open Graph and Twitter card tags (`og:title`, `og:description`, `og:image` pointing to a 1200×630 image at `/og.png`, `twitter:card` = `summary_large_image`), set `<html lang="en">` and replace the default favicon with my logo.

**Missing pages**
> Add these pages and link them in the footer: Privacy Policy, Terms of Service, Refund Policy, Contact (email + form), and a friendly custom 404 page with a link back home. Use plain-language placeholders that I'll review, with my company name `<name>` and contact email `<email>`.

**robots + sitemap**
> Add `public/robots.txt` allowing all crawlers and pointing to `/sitemap.xml`, and generate `public/sitemap.xml` listing the public pages: `<list>`. Use the domain `<https://yourdomain.com>`.
