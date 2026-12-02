---
name: launch-check
description: Pre-launch audit for apps built with AI tools (Lovable, Bolt, v0, Replit, Cursor, Claude Code) and Supabase/Firebase backends. Finds leaked secret keys, tables without Row Level Security, unverified payment webhooks, unprotected AI endpoints, missing SEO/share tags, missing privacy/terms/404 pages, and gives a Launch Score out of 100 with copy-paste fix prompts and a README badge. Use when the user says "ready to launch", "audit my app", "is my app safe", "security check", "before I go live", "ship it", or asks to review a vibe-coded project.
license: MIT
---

# launch-check 🚀

AI builders get an app working in an afternoon. They don't tell you that your Supabase table is readable by anyone on the internet, your OpenAI key is in the JavaScript bundle, or your payment webhook accepts fake "payment succeeded" calls.

This skill is the friend who checks before you post the launch tweet. It is written for **non-security people**: every finding is explained in plain language, ranked by how badly it can hurt, and comes with a **fix prompt you can paste straight into Lovable / Bolt / Cursor / Claude Code**.

## Workflow

### 1. Run the scanner (if you can see the code)

```bash
python3 scripts/scan.py <project-root>                # human report
python3 scripts/scan.py <project-root> --json         # machine-readable
python3 scripts/scan.py <project-root> --badge        # just the README badge
```

The scanner is static and offline (Python 3 standard library). It checks 30+ things: secret patterns, Supabase `service_role` JWTs, `.env` hygiene, client-exposed env vars, migrations without RLS, permissive `using (true)` write policies, webhooks without signature checks, AI-API calls from the browser, `dangerouslySetInnerHTML`/`eval`, default titles, meta/OG tags, robots/sitemap, privacy/terms/404/contact pages, `lang`/viewport, `<img>` without `alt`, leftover `console.log`.

If you only have a live URL or screenshots, skip to step 2 and say the score is "manual estimate".

### 2. Do the manual checks the scanner can't

Go through `references/checklist.md` — especially the **Critical** and **High** items that need a human or a database connection:

- Supabase: run the SQL in `references/supabase-security.md` to list tables without RLS and policies that are too open. Check storage buckets aren't public by accident.
- Auth: can user A read or edit user B's data by changing an ID in the URL or request? (Test with two accounts.)
- AI/LLM endpoints: is there auth + rate limiting, so a stranger can't burn your API credits?
- Payments: is the app in **live** mode, does the webhook verify signatures, is access granted only by the webhook (not by the success-page redirect)?
- Domain: HTTPS, custom domain, email sending domain verified (SPF/DKIM) so emails don't land in spam.

Ask the user only for what you truly can't see (e.g. "Can you run this SQL in the Supabase SQL editor and paste the result?").

### 3. Report

Use `references/report-template.md`. Rules:
- **Lead with the score and the top 3 fixes.** Nobody reads a 40-item list first.
- Group findings: 🔴 Critical (fix before launch) · 🟠 High (fix this week) · 🟡 Medium · 🔵 Nice to have.
- Every finding = what's wrong → why it matters in one sentence ("anyone can download your users' emails") → **fix prompt** from `references/fix-prompts.md`, adapted to their stack.
- Never paste a full secret back into the chat or report — show the first 6 characters and the file/line.
- If a real secret was committed, the fix is **rotate the key first**, then remove it. Deleting it from the code is not enough once it's in git history or a deployed bundle.

### 4. Score and badge

- The scanner's score is the base. Adjust for manual findings using the same weights (Critical −20, High −10, Medium −4, Low −1; floor 0) and say which items were manual.
- Grades: **90–100 Ship it 🚀 · 75–89 Almost there · 50–74 Fix before launch · <50 Not safe to launch**.
- Offer the badge for their README (scanner `--badge`). Only offer it when the score is ≥ 75 — the badge is a promise to their users.

## Ground rules

- Be calm and specific, not scary. "This is a 10-minute fix" helps more than "CRITICAL VULNERABILITY".
- No false confidence: a high score means "no common problems found", not "secure". Say so once in the report.
- Don't run destructive commands, don't attack live systems, and don't test other people's apps. Only audit projects the user owns or has permission to test.
- Public keys are fine where they're meant to be public (Supabase `anon` key, Stripe publishable `pk_` key, Firebase web config, Razorpay `key_id`). Don't flag those as leaks — explain why they're OK and that RLS/rules are what actually protect the data.
