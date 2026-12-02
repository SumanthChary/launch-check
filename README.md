<p align="center">
  <img src="assets/banner.svg" alt="launch-check — Your AI-built app works. Is it safe to launch?" width="100%">
</p>

<p align="center">
  <a href="https://github.com/SumanthChary/launch-check/stargazers"><img src="https://img.shields.io/github/stars/SumanthChary/launch-check?style=flat&color=4ADE80" alt="Stars"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22D3EE" alt="MIT"></a>
  <img src="https://img.shields.io/badge/for-Lovable%20·%20Bolt%20·%20v0%20·%20Replit%20·%20Cursor%20·%20Supabase-1E1915" alt="For">
  <img src="https://img.shields.io/badge/dependencies-0-4ADE80" alt="Zero dependencies">
</p>

<h3 align="center">The friend who checks your vibe-coded app before you post the launch tweet.</h3>

---

You built an app in a weekend with Lovable, Bolt, v0 or Cursor. It works. 🎉

But does anyone know that your Supabase `profiles` table is readable by **the whole internet**? That your OpenAI key is sitting in the JavaScript bundle? That your payment webhook will happily accept a **fake "payment succeeded"** from anyone? That your link preview on WhatsApp still shows **Lovable's** logo?

**launch-check** is a Claude skill that audits your project in plain language, gives you a **Launch Score out of 100**, and hands you **copy-paste fix prompts** for the AI builder you already use.

## ⚡ 30-second demo

```text
> /launch-check   (or just: "is my app ready to launch?")

🚀 LAUNCH CHECK — my-saas
Launch Score: 34/100 — Not safe to launch

🔴 Critical — fix before launch
  • 2 table(s) without Row Level Security: orders, profiles
      why: anyone holding your public anon key can read and modify every row.
      fix: "Enable Row Level Security on orders and profiles. Add policies so
            users can only select/insert/update/delete rows where user_id = auth.uid()…"
  • AI API called directly from the browser
      why: the key must be in the browser — anyone can take it and run up your bill.

🟠 High — fix this week
  • Payment webhook handler without visible signature check
  • Default page title still in place ("Lovable App")

🟡 Medium
  • Lovable's default share image is still in your HTML
  • No privacy policy · No terms · No meta description

✅ Already good
  • No service_role key in the code · Analytics installed · …
```

Fix the top 3, run it again, watch the number go up. That's the whole loop.

## 🔍 What it checks (30+ checks)

| | Automatic (scanner) | Guided (Claude walks you through it) |
|---|---|---|
| 🔒 **Security** | Supabase `service_role` JWTs (decoded, not guessed) · OpenAI / Anthropic / Stripe / AWS / GitHub / Groq / Resend keys · `.env` committed · secrets in `VITE_` / `NEXT_PUBLIC_` vars · tables without RLS · `using (true)` write policies · open Firebase rules · unverified payment webhooks · AI APIs called from the browser · `dangerouslySetInnerHTML` / `eval` | Can user A read user B's data? · public storage buckets · rate limits on AI endpoints · spending caps · paid access granted by webhook, not the `/success` page · admin routes protected server-side |
| 🔎 **SEO & sharing** | default titles ("Vite + React", "Lovable App") · meta description · Open Graph & Twitter cards · Lovable's default OG image · favicon · robots.txt · sitemap | per-route titles for SPAs |
| 🤝 **Trust** | privacy policy · terms · contact · custom 404 | refund policy · cookie consent |
| ✨ **Quality** | `lang` · viewport · `<img>` without alt · leftover `console.log` · analytics | loading/empty/error states · real-phone test · Lighthouse · email domain (SPF/DKIM) · backups |

It understands **Vite + React, Next.js, TanStack Start (new Lovable projects), Supabase and Firebase** out of the box.

**Public keys are not leaks.** It won't scare you about your Supabase `anon` key, Stripe `pk_` key or Firebase web config. It explains why those are fine and points at what really protects your data.

## 🏅 Earn the badge

Score 75 or more and launch-check gives you a badge for your README:

[![Launch Check](https://img.shields.io/badge/launch--check-92%2F100-brightgreen)](https://github.com/SumanthChary/launch-check)

```markdown
[![Launch Check](https://img.shields.io/badge/launch--check-92%2F100-brightgreen)](https://github.com/SumanthChary/launch-check)
```

> Real result: the author's own portfolio (Lovable + TanStack Start) scored **92/100**. Its only findings were missing privacy and terms pages.

## 📦 Install

**Claude Code (plugin marketplace)**
```bash
/plugin marketplace add SumanthChary/launch-check
/plugin install launch-check@launch-check
```

**Any agent: Claude Code, Codex, Cursor, Gemini CLI…**
```bash
npx skills add SumanthChary/launch-check
```

**Claude.ai / Claude desktop app:** download [`dist/launch-check.zip`](dist/launch-check.zip), then open **Customize → Skills** and upload it.

**Just the scanner (no AI needed)**
```bash
python3 skills/launch-check/scripts/scan.py path/to/your-app          # report
python3 skills/launch-check/scripts/scan.py path/to/your-app --json   # for CI
python3 skills/launch-check/scripts/scan.py path/to/your-app --badge  # badge only
```
Python 3 standard library only. Offline. Read-only. It never prints your full secrets. It exits with code `1` when critical issues exist, so you can block deploys in CI.

## 🧰 What's inside

```
skills/launch-check/
├── SKILL.md                       # workflow: scan → manual checks → report → score
├── references/
│   ├── checklist.md               # 40+ checks with severity weights
│   ├── supabase-security.md       # RLS explained simply + read-only audit SQL
│   ├── fix-prompts.md             # paste-ready prompts for Lovable/Bolt/Cursor
│   └── report-template.md         # score + top-3-first report format
└── scripts/scan.py                # the scanner (tested)
```

## ⚠️ Honest limits

- It's a **static check plus a guided review**, not a penetration test. A high score means "no common problems found", not "unhackable".
- Webhook and AI-endpoint checks are heuristics, so Claude confirms them by reading the code.
- Only audit apps you own or have permission to test.

## 🤝 Contributing

New secret patterns, frameworks (SvelteKit, Nuxt, Astro, Expo), and false-positive fixes are very welcome. Add a test in `tests/` and run `python3 -m unittest discover -s tests`.

## 🧩 More free skills by Sumanth

| Skill | What it does |
|---|---|
| 🇮🇳 [india-mode](https://github.com/SumanthChary/india-mode) | Claude defaults to American. This makes it think Indian: ₹, lakh/crore, GST, UPI, Diwali, Hinglish |
| 🚀 **launch-check** | You're here |
| 📝 [exam-mode](https://github.com/SumanthChary/exam-mode) | Turns any syllabus topic into exam-ready answers for 2, 5 and 10 marks, plus viva questions |
| 💼 [pitch-pack](https://github.com/SumanthChary/pitch-pack) | Turns any local business into a ready-to-send pitch: website audit, WhatsApp, email, call script |

## 👋 Author

Built by **Sumanth Chary**, an indie developer from Hyderabad who ships AI products with Lovable + Supabase and learned these lessons the hard way.

[Portfolio](https://sumanthchary.vercel.app) · [X @SumanthChary07](https://x.com/SumanthChary07) · [LinkedIn](https://www.linkedin.com/in/sumanthchary) · [hello@sumanthdev.me](mailto:hello@sumanthdev.me)

**⭐ Star it** if it caught something before your users did.

<p align="center"><sub>MIT © 2026 Sumanth Chary</sub></p>
