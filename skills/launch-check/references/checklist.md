# Launch checklist

Severity → score weight: 🔴 Critical −20 · 🟠 High −10 · 🟡 Medium −4 · 🔵 Low −1. `[auto]` = the scanner checks it; `[manual]` = you check it.

## 🔒 Security

| # | Check | Sev | How |
|---|---|---|---|
| S1 | No Supabase **service_role** key anywhere in the repo or frontend | 🔴 | [auto] decodes JWTs and looks for `"role":"service_role"` |
| S2 | No secret API keys in code (OpenAI `sk-`, Anthropic `sk-ant-`, Stripe `sk_live_`, AWS `AKIA`, GitHub `ghp_`, Slack `xox`, Resend `re_`, Google service-account private keys) | 🔴 | [auto] |
| S3 | `.env` is not committed; `.gitignore` covers `.env*` | 🟠 | [auto] |
| S4 | No secret-looking variables exposed to the browser (`VITE_*SECRET*`, `NEXT_PUBLIC_*KEY*` that isn't a public key) | 🟠 | [auto] |
| S5 | **Row Level Security enabled on every table** in the `public` schema | 🔴 | [auto] from migrations; [manual] SQL in `supabase-security.md` |
| S6 | No write policies with `using (true)` / `with check (true)` for `anon` or all `authenticated` users unless intended | 🟠 | [auto] partial; [manual] |
| S7 | Users can only read/write **their own** rows (test with two accounts; change IDs in requests) | 🔴 | [manual] |
| S8 | Storage buckets: private unless they hold public assets; upload policies restrict path to the user's folder | 🟠 | [manual] |
| S9 | Payment webhooks **verify signatures** (Stripe `constructEvent`, Razorpay `validateWebhookSignature`, Dodo/Standard Webhooks, Lemon Squeezy `X-Signature` HMAC) | 🔴 | [auto] heuristic; [manual] |
| S10 | Paid access is granted by the webhook/server, **not** by landing on `/success` | 🔴 | [manual] |
| S11 | AI/LLM API calls happen on the server/edge function, never from the browser | 🔴 | [auto] heuristic |
| S12 | AI endpoints and expensive functions need auth **and** rate limits / usage caps | 🟠 | [manual] |
| S13 | Spending limits set on OpenAI/Anthropic/cloud accounts | 🟠 | [manual] |
| S14 | No `dangerouslySetInnerHTML` / `innerHTML` / `eval` with user input | 🟡 | [auto] |
| S15 | Auth: email confirmation on, password reset works, OAuth redirect URLs restricted to your domains | 🟡 | [manual] |
| S16 | Admin pages protected server-side (not just hidden in the UI) | 🔴 | [manual] |
| S17 | Dependencies: `npm audit` has no critical issues | 🟡 | [manual] |

## 🔎 SEO and sharing

| # | Check | Sev | How |
|---|---|---|---|
| E1 | Real `<title>` (not "Vite + React", "Lovable App", "React App", "Create Next App") | 🟠 | [auto] |
| E2 | Meta description (≈150 chars, says what it does and for whom) | 🟡 | [auto] |
| E3 | Open Graph `og:title`, `og:description`, `og:image` (1200×630) — what shows on WhatsApp/X/LinkedIn | 🟡 | [auto] |
| E4 | Twitter card meta | 🔵 | [auto] |
| E5 | Custom favicon (not the framework default) | 🔵 | [auto] |
| E6 | `robots.txt` and `sitemap.xml` | 🔵 | [auto] |
| E7 | Single-page app: pages that need to rank have server rendering/prerendering or at least correct per-route titles | 🔵 | [manual] |

## 🤝 Trust and legal

| # | Check | Sev | How |
|---|---|---|---|
| T1 | Privacy policy page | 🟡 | [auto] (required by app stores, payment providers, and data laws like GDPR / India's DPDP) |
| T2 | Terms of service page | 🟡 | [auto] |
| T3 | Refund / cancellation policy (required by most payment gateways) | 🟡 | [manual] |
| T4 | Contact method visible (email, form, WhatsApp) | 🟡 | [auto] |
| T5 | Custom 404 page | 🔵 | [auto] |
| T6 | Cookie/consent banner if you use tracking and serve EU/UK users | 🔵 | [manual] |

## ✨ Quality

| # | Check | Sev | How |
|---|---|---|---|
| Q1 | `<html lang="…">` set | 🔵 | [auto] |
| Q2 | Viewport meta (mobile) | 🟡 | [auto] |
| Q3 | Images have `alt` text | 🔵 | [auto] |
| Q4 | No piles of leftover `console.log` | 🔵 | [auto] |
| Q5 | Loading, empty and error states on every data screen | 🟡 | [manual] |
| Q6 | Works on a real phone (360 px wide) | 🟡 | [manual] |
| Q7 | Lighthouse performance ≥ 70 on mobile | 🔵 | [manual] |
| Q8 | Analytics installed so you know if the launch worked | 🔵 | [auto] |
| Q9 | Error monitoring (Sentry or similar) | 🔵 | [manual] |
| Q10 | Transactional email domain verified (SPF, DKIM) | 🟡 | [manual] |
| Q11 | Backups / point-in-time recovery enabled on the database | 🟡 | [manual] |
