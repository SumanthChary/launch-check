#!/usr/bin/env python3
"""
scan.py — static pre-launch scanner for AI-built web apps (launch-check skill).

Usage:
  python3 scan.py <project-root>            human-readable report
  python3 scan.py <project-root> --json     JSON
  python3 scan.py <project-root> --badge    README badge markdown only

Offline, read-only, Python 3 standard library only. Finds common launch
problems; a high score means "no common problems found", not "secure".
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field

REPO_URL = "https://github.com/SumanthChary/launch-check"

SKIP_DIRS = {"node_modules", ".git", "dist", "build", ".next", ".vercel", ".netlify", "coverage",
             ".turbo", "out", ".svelte-kit", ".nuxt", ".output", "vendor", "__pycache__", ".venv",
             "venv", ".cache", ".expo", "ios", "android", ".idea", ".vscode"}
TEXT_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".html",
            ".htm", ".json", ".sql", ".toml", ".yml", ".yaml", ".py", ".rules", ".txt", ".xml",
            ".md", ".mdx", ".css"}
CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".html", ".htm"}
MAX_BYTES = 1_000_000

WEIGHTS = {"critical": 20, "high": 10, "medium": 4, "low": 1}
ICONS = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}
LABELS = {"critical": "Critical — fix before launch", "high": "High — fix this week",
          "medium": "Medium", "low": "Nice to have"}

SERVER_HINTS = ("supabase/functions/", "/api/", "api/", "server/", "functions/", "netlify/functions/",
                "app/api/", "pages/api/", "backend/", "edge-functions/", "workers/", "scripts/",
                "src/server/", "convex/", "trigger/")


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    why: str
    fix: str
    locations: list = field(default_factory=list)
    note: str = ""


@dataclass
class Project:
    root: str
    files: dict  # relpath -> text
    all_paths: list

    def iter(self, exts=None):
        for p, t in self.files.items():
            if exts is None or os.path.splitext(p)[1].lower() in exts:
                yield p, t


def is_env_file(rel: str) -> bool:
    base = os.path.basename(rel)
    return base == ".env" or base.startswith(".env.")


def is_example(rel: str) -> bool:
    b = os.path.basename(rel).lower()
    return any(x in b for x in (".example", ".sample", ".template", ".dist")) or "example" in b


def is_server(rel: str) -> bool:
    r = rel.replace("\\", "/").lower()
    return any(r.startswith(h) or ("/" + h) in ("/" + r) for h in SERVER_HINTS)


def is_test(rel: str) -> bool:
    r = rel.lower()
    return any(x in r for x in ("test", "spec", "__mocks__", "fixtures"))


def load_project(root: str) -> Project:
    files, all_paths = {}, []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            all_paths.append(rel)
            ext = os.path.splitext(fn)[1].lower()
            if not (ext in TEXT_EXT or is_env_file(rel) or fn in ("firestore.rules", "storage.rules")):
                continue
            try:
                if os.path.getsize(full) > MAX_BYTES:
                    continue
                with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                    files[rel] = fh.read()
            except OSError:
                continue
    return Project(root, files, all_paths)


def line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def mask(s: str) -> str:
    return s[:6] + "…" if len(s) > 6 else s


# --------------------------------------------------------------------------- #
# Security checks
# --------------------------------------------------------------------------- #

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}")

SECRET_PATTERNS = [
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), "critical"),
    ("OpenAI API key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{30,}"), "critical"),
    ("Stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}"), "critical"),
    ("Stripe test secret key", re.compile(r"\bsk_test_[A-Za-z0-9]{16,}"), "medium"),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical"),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"), "critical"),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "critical"),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "critical"),
    ("Resend API key", re.compile(r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{8,}"), "critical"),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}"), "critical"),
    ("Replicate API token", re.compile(r"\br8_[A-Za-z0-9]{30,}"), "critical"),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}"), "critical"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "low"),
]
PLACEHOLDER_RE = re.compile(r"(x{4,}|your|example|placeholder|\.\.\.|<|>|dummy|fake|changeme)", re.I)


def decode_jwt_payload(seg: str):
    try:
        pad = "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg + pad).decode("utf-8", "ignore"))
    except Exception:
        return None


def check_jwts(p: Project, findings, passes):
    service, anon = [], False
    for rel, text in p.iter():
        if is_example(rel):
            continue
        for m in JWT_RE.finditer(text):
            payload = decode_jwt_payload(m.group(1))
            if not isinstance(payload, dict):
                continue
            role = payload.get("role")
            if role == "service_role":
                service.append(f"{rel}:{line_of(text, m.start())} ({mask(m.group(0))})")
            elif role == "anon":
                anon = True
    if service:
        findings.append(Finding(
            "S1", "critical", "Supabase service_role key found in the project",
            "The service_role key bypasses all Row Level Security — anyone who sees it can read, change or delete your whole database.",
            "Rotate it in Supabase (Settings → API / JWT keys), remove it from the code, and use it only inside Edge Functions via `supabase secrets set`. See fix-prompts.md → 'service_role key in frontend'.",
            service))
    else:
        passes.append("No Supabase service_role key in the code")
    if anon:
        passes.append("Supabase anon key in frontend — that's expected and fine; RLS is what protects data")


def check_secrets(p: Project, findings, passes):
    hits = {}
    for rel, text in p.iter():
        if is_env_file(rel) or is_example(rel) or rel.endswith("package-lock.json"):
            continue
        for name, rx, sev in SECRET_PATTERNS:
            for m in rx.finditer(text):
                val = m.group(0)
                if PLACEHOLDER_RE.search(val):
                    continue
                hits.setdefault((name, sev), []).append(f"{rel}:{line_of(text, m.start())} ({mask(val)})")
    if not hits:
        passes.append("No secret API keys hard-coded in the code")
    for (name, sev), locs in hits.items():
        if name == "Google API key":
            findings.append(Finding(
                "S2g", "low", "Google API key in code",
                "Google browser keys are often meant to be public, but unrestricted ones can be abused and billed to you.",
                "In Google Cloud Console, restrict the key to your domain (HTTP referrers) and to only the APIs you use.",
                locs[:10]))
            continue
        findings.append(Finding(
            "S2" + ("t" if sev == "medium" else ""), sev, f"{name} hard-coded in the code",
            "Anything in your repo or frontend bundle can be copied. A leaked key means someone else spends your money or accesses your accounts.",
            "Rotate the key in the provider's dashboard FIRST, then move it to a server-side secret. See fix-prompts.md → 'Leaked secret key'.",
            locs[:10]))


def check_env_files(p: Project, findings, passes):
    envs = [r for r in p.all_paths if is_env_file(r) and not is_example(r)]
    if not envs:
        passes.append("No .env files in the project folder")
        return
    tracked = None
    if os.path.isdir(os.path.join(p.root, ".git")):
        try:
            out = subprocess.run(["git", "-C", p.root, "ls-files"] + envs, capture_output=True,
                                 text=True, timeout=10)
            tracked = [l for l in out.stdout.splitlines() if l.strip()]
        except Exception:
            tracked = None
    gitignore = p.files.get(".gitignore", "")
    ignored = bool(re.search(r"^\s*(\*\*/)?\.env(\*|\.\*|\.local|\b)?\s*$", gitignore, re.M)) or \
        bool(re.search(r"^\s*\*\.env|^\s*\.env\*", gitignore, re.M))
    if tracked:
        findings.append(Finding(
            "S3", "high", ".env file is committed to git",
            "Every secret in it is in your git history — and public if the repo is public.",
            "Rotate the secrets inside, then `git rm --cached .env`, add `.env*` to .gitignore and keep a `.env.example`. See fix-prompts.md → '.env committed'.",
            tracked))
    elif tracked is None and not ignored:
        findings.append(Finding(
            "S3", "high", ".env file exists but .gitignore doesn't exclude it",
            "The next `git add .` will publish your secrets.",
            "Add `.env` and `.env.*` (keep `!.env.example`) to .gitignore.",
            envs))
    else:
        passes.append(".env files are git-ignored")


EXPOSED_ENV_RE = re.compile(
    r"\b(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC|GATSBY)_[A-Z0-9_]*"
    r"(?:SECRET|PRIVATE|SERVICE_ROLE|SERVICE_KEY|OPENAI|ANTHROPIC|GROQ|GEMINI_API|RESEND|WEBHOOK|SK_|DB_PASS|PASSWORD)[A-Z0-9_]*")


def check_exposed_env(p: Project, findings, passes):
    locs = []
    for rel, text in p.iter():
        if is_test(rel) or is_example(rel):
            continue
        for m in EXPOSED_ENV_RE.finditer(text):
            if "PUBLISHABLE" in m.group(0):
                continue
            locs.append(f"{rel}:{line_of(text, m.start())} ({m.group(0)})")
    if locs:
        findings.append(Finding(
            "S4", "high", "Secret-looking variables exposed to the browser",
            "Variables starting with VITE_ / NEXT_PUBLIC_ / REACT_APP_ are baked into the JavaScript anyone can download.",
            "Move these to server-only variables (no public prefix) and use them only in API routes / edge functions.",
            sorted(set(locs))[:10]))
    else:
        passes.append("No secret-looking public env variables")


CREATE_TABLE_RE = re.compile(
    r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?(\w+)\"?\.)?\"?(\w+)\"?", re.I)
ENABLE_RLS_RE = re.compile(
    r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:\"?(\w+)\"?\.)?\"?(\w+)\"?\s+enable\s+row\s+level\s+security", re.I)


def uses_supabase(p: Project) -> bool:
    pkg = p.files.get("package.json", "")
    return "@supabase/supabase-js" in pkg or any("supabase" in r for r in p.all_paths)


def check_rls(p: Project, findings, passes):
    created, enabled = {}, set()
    sql_files = [(r, t) for r, t in p.iter({".sql"}) if "seed" not in os.path.basename(r).lower()]
    for rel, text in sql_files:
        clean = re.sub(r"--[^\n]*", "", text)
        for m in CREATE_TABLE_RE.finditer(clean):
            schema, table = (m.group(1) or "public").lower(), m.group(2).lower()
            if schema == "public":
                created.setdefault(table, f"{rel}:{line_of(clean, m.start())}")
        for m in ENABLE_RLS_RE.finditer(clean):
            schema, table = (m.group(1) or "public").lower(), m.group(2).lower()
            if schema == "public":
                enabled.add(table)
    if not sql_files:
        if uses_supabase(p):
            findings.append(Finding(
                "S5m", "medium", "Can't see your database migrations — check RLS manually",
                "No SQL migrations found, so the scanner can't tell whether Row Level Security is on.",
                "Run the 'Tables without RLS' query from references/supabase-security.md in the Supabase SQL editor, or open Dashboard → Advisors → Security.",
                note="manual"))
        return
    missing = {t: loc for t, loc in created.items() if t not in enabled}
    if missing:
        findings.append(Finding(
            "S5", "critical", f"{len(missing)} table(s) without Row Level Security: {', '.join(sorted(missing))}",
            "With RLS off, anyone holding your public anon key can read and modify every row in these tables.",
            "Enable RLS and add owner-only policies. See fix-prompts.md → 'Tables without RLS'.",
            [f"{t} ({loc})" for t, loc in sorted(missing.items())]))
    elif created:
        passes.append(f"RLS enabled on all {len(created)} table(s) in migrations")

    loose = []
    for rel, text in sql_files:
        for stmt in re.split(r";", re.sub(r"--[^\n]*", "", text)):
            s = " ".join(stmt.split()).lower()
            if not s.startswith("create policy"):
                continue
            if re.search(r"\bfor\s+(insert|update|delete|all)\b", s) and \
                    re.search(r"(using|with\s+check)\s*\(\s*true\s*\)", s):
                name = re.search(r'create policy\s+"?([^"]+?)"?\s+on', s)
                loose.append(f"{rel}: {name.group(1) if name else s[:60]}")
    if loose:
        findings.append(Finding(
            "S6", "high", "Write policies that allow anything (`true`)",
            "A policy like `for update using (true)` lets any user edit any row — including other people's.",
            "Restrict to the owner: `using (auth.uid() = user_id)`. See fix-prompts.md → 'Over-permissive policy'.",
            loose[:10]))

    for rel, text in p.iter({".rules"}):
        if re.search(r"allow\s+(read\s*,\s*write|write|read)\s*:\s*if\s+true", text):
            findings.append(Finding(
                "S5f", "critical", f"Firebase rules allow open access ({rel})",
                "`allow read, write: if true` means anyone can read and overwrite your data.",
                "Require `request.auth != null` and check `request.auth.uid` matches the document owner.",
                [rel]))


WEBHOOK_PROVIDERS = re.compile(r"stripe|razorpay|dodo|lemon.?squeezy|paddle|cashfree|polar|phonepe|paypal", re.I)
VERIFY_HINTS = re.compile(
    r"constructEvent|validateWebhookSignature|verifyWebhook|verify_webhook|verifySignature|"
    r"webhooks?\.unwrap|webhooks?\.verify|standardwebhooks|new\s+Webhook\(|createHmac|timingSafeEqual|"
    r"hmac\.new|compare_digest", re.I)


def check_webhooks(p: Project, findings, passes):
    handlers, unverified = [], []
    for rel, text in p.iter(CODE_EXT | {".py"}):
        if is_test(rel):
            continue
        if "webhook" in rel.lower() or re.search(r"webhook", text, re.I):
            if WEBHOOK_PROVIDERS.search(text) and (is_server(rel) or "webhook" in rel.lower()):
                handlers.append(rel)
                if not VERIFY_HINTS.search(text):
                    unverified.append(rel)
    if unverified:
        findings.append(Finding(
            "S9", "high", "Payment webhook handler without visible signature check",
            "Without verifying the signature, anyone can send a fake 'payment succeeded' event and unlock paid features for free.",
            "Verify the provider's signature on the raw body before trusting the event. See fix-prompts.md → 'Webhook without signature verification'.",
            unverified, note="Heuristic — confirm by reading the handler."))
    elif handlers:
        passes.append("Payment webhook handlers verify signatures")


AI_CLIENT_RE = re.compile(
    r"api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.groq\.com|"
    r"dangerouslyAllowBrowser|anthropic-dangerous-direct-browser-access", re.I)


def check_ai_in_browser(p: Project, findings, passes):
    locs = []
    for rel, text in p.iter(CODE_EXT):
        if is_server(rel) or is_test(rel):
            continue
        for m in AI_CLIENT_RE.finditer(text):
            locs.append(f"{rel}:{line_of(text, m.start())}")
    if locs:
        findings.append(Finding(
            "S11", "critical", "AI API called directly from the browser",
            "To call an AI API from the browser the key must be in the browser — anyone can take it and run up your bill.",
            "Move the call into a server/edge function with auth and rate limits. See fix-prompts.md → 'AI API called from the browser'.",
            sorted(set(locs))[:10]))
    else:
        passes.append("No AI API calls from frontend code")


def check_dangerous_html(p: Project, findings, passes):
    locs = []
    rx = re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|\beval\s*\(|new\s+Function\s*\(")
    for rel, text in p.iter(CODE_EXT):
        if is_test(rel) or "components/ui/" in rel:  # shadcn/ui generated components (static CSS injection)
            continue
        for m in rx.finditer(text):
            locs.append(f"{rel}:{line_of(text, m.start())}")
    if locs:
        findings.append(Finding(
            "S14", "medium", f"Raw HTML / eval used in {len(locs)} place(s)",
            "If any user-controlled text reaches these, attackers can run scripts in your users' browsers (XSS).",
            "Render text normally, or sanitize with DOMPurify before injecting HTML. Never eval user input.",
            locs[:10], note="Fine if the content is fully static — check each one."))


# --------------------------------------------------------------------------- #
# SEO / trust / quality
# --------------------------------------------------------------------------- #

DEFAULT_TITLES = {"vite + react", "vite + react + ts", "vite app", "react app", "create next app",
                  "lovable app", "lovable generated project", "my app", "bolt", "document",
                  "my v0 project", "v0 app", "untitled", "home"}


def head_sources(p: Project):
    out = []
    for rel, text in p.files.items():
        base = os.path.basename(rel).lower()
        if base in ("index.html", "_document.tsx", "_document.jsx", "_document.js", "_app.tsx", "_app.jsx",
                    "nuxt.config.ts", "app.html") or re.match(r"(root|layout|head|seo)\.(t|j)sx?$", base) \
                or base in ("__root.tsx", "__root.jsx", "__root.ts") \
                or "<Helmet" in text or "export const metadata" in text or "generateMetadata" in text \
                or re.search(r"\bhead\s*:\s*\(\)\s*=>|\bhead\s*\(\)\s*\{|<svelte:head>|useHead\(|useSeoMeta\(", text):
            if "node_modules" not in rel:
                out.append((rel, text))
    return out


def is_next(p: Project) -> bool:
    return '"next"' in p.files.get("package.json", "")


def check_seo(p: Project, findings, passes):
    heads = head_sources(p)
    blob = "\n".join(t for _, t in heads)
    if not heads:
        findings.append(Finding("E0", "medium", "Couldn't find index.html or a root layout",
                                "The scanner checks titles and share tags there.",
                                "Point the scanner at the project root (the folder with package.json).",
                                note="manual"))
        return
    titles = [t.strip() for t in re.findall(r"<title[^>]*>(.*?)</title>", blob, re.I | re.S)]
    titles += re.findall(r"""\btitle\s*:\s*["'`]([^"'`]+)["'`]""", blob)
    real = [t for t in titles if t.strip().lower() not in DEFAULT_TITLES and t.strip()]
    if not titles:
        findings.append(Finding("E1", "high", "No page title found",
                                "The title is what shows in Google results and browser tabs.",
                                "See fix-prompts.md → 'Default title / missing meta'."))
    elif not real:
        findings.append(Finding("E1", "high", f"Default page title still in place (\"{titles[0]}\")",
                                "It's the first thing people see in Google and in their tab bar — it tells them nobody finished the app.",
                                "See fix-prompts.md → 'Default title / missing meta'."))
    else:
        passes.append(f"Custom page title (\"{real[0][:50]}\")")

    if re.search(r"""name\s*[=:]\s*["']description["']|\bdescription\s*:""", blob):
        passes.append("Meta description present")
    else:
        findings.append(Finding("E2", "medium", "No meta description",
                                "Google shows this under your title; without it, it picks random text.",
                                "See fix-prompts.md → 'Default title / missing meta'."))

    if re.search(r"lovable\.dev/opengraph|lovable\.dev/.*\.png|content=[\"']Lovable[\"']", blob, re.I):
        findings.append(Finding("E3l", "medium", "Lovable's default share image / author tag is still in your HTML",
                                "When someone shares your link on WhatsApp, X or LinkedIn, they see Lovable's branding instead of yours.",
                                "Replace og:image / twitter:image with your own 1200×630 image and set meta author to your name.",
                                [r for r, t in heads if re.search(r"lovable\.dev|content=[\"']Lovable", t, re.I)]))
    if re.search(r"og:image|openGraph\s*:", blob):
        if not any(f.id == "E3l" for f in findings):
            passes.append("Open Graph share tags present")
    else:
        findings.append(Finding("E3", "medium", "No Open Graph (link preview) tags",
                                "Links shared on WhatsApp, LinkedIn, X and Slack show up as a bare URL instead of a card.",
                                "Add og:title, og:description, og:image (1200×630). See fix-prompts.md."))
    if not re.search(r"twitter:card|twitter\s*:", blob):
        findings.append(Finding("E4", "low", "No Twitter/X card tags", "X shows a smaller preview without them.",
                                "Add `twitter:card` = `summary_large_image`."))

    paths = [r.lower() for r in p.all_paths]
    fav = [r for r in paths if re.search(r"(^|/)(favicon\.(ico|png|svg)|icon\.(png|svg|ico)|apple-touch-icon)", r)]
    if re.search(r"""href=["']/vite\.svg["']""", blob) or (not fav and not is_next(p)):
        findings.append(Finding("E5", "low", "Default or missing favicon", "The tab icon is part of looking legit.",
                                "Replace with your logo (favicon.ico + 180×180 apple-touch-icon)."))
    if not any(re.search(r"(^|/)robots\.(txt|ts|js)$", r) for r in paths):
        findings.append(Finding("E6r", "low", "No robots.txt", "Helps search engines crawl correctly.",
                                "See fix-prompts.md → 'robots + sitemap'."))
    if not any(re.search(r"(^|/)sitemap[^/]*\.(xml|ts|js)$", r) for r in paths):
        findings.append(Finding("E6s", "low", "No sitemap", "Helps Google discover your pages faster.",
                                "See fix-prompts.md → 'robots + sitemap'."))

    if re.search(r"<html[^>]*\blang=|<Html[^>]*\blang=|\blang=[\"'{]", blob):
        passes.append("Page language set")
    else:
        findings.append(Finding("Q1", "low", "No `lang` on <html>", "Screen readers and translators need it.",
                                "Set `<html lang=\"en\">` (or your language)."))
    if re.search(r"""name\s*[=:]\s*["']viewport["']""", blob) or is_next(p):
        passes.append("Mobile viewport set")
    else:
        findings.append(Finding("Q2", "medium", "No mobile viewport meta tag",
                                "Without it, phones render a zoomed-out desktop page.",
                                "Add `<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />`."))


def any_route(p: Project, words) -> bool:
    rx = re.compile("|".join(words), re.I)
    if any(rx.search(r) for r in p.all_paths):
        return True
    route_rx = re.compile(r"""["'`]/(%s)[\w\-/]*["'`]""" % "|".join(words), re.I)
    return any(route_rx.search(t) for _, t in p.iter(CODE_EXT))


def check_trust(p: Project, findings, passes):
    if any_route(p, ["privacy"]):
        passes.append("Privacy policy found")
    else:
        findings.append(Finding("T1", "medium", "No privacy policy",
                                "Payment providers, app stores and data laws (GDPR, India's DPDP) expect one — and users look for it before signing up.",
                                "See fix-prompts.md → 'Missing pages'."))
    if any_route(p, ["terms", "tos"]):
        passes.append("Terms page found")
    else:
        findings.append(Finding("T2", "medium", "No terms of service",
                                "Sets the rules for using and paying for your product; most payment gateways ask for it.",
                                "See fix-prompts.md → 'Missing pages'."))
    contact = any_route(p, ["contact", "support"]) or any(
        re.search(r"mailto:|wa\.me/|tel:", t) for _, t in p.iter(CODE_EXT))
    if contact:
        passes.append("Contact method visible")
    else:
        findings.append(Finding("T4", "medium", "No visible way to contact you",
                                "People don't pay products they can't reach a human behind.",
                                "Add a contact page or a footer email / WhatsApp link."))
    has_404 = any(re.search(r"(^|/)(notfound|not-found|404)\.", r.lower()) for r in p.all_paths) or any(
        re.search(r"""path=["']\*["']|path:\s*["']\*["']|notFoundComponent|NotFoundRoute""", t) for _, t in p.iter(CODE_EXT))
    if has_404:
        passes.append("Custom 404 page")
    else:
        findings.append(Finding("T5", "low", "No custom 404 page", "Broken links dump users on a blank page.",
                                "See fix-prompts.md → 'Missing pages'."))


ANALYTICS_RE = re.compile(r"gtag\(|googletagmanager|plausible|posthog|umami|@vercel/analytics|mixpanel|"
                          r"amplitude|clarity\.ms|segment\.com|fathom|simpleanalytics|@netlify/analytics|"
                          r"datafa\.st|openpanel", re.I)


def check_quality(p: Project, findings, passes):
    missing_alt = []
    for rel, text in p.iter(CODE_EXT):
        for m in re.finditer(r"<img\b[^>]*>", text, re.S):
            if "alt=" not in m.group(0):
                missing_alt.append(f"{rel}:{line_of(text, m.start())}")
    if missing_alt:
        findings.append(Finding("Q3", "low", f"{len(missing_alt)} image(s) without alt text",
                                "Needed for screen readers and image SEO.", "Add descriptive `alt` attributes.",
                                missing_alt[:10]))
    logs = sum(len(re.findall(r"\bconsole\.log\(", t)) for r, t in p.iter(CODE_EXT)
               if not is_server(r) and not is_test(r))
    if logs > 15:
        findings.append(Finding("Q4", "low", f"{logs} console.log calls in frontend code",
                                "Leftover logs can leak data in the browser console and look unfinished.",
                                "Remove them or strip them in production builds."))
    pkg = p.files.get("package.json", "")
    if any(ANALYTICS_RE.search(t) for _, t in p.iter(CODE_EXT)) or ANALYTICS_RE.search(pkg):
        passes.append("Analytics installed")
    else:
        findings.append(Finding("Q8", "low", "No analytics found",
                                "You won't know if your launch worked — or where people drop off.",
                                "Add a privacy-friendly tool (Plausible, Umami, PostHog) or Vercel/Netlify analytics."))


# --------------------------------------------------------------------------- #
# Scoring and output
# --------------------------------------------------------------------------- #

def grade(score: int) -> str:
    if score >= 90:
        return "Ship it 🚀"
    if score >= 75:
        return "Almost there"
    if score >= 50:
        return "Fix before launch"
    return "Not safe to launch"


def badge(score: int) -> str:
    color = "brightgreen" if score >= 90 else "yellowgreen" if score >= 75 else "orange" if score >= 50 else "red"
    return f"[![Launch Check](https://img.shields.io/badge/launch--check-{score}%2F100-{color})]({REPO_URL})"


def scan(root: str) -> dict:
    p = load_project(root)
    findings, passes = [], []
    for check in (check_jwts, check_secrets, check_env_files, check_exposed_env, check_rls,
                  check_webhooks, check_ai_in_browser, check_dangerous_html, check_seo, check_trust,
                  check_quality):
        check(p, findings, passes)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f.severity], f.id))
    score = max(0, 100 - sum(WEIGHTS[f.severity] for f in findings))
    return {
        "project": os.path.abspath(root),
        "files_scanned": len(p.files),
        "score": score,
        "grade": grade(score),
        "counts": {s: sum(1 for f in findings if f.severity == s) for s in WEIGHTS},
        "findings": [asdict(f) for f in findings],
        "passes": passes,
        "badge": badge(score),
        "disclaimer": "A high score means no common problems were found, not that the app is guaranteed secure. "
                      "Do the manual checks in references/checklist.md too.",
    }


def render(r: dict) -> str:
    out = [f"🚀 LAUNCH CHECK — {r['project']}",
           f"Launch Score: {r['score']}/100 — {r['grade']}   ({r['files_scanned']} files scanned)",
           ""]
    for sev in ("critical", "high", "medium", "low"):
        items = [f for f in r["findings"] if f["severity"] == sev]
        if not items:
            continue
        out.append(f"{ICONS[sev]} {LABELS[sev]} ({len(items)})")
        for f in items:
            out.append(f"  • [{f['id']}] {f['title']}")
            out.append(f"      why: {f['why']}")
            out.append(f"      fix: {f['fix']}")
            for loc in f["locations"][:5]:
                out.append(f"      at:  {loc}")
            if len(f["locations"]) > 5:
                out.append(f"      … and {len(f['locations']) - 5} more")
            if f["note"]:
                out.append(f"      note: {f['note']}")
        out.append("")
    if r["passes"]:
        out.append("✅ Already good")
        out.extend(f"  • {x}" for x in r["passes"])
        out.append("")
    out.append("Manual checks still needed: user-A-can't-see-user-B test, storage buckets, rate limits on AI "
               "endpoints, payments in live mode, spending caps — see references/checklist.md.")
    if r["score"] >= 75:
        out.append("")
        out.append("README badge:")
        out.append(r["badge"])
    out.append("")
    out.append(r["disclaimer"])
    return "\n".join(out)


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    flags = {a for a in args if a.startswith("--")}
    paths = [a for a in args if not a.startswith("--")]
    if "--help" in flags or "-h" in args:
        print(__doc__)
        return 0
    root = paths[0] if paths else "."
    if not os.path.isdir(root):
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2
    result = scan(root)
    if "--json" in flags:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif "--badge" in flags:
        print(result["badge"])
    else:
        print(render(result))
    return 0 if result["counts"]["critical"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
