import base64
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills", "launch-check", "scripts"))
import scan  # noqa: E402

# Fake secrets are assembled at runtime so no real-looking key is ever committed.
FAKE_STRIPE = "sk" + "_live_" + "Ab3" * 9
FAKE_OPENAI = "sk" + "-proj-" + "Q7w" * 14


def fake_jwt(role):
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'iss': 'supabase', 'role': role, 'ref': 'abcdefghij'})}." + "s1gnature" * 3


def write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


BAD_INDEX = """<!doctype html><html><head>
<title>Lovable App</title>
<meta property="og:image" content="https://lovable.dev/opengraph-image-p98pqg.png" />
<link rel="icon" href="/vite.svg" /></head><body><div id="root"></div></body></html>"""

GOOD_INDEX = """<!doctype html><html lang="en"><head>
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Chaiwala — order chai to your desk</title>
<meta name="description" content="Order fresh chai to your office desk in 10 minutes." />
<meta property="og:image" content="https://chaiwala.app/og.png" />
<meta name="twitter:card" content="summary_large_image" />
<script defer data-domain="chaiwala.app" src="https://plausible.io/js/script.js"></script>
</head><body><div id="root"></div></body></html>"""


class BadProjectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        r = cls.tmp.name
        write(r, "package.json", '{"dependencies":{"@supabase/supabase-js":"^2"}}')
        write(r, "index.html", BAD_INDEX)
        write(r, "src/lib/supabase.ts", f'const key = "{fake_jwt("service_role")}";')
        write(r, "src/lib/ai.ts", f'const openai = new OpenAI({{ apiKey: "{FAKE_OPENAI}", dangerouslyAllowBrowser: true }});')
        write(r, "src/pay.ts", f'const stripe = Stripe("{FAKE_STRIPE}");')
        write(r, ".env", "VITE_OPENAI_SECRET=abc\n")
        write(r, "supabase/migrations/001.sql",
              "create table public.profiles (id uuid primary key, email text);\n"
              "create table todos (id int);\nalter table todos enable row level security;\n"
              'create policy "anyone can edit" on todos for update using (true);\n')
        write(r, "supabase/functions/stripe-webhook/index.ts",
              "// stripe webhook\nconst event = JSON.parse(await req.text());\n")
        cls.result = scan.scan(r)
        cls.ids = {f["id"] for f in cls.result["findings"]}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_low_score(self):
        self.assertLess(self.result["score"], 50)
        self.assertEqual(self.result["grade"], "Not safe to launch")

    def test_detects_core_problems(self):
        for expected in ("S1", "S2", "S3", "S4", "S5", "S6", "S9", "S11", "E1", "E3l", "T1", "T2"):
            self.assertIn(expected, self.ids, expected)

    def test_rls_lists_only_missing_table(self):
        s5 = next(f for f in self.result["findings"] if f["id"] == "S5")
        self.assertIn("profiles", s5["title"])
        self.assertNotIn("todos", s5["title"])

    def test_secrets_are_masked(self):
        dumped = json.dumps(self.result)
        self.assertNotIn(FAKE_STRIPE, dumped)
        self.assertNotIn(FAKE_OPENAI, dumped)


class GoodProjectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        r = cls.tmp.name
        write(r, "package.json", '{"dependencies":{"@supabase/supabase-js":"^2"}}')
        write(r, "index.html", GOOD_INDEX)
        write(r, ".gitignore", "node_modules\n.env\n.env.*\n!.env.example\n")
        write(r, ".env", "SUPABASE_URL=x\n")
        write(r, "public/favicon.ico", "")
        write(r, "public/robots.txt", "User-agent: *\n")
        write(r, "public/sitemap.xml", "<urlset/>")
        write(r, "src/lib/supabase.ts", f'const anon = "{fake_jwt("anon")}";')
        write(r, "src/pages/Privacy.tsx", "export default () => <p>Privacy</p>")
        write(r, "src/pages/Terms.tsx", "export default () => <p>Terms</p>")
        write(r, "src/pages/NotFound.tsx", '<a href="mailto:hi@chaiwala.app">Contact</a>')
        write(r, "src/App.tsx", '<img src="/logo.png" alt="Chaiwala logo" />')
        write(r, "supabase/migrations/001.sql",
              "create table public.orders (id uuid, user_id uuid);\n"
              "alter table public.orders enable row level security;\n"
              'create policy "own" on public.orders for select using (auth.uid() = user_id);\n')
        write(r, "supabase/functions/stripe-webhook/index.ts",
              "const event = stripe.webhooks.constructEvent(body, sig, secret);\n")
        cls.result = scan.scan(r)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_high_score(self):
        self.assertGreaterEqual(self.result["score"], 90, self.result["findings"])
        self.assertEqual(self.result["counts"]["critical"], 0)

    def test_anon_key_not_flagged(self):
        self.assertTrue(any("anon key" in p for p in self.result["passes"]))

    def test_badge(self):
        self.assertIn("launch--check-", self.result["badge"])
        self.assertIn("brightgreen", self.result["badge"])


class TanStackStartTests(unittest.TestCase):
    """New Lovable projects use TanStack Start: head tags live in src/routes/__root.tsx."""

    def test_root_route_head(self):
        with tempfile.TemporaryDirectory() as r:
            write(r, "package.json", '{"name":"tanstack_start_ts"}')
            write(r, "src/routes/__root.tsx", """export const Route = createRootRoute({
  head: () => ({ meta: [
    { name: "viewport", content: "width=device-width, initial-scale=1" },
    { title: "Chaiwala — chai to your desk" },
    { name: "description", content: "Order chai." },
    { property: "og:image", content: "/og.png" },
    { name: "twitter:card", content: "summary_large_image" } ] }),
  notFoundComponent: () => <p>Not here</p>,
});
function RootDocument() { return <html lang="en"><body/></html> }""")
            ids = {f["id"] for f in scan.scan(r)["findings"]}
            for unexpected in ("E0", "E1", "E2", "E3", "Q1", "Q2", "T5"):
                self.assertNotIn(unexpected, ids)


class UnitTests(unittest.TestCase):
    def test_grades(self):
        self.assertEqual(scan.grade(95), "Ship it 🚀")
        self.assertEqual(scan.grade(80), "Almost there")
        self.assertEqual(scan.grade(60), "Fix before launch")
        self.assertEqual(scan.grade(10), "Not safe to launch")

    def test_placeholder_not_flagged(self):
        with tempfile.TemporaryDirectory() as r:
            write(r, "README.md", "OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
            write(r, "index.html", GOOD_INDEX)
            ids = {f["id"] for f in scan.scan(r)["findings"]}
            self.assertNotIn("S2", ids)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as r:
            write(r, "index.html", GOOD_INDEX)
            self.assertEqual(scan.main([r, "--badge"]), 0)
            self.assertEqual(scan.main(["/definitely/not/here"]), 2)


if __name__ == "__main__":
    unittest.main()
