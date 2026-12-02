# Contributing to launch-check

Most wanted:
- **New secret patterns** (with the provider's documented key format)
- **Framework support**: SvelteKit, Nuxt, Astro, Remix, Expo / React Native, Firebase Hosting
- **False-positive fixes**: if the scanner flagged something that's fine, send the minimal snippet as a test case
- **Fix prompts** that worked well in Lovable, Bolt, v0, Replit or Cursor

Rules:
1. Never commit a real-looking secret, even in tests. Build fake keys at runtime (see `tests/test_scan.py`), or GitHub push protection will block the push.
2. Every new check gets a test, plus an entry in `references/checklist.md` with its severity.
3. Keep the scanner zero-dependency and read-only.
4. Plain language in every finding, written for someone who has never heard of RLS.

```bash
python3 -m unittest discover -s tests
python3 skills/launch-check/scripts/scan.py /path/to/any/app
```
