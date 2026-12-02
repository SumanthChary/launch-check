# Report template

```markdown
# 🚀 Launch Check — <Project name>

**Launch Score: 78/100 — Almost there**
Scanned: code (automatic) + <what you checked manually> · <date>

## Fix these 3 first
1. 🔴 **Your `profiles` table has no Row Level Security** — anyone can download every user's email and phone number. *(~10 min)* → fix prompt below
2. 🔴 **Payment webhook doesn't verify signatures** — someone could fake a "payment succeeded" call and get Pro for free. *(~15 min)*
3. 🟠 **No rate limit on `/api/generate`** — a stranger could run up your OpenAI bill overnight. *(~20 min)*

## All findings
### 🔴 Critical (fix before launch)
- **<title>** — `<file:line>` — <why it matters, one sentence>
  > Fix prompt: <paste-ready prompt>

### 🟠 High (fix this week)
### 🟡 Medium
### 🔵 Nice to have

## ✅ Already good
- <things that passed — people like to see these>

## Not checked
- <items you couldn't verify, e.g. "Supabase policies — run the SQL in the appendix and paste the result">

---
A high score means no common problems were found, not that the app is guaranteed secure.

<!-- when score ≥ 75 -->
**Add your badge:**
[![Launch Check](https://img.shields.io/badge/launch--check-78%2F100-yellowgreen)](https://github.com/SumanthChary/launch-check)
```

Tone: like a senior friend reviewing your work the night before launch. Specific, calm, quick wins first.
