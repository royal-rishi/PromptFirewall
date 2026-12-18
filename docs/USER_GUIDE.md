# User Guide — PromptFirewall v2.1.0 (Student Edition)

PromptFirewall is a local safety checker for AI chat apps. Before a
message reaches an AI model, PromptFirewall reads it and decides:
**allow** it, **mask** private data inside it, or **stop** it
(flag / hold / block). It also checks the model's reply before
showing it. Everything runs on your own computer — no internet, no
real AI model is contacted.

## Start it

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS:        source .venv/bin/activate
pip install -r requirements.txt
python -m app.main
```

Open http://127.0.0.1:8000 in your browser. Full setup (including
Windows notes): [SETUP.md](SETUP.md).

## The screens

- **Overview** — the home dashboard. Four counters (Total scans,
  Allowed, Masked, Prevented) plus separate chips for scan events
  vs demo sessions, so demo data never inflates real numbers. The
  chart shows the last 24 hours (UTC); every chart has a "View
  chart data as a table" link with the same numbers in text form.
  New here? **Try a synthetic attack sample** loads a fake attack
  into the Playground without submitting it.
- **Playground** — test any text. Pick a sample from the dropdown
  (or the chips), or type your own **synthetic** text — never paste
  real passwords or keys. Press **Analyze** (or Ctrl+Enter). The
  result banner explains the decision in plain words, the meter
  shows the heuristic risk score (a rule-based estimate, **not a
  probability**), and each finding card explains which rule fired
  and how to fix it. If the text is allowed or masked, you get the
  safe processed text with a **Copy sanitized text** button. If it
  is flagged, held or blocked, there is no processed text — denied
  text is never forwarded or echoed back.
- **Demo Lab** — watch the firewall protect a synthetic college
  assistant. Run a sample and follow the flow: Request → Input scan
  → Policy → Synthetic assistant → Output scan. On a blocked
  request the assistant step is marked **skipped** — it never saw
  the message. The **8-act simulation** replays the full demo
  story; **Seed demo data** fills the dashboard with labelled demo
  events; **Reset demo data** clears them (asks first).
- **Threat Logs** — the audit history. Filter by action, direction,
  source, severity, category, minimum score, or date (today / last
  7 days / all). Times are UTC. **Details** opens a safe summary —
  metadata only; raw prompts are never stored. **Export CSV**
  downloads the filtered view.
- **Policies** — the rules of the game, read-only. Threshold cards
  and the 0–100 scale come live from the config files: below 30
  allow/mask, 30–59 flag, 60–79 hold, 80+ block, with explicit
  deny rules first. Search the 25 detection rules and open any rule
  for its framework mapping (OWASP LLM / MITRE ATLAS). There is no
  save button — policy changes happen in the config file, on
  purpose.
- **API Integration** — for developers: every endpoint, copyable
  curl and Python examples, error codes, and the live OpenAPI
  schema. No API key is needed; the server is local-only.
- **Settings / About** — version, engine type (rule-based), where
  data is stored, the privacy notice, honest limitations, and the
  live status of the optional local Granite helper (checked for
  real each visit; if Ollama is off it says so and shows the two
  commands to enable it).
- **Evaluation** (linked from Overview) — measured precision/recall
  on the built-in synthetic dataset, with the honest caveat that
  the dataset was co-developed with the rules.

## Good habits

- Only test with synthetic text. The samples provided are fake on
  purpose.
- A **block** means "this looks like an attack pattern" — it is a
  screening decision, not proof of intent.
- Keep the server on `127.0.0.1`. It has no login or TLS by design;
  do not expose it to a network.

## Troubleshooting

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md). Quick checks:
`curl http://127.0.0.1:8000/api/health` should return
`{"status":"ok",...}`; the header pill in the UI shows whether the
local engine is online.
