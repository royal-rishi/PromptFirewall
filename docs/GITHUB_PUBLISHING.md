# GitHub Publishing Guide

Everything needed to take PromptFirewall from this zip to a recruiter-ready public repository. **Nothing is published automatically** — run these steps yourself when ready.

## 1. Pre-publish checklist

- [ ] `python -m pytest -q` → 196 passed
- [ ] `python -m app.cli evaluate` → metrics match README/TEST_REPORT
- [ ] Secret scan: `grep -rEi "sk-(live|prod)|ghp_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}" --exclude-dir=.venv .` → only clearly-fake test values (`sk-test-0000…`, `AKIA0000…`)
- [ ] `.env` absent (only `.env.example` ships); `data/*.sqlite3` absent (gitignored)
- [ ] Screenshots in `docs/screenshots/` are the real captures
- [ ] README repo URL placeholder replaced after creation (Slide 10 too)

## 2. Create the repository

On GitHub: **New repository** → name `PromptFirewall` → Public → do **not** add README/.gitignore/LICENSE (this repo already has them).

Suggested **description** (paste into the repo About field):

> Local-first defensive gateway that scans LLM inputs/outputs for prompt injection, jailbreaks and sensitive data — explainable 0–100 risk scoring, fail-closed policy, metadata-only audit logs. FastAPI + SQLite + multi-view vanilla-JS SOC web app, 196 tests.

**Topics/tags to add:**

```text
prompt-injection, llm-security, cybersecurity, fastapi, owasp-llm,
mitre-atlas, jailbreak-detection, data-masking, soc, python,
security-tools, ai-security, pii-detection
```

## 3. Push

```bash
cd PromptFirewall
git init
git add .
git commit -m "feat: PromptFirewall v1.0.0 — local-first LLM prompt security gateway"
git branch -M main
git remote add origin https://github.com/<your-username>/PromptFirewall.git
git push -u origin main
```

Commit conventions for later work: `feat:` new capability · `fix:` bug fix · `docs:` documentation · `test:` tests · `chore:` tooling/CI · `security:` hardening. Example: `security: tighten DE-001 to require external destination`.

After the first push, confirm the **CI workflow** goes green (Actions tab): pytest on Python 3.11 + 3.12, ruff, bandit, pip-audit, evaluation smoke check.

## 4. Make it shine

- Pin the repo on your GitHub profile.
- Add the dashboard screenshot as the social preview image (Settings → Social preview).
- Create a `v1.0.0` release: tag the first commit, attach `PromptFirewall-complete.zip`, paste the CHANGELOG entry.
- Enable Issues + Discussions; the CONTRIBUTING.md already explains the flow.

## 5. Resume bullets (pick 3)

- Built **PromptFirewall**, a local-first LLM security gateway (Python/FastAPI) detecting prompt injection, jailbreaks and PII leakage with 25 OWASP-LLM/MITRE-ATLAS-mapped rules and explainable 0–100 risk scoring.
- Engineered evasion-resistant detection (Unicode normalization, homoglyph/leetspeak folding, base64/hex decode-and-rescan) with a fail-closed policy engine and metadata-only audit logging that structurally cannot store raw prompts.
- Shipped with production DevSecOps: 196 automated tests (unit/integration/security), GitHub Actions CI (pytest, Ruff, Bandit, pip-audit), non-root Docker deployment, and a SOC-style dashboard with live evaluation metrics.

## 6. LinkedIn post draft

> 🔐 Just shipped **PromptFirewall** — a local-first security gateway for LLM apps.
>
> Prompt injection is OWASP's #1 LLM risk, yet most apps feed user text straight to the model. PromptFirewall screens inputs *and* outputs with 25 explainable rules (mapped to OWASP LLM Top 10 + MITRE ATLAS), masks PII/secrets instead of blocking innocent users, and fails closed on attacks — while its audit log stores metadata only, so it can never leak a prompt.
>
> Highlights: evasion-resistant normalization (zero-width, homoglyphs, leetspeak, base64), Hinglish attack detection, 196 tests, CI with SAST + dependency audit, Docker-ready, runs fully offline.
>
> Built with Python, FastAPI, SQLite and vanilla JS. Feedback welcome!
>
> #CyberSecurity #LLMSecurity #PromptInjection #Python #FastAPI #OpenSource
>
> GitHub: <your repo URL>

## 7. After publishing

- Update the README badges if you add a CI badge: `![CI](https://github.com/<user>/PromptFirewall/actions/workflows/ci.yml/badge.svg)`.
- Respond to issues using the QA prep (docs/QA_PREP.md) — the hard questions are already answered honestly.
- Roadmap items (v1.1/v2.0) make good "good first issue" material.

## v3.0.0 note

The repository now ships the Cyber Liquid Glass UI (brand assets and
fonts under `web/assets/` and `web/fonts/`, design system in
`design.md`). Screenshots in `docs/screenshots/` include the
`before-v2.1/` set used by `docs/BEFORE_AFTER.md`. CI runs pytest,
ruff, bandit, pip-audit and the Docker build on push.
