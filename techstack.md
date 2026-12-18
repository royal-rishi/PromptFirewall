# PromptFirewall — Tech Stack (v4.0.0)

| Layer | Technology | Why |
|---|---|---|
| Backend | Python 3.11+ · FastAPI · Pydantic | Async-capable, typed, OpenAPI built in |
| ORM / migrations | SQLAlchemy 2.x · Alembic | Pure-Python friendly; SQLite local, Postgres/Supabase-ready |
| Databases | SQLite (events + platform) | Zero-config local runs; schema mirrors to Postgres |
| Auth | PBKDF2-HMAC-SHA256 (`hashlib`), HMAC-signed session tokens | Stdlib only — no native crypto builds (Windows ARM64 safe) |
| API keys | `secrets` module, HMAC-SHA256 digests | High entropy, digest-only storage |
| HTTP client | httpx | Gateway provider calls with timeouts |
| Frontend | Vanilla ES modules, no build step | CSP self-only, offline-friendly, no CDN |
| Design | Cyber Liquid Glass tokens (`web/css/tokens.css`), local woff2 fonts (Plus Jakarta Sans / Inter / JetBrains Mono, SIL OFL) | Premium SaaS look without external requests |
| Icons / logo | Hand-authored inline SVG (Lucide-style), original SVG logo system | No emoji icons, no stock assets |
| Optional AI | Ollama + granite4.2:3b (loopback) | Gateway provider + manual review helper; never in the decision path |
| Testing | pytest · Playwright (Chromium) · ruff · bandit · pip-audit | Unit/integration/security + browser flows |
| Packaging | `Start-PromptFirewall.bat` (Windows), Docker + compose, GitHub Actions CI | One-click laptop run; container path prepared |

## Dependency policy

Runtime dependencies are pinned in `requirements.txt` and kept
**pure-Python / wheel-friendly** so the app installs on a Snapdragon X
Windows ARM64 laptop with a plain `venv` + `python -m pip install`.
No bcrypt/argon2 native builds, no JWT library, no paid services.

## Environments

- **Local (default):** SQLite files under `data/`, demo mode on
  (`PF_DEMO_MODE=1`) so reset/invite tokens are visible for testing.
- **Production (prepared):** Render web service + Supabase Postgres,
  `PF_DEMO_MODE=0`, generated `PF_SECRET_KEY`, HTTPS. See
  `deployment.md` and `render.yaml`.
