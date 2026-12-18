# PromptFirewall — Deployment (v4.0.0)

> **Status:** local deployment is fully working and verified. Cloud
> configuration (Supabase + Render) is **prepared, not applied** — no
> cloud credentials exist in this edition and nothing has been
> deployed publicly.

## Local run (Windows ARM64 / any OS)

```powershell
cd PromptFirewall
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python -m app.main
```

Or double-click `Start-PromptFirewall.bat` (creates the venv, installs
dependencies, starts the server, opens the browser). Then open
`http://127.0.0.1:8000`.

Verify:

```powershell
python -m pytest -q
```

## Super-admin provisioning (one time)

Set environment variables **before first run**:

```powershell
$env:PF_SUPERADMIN_EMAIL = "you@example.com"
$env:PF_SUPERADMIN_PASSWORD = "<strong password>"
python -m app.main
```

The platform admin is created (or promoted) at startup and the
password is stored only as a PBKDF2 hash. Remove the variables after
provisioning. There are no hardcoded credentials.

## Environment variables

See `.env.example`. Key production settings:

| Variable | Production value |
|---|---|
| `PF_DEMO_MODE` | `0` (never expose reset/invite tokens) |
| `PF_SECRET_KEY` | Long random value (session/key signing) |
| `PF_HOST` / `PF_PORT` | Platform-provided |
| `PF_PLATFORM_DB` | Postgres URL (Supabase) or SQLite path |
| `PF_GATEWAY_ENABLED` | `1` only with a reachable allowlisted provider |
| `SUPABASE_URL` / `SUPABASE_ANON_KEY` | Supabase project (cloud auth path) |

## Supabase (prepared)

1. Create a Supabase project.
2. Apply `supabase/migrations/20261218000000_v4_platform_initial.sql`
   (generated from the Alembic metadata; includes all 16 platform
   tables).
3. Enable Row-Level Security on org-owned tables as defense-in-depth
   (the backend service layer remains the enforcement point).
4. Point `PF_PLATFORM_DB` at the Postgres connection string; run
   `alembic upgrade head` for future migrations.
5. Optionally switch authentication to Supabase Auth; local
   email+password remains the fallback implemented in this edition.

## Render (prepared)

`render.yaml` contains a blueprint: free web service,
`PF_DEMO_MODE=0`, generated `PF_SECRET_KEY`, Supabase values as
secrets, health check on `/api/health`. Deploy by connecting the
repository in Render and applying the blueprint — not done in this
edition.

## Production checklist

- [ ] `PF_DEMO_MODE=0`
- [ ] Strong `PF_SECRET_KEY`; super admin provisioned, env cleared
- [ ] HTTPS termination (platform or reverse proxy)
- [ ] Email provider wired for reset/invite delivery
- [ ] Redis-backed rate limiter for multi-instance scale-out
- [ ] Backups for both databases; retention policy reviewed
- [ ] `python -m pytest -q` green in CI; Docker build verified in CI

## Railway deployment

PromptFirewall ships a `railway.toml` and a production `Dockerfile`, so Railway
builds and runs it with no extra configuration beyond variables.

1. Push this repository to GitHub.
2. On [railway.app](https://railway.app): **New Project → Deploy from GitHub repo**
   and select the repository. Railway detects the `Dockerfile`.
3. In the service **Variables** tab, set:
   - `PF_DEMO_MODE=0`
   - `PF_SECRET_KEY` — generate with
     `python -c "import secrets; print(secrets.token_urlsafe(32))"`
   - `PF_SUPERADMIN_EMAIL` and `PF_SUPERADMIN_PASSWORD` (remove the password
     variable after the first successful sign-in)
   - `PF_ALLOWED_HOSTS=<your-service>.up.railway.app` (after generating the domain)
4. Attach a **Volume** mounted at `/app/data` so the SQLite databases
   (`PF_DB`, `PF_PLATFORM_DB`) survive redeploys.
5. **Settings → Networking → Generate Domain**, then redeploy so
   `PF_ALLOWED_HOSTS` matches the live domain.

The start command in `railway.toml` maps Railway's `PORT` to `PF_PORT`.
Health checks use `/api/health`.


### Live deployment (2026-12-18)

- **URL:** https://promptfirewall.up.railway.app
- Railway project `PromptFirewall`, service `promptfirewall`, region default.
- Variables set: `PF_DEMO_MODE=0`, `PF_SECRET_KEY` (generated), `PF_SUPERADMIN_EMAIL`/`PF_SUPERADMIN_PASSWORD` (provisioned on first boot), `PF_ALLOWED_HOSTS` (Railway domain + `healthcheck.railway.app` + loopback), `PF_HOST=0.0.0.0`, `PF_DB=/app/data/db/promptfirewall.sqlite3`, `PF_PLATFORM_DB=/app/data/db/platform.sqlite3`, `RAILWAY_RUN_UID=0` (Railway volumes mount root-owned; the non-root container user cannot write otherwise).
- **Volume mount path is `/app/data/db`, not `/app/data`** — mounting over `/app/data` hides the seed files (`sample_prompts.json`, evaluation dataset) baked into the image and the app fails to start.
- Domain target port is **8000** (the app binds `PF_PORT`; Railway's injected `PORT` is not expanded in the start command, so the domain must point at 8000).
- Verified live 2026-12-18: `/api/health` ok (v4.0.0, 25 rules), landing 200, scan block 100 (IO-001 + SP-001), allow 0, super-admin login works.
