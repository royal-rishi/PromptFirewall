# Troubleshooting

## Server won't start

| Symptom | Cause | Fix |
|---|---|---|
| `address already in use` / port 8000 busy | Another process (or an old PromptFirewall) holds the port | Use another port: `python -m uvicorn app.main:app --port 8001`, or stop the old process |
| `ModuleNotFoundError: fastapi` | Virtual environment not activated | Activate `.venv` first (`.venv\Scripts\Activate.ps1` on Windows, `source .venv/bin/activate` on Linux/macOS), then `pip install -r requirements.txt` |
| PowerShell: "running scripts is disabled" | Execution policy blocks venv activation | `Set-ExecutionPolicy -Scope Process RemoteSigned`, then activate again |
| `py -3.11` not found (Windows) | Python launcher/version missing | Install Python 3.11+ from python.org with "Add to PATH"; use `py -3.12` or plain `python` |
| ARM64 laptop wheel errors | Very old pip | `python -m pip install --upgrade pip` first; all deps ship ARM64 wheels for 3.11+ |

## Dashboard issues

| Symptom | Cause | Fix |
|---|---|---|
| Health badge shows "offline" | Server not running or wrong URL | Start the server (`python -m app.main`); open exactly `http://127.0.0.1:8000` (not a LAN IP — the Host allow-list is loopback-only by default) |
| Metrics all zero | Empty audit DB | Run `python scripts/seed_demo.py` or scan something in the playground |
| Scan button seems stuck | Server stopped mid-session | Check the uvicorn terminal; restart; the status line shows the exact API error |
| Old UI after an update | Browser cache | Hard-refresh (Ctrl+Shift+R); web assets are served fresh by uvicorn |

## API errors

| Status | Meaning | Typical fix |
|---|---|---|
| 403 | Cross-origin POST rejected | Call the API same-origin (dashboard) or without an `Origin` header (curl/CLI); loopback origins are allowed |
| 413 | Body over 64 KiB | Shorten the text (max 8,000 chars) or split batches |
| 415 | Missing/wrong Content-Type | Add `-H "Content-Type: application/json"` |
| 422 | Validation failed | Read the `error` field: blank/overlong text, unknown JSON field, batch > 20, bad log filter |
| 400 on every request | Untrusted Host header | Use `127.0.0.1`/`localhost` as the host; LAN hostnames are rejected by design |

## Database

| Symptom | Fix |
|---|---|
| Want a clean demo state | Stop server → delete `data/promptfirewall.sqlite3*` → `python scripts/seed_demo.py` → restart |
| `database is locked` | Two servers writing the same DB; run one instance (WAL mode handles normal concurrency) |
| Custom DB location | Set `PF_DB=/path/to/file.sqlite3` before starting |

## Docker

| Symptom | Fix |
|---|---|
| `docker: command not found` | Use the venv route (SETUP.md Option A/B); Docker is optional |
| Container unhealthy | `docker compose logs` — usually a port clash on 8000; change the host side of the port mapping |
| Data vanished after `down` | Expected only with `docker compose down -v` (deletes the `pf-data` volume) |

## Tests / evaluation

| Symptom | Fix |
|---|---|
| `pytest: command not found` | Install dev deps: `pip install -r requirements-dev.txt` |
| Evaluation numbers differ from docs | You edited rules/dataset — that's expected; `python -m app.cli evaluate` prints per-category misses and every error to guide tuning |
| Ruff/Bandit complaints after edits | Run `make lint`; fix findings rather than widening ignores — the two justified `noqa/nosec` spots are commented |

## Demo-day emergency kit

1. `python -m app.cli simulate` — full 8-act demo in the terminal, no browser needed.
2. `docs/screenshots/` — real captures that work with the server off.
3. Fresh-state reset in 10 seconds: delete the sqlite files → seed → restart.
4. Full backup plan: [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
