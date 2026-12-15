# Aegis SOC — AI-Driven SOC Automation Platform

Aegis SOC is a runnable, local-first security operations **demo** with a record-wall-inspired SOC interface. It includes a FastAPI API, persistent SQLite data, synthetic security events, analyst views, IOC parsing, explainable risk scoring, a WebSocket stream, and approval-gated response proposals.

> **Security and scope:** This repo is a demonstration, not a certified or production-ready SOC. No software can guarantee that it cannot be hacked. Threat reputation is synthetic/unverified, external threat-provider adapters intentionally do not issue live API calls, and response actions never change firewalls, IAM, or endpoints. Review, threat-model, and independently test before any production exposure. Never put real secrets or sensitive logs in this demo.

## Quick start (macOS / Linux)

```bash
unzip aegis-soc.zip
cd aegis-soc
chmod +x start.sh
./start.sh
```

Open **http://localhost:8000**. The first run creates `.venv`, installs Python packages, copies `.env.example` to `.env`, creates the SQLite database, seeds 240 synthetic alerts / 3 example incidents / 5 playbooks, and trains an optional small text classifier artifact. Stop the server with Ctrl-C. Subsequent runs reuse the venv and database. To reset only your local demo data, stop the app and remove `aegis.db` (this deletes local demo data).

Python 3.11+ is recommended. If the first run fails while installing packages, fix the reported network/package issue and rerun. `start.sh` does not delete existing files or reset an existing database.

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend/requirements.txt
Copy-Item .env.example .env
python -m backend.database.seed_data
uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

If using Docker Desktop instead, follow the container section below.

## Docker

Create a strong random API key and a local env file (do not commit it):

```bash
cp .env.example .env
python -c 'from pathlib import Path; import secrets; p=Path(".env"); k=secrets.token_urlsafe(36); p.write_text(p.read_text().replace("AEGIS_API_KEY=", "AEGIS_API_KEY="+k)); print("API key:", k)'
docker compose up --build
```

Open http://localhost:8000. In **Ops → Production API key**, enter the exact key printed by the Python command after you generated it; it is held in page memory only, not localStorage/sessionStorage. Compose refuses to start without an explicit key. The database persists in the named `aegis-data` volume. To stop: Ctrl-C, then `docker compose down` (keeps the volume). `docker compose down -v` deletes the local demo database; only do that when you intend to remove it.

For production, set `ENVIRONMENT=production`, use a unique 32+ character secret, configure strict `CORS_ORIGINS`, terminate TLS at a trusted reverse proxy, use a managed database with backups, and add proper user authentication, authorization, audit retention, secret rotation, monitoring, and security review. The built-in API key is a minimal demo gate, not full multi-user auth. Do not expose the development server directly to the public internet.

## Interface

The full-viewport living-room scene and fixed canvas adapt the supplied record-wall interaction to security operations: illustrated signal sleeves act as incident cards; the pull-out shelf is a 44-spine signal archive; the player is a generated, browser-only sound motif. Browse with click, drag, wheel, arrow keys, or focus a shelf spine. Pulling a signal opens its details; Escape, clicking its sleeve, or the Wall control puts it back. Space / the disc / player toggles generated audio. The nav provides Alerts, Incidents, Logs, ATT&CK coverage, and Ops. The interface is plain HTML/CSS/vanilla JavaScript; the charts and room are drawn without external JS libraries. Google Fonts are optional; system fallbacks are included.

The API is same-origin. When `AEGIS_API_KEY` is configured, all `/api` routes except health and auth-status require `X-API-Key`; the browser displays an unlock gate and keeps the key in memory only. WebSocket clients authenticate with the key as their first message (never in the URL). Without a key, API and WebSocket access is limited to loopback for development. WebSockets reconnect with bounded exponential backoff. Production startup fails closed without a sufficiently long API key. This is a shared access key, not user identity, MFA, or RBAC.

## API highlights

- `GET /api/health`, `GET /api/auth/status`
- `POST /api/logs/ingest` — JSON batch, bounded to 500 entries; normalized and deduplicated
- `POST /api/logs/ingest/raw?source=syslog|cef|csv` — bounded plain-text/CSV ingestion (1 MB and batch limits)
- `GET /api/alerts` and `GET /api/alerts/{id}`
- `POST /api/alerts/{id}/acknowledge`, `/escalate`, `/close`
- `GET /api/incidents`, `GET /api/incidents/{id}`, `PATCH /api/incidents/{id}`
- `POST /api/incidents/{id}/respond` — validates targets, stores an idempotent approval-required proposal only
- `GET /api/response-proposals`, `GET /api/audit` — persisted proposal ledger and app-level action audit
- `GET /api/dashboard/stats`, `/api/dashboard/charts`
- `GET /api/logs?q=...`
- `GET /api/threat-intel/lookup/{ioc}`, `/api/threat-intel/feed`
- `GET /api/mitre/coverage`, `/api/mitre/technique/{id}`
- `GET|POST /api/cases`, `GET /api/playbooks`, `POST /api/playbooks/{id}/execute`
- `GET /api/reports`, `POST /api/agents/analyze/{id}`, `GET /api/agents/activity`
- `WS /ws`
- Swagger: `/docs`; OpenAPI JSON: `/openapi.json`

## Implemented vs. intentionally limited

**Implemented:** format normalization for JSON, syslog-like text, CEF, raw strings, CSV helper; bounded batch ingestion; content fingerprint deduplication; IPv4/IPv6 and common IOC extraction; rule-based threat classification; trainable optional sklearn text classifier; statistical anomaly baseline; weighted risk breakdown; severity mapping; selected real ATT&CK IDs; time/entity correlation helper; persisted alert/incident/log/case/playbook tables; seeded synthetic records; live dashboard API and WebSocket events; approval-only response proposals; retrying frontend socket; in-memory rate limit; input size constraints; escaping of rendered user/event content.

**Not represented as fully implemented:** XGBoost/LightGBM ensemble, PyTorch autoencoder, LSTM, 50+ verified ATT&CK technique coverage, full external VT/AbuseIPDB/OTX/NVD/URLhaus/MalwareBazaar API clients, actual threat-intelligence cache, production authentication / MFA / RBAC, irreversible containment executors, complete PDF/report generation, true-world geographic mapping, or production SLO/SLA monitoring. Provider integrations return explicit mock/unconfigured status. Dashboard MTTR is a demonstration metric. All seed IOCs and events are synthetic and use reserved/test ranges or `.test`/`.example` domains; they are not actionable threat indicators. Do not interpret demo model scores as detection efficacy.

## Data and tests

`data/threat_intel_feed.csv` contains 2,000 clearly labelled synthetic entries. Sample source files are in `data/sample_logs/`; JSON playbooks are in `data/playbooks/`. The seed generator creates 240 sample alerts across seven days and skips seeding if alerts already exist.

```bash
. .venv/bin/activate
python -m pytest -q
```

Tests cover parser normalization, IOC extraction, classifier rules, correlation windows, risk bounds, and basic API health/dashboard/ingest. They are local tests, not a full penetration test or resilience certification.

## Project layout

- `backend/app.py` — FastAPI app, API routes, auth gate, bounded rate limit, WebSocket and static serving
- `backend/core/` — parser, ingestion, IOC extraction, correlation, ATT&CK mapping, alert/case/playbook helpers
- `backend/models/` — rule/optional sklearn classifier, anomaly baseline, severity, risk engine
- `backend/agents/` — triage/enrichment/investigation/response/report logic and orchestrator
- `backend/database/` — SQLAlchemy schema and synthetic seed data
- `frontend/` — vanilla SPA, responsive canvas room, record interactions, generated audio
- `tests/` — pytest coverage
- `AGENTS.md` — project-specific safe-change rules

## Copy/paste Git commands

From inside `aegis-soc/`, after reviewing the files and making sure `.env` is ignored:

```bash
git init
git add .
git status --short
git commit -m "Build Aegis SOC demo"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
git push -u origin main
```

Replace the GitHub URL with your own repository URL. If the repository already has commits, clone it first and copy these project files into that clone instead of running `git init`. Never use `git add .env` or commit API keys, database files, or real security telemetry.
