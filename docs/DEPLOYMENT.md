# Deployment Guide (Single VPS with Docker Compose + Caddy)

## Architecture
- **Target App (`demo-app`)**: runs on `127.0.0.1:8000` and writes events to `/data/events.jsonl`.
- **Healing Service (`service`)**: runs on `127.0.0.1:8100`, mounts the target repo **read-only** (`/target:ro`), reads `/data/events.jsonl`, and writes `knowledge.db` + `proposals/` to `/data`.
- **Dashboard (`dashboard`)**: runs on `127.0.0.1:8501`, talks to `service` only over HTTP.
- **Caddy (`infra/Caddyfile`)**: provides automatic HTTPS (run it on the host: it proxies to `127.0.0.1:8100` / `127.0.0.1:8501`, the ports Compose publishes) and exposes **only** `dashboard` and `/public/*`. Authenticated endpoints (`/incidents*`, `/stats`) stay internal on `127.0.0.1:8100`.

## Setup
1. Provision a small VPS (e.g., 2 vCPU, 2–4 GB RAM) with Docker Engine + Compose plugin and Caddy.
2. Configure firewall rules: allow `80/tcp`, `443/tcp`, and `22/tcp` only; keep `8000`, `8100`, `8501` bound to `127.0.0.1`.
3. Create `.env` from `.env.example`:
   - Generate a strong `SERVICE_API_KEY` (`openssl rand -hex 24`).
   - Set `DEMO_MODE=1` for public read-only demos (disables approve/reject/rerun/outcome and is required for `/public/*` to exist).
   - The Compose service runs verification process-only (`ALLOW_UNSAFE_SUBPROCESS_RUNNER=1`, no Docker socket); reports show `isolation: process-only`.
   - Set `MAX_INCIDENTS_PER_HOUR=20` and `MAX_LLM_CALLS_PER_DAY=100` to bound LLM spend.
   - Set `PUBLIC_DOMAIN=heal.example.com` for Caddy automatic TLS.
4. Start the stack:
   ```zsh
   docker compose -f infra/docker-compose.yml up -d --build
   ```

## Operations
- **Key Rotation**: Update `SERVICE_API_KEY` in `.env` and restart `service` and `dashboard`.
- **Backups**: Back up the `data` Docker volume (specifically `knowledge.db` and `proposals/`) via `sqlite3 /data/knowledge.db ".backup /backup/knowledge.db"`.
- **Log Retention**: Rotate or truncate `events.jsonl` periodically; `EventWatcher` handles truncation automatically.

## Pre-Launch Checklist
- [ ] `SERVICE_API_KEY` is a generated random value (>= 24 characters, e.g. `python -c "import secrets; print(secrets.token_urlsafe(32))"`) and not committed to git. The service refuses placeholders and weak keys.
- [ ] `DEMO_MODE=1` is set if the dashboard is publicly reachable.
- [ ] `MAX_INCIDENTS_PER_HOUR` and `MAX_LLM_CALLS_PER_DAY` are configured.
- [ ] Ports `8000`, `8100`, `8501` are bound to `127.0.0.1` only.
- [ ] Caddy serves HTTPS and only routes `/` (dashboard) and `/public/*`.
- [ ] `knowledge.db` backup cron is scheduled.
