# LogSentinel Production Deployment Checklist

## 1. Change Default Secrets
Set strong values in `.env` before exposing the server:
    LOGSENTINEL_PORT=8088
    REQUIRE_DASHBOARD_AUTH=true
    REQUIRE_AGENT_KEY=true
    LOGSENTINEL_ADMIN_PASSWORD=<strong-random-password>
    LOGSENTINEL_ANALYST_PASSWORD=<strong-random-password>
    LOGSENTINEL_JWT_SECRET=<64-char-random-hex>
    RATE_LIMIT_PER_MIN=120

## 2. Enable HTTPS / TLS
Place `deploy/Caddyfile` behind Caddy on ports `80`/`443` with your domain name to get automatic Let's Encrypt TLS certificates, WebSocket proxying (`/ws/events`), and security headers.

## 3. Agent Key Hygiene
- Register agents with `POST /api/v1/agents/register`
- Rotate compromised keys via `POST /api/v1/agents/{agent_id}/rotate-key` (admin)
- Revoke retired hosts via `POST /api/v1/agents/{agent_id}/revoke` (admin)

## 4. OpenSearch Security
For non-local networks, keep OpenSearch (`9200`) bound only to the internal Docker network (remove the host `9200:9200` port mapping) and enable the OpenSearch Security plugin with strong admin credentials.

## 5. Backups
Schedule periodic exports of `GET /api/v1/admin/backup` and store them off-host.
