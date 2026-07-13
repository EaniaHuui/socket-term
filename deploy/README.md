# Deployment

Recommended layout: Center listens on **localhost only**; a reverse proxy terminates TLS and exposes an allowed public port.

## Components

| Layer | Example |
|-------|---------|
| Center process | `127.0.0.1:7800` via systemd |
| Reverse proxy | `https://0.0.0.0:63507` → `http://127.0.0.1:7800` |
| Config | `center/.env` (mode `600`, **never commit**) |
| Database | SQLite path from `SOCKET_TERM_DB` |

Sample files:

- [`nginx-63507.conf.example`](./nginx-63507.conf.example) — TLS + WebSocket proxy
- [`socket-term.service.example`](./socket-term.service.example) — systemd unit template

## Quick start (Linux)

```bash
cd center
cp .env.example .env
# edit: SOCKET_TERM_ADMIN_*, SOCKET_TERM_MASTER_KEY, paths
mkdir -p data
go build -o bin/socket-term ./cmd/socket-term
```

Copy and edit the systemd unit (replace `/opt/socket-term` or your install path), then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now socket-term
```

Configure Nginx (or Caddy) using the sample, obtain or generate TLS certificates, open only the proxy port on the firewall.

## Operator checks

```bash
curl -fsS http://127.0.0.1:7800/api/v1/health
# via proxy (self-signed: -k)
curl -fsSk https://<your-host>:<proxy-port>/api/v1/health
```

UI: `https://<your-host>:<proxy-port>/ui/`

## Notes

- Browsers will warn on self-signed certificates until you install a real cert or pin trust.
- Changing `SOCKET_TERM_MASTER_KEY` makes existing encrypted host credentials unreadable.
