# socket-term

Self-hosted **Center** + client for interactive terminals when the desktop network cannot use SSH port 22.

The Center stores Users/Hosts, encrypts SSH credentials, and opens Terminal Sessions over WebSocket while SSHing to Hosts.

- Domain language: [`CONTEXT.md`](./CONTEXT.md)
- Locked product decisions: [`docs/CONSENSUS.md`](./docs/CONSENSUS.md)
- Spec: [`.scratch/socket-term-mvp/PRD.md`](./.scratch/socket-term-mvp/PRD.md)
- Tickets: [`tickets.md`](./tickets.md)
- Live deploy: [`deploy/README.md`](./deploy/README.md)

## Status

| Ticket | State |
|--------|--------|
| 01 Center login + Admin bootstrap | **done** |
| 02 Host inventory + encrypted credentials | **done** |
| 03 Terminal Session WebSocket → SSH | **done** (needs reachable SSH on Host) |
| 04 Admin create users + deploy samples | **done** |
| Reverse proxy on 63507 | **live on this host** |
| 05–06 macOS Desktop Client | pending (interim smoke UI at `/ui/`) |

## Live access (this host)

| | |
|--|--|
| Public HTTPS | `https://<host-ip>:63507` |
| Health | `https://<host-ip>:63507/api/v1/health` |
| Smoke UI | `https://<host-ip>:63507/ui/` |
| Center bind | `127.0.0.1:7800` (`socket-term.service`) |
| TLS | self-signed `/etc/nginx/ssl/socket-term.{crt,key}` |

Admin credentials: `center/.env` (`SOCKET_TERM_ADMIN_USER` / `SOCKET_TERM_ADMIN_PASSWORD`).

Browser will warn on self-signed cert — continue / trust for smoke testing.

## Run Center (dev)

```bash
cd center
cp .env.example .env   # set admin password + SOCKET_TERM_MASTER_KEY
mkdir -p data
set -a && source .env && set +a
go test ./...
go build -o bin/socket-term ./cmd/socket-term
./bin/socket-term
```

Default listen: `127.0.0.1:7800` (localhost only).

### HTTP API

| Method | Path | Notes |
|--------|------|--------|
| GET | `/api/v1/health` | liveness |
| POST | `/api/v1/auth/login` | `{"username","password"}` → token |
| GET | `/api/v1/me` | Bearer token |
| POST | `/api/v1/users` | Admin only |
| GET/POST | `/api/v1/hosts` | list / create (secrets not returned) |
| GET/PUT/DELETE | `/api/v1/hosts/{id}` | owner-scoped |
| WS | `/api/v1/terminal?token=&host_id=` | JSON frames: input/resize/output |
