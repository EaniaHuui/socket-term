# socket-term

Self-hosted **Center** + client for interactive terminals when the desktop network cannot use SSH port 22.

The Center stores Users/Hosts, encrypts SSH credentials, and opens Terminal Sessions over WebSocket while SSHing to Hosts.

- Domain language: [`CONTEXT.md`](./CONTEXT.md)
- Locked product decisions: [`docs/CONSENSUS.md`](./docs/CONSENSUS.md)
- Spec: [`.scratch/socket-term-mvp/PRD.md`](./.scratch/socket-term-mvp/PRD.md)
- Tickets: [`tickets.md`](./tickets.md)

## Status

| Ticket | State |
|--------|--------|
| 01 Center login + Admin bootstrap | **done** |
| 02 Host inventory + encrypted credentials | **done** |
| 03 Terminal Session WebSocket → SSH | **done** (needs reachable SSH on Host) |
| 04 Admin create users + deploy samples | **done** |
| 05–06 macOS Desktop Client | pending (interim smoke UI at `/ui/`) |

## Run Center

```bash
cd center
cp .env.example .env   # set admin password + SOCKET_TERM_MASTER_KEY
mkdir -p data
# edit .env — SOCKET_TERM_DB=./data/socket-term.db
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

Smoke UI: open `http://127.0.0.1:7800/ui/` (from a machine that can reach the bind address; with default bind, only local).

### Reverse proxy

See [`deploy/nginx-63507.conf.example`](./deploy/nginx-63507.conf.example) and [`deploy/socket-term.service.example`](./deploy/socket-term.service.example).