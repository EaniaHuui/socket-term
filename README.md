# socket-term

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Self-hosted **terminal gateway** for networks that cannot use outbound SSH (port 22).

You run a small **Center** on a machine that *can* reach your servers over SSH. Operators open a browser (or future desktop client), log in, and get interactive shells over **WebSocket**. SSH credentials never leave the Center in plaintext API responses.

```text
Browser / desktop UI
        │  HTTPS + WSS
        ▼
   Reverse proxy (TLS)
        │  http://127.0.0.1:7800
        ▼
      Center  ──SSH──►  Hosts
```

## Features (MVP)

- Admin bootstrap from environment variables; Admin can create users
- Per-user host inventory (password and/or private key, encrypted at rest)
- WebSocket terminal sessions (xterm.js UI at `/ui/`)
- On-demand direct RDP gate for macOS & mobile Microsoft Windows App (`POST /api/v1/rdp`, auto-expiring + IP-locked TCP→SSH tunnel to target `127.0.0.1:3389`; see [`docs/rdp-tunnel.md`](./docs/rdp-tunnel.md))
- Multi-tab sessions, collapsible host sidebar
- Sample Nginx reverse proxy + systemd unit

## Quick start

### Requirements

- Go 1.22+ (module targets Go 1.23)
- Linux recommended for the Center
- Optional: Nginx (or another reverse proxy) + TLS certificates

### Run the Center

```bash
git clone https://github.com/EaniaHuui/socket-term.git
cd socket-term/center

cp .env.example .env
# REQUIRED: set strong SOCKET_TERM_ADMIN_PASSWORD and SOCKET_TERM_MASTER_KEY
mkdir -p data

set -a && source .env && set +a
go test ./...
go run ./cmd/socket-term
```

By default the Center listens on `127.0.0.1:7800` only.

- Health: `http://127.0.0.1:7800/api/v1/health`
- UI: serve `web/` by running from a layout where `../web` or `web` is visible (see note below), then open `http://127.0.0.1:7800/ui/`

> **UI static files:** the process looks for a `web/` directory relative to the working directory (`web`, `../web`, …). Running from `center/` with the repo layout intact serves `../web`.

### Reverse proxy (recommended)

See [`deploy/README.md`](./deploy/README.md) and the Nginx/systemd examples under [`deploy/`](./deploy/).

## Configuration

| Variable | Purpose |
|----------|---------|
| `SOCKET_TERM_ADMIN_USER` | Bootstrap admin username (first empty DB only) |
| `SOCKET_TERM_ADMIN_PASSWORD` | Bootstrap admin password |
| `SOCKET_TERM_MASTER_KEY` | Encryption key for stored host secrets (**required**) |
| `SOCKET_TERM_LISTEN` | Bind address (default `127.0.0.1:7800`) |
| `SOCKET_TERM_DB` | SQLite path |
| `SOCKET_TERM_RDP_PORTS` | Optional TCP port or range for on-demand RDP gates (e.g. `33890-33899`) |
| `SOCKET_TERM_RDP_BIND` | Bind address for RDP gates (default `0.0.0.0`) |
| `SOCKET_TERM_RDP_PUBLIC_HOST` | Optional advertised host/IP for RDP clients |

**Never commit `.env`, database files, or TLS private keys.**

## HTTP API (summary)

| Method | Path | Notes |
|--------|------|--------|
| `GET` | `/api/v1/health` | Liveness |
| `POST` | `/api/v1/auth/login` | `{"username","password"}` → session token |
| `GET` | `/api/v1/me` | Current user |
| `POST` | `/api/v1/users` | **Admin only** — create user |
| `GET`/`POST` | `/api/v1/hosts` | List / create (secrets not returned) |
| `GET`/`PUT`/`DELETE` | `/api/v1/hosts/{id}` | Owner-scoped |
| WebSocket | `/api/v1/terminal?token=&host_id=` | JSON frames: `input` / `resize` / `output` |
| `GET`/`POST`/`DELETE` | `/api/v1/rdp`, `/api/v1/rdp/{id}` | On-demand IP-locked TCP→SSH RDP gate for macOS & mobile Windows App |

## Admin vs regular user

| | Admin | User |
|--|-------|------|
| Own hosts + terminals | yes | yes |
| Create users | yes | no |
| See other users' hosts | no | no |

## Security notes

- The Center is high-value: it holds encrypted SSH material and can dial your fleet
- Prefer localhost bind + reverse proxy TLS
- Use a long random master key; rotating it orphans existing encrypted secrets
- **Optional terminal content encryption:** off by default (first login needs only username/password). Admins enable it in the web UI (**安全**) to generate a PSK; see [`docs/content-encryption.md`](./docs/content-encryption.md)
- See [`SECURITY.md`](./SECURITY.md) for reporting vulnerabilities

## Project layout

```text
center/     Go Center service
web/        Browser UI (xterm.js)
deploy/     Nginx + systemd samples
docs/       Product notes and ADRs
CONTEXT.md  Domain vocabulary
```

## Roadmap

- [x] Center auth, hosts, terminal gateway
- [x] Browser UI
- [ ] Native macOS / desktop client — **implementation brief:** [`docs/macos-client-implementation.md`](./docs/macos-client-implementation.md)
- [ ] Host key verification UX (currently skips host key check for MVP)
- [ ] Optional real session resume if upstream supports it

## Contributing

See [`CONTRIBUTING.md`](./CONTRIBUTING.md).

## License

[MIT](./LICENSE)
