# Product consensus

Status: **locked** for the MVP described here. Implementation may lag individual UI polish items.

## Problem

Some client networks cannot open outbound SSH (port 22). Operators often fall back to a panel web terminal (WebSocket) that is awkward for daily use (slow path, weak multi-tab, paste/IME, multi-host).

## Solution

Self-hosted **Center** + browser (and later desktop) client:

- Client authenticates with username/password over HTTPS
- Hosts and SSH credentials are stored on the Center (encrypted at rest), scoped to each User
- Terminal sessions stream over WebSocket; the Center opens SSH to each Host

## Locked decisions

| Topic | Decision |
|-------|----------|
| Scope | Client + deployable Center (not reverse-engineering a proprietary panel terminal protocol) |
| Client network | May only reach HTTPS/WSS on allowed ports; not SSH 22 |
| Suggested public port | e.g. `63507` reverse proxy → localhost Center |
| TLS | Terminate at reverse proxy; Center binds localhost |
| Auth | First Admin from env/config; Admin creates Users; no open registration |
| Host visibility | Private to owning User |
| Credentials | SSH password and/or private key (+ passphrase); encrypted at rest |
| Store | SQLite |
| MVP UX | Short path, multi-tab, paste/IME-friendly terminal, multi-host list, basic theme |
| Disconnect | No automatic session resume / silent reconnect in current UI |
| Out of scope (v1) | True PTY reattach, multi-tenant SaaS, open registration, shared Host pools, SFTP, client-side SSH |

## Domain language

See [`../CONTEXT.md`](../CONTEXT.md).
