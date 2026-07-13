# Product consensus (locked 2026-07-13)

Source: grill session in `socket-term`. Status: **locked**.

## Problem

Mac client network cannot SSH to hosts on port 22. Operator currently uses Baota web terminal (WebSocket) and finds it painful (path length, stability, paste/IME, multi-tab, multi-host, basic theme).

## Solution

Self-hosted **Center** on the current Baota Debian machine + **macOS Desktop Client**. Client logs in with User password; Hosts and SSH Credentials live on the Center under that User; Terminal Sessions stream over WebSocket while the Center SSHes to the Host.

## Locked decisions

| Topic | Decision |
|-------|----------|
| Scope | Client + deployable Center (not Baota private terminal protocol) |
| Center host | This machine (Debian 12 + Baota) |
| Client OS (v1) | macOS |
| Client network | Can reach 63500–63520 (and Baota); cannot use SSH 22 |
| Suggested public port | 63507 → reverse proxy → localhost Center |
| TLS | Reverse proxy terminates TLS |
| Auth | Admin bootstrapped from config/env; Admin creates Users; no open registration |
| Host visibility | Private to owning User |
| Credentials | SSH password and/or private key (+ passphrase); encrypted at rest |
| Store | SQLite |
| MVP UX | Short path, reconnect, paste/IME/shortcuts, multi-tab, multi-host list, basic theme |
| Out of scope v1 | Real session resume after disconnect, multi-tenant SaaS, open registration, shared Host pools, SFTP/file manager, client SSH |

## Environment facts (Center machine)

- Debian 12, ~3.8GiB RAM, root disk ~77% full — keep the stack light
- Baota panel port `39372`, path `/btadmin`
- Free ports in range include `63505`, `63507`–`63513`, `63520`
- `sshd` listens on 22 locally; Center can SSH to Hosts when network allows
