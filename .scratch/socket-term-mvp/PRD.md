# PRD: Socket Term MVP

Status: ready-for-agent

## Problem Statement

As an operator on a restricted Mac network, I cannot open SSH to my machines on port 22. I can reach one VPS (this Baota host) on allowed ports and already use its web terminal, but that UI is slow to reach, unstable, weak at paste/IME/shortcuts, and poor for multi-tab and multi-host work.

## Solution

Ship a self-hosted Center on this VPS plus a macOS Desktop Client. I log into the Center with a password, keep Hosts (with SSH credentials) under my User on the server, and open Terminal Sessions from the desktop over WebSocket. The Center performs SSH to each Host. TLS sits on a reverse proxy in front of a localhost-only Center.

## User Stories

1. As an operator, I want to install a Center on my existing Baota VPS, so that I do not need a second cloud account.
2. As an operator, I want TLS via reverse proxy on an allowed port (e.g. 63507), so that login and terminal traffic are not plaintext on the public internet.
3. As an Admin, I want the first Admin created from environment/config at bootstrap, so that there is no open registration on a public port.
4. As an Admin, I want to create additional Users, so that a small team can share one Center without sharing one login.
5. As a User, I want to log in with username and password from the Desktop Client, so that I get a Session Token without opening Baota.
6. As a User, I want to add a Host with address, SSH port, username, and password and/or private key, so that the Center can reach that machine later.
7. As a User, I want Credentials encrypted at rest on the Center, so that a raw SQLite copy is not enough to recover SSH secrets without the master key.
8. As a User, I want to list and edit/delete only my own Hosts, so that teammates do not see each other's machines.
9. As a User, I want to open a Terminal Session to a Host from the client, so that I get an interactive shell without client-side SSH.
10. As a User, I want typed input and program output to stream with low friction, so that the session feels like a normal terminal.
11. As a User, I want resize events (rows/cols) applied to the remote PTY, so that full-screen tools lay out correctly.
12. As a User, I want multiple Terminal Sessions (tabs/windows) at once, so that I can work on more than one shell.
13. As a User, I want clear connecting/connected/reconnecting/disconnected states and automatic reconnect of the WebSocket when the network blips, so that flaky links are tolerable (a new SSH shell may be required if the old one died).
14. As a User, I want paste, CJK input, and common shortcuts to behave like a desktop terminal, so that I am not fighting the Baota web UI.
15. As a User, I want a basic dark theme and readable font defaults, so that the first version is usable all day.
16. As an operator, I want a documented reverse-proxy example for Baota/Nginx, so that I can expose only the allowed port.
17. As an operator, I want the Center process to bind localhost only, so that skipping the proxy does not accidentally publish a plaintext API.
18. As a User, I want the client to remember the Center base URL and my username (not password), so that daily open is one click after unlock.
19. As an Admin, I want failed logins to fail closed without user enumeration detail beyond generic errors, so that casual scanning is harder.
20. As a User, I want Host private keys with optional passphrases supported, so that key-only machines work.

## Implementation Decisions

### Architecture

- Two deployables: **Center** (Linux service) and **Desktop Client** (macOS).
- Center is the only component that speaks SSH to Hosts.
- Desktop Client speaks HTTPS + WebSocket to the Center (via reverse proxy).
- Center listens on `127.0.0.1` only; reverse proxy terminates TLS on a public allowed port (default suggestion `63507`).

### Stack (MVP)

- Center: Go, stdlib HTTP + WebSocket, SQLite, `golang.org/x/crypto/ssh`, bcrypt for User passwords, AES-GCM (or equivalent) for Credential blobs with `SOCKET_TERM_MASTER_KEY`.
- Desktop Client: Tauri 2 + web UI + xterm.js (or equivalent) for the terminal surface.
- Packaging Center: binary + env file + optional systemd unit + Nginx sample config.

### Auth

- Bootstrap: if no Users exist, create Admin from `SOCKET_TERM_ADMIN_USER` / `SOCKET_TERM_ADMIN_PASSWORD`.
- Login: `POST /api/v1/auth/login` → Session Token.
- Authenticated API: `Authorization: Bearer <token>`.
- Admin-only: create User.

### Host model

- Fields: name, hostname/IP, SSH port, SSH username, auth mode (password / private_key / both as applicable), encrypted secret payload, owner User id, timestamps.
- List/get/update/delete scoped to owner (Admin does not automatically see others' Hosts in v1 unless also owner).

### Terminal Session

- Client opens WebSocket with Session Token + Host id.
- Center decrypts Credential, dials SSH, requests PTY shell, bi-directionally copies bytes.
- Control messages for resize; binary or length-framed text for stream (document in API notes during implement).
- On WS drop: mark session ended; reconnect from client starts a **new** SSH session (no resume).

### Data

- SQLite file path configurable (`SOCKET_TERM_DB`).
- Master key required for Credential encryption.

## Testing Decisions

### What makes a good test

- Assert observable behavior at public seams (HTTP API, auth rules, encryption round-trip, SSH session integration where feasible).
- Do not assert internal function names, SQL shape, or private helpers.
- Prefer vertical slices: one failing behavior → minimal code → green.

### Seams (confirm for agents)

1. **HTTP API seam** — auth, users (admin), hosts CRUD, health.
2. **Credential vault seam** — encrypt/decrypt round-trip and “wrong master key fails”.
3. **Terminal gateway seam** — given a test SSH (e.g. localhost or testcontainer), a WS client can run a command and see output (integration; may be optional on CI without sshd).

Ideal: few seams; avoid testing framework wiring.

### Modules under test

- Center auth + session issuance
- Host ownership isolation
- Credential encryption
- (Integration) Terminal Session against local sshd when available

## Out of Scope

- Client-side SSH
- True session resume / reattach to same PTY after disconnect
- Multi-tenant SaaS, billing, open registration
- Cross-user shared Host pools
- SFTP, file manager, Baota plugin UI
- Windows/Linux Desktop Client (macOS first)
- Replacing Baota for non-terminal admin tasks

## Further Notes

- Center machine is resource-constrained; avoid heavyweight dependency stacks.
- Public IP displays may differ from Baota UI; operators configure the URL they actually open.
- Domain vocabulary lives in `/CONTEXT.md`; product lock notes in `/docs/CONSENSUS.md`.
