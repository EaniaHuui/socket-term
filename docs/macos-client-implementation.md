# macOS Desktop Client — Implementation Brief

> **Audience:** a fresh agent / new chat with no prior context.  
> **Goal:** ship the native macOS client (tickets 05–06), talking to the existing public Center API.  
> **Repo:** https://github.com/EaniaHuui/socket-term  
> **Do not re-open architecture debates** unless something is blocked; product consensus is locked below.

---

## 0. How to start this work (for the human)

In a new conversation, point at this file and say something like:

```text
Implement the macOS client per docs/macos-client-implementation.md.
Work in repo /home/zhuhui/project/socket-term (or clone EaniaHuui/socket-term).
Follow the phases in order; commit after each phase; do not commit secrets.
```

---

## 1. Product context (why this exists)

### Problem

Some client networks **cannot open outbound SSH (port 22)**. Operators use a panel web terminal (WebSocket) which is awkward for daily work.

### Solution already shipped

A self-hosted **Center** (`center/`):

- Listens on `127.0.0.1` (TLS at reverse proxy)
- User login → session token
- Host inventory with encrypted SSH credentials (password and/or private key)
- WebSocket terminal: Center SSHes to Hosts and streams I/O
- Browser UI at `/ui/` (reference implementation of UX)

### What you build now

A **macOS desktop app** that replaces the browser UI for daily use:

- Login (no “Center URL” field if opened against a fixed base—but desktop **must** let the user configure Center base URL once)
- Host list (add / delete; show metadata without secrets)
- Multi-tab terminals (xterm-class rendering)
- **No automatic reconnect** after disconnect (product decision after MVP)
- Collapsible host sidebar preferred (match web polish)

### Explicit non-goals (v1 macOS)

- Client-side SSH (never)
- SFTP / file manager
- Session resume / reattach to the same remote PTY after disconnect
- Admin user-management UI (admin can still use API / later)
- Windows / Linux desktop (macOS first)
- Replacing Center backend

---

## 2. Domain vocabulary (use these words)

From `CONTEXT.md`:

| Term | Meaning |
|------|---------|
| **Center** | Self-hosted control plane (API + WS gateway) |
| **Desktop Client** | This macOS app |
| **User** | Logged-in person; owns Hosts |
| **Admin** | User who can create other Users (API only for now) |
| **Host** | Remote machine entry under a User |
| **Credential** | SSH password / private key stored encrypted **on Center** |
| **Terminal Session** | Client ↔ WebSocket ↔ Center ↔ SSH ↔ Host shell |
| **Session Token** | Bearer token after password login |

Do not invent alternate names in UI copy or code if avoidable.

---

## 3. Architecture (fixed)

```text
┌─────────────────────────────┐
│  macOS Desktop Client       │
│  - login / host CRUD UI     │
│  - multi-tab xterm          │
│  - stores: base URL, user,  │
│    token (Keychain preferred)│
└─────────────┬───────────────┘
              │ HTTPS REST
              │ WSS  /api/v1/terminal?token=&host_id=
              ▼
┌─────────────────────────────┐
│  Reverse proxy (TLS)        │
│  e.g. :63507                │
└─────────────┬───────────────┘
              │ http://127.0.0.1:7800
              ▼
┌─────────────────────────────┐
│  Center (Go)                │
│  SSH out to Hosts           │
└─────────────────────────────┘
```

**Security notes for client implementers:**

- Center may use **self-signed TLS**. Desktop must support either:
  - system trust (user installed cert), or
  - explicit “Allow insecure TLS / pin fingerprint” toggle for lab use
- Never log Session Tokens, passwords, or private keys
- Prefer **Keychain** for token (and optional saved password if you implement “remember password”—default **do not** save password; web only saves username)

---

## 4. Recommended tech stack

Pick one and stick to it. Recommendation:

| Layer | Choice | Why |
|-------|--------|-----|
| Shell | **Tauri 2** | Smaller than Electron; web skills reuse `web/` patterns; good macOS packaging |
| UI | HTML/CSS/JS or lightweight React/Svelte | Can port `web/index.html` logic |
| Terminal | **xterm.js** (+ Fit addon) | Same as browser UI |
| Native | Tauri plugins: HTTP optional, use `fetch`; Keychain via plugin or `security` CLI |

**Acceptable alternative:** Electron + same web stack (heavier, faster to prototype if Tauri tooling fails).

**Not recommended for v1:** full native SwiftUI terminal emulator (PTY rendering is a large project; we still need WS to Center, not local PTY).

### Repo layout to create

```text
client/                 # or desktop/
  package.json          # if frontend build
  src/                  # UI
  src-tauri/            # Tauri (if Tauri)
    tauri.conf.json
    Cargo.toml
  README.md             # how to run on macOS
```

Keep Center and `web/` working. Do not break `/ui/`.

---

## 5. Center API contract (source of truth: `center/internal/server`)

Base URL example: `https://<host>:63507`  
All JSON. Errors: `{"error":"<message>"}`.

Auth header: `Authorization: Bearer <token>`

### 5.1 Health

`GET /api/v1/health`  
→ `{"status":"ok"}`

### 5.2 Login

`POST /api/v1/auth/login`  
Body:

```json
{"username":"zhuhui","password":"..."}
```

→ `200`:

```json
{
  "token": "<hex session token>",
  "user": {"id": 2, "username": "zhuhui", "is_admin": true}
}
```

→ `401`: `{"error":"invalid credentials"}`

### 5.3 Me

`GET /api/v1/me`  
→ `{"user":{"id":2,"username":"zhuhui","is_admin":true}}`

### 5.4 Create user (Admin only — optional in UI v1)

`POST /api/v1/users`  
```json
{"username":"alice","password":"...","is_admin":false}
```
→ `201` with user DTO  
→ `403` if not admin

### 5.5 Hosts

**List** `GET /api/v1/hosts`  
→ `{"hosts":[HostDTO,...]}`

**Create** `POST /api/v1/hosts`  
```json
{
  "name": "prod-1",
  "address": "10.0.0.5",
  "port": 22,
  "ssh_username": "root",
  "password": "optional",
  "private_key": "optional PEM",
  "key_passphrase": "optional"
}
```
Require **at least one of** `password` or `private_key`.  
→ `201` `{"host": HostDTO}` — **never returns secrets**

**Get** `GET /api/v1/hosts/{id}`  
**Update** `PUT /api/v1/hosts/{id}` — secrets only updated if provided  
**Delete** `DELETE /api/v1/hosts/{id}` → `204`

**HostDTO:**

```json
{
  "id": 1,
  "name": "prod-1",
  "address": "10.0.0.5",
  "port": 22,
  "ssh_username": "root",
  "has_password": true,
  "has_private_key": false,
  "created_at": "2026-07-13T08:34:21Z",
  "updated_at": "2026-07-13T08:34:21Z"
}
```

Hosts are **owner-scoped**. Admin does not see others’ hosts.

### 5.6 Terminal WebSocket

**URL:**

```text
wss://<center-host>:<port>/api/v1/terminal?token=<url-encoded-token>&host_id=<id>
```

(`ws://` only for local plaintext lab.)

**Client → server (JSON text frames):**

```json
{"type":"input","data":"<raw terminal bytes as string>"}
{"type":"resize","rows":40,"cols":120}
```

**Server → client:**

```json
{"type":"output","data":"..."}
{"type":"error","message":"..."}
{"type":"exit"}
```

### Content encryption (optional, PSK)

`GET /api/v1/health` and login include `"content_encryption":"off"|"psk"`.

When `"psk"`, **every** terminal WS text frame is an envelope (not the plain objects above):

```json
{"e":1,"n":"<base64 12-byte nonce>","c":"<base64 AES-GCM ciphertext>"}
```

- Key: `SHA-256("socket-term-content-v1" || 0x00 || PSK)` (UTF-8)
- AES-256-GCM; decrypt `c` with nonce `n` → UTF-8 JSON of the plain message types above
- PSK is **out-of-band** (`SOCKET_TERM_CONTENT_PSK` on Center; user enters in client). Never ship real PSKs in git.
- Full detail: `docs/content-encryption.md`

**Client rules:**
1. On open, send `resize` with current xterm rows/cols.
2. On xterm `onData`, send `input`.
3. On xterm resize, send `resize`.
4. On `output`, write to xterm (`term.write`).
5. On `error` / `exit` / socket close: show disconnected; **do not auto-reconnect** (product decision).
6. User opens a **new** session by clicking the host again (new tab or replace—prefer multi-tab like web).

**Backend caveats (do not “fix” in client):**

- MVP SSH host key verification is insecure (`InsecureIgnoreHostKey`) on Center
- Disconnect ends SSH session; no resume

---

## 6. UX requirements (parity with `web/index.html`)

Treat `web/index.html` as the **behavioral reference** (not pixel-perfect mandatory).

### 6.1 Login screen

- Fields: username, password
- Field: **Center base URL** (required on desktop; remember last value)
  - Example: `https://203.0.113.10:63507`
  - No trailing slash; normalize on save
- Optional: “Allow insecure TLS” for self-signed labs
- Remember **username + base URL**, not password (unless you implement Keychain password storage as explicit opt-in later)
- On success: store token securely, enter main shell

### 6.2 Main shell

- **Top bar:** brand, connection/session status, user chip, refresh hosts, logout, toggle sidebar
- **Left sidebar:** host list, add host, collapse/expand (persist preference)
- **Host card:** name, `user@address:port`, tags for password/key, session count if any
- **Actions:** open terminal, delete host (confirm)
- **Workspace:** tab strip + terminal area
- **Empty state:** no tabs yet → prompt to open a host

### 6.3 Terminal

- Dark theme, monospace
- **letterSpacing: 0** (CJK breaks if non-zero)
- Prefer **true monospace first** in font stack (Menlo / SF Mono / Cascadia Mono…); do **not** put PingFang/YaHei first (inflates cell width)
- Multi-tab; close tab ends that WS only
- Paste / IME should work via xterm defaults
- Status pill when connecting / failed / disconnected

### 6.4 Terminal typography pitfalls (already learned)

| Mistake | Symptom |
|---------|---------|
| `letterSpacing > 0` | Chinese looks sparse |
| Proportional CJK fonts first in `fontFamily` | Entire grid too wide |
| CDN-blocked xterm | Terminal never mounts |

**Ship xterm assets vendored or bundled by the build** (web already vendors under `web/vendor/`).

---

## 7. Local storage / secrets on macOS

| Data | Storage |
|------|---------|
| Center base URL | UserDefaults / localStorage / config file |
| Username | same |
| Sidebar collapsed | same |
| Session token | **Keychain** preferred; fallback encrypted file only if Keychain hard |
| Password | Do not store in v1 |
| Insecure TLS flag | UserDefaults |

On logout: delete token from Keychain; clear in-memory sessions.

---

## 8. Implementation phases (tracer bullets)

Execute in order. Each phase should be demoable and committed separately.

### Phase A — Project scaffold

**Deliverable:** macOS app launches empty window; can call `GET /health` against a configured base URL (hardcoded ok for smoke).

- [ ] Create `client/` (Tauri 2 + frontend)
- [ ] Dev script documented in `client/README.md`
- [ ] App name: `socket-term` (or `Socket Term`)
- [ ] Bundle id e.g. `com.eaniahuui.socket-term` (adjust to maintainer preference)
- [ ] `.gitignore` covers `target/`, `node_modules/`, dist

**Verify:** `cargo tauri dev` (or equivalent) runs on macOS.

### Phase B — Auth + host list (ticket 05)

**Deliverable:** login, list hosts, add host, delete host, logout.

- [ ] Login form with base URL + username + password
- [ ] Persist base URL + username
- [ ] Store token (Keychain if possible)
- [ ] Host list refresh
- [ ] Add host modal: name, address, port, ssh user, password and/or private key + passphrase
- [ ] Delete with confirm
- [ ] Error toasts / inline errors
- [ ] Self-signed TLS story documented and implemented for lab use

**Verify against live Center:**

```bash
# Center must be running; use your real base URL
curl -fsSk https://<center>/api/v1/health
```

Manual: login → see hosts → add host → delete host → logout → login again.

### Phase C — Terminal sessions (ticket 06)

**Deliverable:** multi-tab interactive terminal.

- [ ] Open host → new tab → WebSocket terminal
- [ ] input / output / resize
- [ ] multi-tab independent sessions
- [ ] disconnect shows status; **no auto-reconnect**
- [ ] close tab cleans WS
- [ ] CJK-safe font/spacing settings

**Verify:** open shell, run `echo ok`, resize window, open two tabs, kill one tab, disconnect behavior correct.

### Phase D — Polish + packaging

- [ ] UI roughly matches redesigned web chrome (top bar + sidebar cards)
- [ ] Collapsible sidebar + remembered state
- [ ] `tauri build` produces `.app` / `.dmg` (or document notarization as follow-up)
- [ ] Update root `README.md` with Desktop Client section
- [ ] Update `tickets.md` status for 05/06

**Verify:** cold start → login → daily path under 3 clicks to a shell (excluding typing password).

---

## 9. Acceptance criteria (done when)

1. On a Mac that cannot SSH to a Host:22, user can still use the app to get a shell via Center WSS.
2. Host secrets never appear in list/get responses or client logs.
3. Multi-tab works; disconnect does not spam reconnect.
4. README explains configure base URL + self-signed TLS.
5. No secrets committed; `go test ./...` in `center/` still green.
6. Browser `/ui/` still works (no regressions required beyond shared API).

---

## 10. Test plan

### Automated (minimal for v1)

- Unit-test pure helpers: URL normalize, WS URL builder, message encode/decode
- Optional: mock HTTP for login/hosts parsing

### Manual checklist

| # | Step | Pass |
|---|------|------|
| 1 | Wrong password shows error | |
| 2 | Correct login shows hosts | |
| 3 | Create host with password | |
| 4 | Create host with key | |
| 5 | Open terminal, see prompt | |
| 6 | Chinese output readable, not sparse/wide | |
| 7 | Second tab independent | |
| 8 | Close tab / disconnect no reconnect loop | |
| 9 | Logout clears session; cannot call API | |
| 10 | Self-signed Center works with opt-in insecure | |

### Integration with this project’s lab Center (if available)

- Public pattern historically: HTTPS on port **63507**, Center on `127.0.0.1:7800`
- Credentials live only in operator’s local `center/.env` — **never put them in this doc or the client repo**
- Smoke: login as a real user, open host `127.0.0.1` if Center can SSH to itself

---

## 11. Known Center limitations (do not treat as client bugs)

1. SSH `HostKeyCallback` is insecure ignore (server-side MVP)
2. No session resume
3. No admin UI for user CRUD (API only)
4. Admin cannot list other users’ hosts
5. Web UI path resolution depends on CWD (`web` / `../web`)

If client needs a new API (e.g. token refresh, host fingerprint pin), **propose a small Center PR** with ADR—don’t invent a private protocol.

---

## 12. Open-source / hygiene rules

- Public repo: https://github.com/EaniaHuui/socket-term (MIT)
- Do not commit: `.env`, `*.db`, private keys, real IPs with credentials, Keychain dumps
- Module path for Center: `github.com/EaniaHuui/socket-term/center`
- Prefer English for new code comments; UI may be Chinese (existing UI is Chinese)
- After finishing phases, open a PR or push feature branch; do not rewrite git history

---

## 13. Reference files to read first

| File | Why |
|------|-----|
| `CONTEXT.md` | Domain terms |
| `docs/CONSENSUS.md` | Product lock |
| `docs/adr/0001-center-ssh-gateway.md` | Why no client SSH |
| `docs/adr/0002-tls-at-reverse-proxy.md` | TLS boundary |
| `docs/adr/0003-sqlite-and-encrypted-credentials.md` | Secrets at rest |
| `center/internal/server/server.go` | REST handlers |
| `center/internal/server/terminal_ws.go` | WS protocol |
| `web/index.html` | UX + protocol client reference |
| `tickets.md` | Tickets 05–06 wording |
| `SECURITY.md` | Reporting / operator notes |

---

## 14. Suggested first commit message series

```text
chore(client): scaffold Tauri macOS app
feat(client): login, host list, and host CRUD
feat(client): multi-tab WebSocket terminal
docs: document desktop client build and TLS options
```

---

## 15. Definition of “stop and ask the human”

Pause and ask only if:

- Center API is insufficient for a required UX (need new endpoint)
- Notarization / signing certificates are required for distribution now
- Product changes: auto-reconnect, password save default, multi-user host sharing
- Cannot run macOS build environment (no Mac / no Xcode)

Otherwise proceed phase A→D autonomously with commits and verification notes in the PR/summary.

---

## 16. Quick protocol cheat sheet

```text
REST base:  https://HOST:PORT
Login:      POST /api/v1/auth/login
Hosts:      GET|POST /api/v1/hosts
Host one:   GET|PUT|DELETE /api/v1/hosts/{id}
Terminal:   WSS  /api/v1/terminal?token=TOKEN&host_id=ID

WS send:    {"type":"input","data":"..."} | {"type":"resize","rows":N,"cols":M}
WS recv:    {"type":"output","data":"..."} | {"type":"error","message":"..."} | {"type":"exit"}
```

End of brief.
