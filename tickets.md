# Tickets: Socket Term MVP

Tracer-bullet slices for the locked consensus and `.scratch/socket-term-mvp/PRD.md`.

Work the **frontier**: any ticket whose blockers are all done.

## 01 — Center login and Admin bootstrap

**Status:** done

**What to build:** An operator can start the Center against SQLite, get an Admin from env when the DB is empty, log in with username/password over HTTP, and call an authenticated “who am I” endpoint with a Session Token. Center binds localhost by default.

**Blocked by:** None — can start immediately.

- [x] Empty DB + admin env creates exactly one Admin on startup
- [x] Login with correct password returns a Session Token
- [x] Login with wrong password fails without creating a session
- [x] Authenticated `/me` (or equivalent) works with the token and rejects missing/invalid tokens
- [x] Automated tests cover the above at the HTTP API seam

## 02 — Host inventory with encrypted Credentials

**Status:** done

**What to build:** A logged-in User can create/list/update/delete Hosts under their account; SSH password and/or private key material is stored encrypted with the master key and never returned in plaintext on list endpoints (update/replace secrets only when provided).

**Blocked by:** 01 — Center login and Admin bootstrap

- [x] User A cannot read User B’s Hosts
- [x] Create Host with password and/or private key succeeds
- [x] Secrets are not plaintext in SQLite (spot-check / vault unit tests)
- [x] List Hosts returns connection metadata without raw secrets

## 03 — Terminal Session over WebSocket

**Status:** done (manual SSH path still operator-dependent)

**What to build:** With a valid Session Token and Host id, the client opens a WebSocket Terminal Session; the Center SSHes to the Host and streams interactive I/O; resize is supported; disconnect ends the session (reconnect = new SSH).

**Blocked by:** 02 — Host inventory with encrypted Credentials

- [x] Authorized User can open a session to their Host (handler + ownership check)
- [x] Other Users cannot open a session to a Host they do not own
- [ ] Typing and output round-trip (integration against reachable SSH — requires Host credentials on this machine)
- [x] Resize wire path implemented (`resize` → SSH WindowChange)

## 04 — Admin creates Users + deploy samples

**Status:** done

**What to build:** Admin can create Users via API; repo includes env example, reverse-proxy sample for port 63507 → localhost Center, and short run instructions for this Baota host.

**Blocked by:** 01 — Center login and Admin bootstrap

- [x] Non-admin cannot create Users
- [x] Admin can create a User who can log in
- [x] Sample Nginx/Baota reverse-proxy config and env template exist in-repo

## 05 — macOS Desktop Client: login and Host list

**Status:** pending (interim browser UI at `/ui/`)

**What to build:** A macOS client can configure Center base URL, log in, show Host list, and add/edit/delete Hosts against the live API (behind whatever URL the operator uses).

**Blocked by:** 02 — Host inventory with encrypted Credentials

- [ ] Login success and failure are visible in UI
- [ ] Host list refreshes after create/delete
- [ ] Center URL and username can be remembered locally (not password)

## 06 — macOS Desktop Client: terminal UX

**Status:** pending

**What to build:** From a Host, open multi-tab Terminal Sessions with paste/IME-friendly xterm, connection state, and reconnect that re-establishes a session after drop; basic dark theme.

**Blocked by:** 03 — Terminal Session over WebSocket, 05 — macOS Desktop Client: login and Host list

- [ ] Open at least two tabs to the same or different Hosts
- [ ] Paste and basic keyboard input work
- [ ] Disconnect/reconnect shows state and restores a usable shell path
