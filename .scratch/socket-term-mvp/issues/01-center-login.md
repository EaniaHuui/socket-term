# 01 — Center login and Admin bootstrap

Status: resolved

## What to build

An operator can start the Center against SQLite, get an Admin from env when the DB is empty, log in with username/password over HTTP, and call an authenticated “who am I” endpoint with a Session Token. Center binds localhost by default.

## Acceptance criteria

- [ ] Empty DB + admin env creates exactly one Admin on startup
- [ ] Login with correct password returns a Session Token
- [ ] Login with wrong password fails without creating a session
- [ ] Authenticated `/me` works with the token and rejects missing/invalid tokens
- [ ] Automated tests cover the above at the HTTP API seam

## Blocked by

None — can start immediately.
