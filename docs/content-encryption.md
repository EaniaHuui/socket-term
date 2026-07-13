# Application-layer terminal content encryption

## Product rules

1. **Fresh deploy / first login: no PSK required.** Content encryption is **off** by default.
2. **Admin** enables encryption in the web UI (**安全** button after login).
3. Generating a PSK **shows the secret once**. Admin copies it and shares **out of band** (password manager, chat offline, etc.).
4. After encryption is on, login page shows a **PSK field** (from `GET /api/v1/health`). Users who need a terminal must enter that PSK.
5. The Center process still decrypts frames before SSH (not Host-level E2E).

## Why not only env vars?

Operators deploying from the public repo should not need to invent secrets with the developer.  
Env `SOCKET_TERM_CONTENT_PSK` is an **optional** seed if the database has no PSK yet; normal path is **admin UI**.

## Threat model

| Attacker | TLS only | TLS + content PSK |
|----------|----------|-------------------|
| Passive tap / ISP | No terminal plaintext | No |
| Corporate HTTPS inspection proxy | Can read WSS JSON | Cannot without PSK |
| Compromised Center | Can read terminal | Can read terminal |
| Compromised client | Can read terminal | Can read terminal |

## Wire format

When `content_encryption=psk`, every terminal WebSocket text frame is:

```json
{"e":1,"n":"<base64 nonce>","c":"<base64 ciphertext>"}
```

- AES-256-GCM  
- Key = `SHA-256("socket-term-content-v1" || 0x00 || PSK)`  
- Plaintext is the original JSON (`input` / `resize` / `output` / …)

## API

| Method | Path | Who |
|--------|------|-----|
| `GET` | `/api/v1/health` | public — `content_encryption`: `off` \| `psk` |
| `GET` | `/api/v1/security/content-encryption` | logged-in — status only, **never** returns PSK |
| `POST` | `/api/v1/security/content-encryption/generate` | **admin** — enable/rotate, returns `{psk}` **once** |
| `POST` | `/api/v1/security/content-encryption/disable` | **admin** |

PSK is stored sealed with `SOCKET_TERM_MASTER_KEY` in SQLite `settings`.

## Operator checklist

1. Install Center, set admin password + master key, start service.  
2. Open `/ui/`, login with admin — **no PSK field**.  
3. Click **安全** → **生成并开启** → copy PSK → store safely.  
4. Tell colleagues: when the login form asks for PSK, paste that value.  
5. To stop: **安全** → **关闭加密**.
