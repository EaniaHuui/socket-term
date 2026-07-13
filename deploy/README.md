# Deploy notes (this host)

## Live layout

| Layer | Binding |
|-------|---------|
| Center process | `127.0.0.1:7800` (`systemd`: `socket-term.service`) |
| Nginx reverse proxy | `0.0.0.0:63507` TLS → `http://127.0.0.1:7800` |
| TLS cert | `/etc/nginx/ssl/socket-term.crt` + `.key` (self-signed) |
| Nginx site | `/etc/nginx/sites-available/socket-term.conf` |
| Center env | `/home/zhuhui/project/socket-term/center/.env` (mode 600) |
| SQLite | `/home/zhuhui/project/socket-term/center/data/socket-term.db` |

## Operator URLs

- Health: `https://<public-ip>:63507/api/v1/health` (accept self-signed cert)
- Smoke UI: `https://<public-ip>:63507/ui/`
- Login: `POST https://<public-ip>:63507/api/v1/auth/login`

Admin credentials: read `SOCKET_TERM_ADMIN_*` from `center/.env` (not committed).

## Common commands

```bash
# Center
sudo systemctl status socket-term
sudo systemctl restart socket-term
journalctl -u socket-term -f

# After rebuild binary
cd /home/zhuhui/project/socket-term/center && go build -o bin/socket-term ./cmd/socket-term
sudo systemctl restart socket-term

# Nginx
sudo nginx -t && sudo systemctl reload nginx
```

## Client note

Browsers and the future macOS client must **trust or skip-verify** the self-signed certificate until you replace it with a real one (or pin the cert).
