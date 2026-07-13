# Security Policy

## Supported versions

Security fixes are applied on a best-effort basis to the default branch (`main`).

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security problems.

Prefer one of:

- GitHub **Private vulnerability reporting** on this repository (if enabled)
- Contact the maintainer via the email listed on their GitHub profile

Include:

- Affected version / commit
- Reproduction steps
- Impact (e.g. credential exposure, auth bypass, RCE)

We will try to acknowledge reports and coordinate a fix before public disclosure.

## Hardening checklist (operators)

- Never commit `.env`, SQLite databases, private keys, or TLS private keys
- Keep `SOCKET_TERM_LISTEN` on localhost and terminate TLS at a reverse proxy
- Use a long random `SOCKET_TERM_MASTER_KEY`; rotating it invalidates stored host secrets
- Prefer SSH keys over passwords for Hosts where possible
- Restrict the public proxy port with firewall / allowlists
- Replace self-signed certificates in production
- Treat the Center host as high-value: it can open SSH to your fleet
