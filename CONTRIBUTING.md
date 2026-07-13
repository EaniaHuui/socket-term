# Contributing

Thanks for helping improve socket-term.

## Development

```bash
cd center
cp .env.example .env   # use throwaway secrets for local dev
mkdir -p data
set -a && source .env && set +a
go test ./...
go run ./cmd/socket-term
```

Web UI (static): `web/` is served by the Center at `/ui/` when the `web` directory is discoverable relative to the process working directory (typically repo root layout `web/` next to `center/`).

## Pull requests

- Keep changes focused; prefer small PRs
- Run `go test ./...` under `center/`
- Do not commit secrets, real host inventories, or production configs
- Match existing Go style and domain terms in `CONTEXT.md`

## Reporting bugs

Use GitHub Issues with:

- Expected vs actual behavior
- Steps to reproduce
- OS / browser / Center version (commit SHA)
- Redacted logs (no passwords, tokens, or private keys)
