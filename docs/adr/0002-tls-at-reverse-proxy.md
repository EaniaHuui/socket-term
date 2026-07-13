# TLS terminates at the reverse proxy

The Center binds to localhost only. TLS is terminated by a reverse proxy (Baota Nginx or equivalent) on a client-reachable port such as 63507. Rejected: app-managed TLS as the only option for MVP (extra cert UX), and plaintext on a public port (unsafe for passwords and terminal data).
