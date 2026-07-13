# Socket Term

A self-hosted terminal gateway: a macOS desktop client reaches servers through a center service over WebSocket, because the client network cannot use SSH port 22.

## Language

**Center**:
The self-hosted control plane that authenticates Users, stores Hosts, and opens Terminal Sessions.
_Avoid_: server (ambiguous), panel, backend, gateway (use only when stressing SSH jump)

**Desktop Client**:
The macOS application users run to log in, manage Hosts, and interact with Terminal Sessions.
_Avoid_: app (alone), electron app, frontend

**User**:
A person who can log into the Center with a password. Hosts belong to a User.
_Avoid_: account (alone), operator

**Admin**:
A User who can create other Users. The first Admin is created at Center bootstrap.
_Avoid_: root, superuser

**Host**:
A remote machine entry under a User: address, SSH port, login identity, and encrypted credentials.
_Avoid_: server, machine, node, target (except in SSH wiring prose)

**Credential**:
SSH password and/or private key (optional passphrase) stored encrypted on the Center for a Host.
_Avoid_: secret, key material (except crypto docs)

**Terminal Session**:
A live interactive shell path: Desktop Client ↔ WebSocket ↔ Center ↔ SSH ↔ Host shell.
_Avoid_: connection (alone), PTY (implementation detail), channel

**Session Token**:
Short-lived proof that a Desktop Client is logged in after password authentication.
_Avoid_: API key, terminal token

**Reverse Proxy**:
The TLS-terminating front (e.g. Nginx or Caddy) that exposes the Center on an allowed client port.
_Avoid_: CDN, load balancer
