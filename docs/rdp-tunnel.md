# Remote Desktop (On-Demand Direct RDP Gate)

`socket-term` lets you connect directly from **macOS** or **mobile (iOS / Android) Microsoft Windows App** (or Windows `mstsc` / Linux `xfreerdp`) to an internal Linux/Windows desktop through the Center server — with **no extra local proxy CLI required**.

## Architecture

```text
macOS / iOS / Android Windows App
        │  Native RDP TCP -> <center-ip>:<ephemeral-port>
        │  (TLS + NLA/CredSSP + EGFX + Clipboard + Dynamic Resize)
        ▼
Center (On-Demand TCP RDP Gate, e.g. 33890-33899)
        │  Checks TTL + optional source IP allowlist
        │  SSH direct-tcpip -> Target Host 127.0.0.1:3389
        ▼
Target Host (GNOME Remote Desktop / Windows RDP)
```

## Security Model

- **Closed by default**: Zero RDP ports are open on the Center until an authenticated user explicitly opens a gate from `/ui/` or `POST /api/v1/rdp`.
- **Source IP lock (default on)**: Restricts TCP connections to the caller's public IP (extracted from `X-Real-IP` / `X-Forwarded-For` behind loopback Nginx). Can be updated or relaxed when a phone switches between Wi-Fi and cellular.
- **Auto-expiry**: Every gate expires automatically after its TTL (default 2 hours, max 24 hours), or immediately when closed manually or when the host is deleted.
- **Loopback target pinning**: The SSH `direct-tcpip` target is pinned to `127.0.0.1:<target_port>` on the SSH host.
- **End-to-end RDP auth**: Target desktop enforces its own TLS + NLA (CredSSP) username/password authentication.

## Center Configuration

Add to `center/.env` (ports must be allowed in the cloud security group / firewall):

```bash
SOCKET_TERM_RDP_PORTS=33890-33899
SOCKET_TERM_RDP_BIND=0.0.0.0
# Optional: override advertised host/IP (defaults to request Host header)
# SOCKET_TERM_RDP_PUBLIC_HOST=203.0.113.10
```

## Usage (macOS / iPhone / Android)

1. Enable once in `/ui/` (`···` → **远程桌面 (RDP)** → **开启远程桌面入口**, permanent by default — persisted in SQLite and auto-restored on Center restart).
2. Save `<center-ip>:<port>` (e.g. `203.0.113.10:33890`) and your desktop credentials in **Microsoft Windows App** on macOS / iOS / Android.
3. From then on, simply open **Windows App** and tap/click the saved PC — no browser step needed. You can still toggle it off or switch to temporary/IP-locked mode in `/ui/` anytime.
