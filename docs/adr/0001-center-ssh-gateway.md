# Center acts as SSH gateway; client never speaks SSH

The operator's desktop network blocks outbound SSH (port 22) but can reach this host on allowed ports (including Baota and 63500–63520). We therefore put a Center on this machine: the Desktop Client uses HTTPS/WSS only; the Center opens SSH to Hosts (including localhost). Rejected: client-side SSH, and pure local PTY-only agents on every Host without a control plane (does not match the desired Host inventory + account model).
