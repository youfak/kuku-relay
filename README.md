# KuKu Relay (`kuku-relay`)

[![CI & Release](https://github.com/kukuvm/kuku-relay/actions/workflows/ci-release.yml/badge.svg)](https://github.com/kukuvm/kuku-relay/actions/workflows/ci-release.yml)
[![GitHub Release](https://img.shields.io/github/v/release/kukuvm/kuku-relay)](https://github.com/kukuvm/kuku-relay/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**English** | [简体中文](./README.zh-CN.md)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/youfak/kuku-relay/tree/main/cloudflare)

**No VPS or CLI required.** Set and save `KUKU_RELAY_KEY` in the deployment form. Open your new `https://…workers.dev/` homepage and enter the same key to generate a private KuKu import code.

**Optional Cloudflare console:** Set a separate random `KUKU_ADMIN_KEY` (32–256 printable ASCII characters without spaces) as a runtime **Secret**. Sign in at `/admin` for live relay rates, online registrations, a sampled Workers request budget, readiness and WebSocket echo tests, device credentials and audit history. Issue separate credentials before disabling the shared key. Blocking or revoking a device key rejects future requests and notifies its active relay connections to close. The Worker supports optional TOTP, expiring admin sessions, Ed25519-bound device keys, rotation, rate and connection limits. Removing a required admin secret returns 503 when the deployment guard is enabled. [Console guide](./cloudflare/README.md#节点管理面板).

**Existing Git integration:** Set `KUKU_RELAY_KEY` as a runtime **Secret**, not a text or build variable. Rotate any key previously printed in logs. For the full repository, set the build root to `cloudflare` and deploy with `npm run deploy -- --name YOUR-WORKER`. For a standalone template clone, use `/` and `npm run deploy`. For managed nodes use `npm run deploy:admin -- --name YOUR-WORKER` and append `--require-totp` when enabled. The script checks runtime Secret bindings before and after deployment; direct Wrangler commands bypass those checks.

Open-source, high-concurrency dual-channel relay and peer discovery server for **KuKu Remote** and **KuKuVM**.

**No VPS?** See the [Cloudflare Workers + Durable Objects guide](./cloudflare/README.md) for private WSS and KRP-HTTP relaying, WebSocket hibernation, targeted lookup, UDP punch signaling and external STUN discovery. Free-tier quotas apply. Native UDP relay, same-port STUN and community mode require the native server described below.

Use a matching build of [youfak/kuku-remote](https://github.com/youfak/kuku-remote) for same-node HTTPS long-poll fallback in Auto mode and policy-filtered public STUN hints. The official packages and images below refer to the upstream Rust service.

**[Latest community release](https://github.com/youfak/kuku-relay/releases/latest):** Push to `main` or run [Actions → CI & Release](https://github.com/youfak/kuku-relay/actions/workflows/ci-release.yml) on `main` in `build` mode. Once Linux x64/ARM64, macOS Intel/Apple Silicon, Windows x64 and Cloudflare packages all pass verification, the workflow publishes `community-v<four-part-version>-r<run-number>` and `SHA256SUMS`. Artifacts are also retained for 14 days. Community publishing does not push Docker images or deploy Workers.

[Sync upstream](https://github.com/youfak/kuku-relay/actions/workflows/sync-upstream.yml) checks `kukuvm/kuku-relay:main` every six hours or on demand. It skips unchanged revisions and stops on conflicts, downgrades or changes to GitHub automation. Successful merges trigger community builds and releases. Cloudflare Git deployments follow their own settings.

The [GitHub Releases](https://github.com/kukuvm/kuku-relay/releases/latest) and container images below are upstream releases.

<p align="center">
  <img src="./assets/demo-relay-quickstart.gif" alt="KuKu Relay Quick Start & Health Check Demo" width="820" />
</p>

<p align="center">
  <img src="./assets/relay-topology.svg" alt="KuKu Relay Zero-Knowledge Dual-Channel Architecture" width="860" />
</p>

---

## Key Capabilities

- **Memory-Safe & Auditable (`#![forbid(unsafe_code)]`)**: 100% safe Rust with zero subprocess execution, bounded HTTP/WebSocket payloads, and hardened non-root `systemd` / Docker sandboxing.
- **Private relay authentication and E2EE**: Data channels, registration and signaling require a shared key. Health, capabilities and ping are public probes. Clients encrypt application traffic; the relay checks frame headers without decrypting video or input.
- **Zero-Login Direct P2P Hole-Punching + Built-in STUN**: Includes a built-in RFC 5389 STUN responder on the same UDP port and real-time rendezvous signaling (`/v1/self-hosted/signal` + `/v1/self-hosted/punch`) so clients connected to a private self-hosted node **without any cloud account login** punch direct LAN / IPv6 / WAN UDP P2P links first ( Make sure both **`<port>/tcp` and `<port>/udp`** are open in your firewall) and fall back seamlessly to relay forwarding on strict Symmetric CGNAT.
- **Dual-Channel Zero-Copy Transport**: Supports simultaneous separated control (`/v1/relay/{id}`) and media (`/v1/relay/{id}__media`) WebSocket lanes with `8 MiB` socket buffers, `TCP_NODELAY`, Linux BBR tuning, and the `KRP-UDP` datagram fast-path.
- **Dual Operating Modes (Private Self-Hosted & Community Contributed Pool)**: Run completely air-gapped with a shared `--key` (unlimited bandwidth/sessions, zero cloud telemetry, **`auto_update_enabled = false` strictly OFF by default**), or pass `--enroll-token` from `control-remote.kukuvm.com` to join the community-contributed relay pool with HMAC-SHA256 per-session tickets, JTI anti-replay, and **zero-server-trust dual-Ed25519 signed auto-update** (enabled by default in Contributed Mode using both the Cloud Authority signature and an air-gapped offline cold release key, with session-aware graceful drain, 2-strike automatic rollback, and full owner sovereignty to lock OFF via `--no-auto-update` / `RELAY_AUTO_UPDATE=false` or toggle in Control Center).
- **NAT & Reverse-Proxy Ready**: Native `--port` and `--public-port` support for NAT VPS environments, plus opt-in `--trust-proxy` for local reverse proxies.
- **Quick import**: This fork displays the key and `kuku-relay://v1/...` code only on an interactive terminal by default. Treat the code as a password and keep it out of logs, tickets and screenshots.

### Stability and security (native builds from this fork)

- Private pool discovery can include the host-reported `host_rtt_ms`. When `--max-sessions` is set, `relay_load_percent` reports active session occupancy. These are routing hints, not identity or authentication signals.
- On Ctrl+C or SIGTERM the relay stops admitting new primary sessions and waits up to 8 seconds for active sessions by default. Allow more time than this in the service manager. The session cap counts paired sessions, not waiting sockets; set a separate TCP cap with room for signal channels, media, polls and probes.
- Enable `--tls-only` only after installing a certificate and switching health checks to HTTPS. It also rejects plaintext from a local reverse proxy. It does not change UDP behavior.
- If a requested HTTP replay range has been evicted before acknowledgement, a new download returns `410 replay_window_expired` instead of skipping data. Rebuild the session rather than retrying the same ACK. An already-started stream terminates with an error.
- Supply `KUKU_RELAY_KEY` from a protected environment file for unattended startup. Avoid putting keys in command arguments. Replace sample values with a unique random key and re-import on both devices. The upstream downloads below may not include this fork's changes.
- A healthy `/healthz` response does not establish external UDP reachability. When UDP binding fails, TCP remains available and `udp_fast_enabled`, `supports_udp_fast` and `supports_stun_udp` are false. Use `--trust-proxy` only with trusted proxies that overwrite incoming forwarding headers.
- Each HTTP tunnel allows eight concurrent uploads and 16 polls. Each batch is limited to 8 MiB and 4096 frames with a 30-second read timeout. The inbound ready and reorder queues share a 24 MiB / 12288-frame limit. Unacknowledged downloads are limited to 20 MiB / 4096 frames, at most 8 MiB per payload. Rejected batches do not advance the sequence number. These limits are per tunnel, not process-wide. Size `--max-sessions` for your host.

---

## Quick Start (GitHub Releases One-Click Script)

The installer downloads the prebuilt binary from [GitHub Releases](https://github.com/kukuvm/kuku-relay/releases/latest) (automatically falling back to `https://downloads.kukuvm.com/kuku-relay` when GitHub is unreachable) and strictly verifies its 64-hex `.sha256` checksum before starting:

```bash
# Mode A (Default): Private Self-Hosted Mode on port 17690
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --systemd

# NAT VPS mapping (internal port 21080 mapped from external port 52180)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 21080 --public-port 52180 --systemd

# Mode B: Join (or switch into) Community Contributed Pool Mode via single-use token (dual-signed auto-update ON by default; add --no-auto-update to lock OFF)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --enroll-token <ENROLL_TOKEN> --systemd

# Switch back in-place from Contributed Mode -> Private Self-Hosted Mode (archives contributed state cleanly)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --self-hosted --systemd
```

Or download and verify the GitHub Release binary directly:

```bash
# Linux x86_64 (also available: linux-aarch64, darwin-arm64, darwin-x86_64, windows-x86_64.exe)
curl -fLO https://github.com/kukuvm/kuku-relay/releases/latest/download/kuku-relay-linux-x86_64
curl -fLO https://github.com/kukuvm/kuku-relay/releases/latest/download/kuku-relay-linux-x86_64.sha256
sha256sum -c kuku-relay-linux-x86_64.sha256

install -m 0755 kuku-relay-linux-x86_64 /usr/local/bin/kuku-relay
kuku-relay --port 17690
```

Copy the printed one-line **`Import Code`** (`kuku-relay://v1/...`) and paste it directly into **KuKu Remote** (`Import Relay Code`) for instant setup, or enter **`WS/WSS URL`** (`ws://<host>:<port>`) and **`Access Key`** manually in **KuKu Remote** / **KuKuVM** (client settings also support encrypted `kuku-relay://enc1/...` multi-node export/import).

---

## Quick Start (Docker / GHCR)

```bash
# Mode A: Private Self-Hosted Mode (multi-arch linux/amd64 & linux/arm64)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --pull

# NAT port mapping
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 21080 --public-port 52180 --pull

# Mode B: Join (or switch into) Community Contributed Pool Mode (persists credentials in volume kuku-relay-state)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --enroll-token <ENROLL_TOKEN> --pull

# Switch container back to Private Self-Hosted Mode (wipes contributed state in volume)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --self-hosted --pull
```

### Using Docker Compose (`docker-compose.yml`)

```bash
# Download or use the repository's docker-compose.yml
curl -fsSL -O https://raw.githubusercontent.com/kukuvm/kuku-relay/main/docker-compose.yml

# Set KUKU_RELAY_KEY in a protected .env file before starting
docker compose up -d

# Pull latest image & recreate / tear down container + state volume
docker compose pull && docker compose up -d
docker compose down -v
```

> **Native TLS & Zero-Downtime Certificate Hot-Reload**: To enable `wss://` directly on `kuku-relay` without a reverse proxy, place your domain certificate & key in a directory (supports `fullchain.pem + privkey.pem`, `cert.pem + key.pem`, `tls.crt + tls.key`, etc.) and uncomment `- ./certs:/certs:ro` + `RELAY_TLS_CERT_DIR: "/certs"` in `docker-compose.yml` (or pass `--tls-cert-dir /etc/letsencrypt/live/<domain>` to `docker-start.sh` / `install.sh`). `kuku-relay` checks for certificate updates every 30s and hot-reloads without dropping active connections!
>
> **Traefik Auto-TLS Reverse Proxy**: If Traefik terminates HTTPS/WSS in front of `kuku-relay`, route the **root** ``Host(`relay.example.com`)`` (do **NOT** restrict the rule to `/healthz`, or WebSocket relay routes `/v1/relay/{id}` and `/v1/self-hosted/*` will fail), point the Traefik backend service to plain `http` on port `17690`, set `RELAY_TRUST_PROXY=true` and `RELAY_PUBLIC_URL=wss://relay.example.com` (optional `RELAY_PROXY_TLS=true`), keep `17690/udp` published for STUN/P2P hole-punching, and enter **`wss://relay.example.com`** in KuKu Remote:
>
> ```yaml
> services:
>   kuku-relay:
>     image: ghcr.io/kukuvm/kuku-relay:latest
>     restart: unless-stopped
>     ports:
>       - "17690:17690/udp" # Required for built-in STUN & P2P hole-punching
>     environment:
>       RELAY_HOST: "0.0.0.0"
>       RELAY_PORT: "17690"
>       RELAY_MODE: "self-hosted"
>       KUKU_RELAY_KEY: "${KUKU_RELAY_KEY:?Set a private KUKU_RELAY_KEY before starting}"
>       RELAY_TRUST_PROXY: "true"
>       RELAY_PROXY_TLS: "true"
>       RELAY_PUBLIC_URL: "wss://relay.example.com"
>     labels:
>       - "traefik.enable=true"
>       - "traefik.http.routers.kuku-relay.rule=Host(`relay.example.com`)"
>       - "traefik.http.routers.kuku-relay.entrypoints=websecure"
>       - "traefik.http.routers.kuku-relay.tls=true"
>       - "traefik.http.routers.kuku-relay.tls.certresolver=letsencrypt"
>       - "traefik.http.services.kuku-relay.loadbalancer.scheme=http"
>       - "traefik.http.services.kuku-relay.loadbalancer.server.port=17690"
>     networks:
>       - traefik
> ```
>
> If `docker pull ghcr.io/kukuvm/kuku-relay:latest` fails with `unauthorized` (e.g. stale local GHCR credentials or private package permissions), run `docker logout ghcr.io` or use `scripts/docker-start.sh` above, which automatically falls back to building a runtime image from the SHA-256 verified static release binary.

---

## Upgrading (Self-Hosted Manual & Contributed Dual-Signed Auto-Update)

- **Private Self-Hosted Mode (`auto_update_enabled = false`)**: Never performs background update checks or outbound cloud requests. Upgrades happen strictly when initiated by the server administrator via `upgrade.sh`.
- **Community Contributed Mode (`auto_update_enabled = true` by default)**: Verifies BOTH the Cloud Authority Ed25519 signature and the hardcoded Air-Gapped Offline Cold Release Ed25519 signature (`OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX`), pins DNS per hop against SSRF, drains active sessions gracefully, and automatically rolls back to `.prev` on 2 consecutive startup failures. Pass `--no-auto-update` (or `RELAY_AUTO_UPDATE=false`) to lock auto-update OFF locally at any time.

```bash
# Check installed version vs latest GitHub Release (no changes made)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/upgrade.sh | bash -s -- --check

# Verify SHA-256 checksum, upgrade from GitHub Releases, and restart systemd service if active
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/upgrade.sh | sudo bash
```

For Docker deployments:

```bash
RELAY_PORT=17690 KUKU_RELAY_KEY=your-saved-key bash scripts/docker-start.sh --upgrade
```

---

## Uninstalling

### 1. One-Click Complete Uninstall (systemd / daemon / binary / config / Docker)

```bash
# Full uninstall: stops and removes systemd service, background daemon, binaries,
# /etc/kuku-relay, /var/lib/kuku-relay, kuku-relay system user, and Docker container/volume
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/uninstall.sh | sudo bash

# Keep configuration & Access Key for a future reinstall (--keep-config)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/uninstall.sh | sudo bash -s -- --keep-config

# Preview planned cleanup without modifying anything (--dry-run); add --purge to remove local Docker images
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/uninstall.sh | sudo bash -s -- --dry-run

# Or pass --uninstall directly to install.sh
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --uninstall
```

### 2. Docker / Docker Compose Uninstall

```bash
# Remove container and volume kuku-relay-state (add --keep-data to preserve volume, --purge-image to remove images)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --uninstall

# Or with Docker Compose / Docker CLI
docker compose down -v
# Or: docker rm -f kuku-relay && docker volume rm kuku-relay-state
```

### 3. Manual Step-by-Step Uninstall (systemd)

```bash
sudo systemctl disable --now kuku-relay.service
sudo rm -f /etc/systemd/system/kuku-relay.service
sudo systemctl daemon-reload
sudo rm -rf /opt/kuku-relay /usr/local/bin/kuku-relay /usr/local/bin/kuku-relay.prev /etc/kuku-relay /var/lib/kuku-relay
sudo userdel kuku-relay 2>/dev/null || true
```

---

## CLI Options & Environment Variables

| Option / Variable | Description | Default |
|---|---|---|
| `--port`, `-p` / `RELAY_PORT` | TCP & UDP listen port | Random free port (`10000–50000`) |
| `--public-port` / `RELAY_PUBLIC_PORT` | External NAT port shown in `Server URL` | Same as `--port` |
| `--bind <HOST:PORT>` | Explicit bind address | `0.0.0.0:<port>` |
| `--key`, `-k` / `KUKU_RELAY_KEY` | Shared Access Key (`8..=256` chars) in Private Self-Hosted Mode | Auto-generated `kuku_<32hex>` |
| `--self-hosted` / `RELAY_MODE=self-hosted` | Force Private Self-Hosted Mode (ignores any saved contributed state or `OFFICIAL_NODE_*` env) | Enabled when no contributed config is active |
| `--enroll-token` / `KUKU_ENROLL_TOKEN` | Single-use enrollment token to join Community Contributed Pool (alias: `KUKU_ENROLLMENT_TOKEN`) | Unset (Private Self-Hosted Mode) |
| `--cloud-url` / `KUKU_CLOUD_URL` | HTTPS control plane URL used with `--enroll-token` (alias: `KUKU_CLOUD_BASE_URL`) | `https://control-remote.kukuvm.com` |
| `--state-file` / `RELAY_STATE_FILE` | Atomic `0600` credentials persistence file path in Contributed Mode | `./kuku-relay-contributed.json` |
| `--auto-update[=BOOL]` / `RELAY_AUTO_UPDATE` | Enable or disable dual-signed auto-update in Contributed Mode (`false` in Self-Hosted Mode) | `true` (Contributed) / `false` (Self-Hosted) |
| `--no-auto-update` | Permanently lock auto-update OFF locally (`local_auto_update_locked_off = true`) | `false` |
| `--public-ip` / `RELAY_PUBLIC_IP` | Public IP or domain shown in startup summary | Auto-detected outbound IP |
| `--public-url` / `RELAY_PUBLIC_URL` | Public `ws://` or `wss://` URL shown in banner & `Import Code` behind TLS proxies (e.g. `wss://relay.example.com`) | Unset |
| `--proxy-tls` / `RELAY_PROXY_TLS` | Indicate TLS terminates at a reverse proxy (Traefik/Caddy/Nginx) | `false` |
| `--pubkey` / `KUKU_RELAY_PUBKEY` | Optional 64-hex Ed25519 public key fingerprint | Unset |
| `--max-sessions` / `RELAY_MAX_SESSIONS` | Optional concurrent session ceiling (`0` = unlimited) | `0` (Unlimited) |
| `--max-connections` / `RELAY_MAX_CONNECTIONS` | Live TCP socket limit, including upgraded WebSockets | `0` (Unlimited) |
| `--shutdown-grace` / `RELAY_SHUTDOWN_GRACE` | Session drain timeout in seconds (0–600) | `8` |
| `--tls-only` / `RELAY_TLS_ONLY` | Require TLS on the TCP listener, including probes | Off |
| `--tls-cert-dir` / `RELAY_TLS_CERT_DIR` | Optional TLS certificate folder (auto-discovers `fullchain.pem+privkey.pem`, `cert.pem+key.pem`, `tls.crt+tls.key`, etc., with 30s auto hot-reload) | Unset |
| `--tls-cert` / `RELAY_TLS_CERT` | Optional TLS fullchain PEM path (pair with `--tls-key`; 30s hot-reload) | Unset |
| `--tls-key` / `RELAY_TLS_KEY` | Optional TLS private key PEM path (pair with `--tls-cert`) | Unset |
| `--trust-proxy` / `RELAY_TRUST_PROXY` | Honor `X-Forwarded-For` / `X-Real-IP` from local proxy | `false` |
| `--show-secrets` | Include the key and import code on non-interactive stdout; avoid in collected logs | Off |
| `--tune-system` | Opt into host-wide Linux network tuning, including BBR if available | Off |
| `--keygen` | Generate an Ed25519 keypair JSON and exit | — |
| `--version`, `-V` | Print version and exit | — |

---

## Build from Source

```bash
git clone https://github.com/kukuvm/kuku-relay.git
cd kuku-relay
cargo build --release --locked
cargo test --locked
```

## Acknowledgements

Thanks to **[LINUX DO](https://linux.do/)** .

## License

[MIT](./LICENSE)
