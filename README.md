<div align="center">
  <a href="https://github.com/kukuvm/kuku-remote">
    <img src="./assets/logo.svg" width="84" height="84" alt="KuKu Relay Logo" />
  </a>

  <h1>KuKu Relay</h1>

  <p>
    <strong>Open-Source · Zero-Knowledge Dual-Channel Relay &amp; Built-in STUN Server for <a href="https://github.com/kukuvm/kuku-remote">KuKu Remote</a> &amp; <a href="https://kukuvm.com">KuKuVM</a></strong>
  </p>

  <p>
    <a href="https://github.com/youfak/kuku-relay/actions/workflows/ci-release.yml"><img src="https://github.com/youfak/kuku-relay/actions/workflows/ci-release.yml/badge.svg" alt="CI &amp; Release" /></a>
    <a href="https://github.com/youfak/kuku-relay/releases/latest"><img src="https://img.shields.io/github/v/release/youfak/kuku-relay?color=6366f1&amp;label=release" alt="GitHub Release" /></a>
    <a href="https://github.com/youfak/kuku-relay/actions/workflows/docker.yml"><img src="https://github.com/youfak/kuku-relay/actions/workflows/docker.yml/badge.svg" alt="Docker · GHCR" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-0ea5e9.svg" alt="License: MIT" /></a>
    <img src="https://img.shields.io/badge/rust-forbid(unsafe__code)-f97316.svg?logo=rust&amp;logoColor=white" alt="100% Safe Rust" />
  </p>

  <p>
    <sub><strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a></sub>
  </p>
</div>

**VPS deployment:** [Docker / GHCR](#docker--ghcr-vps) · [Environment template](.env.docker.example) · [Docker deployment guide (中文)](docs/docker.md) · [Admin console](docs/native-admin.md)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/youfak/kuku-relay/tree/main/cloudflare)

**No VPS or CLI required.** Set and save `KUKU_RELAY_KEY` in the deployment form. Open your new `https://…workers.dev/` homepage and enter the same key to generate a private KuKu import code.

**Optional Cloudflare console:** Set a separate random `KUKU_ADMIN_KEY` (32–256 printable ASCII characters without spaces) as a runtime **Secret**. Sign in at `/admin` for live relay rates, online registrations, a sampled Workers request budget, readiness and WebSocket echo tests, device credentials and audit history. Issue separate credentials before disabling the shared key. Blocking or revoking a device key rejects future requests and notifies its active relay connections to close. The Worker supports optional TOTP, expiring admin sessions, Ed25519-bound device keys, rotation, rate and connection limits. Removing a required admin secret returns 503 when the deployment guard is enabled. [Console guide](./cloudflare/README.md#节点管理面板).

**Existing Git integration:** Set `KUKU_RELAY_KEY` as a runtime **Secret**, not a text or build variable. Rotate any key previously printed in logs. For the full repository, set the build root to `cloudflare` and deploy with `npm run deploy -- --name YOUR-WORKER`. For a standalone template clone, use `/` and `npm run deploy`. For managed nodes use `npm run deploy:admin -- --name YOUR-WORKER` and append `--require-totp` when enabled. The script checks runtime Secret bindings before and after deployment; direct Wrangler commands bypass those checks.

Open-source, high-concurrency dual-channel relay and peer discovery server for **KuKu Remote** and **KuKuVM**.

**No VPS?** See the [Cloudflare Workers + Durable Objects guide](./cloudflare/README.md) for private WSS and KRP-HTTP relaying, WebSocket hibernation, targeted lookup, UDP punch signaling and external STUN discovery. Free-tier quotas apply. Native UDP relay, same-port STUN and community mode require the native server described below.

Use a matching build of [youfak/kuku-remote](https://github.com/youfak/kuku-remote) for same-node HTTPS long-poll fallback in Auto mode and policy-filtered public STUN hints.

**[Latest community release](https://github.com/youfak/kuku-relay/releases/latest):** Push to `main` or run [Actions → CI & Release](https://github.com/youfak/kuku-relay/actions/workflows/ci-release.yml) on `main` in `build` mode. Once Linux x64/ARM64, macOS Intel/Apple Silicon, Windows x64 and Cloudflare packages all pass verification, the workflow publishes `community-v<four-part-version>-r<run-number>` and `SHA256SUMS`. Artifacts are also retained for 14 days. Docker publishing is independent. Worker packages are not deployed by this job.

**macOS recovery:** Each attempt uses one Mac for both architectures, uploading each verified binary separately. Missing builds retry on `macos-26-intel` → `macos-15-intel` → `macos-26`, then return to `macos-26-intel` once after a delay. Set the Actions variable `COMMUNITY_APPLE_RETRY_MINUTES` to 1–30 (default 10). Each round checks the current commit and unexpired artifacts; the release requires both architectures. This does not restart Docker builds or redeploy your VPS.

[Sync upstream](https://github.com/youfak/kuku-relay/actions/workflows/sync-upstream.yml) checks `kukuvm/kuku-relay:main` every six hours or on demand. It skips unchanged revisions and stops on conflicts, downgrades or changes to GitHub automation. Successful merges trigger community builds and releases. Cloudflare Git deployments follow their own settings.

The scripts and images below default to the `youfak/kuku-relay` community build, separate from [upstream releases](https://github.com/kukuvm/kuku-relay/releases/latest).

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

The installer downloads a prebuilt binary from [community GitHub Releases](https://github.com/youfak/kuku-relay/releases/latest) and verifies its `.sha256` checksum. Install and upgrade scripts accept `KUKU_RELAY_REPO` to select a repository and do not fall back to the upstream download site:

```bash
# Mode A (Default): Private Self-Hosted Mode on port 17690
curl -fsSL https://raw.githubusercontent.com/youfak/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --systemd

# NAT VPS mapping (internal port 21080 mapped from external port 52180)
curl -fsSL https://raw.githubusercontent.com/youfak/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 21080 --public-port 52180 --systemd

# Mode B: Join (or switch into) Community Contributed Pool Mode via single-use token (dual-signed auto-update ON by default; add --no-auto-update to lock OFF)
curl -fsSL https://raw.githubusercontent.com/youfak/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --enroll-token "$KUKU_ENROLL_TOKEN" --systemd

# Switch back in-place from Contributed Mode -> Private Self-Hosted Mode (archives contributed state cleanly)
curl -fsSL https://raw.githubusercontent.com/youfak/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --self-hosted --systemd
```

Or download and verify the GitHub Release binary directly:

```bash
# Linux x86_64 (also available: linux-aarch64, darwin-arm64, darwin-x86_64, windows-x86_64.exe)
curl -fLO https://github.com/youfak/kuku-relay/releases/latest/download/kuku-relay-linux-x86_64
curl -fLO https://github.com/youfak/kuku-relay/releases/latest/download/kuku-relay-linux-x86_64.sha256
sha256sum -c kuku-relay-linux-x86_64.sha256

install -m 0755 kuku-relay-linux-x86_64 /usr/local/bin/kuku-relay
kuku-relay --port 17690
```

Copy the printed one-line **`Import Code`** (`kuku-relay://v1/...`) and paste it directly into **KuKu Remote** (`Import Relay Code`) for instant setup, or enter **`WS/WSS URL`** (`ws://<host>:<port>`) and **`Access Key`** manually in **KuKu Remote** / **KuKuVM** (client settings also support encrypted `kuku-relay://enc1/...` multi-node export/import).

---

## Docker / GHCR (VPS)

**Fresh installs only.** If you already have a relay, follow the migration section below and keep the existing `.env`, Compose project name, port mappings and data volume.

```bash
git clone https://github.com/youfak/kuku-relay.git &&
cd kuku-relay &&
(umask 077; set -C; test ! -e .env && test ! -L .env && cat .env.docker.example > .env)
```

Edit `.env` locally. Set a private `KUKU_RELAY_KEY`; the template deliberately leaves keys empty. Use **one** deployment path:

| Scenario | Mode | Deployment and upgrades |
|---|---|---|
| Relay only, native TLS or existing reverse proxy | `shared` | `bash scripts/docker-manage.sh update` |
| Administration over SSH without a domain | `ssh` | `bash scripts/admin-compose.sh up` |
| IP SAN certificate and source allowlist | `ip` | `bash scripts/admin-compose.sh up` |
| Automatic HTTPS and optional WSS via Caddy | `domain` | `bash scripts/admin-compose.sh up` |

Dedicated modes require the pull and preflight steps below. Do not use the base Compose upgrade command on a dedicated deployment.

**Image:** `ghcr.io/youfak/kuku-relay:latest` for `linux/amd64` and `linux/arm64`. The independent [Docker · GHCR workflow](https://github.com/youfak/kuku-relay/actions/workflows/docker.yml) runs on pushes to `main`, after upstream sync merges new commits, or via **Run workflow → main** in `youfak/kuku-relay`. It tests Rust, builds on native runners, checks both images (version, non-root user, writable state and health), then verifies the multi-architecture index before promoting the current main revision. It does not wait for macOS or restart VPS containers.

- Tags: `latest`, `v<four-part-version>` and `sha-<full 40-character commit>`. A rebuild can change a tag, including the same version. To pin an exact release, copy the index digest from the workflow summary into `.env` as `KUKU_RELAY_IMAGE=ghcr.io/youfak/kuku-relay@sha256:<64 hex digits>`.
- First publish: Actions uses `GITHUB_TOKEN` with `packages: write`. If a package already exists, give this repository write access in **Manage Actions access**. Check [package visibility](https://github.com/users/youfak/packages/container/kuku-relay): a public repository does not guarantee public images. For anonymous pulls choose **Package settings → Change visibility → Public**. For private images, [sign in to GHCR](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) on the VPS with a classic PAT granting `read:packages` and `docker login ghcr.io --username USER --password-stdin`. An authorization error does not trigger a fallback to upstream.

### Compose: new install or migration from the official image

1. **Existing VPS:** before changing `ghcr.io/kukuvm/kuku-relay:latest`, record the running image digest and back up your Compose file, protected `.env` and named volume. Keep the project directory/name, container name, `/data` volume (default `kuku-relay-state`), TCP/UDP mappings, relay key, TLS mounts and proxy settings. Recreating a container briefly interrupts connections; try one node first.
2. Use this repository’s [docker-compose.yml](docker-compose.yml) and [docker-manage.sh](scripts/docker-manage.sh) in the same layout. For a custom single-service file export `KUKU_RELAY_COMPOSE_FILE` with its absolute path and add the matching `-f` option to raw `docker compose` commands below. The `image:` field must be `"${KUKU_RELAY_IMAGE:-ghcr.io/youfak/kuku-relay:latest}"`. Copy the optional admin environment mappings too; changing the image alone does not pass new variables into a container.
3. Set `KUKU_RELAY_KEY` in a private, untracked `.env` (mode `0600`). Keep an existing strong key, or generate one with `openssl rand -hex 32`. Replace any sample key and update clients if it changes. For optional [native administration](docs/native-admin.md), use `self-hosted`, an independent `KUKU_ADMIN_KEY` (32–256 visible ASCII characters, excluding the `krd_` and `krb_` prefixes), optional `KUKU_ADMIN_TOTP_SECRET` and **HTTPS** at `https://relay.example.com/admin`. Persist `/data/admin.json` on a volume writable by the non-root container user. Keep a TLS-terminating proxy’s HTTP backend private.

**Separate admin port on a Linux VPS (optional).** The default `shared` mode keeps the console on the relay listener. To remove `/admin` from that listener, use the [dedicated deployment guide](docs/native-admin.md#linux-vps-独立入口) **instead of the base Compose commands below**. Set `KUKU_ADMIN_MODE` to one of:

- `ssh`: loopback only. Run `ssh -N -L 127.0.0.1:17691:127.0.0.1:17691 ops@203.0.113.10` locally, then open `http://127.0.0.1:17691/admin`.
- `domain`: set `KUKU_ADMIN_DOMAIN=admin.example.com` and `KUKU_ACME_EMAIL`. Caddy manages HTTPS for `https://admin.example.com/admin`. Optionally add a **different** `KUKU_RELAY_DOMAIN=relay.example.com` for `wss://relay.example.com`. Point both names at the VPS. Keep `RELAY_TLS_ONLY=false` for local HTTP upstreams; no global proxy trust is needed.
- `ip`: set `KUKU_ADMIN_IP_ALLOWLIST` to the permitted client IPs/CIDRs (comma-separated, no `/0`). Set `KUKU_ADMIN_CERT_HOST_DIR` to the absolute directory containing a trusted IP SAN certificate and key. Open `https://203.0.113.10:17691/admin`.

[admin-compose.sh](scripts/admin-compose.sh) applies [docker-compose.admin.yml](docker-compose.admin.yml) using Linux host networking (Compose ≥ 2.24.4). Check port conflicts, firewall and NAT first, especially TCP 80/443 for Caddy. The default 17690/TCP and UDP stay in place; adding WSS does not encrypt existing WS connections or proxy UDP. Pin a supported `KUKU_RELAY_IMAGE` in `.env` and use this sequence for installation, upgrades and rollback:

```bash
docker compose pull kuku-relay
bash scripts/admin-compose.sh check
bash scripts/admin-compose.sh up
bash scripts/admin-compose.sh status
```

For native systemd installs, put the admin settings in `/etc/kuku-relay/admin.env`. Use `KUKU_ADMIN_TLS_CERT_DIR` instead of `KUKU_ADMIN_CERT_HOST_DIR` in IP mode; configure a local HTTPS proxy separately in domain mode.

**Base Compose only (no dedicated admin port).** From the project directory (Bash, Python 3, `flock`, Buildx and Docker Compose v2 supporting `up --wait`):

```bash
docker compose config --quiet
bash scripts/docker-manage.sh check
bash scripts/docker-manage.sh update
docker compose ps kuku-relay
docker compose exec -T kuku-relay /opt/kuku-relay/bin/kuku-relay --version
```

`check` compares local and registry information without pulling. `update` pulls by digest, checks version metadata and the binary, retains the previous local image, and attempts to restore it if health verification fails. Test a real client connection before updating other nodes.

**Configuration-only changes:** `update` skips recreation when the image digest matches. Pin the current digest in `.env`, then run `docker compose up -d --no-deps --wait kuku-relay` to apply key or proxy changes.

**Without Compose:** provide `KUKU_RELAY_KEY` via the environment and run `bash scripts/docker-start.sh --pull`. Use `--build` explicitly for a local source build. Replacing an existing standalone container requires `--upgrade` and all original settings; never mix this with Compose management.

> **Native TLS & Zero-Downtime Certificate Hot-Reload**: To enable `wss://` directly on `kuku-relay` without a reverse proxy, place your domain certificate & key in a directory (supports `fullchain.pem + privkey.pem`, `cert.pem + key.pem`, `tls.crt + tls.key`, etc.) and uncomment `- ./certs:/certs:ro` + `RELAY_TLS_CERT_DIR: "/certs"` in `docker-compose.yml` (or pass `--tls-cert-dir /etc/kuku-relay/certs` to `docker-start.sh` / `install.sh`). `kuku-relay` checks for certificate updates every 30s and hot-reloads without dropping active connections! Certificate symlinks must resolve inside the mount; mounting only the Let’s Encrypt live directory may leave dangling links.
>
> **Traefik Auto-TLS Reverse Proxy**: If Traefik terminates HTTPS/WSS in front of `kuku-relay`, route the **root** ``Host(`relay.example.com`)`` (do **NOT** restrict the rule to `/healthz`, or WebSocket relay routes `/v1/relay/{id}` and `/v1/self-hosted/*` will fail), point the Traefik backend service to plain `http` on port `17690`, set `RELAY_TRUST_PROXY=true` and `RELAY_PUBLIC_URL=wss://relay.example.com` (optional `RELAY_PROXY_TLS=true`), keep `17690/udp` published for STUN/P2P hole-punching, and enter **`wss://relay.example.com`** in KuKu Remote:
>
> ```yaml
> services:
>   kuku-relay:
>     image: "${KUKU_RELAY_IMAGE:-ghcr.io/youfak/kuku-relay:latest}"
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

---

## Upgrading (Self-Hosted Manual & Contributed Dual-Signed Auto-Update)

- **Private Self-Hosted Mode (`auto_update_enabled = false`)**: Never performs background update checks or outbound cloud requests. Upgrades happen strictly when initiated by the server administrator via `upgrade.sh` for native binaries or an explicit image update for Docker.
- **Community Contributed Mode (`auto_update_enabled = true` by default)**: Verifies BOTH the Cloud Authority Ed25519 signature and the hardcoded Air-Gapped Offline Cold Release Ed25519 signature (`OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX`), pins DNS per hop against SSRF, drains active sessions gracefully, and automatically rolls back to `.prev` on 2 consecutive startup failures. Pass `--no-auto-update` (or `RELAY_AUTO_UPDATE=false`) to lock auto-update OFF locally at any time.

```bash
# Check installed version vs latest GitHub Release (no changes made)
curl -fsSL https://raw.githubusercontent.com/youfak/kuku-relay/main/scripts/upgrade.sh | bash -s -- --check

# Verify SHA-256 checksum, upgrade from GitHub Releases, and restart systemd service if active
curl -fsSL https://raw.githubusercontent.com/youfak/kuku-relay/main/scripts/upgrade.sh | sudo bash
```

**Base Compose upgrades and rollback:** for a [dedicated admin port](docs/native-admin.md#linux-vps-独立入口), use `admin-compose.sh` instead. Otherwise run `bash scripts/docker-manage.sh update` in the original project directory. To revert a deployment only:

```bash
# Only if reverting: restore the previously retained local image without GHCR access
bash scripts/docker-manage.sh rollback
```

The script retains one prior image under `kuku-relay-rollback:<container-name>`. Rollback only changes the image: it reuses the current configuration and data and never rewrites `.env`. To pin a specific revision, set `KUKU_RELAY_IMAGE` in `.env` to its digest reference and run `update`; otherwise a later manual `docker compose up` may select `latest` again. If reverting to upstream, review the original configuration and client credentials: the official image lacks this fork’s admin features.

---

## Uninstalling

### 1. One-Click Complete Uninstall (systemd / daemon / binary / config / Docker)

```bash
# Full uninstall: stops and removes systemd service, background daemon, binaries,
# /etc/kuku-relay, /var/lib/kuku-relay, kuku-relay system user, and Docker container (keeps its named volume)
curl -fsSL https://raw.githubusercontent.com/youfak/kuku-relay/main/scripts/uninstall.sh | sudo bash

# Keep configuration & Access Key for a future reinstall (--keep-config)
curl -fsSL https://raw.githubusercontent.com/youfak/kuku-relay/main/scripts/uninstall.sh | sudo bash -s -- --keep-config

# Preview planned cleanup without modifying anything (--dry-run); add --purge to remove local Docker images
curl -fsSL https://raw.githubusercontent.com/youfak/kuku-relay/main/scripts/uninstall.sh | sudo bash -s -- --dry-run

# Or pass --uninstall directly to install.sh
curl -fsSL https://raw.githubusercontent.com/youfak/kuku-relay/main/scripts/install.sh | sudo bash -s -- --uninstall
```

### 2. Docker / Docker Compose Uninstall

If using the dedicated domain mode, [stop the admin Caddy service](docs/native-admin.md#验收和回退) first.

```bash
# Compose: stop and remove only the relay container; keep the named volume
docker compose rm --stop kuku-relay

# Standalone docker-start.sh deployments only: keep the state volume
bash scripts/docker-start.sh --uninstall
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
| `--public-port` / `RELAY_PUBLIC_PORT` | Advertised external port; Compose also uses it to publish host TCP/UDP | If omitted: listen port for direct, 443 for TLS proxy; Compose maps 17690 |
| `KUKU_ADMIN_MODE` / `KUKU_ADMIN_PORT` | Share the relay listener or choose ssh, ip or domain | `shared`; dedicated port `17691` |
| `KUKU_ADMIN_KEY` / `KUKU_ADMIN_TOTP_SECRET` | Independent admin credential and optional TOTP secret | Empty; console off |
| `KUKU_ADMIN_DOMAIN` / `KUKU_RELAY_DOMAIN` | Separate Caddy admin and optional relay hostnames | `domain` only |
| `KUKU_ADMIN_IP_ALLOWLIST` | Comma-separated admin source IPs or CIDRs | Mandatory for ip, optional for domain |
| `--bind <HOST:PORT>` | Explicit bind address | `0.0.0.0:<port>` |
| `--key`, `-k` / `KUKU_RELAY_KEY` | Shared Access Key (`8..=256` chars) in Private Self-Hosted Mode | May be generated interactively; required by Compose |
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
git clone https://github.com/youfak/kuku-relay.git
cd kuku-relay
cargo build --release --locked
cargo test --locked
```

## Acknowledgements

Thanks to **[LINUX DO](https://linux.do/)** .

## License

[MIT](./LICENSE)
