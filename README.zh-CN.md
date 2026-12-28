# KuKu Relay 自部署节点 (`kuku-relay`)

[![CI & Release](https://github.com/kukuvm/kuku-relay/actions/workflows/ci-release.yml/badge.svg)](https://github.com/kukuvm/kuku-relay/actions/workflows/ci-release.yml)
[![GitHub Release](https://img.shields.io/github/v/release/kukuvm/kuku-relay)](https://github.com/kukuvm/kuku-relay/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

[English](./README.md) | **简体中文**

[![一键部署到 Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/youfak/kuku-relay/tree/main/cloudflare)

**免 VPS、免命令行**：点击上方按钮，在部署页面设置并保存 `KUKU_RELAY_KEY`。部署成功后，打开自己的 `https://…workers.dev/` 首页，输入相同密钥，生成并复制导入码。

**可选管理面板**：为 Cloudflare Worker 单独添加运行时 Secret `KUKU_ADMIN_KEY`，打开 `/admin` 查看实时流量、在线设备、请求预算估算及审计记录，执行连接诊断，支持可选 TOTP、短期管理会话、设备公钥绑定、有效期、轮换过渡、限速、并发和主动撤销。切换白名单前请先为两端分别授权。[启用步骤与统计口径](./cloudflare/README.md#节点管理面板)。

**已连接 Git 仓库？** 使用运行时 **Secret**，不要用普通变量。管理节点在新版代码上线后将构建根目录设为 `cloudflare`，部署命令使用 `npm run deploy:admin -- --name 你的Worker名`，启用二次验证时再追加 `--require-totp`。上传前缺密钥即停止，发布后再次核对。见[已有仓库和旧节点升级](./cloudflare/README.md#已有仓库和旧节点升级)。

面向 **KuKu 远程（KuKu Remote）** 与 **KuKu 模拟器（KuKuVM）** 的开源高并发双通道自建中继与节点发现服务端。

**没有 VPS？** 可按 [Cloudflare 免费额度部署指南](./cloudflare/README.md) 部署私有 WSS / KRP-HTTP 中继。支持连接休眠、定向发现、UDP 直连信令和外部 STUN 地址发布。免费节点不监听 UDP，原生 UDP 中继、同端口 STUN 和社区贡献模式见下文 Rust 完整版。

配套 [youfak/kuku-remote 客户端](https://github.com/youfak/kuku-remote) 的适配版在自动模式下支持同节点 HTTPS 长轮询回退，并按本地策略选择公共 STUN。请使用包含适配代码的版本；下方官方发布包和容器对应上游 Rust 服务。

**[下载最新社区版](https://github.com/youfak/kuku-relay/releases/latest)**：推送到 `main`，或在 [Actions → CI & Release](https://github.com/youfak/kuku-relay/actions/workflows/ci-release.yml) 手动运行 `main` 的 `build`。五个原生目标（Linux x64/ARM64、macOS Intel/Apple Silicon、Windows x64）及 Cloudflare Worker 全部构建并校验通过后，自动发布 `community-v<四段版本>-r<构建序号>` 和 `SHA256SUMS`。Actions 产物另保留 14 天。社区发布不推送 Docker、不部署 Worker。

[Sync upstream](https://github.com/youfak/kuku-relay/actions/workflows/sync-upstream.yml) 每 6 小时检查一次 `kukuvm/kuku-relay:main`，也可手动运行。无新提交时不重复构建；合并冲突、版本倒退或上游修改 Actions 配置时停止。成功合并后触发社区构建与发布。已连接 Git 的 Cloudflare 项目按其部署设置独立触发。

下文 [GitHub Releases](https://github.com/kukuvm/kuku-relay/releases/latest) 和容器镜像为上游正式发布。

<p align="center">
  <img src="./assets/demo-relay-quickstart.gif" alt="KuKu Relay 启动与健康检查实机动态演示" width="820" />
</p>

<p align="center">
  <img src="./assets/relay-topology.svg" alt="KuKu Relay 零知识双通道架构图" width="860" />
</p>

---

## 核心特性

- **内存安全与透明可审计（`#![forbid(unsafe_code)]`）**：100% 安全 Rust 编写，零外部命令执行，内置请求体与帧大小边界保护，支持非 root `systemd` 与无特权 Docker 容器运行。
- **私有中继鉴权 + 端到端加密（E2EE）**：自建中继数据、设备登记与信令需要共享密钥，健康检查、能力查询及 ping 等探针可匿名访问。客户端负责业务加密，中继检查帧头，不解密画面和输入。
- **免登录原生 P2P 直连打洞 + 同端口内置 STUN**：在既有 UDP 端口内置标准 RFC 5389 STUN 地址反射服务，并提供免账号实时打洞协调信令（`/v1/self-hosted/signal` 与 `/v1/self-hosted/punch`），使不登录任何云端账号的自建节点连接也能与官方节点一样优先打通局域网 / IPv6 / 跨网 UDP P2P 直连（防火墙/安全组请同时放行 **`<端口>/tcp` 与 `<端口>/udp`**），仅在严格对称型 CGNAT 无法直连时无感回退至自建中继保底转发。
- **控制与媒体物理双通道转发**：原生支持控制信令通道（`/v1/relay/{id}`）与视频流独立通道（`/v1/relay/{id}__media`）并发配对，配备 `8 MiB` 套接字缓冲、`TCP_NODELAY`、Linux BBR 调优与 `KRP-UDP` 数据报快速通道。
- **无任何使用限制（自建模式）& 支持社区贡献节点池接入（`--enroll-token`）**：纯私有自建模式默认不限带宽、不限并发会话数、零云端通信且**默认严格关闭自动更新（`auto_update_enabled = false`）**；社区贡献模式通过 `--enroll-token` 一键接入 `control-remote.kukuvm.com` 共享加速池（单次 HMAC 会话票据 + JTI 防重放），默认开启**零服务端信任的双重 Ed25519 签名自动更新**（同时强制校验云端控制面签名与离线冷密钥 `OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX` 签名、逐跳 DNS 防 SSRF 绑定、零断流会话排空与 2 次启动失败自动回滚 `.prev`），节点主随时可通过 `--no-auto-update` / `RELAY_AUTO_UPDATE=false` 本地硬锁定关闭或在控制台一键切换。
- **原生适配 NAT 与反向代理**：支持通过 `--port` 与 `--public-port` 分别指定内网监听端口与公网映射端口，并提供显式 `--trust-proxy` 反代头信任开关。
- **节点导入码**：本分支默认只在交互终端显示密钥与 `kuku-relay://v1/...` 导入码。导入码等同于密钥，不要放进日志、工单或截图。

### 稳定性与安全设置（本分支 Rust 版）

- 节点池：定向查询响应可携带被控端上报的 `host_rtt_ms`。设置 `--max-sessions` 后，`relay_load_percent` 表示活跃会话数占上限的百分比；未设上限则省略负载。客户端只将这些数值用于择优，不用于身份验证。
- 收到 Ctrl+C 或 SIGTERM 后拒绝新主会话，默认最多等待已有会话 8 秒。请给服务管理器留出更长的停机时间。`--max-sessions` 统计已配对会话，不包括等待中的连接。另设 TCP 上限时，请为信令、媒体、轮询及探针预留连接。
- 启用 `--tls-only` 前，请先配置证书并将健康检查改为 HTTPS；反向代理到本机的明文回源也会被拒绝。该选项不改变 UDP 行为。
- HTTP 隧道中未确认的数据已被移出重放窗口时，新下行请求返回 `410 replay_window_expired`，已开始的流报错结束。此时应重建会话，而非反复用同一个 ACK 重试。
- 首次以后台服务或重定向方式启动时，请通过受保护的环境文件配置 `KUKU_RELAY_KEY`。不要把密钥写在命令行。原来使用示例值的节点需要换成独立随机密钥并重新导入。使用下方上游安装包时请核实所用版本，当前分支的策略只适用于对应构建。
- `/healthz` 的 `ok` 表示当前是否接收新会话，不保证 UDP 从公网可达。UDP 端口占用时保留 TCP 中继，`udp_fast_enabled`、`supports_udp_fast` 和 `supports_stun_udp` 均为 `false`。反代应覆盖客户端传入的转发头；仅可信代理接入时再启用 `--trust-proxy`。
- 每条 HTTP 隧道允许 8 个并发上传和 16 个并发轮询。单次上行最大 8 MiB / 4096 帧，读取超时 30 秒。上行就绪及乱序队列合计上限 24 MiB / 12288 帧，下行未确认队列上限 20 MiB / 4096 帧，单条 HTTP 下行载荷不超过 8 MiB。队列超限不会推进被拒批次的序号。这些是单隧道限制，不是进程总内存上限。公网部署请按容量配置 `--max-sessions`。

---

## 快速安装与双模式无损切换（GitHub Releases + 官方镜像双源校验）

一键安装脚本优先从 [GitHub Releases](https://github.com/kukuvm/kuku-relay/releases/latest) 拉取预编译二进制（若 GitHub 网络受阻则自动回退至 `https://downloads.kukuvm.com/kuku-relay`），并强制校验 64 位十六进制 `.sha256` 签名通过后安装启动：

```bash
# 模式 A（默认）：纯私有自建模式（监听 17690 端口，自动生成高强度密钥并注册非特权 systemd 服务）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --systemd

# NAT 服务器场景（例如内网监听 21080，公网映射端口 52180）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 21080 --public-port 52180 --systemd

# 模式 B：一键接入（或原地切换至）社区贡献节点池模式（默认开启双重签名平滑自动更新；如需本地硬锁定关闭可追加 --no-auto-update）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --enroll-token <ENROLL_TOKEN> --systemd

# 从社区贡献模式原地切回纯私有自建模式（自动归档隔离贡献状态文件，零跨模式状态残留）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --self-hosted --systemd
```

也可以直接手工下载并校验 GitHub Releases 二进制运行：

```bash
# Linux x86_64（同时提供 linux-aarch64、darwin-arm64、darwin-x86_64、windows-x86_64.exe）
curl -fLO https://github.com/kukuvm/kuku-relay/releases/latest/download/kuku-relay-linux-x86_64
curl -fLO https://github.com/kukuvm/kuku-relay/releases/latest/download/kuku-relay-linux-x86_64.sha256
sha256sum -c kuku-relay-linux-x86_64.sha256

install -m 0755 kuku-relay-linux-x86_64 /usr/local/bin/kuku-relay
kuku-relay --port 17690
```

启动完成后，直接复制输出的单行 **`Import Code`**（`kuku-relay://v1/...`）粘贴至 **KuKu 远程** 即可一键导入节点（亦可手动将 **`WS/WSS URL`** `ws://<IP或域名>:<端口>` 与 **`Access Key`** 填入 **KuKu 远程** 或 **KuKu 模拟器**；客户端设置内同时支持密码加密的 `kuku-relay://enc1/...` 配置导出与导入）。

---

## 快速启动（Docker / GHCR 公开构建镜像）

```bash
# 模式 A：纯私有自建模式（多架构镜像 linux/amd64, linux/arm64）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --pull

# NAT 端口映射场景
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 21080 --public-port 52180 --pull

# 模式 B：一键接入（或切换至）社区贡献节点池模式（凭证持久化于命名卷 kuku-relay-state）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --enroll-token <ENROLL_TOKEN> --pull

# 从社区贡献模式切回纯私有自建模式（自动清理卷内贡献凭证并切换为独立密钥鉴权）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --self-hosted --pull
```

### 使用 Docker Compose（`docker-compose.yml`）

```bash
# 下载或使用仓库根目录的 docker-compose.yml
curl -fsSL -O https://raw.githubusercontent.com/kukuvm/kuku-relay/main/docker-compose.yml

# 私有自建模式：先在受保护的 .env 文件配置 KUKU_RELAY_KEY
docker compose up -d

# 升级镜像并重建容器 / 彻底卸载容器与数据卷
docker compose pull && docker compose up -d
docker compose down -v
```

> **原生 TLS 与证书自动热重载**：如需直接由 `kuku-relay` 启用 `wss://`（无需额外反代），只需将域名证书放入宿主机目录（支持 `fullchain.pem + privkey.pem`、`cert.pem + key.pem`、`tls.crt + tls.key` 等），并在 `docker-compose.yml` 取消 `- ./certs:/certs:ro` 与 `RELAY_TLS_CERT_DIR: "/certs"` 注释（或执行 `docker-start.sh --tls-cert-dir /etc/letsencrypt/live/<域名>`）。`kuku-relay` 会每 30 秒自动检测证书变更并零中断热更新，无需重启容器！
>
> **Traefik 自动 TLS 反代部署**：若使用 Traefik 在前置层终结 HTTPS/WSS，请务必将路由规则设置为根域名 ``Host(`relay.example.com`)``（**切勿**限制为 ``Path(`/healthz`)``，否则 `/v1/relay/{id}` WebSocket 升级与 `/v1/self-hosted/*` 接口会返回 404）；后端服务协议使用明文 `http`、端口 `17690`；同时设置 `RELAY_TRUST_PROXY=true` 与 `RELAY_PUBLIC_URL=wss://relay.example.com`（可选 `RELAY_PROXY_TLS=true`），保留 `17690/udp` 端口映射以维持内置 STUN/P2P 打洞能力，并在 KuKu 远程客户端中填写 **`wss://relay.example.com`**：
>
> ```yaml
> services:
>   kuku-relay:
>     image: ghcr.io/kukuvm/kuku-relay:latest
>     restart: unless-stopped
>     ports:
>       - "17690:17690/udp" # 内置 STUN 与 P2P 打洞需要放行 UDP
>     environment:
>       RELAY_HOST: "0.0.0.0"
>       RELAY_PORT: "17690"
>       RELAY_MODE: "self-hosted"
>       KUKU_RELAY_KEY: "${KUKU_RELAY_KEY:?请先设置私有中继密钥}"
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
> 若在拉取 `ghcr.io/kukuvm/kuku-relay:latest` 时遇到 `unauthorized`（或本地存在过期 GHCR 凭证），请先尝试 `docker logout ghcr.io`，或直接使用上方 `scripts/docker-start.sh`（会自动降级为基于 SHA-256 校验静态二进制构建本地镜像，无需登录即可启动）。

---

## 版本升级指南（私有自建手动升级 & 社区贡献双签自动更新）

- **纯私有自建模式（`auto_update_enabled = false`）**：默认完全离线自治，绝不在后台联网检查或自动更新，版本升级完全由管理员按需执行 `upgrade.sh`。
- **社区贡献节点模式（默认 `auto_update_enabled = true`）**：内置云端控制面 + 离线冷密钥双重 Ed25519 签名校验、公开源域名白名单与逐跳 DNS 防 SSRF 锁定、会话无感排空与 2 次异常自动回滚 `.prev`；传入 `--no-auto-update` 或 `RELAY_AUTO_UPDATE=false` 即可在本地硬锁定关闭自动更新。

```bash
# 仅检查当前已装版本与 GitHub Releases 最新版本（不修改任何文件）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/upgrade.sh | bash -s -- --check

# 从 GitHub Releases 下载校验 SHA-256 后升级二进制，并平滑重启 systemd 服务
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/upgrade.sh | sudo bash
```

Docker 部署手动升级：

```bash
RELAY_PORT=17690 KUKU_RELAY_KEY=你的密钥 bash scripts/docker-start.sh --upgrade
```

---

## 卸载指南

### 1. 一键彻底卸载（systemd / 后台进程 / 二进制 / 配置 / Docker）

```bash
# 彻底卸载：停止并移除 systemd 服务、后台守护进程、二进制、/etc/kuku-relay、/var/lib/kuku-relay、kuku-relay 用户及同名 Docker 容器/卷
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/uninstall.sh | sudo bash

# 仅卸载程序与服务，保留配置文件与访问密钥（便于后续重装直接复用）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/uninstall.sh | sudo bash -s -- --keep-config

# 预览将要清理的项目而不做实际修改（--dry-run）；或追加 --purge 同步删除本地 Docker 镜像
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/uninstall.sh | sudo bash -s -- --dry-run

# 也可通过 install.sh --uninstall 触发同等清理
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --uninstall
```

### 2. Docker / Docker Compose 卸载

```bash
# 一键卸载 Docker 容器与命名数据卷 kuku-relay-state（追加 --keep-data 保留数据卷，追加 --purge-image 清理镜像）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --uninstall

# 或使用 Docker Compose / 原生 Docker 命令卸载
docker compose down -v
# 或：docker rm -f kuku-relay && docker volume rm kuku-relay-state
```

### 3. 手动分步卸载（systemd 部署）

```bash
sudo systemctl disable --now kuku-relay.service
sudo rm -f /etc/systemd/system/kuku-relay.service
sudo systemctl daemon-reload
sudo rm -rf /opt/kuku-relay /usr/local/bin/kuku-relay /usr/local/bin/kuku-relay.prev /etc/kuku-relay /var/lib/kuku-relay
sudo userdel kuku-relay 2>/dev/null || true
```

---

## 命令行参数与环境变量

| 参数 / 环境变量 | 说明 | 默认值 |
|---|---|---|
| `--port`, `-p` / `RELAY_PORT` | TCP 与 UDP 监听端口 | 随机空闲端口（`10000–50000`） |
| `--public-port` / `RELAY_PUBLIC_PORT` | 启动信息中显示的公网 NAT 映射端口 | 与 `--port` 相同 |
| `--bind <HOST:PORT>` | 显式指定监听地址 | `0.0.0.0:<port>` |
| `--key`, `-k` / `KUKU_RELAY_KEY` | 私有自建模式共享访问密钥（`8..=256` 字符） | 自动生成 `kuku_<32位十六进制>` |
| `--self-hosted` / `RELAY_MODE=self-hosted` | 强制以纯私有自建模式运行（严格忽略已保存的贡献状态文件及 `OFFICIAL_NODE_*` 环境变量） | 未配置贡献凭证时默认启用 |
| `--enroll-token` / `KUKU_ENROLL_TOKEN` | 社区贡献节点一次性注册令牌（兼容别名 `KUKU_ENROLLMENT_TOKEN`） | 未设置（纯私有自建模式） |
| `--cloud-url` / `KUKU_CLOUD_URL` | `--enroll-token` 注册目标 HTTPS 控制中心地址（兼容别名 `KUKU_CLOUD_BASE_URL`） | `https://control-remote.kukuvm.com` |
| `--state-file` / `RELAY_STATE_FILE` | 社区贡献模式节点凭证 `0600` 原子持久化文件路径 | `./kuku-relay-contributed.json` |
| `--auto-update[=BOOL]` / `RELAY_AUTO_UPDATE` | 社区贡献模式双重签名自动更新开关（私有自建模式恒为 `false`） | `true`（贡献模式）/ `false`（自建模式） |
| `--no-auto-update` | 本地硬锁定关闭自动更新（`local_auto_update_locked_off = true`，忽略云端开关） | `false` |
| `--public-ip` / `RELAY_PUBLIC_IP` | 启动信息中显示的公网 IP 或域名 | 自动探测本机出口 IP |
| `--public-url` / `RELAY_PUBLIC_URL` | 反向代理终结 TLS 时在启动信息与 `Import Code` 中输出的公网 `ws://` 或 `wss://` 地址（如 `wss://relay.example.com`） | 未设置 |
| `--proxy-tls` / `RELAY_PROXY_TLS` | 声明 TLS 由 Traefik/Caddy/Nginx 等反向代理终结 | `false` |
| `--pubkey` / `KUKU_RELAY_PUBKEY` | 可选 64 位十六进制 Ed25519 公钥指纹 | 未设置 |
| `--max-sessions` / `RELAY_MAX_SESSIONS` | 可选最大并发会话上限（`0` 表示无限制） | `0`（无限制） |
| `--max-connections` / `RELAY_MAX_CONNECTIONS` | TCP 连接上限，包含升级后的 WebSocket | `0`（无限制） |
| `--shutdown-grace` / `RELAY_SHUTDOWN_GRACE` | 停机等待已有会话结束的秒数（0～600） | `8` |
| `--tls-only` / `RELAY_TLS_ONLY` | TCP 端口只接收 TLS 连接，含健康检查 | 关闭 |
| `--tls-cert-dir` / `RELAY_TLS_CERT_DIR` | 可选 TLS 证书目录（自动识别 `fullchain.pem+privkey.pem` / `cert.pem+key.pem` / `tls.crt+tls.key` 等，每 30 秒零中断热更新） | 未设置 |
| `--tls-cert` / `RELAY_TLS_CERT` | 可选 TLS 证书 PEM 文件路径（需与 `--tls-key` 成对使用，支持 30 秒热更新） | 未设置 |
| `--tls-key` / `RELAY_TLS_KEY` | 可选 TLS 私钥 PEM 文件路径（需与 `--tls-cert` 成对使用） | 未设置 |
| `--trust-proxy` / `RELAY_TRUST_PROXY` | 是否信任本机/内网反代传入的 `X-Forwarded-For` | `false` |
| `--show-secrets` | 显式允许非交互启动输出密钥和导入码；不要用于日志采集环境 | 关闭 |
| `--tune-system` | Linux 下尝试调整主机级网络参数（含 BBR），影响其他程序 | 关闭 |
| `--keygen` | 生成一对 Ed25519 密钥 JSON 并退出 | — |
| `--version`, `-V` | 打印版本号并退出 | — |

---

## 从源码编译与测试

```bash
git clone https://github.com/kukuvm/kuku-relay.git
cd kuku-relay
cargo build --release --locked
cargo test --locked
```

## 社区致谢

感谢 **[LINUX DO](https://linux.do/)** 。

## 开源许可

[MIT](./LICENSE)
