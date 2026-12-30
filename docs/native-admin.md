# VPS 原生管理面板

使用 Docker 的用户请先按 [Docker 部署指南](docker.md) 选择模式；需要 [环境变量模板](../.env.docker.example) 时仅供新装复制。

Docker 和原生二进制共用内置面板，仅支持 `self-hosted`。每台 VPS 独立管理；
与 Cloudflare Worker 的账号、密钥、审计记录互不同步。默认不开启管理。

设置独立的 `KUKU_ADMIN_KEY` 后，按访问方式选择入口：

| `KUKU_ADMIN_MODE` | 管理员访问地址示例 | VPS 上的管理入口 |
| --- | --- | --- |
| `shared`（默认） | `https://relay.example.com/admin` | 沿用中继监听和 TLS 配置 |
| `ssh` | `http://127.0.0.1:17691/admin` | 仅回环，管理员通过 SSH 隧道访问 |
| `domain` | `https://admin.example.com/admin` | 本机 Caddy 终结 HTTPS，回源到回环 |
| `ip` | `https://203.0.113.10:17691/admin` | 独立 HTTPS，限制来源 IP |

**后面三种模式只在独立监听上提供 `/admin` 和 `/admin/api/*`。** 中继客户端仍用原地址和密钥，
不要把管理地址填进客户端。管理 HTTPS 不会把中继 WS 升级为 WSS。

## 部署准备与默认共享入口

1. 先确认 [Docker · GHCR](https://github.com/youfak/kuku-relay/actions/workflows/docker.yml) 已发布目标镜像，且 VPS 有读取权限。
   记录现有镜像摘要，保留原项目名、TCP/UDP 端口、证书和卷。生产环境建议先在一个节点验证。
2. 使用仓库 [Compose 示例](../docker-compose.yml)。自行维护 Compose 时，将以下字段合入原服务，
   **不要加入第二个 environment 块**。保留原有中继密钥、端口及其他必要配置。

```yaml
services:
  kuku-relay:
    image: "${KUKU_RELAY_IMAGE:-ghcr.io/youfak/kuku-relay:latest}"
    environment:
      RELAY_MODE: "self-hosted"
      KUKU_RELAY_KEY: "${KUKU_RELAY_KEY:?Set your private relay key}"
      KUKU_ADMIN_KEY: "${KUKU_ADMIN_KEY:-}"
      KUKU_ADMIN_TOTP_SECRET: "${KUKU_ADMIN_TOTP_SECRET:-}"
      KUKU_ADMIN_SESSION_SECONDS: "${KUKU_ADMIN_SESSION_SECONDS:-900}"
      KUKU_ADMIN_STATE_FILE: "/data/admin.json"
```

3. 在服务器本地用密码管理器或 `openssl rand -hex 32` 分别生成密钥，在私有 `.env` 中设置，禁止提交。
   `KUKU_ADMIN_KEY` 必须独立于中继密钥，32–256 个可见 ASCII 字符，不含空格，不使用设备密钥前缀。
   以前发到聊天或构建日志里的密码和密钥应更换。更换中继密钥后同步更新两端。不要公开包含密钥的导入码或完整 Compose 解析结果。
4. 可选 TOTP：在本地为**每台节点**创建独立的 Base32 秘密，如 `openssl rand 20 | base32`，
   将结果保存到验证器和 `KUKU_ADMIN_TOTP_SECRET`。密钥解码后 20–64 字节，SHA-1、6 位、30 秒。
   保持服务器时间同步，允许前后一档；进程内不重复接受同一步的验证码。会话有效期 60–3600 秒，默认 900 秒，
   不因刷新数据续期；登录凭证仅存在页面内存，退出、过期或重启后重新登录。登录失败受 IP 限制。
5. **默认共享入口的 TLS 配置**（使用独立入口请跳到[下节](#linux-vps-独立入口)）：
   中继建议使用 WSS；默认 `shared` 入口应在同一端口配置 HTTPS。
   直接部署证书可设置 `RELAY_TLS_CERT_DIR=/certs` 并只读挂载证书目录，建议同时启用 `RELAY_TLS_ONLY=true`。
   反向代理终结 TLS 时，设置 `RELAY_TRUST_PROXY=true`、`RELAY_PROXY_TLS=true`、`RELAY_PUBLIC_URL=wss://relay.example.com`，
   后端保持 `RELAY_TLS_ONLY=false`。仅允许可信代理访问回源 TCP 端口，覆盖转发来源地址及 `X-Forwarded-Proto: https`，
   保留原始 Host、路径、查询和 WebSocket Upgrade。不要记录鉴权头和查询密钥。建议限制管理路径来源。
   公网明文访问管理面或使用设备密钥会返回 403；本机直连回环只用于诊断。普通共享密钥仍兼容旧客户端，公网也应使用 WSS。
6. **仅默认共享入口**：按 [升级和回滚说明](../README.zh-CN.md) 在原 Compose 项目执行检查和升级。更新会短暂断开现有连接。
   首次访问 `https://relay.example.com/admin`，检查版本、连接数、收发速率。只变更环境变量且摘要没变时，
   用固定的镜像摘要执行 `docker compose up -d --no-deps --wait kuku-relay` 使配置生效。

## Linux VPS 独立入口

保留上述管理员密钥、可选 TOTP 和状态文件。下列三组选一组，Docker 写入项目的私有 `.env`，
原生服务写入 `/etc/kuku-relay/admin.env`。请替换示例地址、域名和邮箱。
`KUKU_ADMIN_PORT` 默认 `17691`，需与中继和其他服务错开。`domain` 和 `ssh` 只允许回环地址，
默认 `127.0.0.1`。切换模式时移除上一组专用变量。独立入口缺少 `KUKU_ADMIN_KEY`
或配置不合法时，服务会拒绝启动，不会自动退回 `shared`。

### SSH 隧道：无需域名或公网管理端口

```dotenv
KUKU_ADMIN_MODE=ssh
KUKU_ADMIN_BIND=127.0.0.1
KUKU_ADMIN_PORT=17691
```

只允许回环监听，不要给 17691 配置公网转发。按下方步骤启动服务后，在**管理员电脑**执行：

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:17691:127.0.0.1:17691 ops@203.0.113.10
```

保持 SSH 会话，在同一台电脑打开 `http://127.0.0.1:17691/admin`。跨主机流量由 SSH 加密，
面板仍需管理员凭据。若本地端口被占用，只改 `-L` 中第一个端口和浏览器地址。结束时按 Ctrl+C。

### 域名：本机反代和自动续签

```dotenv
KUKU_ADMIN_MODE=domain
KUKU_ADMIN_DOMAIN=admin.example.com
KUKU_ACME_EMAIL=ops@example.com
KUKU_ADMIN_BIND=127.0.0.1
KUKU_ADMIN_PORT=17691
```

将专用域名的 A 记录指向 VPS；只有 IPv6 同样可达时才添加 AAAA。域名只填主机名，
不含协议、端口或路径。使用随附 Caddy 时，确保 TCP 80/443 可从公网访问，UDP 443 供 HTTP/3 使用；
保留 Caddy 的 `/data` 卷以便自动申请和续签证书。浏览器访问 `https://admin.example.com/admin`，
不对外开放 17691。也可按下文 IP 模式的格式设置 `KUKU_ADMIN_IP_ALLOWLIST`，限制访问面板的客户端来源。

若宿主机已有代理占用 80/443，**不要再启动第二个监听相同端口的 Caddy**。
在原生部署中可把管理虚拟主机合入现有本机代理：HTTPS 请求原样保留路径，
转发到 `http://127.0.0.1:17691`；设置 `Host: admin.example.com` 和
`X-Forwarded-Proto: https`，用单个真实客户端 IP **覆盖** `X-Forwarded-For`，
不要追加来访者提供的转发链。此入口不靠中继的 `RELAY_TRUST_PROXY` 开启。

**可选：给中继另加 WSS 域名。** 仅在 `domain` 模式下追加：

```dotenv
KUKU_RELAY_DOMAIN=relay.example.com
RELAY_TLS_ONLY=false
```

中继域名必须与管理域名不同，同样解析到此 VPS。Caddy 自动管理两个域名的证书，
只把中继域名下的 `/v1/*` 和 `/healthz` 转发到 `127.0.0.1:17690`（默认）。
本机 HTTP 回源不需要 `RELAY_TRUST_PROXY=true`。使用 `https://relay.example.com/healthz`
验证，再将客户端地址设为 **`wss://relay.example.com`**，不要附加 `:17690`。
原有 `ws://203.0.113.10:17690` 仍是明文；若只想保留 WSS，可在防火墙拦截外部直连的中继 TCP，
但要保留本机回源和原有 UDP 放行规则。中继 UDP 不走 Caddy。

### IP 直连：独立证书和来源白名单

```dotenv
KUKU_ADMIN_MODE=ip
KUKU_ADMIN_BIND=0.0.0.0
KUKU_ADMIN_PORT=17691
KUKU_ADMIN_IP_ALLOWLIST=198.51.100.24,192.0.2.64/28
```

1. 白名单必填，填**管理员访问 VPS 时的出口 IP**，不是服务器地址。以逗号分隔单个 IPv4、IPv6 或
   CIDR，禁止 `/0`。默认绑定 `0.0.0.0` 监听 IPv4；访问 IPv6 时选用本机 IPv6 监听地址。
   在云安全组和主机防火墙也只允许这些来源访问管理 TCP 端口。若客户端出口经常变化，优先用 SSH。
2. 证书的 SAN 必须含实际访问的 **IP Address**（示例 `203.0.113.10`），只有 DNS 名或 CN 不够。
   将 PEM 证书链 `fullchain.pem` 和对应私钥 `privkey.pem` 放在同一专用目录。
   允许运行用户读取文件、遍历目录，不要把私钥开放给所有用户。容器内要能解析证书文件，
   避免链接到挂载目录外的符号链接。续期后替换文件，服务每 30 秒检查并热加载；
   直连模式本身不签发或续签证书。
3. 按部署方式再加一行，**不要两行都填**：
   - Docker：`KUKU_ADMIN_CERT_HOST_DIR=/etc/kuku-relay/admin-certs`，填写宿主机绝对路径。
     脚本只读挂载为 `/admin-certs`，自动设置容器内 `KUKU_ADMIN_TLS_CERT_DIR`。确保非 root 用户 `kuku` 可读。
   - 原生：`KUKU_ADMIN_TLS_CERT_DIR=/etc/kuku-relay/admin-certs`，确保服务用户 `kuku-relay` 可读。
4. 若由私有 CA 签发，经可信渠道核验根证书指纹后，把**根 CA 证书**导入管理员电脑的系统或浏览器
   受信任根证书库。勿分发 CA 私钥。可先在获准电脑上单次验证：

```bash
curl --cacert ./admin-root-ca.pem -fsS -o /dev/null -w '%{http_code}\n' https://203.0.113.10:17691/admin
```

预期返回 `200`。证书校验失败时检查 IP SAN、证书链和有效期，不要跳过验证。

### Docker：应用独立入口

[管理脚本](../scripts/admin-compose.sh) 将 [独立入口配置](../docker-compose.admin.yml) 叠加在
仓库的 `docker-compose.yml` 上。要求 Linux 原生 Docker Engine（非 Desktop、非 rootless）、
Compose ≥ 2.24.4、Bash、Python 3 和 `flock`。

**该方案显式使用宿主机网络，不再有 Docker 端口映射或网桥隔离。** 默认仍用 17690/TCP（WS/WSS）
和 17690/UDP。叠加配置将实际监听的 `RELAY_PORT` 设为 `RELAY_PUBLIC_PORT`（默认 17690）。
例如原先端口映射为 `19000:17690`，切换后直接监听宿主机 19000，而非 17690。
切换前检查宿主机端口、云安全组、防火墙及上游 NAT 的 TCP/UDP 转发。
依赖容器名回源的网桥代理需要调整；中继若信任反代，必须先限制回源 TCP 端口的来源。
宿主机已有代理占用 80/443 时，可直接选择 SSH 或 IP 模式。

在原项目目录、原 Compose 项目名下操作，保留原数据卷。先将 `.env` 的 `KUKU_RELAY_IMAGE`
固定到已支持独立入口的版本或摘要，再执行：

```bash
docker compose pull kuku-relay
bash scripts/admin-compose.sh check
bash scripts/admin-compose.sh up
bash scripts/admin-compose.sh status
```

`check` 检查配置，不启动服务；`up` 检查本地中继镜像是否支持独立入口，
停止旧的 `admin-caddy` 后部署中继，仅在域名模式下重建 Caddy。重建时管理页面和可选 WSS 会短暂中断。
切换、升级和回退时使用同一套命令，回退时指定之前支持独立入口的镜像摘要并恢复匹配的配置。
不要用普通 `docker compose up` 或 `docker-manage.sh update` 覆盖这套配置：基础文件只传入入口模式，
不包含专用网络、代理和证书挂载，单独启动会导致服务不可用。

### 原生：使用 systemd 启动

新版安装脚本在自建模式下额外读取可选的 `/etc/kuku-relay/admin.env`，重装时不会重写这个文件。
由管理员维护该文件（仅 root 可读），每行一个 `名称=值`，填写上述管理变量，
建议显式指定 `KUKU_ADMIN_STATE_FILE=/var/lib/kuku-relay/admin.json`。
使用旧服务单元时先确认它有相应的 EnvironmentFile 配置。更改后重启服务才生效。
域名模式下需另行配置同机 HTTPS 代理；`KUKU_ACME_EMAIL` 用于 Caddy，不会让原生中继自动启动代理。

如使用仓库的 [Caddyfile](../deploy/admin/Caddyfile)，将其部署到 `/etc/caddy/Caddyfile`，
在 **Caddy 服务**中单独设置
`KUKU_ADMIN_DOMAIN`、`KUKU_ADMIN_PORT` 和 `KUKU_ACME_EMAIL`。需要 WSS 时，将
[中继站点片段](../deploy/admin/relay.caddy) 放在 `/etc/caddy/relay/relay.caddy`，
并给 Caddy 设置同一 `KUKU_RELAY_DOMAIN` 和 `RELAY_PUBLIC_PORT`（这里填中继在本机实际监听的端口）。
不要把含密钥的 `admin.env` 整份传给 Caddy。检查配置后重启对应服务：

```bash
sudo systemctl restart kuku-relay.service
sudo systemctl is-active kuku-relay.service
# 仅使用本机 Caddy 时
sudo systemctl restart caddy.service
```

### 验收和回退

- 先确认 `ss -lntup` 的监听地址符合预期，尤其是 SSH 和域名模式下的回环地址。
  从允许的入口打开面板、登录并查看状态；IP 模式再从未获准的网络确认访问被拒绝。
- 通过旧中继地址验证 `/healthz` 和实际客户端连接；访问原地址的 `/admin` 应不再得到面板。
  容器健康检查只检查中继，不能代替面板、证书或白名单测试。
- 回到 `shared` 前，先确认原中继入口的 HTTPS 和访问控制仍有效，停止独立的管理代理，
  恢复先前的配置、网络和镜像，保留管理密钥及状态卷。原生服务移除独立入口专用变量后重启。
  切回共享监听不等于关闭管理；移除管理密钥会影响设备授权策略。

Docker 从 `domain` 回到普通 Compose 时，在**修改原 `.env` 之前**先停止该代理。
如果还使用可选 WSS，这也会停掉对应入口，需提前安排客户端切换。

```bash
docker compose -f docker-compose.yml -f docker-compose.admin.yml --profile domain stop admin-caddy
```

## 授权和流量

- 每个节点最多 128 个设备授权。新密钥仅在签发或轮换时显示，分别交给对应客户端，不要给客户端管理员密钥。
  可绑定客户端的 Ed25519 公钥（小写 64 位十六进制）；绑定后客户端需要支持 `X-Kuku-Device-Proof`。
  设备标签是本地管理标识，并非远程设备识别码。
- 验证所有端都可用设备密钥接入后，再启用“仅设备密钥”。共享密钥仍然允许时，任何知道共享密钥的人均可用它另行连接。
  关闭管理功能会恢复共享密钥模式；不要通过移除管理员密钥来执行设备封禁。
- 有效期 0 为长期，最长 365 天。轮换过渡期最多 24 小时，且不超过原有效期，只保留上一代。
  撤销、封禁或过期会终止对应信令、待命和已配对的中继连接。已脱离中继的 P2P 直连不受中继控制。
- 并发按设备的信令、WebSocket 通道和 HTTP 隧道计数，非远控窗口数。视频等子通道另占连接，建议先设为 0（不限）。
  双向中继和 UDP 共享设备速率预算，单位 kbps，0 不限。排队过久的帧会终止转发，超额 UDP 包丢弃。
  更改限制会要求受影响通道重连。设备密钥不开放独立测速下载/上传与旧式裸流接口。
- 在线列表取最近 40 秒内登记的设备，最多显示 128 条，不等于已授权列表。按需刷新，首次没有速率基线。
  流量指进程中继字节，非网卡计费流量；Linux 的 CPU 为进程占系统总算力的比例，内存为 RSS。
- 管理状态含密钥摘要、授权和最近 100 条审计，失败登录按分钟合并。容器默认位于 `/data/admin.json`，
  原生程序默认使用工作目录下的 `data/admin.json`。必须让服务用户有目录写权限，禁止多实例共享写入。
  状态损坏时拒绝启动，不自动清空。回滚脚本只回滚镜像，不恢复配置或数据；旧官方版不执行新设备策略，
  回退前先隔离访问并核对共享密钥。
