# Docker 自建中继部署指南

本指南适用于 Linux VPS 上的 `self-hosted` 节点。**已有节点先看[迁移](#从官方镜像迁移)，不要覆盖原 `.env`。** 新装按需求选择一条路线：

- 只要中继或已有 HTTPS 代理：[普通 Compose](#普通-compose)。
- 只让运维人员经 SSH 管理：[独立管理入口](#独立管理入口) → [SSH 隧道](#ssh-隧道)，不开放管理端口。
- 有固定管理员出口和 IP 证书：[独立管理入口](#独立管理入口) → [IP 直连](#ip-直连)。
- 需要自动签发证书或给中继增加 WSS：[独立管理入口](#独立管理入口) → [域名和 Caddy](#域名和-caddy)。

管理端与中继客户端使用不同的地址和凭据。**只开管理 HTTPS 不会加密原有 WS，也不会替换 UDP。**

## 准备镜像和配置

1. 在 [Docker · GHCR](https://github.com/youfak/kuku-relay/actions/workflows/docker.yml) 查看目标提交的发布结果。
   镜像 `ghcr.io/youfak/kuku-relay` 支持 Linux amd64、arm64。`latest`、
   `v<四段版本>`、`sha-<完整提交 SHA>` 是标签；要复现同一构建，用发布摘要中的
   `ghcr.io/youfak/kuku-relay@sha256:<64位十六进制摘要>` 替换 `KUKU_RELAY_IMAGE`。
   构建成功不会自动更新 VPS。
2. 使用支持 `up --wait` 的 Docker Compose v2 或更新版本、Bash、Python 3 和 `flock`。
   普通模式的检查和更新还需 Buildx。以下命令均在仓库根目录运行，示例地址、域名和邮箱需替换。

```bash
# 仅新装；已有项目沿用原目录
git clone https://github.com/youfak/kuku-relay.git &&
cd kuku-relay &&
docker compose version &&
# 遇到已有文件或符号链接时停止，改为手工合并
(umask 077; set -C; test ! -e .env && test ! -L .env && cat .env.docker.example > .env)
```

用本地编辑器填写私有 `.env`，每个变量只写一次；无需 `source .env`。Shell 已导出的同名变量会覆盖文件值。
[模板](../.env.docker.example)故意留空密钥，直接启动会报错。新装用密码管理器生成
`KUKU_RELAY_KEY`（建议 64 位随机十六进制字符），由主控端和被控端保密使用。
不要把密钥、导入码、完整 `docker inspect`、`docker compose config` 输出或未经筛选的日志贴到工单。

## 普通 Compose

保留 `KUKU_ADMIN_MODE=shared`，不需要面板就让 `KUKU_ADMIN_KEY` 和 `KUKU_ADMIN_TOTP_SECRET` 留空。
[基础配置](../docker-compose.yml)默认映射宿主机 `17690/TCP+UDP` 到容器 `17690/TCP+UDP`。
在云安全组、主机防火墙和上游 NAT 同时处理这两种协议。
例如要发布宿主机 19000 并保持容器端口不变，设置 `RELAY_PUBLIC_PORT=19000`、`RELAY_PORT=17690`。

**在启动前选择中继连接方式：**

- **直接 WS**：模板默认值即可。客户端填 `ws://203.0.113.10:17690`。这是明文入口，仅在可信网络使用；公网优先 WSS。
- **原生 WSS**：在基础文件中同时取消 `RELAY_TLS_CERT_DIR: "/certs"` 和
  `- ./certs:/certs:ro` 的注释。将域名证书链 `fullchain.pem` 和私钥 `privkey.pem`
  放到宿主机 `./certs/`，确保容器内非 root 用户 `kuku` 可读。域名解析到 VPS，客户端填
  `wss://relay.example.com:17690`。所有客户端切换完成后再设 `RELAY_TLS_ONLY=true`，否则原 WS 会中断。
  证书由你续期，中继每 30 秒检测更新。
- **现有代理终结 HTTPS/WSS**：在 `.env` 设置下列字段，客户端填 `wss://relay.example.com`。

```dotenv
RELAY_PUBLIC_URL=wss://relay.example.com
RELAY_PROXY_TLS=true
RELAY_TRUST_PROXY=true
RELAY_TLS_ONLY=false
```

端口显示规则：显式 `RELAY_PUBLIC_URL` 优先，也接受 `https://` 并转换为 `wss://`。
没有指定公网 URL 且 `RELAY_PROXY_TLS=true` 时，只有留空 `RELAY_PUBLIC_PORT` 才会自动按 443 显示；
模板中的 17690 是显式端口。自定义外部 HTTPS 端口时可填 `RELAY_PUBLIC_URL=wss://relay.example.com:8443`。
上述字段不会替你开通 HTTPS、签发证书或配置转发。

使用现有代理时，公网 TCP 443 归代理；**不要把 `RELAY_PUBLIC_PORT` 改为 443**。
宿主机代理可将基础文件的 TCP 映射改为 `127.0.0.1:17690:17690/tcp`，回源
`http://127.0.0.1:17690`；同网桥代理可走 `http://kuku-relay:17690` 并取消公网 TCP 映射。
仅信任受控代理，覆盖来源 IP 和 `X-Forwarded-Proto: https`，保留 Host、完整路径、查询和 WebSocket Upgrade。
代理需覆盖 `/v1/*` 和 `/healthz`；启用共享面板时另转发并限制 `/admin` 与 `/admin/*`。
保留原有 UDP 映射。若还需公网直连旧 WS，优先选下文的独立双域名方案，而非公开可信代理的回源端口。

**可选共享面板**：先配置 HTTPS，再按[登录与授权](#登录与授权)设置管理密钥。
面板与中继共用监听，例如 `https://relay.example.com:17690/admin`（原生 TLS）
或 `https://relay.example.com/admin`（现有代理）。公网明文管理请求会被拒绝。

```bash
docker compose config --quiet &&
bash scripts/docker-manage.sh check &&
bash scripts/docker-manage.sh update &&
docker compose ps kuku-relay
```

首次看到 `No previous Compose container found.` 属正常情况；迁移时请把检查和更新分开执行，若未找到原容器，先核对项目名。
成功后执行[验收](#验收)。

## 从官方镜像迁移

从 `ghcr.io/kukuvm/kuku-relay:latest` 迁移时，先保留原接入方式，验收通过后再增加面板或 WSS。
重建容器会短暂断连，先选一个节点和维护窗口。以下只读取非敏感字段：

```bash
name=kuku-relay    # 换成原容器名
docker inspect -f '{{.Config.Image}} {{.Image}} {{index .Config.Labels "com.docker.compose.project"}} {{index .Config.Labels "com.docker.compose.service"}}' "$name"
docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Type}} {{.Name}} {{.Source}}{{end}}{{end}}' "$name"
docker image inspect -f '{{json .RepoDigests}}' "$(docker inspect -f '{{.Image}}' "$name")"
docker port "$name"
```

1. 备份原 Compose、私有 `.env`、证书和一致的 `/data` 卷快照，记录原镜像 ID 和摘要。
   保留原中继密钥、反代、端口、资源限制和挂载；不要执行 `down -v`，也不要让两个实例同时写同一卷。
2. **原来由 Compose 管理**：在原目录、原项目名下操作，必要时在 `.env` 指定原 `COMPOSE_PROJECT_NAME`。
   比对[基础文件](../docker-compose.yml)，保留原服务名 `kuku-relay`，
   `KUKU_RELAY_CONTAINER`、`KUKU_RELAY_VOLUME` 分别填写原容器名和实际命名卷名（可能带项目前缀）。
   将镜像行改成 `image: "${KUKU_RELAY_IMAGE:-ghcr.io/youfak/kuku-relay:latest}"`，在 `.env` 中选择新镜像。
   在已有 `environment:` 内合入所需变量映射；只编辑 `.env` 不会自动把新字段传进容器。
3. [docker-manage.sh](../scripts/docker-manage.sh)需要单服务 Compose 文件和命名卷。
   原文件若不是 `docker-compose.yml`，用 Shell 变量 `KUKU_RELAY_COMPOSE_FILE` 指向绝对路径，
   所有普通 Compose 命令也用同一 `-f`。先单独执行 `bash scripts/docker-manage.sh check`，
   确认识别到旧容器后再执行 `bash scripts/docker-manage.sh update`。
   多服务、自定义服务名、绑定目录等部署应沿用原编排方式更新，勿直接套用模板。
4. **原来是非 Compose 容器**：不要用 Compose 接管同名容器。
   [docker-start.sh](../scripts/docker-start.sh) 不读取 Compose 的 `.env`。
   仅在原设置全部可由脚本表达、原 `/data` 为命名卷时使用。通过私密环境注入原 `KUKU_RELAY_KEY`，
   设置镜像、容器名、卷名及原有端口、证书、代理等参数后，执行：

```bash
bash scripts/docker-start.sh --self-hosted --pull --upgrade
```

非 Compose 脚本的 `--port` 同时设置宿主机和容器监听；`--public-port` 只描述对外地址。
它不会复制旧环境或自定义挂载。新装独立容器时去掉 `--upgrade`。
需要独立管理入口时请规划迁移到下文的 Linux Compose 方案。

## 独立管理入口

要求**原生 Linux Docker Engine，非 Desktop、非 rootless，Compose ≥ 2.24.4**。
[脚本](../scripts/admin-compose.sh)合并[独立配置](../docker-compose.admin.yml)和基础文件，
改用宿主机网络，移除端口映射。中继直接监听 `RELAY_PUBLIC_PORT`：
若原来是 `19000:17690`，现在监听宿主机 19000，TCP 和 UDP 都要保留。
切换前重新检查防火墙、端口占用以及依赖网桥服务名的代理；原有回环映射不再限制公网来源。

在 `.env` 固定支持 `KUKU_ADMIN_MODE` 的镜像摘要，保留原中继密钥，
按[登录与授权](#登录与授权)填写独立管理密钥。以下三组选一组，其他组专用字段留空。
管理端口不得与中继冲突。配置完成后执行[应用独立配置](#应用独立配置)，再打开管理地址。

### SSH 隧道

```dotenv
KUKU_ADMIN_MODE=ssh
KUKU_ADMIN_BIND=127.0.0.1
KUKU_ADMIN_PORT=17691
```

不配置白名单，不开放公网 17691。启动后在**管理员电脑**执行并保持连接：

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:17691:127.0.0.1:17691 ops@203.0.113.10
```

浏览器打开 `http://127.0.0.1:17691/admin`。若本地端口冲突，只改 `-L` 中第一个端口和浏览器端口。

### IP 直连

```dotenv
KUKU_ADMIN_MODE=ip
KUKU_ADMIN_BIND=0.0.0.0
KUKU_ADMIN_PORT=17691
KUKU_ADMIN_IP_ALLOWLIST=198.51.100.24,192.0.2.64/28
KUKU_ADMIN_CERT_HOST_DIR=/etc/kuku-relay/admin-certs
```

- 必填白名单是**管理员出口 IP**，不是 VPS 地址。支持逗号分隔的 IP 或 CIDR，禁止 `/0`。
  示例监听 IPv4。安全组和主机防火墙也只对这些来源开放 TCP 17691。
- 目录必须是宿主机已存在的绝对路径，内含 `fullchain.pem`、`privkey.pem`。
  证书 SAN 必须包含实际访问的 IP Address。脚本只读挂载到 `/admin-certs`，文件和目录需让
  `kuku` 可读、可遍历，避免指向挂载目录外的链接。自行续期，服务每 30 秒检查更新。
- 打开 `https://203.0.113.10:17691/admin`。私有 CA 需先核验并信任根证书；勿跳过证书校验。

### 域名和 Caddy

```dotenv
KUKU_ADMIN_MODE=domain
KUKU_ADMIN_BIND=127.0.0.1
KUKU_ADMIN_PORT=17691
KUKU_ADMIN_DOMAIN=admin.example.com
KUKU_ACME_EMAIL=ops@example.com
```

域名只填主机名，A 记录直指 VPS；IPv6 同样可达才加 AAAA。开放 TCP 80/443 供 Caddy
签发、续期和提供 HTTPS，UDP 443 可用于 HTTP/3。不要公开 17691。若已有代理占用 80/443，
改选 SSH 或 IP。保留 Caddy 的数据卷。可选 `KUKU_ADMIN_IP_ALLOWLIST`，格式同 IP 直连。
[管理站点](../deploy/admin/Caddyfile)只代理 `/admin` 和 `/admin/*` 到回环管理端口。
浏览器访问 `https://admin.example.com/admin`。

**可选：再开一个中继域名。** 仅在 `domain` 模式填写以下字段。
第二个域名同样解析到 VPS，必须与管理域名不同。下例使用随附 Caddy，不依赖其他代理：

```dotenv
KUKU_RELAY_DOMAIN=relay.example.com
RELAY_PUBLIC_URL=
RELAY_TLS_ONLY=false
RELAY_TRUST_PROXY=false
RELAY_PROXY_TLS=false
```

[中继站点](../deploy/admin/relay.caddy)在公网 443 终结 TLS，把 `/v1/*` 和 `/healthz`
转到 `http://127.0.0.1:17690`（默认）。显式 `RELAY_PUBLIC_URL` 优先于自动推导的地址。
新客户端填 **`wss://relay.example.com`，不加 `:17690`**。
保留原 TCP/UDP 放行规则和共享密钥时，原客户端仍可用 `ws://203.0.113.10:17690` 和 UDP。
旧 WS 仍是明文；全部迁移后可限制外部直连 TCP，但要保留本机 HTTP 回源和中继 UDP。
Caddy 不转发中继 UDP。

### 应用独立配置

```bash
bash scripts/admin-compose.sh check &&
docker compose pull kuku-relay &&
bash scripts/admin-compose.sh up &&
bash scripts/admin-compose.sh status
```

`check` 只检查配置；`up` 要求本地已有目标中继镜像，检查镜像能力后先停止旧管理代理，
再启动中继，仅 `domain` 重建 Caddy。**不要用普通 `docker compose up` 或 `docker-manage.sh update`
替代**，否则会漏掉专用网络和动态挂载。配置重建可能短暂中断服务。

## 登录与授权

- `KUKU_ADMIN_KEY` 为每台节点单独生成，32–256 个可见非空格 ASCII 字符，
  不得等于中继密钥，也不能以 `krd_`、`krb_` 开头。它是管理登录凭据，不是客户端 Access Key。
- 可选 `KUKU_ADMIN_TOTP_SECRET`：将同一个新 Base32 秘密存入验证器和私有配置。
  解码后 20–64 字节，SHA-1、6 位、30 秒；保持服务器与手机时间同步。此字段不是临时六位码。
- 应用配置后在对应 `/admin` 页面输入管理密钥和已启用的动态码，检查版本、连接和流量。
  会话默认 900 秒，允许 60–3600 秒。退出、过期或服务重启后重新登录。
- 授权和审计默认保存在 `/data/admin.json`。先验证所有客户端均可使用设备密钥，再启用“仅设备密钥”；
  移除管理密钥会影响授权策略。详见[管理面板与设备授权](native-admin.md)。

## 验收

以下探测不提交凭据，只打印 HTTP 状态码。按实际协议和端口替换地址；SSH 隧道命令在管理员电脑执行。

```bash
# 在 VPS 上：默认直连中继应返回 200；独立管理模式下，中继的 /admin 应返回 404
curl -sS --max-time 5 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:17690/healthz
curl -sS --max-time 5 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:17690/admin

# 在允许的管理员电脑上：按需替换为 SSH、IP 或共享模式地址
admin=https://admin.example.com
curl -sS --max-time 5 -o /dev/null -w '%{http_code}\n' "$admin/admin"             # 200
curl -sS --max-time 5 -o /dev/null -w '%{http_code}\n' "$admin/admin/api/status"  # 401，未登录

# 仅双域名模式：中继域名健康检查 200，管理路径 404
curl -sS --max-time 5 -o /dev/null -w '%{http_code}\n' https://relay.example.com/healthz
curl -sS --max-time 5 -o /dev/null -w '%{http_code}\n' https://relay.example.com/admin
```

原生 TLS-only 用与证书匹配的 HTTPS 地址测试。再从未获准网络确认白名单生效。
容器 `healthy` 只验证本地中继，不代表证书、面板、WebSocket 或 UDP 正常。
用主控端和被控端完成一次真实连接，分别核对旧地址、新 WSS 和 UDP/STUN 是否可达。

## 升级和回滚

每次变更前备份配置和数据、记录运行镜像摘要与 ID。镜像回滚不会恢复配置和数据。
回到官方旧版本前先隔离访问，核对共享密钥和旧版兼容性；旧版不执行本分支设备策略。

**普通 Compose**：先选择目标标签或摘要，再在原项目运行：

```bash
bash scripts/docker-manage.sh check    # 访问仓库比对摘要，不拉取、不替换
bash scripts/docker-manage.sh update   # 确认目标后执行
```

`update` 按摘要拉取并检查版本，替换前将旧镜像保留为 `kuku-relay-rollback:<容器名>`，
健康失败时尝试恢复。需要手动退回且本地保留镜像仍在时，执行 `bash scripts/docker-manage.sh rollback`。
该命令离线使用本地镜像，仍需镜像支持版本探测和健康检查；旧版不兼容时用原部署文件和已记录的旧镜像恢复。
脚本不会改写 `.env`，回退后同步固定目标引用。**只改配置且镜像未变**时，固定当前摘要后用
`docker compose up -d --no-deps --wait kuku-relay` 应用，不要只运行 `update`。

**独立管理**：`check` 不检查远端更新。对照发布摘要和运行镜像，更新 `.env` 的目标摘要后
重复[应用独立配置](#应用独立配置)。没有自动健康回滚；失败时恢复匹配配置及上一个支持独立入口的摘要，
重复相同步骤。镜像已在本地时可跳过拉取。若从 `domain` 退回普通 Compose，
在修改 `.env` **之前**先停管理代理（附加的 WSS 也会停止），再恢复原网络、配置和镜像：

```bash
docker compose -f docker-compose.yml -f docker-compose.admin.yml --profile domain stop admin-caddy
```

**非 Compose**：核对运行镜像与发布摘要，升级或手动退回均指定目标 `KUKU_RELAY_IMAGE`，
重新传入全部原始参数并执行 `docker-start.sh --upgrade`。健康失败会尝试重启原容器；
成功后不保留旧容器，须另存原镜像引用和参数。

## 排障

如果 `.env` 已更新但面板不生效，先检查**容器内**的变量是否存在。以下只显示状态，不打印密码：

```bash
docker exec kuku-relay sh -c '
  echo "mode=$RELAY_MODE admin=${KUKU_ADMIN_MODE:-shared}"
  for flag in "${KUKU_RELAY_KEY:+relay}" "${KUKU_ADMIN_KEY:+admin}" "${KUKU_ADMIN_TOTP_SECRET:+totp}"; do
    if [ -n "$flag" ]; then echo "$flag: configured"; fi
  done
'
```

自定义容器名时替换 `kuku-relay`。修改 `.env` 后只执行 `docker restart` 不会应用新环境变量；
请按上文所选部署方式重建服务。

- **拉取失败**：确认 [GHCR 包](https://github.com/users/youfak/packages/container/kuku-relay)可读、
  工作流已发布该标签。私有包需有 `read:packages` 权限，经 `docker login ghcr.io --username USER --password-stdin`
  从密钥管理器提供令牌，不要把令牌写进命令行。
- **启动失败或端口冲突**：用 `ss -lntup` 核对监听，检查宿主机网络、卷写权限、证书读权限和镜像版本。
  `/data/admin.json` 损坏时从受保护备份恢复，不要清空授权状态。
- **管理返回 403/404**：检查入口、HTTPS、出口 IP 和代理头。域名模式不能用回源地址代替管理域名；
  独立模式在中继端口返回 404 是预期隔离。登录失败检查密钥类型、时间同步和验证码是否已使用。
- **证书未签发或 502**：检查 A/AAAA、TCP 80/443、Caddy 数据卷、管理回环端口及中继实际监听端口。
  使用双域名时确认 `RELAY_TLS_ONLY=false` 并通过脚本重建代理。
- **健康正常但客户端连不上**：核对 WS/WSS、端口、两端密钥、`/v1/*` 路由与 Upgrade。
  打洞异常单独检查中继 UDP 放行和 NAT；仅开放 Caddy 的 UDP 443 不够。

返回[中文说明](../README.zh-CN.md)。
