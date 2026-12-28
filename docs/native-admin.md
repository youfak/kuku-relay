# VPS 原生管理面板

Docker 和原生二进制共用同一个管理模块，不需要部署额外的 Web 服务。
仅自建模式支持。每台 VPS 独立管理；与 Cloudflare Worker 的账号、密钥、审计记录互不同步。
未设置管理员密钥时不挂载管理路由，普通共享密钥中继按原方式运行。

## 首次部署或从官方容器迁移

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
5. 使用 HTTPS/WSS。直接部署证书可设置 `RELAY_TLS_CERT_DIR=/certs` 并只读挂载证书目录，建议同时启用 `RELAY_TLS_ONLY=true`。
   反向代理终结 TLS 时，设置 `RELAY_TRUST_PROXY=true`、`RELAY_PROXY_TLS=true`、`RELAY_PUBLIC_URL=wss://relay.example.com`，
   后端保持 `RELAY_TLS_ONLY=false`。仅允许可信代理访问回源 TCP 端口，覆盖转发来源地址及 `X-Forwarded-Proto: https`，
   保留原始 Host、路径、查询和 WebSocket Upgrade。不要记录鉴权头和查询密钥。建议限制管理路径来源。
   公网明文访问管理面或使用设备密钥会返回 403；本机直连回环只用于诊断。普通共享密钥仍兼容旧客户端，公网也应使用 WSS。
6. 按 [升级和回滚说明](../README.zh-CN.md) 在原 Compose 项目执行检查和升级。更新会短暂断开现有连接。
   首次访问 `https://relay.example.com/admin`，检查版本、连接数、收发速率。只变更环境变量且摘要没变时，
   用固定的镜像摘要执行 `docker compose up -d --no-deps --wait kuku-relay` 使配置生效。

## 使用 systemd 安装的原生程序

新版安装脚本在自建模式下额外读取可选的 `/etc/kuku-relay/admin.env`，重装时不会重写这个文件。
由管理员维护该文件（仅 root 可读），每行一个 `名称=值`，填写上述管理变量，
建议显式指定 `KUKU_ADMIN_STATE_FILE=/var/lib/kuku-relay/admin.json`。
使用旧服务单元时先确认它有相应的 EnvironmentFile 配置。更改后重启服务才生效。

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
