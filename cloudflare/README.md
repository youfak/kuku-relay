# 不租 VPS：用 Cloudflare 免费额度部署 KuKu 私有 WSS / HTTPS 中继

这是独立的 Workers 实现，不需要运行 Rust 服务、购买域名、开放端口或配置证书。适合少量设备、间歇远控。**请在 Cloudflare 中选择 Workers Free**，部署脚本不会更改套餐，也不会为付费账号设置消费上限。

## 一键部署（推荐，无需命令行）

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/youfak/kuku-relay/tree/main/cloudflare)

1. 点击按钮，登录 Cloudflare，按提示连接 GitHub 或 GitLab。选择账号、仓库名和未被占用的 Worker 名。Cloudflare 会将本项目的 `cloudflare/` 子目录作为新仓库的根目录。
2. 在 **Secrets** 中填写并保存 `KUKU_RELAY_KEY`（8～256 个 UTF-8 字节，建议用密码管理器生成至少 32 位随机密钥）。不要放进代码、URL 或普通明文变量。
3. 确认部署命令为 `npm run deploy`，保留 Durable Objects 绑定，点击 **Deploy**。Wrangler 按配置创建两个 SQLite Durable Object 类并应用迁移，不需要另建数据库。首次使用时按提示开通 `workers.dev` 子域名。
4. 打开部署结果中的 **HTTPS 根地址**，确认域名是自己的。输入第 2 步的同一密钥，点击生成并复制导入码，在控制端和被控端导入。页面仅在浏览器内生成，不核对密钥是否正确，也不会回显服务器保存的密钥。导入码等同于密钥，不要公开。

如果未提示填写密钥、节点首页提示未配置或 `/healthz` 返回 503，请到 **Workers & Pages → 你的 Worker → Settings → Variables and Secrets** 添加或更新类型为 **Secret** 的 `KUKU_RELAY_KEY`，保存并部署。模板克隆只包含 Worker；从克隆仓库运行命令时无需再执行 `cd cloudflare`。参见 [Cloudflare 部署按钮说明](https://developers.cloudflare.com/workers/platform/deploy-buttons/)。

## 已有仓库和旧节点升级

**先检查密钥类型，再重新构建。** 如果旧日志出现过密钥明文，请立即换成全新的随机值，并在客户端重新导入。普通文本变量不能当 Secret 使用；构建变量也不是运行时密钥。不要把原值贴进命令、仓库或日志。参见 [Workers Secrets](https://developers.cloudflare.com/workers/configuration/secrets/)。

在 **设置 → 构建 → 构建配置** 中，按实际连接的 Git 仓库选择一行。示例 Worker 名为 `kuku-relay-cf`，请按实际名称修改。

| Git 仓库 | 根目录 | 构建命令 | 部署命令 |
|---|---|---|---|
| 一键按钮克隆出的独立 Worker | `/` | 留空 | `npm run deploy` |
| 完整仓库，启用管理面板（推荐） | `cloudflare` | 留空 | `npm run deploy:admin -- --name kuku-relay-cf` |
| 完整仓库，启用管理面板和 TOTP | `cloudflare` | 留空 | `npm run deploy:admin -- --name kuku-relay-cf --require-totp` |
| 完整仓库，只用中继 | `cloudflare` | 留空 | `npm run deploy -- --name kuku-relay-cf` |
| 完整仓库且根目录必须为 / | `/` | `npm --prefix cloudflare ci` | `node cloudflare/deploy.js --name kuku-relay-cf` |

已有的 `npx wrangler deploy` 会绕过预检，Git 推送不会自动改写你在控制台保存的命令。切换命令前先确认所部署的分支包含新版 `deploy.js` 和 `deploy:admin`。模板克隆出的仓库不会自动同步本项目的新提交。

- 云端部署会先查询目标 Worker 的 Secret 列表，确认存在 `KUKU_RELAY_KEY` 且类型为 `secret_text`，不读取密钥值。缺少权限、名称冲突或找不到 Secret 时停止。全新账号若尚未创建 Worker 和 Secret，请使用上方按钮或本地密钥方式初始化。
- `deploy:admin` 等同于 `deploy -- --require-admin`，即使上一次管理密钥已经消失也会阻止本次上传。启用 TOTP 请追加 `--require-totp`。独立模板也可使用这两个模式；仓库根目录方式在 `node cloudflare/deploy.js` 后附加相应参数。只用中继的节点仍只需一个 Secret。
- 所有云端模式都会在部署前后核对目标 Worker 上已有的中继、管理、TOTP Secret 名称和类型。只打印固定名称，不读取密钥值，不上传本地管理密钥。部署后复核失败会报错，但版本可能已经上线，需立即检查生产环境，必要时回滚。
- 配置文件的 `keep_vars: true` 和命令行的 `--keep-vars` 用于保留控制台普通变量。[Wrangler 的部署说明](https://developers.cloudflare.com/workers/wrangler/commands/workers/#deploy)指出正常部署不会删除已有 Secret。若检测不到，请先核对 Worker 名、生产/预览环境、变量类型和是否误填到构建变量。Secret 的值被隐藏是正常现象，以名称是否存在为准。部署后请检查 `/healthz`、`/admin` 并实际登录；绑定检查无法验证密钥内容。
- 脚本检测到管理员或 TOTP Secret 时会分别写入非敏感的保护标志 `KUKU_REQUIRE_ADMIN=1`、`KUKU_REQUIRE_TOTP=1`。保护标志存在但对应凭据缺失时服务返回 503，避免恢复共享访问或退回单因素。要有意关闭 TOTP 或面板，请先核对共享访问策略，再同时调整部署命令、相应标志及 Secret。不要单独删除凭据。
- `npm run deploy -- --dry-run` 仅验证打包，不查询线上密钥。排查编译错误可运行 `npm run check`。不要用 `deploy:local` 绕过云端预检，它会显式上传本地密钥。

## 命令行部署（可选）

**从自动构建包开始**：登录 GitHub，进入 [CI & Release](https://github.com/youfak/kuku-relay/actions/workflows/ci-release.yml)，选择 `main` 上成功的构建，在 **Artifacts** 下载 `relay-cloudflare-v<版本号>`。解压 GitHub 的 ZIP 后，在解压目录执行：

```sh
sha256sum -c SHA256SUMS
tar -xzf kuku-relay-cloudflare.tar.gz
```

macOS 可用 `shasum -a 256 -c SHA256SUMS`。Windows 可用 PowerShell 的 `Get-FileHash *.tar.gz` 与 `SHA256SUMS` 对照。`COMMIT` 记录源码提交；`worker-dist.tar.gz` 仅供检查编译结果，部署请使用含绑定配置和迁移记录的源码包。自动构建不含访问密钥，也不会自动发布到 Cloudflare。

准备一个 Cloudflare 账号、Node.js 22.19+（推荐 24 LTS）和 npm。在源码包解压目录或仓库根目录执行：

```sh
cd cloudflare
npm ci
npm test
npm run check
npm run setup
npx wrangler login
npx wrangler whoami
```

- 首次使用请在 Cloudflare 控制台 **Workers & Pages** 开通 `workers.dev` 子域名。确认登录的账号和套餐正确。
- 默认 Worker 名为 `kuku-relay`。若同一账号已经有同名服务，**先修改** `wrangler.jsonc` 的 `name`，避免覆盖。不要修改已有部署的 DO 类名和迁移记录。
- `setup` 仅在本地生成随机密钥，保存在 Git 忽略的 `.relay-secret.json`，重复执行不会覆盖。请妥善备份。部署时只通过 Wrangler 的 `--secrets-file` 上传此文件中的 `KUKU_RELAY_KEY`，不要向文件添加其他凭证。
- 部署前如需本地开发，单独在 `.dev.vars` 中设置 `KUKU_RELAY_KEY=仅用于本地的测试密钥`，然后运行 `npm run dev`。测试本身使用临时密钥，不依赖 Cloudflare 账号。

确认后执行以下命令上传本地生成的密钥。**注意**：旧版的 `npm run deploy` 现在使用 Cloudflare 已配置的 Secret，不再读取本地密钥文件。

```sh
npm run deploy:local
```

将下面的域名替换成命令返回的实际地址：

```sh
curl -fsS https://kuku-relay.example.workers.dev/healthz
npm run import-code -- https://kuku-relay.example.workers.dev
```

1. 健康检查应返回 `ok: true`、`mode: "self_hosted"`、`platform: "cloudflare"`。未设置密钥或密钥长度不合规会返回 503。
2. 在 KuKu 远程两端导入最后一行 `kuku-relay://v1/...`，或手填 `wss://kuku-relay.example.workers.dev` 和同一 Access Key。**导入码内含明文等价密钥，勿公开或放入日志。**
3. 首选 WebSocket，网络拦截升级请求时可用 HTTPS 隧道。支持 P2P 的客户端可先试 UDP 直连，不要强制选择 UDP 中继。健康检查只验证入口，请再用两台设备测试画面、输入、断开和重连。

使用本地密钥部署的节点，升级时保留原密钥文件，更新代码后执行 `npm ci`、`npm test` 和 `npm run deploy:local`。一键部署的节点沿用云端 Secret，不要用新生成的本地密钥覆盖。重新部署可能令现有连接断开。若需回退云端版本，请在 Workers 的 Deployments 中选择兼容当前 DO 迁移的历史版本；本地撤销代码不会撤销云端发布或清除 DO 数据。

### 与原生 VPS 混合使用

VPS 使用独立的 [Docker / GHCR 发布与回滚流程](../README.zh-CN.md#docker--ghcrvps)，镜像为 `ghcr.io/youfak/kuku-relay:latest`。发布镜像不会部署 Worker，也不会更新已运行的 VPS。可选的[原生管理面板](../docs/native-admin.md)仅在 `self-hosted` 模式显式设置独立的 `KUKU_ADMIN_KEY`（32–256 个可见 ASCII 字符）后启用，可选 `KUKU_ADMIN_TOTP_SECRET`，通过 HTTPS 访问 `/admin`。Worker 与 VPS 的配置、凭据和设备授权各自独立，不自动同步。

Worker 入口始终使用 WSS。在原生客户端中优先为各 VPS 设置带 TLS 的地址；确需使用已保存的明文 WS 时，在可信网络内逐节点授权，再显式选择「WS + WSS」并确认。该策略只影响客户端，不会让 Worker 监听明文协议。旧节点可继续参与发现。新节点在定向查询中用 `relay_load_kind` 标记负载口径：Worker 返回 `signal_slots`，原生服务返回 `session_slots`。两者都不是实测 CPU 或带宽。

## 节点管理面板

1. 在现有 Worker 的 **设置 → 运行时变量和密钥 → 添加变量** 中选择 **Secret**，名称为 `KUKU_ADMIN_KEY`。用密码管理器生成独立的随机值（32～256 个非空格可见 ASCII 字符，不以 `krd_` 或 `krb_` 开头）。不要复用中继密钥、账号密码或 Cloudflare API Token。保存并部署。若共享密钥曾出现在构建日志、聊天或截图中，先更换。
2. 打开自己节点的 `https://域名/admin`。未启用时该路径返回 404；若已设置但格式错误或与共享密钥相同，受保护的中继入口返回 503。管理员密钥仅用于管理 API 的 Bearer 头，网页不会把它写入 URL、本地存储或导入码。刷新或退出即清除页面会话；若凭据泄露，请在 Worker 中轮换 Secret。
3. **设备授权**：分别为控制端、被控端签发密钥，复制后在节点首页生成各自的导入码。旧客户端继续使用原有的访问密钥字段。每个密钥只显示一次，节点只保存它的摘要和管理信息。最多 128 项，封禁可恢复，撤销后需重新签发。密钥是可转移的访问凭据，不是硬件身份；不要在不同设备间同步或共享导入码。
4. **黑白名单**：默认仍接受共享密钥。验证两端的独立密钥后，点击「关闭共享密钥」，此后仅接受未封禁的已签发密钥。封禁、撤销和到期会拒绝新请求，同时向该设备的信令连接和房间发出断开通知；若房间暂时不可达，会对原租约重试，已建立的 P2P 直连不经过中继。关闭共享密钥不识别此前匿名共享会话的设备。管理员登录独立于该名单。管理保护标志生效时移除 `KUKU_ADMIN_KEY` 会导致 503；未设置保护标志时则可能恢复共享访问。保留白名单请勿移除该 Secret。
5. **安全审计**：记录最近 100 条登录、退出、诊断、签发、名单变更与撤销事件。登录失败按实例每分钟最多记一次，避免刷写。记录不含密钥、设备名称或 IP。该列表用于排查操作，不是不可篡改的长期日志。

### 二次验证与设备生命周期

以下功能属于 Cloudflare 版，不会更改独立 VPS 的系统账号或原生 Rust 中继认证。

- 可选运行时 Secret `KUKU_ADMIN_TOTP_SECRET`：使用独立随机种子的 Base32，解码后 20～64 字节，先在验证器配置 SHA-1、6 位、30 秒并安全保存恢复副本。不要将种子放入 Git、普通变量或 URL。启用后需使用管理密钥和验证码登录，同一时间步只能使用一次；校时后仍失败可在 Worker 管理台轮换种子。
- 运行时变量 `KUKU_ADMIN_SESSION_SECONDS` 为 60～3600 秒，默认 900。网页登录后使用短期 Session，显式退出立即注销。启用 TOTP 后，除登录外不接受管理密钥直接调用；未启用时为兼容原有脚本仍接受管理 Bearer。
- 设备密钥有效期为 0～31536000 秒（0 长期）。轮换只保留上一代，过渡期 0～86400 秒，不能超过原到期时间；过渡期内请在设备中换成新密钥，宽限结束会关闭旧代连接。更改限额会让设备重连以应用新策略。
- 绑定可选：从配套客户端网络设置复制 64 位十六进制 Ed25519 公钥。绑定后凭据以 `krb_` 开头，单独复制密钥不足以访问；原生端仅通过已信任的 HTTPS/WSS 发出带时间和一次性随机数的签名请求，时钟误差需小于 60 秒。密钥文件丢失请重新签发。旧客户端请使用不绑定的 `krd_` 凭据。
- 并发按设备在本 Worker 下的信令、WS、HTTP 逻辑端点合计，控制与媒体可能占多条；0 使用系统上限 128。限速按已配对设备收发共享，单位 kbps，0 不限。限速是准入保护，不是流量整形：过低可能触发 HTTP 429、WS 4429；提前帧上限 64 KiB，仅记发送方。绑定验签、限流及撤销通知会增加 DO 开销。
- 仅设备密钥模式下才能避免共享密钥作为另一条接入路径。服务器只能终止由它转发的连接，不能隔离其他节点或撤回直接的 P2P 连接。使用前请先在预览环境中验证两端和恢复方式。

### 运行监控与额度

- 在线列表汇总最近 40 秒内通过 HTTP 或信令 WebSocket 上报的设备，按识别码去重。未登记的纯转发连接不在列表中，识别码不等于设备授权编号。
- 上行指被控端发往控制端，下行相反。统计送入对端发送队列的 KRP 载荷，显示近 10 秒平均速率和 UTC 当日累计，不含 P2P 直连、传输头和重读。每个活跃房间首批立即上报。持续传输时默认每 30 秒合并；最近 75 秒内有人读取面板状态则每 5 秒一次，切换可能滞后一个窗口。停止后约 5 秒提交尾批，空闲不轮询。重启或上报失败可能少计，统计故障不重试媒体帧。
- WebSocket 测试使用单次票据（30 秒内有效），浏览器与 Worker 交换 5 次回显，显示 RTT 与 1.5 秒内未响应的比例。它不是 UDP 丢包率，也不代表远控两端的完整链路延迟。
- 按 1/64 概率抽样本 Worker 的入口请求，按 UTC 天估算。无样本时显示「未采样」，不是零消耗。可用运行时普通变量 `KUKU_REQUEST_BUDGET` 设置分给本节点的日预算，默认 100000。该进度条不包含账号其他应用、Durable Objects 请求或存储开销，实际用量请看 Cloudflare 控制台。
- 默认手动刷新，可选 5 秒或 60 秒。页面隐藏或闲置 5 分钟后暂停，估算达到预算 90% 时自动切回手动刷新，不中断现有会话。启用管理后，每次有效中继握手或 HTTP 操作需要额外的策略查询，另外有统计和面板请求；优先使用 WebSocket，日常建议手动或 60 秒刷新。

## 部署后诊断

配套原生客户端可将最多 5 个不同的 WSS 节点加入自建节点池。各 Worker 独立登记和转发，无需跨账号共享目录或密钥。两端应至少配置一个共同节点；开启仅设备密钥时，每台设备在每个目标节点分别领取凭据。

定向查询复用 `/v1/self-hosted/punch`，无需另设测速接口。返回的 `host_rtt_ms` 来自最近一次有效的被控端心跳或登记，`relay_load_percent` 是信令槽位占用率，不是 CPU、带宽或账户额度。客户端结合本地请求延迟和历史稳定性选路。旧客户端可以忽略新增字段。

- `GET /healthz` 只检查入口和密钥配置，不调用 Durable Objects。`npm run deploy` 从仓库的 `VERSION` 和 CI 提交号注入 `version`、`revision`（前 12 位），缺少信息时显示 `unknown`。二者与协议版本 `protocol_version` 无关。
- `GET /v1/diag/ready` 需要认证，建议用 `X-Kuku-Relay-Key` 请求头。它并行读取独立测试房间和实际目录的保留键，分别返回 `rooms`、`directory` 的 `ok`、`timeout` 或 `error`。两项正常返回 200，任一失败或超过 1.5 秒返回 503。探针单独限流，同一实例可复用结果 5 秒。它不验证设备配对或端到端传输。

节点池 V2 将有效的主机 RTT 最大值统一为 30,000 毫秒，超出时按上限记录，不误判为缺失或低延迟。客户端对健康信令每约 17 秒错峰续报，目录存活时间仍为 40 秒。监控页面的动态评分与熔断状态由各客户端本地维护，不要求 Worker 额外轮询。

## 实现与边界

- 入口支持共享密钥（UTF-8 8～256 字节）。优先读取 `?token=`，其次是 Bearer 和 `X-Kuku-Relay-Key`。建议使用请求头，防止 URL 日志保存密钥。受保护的非隧道入口和认证失败的 HTTP 隧道请求按来源 IP、边缘位置限制为每 60 秒 120 次。隧道的每次 HTTP 操作均需鉴权，合法流量不消耗该准入配额。
- `GET /v1/relay/{session_id}?role=host|controller`：主房间一个 SQLite Durable Object，同房间同通道按先到先配对。主房间最多 128 条连接、32 个子通道，单通道最多 32 个等待端。支持 `__media` 等子通道，最后一对主桥退出会关闭子通道。
- 使用 WebSocket Hibernation API 和附件恢复配对。host 最多等待 90 秒、controller 最多等待 7.5 秒；实际关闭时间受调度影响。每个等待端提前帧最多 16 条、共 64 KiB。WS 使用 DO 存储与 Alarm；HTTP 只用内存和到期定时器。已配对的媒体不写入存储。中继只检查 KRP 帧头，不解密或验证客户端密文内容。
- 目录 DO 提供 `/v1/self-hosted/{signal,announce,punch}` 的注册、心跳与定向查找，不广播设备列表。HTTP 登记与 WS 连接各限 64 个；同一设备重新注册会关闭旧信令连接。40 秒后记录过期不可见，精确访问、新增或别名查询时清理过期 HTTP 记录。已有设备续报和设备 ID 精确命中不再扫描整张 KV 表。快照超过 1900 字节时优先舍弃 targets。
- 支持健康检查、能力查询、诊断 ping、whoami。不含原生 UDP 中继、同端口 STUN、Raw Stream、测速、完整信令扩展或社区节点功能。需要这些功能请用 [Rust 版](../README.zh-CN.md)。

## UDP 直连与外部 STUN

[免费套餐不含 Spectrum UDP 入口](https://developers.cloudflare.com/spectrum/protocols-per-plan/)。`workers.dev` 上没有 KRP-UDP 或 STUN 监听端口。能力接口保持 `supports_udp_fast=false`、`supports_stun_udp=false`，另行声明 `supports_p2p_punch=true` 和扩展字段 `stun_servers: ["stun:stun.cloudflare.com:3478"]`。

1. 支持自定义 STUN 的客户端可使用 [Cloudflare 公共 STUN](https://developers.cloudflare.com/realtime/turn/faq/)。客户端应在实际用于直连的 UDP 套接字上执行 Binding。仅识别同端口 STUN 的旧版客户端需要适配；服务端发布地址不会自动修改客户端。
2. 被控端保持信令注册。控制端向 `/v1/self-hosted/punch` 提交目标、候选地址和打洞参数。节点转发 `punch_hole_offer`，等待匹配的 `punch_hole_ready` 最多 520 ms。支持 `punch_token`、`nat_kind`、`nat_stride` 和 `hairpin`。仅通过认证并命中设备的查询会返回其登记的 LAN/WAN 候选地址；即时应答里的新地址不写入目录。`punched: true` 表示收到应答，并非 UDP 已连通。只向可信设备分享密钥。
3. UDP 数据在两端之间直传。超时、对称 NAT 或网络封锁时由客户端切换到 WSS 或 HTTPS。可选诊断：在客户端机器运行 `npm run stun` 或 `npm run stun -- --ipv6`，将访问公共 STUN 服务。显示的映射只属于测试套接字，不要复制给其他应用。

## KRP-HTTP v1

配套 [youfak/kuku-remote](https://github.com/youfak/kuku-remote) 需使用包含本次适配的源码构建。原生端自动模式在已配置私有 WSS 数据通道升级超时、响应前断开或部分代理拒绝升级时，可切换到同一节点的 HTTPS 长轮询。认证被拒、证书无效、已升级后的握手失败不触发回退。浏览器还支持流式下行。信令仍需 WebSocket，不能保证所有禁止 WS 的网络都能完成设备发现。

入口为 `/v1/relay-http/{session_id}/{操作}?role=host|controller`，与 WS 共用房间和配对队列。每个通道每个角色仅一个 HTTP 端点。

- `POST up`：单次最多 8 MiB、4096 帧。13 字节帧头依次为类型、u64 小端序号、u32 小端长度。请求参数 `seq` 从 1 递增，支持 64 批乱序、去重；0 表示直接发送。
- 每端点最多并发读取 8 个上传请求，每房间最多 64 个。并发超限返回 429，读入超时（30 秒）返回 408，超大批次或对端下行缓冲溢出返回 413。
- `GET down`：开启流，先发保活，空闲每 12 秒保活，约 75 秒轮换。用已收到的 `ack` 恢复，新流替换旧流。已发送数据仅保留约 2 MiB 重放尾部。
- `GET poll`：长轮询，`wait_ms` 默认 15000、上限 20000。`claim=1` 共享领取游标，`rewind=1` 回退至 ACK。没有新数据时返回保活帧。
- `down` 或 `poll` 请求的未确认帧已移出重放窗口时，返回 `410 replay_window_expired`，已发送响应头的流会报错结束。请重建会话，不要跳过缺帧继续解码。
- `POST close`：关闭端点，通知对端 EOF。按最近的到期时间回收，空闲上限约 40 秒，关闭后为尚未读取的 EOF 预留 5 秒。HTTP 使用期间房间不按纯 WS 方式休眠；重启或部署后需要重连。
- HTTP 房间缓冲预算 32 MiB / 65536 帧，另有 16 MiB 并发读入预算。WS → HTTP 的单帧载荷最大 8 MiB，必要时 EOF 在下一次读取返回；纯 WS 保留 16 MiB 上限。过大的混合帧会关闭对应通道（1009），不会截断或拆分密文。

## 免费额度怎么估算

HTTP 每次上行、轮询或重建流都会产生请求，**不享受 WebSocket 的 20:1 折算**。例如每秒 10 次上行，一小时就是 36,000 次入口请求，尚未计入下行与其他设备。优先用 WS，HTTP 只作兼容路径。

[Workers Free](https://developers.cloudflare.com/workers/platform/limits/) 入口请求每天 100,000 次。[Durable Objects Free](https://developers.cloudflare.com/durable-objects/platform/pricing/) 另计每天 100,000 次请求、13,000 GB-s，以及独立的存储及读写额度。不同房间和其他应用共享对应账号额度。

DO 收到的 WebSocket 消息按 20:1 折算计费用量，发出消息不计此项。双向合计每秒 100 条入站消息，一小时约消耗 18,000 次 DO 请求，另计握手、登记、查询、闹钟等。视频帧率不等于 WebSocket 消息率。超出免费额度后请求可能失败。

[休眠](https://developers.cloudflare.com/durable-objects/best-practices/websockets/) 只节省空闲期间的运行时长，持续视频、频繁应用层心跳仍有消耗。请在控制台监控 Workers 与 Durable Objects 两边的请求量、运行时长和存储写入。
