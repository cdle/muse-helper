# muse-helper 实现报告

日期：2026-12-12。阶段三本地交付版本为 `v0.2.0-phase3`。所有验证仅使用固定假数据、临时密钥与 127.0.0.1 本地 mock；未使用真实账号、未发真实登录或审批请求，未触碰现有三个生产 Gadget。未部署生产服务、未推送远端。

## 阶段三：Home Link Gadget 与内置 SSH 已完成本地交付

阶段二已由 Muse 验收，按 `phase3-brief.md` 开工。以下为本次交付结果；后面的阶段一、阶段二记录保留当时的验证数字和限制。

### 实现范围与行为

- `internal/gadget` 独立实现 Home Link 核心：已有 pairing / identity / SDK token 导入、设备注册、Noise 控制流、`device.guide` / `device.health` / `file.read` / `file.write` / `system.run`、退避重连、三小时令牌刷新与 401 后刷新。刷新请求使用配对 node_id，新令牌先加密保存再用于请求；最终 response / body chunk 中的解绑事件也会清除 pairing、关闭自启并停止重连。
- 每账号一个 Gadget worker。账号或默认代理变更前停止旧连接与调用，保存后用新代理重连；代理拒绝后不回落直连。面板支持材料导入、pairing 导出、权限与 run-as、启停、状态及固定脱敏事件。MCP 新增 `gadget_status`、`gadget_start`、`gadget_stop`，账号令牌不能跨账号。
- 默认只开放 guide / health。文件读、文件写和命令分别开启；Unix 危险能力必须使用非 root 用户，普通服务用户只能使用自身身份，root 服务可明确降权到指定非 root 用户。文件只限配置根目录内的普通文件，每块最多 64 KiB，写入最多 16 MiB，支持顺序 offset、SHA256、原子提交；随机 partial 与活动上传绑定，不能伪造续传。所有文件调用都在独立子进程内执行，继承调用截止时间并有 30 秒上限。
- `system.run` 精确匹配管理员白名单，清理服务环境，最长 600 秒，每路输出最多 16 KiB。Unix 使用进程组处理取消和后台子进程；Windows 挂起创建进程，分配带 KILL_ON_JOB_CLOSE 的 Job Object 后恢复，取消与正常结束均关闭 Job，分配失败拒绝执行。命令拥有指定系统用户的正常权限；根目录约束文件 API 与命令起始目录，不能替代 OS 权限隔离。
- `internal/sshclient` 使用 `golang.org/x/crypto/ssh`，支持主机管理、Ed25519 密钥生成与已有私钥导入、公钥复制、连接测试、单条命令和输出。首次连接在认证前显示指纹，管理员核对固定后才认证；指纹变化在认证前拒绝、保留报警并锁定该主机，普通确认不能覆盖旧值。默认只接受勾选的预置只读命令，任意命令须管理员明确开启。MCP 新增 `ssh_hosts`、`ssh_test`、`ssh_run`。
- SSH 私钥与 Gadget 材料存于账号加密记录，普通响应和 MCP 不返回。通用 `account_save` 保留现有扩展权限与凭据，不能注入或替换。SSH 操作与 Gadget 能力调用先持久化审计，写入失败不继续；SSH 审计仅保存命令 SHA256 与策略，Gadget 事件不写入输入、输出或服务端错误字符串。完整 bundle 保留材料和私钥，仅配置 bundle 剔除它们；恢复关闭 Gadget 自启、清除 SSH 待确认指纹、保留固定指纹和相应模式的私钥。

面板使用原有会话、CSRF、来源和 Host 校验。HTTP 写超时调整为 150 秒，覆盖 SSH 允许的 120 秒执行上限；排队等待仍受请求和客户端生命周期影响。SSH 操作当前用全局互斥锁串行，多个主机会排队。详细操作见 `docs/EXTENSIONS.md`。

### 固定官方 SDK、许可证与行为差异

依据 Apache-2.0 的 `facebookincubator/muse-gadget-sdk`，固定提交 `6a1630e38ee1444b648beea70b02a2ef10bc9ac1`。Go 实现独立编写；署名与许可见 `THIRD_PARTY_NOTICES.md` 和 `docs/licenses/muse-gadget-sdk-Apache-2.0.txt`。离线 `scripts/gadget-vectors.py` 校验四份参考源码 SHA256，使用官方 protobuf / chunk / control 编码器生成 `testdata/gadget-wire.json`。本次重新生成后与已测试向量逐字节相同。SDK 参考源码不作为产品运行时依赖打包。

相较固定 Python SDK，本版限定为 Home Link 核心：不含蓝牙配对、语音、视频、唤醒词或终端聊天；health 只返回版本、平台、架构、uptime 与 run-as。文件限根目录和普通文件，写入总长 16 MiB，命令用精确白名单，输出每路 16 KiB（Python 为 96 KiB）。上传不跨连接恢复，崩溃可能留下随机 partial；`overwrite=false` 用硬链接提交，不支持硬链接的文件系统安全拒绝。Windows 只用当前服务身份。Unix 主动创建新会话的程序可能脱离进程组，白名单命令必须由设备所有者信任。可选 SFTP 本次未实现。

### 实测与复现

```sh
./scripts/env.sh go test -count=1 -p 1 -v ./...
./scripts/env.sh go vet ./...
./scripts/env.sh env CGO_ENABLED=1 GOMAXPROCS=2 go test -race -count=1 -p 1 ./internal/engine ./internal/app ./internal/store ./internal/mcp ./internal/gadget ./internal/sshclient
node --check internal/panel/web/app.js
node --check internal/panel/web/extensions.js
./scripts/env.sh env GOOS=windows GOARCH=amd64 go test -c -p 1 -o .cache/gadget-executor-final-windows.test.exe ./internal/gadget
python3 scripts/gadget-vectors.py
```

全量 **80 项主测试 PASS，1 项 SKIP，11 个有测试的包全部通过**。`TestFileFIFORejectedWithoutBlocking` 因当前 NAS 不支持 FIFO 跳过。完整日志在本地 `logs/phase3-final-test.log`；`go vet ./...` 退出 0、无输出，日志为 `logs/phase3-final-vet.log`。两份 JavaScript 语法检查通过，Python 脚本全部可解析，shell 语法检查与 `git diff --check` 通过。

| 测试包 | 全量测试耗时 | 竞态检测耗时 |
| --- | ---: | ---: |
| internal/app | 17.116s | 6.176s |
| internal/bundle | 26.350s | — |
| internal/engine | 3.303s | 4.496s |
| internal/gadget | 5.973s | 31.765s |
| internal/mcp | 0.025s | 1.045s |
| internal/model | 0.023s | — |
| internal/panel | 0.029s | — |
| internal/protocol | 0.032s | — |
| internal/remote | 0.139s | — |
| internal/sshclient | 0.523s | 8.284s |
| internal/store | 7.812s | 7.655s |

六包竞态检测通过，无数据竞争，日志 `logs/phase3-final-race.log`。Windows 最终测试二进制交叉编译通过，日志 `logs/phase3-windows-test-build.log` 无输出；该项证明测试代码可编译，Windows 原生 Job Object 行为仍未实测。

Gadget 集成测试使用独立编码的回环 HTTP / Noise 服务端，验证过期令牌刷新、数据库保存先于使用、注册、顶层 invoke 字段、`system.run echo`、分块写入与读取、完整 Noise 重连、401 再刷新，以及最终 response / body chunk 解绑。代理测试拒绝 CONNECT 并核对后续不会直连。文件测试验证真实自启动子进程、当前身份仍走子进程、提前取消、执行中取消、调用截止时间、64 KiB 读取、输出边界、随机上传状态、伪造续传和进程组清理。

SSH 测试使用临时生成密钥与 127.0.0.1 SSH 服务，验证首次及变化指纹均不认证、固定指纹连接、密钥生成与口令导入、策略、输出共用 256 KiB 上限、退出码和取消。App / bundle 回归验证管理员权限、账号隔离、秘密参数拒绝、普通响应脱敏、generic account_save 保护、完整与配置迁移、SQLite / WAL 无测试秘密明文及重启读取。

打包后的 macOS amd64 二进制通过 `scripts/smoke.py`：管理员初始化、账号持久化、Gadget 导入 / 导出 / 保存 / 脱敏、SSH 主机和密钥生成、实际 `gadget-exec` 文件子进程、六个扩展 MCP 工具、仅配置迁移去除材料与私钥、正常 / 强制终止后恢复和 doctor。日志 `logs/phase3-binary-smoke.log`。版本实测输出 `muse-helper v0.2.0-phase3`。全过程仅回环地址与公开假材料。

### 五平台产物

沿用项目内 Go 工具链与 SMB 非 mmap 兼容层，CGO_ENABLED=0、trimpath、-s -w，注入版本 `v0.2.0-phase3`。`scripts/build.sh` 五平台均成功，日志 `logs/phase3-build-<os>-<arch>.log`；两种 Linux 经 `file` 检查为静态 ELF，macOS 为对应架构 Mach-O，Windows 为 x86-64 PE32+。

| 平台 | 二进制字节数 |
| --- | ---: |
| linux/amd64 | 14,020,768 |
| linux/arm64 | 13,107,360 |
| darwin/amd64 | 14,082,608 |
| darwin/arm64 | 13,205,026 |
| windows/amd64 | 14,184,960 |

产物在 `dist/`。每包附当前 README、REPORT、部署 / 协议 / 扩展说明、systemd / Compose 模板，以及 Go、14 个实际链接模块与固定 SDK 的许可证文本。最终归档在文档和提交完成后重新封装；二进制 SHA256 保持不变。当前版本的归档大小、二进制及归档 SHA256、源码提交和文件树记入 `dist/BUILD-MANIFEST.json`，当前五包校验见 `dist/SHA256SUMS` 及每包 sidecar；阶段二旧产物继续留存。

### 未验项与 Muse 验收清单

1. 使用新的测试 Gadget 身份验证真实 Muse 注册、echo、文件往返、断线恢复及令牌刷新，不使用现有三个生产 Gadget；核对本报告列出的 Python 行为差异。
2. 使用可控 SSH 测试主机，独立核对首次指纹，验证固定后连接、变化报警、只读及显式任意命令、超时、输出与私钥导入；不导出私钥。
3. 完成 Gadget / SSH 的桌面和手机实际点击、材料文件选择、公钥复制、指纹确认、命令输出、bundle 下载 / 导入。浏览器控制服务返回 native service startup failed 与 browser access host unavailable，本机未能进行 UI 或视觉验收；HTTP 和静态资源已测试。
4. 在 Linux / ARM、macOS ARM 和 Windows 原生运行对应产物；Windows 尤其执行 Job Object 后代清理测试，Unix 验 root 到非 root 的实际降权与目录权限。当前只原生运行 macOS amd64，FIFO 因 NAS 不支持跳过，实际跨用户降权未执行。
5. 构建并运行 Docker 镜像，检查非 root UID/GID 65532、bash、挂载权限及只读根目录；`docker compose config --quiet` 已通过，Docker server 实际返回无法连接 `/var/run/docker.sock`，镜像构建 / 运行未验收。
6. 本次只做本地提交和产物交付；GitHub Actions、Release、GHCR、目标机服务安装和生产部署留待用户明确安排。CI 已包含 Gadget / SSH 竞态包、扩展 JavaScript 检查及 macOS / Windows 原生测试。

## 阶段一：已完成

独立实现 Noise_XX_25519_AESGCM_SHA256（XX 三消息握手、AESGCM 大端 nonce、双向传输）、受限 protobuf 编解码、流分片重组、密码信封。Noise 固定向量来自公开 BSD-3-Clause 测试数据，许可证在 docs/licenses；密码信封向量由项目内 Python 脚本使用 PyNaCl/libsodium 与 cryptography 独立生成。全部输入均为公开固定假数据，不是实际密钥或会话。

实测命令：

```sh
./scripts/env.sh go test -count=1 -v ./internal/protocol
./scripts/env.sh go vet ./internal/protocol
```

输出摘要：TestNoiseFixedVector、TestPasswordIndependentVector、TestWireFixedVectorAndFragmentation 均 PASS；`ok muse-helper/internal/protocol 0.036s`。vet 退出 0，无输出。完整测试输出在本地 logs/spike-test.log（不提交）。

覆盖：三次握手逐字节对照、双向传输、认证篡改拒绝；密码信封逐字节对照、短公钥拒绝；逐字节帧重组、非法 protobuf、超大帧拒绝。首次测试暴露工具链自定义随机源行为与测试字段命名问题，已修正并重新执行通过。NAS 上出现链接器 SIGBUS，清理项目内构建缓存后重新编译通过；没有迁移到本地盘。

本阶段无产品二进制；工具链归档下载实测 71,849,432 字节，SHA256 与官方清单相符，解压后已删除归档。工具链、Go/Python 缓存、构建临时目录全部在项目内并被 git 忽略。

## 文档冲突及采用规则

- 设计中的真实账号 spike 被简报红线覆盖：全部 mock；真实验收交给 Muse。
- VM 系统代理直连描述被 11:53 定案覆盖：VM 模式要求明确的外部可达代理，回环代理必须更改。
- 全部代码、交付文档、提交统一使用 muse-helper；目录由 Muse 在轮次间处理，本线程不改名。
- 发布流水线纳入阶段二交付；只本地提交，不创建仓库、不推送、不发布。
- 阶段三 Gadget 和内置 SSH 等阶段二由 Muse 验收后实施；现有三个生产 gadget 不触碰。

## 协议假设与待 Muse 验收

- 审计没有给出完整 protobuf 字段编号/分块头；mock-v1 WireProfile 仅为本地夹具，不能声称对接真实网关。
- 信封外层布局 `1|keyID|uint16LE(sealed_len)|sealed_key|tag|ciphertext` 为明确假设；加密原语已通过独立向量，真实字段与响应仍待验收。
- restart/send-otp/确认登录请求字段、二步验证与多账号选择分支、VM/session/token 响应字段、审批 payload/decision_options、审批回读路径，均需 Muse 提供脱敏结构或在用户面板自主登录后验收。
- 服务端 attestation 校验、静态钥容忍度、真实代理出口、token 轮换与风控频率未验证。

## 阶段二 MVP：实现与本地验收完成

实现范围：

- 多账号、每 VM 独立 worker，持久化恢复、滚动 touch、断线退避、按账号登录熔断；代理与配置更改会撤销旧连接。
- 独立直连 / HTTP / HTTPS / SOCKS5 代理，登录与 WebSocket 共用账号代理；代理失败不回落直连。SOCKS5 测试核对远端 DNS；VM 模式要求外部代理，并可经 VM 出口代理中转。
- 纯 Go SQLite，WAL、busy_timeout、单连接与事务更新；账号、会话、代理密码、通知配置及审计内容使用 AES-256-GCM 加密，主密钥独立存放。目录请求权限 0700，数据库与密钥请求 0600（本 NAS 的 chmod 0600 实测显示 0700，仍仅限所有者；Windows ACL 待目标机验收）；缺失或错误密钥拒绝打开。macOS 使用 flock 与独占 WAL，在本工作区的 SMB 文件系统完成正常 / 强制终止恢复验证。
- 内嵌面板：管理员初始化 / 登录、账号管理、登录步骤、代理测试、策略、三层开关、手动一次批准 / 拒绝、待批与审计、令牌与加密 bundle 迁移。一次性登录链接只允许指定账号的登录与代理操作。浏览器会话有 CSRF、Origin / Host 与权限校验；前端默认不回显密码、会话及完整联系方式。
- 自动审批全局 / 账号 / VM 默认关闭，默认只观察。仅 network 可配置自动批准；未知类型与 privileged 跳过，只复制服务端提供的 decision_options / scope；决策前重新读取，批准后回读 approved 才记成功，并发手动 / 自动决策按账号与 VM 串行。
- MCP Streamable HTTP JSON 响应与 stdio 转发；管理员 / 账号令牌分级，每次请求复核凭据。MCP 登录返回一次性面板链接，不经 MCP 输入登录密码或会话；stdio 只输出 JSON，不另启 worker。
- full / config 两种加密 bundle，口令认证、schema 校验、导入前一致性备份、事务回滚。导入关闭三层自动审批、撤销管理员 / MCP 凭据和浏览器会话；目标机重新初始化管理员，备份仍可恢复原管理员。VM 导入回环代理会暂停账号并要求改选外部代理。
- CLI serve / import / export / doctor / mcp-stdio / version；部署说明、Linux systemd、Docker Compose、多架构 Dockerfile、五平台构建脚本。发布归档附 Go 与实际依赖的许可证文本，Dockerfile 同样保留依赖声明。

实现完成不代表真实 Muse 协议已验收。真实连接默认关闭；启用仍需独立核对的完整 profile 与 --enable-live，详见上方未验证项及 docs/PROTOCOL.md。阶段三 Gadget、内置 SSH 与可选 SFTP 等阶段二经 Muse 验收后再实施，未提前接入，也未操作现有生产 gadget。

### 测试命令与真实输出

```sh
./scripts/env.sh go test -count=1 -p 1 ./...
./scripts/env.sh go vet -p 1 ./...
python3 scripts/smoke.py dist/muse-helper_v0.1.0-mvp_darwin_amd64/muse-helper
node --check internal/panel/web/app.js
sh -n scripts/build.sh scripts/env.sh scripts/nas-toolexec.sh
docker compose -f deploy/compose.yml config --quiet
```

全套 Go 测试退出 0，共 41 个测试函数、8 个有测试的包；以下为 logs/all-test.log 的真实摘要，耗时为各包测试工具输出，不是整条命令墙钟耗时：

```text
ok muse-helper/internal/app       1.548s
ok muse-helper/internal/bundle    3.319s
ok muse-helper/internal/engine    3.309s
ok muse-helper/internal/mcp       0.031s
ok muse-helper/internal/panel     0.108s
ok muse-helper/internal/protocol  0.030s
ok muse-helper/internal/remote    0.134s
ok muse-helper/internal/store     5.972s
```

命令入口、CLI 与 model 三包无独立测试文件；CLI 的初始化、迁移、重启与 doctor 由实际二进制验收覆盖。go vet 退出 0，无输出。JavaScript、shell、全部 Python 脚本语法检查退出 0；Compose 配置检查退出 0。发布 YAML 已经本地 actionlint 校验退出 0，无输出；未执行真实 GitHub Actions。

实际二进制验收输出（logs/binary-smoke.log）：

```text
PASS: binary startup, admin setup, account persistence, MCP initialize/tools/stdio, encrypted migration, graceful/crash restart and doctor; localhost only
```

覆盖管理员初始化、账号持久化、MCP initialize / tools / stdio、config bundle 导出导入、导入后重新初始化管理员、正常退出后重启、SIGKILL 后恢复及离线 doctor。所有状态均使用临时假数据，测试结束清理；监听仅 127.0.0.1。单元与集成 mock 另覆盖完整登录步骤、Noise / 审批回读、会话轮换、代理故障、一次性链接、令牌权限与备份失败回滚。

竞态检测退出 0，四个包均 PASS，未报告数据竞争；原始输出在 logs/race-test.log：

```sh
./scripts/env.sh env CGO_ENABLED=1 GOMAXPROCS=2 go test -race -count=1 -p 1 ./internal/engine ./internal/app ./internal/store ./internal/mcp
```

```text
ok muse-helper/internal/engine  4.706s
ok muse-helper/internal/app     2.729s
ok muse-helper/internal/store   7.819s
ok muse-helper/internal/mcp     1.046s
```

发布产品仍使用 CGO_ENABLED=0；本机 race 检测单独启用 cgo。

### 五平台构建与产物

本机工具链 go1.27.5，模块最低 Go 1.26.0；构建全部设置 CGO_ENABLED=0，trimpath 与 -s -w，版本注入 v0.1.0-mvp。每个平台均用与工作流相同的 scripts/build.sh 顺序构建：

```sh
./scripts/env.sh env VERSION=v0.1.0-mvp TARGET_OS=linux TARGET_ARCH=amd64 ./scripts/build.sh
./scripts/env.sh env VERSION=v0.1.0-mvp TARGET_OS=linux TARGET_ARCH=arm64 ./scripts/build.sh
./scripts/env.sh env VERSION=v0.1.0-mvp TARGET_OS=darwin TARGET_ARCH=amd64 ./scripts/build.sh
./scripts/env.sh env VERSION=v0.1.0-mvp TARGET_OS=darwin TARGET_ARCH=arm64 ./scripts/build.sh
./scripts/env.sh env VERSION=v0.1.0-mvp TARGET_OS=windows TARGET_ARCH=amd64 ./scripts/build.sh
```

产物位于 dist/，各二进制实测字节数：

| 平台 | 归档文件 | 二进制字节数 |
| --- | --- | ---: |
| linux/amd64 | muse-helper_v0.1.0-mvp_linux_amd64.tar.gz | 12,816,544 |
| linux/arm64 | muse-helper_v0.1.0-mvp_linux_arm64.tar.gz | 11,993,248 |
| darwin/amd64 | muse-helper_v0.1.0-mvp_darwin_amd64.tar.gz | 12,860,336 |
| darwin/arm64 | muse-helper_v0.1.0-mvp_darwin_arm64.tar.gz | 12,055,794 |
| windows/amd64 | muse-helper_v0.1.0-mvp_windows_amd64.zip | 12,936,192 |

归档附 README、REPORT、部署 / 协议说明、部署模板、Go 与 14 个实际依赖模块的许可证文本。二进制架构经 file 检查：两种 Linux 为静态链接 ELF，两种 macOS 为对应架构 Mach-O，Windows 为 x86-64 PE32+。macOS amd64 已在本机运行；其余平台只完成交叉编译与结构核对，原生运行待后续环境验证。

最终压缩归档的实测大小、二进制 SHA256、归档 SHA256 统一写入 dist/BUILD-MANIFEST.json，校验清单为 dist/SHA256SUMS 与每包 .sha256。报告给出二进制大小，避免把包含此报告的归档压缩大小写入自身产生循环。更新交付文档后重新封装归档并复核清单，未重新编译二进制。

### 构建环境处理与剩余验收

本工作区在 macOS SMB 卷上，POSIX 记录锁不受支持，Go 缓存索引 / mmap 读取曾失败。依赖固定为在本机存储路径验证通过的版本；scripts/env.sh 关闭 goindex，并将 SDK、缓存与临时文件限定在项目内。可选 scripts/prepare-nas-tools.py 以 overlay 采用 Go 自带的普通文件读写实现，重建项目内 compiler / linker；不修改原 SDK，不把构建移到本地盘。最终五平台构建使用此兼容层。普通磁盘与 CI 使用标准 Go 工具链，具体步骤见 docs/DEPLOYMENT.md。

GitHub 工作流支持 v* 标签与手动指定已有标签，先 vet / test / race，再五平台构建、macOS / Windows 原生测试、SHA256 校验、自动 Release、GHCR linux/amd64 与 linux/arm64 镜像。工作流只使用默认 GITHUB_TOKEN；未创建远端仓库、未推送、未打远端标签或发布。实际 Actions runner、Release / GHCR 权限与发布上传必须在用户允许推送后验证。

Docker Compose 配置与 Dockerfile 的 RUN shell 语法已检查；本机 Docker daemon 不可连接，未构建或运行镜像，未验证 distroless / 1.26 镜像环境。浏览器控制服务不可用（browser access host unavailable），未完成浏览器实际点击及桌面 / 手机视觉检查；HTTP、鉴权、迁移与前端语法已验证，视觉验收仍需 Muse 完成。

待 Muse 验收清单：

1. 按上方协议假设与 docs/PROTOCOL.md 提供脱敏结构、核对 profile；用户自行在面板登录，验邮箱 / OTP / 密码 / 二步 / 账号选择与 VM 枚举。
2. 只观察模式验证真实代理出口、VM 首次放行代理服务器、helper 自连接权限、token touch / 轮换、断线恢复及按账号熔断。
3. 用可控审批核对类型、目标、decision_options / scope、手动一次批准 / 拒绝及回读；确认三层开关、未知类型与 privileged 拒绝自动处理，再决定是否启用自动策略。
4. 完成浏览器桌面 / 手机布局、一次性登录链接、bundle 下载 / 导入与复制部署说明的交互验收；全过程不在日志或报告记录真实凭据。
5. 在目标 Linux / ARM、macOS ARM 与 Windows 运行对应二进制，实际构建 / 启动 Docker 镜像，确认数据目录权限和正常 / 异常退出恢复；再由用户决定 GitHub 推送与发布。
6. 阶段二验收通过后，同线程进入官方 SDK Gadget 核心重写与内置 SSH；使用新测试身份，保留上游许可证，继续隔离现有生产 gadget。

## 2026-12-13：修复 CI 的 FIFO 路径阻塞

用户报告 GitHub Actions run `48984791437` 的 validate 步骤在 `go test` 默认十分钟截止时间处失败。根因是 `TestFileFIFORejectedWithoutBlocking` 将 FIFO 作为根目录传入 `NewExecutor`；Unix 的 `os.OpenRoot` 先打开末级路径、再验证目录类型，打开无写入端的 FIFO 会阻塞，无法走到类型检查。

### 修复及路径审计

- Gadget 三处目录入口全部改为先 `Stat` 并要求 `IsDir()`：执行器构造、文件工作进程根目录、上传父目录。普通文件、FIFO 及指向它们的符号链接在调用 `OpenRoot` 前即被拒绝。
- 实际打开时保留路径末尾的 `/.`，要求目标在 Unix 路径遍历中就是目录；即使预检后被替换成 FIFO，也会拒绝而非阻塞。根内相对路径继续使用 `Root.Stat` / `Root.OpenRoot`，保留原有符号链接范围限制。目录检查提前于 run-as 解析，回归测试明确断言目录错误，避免 root 用户的身份拒绝掩盖路径覆盖。
- 另外发现 CLI bundle 导入和协议 profile 读取直接 `os.Open`，同样可能被 FIFO 卡住，已统一改用 `fsutil.OpenRegular`：打开前要求普通文件，Unix 使用 `O_NONBLOCK` 实际打开，再检查文件描述符的类型后才读取。普通文件的符号链接仍允许；密钥读取原有的禁止符号链接规则保留。
- Gadget 普通文件操作原本已使用 `O_NOFOLLOW|O_NONBLOCK` 并在打开后验证普通文件，本次保留。Store 数据库与主密钥已有非符号链接、普通文件预检，数据目录为私有目录；其路径打开仍沿用原有私有目录信任边界，没有把它们改写为抵御目录所有者并发替换的接口。CLI 与 Store 的新文件输出使用 `O_CREATE|O_EXCL`，已有 FIFO 会被拒绝。命令起始目录使用系统 `chdir`，非目录会被拒绝。本次修复针对特殊文件打开阻塞，不为网络文件系统自身的 I/O 停顿提供时限保证。
- FIFO 回归改为有五秒截止时间的独立子进程，覆盖文件读取、执行器根目录、工作进程根目录、上传父目录、FIFO 符号链接，以及绕过预检直接验证实际目录打开的替换窗口防护。另补普通文件根目录、有效目录、目录符号链接范围、CLI 读取限额和完整 profile 加载回归。
- GitHub Actions 的常规、race、macOS / Windows 原生测试命令均显式设置 `-timeout 120s`。

### 本机实测命令与结果

所有命令在本项目 NAS 目录执行，工具链为 `go1.27.5 darwin/amd64`，下载、缓存、日志和构建产物仍留在项目内。

```sh
./scripts/env.sh go test -count=1 -timeout 120s -p 1 -v ./internal/gadget
./scripts/env.sh go test -count=1 -timeout 120s -p 1 -json ./...
./scripts/env.sh go vet -p 1 ./...
./scripts/env.sh env GOOS=linux GOARCH=amd64 go test -c -p 1 -o .cache/fifo-gadget-linux-amd64.test ./internal/gadget
./scripts/env.sh env GOOS=windows GOARCH=amd64 go test -c -p 1 -o .cache/fifo-gadget-windows-amd64.test.exe ./internal/gadget
git diff --check
```

- 上述测试、vet、两次测试二进制构建和差异检查均以退出码 0 完成。全量测试 13 个有测试的包通过，85 个顶层测试通过、2 个 FIFO 测试跳过；全量测试 stderr 与 vet 日志均为 0 字节。
- Gadget 包全量测试输出耗时 `6.061s`；新普通文件、目录及符号链接范围回归均通过。NAS 上 `Mkfifo` 返回 `operation not supported`，因此 `TestFileFIFORejectedWithoutBlocking` 与 `TestOpenRegularFIFORejectedWithoutBlocking` 明确 SKIP，没有把本机结果当作 Linux FIFO 运行验证。
- 日志：`logs/fifo-gadget-test.log`、`logs/fifo-full-test.jsonl`、`logs/fifo-full-test.stderr`、`logs/fifo-test-summary.json`、`logs/fifo-vet.log`、`logs/fifo-linux-build.log`、`logs/fifo-windows-build.log`。构建日志均为 0 字节。日志与产物均按现有规则忽略，不进入提交。

| 测试二进制 | 实测字节数 | 文件检查 | SHA256 |
| --- | ---: | --- | --- |
| `.cache/fifo-gadget-linux-amd64.test` | 19,514,428 | x86-64 静态链接 ELF | `b3bd03bae2e6263c3865dfca34cc8b978f575241bc75fd7124c3456730bce2db` |
| `.cache/fifo-gadget-windows-amd64.test.exe` | 19,646,464 | x86-64 PE32+ | `a6aee66449b0421c73aa68bd370f748eeb24f94d6537c6c22754e015e14515a6` |

### 待 Muse 验收

本机 Docker daemon 不可连接，未运行 Linux / Windows 测试二进制，也未重跑远端 Actions。Muse 需在支持 FIFO 的 Linux 文件系统执行上述全量限时测试，确认两项 FIFO 回归实际运行并通过，再重跑 validate 与发布工作流。本次仅准备中文本地提交，不推送、不创建或移动标签；推送与重新打标签由 Muse 验收后统一处理。

## 2026-12-13：修复 Windows SQLite 共享内存属性冲突

发布工作流 run `49049861346` 对应标签 `v0.2.1-phase3`、提交 `66439c229f8c71986395d21e1e1412507dcb31a0`。保存的 Actions 元数据显示 validate 和五平台构建成功，Windows native-test 失败，macOS native-test 被取消，release / image 未执行。Windows 原生 stdout 的下载接口仍返回 403 / 404，现有注释只有退出码 1，因此以下诊断来自本地 Windows 二进制在 Wine 中的复现，不是已读取远端原生堆栈。

### 复现与修改

- 在项目内配置 Wine `11.23`，使用本机 `go1.27.5 darwin/amd64` 交叉编译 Windows amd64 测试二进制。工具、Wine prefix、临时文件及日志全部留在本项目 NAS 目录。
- 修改前 Store 的 12 个测试因同一错误失败：`chmod ...\\muse-helper.db-shm: Sharing violation.`；Gadget 的管理器测试随 Store 初始化失败。直接从包目录运行已排除测试向量相对路径问题。Gadget 文件操作、取消、截止时间和 Windows Job Object 后代清理在该环境中原本就能通过，没有证据将此次错误归因于这些路径。
- `Store.privateFiles` 在 SQLite 建立 WAL 共享内存后，再通过路径对数据库、WAL、SHM 和主密钥调用 `Chmod(0600)`。Windows 的 Chmod 只设置只读属性，不收紧 ACL；对活跃 WAL-index 重复写属性会遇到共享冲突。现仅在 Windows 跳过这组重复属性写入，Unix 的 0600 设置、打开前普通文件检查、主密钥读取及数据库初始文件处理保留。
- 部署文档明确 Windows 使用现有及继承的文件系统 ACL，程序不会自动配置私密 DACL，部署者需限制数据目录权限。参考 Go 官方 `os.Chmod` 文档：`https://pkg.go.dev/os#Chmod`。
- 复用现有 Store 集成测试覆盖真实 WAL/SHM 创建、账号保存及重开，没有新增只检查平台分支的测试。修改后独立运行 Store（`18.39s`）与 Gadget（`16.16s`）均退出 0；Store 的符号链接密钥用例因 Wine 文件系统不支持创建链接而 SKIP。

### 全量验证

全量兼容层测试的执行器将 TMP、TEMP、TMPDIR、GOTMPDIR 都设为带 `Z:` 盘符的项目内临时目录。早期两轮全量运行仅设置了部分变量，导致 Gadget 收到缺少盘符的宿主临时路径；这些失败保留在原日志中，不计为验证通过。另一轮并行启动 macOS Go 命令遇到 NAS 模块缓存 RLock 错误，最终验证改为顺序执行。

```sh
./scripts/env.sh env GOOS=windows GOARCH=amd64 go test -count=1 -timeout 120s -p 1 -exec=/Volumes/nas/a1708/muse/muse-helper/.cache/windows-wine-exec.sh -json ./...
./scripts/env.sh go test -count=1 -timeout 120s -p 1 -json ./...
./scripts/env.sh go vet -p 1 ./...
git diff --check
```

上述测试与 vet 顺序执行并全部退出 0，`git diff --check` 通过。两次全量测试的 stderr 和 vet 日志均为 0 字节。

| 执行环境 | 通过的测试包 | 顶层用例通过 / 跳过 | Gadget 包耗时 | Store 包耗时 |
| --- | ---: | ---: | ---: | ---: |
| Windows amd64 二进制 / Wine 11.23 | 13 | 82 / 2 | 24.749s | 20.343s |
| macOS amd64 原生 | 13 | 85 / 2 | 12.743s | 5.433s |

- Windows 两项跳过为 Unix shell / process group 用例及 Wine 无法创建符号链接的主密钥用例；Windows 专属 Job Object 后代清理用例实际执行通过。目录链接等用例中的部分符号链接分支也因兼容层不支持而记录不可用，没有将它们计为完整链接覆盖。
- macOS 两项跳过为 FIFO 回归，NAS 文件系统的 Mkfifo 返回不支持；其余测试通过。Linux FIFO 的真实运行仍以 Actions 为准。
- `cmd/muse-helper` 没有测试文件，未计入 13 个测试包。统计汇总为 `logs/windows-fix-test-summary.json`。

日志分别为 `logs/windows-wine-verified-full-test.jsonl`、`logs/windows-wine-verified-full-test.stderr`、`logs/windows-fix-darwin-verified-test.jsonl`、`logs/windows-fix-darwin-verified-test.stderr` 和 `logs/windows-fix-vet.log`。修改前后独立包复现日志为 `logs/windows-wine-before-store.log`、`logs/windows-wine-fixed-store.log`、`logs/windows-wine-fixed-gadget.log`；Actions 元数据位于 `logs/windows-native-49049861346/`。日志及兼容层工具按现有规则忽略，不进入提交。

### 待 Muse 验收

真实 Windows 和 macOS Actions 仍需使用含本修复的提交重新运行；在取得结果前不能声称原生发布门禁已通过。工作流继续要求 validate、五平台 build 和两个 native-test 全部成功，保留每包 120 秒截止时间。仅准备中文本地提交；推送、版本标签及发布由 Muse 验收后处理。

## 2026-12-13：迁移 macOS 原生测试镜像并补齐发布失败诊断

### 远端证据与本轮结论

本轮排查 run `49057302101`，标签为 `v0.2.2-phase3`，提交为 `dafc7415204124861575f725abd0eb39efb27986`。重新读取公开 Actions API，确认 validate 和五平台构建成功，Windows 原生测试失败，macOS 原生测试取消，release / image 跳过。Windows 的测试步骤为 `2026-12-13T02:40:03Z` 至 `02:41:10Z`，共 67 秒；现有 annotation 仅提供退出码 1。日志下载接口返回 403，未取得失败包名、测试名或原生堆栈，不能据此认定具体产品缺陷，也没有证据把 Windows 失败归咎于 CI 环境。

macOS 的独立阻断项已确认：GitHub 官方公告将全部 Actions macOS 14 镜像的退役日期定为 **2026-11-02**。本轮将原生矩阵中的 `macos-14` 改为 `macos-15`，保留 arm64。官方依据为 `https://github.com/actions/runner-images/issues/13518` 和 runner-images 的镜像表。公开元数据保存于 `logs/windows-v023-api-recheck/`，官方资料的本地副本位于 `.cache/windows-v023-github-macos-readme.txt`、`.cache/windows-v023-github-macos-issues.txt`。

**本轮尚未定位 run 49057302101 的 Windows 原生失败根因。** 同 Go 版本、同测试参数的 Wine 全量测试连续三轮通过；未对生产 Go 代码或现有 Go 测试作推测性修改。本提交完成可确认的 runner 迁移、失败可观测性和本地排查记录，仍须由下一轮原生 Actions 验证；不能声称 Windows 故障或 Release 已修复完成。

### 修改内容与门禁

- `.github/workflows/release.yml`：原生矩阵使用 `macos-15` / `windows-latest`；测试步骤显式使用 Bash，调用 `scripts/test-native.sh`；失败时上传 `logs/native-test.jsonl`，artifact 名为 `native-test-${{ matrix.runner }}`。
- `scripts/test-native.sh`：保持 `CGO_ENABLED=0`、`-count=1 -timeout 120s -p 2 ./...`，增加 `-json` 并保存完整输出；管道结束后立即保存 Go 和 tee 的退出码。始终执行诊断，保留 Go 原始失败退出码；日志保存或诊断自身失败也使步骤失败。
- `scripts/annotate-go-test.cjs`：逐行解析 JSONL，将失败包、测试及子测试名和对应输出尾部写入 `::error` annotation；兼容 panic、构建失败和没有 JSON 失败事件的工具链错误，转义 `%`、CR、LF。每个诊断输出尾部最多保留 2000 个字符，完整输出在 artifact 中。
- `.gitattributes`：为新增 Bash 脚本固定 LF；`docs/DEPLOYMENT.md` 补充复现入口、日志位置和 Wine 覆盖限制。

`fail-fast: false`、每包 120 秒截止时间、release 对 validate / build / native-test 的依赖保持有效；没有 `continue-on-error`，没有新增跳过 Windows 的条件，没有降低断言或扩大测试时限。

### Windows 平台审计与复现边界

核查了权限位及 Chmod、SQLite WAL / SHM 与关闭顺序、打开文件的删除和重命名、原子上传覆盖与硬链接、符号链接范围限制、盘符和路径分隔符、长路径、Job Object 与取消后代清理、FIFO 构建约束、临时目录回收、端口与 TIME_WAIT、home、CRLF、可执行位和文件锁。

- Windows 已排除 POSIX 0600 / 0700 位断言；前一提交已修复活跃 SQLite SHM 的重复 Chmod。本轮没有证据支持再跳过其他权限处理。Go 的文件句柄 Chmod 具有 Windows 实现，不能把它与不支持的裸 syscall 等同。
- Gadget 在 publish 前关闭文件，使用 `os.Root` 保持范围约束；`os.SameFile` 对照的两个 FileInfo 均来自句柄查询。没有证据支持删除这些校验。Windows 取消测试使用实际进程句柄与等待，专属 Job Object 回归在 Wine 中实际通过。
- 测试监听器使用回环随机端口；路径由临时目录和 `filepath` 构造，FIFO 测试按 Unix 构建约束编入。没有发现能够从源码证明会导致本轮原生失败的 Unix 假设。
- Wine 在 NAS 上不能创建部分符号链接；除顶层 skip 外，部分顶层 pass 的测试也未执行其链接分支。真实 NTFS 的链接、ACL、进程调度及 Windows Git Bash 行为仍需原生验证。尝试连接家中 Windows 主机的 SSH 超时，未在该主机执行测试。

只读审计记录在 `.cache/windows-v023-gadget-audit.md`、`.cache/windows-v023-storage-audit.md`；它们是排查依据，不是原生 Windows 通过或 CI 环境错误的证明。

初期三轮 Wine `-p 2` 出现包内所有测试 PASS 后的 `Test I/O incomplete 12s after exiting` / `exec: WaitDelay expired before I/O complete`，失败包分别涉及 app / engine，没有 fail test 事件。这与宿主等待兼容层输出管道 EOF 有关，未当作 Windows 原生失败已复现。将本项目专用 Wine server 单独启动并把其标准流指向 DEVNULL 后，该管道症状消失，随后同版本三轮全量均通过；没有修改产品进程行为或 Go 测试以绕过此现象。初期失败日志 `logs/windows-v023-wine-p2-round{1,2,3}.jsonl` 继续保留。

### 工具链与实测结果

上轮本地工具链是 Go 1.27.5，CI 按 `go.mod` 使用 Go 1.26.0。本轮下载并校验官方 Go **1.26.0 darwin/amd64**，SDK 位于 `.tools/go126/go`，归档 SHA256 为 `1ca28b7703cbea05a65b2a1d92d6b308610ef92f8824578a0874f2e60c9d5a22`。NAS 上标准 linker 出现 mmap / SIGBUS，使用 Go SDK 自带的普通文件读写实现构建项目内 compile / link 兼容工具，SDK 源码未改；CI 继续使用标准 SDK。所有工具、Wine prefix、缓存、临时文件和日志均留在本项目 NAS 目录，Go 命令顺序执行。

本地同版本入口为 `.cache/env-go126.sh`，Windows 执行器为 `.cache/windows-wine-exec.sh`；后者将 TMP、TEMP、TMPDIR、GOTMPDIR 指向带 `Z:` 盘符的项目内目录。

```sh
# macOS：与 CI 共用包装脚本及完整参数。
./.cache/env-go126.sh bash scripts/test-native.sh
./.cache/env-go126.sh go vet ./...

# Windows：同版本交叉编译后，经 Wine 运行；此命令连续执行三轮。
./.cache/env-go126.sh env GOOS=windows GOARCH=amd64 go test -json -count=1 -timeout 120s -p 2 -exec=/Volumes/nas/a1708/muse/muse-helper/.cache/windows-wine-exec.sh ./...

# 针对本轮 macOS 清理失败的原断言重复验证。
./.cache/env-go126.sh go test -json -count=10 -timeout 120s -p 2 -run '^TestExtensionCredentialsEncryptedInSQLite$' ./internal/bundle

bash -n scripts/test-native.sh
node --check scripts/annotate-go-test.cjs
git diff --check
```

| 执行环境 / 检查 | 有测试的包通过 | 顶层用例通过 / 跳过 | 退出码 | 实测总用时 |
| --- | ---: | ---: | ---: | ---: |
| Go 1.26 Windows amd64 / Wine，第 1 轮 | 13 | 82 / 2 | 0 | 未单独记录墙钟总用时 |
| 同上，第 2 轮 | 13 | 82 / 2 | 0 | 62.209s |
| 同上，第 3 轮 | 13 | 82 / 2 | 0 | 61.508s |
| Go 1.26 macOS amd64 原生，最终全量复跑 | 13 | 85 / 2 | 0 | 51.474s |
| Go 1.26 macOS vet | — | — | 0 | 50.395s |
| macOS 密文持久化单例，连续 10 次 | 1 | 10 / 0 | 0 | 19.732s |

Windows 三轮 stderr 均为 0 字节；vet 日志为 0 字节。`cmd/muse-helper` 无测试文件，不计入 13 个测试包。成功日志为 `logs/windows-v023-go126-wine-p2-round{1,2,3}.jsonl`、`logs/windows-v023-go126-darwin-p2-final.jsonl`，包装脚本输出为 `logs/windows-v023-macos-go126-native-wrapper-final.log`，vet 输出为 `logs/windows-v023-macos-go126-vet.log`。各次退出码和耗时另见 `logs/windows-v023-go126-wine-p2-results.json`、`logs/windows-v023-local-verification-results.json`、`logs/windows-v023-macos-final-result.json`、`logs/windows-v023-macos-bundle-repeat-results.json`。Windows 全量实际完成了所有测试包的交叉编译与兼容层运行。

顶层测试总数差异已按本轮 JSON 事件复核：Windows 编入 84 个，macOS 编入 87 个。

| 用例 | Windows / Wine | macOS |
| --- | --- | --- |
| `gadget.TestWindowsJobCancellationAndDescendantCleanup` | 通过 | 未编入 |
| `gadget.TestProcessGroupCancellationAndBackgroundCleanup` | 未编入 | 通过 |
| `gadget.TestRunAsRejectsRootAndUnprivilegedSwitch` | 未编入 | 通过 |
| `gadget.TestFileFIFORejectedWithoutBlocking` | 未编入 | NAS 不支持 FIFO，跳过 |
| `fsutil.TestOpenRegularFIFORejectedWithoutBlocking` | 未编入 | NAS 不支持 FIFO，跳过 |
| `gadget.TestExecutorSystemRunLimits` | 原有 Unix shell 检查跳过 | 通过 |
| `store.TestSymlinkKeyRejected` | Wine 无法创建符号链接，跳过 | 通过 |

共同用例中的其余顶层结果一致。82 与 85 的差额来自构建约束和上述共同用例的 skip 差异，没有新增或删除测试。

### macOS 初次失败与诊断自身验证

macOS 第一次同版本全量运行退出 1：`TestExtensionCredentialsEncryptedInSQLite` 在临时目录清理时报告 `unlinkat .../muse-helper.db: resource busy`，记录总用时 `166.722s`。测试主体没有查询、密文、重开或已检查的初始 Close 断言失败；审计未发现 Cleanup / Close 顺序错误或遗留 Rows / 文件对象。测试退出后对残留数据库执行 lsof 无结果，但这不能证明故障当时没有句柄，也不能据此认定一定是 NAS 问题。

保持代码、断言、清理与时限不变，该单例连续 10 次通过，随后原有 `-count=1 -timeout 120s -p 2 ./...` 全量复跑通过。首次失败日志 `logs/windows-v023-go126-darwin-p2.jsonl` 和 `.cache/windows-v023-cleanup-audit.md` 保留，未通过跳过、重试包装或删除清理掩盖；它不是 Windows 原生根因的证据。新 annotation 脚本在此次实际失败中正确输出了失败测试及包名。

Bash / Node 语法检查、PyYAML 完整解析与矩阵、Bash、CGO、发布依赖、无 continue-on-error 和 LF 断言均通过。诊断脚本的 7 组成功 / 失败场景、4 组 tee / Node 故障注入，以及独立复核的 6 组场景全部通过；验证了测试失败、子测试、panic、JSON / 非 JSON 构建失败、缺少工具、输出转义及原始退出码保留。另用既有真实失败 Wine 日志验证 annotation 输出。证据在 `.cache/windows-v023-native-ci-harness/`、`.cache/native-ci-independent-review/` 和 `.cache/windows-v023-ci-final-review.md`。

### 待 Muse 验收

本轮只作中文本地提交，不推送、不创建或移动标签。Muse 复核后负责推 main、打 `v0.2.3-phase3` 并观察 Actions。必须确认 `macos-15` 实际启动、两个原生测试均通过；若 Windows 再失败，读取新增公开 error annotations 中的包名 / 测试名及输出继续定位，并结合失败 JSONL artifact。真实 Windows / Git Bash、本次 macOS arm64 runner、Linux FIFO 运行和实际 Release 均未由本地验证替代。Windows 故障定位和最终发布验收仍未完成。

## 2026-12-13 修复 Noise 固定向量在 CRLF 检出下的解析失败

`v0.2.3-phase3`（`6f55442`）的 Actions run `49067738611` 中，validate、五平台 build 和 macOS 原生测试通过。Windows job `150934652378` 的注释显示 `TestNoiseFixedVector` 在 `protocol_test.go` 第 31 行调用 `unhex`，第 15 行触发 `encoding/hex: invalid byte: U+000D`。Release 和 image 跳过。

`git ls-files --eol` 显示 `testdata/noise-xx.txt` 在索引和本机工作区均为 LF。`git check-attr text eol` 显示该文件两项均为 `unspecified`，`.gitattributes` 只对 `scripts/test-native.sh` 固定 LF。用 `git -c core.autocrlf=false` 和 `true` 分别执行 `checkout-index`，得到 1,137 字节的 LF 副本和 1,152 字节的 CRLF 副本。两者只差 15 个行尾 CR。旧解析按 `\n` 切行，导致 `init_static` 的 64 个十六进制字符后多出一个 `\r`。

用 Go 1.26.0、`CGO_ENABLED=0` 和 `GOOS=windows GOARCH=amd64 go test -c -o <输出文件> ./internal/protocol` 分别构建修复前后的测试程序。在两份检出的 `internal/protocol` 目录中用 Wine 运行 `-test.run=^TestNoiseFixedVector$ -test.count=1 -test.timeout=120s`。旧版读 LF 通过，读 CRLF 在相同两行复现相同 panic。新版读两份均通过。`internal/protocol/protocol_test.go` 仅在切行前将 `\r\n` 替换为 `\n`。固定向量、十六进制解码、全部断言和发布门禁均保留。

| 本地验证 | 结果 |
| --- | --- |
| macOS amd64 `go test -count=1 -timeout 120s -p 2 -v ./internal/protocol` 和 `go vet ./...` | 协议包 3 项全通过，vet 无输出 |
| macOS amd64 `go test -json -count=1 -timeout 120s -p 2 ./...` | 13 包通过，85 个顶层用例通过，NAS 不支持 FIFO，原有 2 项跳过 |
| 完整 CRLF 检出下 `GOOS=windows GOARCH=amd64 go test -json -count=1 -timeout 120s -p 2 -exec="$PROJECT_ROOT/.cache/windows-wine-exec.sh" ./...` | 13 包通过，82 个顶层用例通过，原有 Unix shell 和符号链接用例跳过 |

`PROJECT_ROOT` 指向项目根目录。前两次全量模拟漏设 Windows 编译目标，宿主程序无法使用 Windows 临时路径，结果作废。最终运行已核对 `go env` 的目标平台、CRLF 副本中的 `go.mod` 和向量的 15 个 CRLF。`TestNoiseFixedVector` 和 Windows 专属 `TestWindowsJobCancellationAndDescendantCleanup` 均通过。日志以 `logs/noise-eol-49067738611-` 为前缀，最终全量记录为 `macos.jsonl` 和 `win-amd64-crlf.jsonl`。

### 待 Muse 验收

仅作本地提交。由 Muse 独立复核后推送 main 并打递增标签，再确认原生 Windows 测试和 GitHub Release 实际发布结果。

## 2026-12-13 复核 v0.2.4 的离线 profile 加载与未审核配置拒绝行为

`testdata/live-audit-20261213/profile.json` 是用于本地对照的测试文件，`version=1`，`name=live-audit-20261213`，`audited=false`。11 个路径、29 个字段映射和 wire 数值均为合成占位。`audit_reference` 记录了只读审计来源和证据缺口。该文件不含凭据，不能用于真实账号验收。

本机未找到 `~/workspace/research/muse-auto-approve/go-panel-design.md`。本次参考项目内的 `go-panel-design.md` 和 `docs/PROTOCOL.md`。前者与相邻 `muse-approver` 目录中的副本 SHA-256 均为 `ce83c9f4ec3eb9ed7b40400cee2e17a636aae9dd36b5d9617923a455767e6cbb`。两份副本一致，未与指定原件比对。设计文档记录了对 `b624187` 的只读审计，未提供完整的 protobuf 字段编号和分块格式。登录分支、会话轮换、网关认证、审批选项和回读也未经过真实服务验证。

`serve` 启动时只保存配置路径，创建客户端时才读取文件。使用 `v0.2.4-phase3` 的 macOS amd64 发布二进制做了三次回环测试。前两次使用仓库中的同一份文件，第三次使用单独的临时合成样本做正向对照。每次均使用独立的空数据目录，面板和所有上游地址均指向 `127.0.0.1` 的临时端口。三个面板启动后均返回 HTTP 200。随后对禁用的虚构账号执行 `proxy_test`，触发客户端创建，统计回环服务收到的连接和请求。

| 模式 | 面板端口 | 回环服务端口 | 创建客户端后的结果 |
| --- | --- | --- | --- |
| `--mock` | 54705 | 54704 | HTTP 200，收到 2 次连接，分别为 `GET /` 和 `GET /ip`，返回测试地址 `192.0.2.1` |
| `--enable-live` | 54720 | 54719 | HTTP 400，错误码 `upstream`，提示真实协议尚未验收，收到 0 次连接 |
| `--enable-live` 临时正向对照 | 55089 | 55088 | 收到 1 次 TCP 连接，识别出 TLS ClientHello 前缀后主动断开。面板按预期返回 HTTP 400，提示网络连接失败 |

正向对照只确认客户端通过本地配置校验并开始建立连接。回环服务只读取了前 6 个字节，未完成 TLS 握手。临时样本已删除，仓库中的配置仍为 `audited=false`。三次运行均关闭全局自动审批，worker 数为 0。三个临时进程均以退出码 0 结束，临时目录已清理。未访问或更改 8787 面板，未使用真实账号，未发送真实登录或审批请求。

`go test -count=1 -timeout 120s -run '^Test(ProfileFileRequiresRegularInput|IncompleteProfileDoesNotInheritMockFields|FailClosedProxyAndLiveGate)$' -v ./internal/remote` 的 3 项测试全部通过。本轮确认了 mock 加载和未审核配置的拒绝行为，未生成可用于真实自动审批的配置，也未验证 live 模式成功连接。

## 2026-12-13 区分真实连接开关、本地配置检查和 VM 连接状态

此前管理员面板只要开启真实连接且未启用模拟模式，就会返回 `protocol_verified=true`，即使没有指定配置文件。现在管理员面板 `overview` 和 MCP `get_status` 共用本地检查，分别返回开关 `live_enabled`、模拟模式 `mock`、配置检查结果 `protocol_status` 和权限范围内的 `workers`。兼容字段 `protocol_verified` 固定为 `false`。状态含义见 [协议文档](docs/PROTOCOL.md#面板和-mcp-的协议状态)。导出的部署说明已明确 `doctor` 只检查本地数据。

配置检查和客户端创建共用解析逻辑。两者都拒绝超过 128 KiB 的文件，包括在第 128 KiB 后追加的空白或额外 JSON。名称和审核引用不能只有空白。查询配置状态不会创建网络连接。替换配置后，下次查询会检查新内容，已有连接仍以各台 VM 的运行记录为准。

| macOS amd64 本地验证 | 实测结果 |
| --- | --- |
| `go test -json -count=1 -timeout 120s -p 2 ./...` | 13 个有测试的包通过，88 个顶层用例通过，0 失败。NAS 不支持 FIFO，跳过 2 项。命令入口包无测试。日志在 `logs/protocol-status-go-test.jsonl`。 |
| `go vet ./...` 和 `git diff --check` | 均通过，无输出。 |
| 修改页面提示和导出说明后执行 `go test -count=1 -timeout 120s -p 2 ./internal/app ./internal/panel` | 两个包通过，用时分别为 5.053 秒和 0.024 秒。 |
| JavaScriptCore 运行页面渲染函数，使用模拟 DOM | 9 组输入通过，覆盖全部 6 种状态、模拟模式下的无效配置、未知值和缺失值。未做浏览器布局验收。 |
| `go build -buildvcs=false -o .cache/tmp/protocol-status-check-20261213 ./cmd/muse-helper` | 测试二进制 19,529,408 字节，只用于本地回环验证。 |

回环验证使用 4 个独立的临时面板，每个面板只有一个停用的虚构账号。面板及上游地址均为 `127.0.0.1` 的临时端口。管理员面板与单账号 MCP 共比对 6 轮，依次得到 `disabled`、`profile_missing`、`profile_unverified`、`invalid_config`、`profile_unverified`、`mock`。中间三轮在同一进程中读取、删除和恢复离线样本的临时副本。两端结果逐轮一致，worker 数均为 0，上游收到 0 次连接。4 个进程均正常退出，临时数据已清理。

可用 `go test -count=1 -run '^Test(ProtocolStatusAndClientChecks|ProfileSizeBoundary|ProtocolStatusIsLocalAndConsistent)$' ./internal/remote ./internal/app` 复现配置边界和两个接口的一致性检查。`local_checks_passed` 仅用合成数据在本地验证。仓库里的样本仍为 `audited=false`。真实服务兼容性和 VM 连接仍待 Muse 验收。

## 2026-12-13 去掉密码最小位数限制

管理员要求不再限制面板密码设置位数，一位密码也要能接受。经全仓检索，账号登录密码、代理密码、SSH 私钥口令原本就没有最短位数限制；存在最小限制的是管理员首次设置、SQLite 管理员记录，以及同类迁移加密口令。当前四处统一只拒绝空值，并保留既有 1024 字节输入上限：`internal/panel/server.go`、`internal/store/store.go`、`internal/bundle/bundle.go` 和 `internal/cli/cli.go`。CLI 一次读取的 MCP 令牌也走同一个密钥文件辅助函数，因此允许单个字符，但仍拒绝空文件。两次输入一致等前端安全无关校验保留。

首次设置提示改为“可为任意长度的非空密码”；README 和迁移文档同步去掉“至少 12”的说明。新增管理员设置、存储层、迁移口令和 CLI 密钥文件的单字符正向测试，同时验证空值仍被拒绝；面板用例先在未初始化状态确认空密码返回 400，再确认一位密码返回 200。

本地使用 Go 1.26.0 执行 `go test -json -count=1 -timeout 120s -p 2 ./...`：13 个有测试的包全部通过，177 个顶层用例通过，原有 2 个 FIFO 用例因当前 NAS 不支持 FIFO 跳过，0 个失败。`go vet ./...` 无输出。日志分别为 `logs/password-limit-go-test.jsonl` 和 `logs/password-limit-go-vet.log`。
