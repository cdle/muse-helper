# muse-helper 实现报告

日期：2026-12-12。所有验证仅使用固定假数据与 127.0.0.1 本地 mock；未使用真实账号、未发真实登录或审批请求。未部署生产服务、未推送远端。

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
