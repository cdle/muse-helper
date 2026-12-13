# muse-helper 部署与本地验收

## 本机与持久数据

从 https://github.com/cdle/muse-helper/releases 下载目标平台包并核对同版 SHA256SUMS，解压后启动 `muse-helper serve --data-dir ./state`。默认端口为 127.0.0.1:8787。首次设置管理员密码，添加账号，配置代理并完成面板中的登录。策略默认只观察，新增账号的自动审批关闭。

`state` 保存数据库、数据库主密钥和导入前备份。数据库敏感记录用 AES-256-GCM 认证加密；主密钥在独立 `master.key` 中。Unix 目录请求权限 0700，普通文件请求 0600；Windows 依赖文件系统现有及继承的 ACL，程序不会自动配置私密 DACL，部署时需用 NTFS ACL 将访问范围限制为当前运行用户。备份必须一起保存数据库与匹配主密钥。不要在有服务运行时执行离线 import/export；使用管理员面板操作可与 worker 同步。

SQLite 使用 WAL、busy_timeout 5000ms、FULL 同步和单进程串行写入。macOS 使用 flock 与独占 WAL，不使用共享内存文件；文件锁随进程退出释放，同一数据目录仅运行一个进程。网络卷的权限及锁语义由文件系统决定；当前 NAS 上 chmod 0600 报告为 0700，仍仅限所有者。生产持久目录推荐目标主机本地磁盘。

## Muse VM 首次外联

1. 先在 Muse 中手动放行外部代理服务器。VM 内直连 muse.ai 与 hatch.metaaivm.com 的硬屏蔽不能通过重试绕过。
2. 每账号选择外部可达 HTTP、HTTPS 或 SOCKS5 代理。VM 模式禁止 direct、localhost、回环、未指定与链路本地地址；DNS 解析到这些地址也拒绝。登录、token touch、Noise 与通知均通过该账号的代理，失败不回退直连。VM 如设置 HTTPS_PROXY，则仅用作连向账号外部代理的上一跳。
3. 导入 bundle 时加 `--vm-mode`，或在面板勾选 VM 模式。无效代理账号会暂停并显示警告；改好代理后再启用账号。
4. 执行 `doctor` 检查本地持久数据。获得 Muse 验收的 profile.json 后，以 `serve --data-dir ./state --vm-mode --no-open --enable-live --profile ./profile.json` 启动。
5. 在管理员面板或 MCP `get_status` 中查看[协议配置检查结果](PROTOCOL.md#面板和-mcp-的协议状态)。`local_checks_passed` 只说明本地配置通过检查。用面板的“测试代理”检查可达性和出口 IP，再逐台核对 VM 的 `state`、`last_poll` 和 `self_connection_allowed`。先只观察，核对目标、类型、decision_options 与 scope，再明确开启需要的全局、账号、VM 开关。

默认只监听 localhost。远程使用 SSH 转发 `ssh -L 8787:127.0.0.1:8787 host`，或绑定明确的私网/mesh 地址并设置 `--public-url` 为访问 URL。地址验证拒绝公共 IP 与通配监听。HTTP 适合 localhost 或受保护的私网；如经 TLS 代理，使用相同 Host 的 URL，代理上游需正确配置来源。

## 配置包迁移

面板导出选择完整迁移或仅配置，下载 bundle，另行保存一次性显示的随机口令。面板同时提供可发给 Muse 的部署说明。完整迁移包含登录会话、选择保存的登录密码、Gadget 配对材料及 SSH 私钥；仅配置去除这些信息及代理密码、Bark 地址。

CLI 从权限 0600 的口令文件读取口令，避免命令参数保存口令。口令须为非空且不超过 1024 字节：

```sh
chmod 600 ./bundle-passphrase
./muse-helper export --data-dir ./state --mode full --out ./transfer.bundle --passphrase-file ./bundle-passphrase
./muse-helper import --data-dir ./destination --in ./transfer.bundle --passphrase-file ./bundle-passphrase --vm-mode
./muse-helper doctor --data-dir ./destination --vm-mode
```

导入会验证格式、schema、Argon2id/AES-GCM 认证与明文校验和；不兼容或错误口令不修改目标。有效导入在同一写入锁下先用 VACUUM INTO 自动备份，再事务替换配置。目标已有管理员和凭据均撤销，重新设置管理员。全局/账号/VM 自动审批及 Gadget 自启一律关闭，SSH 待确认指纹清空、固定指纹保留。CLI 会打印备份路径与代理警告，面板成功导入后退出当前会话。确认恢复成功后再处理转移 bundle 与口令文件。

## MCP 接入与复现

管理员面板中选择“管理员”或一个账号生成 MCP 令牌，将其写入权限仅限所有者的文件。`mcp-stdio --token-file ./mcp-token` 将标准输入逐行 JSON-RPC 转发给同一服务，标准输出仅含 JSON-RPC。也可直接使用 `http://127.0.0.1:8787/mcp` 和 `Authorization: Bearer <token>`；POST 的 Accept 需同时包含 application/json 与 text/event-stream。

工具包含 list_accounts、get_status、list_pending、list_audit、set_auto_approve、set_policy、set_proxy、test_proxy、approve_once、deny、create_login_link、gadget_status/start/stop 与 ssh_hosts/test/run；管理员另有 pause_all。单账号令牌的省略账号参数自动限定到该账号，跨账号请求拒绝。全局自动审批只能在管理员面板开启。set_proxy 只接受非敏感信息，返回一次性面板链接补录密码；MCP 不接收登录密码、验证码、代理密码与会话。链接十分钟有效，只能兑换一次。

可复现的纯本地测试：

```sh
go test -count=1 -v ./internal/panel ./internal/mcp ./internal/app
go test -count=1 -v ./internal/remote ./internal/engine
go test -count=1 -v ./internal/store ./internal/bundle
```

这些测试只创建假账号和 127.0.0.1 的 HTTP/WebSocket 服务器，覆盖面板会话/CSRF/来源、MCP 认证和分级权限、登录状态机、Noise 审批、代理失败、token 轮换、审批回读、导入撤销凭据与恢复。`scripts/smoke.py` 启动打包的本机二进制做面板 HTTP、MCP、加密迁移及正常 / 强制终止恢复检查，可运行 `python3 scripts/smoke.py dist/muse-helper_v0.2.0-phase3_darwin_amd64/muse-helper` 复现（按本机平台选择二进制）。`--mock` 需同时提供 base-url、gateway-url、ip-url 为本地回环端点，不使用真实账号。

## systemd 与 Docker

Linux 可将二进制放入 /usr/local/bin，创建仅运行此服务的 muse-helper 用户，安装 `deploy/muse-helper.service`。unit 使用 StateDirectory、UMask=0077 和受限写目录。按需在 ExecStart 加 --vm-mode、--enable-live 与 profile；profile 也须由运行用户读取。启用后重启机器，使用 doctor 与 MCP get_status 核对账号、代理和 worker 恢复。

`deploy/compose.yml` 面向支持 host 网络的 Linux，保持服务只绑定主机 loopback，无映射到公网的端口。先创建 state 并赋予容器用户 65532 写权限，再 `docker compose -f deploy/compose.yml up -d`。macOS/Windows 推荐原生二进制或 Linux VM。镜像包含静态二进制、bash 与 CA 证书，默认以 UID/GID 65532 运行，根文件系统只读、无额外 capability。上线前请按实际 VM 代理与 profile 修改命令。

当前线程只验证本地代码与产物，不安装持久服务。CI/GHCR 推送、目标平台真实运行与重启验收见 REPORT.md 的待验收项。

Gadget 的运行目录与文件权限、SSH 指纹确认、MCP 工具及 SDK 行为差异见 [EXTENSIONS.md](EXTENSIONS.md)。systemd 的受限写目录与 Docker 的只读根文件系统会进一步约束 Gadget 文件和命令；需操作其他路径时由部署者显式配置允许的挂载和目录。

## 发布门禁与原生测试诊断

发布前必须通过 Linux validate、五平台构建，以及 `macos-15`（arm64）和 `windows-latest` 的原生测试。原生测试使用 `go.mod` 指定的工具链、`CGO_ENABLED=0` 和 `go test -json -count=1 -timeout 120s -p 2 ./...`。可在项目根目录用 Bash 执行相同入口：

```sh
CGO_ENABLED=0 bash scripts/test-native.sh
```

Windows Actions 显式使用 Git Bash；脚本固定 LF 行尾。测试输出保存为 `logs/native-test.jsonl`；失败时，包名、测试名和对应错误尾部写入 Actions error annotations，完整日志另存为失败 job 的 artifact。测试、日志保存或诊断脚本失败都会使该步骤失败，Release 继续等待全部门禁通过。

Wine 可用于复现 Windows 二进制行为，但无法替代原生 Windows 验收；文件系统链接、ACL 和进程行为的覆盖限制必须随本地结果说明。排查时应同时核对 Go 版本、`-count=1` 和 `-p 2`，避免将不同工具链或兼容层差异当作原生 CI 的错误证据。

## macOS SMB 工作区构建

本次工作区在 SMB 卷上，Go 的缓存索引、模块读锁和编译器 mmap 读取分别出现过不兼容。`scripts/env.sh` 将工具链、缓存与临时目录固定在项目中，并关闭 goindex。顺序执行 Go 命令可避免并发模块读锁冲突。若再遇到编译器 SIGBUS，可运行：

```sh
./scripts/env.sh python3 scripts/prepare-nas-tools.py
./scripts/env.sh env VERSION=v0.2.0-phase3 TARGET_OS=darwin TARGET_ARCH=amd64 ./scripts/build.sh
```

这个可选兼容层用 Go SDK 自带的普通文件读写实现替换 compiler/linker 的 mmap 实现，通过 overlay 重建项目内工具；原 SDK 源码不变。`env.sh` 检测到工具后设置项目内 toolexec。修改只影响工具读取与输出文件的方式，产品代码、目标架构和编译参数相同。普通本地磁盘与 CI 直接使用标准 Go 工具链。
