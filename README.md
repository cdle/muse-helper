# muse-helper

Go 单二进制审批控制台。用于多账号、每账号多 VM 的网络审批观察与管理，支持独立代理、加密 SQLite 存储、中文网页面板、MCP 与加密配置迁移。

当前为阶段二 MVP 验收版本。默认只观察，全局、账号、VM 三层自动审批开关均需明确开启。仅 `network` 可自动处理，未知类型与 `privileged` 永不自动批准；决策只选服务端提供的选项，并原样使用 scope，回读确认后记录成功。

## 下载与启动

发布地址：https://github.com/cdle/muse-helper/releases 。选择对应平台包，使用同一 Release 的 `SHA256SUMS` 核对下载文件。支持 Linux amd64/arm64、macOS amd64/arm64 与 Windows amd64。

```sh
./muse-helper version
./muse-helper serve --data-dir ./state
```

默认绑定 `127.0.0.1:8787` 并打开浏览器。首次访问设置至少 12 字符的管理员密码，再添加账号、配置代理。自动打开浏览器不适用时加 `--no-open`。Windows 使用 `muse-helper.exe`。

真实协议字段尚待 Muse 验收。默认启动仅供面板配置；真实请求需同时提供经审核的 profile 和 `--enable-live`。本地 `--mock` 模式强制所有端点为回环地址。协议假设与验收步骤见 [docs/PROTOCOL.md](docs/PROTOCOL.md)。

## MCP 与迁移

面板可生成管理员或单账号 MCP 令牌。Streamable HTTP 地址为 `/mcp`，使用 Bearer 认证。stdio 模式转发到同一已运行的服务，避免启动重复 worker：

```sh
./muse-helper mcp-stdio --url http://127.0.0.1:8787/mcp --token-file ./mcp-token
./muse-helper doctor --data-dir ./state
./muse-helper export --data-dir ./state --mode full --out ./transfer.bundle --passphrase-file ./bundle-passphrase
./muse-helper import --data-dir ./state --in ./transfer.bundle --passphrase-file ./bundle-passphrase --vm-mode
```

令牌与 bundle 口令通过权限仅限所有者的文件提供。面板导出同时生成可交给 Muse 的部署说明。`full` 包含登录会话；`config` 去掉会话、保存的登录密码、代理密码及 Bark 地址。导入先自动备份，再原子恢复；导入后全部自动审批关闭，旧 MCP 令牌撤销，目标机重新初始化管理员。首次导入 VM 时，回环或直连代理会暂停对应账号。

完整部署、服务持久化、本地复现和 VM 首次外联放行步骤见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。测试、未验证项与实测产物见 [REPORT.md](REPORT.md)。

## 开发

需要 Go 1.26 或更高版本，以及 Python 3（仅打包使用）。普通环境直接运行：

```sh
go test ./...
go vet ./...
node --check internal/panel/web/app.js
VERSION=v0.1.0 TARGET_OS=linux TARGET_ARCH=amd64 ./scripts/build.sh
```

当前 NAS 工作区使用 `./scripts/env.sh` 将工具链、缓存和临时文件固定在项目内。`v*` 标签或手动触发的发布流水线先检查与测试，再构建五平台归档、SHA256SUMS、GitHub Release 和 GHCR 双架构镜像。仓库发布由用户验收后触发。

Gadget 与内置 SSH 属于阶段三，阶段二验收后继续。依赖与向量来源见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
