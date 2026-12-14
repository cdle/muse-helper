# muse-helper

Go 单二进制审批控制台。用于多账号、每账号多 VM 的网络审批观察与管理，支持独立代理、加密 SQLite 存储、中文网页面板、MCP、Home Link Gadget、内置 SSH 与加密配置迁移。

当前为阶段三本地验收版本。默认只观察，全局、账号、VM 三层自动审批开关均需明确开启。仅 `network` 可自动处理，未知类型与 `privileged` 永不自动批准；决策只选服务端提供的选项，并原样使用 scope，回读确认后记录成功。

## 下载与启动

发布地址：https://github.com/cdle/muse-helper/releases 。选择对应平台包，使用同一 Release 的 `SHA256SUMS` 核对下载文件。支持 Linux amd64/arm64、macOS amd64/arm64 与 Windows amd64。

```sh
./muse-helper version
./muse-helper serve --data-dir ./state
```

默认绑定 `127.0.0.1:8787` 并打开浏览器。首次访问设置任意长度的非空管理员密码，再添加账号、配置代理。自动打开浏览器不适用时加 `--no-open`。Windows 使用 `muse-helper.exe`。

真实协议字段尚待 Muse 验收。默认启动仅供面板配置；真实请求需同时提供经审核的 profile 和 `--enable-live`。本地 `--mock` 模式强制所有端点为回环地址。协议假设与验收步骤见 [docs/PROTOCOL.md](docs/PROTOCOL.md)。

## MCP 与迁移

### 宿主机初始配置

`bootstrap` 在已有管理员的面板数据目录中按登录标识幂等创建或更新账号，默认使用观察策略并关闭全局、账号和 VM 自动审批。先停止面板服务，在宿主机运行命令，然后重新启动服务；`--data-dir` 必须指向面板实际使用的数据目录。该命令不会设置或重置管理员密码。首次运行会新建管理员 MCP 令牌文件（权限 0600）；重复运行复用该文件，只有指定 `--rotate` 才轮换令牌。命令输出含有效十分钟、只能兑换一次的账号登录链接，请通过受信任渠道交给目标用户。

```sh
./muse-helper bootstrap --data-dir /path/to/state --name '<账号名称>' --contact '<邮箱或手机号>' --proxy-url 'socks5://<代理主机>:<端口>' --public-url 'http://<面板地址>:<端口>' --token-file /secure/path/mcp-admin-token
```

`--proxy-url` 可用 `direct`、`http://`、`https://` 或 `socks5://` URL；不传时新账号使用面板默认代理，重复运行不改已有账号代理。已有代理需更新时再次提供该参数。已有令牌需轮换时加 `--rotate`。运行 `./muse-helper bootstrap --help` 可查看参数。

面板可生成管理员或单账号 MCP 令牌。Streamable HTTP 地址为 `/mcp`，使用 Bearer 认证。stdio 模式转发到同一已运行的服务，避免启动重复 worker：

```sh
./muse-helper mcp-stdio --url http://127.0.0.1:8787/mcp --token-file ./mcp-token
./muse-helper doctor --data-dir ./state
./muse-helper export --data-dir ./state --mode full --out ./transfer.bundle --passphrase-file ./bundle-passphrase
./muse-helper import --data-dir ./state --in ./transfer.bundle --passphrase-file ./bundle-passphrase --vm-mode
```

令牌与 bundle 口令通过权限仅限所有者的文件提供。面板导出同时生成可交给 Muse 的部署说明。`full` 包含登录会话、Gadget 配对材料及 SSH 私钥；`config` 去掉这些凭据、保存的登录密码、代理密码及 Bark 地址。导入先自动备份，再原子恢复；导入后全部自动审批与 Gadget 自启关闭，旧 MCP 令牌撤销，目标机重新初始化管理员。首次导入 VM 时，回环或直连代理会暂停对应账号。

完整部署、服务持久化、本地复现和 VM 首次外联放行步骤见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。测试、未验证项与实测产物见 [REPORT.md](REPORT.md)。

## Gadget 与 SSH

管理员在账号卡片进入 Gadget 页面，导入独立的 `pairing.json`、`identity.json` 与 SDK token，配置后启动。每账号当前支持一个 Gadget worker；默认开放 `device.guide` 与 `device.health`。文件读写限配置目录，`system.run` 需显式开启并填写精确命令白名单。Unix 的文件和命令操作必须使用非 root 账号；Windows 使用当前服务用户。第一版不含蓝牙配对、语音、视频或聊天。

SSH 页面可添加主机、生成或导入密钥、复制公钥，首次测试连接后核对并固定服务器指纹。指纹变化会拒绝连接；默认仅允许勾选的预置只读命令，任意命令需管理员明确开启。私钥存于加密账号记录，面板与 MCP 均不返回私钥。详细操作与平台限制见 [docs/EXTENSIONS.md](docs/EXTENSIONS.md)。

## 开发

需要 Go 1.26 或更高版本，以及 Python 3（仅打包使用）。普通环境直接运行：

```sh
go test ./...
go vet ./...
node --check internal/panel/web/app.js
node --check internal/panel/web/extensions.js
VERSION=v0.2.0-phase3 TARGET_OS=linux TARGET_ARCH=amd64 ./scripts/build.sh
```

当前 NAS 工作区使用 `./scripts/env.sh` 将工具链、缓存和临时文件固定在项目内。`v*` 标签或手动触发的发布流水线先检查与测试，再构建五平台归档、SHA256SUMS、GitHub Release 和 GHCR 双架构镜像。仓库发布由用户验收后触发。

依赖与向量来源见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
