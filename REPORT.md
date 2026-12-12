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

## 阶段二

正在实现。自动审批全局/账号/VM 默认关闭，只观察默认策略；未验证协议默认禁止真实 worker 连接。
