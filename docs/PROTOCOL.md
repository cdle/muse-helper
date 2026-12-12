# 协议实现、假设与验收

## 已验证的本地协议部分

协议原语由本项目独立实现：Noise_XX_25519_AESGCM_SHA256、受限 protobuf 字段与 RPC 帧编解码、分片重组、密码浏览器信封。固定向量、篡改拒绝与无效帧测试位于 internal/protocol。Noise 向量是公开测试数据并保留 BSD-3-Clause 许可；密码信封向量由项目内独立 Python 脚本使用 PyNaCl/libsodium 与 cryptography 生成。

HTTP 登录与 token、Noise WebSocket、审批和回读通过 internal/remote 的本地夹具验证。mock 覆盖邮箱/OTP、密码、二步、账号选择、VM 列表、会话轮换及决策 scope。所有值为公开测试夹具；没有真实会话或真实请求。

## 真实协议尚未验证的部分

审计未给出完整 protobuf 字段号、帧头与事件结构，mock-v1 是本地测试配置。密码信封原语已逐字节校验，外层 `1|keyID|uint16LE(sealed_len)|sealed_key|tag|ciphertext` 仍是明确假设。restart/send-otp/confirm 的字段、二步与账号选择分支、VM/session/token 响应、审批 payload/decision_options 与回读路径，均需 Muse 验收。

服务端 attestation、静态密钥验证、网关认证、真实 token 生存期与风控频率尚未验证。实现保留 profile 与明确的开关，禁止默认把 mock 结构发送给真实端点。

## profile 配置与验收步骤

remote.Profile 与 protocol.WireProfile 为版本化 JSON 结构，定义 paths、fields、wire 字段号与 Noise 握手相关参数。结构定义在 internal/remote/types.go 与 internal/protocol/wire.go。测试使用 MockProfile，仅可对回环 mock 端点运行。

真实运行需用户在面板自主登录后，由 Muse 提供脱敏结构并核对路径、字段、scope、帧头与握手。profile 必须 version=1、明确命名、audited=true、audit_reference 非空，且字段完整；使用 `--profile ./profile.json --enable-live` 才允许真实连接。审核标记代表部署方对配置的确认，不构成对未知协议的自动验证。

先保持所有自动开关关闭，验证代理出口、自连接放行、OTP/密码/二步/账号选择、VM 枚举与会话保存。再检查滚动 touch、断线重连与按账号熔断。使用人工构造的审批核对 payload.type、目标、decision_options，选择一次批准或拒绝并回读。只有 confirmed 状态被记作成功。未知类型和 privileged 必须保持跳过。

## MCP

实现无会话的 Streamable HTTP JSON 响应模式，POST /mcp；GET/DELETE 返回 405。支持协议协商 2025-03-26、2025-06-18、2025-11-25，每次请求重新验证 Bearer，导入撤销令牌后下一请求失效。校验 Host、Origin、媒体类型、体积和 Accept。无服务端推送或 SSE 流，也不依赖 MCP-Session-Id。stdio 作为本地转发客户端，确保始终只有一个权威 worker 服务。
