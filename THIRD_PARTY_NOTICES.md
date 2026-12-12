# 第三方来源与许可证

本项目未运行或复制无许可证的 muse-guardian 等参考项目代码；协议事实来自用户提供的设计审计，具体实现独立编写。

| 来源 | 用途 | 许可 |
| --- | --- | --- |
| Noise 协议公开测试向量 | testdata/noise-xx.txt 的固定向量 | BSD-3-Clause，全文在 docs/licenses/noise-vectors-BSD-3-Clause.txt |
| github.com/coder/websocket | WebSocket 传输 | ISC |
| golang.org/x/crypto、x/net、x/sys 与 x/text | 加密/KDF、代理与平台支持 | BSD-3-Clause |
| modernc.org/sqlite | 纯 Go SQLite 驱动 | BSD-3-Clause；其 SQLite 核心为公有领域 |
| modernc.org/libc、mathutil、memory | SQLite 运行时 | BSD-3-Clause |
| github.com/dustin/go-humanize、google/uuid、mattn/go-isatty、ncruces/go-strftime、remyoudompheng/bigfft | 间接依赖 | 各模块内原始 LICENSE 文件 |

依赖版本和校验和固定在 go.mod 与 go.sum。Python 信封向量生成脚本用 PyNaCl/libsodium 与 cryptography 作独立结果校验，不打入 Go 产品。阶段三所需 Gadget SDK 未纳入本阶段二产品；后续使用须保留 Apache-2.0 声明。

发布归档的 docs/licenses/ 包含 Go LICENSE 与实际链接模块的原始许可证 / 声明文本，由 scripts/licenses.py 收集。Docker 镜像保留相同来源的文本于 /licenses。Go 自带的编译工具文件读写兼容层只保存在项目内工具目录，未编入产品。
