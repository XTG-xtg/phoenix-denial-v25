# Redmi K30 4G 的 Denial Mobile V25 指纹适配

适用于已安装 Denial Mobile V25 UFS 的 Redmi K30 4G（phoenix，SM7150），支持侧边 Goodix GF3626ZS1 指纹和旧版 Keymaster 4.0 Gatekeeper。

验收启动镜像包含 V25 initramfs 与原厂 DTB。[SHA256SUMS.txt](SHA256SUMS.txt) 提供验收和回滚镜像的校验值。GPL 内核源码位于 [phoenix-k30-4g-v25-gf3626](https://github.com/XTG-xtg/linux-perpetua/tree/phoenix-k30-4g-v25-gf3626)，基于 linux-perpetua 的 perpetua/v7.4 提交 c518ff08a43d4834e71558a4bc2f588c65afcc57。

| 用户态软件包 | 版本 |
| --- | --- |
| libgusb | 0.4.9-2 |
| libfprint-phonewave | 2026.12.25.r60-2 |
| fprintd | 1.94.5-2 |
| fingerprint-phonewave | 2026.12.25.r60-2 |

Phonewave 沿用上游，本项目未创建其 fork。用户态衍生源码保留 Phonewave 的 MIT 版权声明和文件各自的 SPDX 标识。许可证见 [LICENSES](LICENSES/)。

发布版 gf3626-qseecom-resident.service 设置了 **CapabilityBoundingSet=CAP_SYS_ADMIN** 和 **Environment=GF_SYNC_HMAC_KEY=1**，与通过验收的启动环境一致。能力设置用于 QSEECOM 操作，环境变量启用指纹认证所需的 Keymaster 密钥同步。

**切勿向 Keymaster 发送命令 0x204。**

本仓库提供源码、配置、服务单元和脚本。专有固件、Keymaster trustlet、软件包归档和指纹录入数据均未随仓库分发。固件须从自己的匹配固件中提取。

- [构建内核和用户态组件](docs/build.md)
- [校验和刷入启动镜像](docs/flash.md)
- [回滚用户态和启动镜像](docs/rollback.md)
- [从自己的固件提取 Goodix 文件](docs/firmware-extract.md)
