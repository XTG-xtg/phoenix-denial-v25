# Redmi K30 4G（`phoenix`，SM7150）Denial Mobile V25 开源适配项目

本项目面向 **Redmi K30 4G / POCO X2（`xiaomi,phoenix`，Qualcomm SM7150）**，记录并开源将 **Denial Mobile V25（主线 Linux `7.4.0+` / Denial `0.7.12`）** 适配到内置 UFS 启动的完整方案，涵盖内核分支、显示与触控、音频、无线/USB 网络、**侧边汇顶 Goodix GF3626ZS1 指纹识别**以及**旧版 Keymaster 4.0 硬件 Gatekeeper**。

- **内核源码仓库**：[`XTG-xtg/linux-perpetua`](https://github.com/XTG-xtg/linux-perpetua)（默认分支 [`phoenix-k30-4g-v25-gf3626`](https://github.com/XTG-xtg/linux-perpetua/tree/phoenix-k30-4g-v25-gf3626)，基于上游 `perpetua/v7.4` 提交 `c518ff08a43d4834e71558a4bc2f588c65afcc57`）
- **本仓库（配套仓库）**：用户态适配源码、内核补丁、配置与 systemd 单元、部署/校验/回退脚本、文档与 Release
- **验收启动镜像 Release**：[`v25.0.0-gf3626`](https://github.com/XTG-xtg/phoenix-denial-v25/releases/tag/v25.0.0-gf3626)（镜像校验值见 [`SHA256SUMS.txt`](SHA256SUMS.txt)）

> **安全红线：切勿向 Keymaster 发送命令 `0x204`！**  
> 对 `phoenix` 原厂 `km4.mbn` 的反汇编确认，命令 `0x204` 会调用 `qsee_blow_sw_fuse(1)` 与 `qsee_blow_sw_fuse(22)`，属于**不可逆硬件熔丝烧录**操作。

---

## 已验证功能与适配状态

以下状态严格基于已归档的真机验收记录，未验收项目已如实标注：

| 模块 / 功能 | 状态 | 说明 |
| --- | --- | --- |
| **内置 UFS 根盘启动** | 已验证 | `/dev/sda32`（`userdata`）ext4 读写挂载并扩容，普通重启后稳定运行，未见根盘 I/O 或 ext4 错误 |
| **显示与 Wayland 会话** | 已验证 | Denial `0.7.12` 内屏已连接（`xiaomi,phoenix-37-02-0b`，`1080×2400`），Mix Island 与 CJK 字体就绪（安装后锁屏/展开视觉细节仍建议自检） |
| **触控屏** | 已验证 | Novatek NT36XXX SPI 触控（`nt36xxx`，`event3`）工作正常 |
| **音频** | 已验证 | ADSP、ALSA 声卡（`xiaomiphoenix`）、TFA9874 功放（`0x0c74`）及 PipeWire Speaker 路由正常；低音量 PCM 硬件指针正常前进，QUP 休眠恢复正常（物理可闻效果建议自检） |
| **网络与管理** | 已验证 | WLAN（WCN3990 / `ath10k`、`wld0`）DHCP、USB NCM 网络与 SSH 均已验证 |
| **物理按键** | 已验证 | `pm8941_pwrkey`、`pm8941_resin` 与音量键 `gpio-keys` 正常 |
| **侧边指纹识别** | 已验证 | **Goodix GF3626ZS1**（`chip_type=0x2b`，TLMM GPIO 57/58/63）：`fprintd` 录入、锁屏已录手指解锁、未录手指拒识、冷启动自启与持久化全部通过（`verify.sh` 24/24 PASS） |
| **硬件 Gatekeeper PIN** | 已验证 | 旧版 **Keymaster 4.0**（`0x1001`/`0x1002` + RPMB 认证提交）：原生锁屏 PIN 设置与解锁通过，原密码/PIN 解锁始终保留为保底 |
| **DroidLoom Android 容器** | 已就绪 | 容器环境已就绪、应用目录可读（具体 Android 应用兼容性/闪退问题未在本次验收中复测） |
| **相机 / 闪光灯 / 蜂窝等** | 未验收 | 内核配置包含基础时钟与驱动项（如 `CONFIG_SM_CAMCC_7150=m`、`CONFIG_SM_VIDEOCC_7150=m`、`CONFIG_QCOM_Q6V5_MSS=y`），但相关功能尚未在本项目验收记录中验证 |

---

## “指纹适配”具体指什么？

用一句话概括：**让 Redmi K30 4G 右侧电源键上的汇顶指纹芯片在主线 Linux 桌面（Denial Mobile V25）下可以正常录入并解锁锁屏。**

1. **硬件确认**：原厂固件同时预留了 FPC（`fpcpho`）和汇顶 Goodix（`gfpho`）两套候选方案；真机探测确认实机芯片为汇顶 **Goodix GF3626ZS1**（侧边电容，`chip_type=0x2b`）。
2. **为什么不能直接用上游方案**：上游 `phonewave` 的 `gf3626-worker` 面向 Beanpod TEE（`/dev/tee0`），而 `phoenix`（SM7150）运行的是高通传统 **QSEECOM**（`/dev/qseecom_app`）以及 **旧版 Keymaster 4.0**（`ta_major=4, ta_minor=0`）。
3. **本项目完成了哪些工作**：
   - **内核侧**：启用 `CONFIG_QCOM_QSEECOM_APP=y` 与 `CONFIG_TEE_FP=y`，将 `QCOM_QSEECOM_MAX_SEND_BUF` 从 `64 KiB` 扩至 `512 KiB`，将 `qseecom` 池上限从 `SZ_8M` 扩至 `SZ_16M`，并新增 `goodix,gf3626` 与 `vreg_fp_vdd1v8`（TLMM 57/58/63）设备树节点。
   - **指纹 Worker 侧**：移植 [`gf3626-qseecom-worker.c`](gf3626-qseecom-worker.c) 与 [`gf3626-qseecom-packets.h`](gf3626-qseecom-packets.h)，将传输层切换为 `/dev/qseecom_app`，修正 `phoenix` `GF_CMD_IRQ` 尾部偏移，并接入 `keymaster64 0x205 -> gfpho 0x6d` HMAC 密钥同步。
   - **Gatekeeper 与安全存储侧**：在 `gatekeeper/` 中为 `gatekeeper-qseecom.c` 补充旧版 Keymaster 4.0 `0x1001`/`0x1002` 二进制协议分支并修复 `0x200` 响应缓冲长度；在 `secure-storage.c` 中仅放行 `/data/vendor/goodix/` 单文件名并重定向至私有目录，拒绝 `/persist` 穿越与 RPMB 密钥烧录（`0x101`）。
   - **系统集成与保底**：不修改 `/etc/pam.d/system-auth`，也不部署屏下传感器专用的 `/etc/denial/fingerprint.json`；密码/PIN 始终可用作锁屏保底解锁。

---

## 仓库目录结构

| 路径 | 用途说明 |
| --- | --- |
| [`gf3626-qseecom-worker.c`](gf3626-qseecom-worker.c) | 面向 SM7150 QSEECOM 移植的 Goodix GF3626ZS1 驻留 worker（支持 `serve`/`enroll`/`verify`、`0x205 -> 0x6d` 密钥同步与私有路径重定向） |
| [`gf3626-qseecom-packets.h`](gf3626-qseecom-packets.h) | 精确对齐 `libgf_ca.so` / `libgf_hal.so` 的协议帧头、`0x4ffa0` IRQ 尾部偏移与 `chip_type=0x2b` 常量定义 |
| [`gatekeeper/`](gatekeeper/) | QSEECOM `keymaster64` Gatekeeper（含 legacy `0x1001`/`0x1002` 分支）、安全存储监听器（`0x2000`/`0x7000`/`0x0b`）、只读探测工具、主机单测、systemd 单元及 `build-aarch64.sh` |
| [`patches/`](patches/) | 内核最小差异补丁 [`phoenix-gf3626-kernel.patch`](patches/phoenix-gf3626-kernel.patch)（已合入 `linux-perpetua` 的 `phoenix-k30-4g-v25-gf3626` 分支） |
| [`overlay/`](overlay/) | 系统覆盖文件：`sensor.conf`、`gf3626-qseecom-resident.service`、`fprintd` drop-in、`gatekeeper` sysusers 与 `sudoers.d/20-phone-fingerprint` |
| [`scripts/`](scripts/) | 带备份的部署脚本 `install.sh`（默认 `--dry-run`）、只读自检脚本 `verify.sh`、一键回退脚本 `rollback.sh` |
| [`docs/`](docs/) | 构建、刷写、回滚与固件提取文档（见下方导航） |
| [`LICENSES/`](LICENSES/) | 许可证全文（`GPL-2.0.txt`、`LGPL-2.1.txt`、`Linux-syscall-note`、`Phonewave-MIT.txt`） |
| [`SHA256SUMS`](SHA256SUMS) | `overlay/`、`scripts/` 与所需用户态软件包的 SHA-256 校验清单 |
| [`SHA256SUMS.txt`](SHA256SUMS.txt) | Release 中验收镜像 `boot-phoenix-denial-v25-gf3626-v2-ufs.img` 与回滚镜像 `boot-phoenix-denial-v25-ufs.img` 的 SHA-256 校验清单 |

### 配套用户态软件包版本

| 用户态软件包 | 版本 |
| --- | --- |
| `libgusb` | `0.4.9-2` |
| `libfprint-phonewave` | `2026.12.25.r60-2` |
| `fprintd` | `1.94.5-2` |
| `fingerprint-phonewave` | `2026.12.25.r60-2` |

### 关键服务运行参数说明

发布版 [`gf3626-qseecom-resident.service`](overlay/usr/lib/systemd/system/gf3626-qseecom-resident.service) 设置了以下两项关键参数，与真机验收环境一致：

- **`CapabilityBoundingSet=CAP_SYS_ADMIN`**：内核 `qcom_qseecom_app` 接口要求 `CAP_SYS_ADMIN` 能力以执行 QSEECOM 操作。
- **`Environment=GF_SYNC_HMAC_KEY=1`**：启用会话启动时的 `keymaster64 (0x205) -> gfpho (0x6d)` 指纹认证 HMAC 密钥同步。

---

## 包含与不包含的内容

### Git 仓库包含
- 本项目的用户态适配源码、头文件、单元测试与内核补丁
- `overlay/` 配置与 systemd 服务单元
- `scripts/` 部署、校验与回退脚本
- 文档、许可证与校验清单（`SHA256SUMS` / `SHA256SUMS.txt`）

### Git 仓库不包含（git 历史中均无）
- 任何 **rootfs / userdata / `.vhdx`** 磁盘镜像
- 任何**专有厂商固件文件**（`gfpho.*`、`fpcpho.*`、Keymaster trustlet `km4.mbn` 等——请从自己设备的匹配固件中提取）
- 任何 **`.pkg.tar.*` 软件包归档及其 `.sig` 签名文件**（需从可信软件源获取后放入本地 `packages/`）
- 任何**指纹录入模板、认证令牌或密钥数据**

### Release 启动镜像说明
- [`v25.0.0-gf3626`](https://github.com/XTG-xtg/phoenix-denial-v25/releases/tag/v25.0.0-gf3626) Release 中发布的启动镜像 `boot-phoenix-denial-v25-gf3626-v2-ufs.img`（17,117,184 字节）适用于**已有的 Denial Mobile V25 UFS 安装**，镜像内含 V25 initramfs、原厂 DTB、ath10k 板卡数据与启动所需的厂商固件。
- 刷写前请务必使用 [`SHA256SUMS.txt`](SHA256SUMS.txt) 校验文件，并自备回滚镜像 `boot-phoenix-denial-v25-ufs.img`（17,108,992 字节，SHA-256：`c4c2b82855b12ecf229cefc4d9f6108b5ea8444d060b3486028d1f08917a1fd9`）。

### 上游关系与许可证
- **Phonewave 沿用上游，本项目未创建其 fork。** 用户态衍生源码保留 Phonewave 的 MIT 版权声明及文件各自的 SPDX 标识。
- 许可证全文见 [`LICENSES/`](LICENSES/)。内核源码遵循 GPL-2.0（见 [`XTG-xtg/linux-perpetua`](https://github.com/XTG-xtg/linux-perpetua)）。

---

## 文档导航

- [构建内核和用户态组件（`docs/build.md`）](docs/build.md)
- [校验和刷入启动镜像（`docs/flash.md`）](docs/flash.md)
- [回滚用户态和启动镜像（`docs/rollback.md`）](docs/rollback.md)
- [从自己的固件提取 Goodix 文件（`docs/firmware-extract.md`）](docs/firmware-extract.md)
