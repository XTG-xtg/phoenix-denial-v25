# 构建

## 内核

使用 aarch64 Linux 交叉工具链、make，以及 Linux Kbuild 所需的 bison、flex、bc、OpenSSL 和 ELF 开发工具。签出的分支已经包含 [GF3626 内核补丁](../patches/phoenix-gf3626-kernel.patch)。

```bash
git clone --branch phoenix-k30-4g-v25-gf3626 https://github.com/XTG-xtg/linux-perpetua.git
cd linux-perpetua
git switch --detach v25.0.0-gf3626
mkdir -p build
cp devices/phoenix/v25-gf3626.config build/.config
make O=build ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- olddefconfig
make O=build ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- -j"$(nproc)" Image.gz modules dtbs
make O=build ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- headers_install INSTALL_HDR_PATH="$PWD/build/uapi"
```

完整配置的 SHA-256 为 `58769b51925aa58c3ee61858c8b530be0eed6b676422915abb9a0631e8264706`，包含 `CONFIG_QCOM_QSEECOM_APP=y` 与 `CONFIG_TEE_FP=y`。设备目录中的 `kernel.config` 是 82 行配置片段，构建此版本须使用 `v25-gf3626.config`。

上面的命令生成内核、模块和 DTB。验收镜像还使用验收时的 V25 UFS initramfs、原厂 DTB 和 Android boot v2 封装。验收镜像的校验值见 [SHA256SUMS.txt](../SHA256SUMS.txt)。

## 用户态

在本仓库根目录设置 `KERNEL_DIR`，指向上面构建的内核源码目录。使用 Qualcomm minkipc 的 `6ab4aedfbbacd366f0e064c1c72b09ad54b31761` 版本提供文件系统协议头文件。以下命令生成指纹 worker、Gatekeeper worker 和安全存储监听器等组件。

```bash
git clone https://github.com/qualcomm/minkipc.git build/minkipc
git -C build/minkipc checkout 6ab4aedfbbacd366f0e064c1c72b09ad54b31761
export MINKIPC_DIR="$PWD/build/minkipc"
FS_HEADERS="$MINKIPC_DIR/listeners/libfsservice"
aarch64-linux-gnu-gcc -O2 -Wall -Wextra -pthread \
  -I"$KERNEL_DIR/build/uapi/include" -Igatekeeper/src \
  -I"$FS_HEADERS/fs" -I"$FS_HEADERS/gpfs" -I"$FS_HEADERS/cmn" \
  -o build/gf3626-qseecom-worker gf3626-qseecom-worker.c
CROSS_READELF=aarch64-linux-gnu-readelf bash gatekeeper/build-aarch64.sh
```

Gatekeeper 构建输出位于 `gatekeeper/out-aarch64/`。如果构建主机的 libc 与目标不兼容，可按脚本说明设置 `SYSROOT`，使用匹配的 aarch64 sysroot。切勿向 Keymaster 发送命令 `0x204`。

### 部署到已有 V25 UFS 系统

从可信软件源取得 [README](../README.md) 列出的四个 aarch64 包和签名，按原文件名放入 `packages/`。脚本使用 `SHA256SUMS` 检查暂存文件。先执行 `bash scripts/install.sh --dry-run --with-worker build/gf3626-qseecom-worker` 查看部署动作，再在目标系统上以 root 运行同一命令，将 `--dry-run` 改为 `--apply`。按 [固件文档](firmware-extract.md) 准备设备所需的 Goodix 文件。

需要部署独立的 QSEECOM Gatekeeper 时，将构建出的 `qseecom-gatekeeper-worker` 和 `qseecom-secure-storage` 安装到 `/usr/lib/phonewave-fingerprint/`，将 `gatekeeper/systemd/` 下的服务、socket、挂载单元及其 drop-in 安装到 `/etc/systemd/system/`，并保留目录结构。执行 `systemctl daemon-reload` 后启用 `qseecom-secure-storage.service` 与 `qseecom-gatekeeper.socket`。参考 `gatekeeper/config/phone.conf.snippet` 配置已有的 Phonewave tail。重启后运行 `sudo bash scripts/verify.sh` 检查服务和密码后备路径。
