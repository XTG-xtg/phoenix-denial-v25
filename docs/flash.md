# 刷入启动镜像

此镜像用于已经装有 Denial Mobile V25 UFS 的 Redmi K30 4G（phoenix）。先确认机型、引导加载程序已解锁且现有 V25 UFS 安装可正常启动。备份自己的当前 boot 和必要数据，并保留 [回滚镜像](rollback.md)。

准备你保存的验收启动镜像及本仓库的 `SHA256SUMS.txt`。在主机上检查文件应为 17,117,184 字节，SHA-256 应为 `635d9d003a4cdd22004ca0a3493a34b409b9e9c51031c461a40aa2384888d5b6`。

```bash
wc -c < boot-phoenix-denial-v25-gf3626-v2-ufs.img
sha256sum --ignore-missing --check SHA256SUMS.txt
```

若检查失败，请停止刷写。进入引导加载程序后，可先用 `fastboot boot boot-phoenix-denial-v25-gf3626-v2-ufs.img` 临时启动验证。确认它能引导现有 V25 UFS 安装后，再进入引导加载程序，将校验过的镜像写入 boot 分区。

```bash
fastboot flash boot boot-phoenix-denial-v25-gf3626-v2-ufs.img
fastboot reboot
```

启动后先确认密码或 PIN 登录正常，再按 [构建与部署文档](build.md) 检查指纹服务。切勿向 Keymaster 发送命令 `0x204`。
