# 回滚

如果系统还能进入 Linux，先保存当前安装后新增的本地配置，再在目标系统执行 `sudo bash scripts/rollback.sh`。脚本使用最近一次安装的备份，也可以将备份目录作为首个参数。仅在确实需要卸载指纹软件包时使用 `--remove-packages`。

准备自己的 V25 UFS 回滚镜像 `boot-phoenix-denial-v25-ufs.img`。预期大小为 17,108,992 字节，SHA-256 为 `c4c2b82855b12ecf229cefc4d9f6108b5ea8444d060b3486028d1f08917a1fd9`。

```bash
wc -c < boot-phoenix-denial-v25-ufs.img
sha256sum --ignore-missing --check SHA256SUMS.txt
```

确认是已校验的回滚镜像后，进入设备的引导加载程序，将它写回 boot 分区并重启。

```bash
fastboot flash boot boot-phoenix-denial-v25-ufs.img
fastboot reboot
```

启动后检查 V25 UFS 和密码或 PIN 登录。切勿向 Keymaster 发送命令 `0x204`。
