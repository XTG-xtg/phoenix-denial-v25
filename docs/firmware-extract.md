# 从自己的固件提取 GF3626 文件

1. 在主机上准备自己设备的匹配 phoenix 原厂固件或固件分区备份。使用适合该发行包格式的工具解包固件，或以只读方式查看自己的固件分区镜像。
2. 在固件分区的 `image/` 目录中找到 `gfpho.mdt` 和 `gfpho.b00` 至 `gfpho.b07`。保留同一固件版本中的完整文件组及原始文件名。
3. 在 Denial V25 上确认启动环境将自己的原厂固件挂载到 `/run/stock-firmware/non-hlos`，并且上述文件可从其 `image/` 目录读取。驻留 worker 的默认目录是 `/run/stock-firmware/non-hlos/image`。若使用单独提取的文件组，请放入提供该挂载的本地固件目录，使启动后能从默认路径读取。
4. 将专有固件只保存在本地。勿提交固件文件、Keymaster trustlet 或指纹录入数据。

切勿向 Keymaster 发送命令 `0x204`。
