# FP2 MIoT Bridge (ESP32 / ESP32-C3 / ESP32-S3)

单块 ESP32 本地直连多台 **Aqara FP2（HomeKit / HAP-IP）**，将每一个存在检测分区与光照度实时转换为独立的 **原版米家领普人体存在传感器 ES3 电池款（`linp.sensor_occupy.es2` / PID `0x50FB`，支持 1~255 分钟任意持续有人/无人自动化）**，同时内置 **苹果 HomeKit 桥接器（扫码重新接回苹果「家庭」）**，并同步通过 **MQTT Discovery** 自动接入 **Home Assistant**。

👉 **在线一键刷机页面（Chrome / Edge 浏览器免安装驱动）**：
**https://casatift.github.io/fp2-miot-bridge/**

---

## 核心特性

- **纯单机、全本地、超低延迟**：无需上位机或 HA 中转，纯事件变化触发上报（无冗余高频蓝牙心跳）；实测多分区并发下 ESP32 内部转发稳定 **`6–7 ms`**，经小米中枢网关回传 HA 对比直连 MQTT 多数仅 **`3–7 ms`**（全范围 `3–54 ms`）。
- **多台 FP2 + 多分区独立米家存在传感器（领普 ES3 `0x50FB`）**：
  - 每个分区使用硬件真随机数生成独立 `0xC0` 随机静态 MAC（新建/重新配对自动换新 MAC，永不与云端旧设备撞号），按需单路 GATT 配对；采用 **高/低优先级双队列 + 同分区合并覆盖 + 交错轮发** 调度（S3/C3 升级至 **3 个并发 BLE 5.0 数据突发槽**，`有人/无人` 变态绝对抢占光照与分钟计时，多台 FP2 同时触发仍可几十毫秒内首包落地）；
  - 支持 **`2.p.1079`（`0x484F`）持续无人** 与 **`2.p.1080`（`0x4850`）持续有人** 分钟级上报（`1~255` 分钟步进 1 分钟），并内置 **完整 12 特征 ES3 GATT 与后台免点击自动轮换直连**（S3/C3 双槽每 2 秒自动轮换全部已绑定分区，另保留「连接同步」置顶按钮），米家 App 随时可直接连接同步 `6.13` / `6.14` 自定义持续时长；
  - 每个虚拟存在传感器自带对应 FP2 的实时光照度（`lux`）；
  - **Aqara Home 分区增删自动实时同步**：后台非阻塞监听 FP2 的 mDNS `c#` 配置版本号变化（每 10 秒轮询，0 ms 延迟影响），在 Aqara Home 中新增、改名或删除分区时自动热同步 `/accessories`、自动清理已删分区并同步刷新网页、HomeKit 桥接与 HA MQTT（另在网页提供「同步」手动触发按钮）；
  - 删除 FP2 时自动发送标准 HAP `POST /pairings (Remove Pairing)` 正式解绑，无需按机身复位键即可接回苹果“家庭”。
- **内置苹果 HomeKit 桥接器（一机三用，不丢苹果生态）**：
  - 内置标准 HAP-IP Bridge（`TCP:51827`），将接入的全部 FP2 及其存在分区、光照度原样重新桥接回苹果「家庭」App；
  - Web 页直接生成标准离线 HomeKit 配对二维码（`X-HM://` + mDNS `sh` Setup Hash），iPhone 家庭 App 扫码直连；默认自动沿用第 1 台 FP2 的 8 位配对码，也支持自定义修改与一键重置；
  - 后续在桥接器中新增、改名或删除 FP2 时自动递增 `c#`，苹果「家庭」内自动同步增删设备，无需重复配对。
- **Home Assistant MQTT 自动发现**：
  - 自动按 FP2 建独立设备（全部分区 `occupancy` + 光照 `illuminance` + LWT 在线状态）；
  - 自动创建 `FP2 MIoT Bridge` 自身诊断设备（剩余内存 KB、Wi-Fi 信号 RSSI、远程重启按钮）；
  - Web 页修改 FP2 名称或分区名称会实时同步刷新 HA 实体名与 HomeKit 名称。
- **极简黑白灰 Web 控制台**：
  - 采用无阴影细边框极简布局，4 标签页分组（**分区与米家 / HomeKit / 网络 / 设备**），手机端自动切换为底部导航栏；
  - 首次开机自动拉起 **Captive Portal 热点 `FP2-MIoT-Bridge`**（`192.168.4.1`，手机连接自动弹出配置页）；配网后局域网直接访问 **`http://fp2.local/`** 即可打开控制台；
  - 支持扫描周围 Wi-Fi、mDNS 扫描 FP2 / 手动输入 IP 配对、8 位 HomeKit 码自动补横杠、已绑定分区「重新配对」二次确认防误触、网页 OTA 双分区升级与 SNTP 毫秒时间戳实时日志；
  - 长按板载 BOOT 键（S3/ESP32 为 `GPIO0`，C3 为 `GPIO9`）5 秒仅重置 Wi-Fi 呼出热点（保留所有 FP2、米家与 HomeKit 绑定），10 秒恢复出厂。

---

## 支持的芯片与固件版本

| 固件版本 | 适配芯片 | 协议 | 容量上限 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| **ESP32-S3 通用版（推荐）** | 所有 ESP32-S3（N4 / N8 / N16 / N8R2 / N8R8 / N16R8） | BLE 5.0 Ext Adv | 8 台 FP2 / 32 分区 | 4MB DIO 40MHz，不开 PSRAM，内置 XMC `0x207018` Flash 补丁，全系通吃 |
| **ESP32-S3 R8 满血版** | 仅限 N8R8 / N16R8（8MB Octal PSRAM） | BLE 5.0 Ext Adv | 12 台 FP2 / 64 分区 | 开启 8MB Octal PSRAM（8MB+ 可用堆内存） |
| **ESP32-C3 通用版** | ESP32-C3（4MB+） | BLE 5.0 Ext Adv | 4 台 FP2 / 16 分区 | 10 元级高性价比单房间方案 |
| **经典 ESP32 通用版** | ESP32-WROOM / DevKitC（4MB+） | BLE 4.2 Legacy Adv | 8 台 FP2 / 32 分区 | 自动切换为 BLE 4.2 动态随机 MAC 广播 |

---

## 本地编译（ESP-IDF 5.5+）

```powershell
# 一键编译并打包全部 4 份 factory + OTA 固件到 docs/firmware/
powershell -ExecutionPolicy Bypass -File .\build_release.ps1
```

## 致谢

- 米家 BLE 设备端协议栈基于开源项目 [haohaozi328-arch/miot-ble-sdk](https://github.com/haohaozi328-arch/miot-ble-sdk)
- 离线二维码渲染基于 [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator)（MIT）
- 网页一键刷机基于 [ESP Web Tools](https://esphome.github.io/esp-web-tools/)

## 免责声明

本固件与源码仅供个人技术学习及智能家居协议互操作性研究使用，禁止用于任何商业用途。项目所有依赖库均来自公开开源项目，不包含任何厂商专有固件、私钥或受版权保护的资源。本项目与 Aqara（绿米）、小米（MIoT/米家）、Apple（HomeKit）无任何官方关联或背书，因自行刷写或使用产生的任何风险与损失由使用者自行承担。
