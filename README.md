# HMA-OSS UID

基于 [Moderate-Qi/HMA-OSS-UID](https://github.com/Moderate-Qi/HMA-OSS-UID)（基础项目 HMA-OSS future）的 UID 过滤增强版，集成 FuseHide 的 MediaProvider 零宽路径修复。

## 功能

- UID 过滤跟随 HMA 隐藏规则，支持单应用独立开关、实时状态和分组排序。
- 开机自动恢复规则与开关。
- UID 规则文件由 root companion 读取，普通应用启动阶段不再读配置文件或扫描 maps。
- 集成 FuseHide 零宽路径修复：通过 Zygisk 注入 MediaProvider，修复 `Android/data`、`Android/obb` 的 Unicode 零宽字符绕过；不依赖 LSPosed，对 MediaProvider 的所有 FUSE 请求生效。
- 提供完整刷入包、管理器、配置迁移和恢复入口。

上游基线：HMA-OSS future `cffe9e36`（含 `oss-179`）
版本标识：`oss-180` / UID `5.1`

## 使用

1. 下载模块 ZIP，在 SukiSU Nova 中刷入并重启。
2. 打开 `HMA-OSS UID` 管理器，配置作用应用和隐藏列表。
3. 在设置中管理 UID 过滤总开关和默认隐藏配置；在应用详情中单独开关 UID 过滤。

## 相关链接

- [构建说明](BUILDING.md)
- [更新记录](CHANGELOG_LOCAL.md)
- [来源与版权](NOTICE.md)
- 直接上游：[Moderate-Qi/HMA-OSS-UID](https://github.com/Moderate-Qi/HMA-OSS-UID)
- 基础项目：[frknkrc44/HMA-OSS](https://github.com/frknkrc44/HMA-OSS)
- 零宽修复：[XiaoTong6666/FuseHide](https://github.com/XiaoTong6666/FuseHide)
- 许可证：[AGPL-3.0](LICENSE.md)；UID / Loader 组件见 [UID-LICENSE](uid-native/UID-LICENSE)、[LOADER-LICENSE](uid-native/LOADER-LICENSE)
