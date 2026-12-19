# 构建与发行

基准提交与增强版本见 `publication/UPSTREAM.json`。以下命令在仓库根目录运行；Windows 使用 `gradlew.bat`，Linux/macOS 使用 `./gradlew`。

版本号与模块发布标识统一维护在 `publication/version.properties`；不要在脚本或模块模板中单独改版本号。

GitHub Actions 分为两条路径：

- `ci.yml`：Pull Request、`main` 推送和手动触发，使用临时签名，只产出验证 Artifact。
- `release.yml`：推送 `oss-*` 标签或手动指定已有标签，读取仓库 Secrets 的正式签名并发布 Release。

获取子模块：

```sh
git submodule update --init --recursive
```

## HMA-OSS-future-cffe9e36-UID-5.0

环境：JDK 21，Android SDK 37，Build Tools 36.0.0，NDK r27c，Python 3。将 `local.properties.example` 复制为本地 local.properties，并填入本机 SDK 与原签名配置。设置 `JAVA_HOME`、`ANDROID_HOME`、`ANDROID_NDK_HOME`。

构建顺序保留 FuseHide 零宽修复库 → HMA Zygisk 加载器 → backend → UID payload → manager 的依赖关系：

```sh
python build_fusehide_native.py
python build_uid_native.py
./gradlew :zygote:assembleRelease
python package_uid_payload.py
./gradlew :app:assembleRelease
python publication/manager-migration/build_helper.py
```

`build_fusehide_native.py` 从 `third_party/fusehide` 编译 ARM64 的 `libfusehide.so` 与 `libfusehide_zygisk.so` 到 `fusehide-native/build/arm64-v8a/`，需要 `ANDROID_NDK_HOME`（NDK r27c）和 CMake。该集成只启用 FuseHide 的 MediaProvider 零宽/Default_Ignorable 路径门禁修复，不启用 FuseHide 的普通路径隐藏配置界面或 LSPosed 后端。

从原签名 keystore 导出公开 DER 证书：

```sh
keytool -exportcert -keystore /path/to/local-signing.jks -alias YOUR_ALIAS -file release-input/manager-cert.der
```

使用实际 APK 输出路径打包：

```sh
python publication/package_module.py --manager app/build/outputs/apk/release/HMA-OSS-oss-179-release.apk --backend zygote/build/outputs/apk/release/zygote-release.apk --native uid-native/build/arm64-v8a.so --fusehide fusehide-native/build/arm64-v8a/libfusehide.so --fusehide-bridge fusehide-native/build/arm64-v8a/libfusehide_zygisk.so --helper publication/manager-migration/dex/classes.dex --certificate release-input/manager-cert.der --output publication-output/HMA-OSS-future-cffe9e36-UID-5.0.zip
```

manager 与 backend 使用同一签名，backend 构建时生成的 Magic.java 记录该公开证书。打包入口核对 manager 内嵌 payload 与外部 DEX、SO 的一致性，生成安装器实际读取的资源校验表。签名验收使用 SDK 的 `apksigner verify --verbose --print-certs` 分别核对两个 APK。

`publication/manager-migration/HmaManagerMigration.java` 对应 helper.dex；迁移 shell 与模板资源一起保留。

## 原生动态回归

Linux 执行 `python3 uid-native/tests/startup_io_test.py`，测试程序按需通过
`sudo -n` 运行：验证真实 GOT 安装/恢复、companion 启动和应用端启动 I/O。
Android ARM64 交叉编译使用 `--android-build <输出目录>`；其中完整 AOSP
策略安装与 UID 隐藏断言需在 ARM64 设备运行。计数由父进程读取子进程的
`/proc/<pid>/io`，避免采样读取污染被测进程。测试使用独立 socket 名称和
配置目录，不替换内核计数，也不安装模块。完整框架行为仍需刷入后另测。
