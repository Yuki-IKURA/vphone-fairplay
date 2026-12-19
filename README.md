# VPhone FairPlay（`vfp`）

**纯 Mac、基于本机 Store Enrollment 的 FairPlay 离线解密小工具。**
Swift 负责 CLI、SwiftUI 界面、IPA 结构解析、ipatool 调度与模型管理；FairPlay 授权恢复/页密钥内核通过静态库桥接 [UnfairPlay](https://github.com/DrWhax/unfairplay)（MIT），运行时不需要 Go 环境或外部 `unfairplay` 命令。

![VPhone FairPlay 界面](docs/screenshot.webp)

> 目标场景：Mac 本机已登录 Apple ID 并激活过 Store Enrollment。用 `ipatool` 下载**同一 Apple ID** 的个性化加密 IPA（带 `SC_Info/*.sinf`），先恢复一次可复用的 FairPlay 模型；之后同一入册下的其他 IPA 可纯离线解密。**不需要启动目标 App，也不要求 App 支持在 Mac 上运行。**

> 📘 **图文版用户手册**：[PDF](docs/VPhoneFairPlay使用文档.pdf) · [DOCX](docs/VPhoneFairPlay使用文档.docx)  
> 含实际界面截图、首次解锁模型、App 内搜索/下载/自动解密、最近下载、FAQ 与一页速查清单。

---

## 1. 核心思路

```text
Mac App Store 入册（同一 Apple ID，获取/打开过 iOS App 一次）
        │
        ├─ sudo vfp export ──────────────► enrollment.snapshot
        │                                   （硬件身份 + 已认证 SIDB 状态；0600）
        │
        └─ ipatool auth login + vfp fetch ─► App.ipa
                                             （个性化加密 IPA，含 SC_Info/*.sinf、SUPF）
                                                        │
                                                        ▼
                              vfp unlock --ipa App.ipa
                        ┌──────────────────────────────────────┐
                        │ 从 SIDB + SINF selector 选择账号路线   │
                        │ 恢复 FairPlay 模型                    │
                        │ 用该模型完整解密验证 IPA（fail-closed）│
                        │ 验证通过才保存模型（0600）             │
                        └──────────────────────────────────────┘
                                                        │
                                                        ▼
                              vfp decrypt AnotherApp.ipa
                        ┌──────────────────────────────────────┐
                        │ 读取 model + IPA 的 SINF/SUPF         │
                        │ 恢复工作密钥/页密钥，解密加密 Mach-O 段 │
                        │ 校验 SINF 签名与预加密页哈希           │
                        │ 输出解密 IPA + JSON 报告              │
                        └──────────────────────────────────────┘
```

关键点：

- **不调用 `mremap_encrypted`**，也不启动目标 App；离线解密阶段不访问 `fairplayd`、不读取系统 SC Info。
- **模型与 Store Enrollment 绑定**，不绑定某一个 App：解锁一次后，同一入册下其他加密 IPA 可直接解密。
- **快照只是中间状态，不是模型**：`unlock` 需要同一账号下载的加密 IPA 提供 `SINF` 才能选定账号/密钥路线并完成验证。
- **fail-closed**：selector 不匹配、SIDB/SINF 认证失败、页哈希不匹配或解包不完整时不会保存模型，也不会产出半成品解密文件。

---

## 2. 为什么是 Swift + 一小块 Go 静态库？

| 层 | 语言 | 位置 | 职责 |
| --- | --- | --- | --- |
| CLI | Swift | `Sources/vfp`、`Sources/VFPKit` | 命令解析、诊断、ipatool 调度、模型管理、JSON/人类可读输出 |
| GUI | Swift / SwiftUI | `Sources/VPhoneFP` | 环境状态、快照/IPA 选择与拖放、管理员导出、一键解锁解密、日志/产物操作 |
| IPA 检查器 | Swift（zlib） | `Sources/VFPKit/ZipArchive.swift`、`IPAInspector.swift` | 自实现 ZIP 中央目录/ZIP64/raw DEFLATE 读取、FAT/thin Mach-O 解析、`LC_ENCRYPTION_INFO(_64)`、SINF selector |
| FairPlay 内核 | Go 静态库 + C ABI | `engine/bridge.go`、`Vendor/libunfairplay.a`、`third_party/unfairplay` | enrollment SIDB 恢复、模型生成、SINF/SUPF 认证、页密钥与 Mach-O 解密 |
| 桥接头 | C | `Sources/CUnfairPlay/include/unfairplay_bridge.h` | Go `c-archive` 导出的 JSON-in/JSON-out API 与进度回调 |

**最终产物**：`dist/vfp` 与 `dist/VPhoneFP.app` 都是独立 Swift 可执行文件，Go 内核被静态链接进去，运行时不依赖 Go 工具链、`unfairplay` 可执行文件或网络。

**为什么不是 100% Swift？** UnfairPlay 的恢复核心是大量经过差分/原生对照验证的类型化密码学实现（SIDB 多阶段状态机、AES/白盒组件还原、SINF/SUPF 认证等）。把这些直接重写为 Swift 风险远大于收益。当前架构把内核封装在 `VFPEngine` 这一个 Swift API 后面；如果硬性要求“全 Swift”，可以按上游测试向量逐模块移植 `internal/recovery` 与 `pkg/fairplay`，替换这一个文件即可，CLI/GUI/检查器无需改动。**当前交付版本不是 100% Swift 源码**。

上游内核版本固定在 UnfairPlay commit [`ff1743a2983a81f4b4f6dcd0742786b92f4bc524`](https://github.com/DrWhax/unfairplay/commit/ff1743a2983a81f4b4f6dcd0742786b92f4bc524)（MIT）。`third_party/unfairplay` 相对上游只改了一行 `go.mod`（`go 1.26.0` → `go 1.25`，让 SwiftPM 构建环境可用 Go 1.25 编译，已实际编译验证），未改任何恢复/密码学逻辑。

---

## 3. 环境要求

- **Apple silicon Mac**（`arm64`）；macOS 14+。当前构建/测试主机：macOS 26.2（Build 25C56）。
- 本机通过 **Mac App Store** 登录与目标 App 相同的 Apple ID，并至少获取/打开过一次 iOS/iPadOS App，以建立 **Store Enrollment**。
- 下载加密 IPA 时，`ipatool`（`majd/ipatool` 或 `ipatool-rs`）需登录**同一 Apple ID**，且该账号有权获取该 App。
- 构建：Swift 6.0.3 / Command Line Tools 即可编译运行；运行 `make test` 需要 XCTest（优先使用已安装的 `/Applications/Xcode.app`）。
- 仅当需要**重编内核**时才需要 Go 1.25+；仓库已带可用的 arm64 预编译静态库 `Vendor/libunfairplay.a`。

> 当前主机 `doctor` 对内建 fairplayd（macOS 26.2 / 25C56）显示 `portable-validation-required`：上游尚未将该构建标记为独立端到端已验证，但恢复代码可用，恢复结果必须经过真实个性化 IPA 的完整解密验证才会保存。`vfp unlock` 正是按这个 fail-closed 门槛执行的。

---

## 4. 构建

```bash
# 说明：scripts/build_engine.sh 随仓库提供；scripts/build_dmg.sh 与 scripts/build_user_guide.py 为本地辅助脚本。
# 可选：重新生成 Go 静态内核（需要 Go 1.25+；不执行则直接用仓库预编译库）
make engine

# 编译 release CLI / SwiftUI App（SwiftPM 无远程依赖，离线可构建）
make build          # → dist/vfp
make app            # → dist/VPhoneFP.app（ad-hoc 签名）
make dmg            # → dist/VPhoneFairPlay-0.1.0-arm64.dmg（App + Applications 快捷方式 + 使用文档）
make zip            # → dist/VPhoneFairPlay-0.1.0.zip（仅 App）
make test           # XCTest（10 个 VFPKit 测试）
make run-gui        # 构建并打开 App

# 等价的 SwiftPM 命令
swift build -c release --product vfp
swift build -c release --product VPhoneFP
```

说明：

- `Package.swift` 用 `#filePath` 定位 `Vendor/libunfairplay.a` 并传给链接器（`-L…/Vendor -lunfairplay -lresolv`），同时链接系统 `zlib`。
- 重新生成内核时使用的关键参数是 `go build -mod=vendor -buildmode=c-archive -trimpath -mmacosx-version-min=14.0`，生成头复制为 `Sources/CUnfairPlay/include/unfairplay_bridge.h`。引擎依赖已 vendor 到 `engine/vendor`，无需联网下载 Go 模块。
- `scripts/build_engine.sh` 已封装上述 Go 内核构建流程，`make engine` 直接调用它；`scripts/build_dmg.sh` 与 `scripts/build_user_guide.py` 仍为本地辅助脚本，不随仓库提交，因此 clone 后 `make dmg`/重新生成手册需要自备对应脚本，App 本身的 `make build`、`make app`、`make test` 不受影响。
- 当前 `Vendor/libunfairplay.a` 为 **arm64** 静态库。其他架构需在对应机器上重新编译并替换该静态库；非 arm64 主机上 FairPlay 本机恢复本来也不适用。
- 生成的 App 是本地 **ad-hoc 签名**，未做 Apple 公证；本机构建/运行无需额外处理。若通过网络分发后带 quarantine，可 `xattr -dr com.apple.quarantine dist/VPhoneFP.app`。

---

## 5. 快速开始（CLI）

```bash
cd /path/to/ios

# 1) 检查环境、Enrollment、模型、ipatool（只读；不传任何凭据）
./dist/vfp doctor

# 2) 导出本机 Store Enrollment 快照（仅这一步通常需要管理员；不覆盖已有文件）
sudo ./dist/vfp export
# 默认：~/Library/Application Support/vfp/snapshots/enrollment-<时间>.snapshot（0600）

# 3) 用 ipatool 登录同一 Apple ID（凭据由 ipatool 自己管理，vfp 不接触密码）
ipatool auth login
# 下载带个性化 SINF 的加密 IPA；免费 App 也常要先获取许可证
./dist/vfp fetch -b com.example.app --purchase
# 或显式指定 ipatool 路径：--ipatool /opt/homebrew/bin/ipatool

# 4) 用快照 + 刚下载的加密 IPA 恢复并验证模型
./dist/vfp unlock --ipa ~/Library/Application\ Support/vfp/downloads/com.example.app_*.ipa
# 不给 --snapshot 时自动使用最新快照；验证失败不会保存模型

# 5) 查看 / 校验 / 解密同一入册下的其他 IPA
./dist/vfp models
./dist/vfp verify /path/AnotherApp.ipa
./dist/vfp decrypt /path/AnotherApp.ipa
# 默认输出：~/Library/Application Support/vfp/outputs/AnotherApp.decrypted.ipa + .json（0600）
```

一条命令串起（已有快照时）：

```bash
./dist/vfp run -b com.example.app --purchase
# = fetch → unlock（用最新快照）→ decrypt；输出解密 IPA 与报告
```

如果已经在本机安装过 iOS App，也可以走已安装 App 路线（必须管理员权限；可选用已下载 IPA 作验证）：

```bash
sudo ./dist/vfp setup --app /Applications/Example.app
sudo ./dist/vfp setup --app /Applications/Example.app --ipa /path/Example.ipa
```

> 若 App 不支持 Mac 运行，用 **`export` + `unlock` 快照路线**；`setup --app` 要求已安装 bundle 可被读取/重建验证归档。

### 其他常用示例

```bash
# 只检查 IPA 结构：Mach-O 加密切片、页数、SINF selector、是否多 selector
./dist/vfp inspect /path/App.ipa
./dist/vfp inspect /path/App.ipa --json

# 指定模型文件/目录（也可用 UNFAIRPLAY 风格的独立模型目录）
./dist/vfp decrypt App.ipa --model /private/models --out-dir ./out --strip-account-data

# 批量解密目录（跳过 .decrypted.ipa / .macos.ipa；单个失败不阻断其他）
./dist/vfp batch ./pending --out-dir ./decrypted --force

# 可选：把已解密 IPA 做成本机 ad-hoc 签名 Catalyst App（不保证可运行）
./dist/vfp convert-macos App.decrypted.ipa -o App.macos.app

# 可选/实验：把加密 IPA 的 SINF 重写为 macOS FairPlay 布局（Mach-O 保持加密）
./dist/vfp prepare-macos App.ipa -o App.macos.ipa
```

---

## 6. GUI（`VPhoneFP.app`）

```bash
make run-gui
# 或 open dist/VPhoneFP.app
```

顶部有两个标签页：**「解密工作台」** 与 **「下载 IPA」**，下载界面不再挤在解密流程里。

### 标签页一：解密工作台

- 左侧 **环境状态 / 已恢复模型 / 工作方式**：显示 FairPlay 恢复能力、Store Enrollment 快照状态、ipatool 登录状态与已保存模型数。
- **授权快照**：选择已有 `.snapshot`，或点 **“导出本机 Enrollment…”** 弹出 macOS 管理员授权窗口导出到 `snapshots/`。
- **加密 IPA**：拖入/选择已有 `.ipa`；或在“下载 IPA”标签页下载后自动带入。
- **离线解密**：勾选是否移除账号数据、是否覆盖已有输出后，点 **“恢复模型并解密”** 或 **“仅解密（已有模型）”**；进度与内核日志实时显示，完成后可 **在 Finder 中显示 / 打开报告 / 复制路径**。

### 标签页二：下载 IPA

- **搜索**：输入 App 名称（如 `微信`、`CoatingApp`）点“搜索”，在结果中直接点“下载”；
- **Bundle ID 直下**：粘贴类似 `com.example.coatingapp` 的 Bundle ID 后点“下载”；
- 使用 App 内置的修复版 ipatool（`2.9.0-main.c06da88`，来自 majd/ipatool main），沿用当前登录状态，自动重试 Apple storefront 偶发失败，下载到 `downloads/`（0600）；
- 默认勾选 **“下载完成后自动用已有模型解密”**；也可取消后只下载；
- 下方 **“下载 / 解密状态”** 显示下载/解密进度、错误和输出产物；**“最近下载”** 列出已下载 IPA，可一键 **“解密”**（或未解锁模型时 **“选用”** 并切回解密工作台）；底部为运行日志。

GUI 当前以普通用户进程运行内核；只有“导出本机 Enrollment”一步会弹管理员授权。**搜索与下载直接在 App 的“下载 IPA”标签页完成**，不需要敲命令；首次登录 Apple ID 与 2FA 仍需在 ipatoolUI 或终端完成一次（`ipatool auth login`），之后 App 会自动共享这份登录状态。`setup --app`、`batch`、`convert-macos`、`prepare-macos` 仍用 CLI。

---

## 7. CLI 速查

| 命令 | 作用 | 是否需管理员 | 典型用法 |
| --- | --- | --- | --- |
| `doctor` | 只读诊断主机 FairPlay、Enrollment 访问、模型、IPA SINF 匹配 | 只读 | `vfp doctor --ipa App.ipa --json` |
| `export` | 提取本机 Store Enrollment 快照 | **是**（读 `/private/var/db/fpsd`） | `sudo vfp export` |
| `fetch` | 调 ipatool 下载加密 IPA；不保存 Apple 密码 | 否 | `vfp fetch -b com.example.app --purchase` |
| `inspect` | 纯 Swift 只读解析 IPA 的 SINF/Mach-O 加密段/selector | 否 | `vfp inspect App.ipa --json` |
| `unlock` | 快照 + IPA → 恢复并校验模型 → 保存 | 否 | `vfp unlock --ipa App.ipa` |
| `setup` | 已安装 App → 恢复并校验模型 | 通常**是** | `sudo vfp setup --app /Applications/App.app` |
| `models` | 列出已保存模型元数据（selector、版本、SHA-256） | 否 | `vfp models --json` |
| `decrypt` | 模型 + 加密 IPA → 离线解密 IPA + 报告 | 否 | `vfp decrypt App.ipa --strip-account-data` |
| `verify` | 临时解密验证模型匹配，退出即删除明文 | 否 | `vfp verify App.ipa` |
| `batch` | 批量解密目录内 `.ipa` | 否 | `vfp batch ./in --out-dir ./out` |
| `run` | `fetch → unlock → decrypt` 一条龙 | 否（`--app` + `--ipa` 建议普通用户 fetch 后，用 `sudo vfp setup`；避免整条 `run` 用 sudo 丢失普通用户 ipatool 会话） | `vfp run -b com.example.app --purchase` |
| `convert-macos` | 已解密 IPA → 本机 ad-hoc 签名 `.app`（可选） | 否 | `vfp convert-macos App.decrypted.ipa` |
| `prepare-macos` | 加密 IPA 的 SINF → macOS 布局（可选、实验） | 否 | `vfp prepare-macos App.ipa` |
| `version` | 版本与内核版本 | 否 | `vfp version --json` |

每个命令都有 `vfp <cmd> --help` 或 `vfp help <cmd>`。

### JSON 模式

所有主要命令都支持 `--json`：

- 成功：`{"ok": true, ...}`，字段为 snake_case；`doctor` 的字段与上游诊断报告兼容。
- 失败：stdout 输出 `{"ok": false, "error": "..."}`，退出码非 0；人类可读进度/提示只写 stderr。
- `fetch --json` 会把 ipatool 自身的 stdout/stderr 转到 stderr，避免污染 JSON。
- `run --json` 包含 `fetched`、`setup`、`decrypt` 三段摘要和 `ipa`、`model_mode`。
- `batch --json` 总是输出 `results` 统计；有失败时 `ok=false` 且退出码为 1。

稳定消费字段（如集成到 vphone）：

```jsonc
// vfp unlock --ipa App.ipa --json
{ "ok": true, "mode": "snapshot", "summary": {
  "model": ".../models/12345678-00000002-<sha>.bin",
  "selector": "12345678:00000002",
  "encrypted_images": 3, "decrypted_pages": 1200,
  "plaintext_verified": true, "model_reused": false
} }

// vfp decrypt Another.ipa --json
{ "ok": true, "input": ".../Another.ipa", "model": ".../models",
  "decrypt": { "output_path": ".../Another.decrypted.ipa",
               "output_sha256": "...", "encrypted_images": 2,
               "decrypted_pages": 800, "plaintext_verified": true,
               "account_data_stripped": false } }
```

---

## 8. 数据目录与私密材料

默认根目录：`~/Library/Application Support/vfp`（可用环境变量 `VFP_HOME` 覆盖）。

```text
<vfp-home>/
├── snapshots/    enrollment-*.snapshot   0600  本机硬件身份 + SIDB，敏感
├── models/       *.bin                   0600  恢复出的 FairPlay 模型，敏感
├── downloads/    <app>_<time>.ipa        0600  加密 IPA + 个性化 SINF，敏感
└── outputs/      *.decrypted.ipa / .json 0600  解密产物（可能仍受版权保护）
```

- 通过 `sudo vfp export/setup` 运行时，工具按 `SUDO_USER` 定位**调用者**的数据目录，并尽量把新建目录/模型/快照归还给调用者；快照文件必须保持 `0600`，模型目录 `0700`。
- `--strip-account-data` 会移除输出 IPA 中的 `SC_Info` 并清理 `iTunesMetadata.plist` 里的 Apple ID/购买者字段，但不会改变“仅限你有权使用的内容”的边界。
- `VFP_HOME` 可指向 vphone 管理的状态根目录；`VFP_IPATOOL` 可指定 ipatool 路径。

---

## 9. vphone 集成建议

**方式 A（推荐先接）：通过 CLI + JSON 模式**

```bash
STATE="/path/to/vphone-fairplay-state"
IPA="/path/to/downloaded/App.ipa"
APPS="/path/to/vphone-apps"

VFP_HOME="$STATE" ./dist/vfp export
VFP_HOME="$STATE" ./dist/vfp unlock --ipa "$IPA" --json
VFP_HOME="$STATE" ./dist/vfp decrypt "$APPS/Other.ipa" --json
```

- `unlock` 成功后模型保存在 `$STATE/models/`；此后 vphone 的离线解包/安装流水线只需调用 `decrypt`（或 `verify` 做不落地校验）。
- 解密阶段不读取本机 `SC Info`，不需要已登录 Apple ID，也不调用 `fairplayd`；只要有模型 + 加密 IPA 即可。
- 可在 vphone 构建/下载阶段用 `ipatool` 获取加密 IPA，再把文件路径交给 `vfp`。`vfp` 不接管 Apple 登录，不保存 cookie/密码。
- 失败时保留退出码并只解析 stderr 之外的 JSON；`doctor --json` 可用于设置页诊断。

**方式 B：Swift 内嵌**

- SwiftPM 依赖本仓库产品 `VFPKit`，直接调用 `VFPEngine`（`doctor`、`exportEnrollment`、`setup`、`decrypt`、`verify`、`prepareMacOS`、`convertDecryptedToMacApp`），或直接调用 `IPAInspector.inspect(path:)` 做无模型结构检查。
- App 内需要管理员导出时，可参考 `Sources/VPhoneFP/AppModel.swift` 的 `runAdminExport`：通过 `/usr/bin/osascript` 的 `do shell script … with administrator privileges` 执行 App 内置的 `vfp export`。

---

## 10. 校验、失败语义与限制

- **模型仅验证后保存**：`unlock` 用恢复出的候选模型完整解密验证 IPA，验证失败会删除候选；`models` 只列出已验证保存的文件。
- **`plaintext_verified=false` 不一定是失败**：它表示 IPA 中缺少（或未提供）全量预加密 `CodeDirectory` 页哈希，无法做全页明文对照；SINF 签名/页密钥验证和完整解密仍然通过。`doctor`/`decrypt` 会明确显示该标记。
- **多 selector IPA**：`unlock` 的快照路径要求所有加密镜像共享同一个 SINF selector；`vfp inspect` 会提示 `多 selector`，此时会 fail-closed。可改用 `setup --app` 路线或等待上游支持。
- **真实端到端依赖你的环境**：完整链路已在本机用真实账号入册与授权 IPA 验证通过（见“已实际验证”），但不同 macOS/fairplayd 构建、账号或特殊 App 仍可能失败；`unlock` 会以完整解密验证作为最终门槛。
- **不要**把同一模型用于他人账号的 IPA；不要把模型/快照/解密日志提交到版本库或发给不受信任的机器。
- App Store 账号、App 许可证和内容版权由你自行负责；本工具只应用于你有权使用的账号、设备与 App（互操作、研究、备份等）。

### 实际已验证（本工作区）

- `make engine`：Go 1.25 离线 `c-archive` 构建成功，arm64 静态库被 Swift 可执行文件链接；`otool -L` 确认无 Go dylib/外部 `unfairplay` 依赖。
- `make build / app / dmg`：release 构建成功；`codesign --verify --deep --strict dist/VPhoneFP.app` 通过。
- `make test`：10 个 XCTest 全部通过（合成 IPA 单/多 selector、ZIP raw DEFLATE 读取、Mach-O 容错、路径/环境、ipatool 查找、Go→Swift 进度回调 ABI、ipatool 搜索 JSON 解析/临时失败重试/账号状态/App 内下载重试与 `0600` 权限）。
- `./dist/vfp doctor` 在本机 macOS 26.2 / 25C56 实际运行并正确显示上游 FairPlay 支持状态与缺失项。
- `./dist/vfp inspect` 对合成 IPA 实际输出应用信息、FAT/thin Mach-O 加密切片、页数、SINF selector。
- `vfp fetch` 用假 `ipatool` 脚本验证参数顺序（`download -b … -o … --purchase`）、stdout/stderr 隔离与 `0600` 文件权限；随后在本机用真实登录的 ipatool 2.8.1 下载同一账号的个性化加密 IPA 成功。
- SwiftUI App 启动、快照/ IPA 文件选择、无效快照错误状态在桌面实际验证；修复后通过 GUI 管理员授权导出快照成功，快照归属登录用户且为 `0600`。
- **App 内搜索/下载已实测**：在 VPhone FairPlay 窗口中搜索“微信”返回 App Store 结果；粘贴 Bundle ID 后点击“下载”，由 App 内置 ipatool 直接下载，再自动用已有模型解密成功（3 镜像 / 4000 页）。这修复了 Homebrew ipatool 2.8.1 的 `available storefronts request failed (404)` 问题。
- **真实全链路已在本机跑通**：有效 Enrollment 快照 + ipatool 2.8.1 下载的加密 IPA → `vfp unlock` 恢复模型 → `vfp decrypt` 离线解密；本次样本为 3 个加密镜像 / 4000 页，`plaintext_verified=true`，页哈希全部匹配。
- ipatool 2.8.1 登录时如果卡在 `save Unicorn download: context deadline exceeded`，是首次从 PyPI 拉取 Unicorn 运行时超时；可提前把官方 `unicorn 2.1.4` arm64 wheel 中的 `libunicorn.2.dylib` 放入 ipatool 的用户缓存目录（`~/Library/Caches/ipatool/unicorn/2.1.4/<librarySHA256>/`）。
- **自定义图标与使用文档**：`VPhoneFairPlay.icns` 已通过 `CFBundleIconFile` 集成到 App Bundle，并显示在 Dock、Finder、关于窗口和标题栏；配套用户手册的 DOCX/PDF 已随仓库提供并完成页面渲染检查。

### 尚未在此环境验证

- `convert-macos` / `prepare-macos` / `setup --app` 的真实样本验证（桥接与 Swift 包装已编译；具体行为依赖上游及本机 fairplayd）。
- 多账号 / 多 Enrollment 的兼容矩阵（当前只验证了本机一个真实入册）。

---

## 11. 测试

```bash
make fixtures      # 重新生成 Tests/fixtures/*.ipa（合成、不可运行、仅用于结构测试）
make test          # 若 /Applications/Xcode.app 存在则自动用其 XCTest；否则尝试 CLT
```

合成样本由 `Tests/fixtures/make_synthetic_ipa.py` 生成：

- `Synthetic.ipa`：FAT arm64/arm64e 主程序（2 个加密切片、6 页）+ 明文 framework、单 selector；
- `SyntheticMultiSelector.ipa`：额外加密 framework + 第二个 selector，用于验证多 selector 警告。

它们**不是有效签名的可安装 App**，不能用于 `unlock`/`decrypt` 的真实解密测试；真实端到端验证请用自己账号合法获取的加密 IPA。

---

## 12. 上游与许可

- **UnfairPlay** — <https://github.com/DrWhax/unfairplay>，MIT；本仓库 `third_party/unfairplay` 为 commit `ff1743a2983a81f4b4f6dcd0742786b92f4bc524` 的源码副本（保留原 `LICENSE`、`NOTICE`、`LICENSE-*` 文件），仅将 `go.mod` 的 Go 版本要求从 1.26.0 调整为 1.25 以便本环境离线编译，未改逻辑。
- 最初的 FairPlay 模型恢复研究血统见上游 `NOTICE` 与 `LICENSE-DARKPHOENIX.txt` / `LICENSE-MACOSFAIRFREE.txt`。
- VPhone FairPlay 自身的 Swift 桥接、CLI、GUI 与检查器代码采用 MIT 许可（见 `LICENSE`）。
- **App 内置 ipatool**：`Resources/ipatool` 是从 `majd/ipatool` main（commit `c06da8805a2093484781bdcf39d9995a6362b530`，版本号 `2.9.0-main.c06da88`，MIT，见 `Resources/LICENSE-ipatool.txt`）本地构建的 arm64 二进制，含 storefront 404 修复；被复制到 `VPhoneFP.app/Contents/Resources/` 与 `dist/ipatool`。独立 CLI 会优先使用同目录的 `ipatool`，再回退到 PATH 中的系统版本。首次登录仍由该 ipatool 与用户钥匙串完成。
