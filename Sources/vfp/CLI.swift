import Foundation
import VFPKit

// MARK: - Argument parsing

struct OptionSpec {
    let name: String
    let aliases: [String]
    let takesValue: Bool

    init(_ name: String, _ aliases: [String] = [], takesValue: Bool) {
        self.name = name
        self.aliases = aliases
        self.takesValue = takesValue
    }
}

struct ParsedArguments {
    var values: [String: String] = [:]
    var flags: [String: Bool] = [:]
    var positionals: [String] = []

    func value(_ name: String) -> String? {
        values[name]
    }

    func has(_ name: String) -> Bool {
        flags[name] == true || values[name] != nil
    }
}

func parseArguments(_ raw: [String], specs: [OptionSpec], maxPositionals: Int? = nil) throws -> ParsedArguments {
    var aliases: [String: OptionSpec] = [:]
    for spec in specs {
        aliases[spec.name] = spec
        for alias in spec.aliases {
            aliases[alias] = spec
        }
    }
    var parsed = ParsedArguments()
    var index = 0
    var positionalOnly = false
    while index < raw.count {
        let token = raw[index]
        if positionalOnly {
            parsed.positionals.append(token)
            index += 1
            continue
        }
        if token == "--" {
            positionalOnly = true
            index += 1
            continue
        }
        if token.hasPrefix("-"), token != "-" {
            let (key, inlineValue): (String, String?)
            if let equals = token.firstIndex(of: "=") {
                key = String(token[..<equals])
                inlineValue = String(token[token.index(after: equals)...])
            } else {
                key = token
                inlineValue = nil
            }
            guard let spec = aliases[key] else {
                throw VFPError.usage("未知参数: \(key)")
            }
            if spec.takesValue {
                let value: String
                if let inlineValue {
                    value = inlineValue
                } else {
                    guard index + 1 < raw.count else {
                        throw VFPError.usage("参数 \(key) 缺少值")
                    }
                    index += 1
                    value = raw[index]
                }
                parsed.values[spec.name] = value
            } else {
                if let inlineValue {
                    switch inlineValue.lowercased() {
                    case "1", "true", "yes", "on":
                        parsed.flags[spec.name] = true
                    case "0", "false", "no", "off":
                        parsed.flags[spec.name] = false
                    default:
                        throw VFPError.usage("布尔参数 \(key) 的值无效: \(inlineValue)")
                    }
                } else {
                    parsed.flags[spec.name] = true
                }
            }
            index += 1
            continue
        }
        parsed.positionals.append(token)
        index += 1
    }
    if let maxPositionals, parsed.positionals.count > maxPositionals {
        throw VFPError.usage("位置参数过多: \(parsed.positionals.joined(separator: " "))")
    }
    return parsed
}

func wantsJSON(_ raw: [String]) -> Bool {
    raw.contains("--json") || raw.contains("--json=true")
}

func hasHelpFlag(_ raw: [String]) -> Bool {
    raw.contains("--help") || raw.contains("-h")
}

// MARK: - Terminal output

enum Term {
    static let stdoutIsTTY = isatty(STDOUT_FILENO) == 1
    static let stderrIsTTY = isatty(STDERR_FILENO) == 1

    static func color(_ code: String, _ text: String, tty: Bool = stdoutIsTTY) -> String {
        tty ? "\u{001B}[\(code)m\(text)\u{001B}[0m" : text
    }

    static func bold(_ text: String, tty: Bool = stdoutIsTTY) -> String { color("1", text, tty: tty) }
    static func dim(_ text: String, tty: Bool = stdoutIsTTY) -> String { color("2", text, tty: tty) }
    static func cyan(_ text: String, tty: Bool = stdoutIsTTY) -> String { color("36", text, tty: tty) }
    static func green(_ text: String, tty: Bool = stdoutIsTTY) -> String { color("32", text, tty: tty) }
    static func yellow(_ text: String, tty: Bool = stdoutIsTTY) -> String { color("33", text, tty: tty) }
    static func red(_ text: String, tty: Bool = stdoutIsTTY) -> String { color("31", text, tty: tty) }
    static func magenta(_ text: String, tty: Bool = stdoutIsTTY) -> String { color("35", text, tty: tty) }
}

func writeStdout(_ text: String) {
    FileHandle.standardOutput.write(Data(text.utf8))
}

func writeStderr(_ text: String) {
    FileHandle.standardError.write(Data(text.utf8))
}

func logProgress(_ line: String) {
    writeStderr(Term.dim("[vfp] \(line)", tty: Term.stderrIsTTY) + "\n")
}

func printHeader(_ title: String, subtitle: String? = nil) {
    let line = String(repeating: "─", count: 64)
    writeStdout("\n" + Term.bold(Term.cyan("VPhone FairPlay")) + "  " + Term.dim("v\(VFPVersion.short)") + "\n")
    writeStdout(Term.dim(line) + "\n")
    writeStdout(Term.bold(title) + "\n")
    if let subtitle {
        writeStdout(Term.dim(subtitle) + "\n")
    }
    writeStdout("\n")
}

func field(_ label: String, _ value: String, width: Int = 11) {
    let padding = max(0, width - label.displayWidth)
    writeStdout("  " + Term.dim(label) + String(repeating: " ", count: padding) + "  " + value + "\n")
}

func mark(_ ok: Bool, warning: Bool = false, text: String) -> String {
    if ok { return Term.green("✓") + " " + text }
    if warning { return Term.yellow("!") + " " + text }
    return Term.red("✗") + " " + text
}

extension String {
    var displayWidth: Int {
        var width = 0
        for scalar in unicodeScalars {
            width += (scalar.value >= 0x1100) ? 2 : 1
        }
        return width
    }
}

func byteCount(_ bytes: UInt64) -> String {
    let formatter = ByteCountFormatter()
    formatter.countStyle = .file
    formatter.allowedUnits = [.useKB, .useMB, .useGB]
    return formatter.string(fromByteCount: Int64(clamping: bytes))
}

func byteCount(_ bytes: Int) -> String {
    byteCount(UInt64(max(0, bytes)))
}

func shortHash(_ value: String?, length: Int = 12) -> String {
    guard let value, !value.isEmpty else { return "—" }
    return value.count <= length ? value : String(value.prefix(length))
}

func yesNo(_ value: Bool?) -> String {
    guard let value else { return "—" }
    return value ? "是" : "否"
}

// MARK: - JSON output

func emitJSON<T: Encodable>(_ value: T) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    encoder.keyEncodingStrategy = .convertToSnakeCase
    let data = try encoder.encode(value)
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
}

struct ErrorOutput: Encodable {
    let ok: Bool
    let error: String

    init(_ message: String) {
        self.ok = false
        self.error = message
    }
}

// MARK: - Help

struct CommandHelp {
    let name: String
    let summary: String
    let usage: String
    let options: [(String, String)]
    let notes: [String]
}

let commandHelps: [String: CommandHelp] = [
    "doctor": CommandHelp(
        name: "doctor",
        summary: "诊断本机 FairPlay 恢复环境、Store Enrollment、已保存模型与可选 IPA 的匹配情况。",
        usage: "vfp doctor [--ipa APP.ipa] [--model PATH] [--snapshot SNAPSHOT] [--json]",
        options: [
            ("--ipa PATH", "同时检查一个加密 IPA 的 SINF 布局与模型匹配（只验证 SINF 密钥，不解密整包）"),
            ("--model PATH", "指定模型文件或模型目录；默认使用 VFP 模型目录"),
            ("--snapshot PATH", "检查指定快照；默认检查最新快照"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: [
            "普通用户通常读不到 /private/var/db/fpsd；导出快照请用 sudo vfp export。",
            "macOS 新构建可能显示 portable-validation-required：只有用真实 IPA 完整验证后才会保存模型。",
        ]
    ),
    "export": CommandHelp(
        name: "export",
        summary: "从已入册的 Mac 提取 Store Enrollment 快照（只读本机 FairPlay 状态，不需要目标 App 能在 Mac 上运行）。",
        usage: "sudo vfp export [-o SNAPSHOT] [--json]",
        options: [
            ("-o, --output PATH", "快照输出路径；默认写入 VFP 数据目录的 snapshots/，且不覆盖已有文件"),
            ("--system-state DIR", "覆盖系统 SC Info 目录（默认 /private/var/db/fpsd/SC Info）"),
            ("--shared-state DIR", "覆盖共享 SC Info 目录（默认 /Users/Shared/SC Info）"),
            ("--iomac FILE", "覆盖六字节 IOMACAddress 文件（高级/离线场景）"),
            ("--interface NAME", "内置网卡 IORegistry 接口，默认 en0"),
            ("--product-version / --build-version", "覆盖 macOS 版本元数据（迁移快照时使用）"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: [
            "快照含本机硬件身份与 SIDB 状态，等同私钥材料：保持 0600，不要上传或分享。",
            "快照尚未绑定具体账号/App；下一步用同一账号下载的加密 IPA 执行 vfp unlock。",
        ]
    ),
    "unlock": CommandHelp(
        name: "unlock",
        summary: "用 enrollment 快照 + 个性化加密 IPA 恢复 FairPlay 模型；完整解密验证通过后才保存模型。",
        usage: "vfp unlock --ipa APP.ipa [--snapshot SNAPSHOT] [--model-dir DIR] [--json]",
        options: [
            ("--ipa PATH", "属于该 Store Enrollment 的个性化加密 IPA（ipatool 下载）"),
            ("--snapshot PATH", "enrollment 快照；省略时使用最新导出的快照"),
            ("--model-dir DIR", "模型目录；默认 VFP 数据目录的 models/"),
            ("--keep-work", "保留恢复工作目录（含私有中间状态，排查问题用）"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: [
            "整个过程不需要启动目标 App；只要快照和 IPA 属于同一账号/入册即可。",
            "模型与 Mac Store Enrollment 绑定，可解密同一入册下的其他个性化 IPA。",
        ]
    ),
    "setup": CommandHelp(
        name: "setup",
        summary: "直接从本机已安装的 iOS App 恢复并验证 FairPlay 模型（UnfairPlay 经典路径）。",
        usage: "sudo vfp setup --app /Applications/App.app [--ipa APP.ipa] [--json]",
        options: [
            ("--app PATH", "通过 Mac App Store 安装的 iOS App（.app）"),
            ("--ipa PATH", "可选：用下载的 IPA 验证模型；省略时用已安装 bundle 重建验证归档"),
            ("--model-dir DIR", "模型目录；默认 VFP 数据目录的 models/"),
            ("--interface NAME", "内置网卡接口，默认 en0"),
            ("--keep-work", "保留恢复工作目录"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: [
            "安装 App 与下载 IPA 必须是同一 App 且属于同一 Store Enrollment。",
            "如果 App 不能在 Mac 上运行，优先用 export + unlock 路径。",
        ]
    ),
    "fetch": CommandHelp(
        name: "fetch",
        summary: "调用本机 ipatool 下载同一 Apple ID 有权获取的加密 IPA（含个性化 SC_Info/*.sinf）。",
        usage: "vfp fetch --bundle-id BUNDLE [--purchase] [-o APP.ipa] [--json]",
        options: [
            ("-b, --bundle-id ID", "App 的 bundle identifier，例如 com.example.app"),
            ("-i, --app-id ID", "数字 App Store ID（与 --bundle-id 二选一）"),
            ("-o, --output PATH", "输出 IPA 路径；默认 VFP 数据目录的 downloads/<bundle>_<时间>.ipa"),
            ("--purchase", "让 ipatool 先获取/确认 App Store 许可证（免费应用也常需要）"),
            ("--force", "允许覆盖 -o 指定的已有输出文件"),
            ("--ipatool PATH", "指定 ipatool 可执行文件（也可用环境变量 VFP_IPATOOL）"),
            ("--json", "仅最终摘要写 stdout；ipatool 输出重定向到 stderr"),
        ],
        notes: [
            "先自行完成 ipatool auth login（按它的提示处理密码/2FA）；vfp 不保存 Apple 凭据。",
            "下载得到的 IPA 仍是加密的，且带有账号个性化 SINF，请按私密文件保存。",
        ]
    ),
    "inspect": CommandHelp(
        name: "inspect",
        summary: "纯 Swift 读取 IPA：解析 Info.plist、Mach-O 加密段、SINF selector 与加密页数，不执行 App。",
        usage: "vfp inspect APP.ipa [APP2.ipa ...] [--json]",
        options: [
            ("--json", "输出稳定 JSON"),
        ],
        notes: [
            "这是只读结构检查，不会解密 IPA，也不需要 enrollment 或模型。",
        ]
    ),
    "models": CommandHelp(
        name: "models",
        summary: "列出已恢复的 FairPlay 模型（selector、版本、SHA-256），不输出模型内容。",
        usage: "vfp models [--model-dir DIR] [--json]",
        options: [
            ("--model-dir DIR", "模型目录或单个模型文件；默认 VFP 模型目录"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: []
    ),
    "decrypt": CommandHelp(
        name: "decrypt",
        summary: "用已恢复模型在 Mac 上离线解密个性化 IPA；运行时不调用 fairplayd、不启动目标 App。",
        usage: "vfp decrypt APP.ipa [-o OUT.ipa] [--strip-account-data] [--json]",
        options: [
            ("-i, --input PATH", "输入加密 IPA（也可作为位置参数给出）"),
            ("-o, --output PATH", "输出解密 IPA；默认 VFP 数据目录的 outputs/<名称>.decrypted.ipa"),
            ("--out-dir DIR", "输出目录（默认 VFP 数据目录的 outputs/）"),
            ("--report PATH", "JSON 解密报告路径；默认与输出同目录"),
            ("-m, --model PATH", "模型文件或模型目录；默认 VFP 模型目录（自动匹配 SINF）"),
            ("--force", "覆盖已存在的输出和报告"),
            ("--strip-account-data", "移除输出中的 SC_Info，并清除 iTunesMetadata 的 Apple ID/购买者字段"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: [
            "模型必须与 IPA 的 SINF 来自同一 Store Enrollment；否则会 fail-closed。",
            "输出默认保持 0600。解密产物仅供本机互操作/研究，请勿分发受版权保护的内容。",
        ]
    ),
    "verify": CommandHelp(
        name: "verify",
        summary: "用临时目录完整解密验证 IPA 与模型是否匹配，退出时删除明文，不保留解密产物。",
        usage: "vfp verify APP.ipa [--model PATH] [--json]",
        options: [
            ("-i, --input PATH", "输入加密 IPA（也可作为位置参数给出）"),
            ("-m, --model PATH", "模型文件或模型目录；默认 VFP 模型目录"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: []
    ),
    "batch": CommandHelp(
        name: "batch",
        summary: "批量离线解密目录下的 .ipa；单文件失败不阻断其他文件，最后统计成败。",
        usage: "vfp batch [DIR] [--out-dir DIR] [--model PATH] [--strip-account-data] [--json]",
        options: [
            ("DIR", "输入目录；默认当前目录"),
            ("--out-dir DIR", "输出目录；默认 VFP outputs/"),
            ("-m, --model PATH", "模型文件或模型目录；默认 VFP 模型目录"),
            ("--strip-account-data", "移除 SC_Info 与账号元数据字段"),
            ("--force", "覆盖已存在的输出和报告"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: [
            "以 .decrypted.ipa、.macos.ipa 结尾的文件会被跳过，避免重复处理产物。",
        ]
    ),
    "run": CommandHelp(
        name: "run",
        summary: "一条命令串起：ipatool 下载（可选）→ 恢复模型 → 离线解密，输出解密 IPA 与报告。",
        usage: "vfp run -b BUNDLE [--snapshot SNAPSHOT | --app /Applications/App.app] [--purchase] [--json]",
        options: [
            ("-b, --bundle-id ID", "App bundle id（需要 vfp fetch 时必填）"),
            ("-i, --app-id ID", "数字 App Store ID"),
            ("--ipa PATH", "跳过下载，直接使用本地加密 IPA"),
            ("--snapshot PATH", "enrollment 快照；与 --app 二选一；都省略时自动用最新快照"),
            ("--app PATH", "改用本机已安装 App 作为恢复来源"),
            ("--purchase", "下载前让 ipatool 获取/确认许可证"),
            ("--out-dir DIR", "解密产物输出目录；默认 VFP outputs/"),
            ("--model-dir DIR", "模型目录；默认 VFP models/"),
            ("--strip-account-data", "输出时移除 SC_Info 与账号元数据字段"),
            ("--force", "覆盖已有输出和报告"),
            ("--ipatool PATH", "指定 ipatool 可执行文件"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: [
            "首次需要：Mac App Store 登录同一 Apple ID 并完成一次 iOS App 获取 → sudo vfp export → ipatool auth login。",
        ]
    ),
    "convert-macos": CommandHelp(
        name: "convert-macos",
        summary: "把已解密 IPA 转成本机 ad-hoc 签名的 Catalyst App（不能保证 App 实际可运行）。",
        usage: "vfp convert-macos APP.decrypted.ipa [-o App.app] [--json]",
        options: [
            ("-i, --input PATH", "已解密 IPA（也可作为位置参数）"),
            ("-o, --output PATH", "输出 .app 目录；默认 VFP outputs/<名称>.macos.app"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: [
            "仅 Apple silicon Mac。需要 /usr/bin/codesign；不会启动或运行 App。",
        ]
    ),
    "prepare-macos": CommandHelp(
        name: "prepare-macos",
        summary: "把个性化加密 IPA 的 SINF 重写为 macOS FairPlay 布局，生成仍加密的 .macos.ipa（实验功能）。",
        usage: "vfp prepare-macos APP.ipa [-o APP.macos.ipa] [--model PATH | --credential FILE] [--json]",
        options: [
            ("-i, --input PATH", "个性化加密 IPA（也可作为位置参数）"),
            ("-o, --output PATH", "输出 .macos.ipa；默认 VFP outputs/<名称>.macos.ipa"),
            ("-m, --model PATH", "模型文件或模型目录；默认 VFP 模型目录"),
            ("--credential FILE", "直接使用 16 字节账号凭据（必须 0600，与 --model 二选一）"),
            ("--force", "覆盖已有输出"),
            ("--json", "输出稳定 JSON"),
        ],
        notes: [
            "此命令不解密 IPA；输出仍需 macOS 侧 fairplayd 接受该 SINF，仅作为试验性附加能力。",
        ]
    ),
]

func generalHelp() -> String {
    let commands: [(String, String)] = [
        ("doctor", "环境 / Enrollment / 模型 / IPA 诊断"),
        ("export", "导出本机 Store Enrollment 快照（管理员）"),
        ("unlock", "快照 + 加密 IPA → 恢复并验证模型"),
        ("setup", "已安装 App → 恢复并验证模型（管理员）"),
        ("fetch", "调用 ipatool 下载加密 IPA"),
        ("inspect", "只读解析 IPA：Mach-O 加密段 / SINF / selector"),
        ("models", "列出已恢复模型"),
        ("decrypt", "用模型离线解密 IPA"),
        ("verify", "临时解密校验，不保留明文"),
        ("batch", "批量离线解密目录"),
        ("run", "下载 → 恢复模型 → 解密 一条龙"),
        ("convert-macos", "已解密 IPA → 本机签名 .app（可选）"),
        ("prepare-macos", "加密 IPA → macOS SINF 布局（实验）"),
        ("version", "版本信息"),
    ]
    var lines: [String] = []
    lines.append(Term.bold(Term.cyan("VPhone FairPlay")) + "  " + Term.dim("v\(VFPVersion.short)") + " — 纯 Mac 离线 FairPlay 解密工具")
    lines.append("")
    lines.append(Term.bold("用法"))
    lines.append("  vfp <command> [options]")
    lines.append("")
    lines.append(Term.bold("命令"))
    for (name, summary) in commands {
        let padding = String(repeating: " ", count: max(1, 16 - name.count))
        lines.append("  " + Term.cyan(name) + padding + summary)
    }
    lines.append("")
    lines.append(Term.bold("最快路径"))
    lines.append("  sudo vfp export                                  # 1. 导出本机 Store Enrollment 快照")
    lines.append("  ipatool auth login ...                           # 2. 自行登录同一 Apple ID（ipatool 管理凭据）")
    lines.append("  vfp fetch -b com.example.app --purchase          # 3. 下载带 SINF 的加密 IPA")
    lines.append("  vfp unlock --ipa App.ipa                         # 4. 恢复模型（自动选最新快照并完整验证）")
    lines.append("  vfp decrypt AnotherApp.ipa                       # 5. 同一入册的其他 IPA 纯离线解密")
    lines.append("")
    lines.append(Term.dim("数据目录：") + "~/Library/Application Support/vfp（可用 VFP_HOME 覆盖）")
    lines.append(Term.dim("运行 vfp help <command> 或 vfp <command> --help 查看参数。"))
    return lines.joined(separator: "\n") + "\n"
}

func commandHelpText(_ help: CommandHelp) -> String {
    var lines: [String] = []
    lines.append(Term.bold(Term.cyan("vfp \(help.name)")) + " — " + help.summary)
    lines.append("")
    lines.append(Term.bold("用法"))
    lines.append("  " + help.usage)
    if !help.options.isEmpty {
        lines.append("")
        lines.append(Term.bold("选项"))
        for (option, description) in help.options {
            lines.append("  " + Term.cyan(option))
            lines.append("      " + description)
        }
    }
    if !help.notes.isEmpty {
        lines.append("")
        lines.append(Term.bold("说明"))
        for note in help.notes {
            lines.append("  • " + note)
        }
    }
    return lines.joined(separator: "\n") + "\n"
}

func helpText(for command: String?) -> String {
    guard let command, !command.isEmpty, command != "help" else { return generalHelp() }
    if let help = commandHelps[command] {
        return commandHelpText(help)
    }
    return generalHelp()
}
