import Foundation
import VFPKit

// MARK: - JSON output models

struct EnvironmentJSON: Encodable {
    let vfpVersion: String
    let coreVersion: String
    let osVersion: String
    let architecture: String
    let isRoot: Bool
    let currentUser: String
    let invokingUser: String
    let home: String
    let modelsDir: String
    let ipatoolPath: String?
    let ipatoolVersion: String?
}

struct DoctorOutput: Encodable {
    let ok: Bool
    let environment: EnvironmentJSON
    let doctor: DoctorReport
    let snapshot: SnapshotStatusJSON?
    let readyToDecrypt: Bool
    let nextSteps: [String]
}

struct ModelsOutput: Encodable {
    let ok: Bool
    let modelDirectory: String
    let exists: Bool
    let models: [ModelInfo]
    let errors: [String]
}

struct InspectOutput: Encodable {
    let ok: Bool
    let reports: [IPAReport]
}

struct FetchOutput: Encodable {
    let ok: Bool
    let path: String
    let bytes: UInt64
    let bundleID: String?
    let appID: String?
}

struct ExportOutput: Encodable {
    let ok: Bool
    let export: ExportSummary
}

struct SetupOutput: Encodable {
    let ok: Bool
    let mode: String
    let summary: SetupSummary
}

struct DecryptOutput: Encodable {
    let ok: Bool
    let input: String
    let model: String
    let decrypt: DecryptSummary
}

struct VerifyOutput: Encodable {
    let ok: Bool
    let input: String
    let model: String
    let verify: VerifySummary
}

struct VerifySummary: Encodable {
    let encryptedImages: Int
    let decryptedPages: Int
    let plaintextVerified: Bool
    let logicalKeySHA256: String?
}

struct BatchItemOutput: Encodable {
    let input: String
    let ok: Bool
    let output: String?
    let error: String?
    let decrypt: DecryptSummary?
}

struct BatchOutput: Encodable {
    let ok: Bool
    let inputDirectory: String
    let outputDirectory: String
    let succeeded: Int
    let failed: Int
    let results: [BatchItemOutput]
}

struct RunOutput: Encodable {
    let ok: Bool
    let ipa: String
    let modelMode: String
    let fetched: FetchOutput?
    let setup: SetupSummary
    let decrypt: DecryptOutput
}

struct ConvertOutput: Encodable {
    let ok: Bool
    let convert: ConvertSummary
}

struct PrepareOutput: Encodable {
    let ok: Bool
    let prepare: PrepareSummary
}

struct VersionOutput: Encodable {
    let ok: Bool
    let name: String
    let version: String
    let core: String
}

// MARK: - Shared formatting

func setupModelDirectory(_ env: VFPEnvironment, _ parsed: ParsedArguments) -> URL {
    if let raw = parsed.value("--model-dir") {
        return env.resolve(raw)
    }
    return env.modelsDir
}

func resolveModelArgument(_ env: VFPEnvironment, _ parsed: ParsedArguments) throws -> URL {
    let model: URL
    if let raw = parsed.value("--model") {
        model = env.resolve(raw)
    } else {
        model = env.modelsDir
    }
    guard FileManager.default.fileExists(atPath: model.path) else {
        throw vfpError("没有可用模型：\(model.path) 不存在。请先运行 vfp unlock --ipa <IPA>（或 vfp setup --app <App.app>）。")
    }
    var isDirectory: ObjCBool = false
    FileManager.default.fileExists(atPath: model.path, isDirectory: &isDirectory)
    if isDirectory.boolValue, env.modelFiles().isEmpty, model.standardizedFileURL == env.modelsDir.standardizedFileURL {
        throw vfpError("模型目录为空：\(model.path)。请先运行 vfp unlock --ipa <IPA>。")
    }
    if isDirectory.boolValue {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: model.path)) ?? []
        if !names.contains(where: { $0.lowercased().hasSuffix(".bin") }) {
            throw vfpError("模型目录中没有 .bin 模型：\(model.path)")
        }
    }
    return model
}

func addHint(to error: Error, hint: String?) -> VFPError {
    let base = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
    guard let hint, !base.contains(hint) else {
        return VFPError.message(base)
    }
    return VFPError.message(base + "\n提示: " + hint)
}

func recoveryHint(for error: Error, snapshotPath: String? = nil) -> String? {
    let message = ((error as? LocalizedError)?.errorDescription ?? error.localizedDescription).lowercased()
    if message.contains("permission") || message.contains("operation not permitted") || message.contains("unsafe permissions") {
        if let snapshotPath {
            return "快照/状态权限不足或过宽。快照必须为 0600：chmod 600 \(snapshotPath)；读取本机 enrollment 通常需要 sudo。"
        }
        return "读取本机 FairPlay 状态通常需要管理员权限，请用 sudo 重试。"
    }
    if message.contains("selector") || message.contains("record") || message.contains("auth") || message.contains("sinf") {
        return "这通常表示 IPA 与快照不属于同一 Apple ID / Store Enrollment。请确认 Mac App Store、ipatool 登录的是同一账号，并在该账号下获取过此 App；重新 export 快照后再试。"
    }
    if message.contains("no such file") || message.contains("no such file or directory") {
        return "检查路径是否存在，以及是否需要加引号或 ~ 展开。"
    }
    if message.contains("unsupported") {
        return "当前 fairplayd 构建或 SINF 布局可能尚未被内核支持；可用 vfp doctor --ipa <IPA> 查看诊断。"
    }
    return nil
}

func decryptHint(for error: Error) -> String? {
    let message = ((error as? LocalizedError)?.errorDescription ?? error.localizedDescription).lowercased()
    if message.contains("no matching") || message.contains("selector") || message.contains("model") && message.contains("match") {
        return "模型与 IPA 的 SINF 不匹配。模型只适用于同一 Store Enrollment；用同一 Apple ID 重新下载 IPA，必要时重新 export/unlock。"
    }
    if message.contains("unsafe") || message.contains("permission") || message.contains("0700") || message.contains("group") {
        return "模型目录需 0700、模型文件需 0600：chmod 700 <模型目录>; chmod 600 <模型文件>。"
    }
    if message.contains("already exists") || message.contains("exists") {
        return "输出或报告已存在；换路径，或加 --force 覆盖。"
    }
    if message.contains("plaintext") || message.contains("hash") {
        return "解密后的页哈希与 SINF 预期不一致，已 fail-closed。IPA 可能损坏或不属于该模型，请重新下载。"
    }
    return nil
}

func failureWithHint(_ error: Error, hint: String?) -> VFPError {
    addHint(to: error, hint: hint)
}

// MARK: - Human summaries

func printSetupSummary(_ summary: SetupSummary, mode: String) {
    let title: String
    switch mode {
    case "snapshot": title = "模型已恢复并验证 · 快照路径"
    case "installed-app": title = "模型已恢复并验证 · 已安装 App 路径"
    default: title = "模型已恢复并验证"
    }
    writeStdout(Term.bold(Term.green(title)) + "\n\n")
    field("模型文件", summary.model ?? "—")
    field("模型 SHA-256", summary.modelSHA256 ?? "—")
    field("Selector", summary.selector ?? "—")
    field("加密镜像 / 页", "\(summary.encryptedImages ?? 0) 个镜像 · \(summary.decryptedPages ?? 0) 页")
    if let verified = summary.plaintextVerified {
        let detail = verified
            ? Term.green("通过（预加密 CodeDirectory 哈希全部匹配）")
            : Term.yellow("未提供全量页哈希（明文校验标记为 false；SINF/签名验证仍已通过）")
        field("明文校验", detail)
    }
    if let source = summary.validationSource {
        field("验证来源", source == "provided" ? "提供的 IPA" : source == "installed-app" ? "已安装 App 的重建归档" : source)
    }
    field("验证 IPA SHA-256", summary.decryptedIPASHA256 ?? "—")
    if let reused = summary.modelReused {
        field("模型复用", reused ? "是（同内容模型已存在）" : "否（新保存）")
    }
    if let work = summary.workDirectory {
        field("保留的工作目录", work)
    }
    writeStdout("\n" + Term.dim("提示：模型与当前 Mac 的 Store Enrollment 绑定，可解密同一入册下的其他个性化 IPA；请保持 0600 并做好私密备份。") + "\n")
}

func printDecryptSummary(_ summary: DecryptSummary, input: String, model: String) {
    writeStdout("\n" + Term.bold(Term.green("离线解密完成")) + "\n\n")
    field("输入 IPA", input)
    field("使用模型", model)
    field("输出 IPA", summary.outputPath)
    field("输出 SHA-256", summary.outputSHA256)
    field("加密镜像 / 页", "\(summary.encryptedImages) 个镜像 · \(summary.decryptedPages) 页")
    let verification: String
    if summary.plaintextVerified {
        verification = Term.green("通过（预加密哈希全部匹配）")
    } else {
        verification = Term.yellow("未提供全量页哈希（plaintext_verified=false）")
    }
    field("明文校验", verification)
    if summary.accountDataStripped == true {
        field("账号数据清理", "移除 SC_Info \(summary.removedLicenseFiles ?? 0) 个，元数据字段 \(summary.removedMetadataFields ?? 0) 个")
    }
    field("解密报告", summary.reportPath)
    writeStdout("\n" + Term.dim("提示：解密产物可能仍受版权保护，仅供本机互操作/研究；不要公开分发。") + "\n")
}

func printSetupErrorHints(_ error: Error, snapshotPath: String?) -> VFPError {
    if let hint = recoveryHint(for: error, snapshotPath: snapshotPath) {
        return addHint(to: error, hint: hint)
    }
    return VFPError.message((error as? LocalizedError)?.errorDescription ?? error.localizedDescription)
}
