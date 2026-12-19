import Darwin
import Foundation
import VFPKit

// MARK: - doctor

func doctorNextSteps(
    report: DoctorReport,
    ipatool: IPAToolLocation?,
    snapshot: SnapshotStatusJSON?,
    hasModels: Bool,
    ipaPath: String?
) -> [String] {
    if report.decryptReady {
        let target = ipaPath.map { "\"\($0)\"" } ?? "APP.ipa"
        return ["模型与 IPA 的 SINF 已匹配。执行：vfp decrypt \(target)"]
    }
    var steps: [String] = []
    if let errors = report.errors, !errors.isEmpty {
        steps.append("先处理上面的诊断错误；如只是模型与当前 IPA 不匹配，请重新检查，或对正确 IPA 运行 vfp doctor。")
    }
    let snapshotValid = snapshot?.valid == true
    if ipatool == nil {
        steps.append("安装并登录 ipatool（majd/ipatool 或 ipatool-rs）：先 ipatool auth login，再回到这里；也可用 VFP_IPATOOL=/path/to/ipatool 指定。")
    }
    if !hasModels {
        if !snapshotValid {
            steps.append("确认本机 Mac App Store 已登录同一 Apple ID，并获取/打开过一次 iOS App，以建立 Store Enrollment。")
            steps.append("导出本机快照（仅这一步需要管理员）：sudo vfp export")
        }
        steps.append("用同一 Apple ID 下载一个加密 IPA：vfp fetch -b <bundle-id> --purchase -o App.ipa")
        steps.append("恢复并验证模型：vfp unlock --ipa App.ipa（自动使用最新快照）")
    } else {
        steps.append("已有模型，直接解密：vfp decrypt <加密IPA>；若要更新模型，可重新 export 后再 unlock。")
    }
    if report.host?.stateAccessible != true && !snapshotValid {
        steps.append("普通用户通常只能看到 state_accessible=false；导出快照时请用 sudo，其余步骤用普通用户执行。")
    }
    return steps
}

func runDoctor(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--ipa", takesValue: true),
        OptionSpec("--model", takesValue: true),
        OptionSpec("--snapshot", takesValue: true),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 0)
    let jsonMode = parsed.has("--json")

    var ipaPath: String?
    if let rawIPA = parsed.value("--ipa") {
        let url = env.resolve(rawIPA)
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw vfpError("IPA 不存在: \(url.path)")
        }
        ipaPath = url.path
    }

    var modelURL: URL?
    if let rawModel = parsed.value("--model") {
        modelURL = env.resolve(rawModel)
    } else if env.hasModels() {
        modelURL = env.modelsDir
    }

    var snapshotURL: URL?
    if let rawSnapshot = parsed.value("--snapshot") {
        snapshotURL = env.resolve(rawSnapshot)
    } else {
        snapshotURL = env.latestSnapshot()
    }
    var snapshotStatus: SnapshotStatusJSON?
    if let snapshotURL {
        do {
            let info = try engine.snapshotInfo(path: snapshotURL.path)
            snapshotStatus = SnapshotStatusJSON(path: snapshotURL.path, valid: true, info: info, error: nil)
        } catch {
            snapshotStatus = SnapshotStatusJSON(
                path: snapshotURL.path,
                valid: false,
                info: nil,
                error: (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
            )
        }
    }

    let report = try engine.doctor(ipa: ipaPath, model: modelURL?.path)
    let ipatool = IPATool.locate()
    let hasModels = (report.models?.isEmpty == false) || env.hasModels()
    let nextSteps = doctorNextSteps(report: report, ipatool: ipatool, snapshot: snapshotStatus, hasModels: hasModels, ipaPath: ipaPath)

    let osVersion = ProcessInfo.processInfo.operatingSystemVersion
    let macOSDisplay = "macOS \(osVersion.majorVersion).\(osVersion.minorVersion)\(osVersion.patchVersion > 0 ? ".\(osVersion.patchVersion)" : "")"
    #if arch(arm64)
    let arch = "arm64"
    #elseif arch(x86_64)
    let arch = "x86_64"
    #else
    let arch = "unknown"
    #endif
    let envJSON = EnvironmentJSON(
        vfpVersion: VFPVersion.short,
        coreVersion: engine.coreVersion,
        osVersion: macOSDisplay,
        architecture: arch,
        isRoot: env.isRoot,
        currentUser: env.currentUserName,
        invokingUser: env.invokingUserName,
        home: env.home.path,
        modelsDir: env.modelsDir.path,
        ipatoolPath: ipatool?.path,
        ipatoolVersion: ipatool?.version
    )

    if jsonMode {
        try emitJSON(
            DoctorOutput(
                ok: true,
                environment: envJSON,
                doctor: report,
                snapshot: snapshotStatus,
                readyToDecrypt: report.decryptReady,
                nextSteps: nextSteps
            )
        )
        return 0
    }

    printHeader("环境诊断", subtitle: "只读检查，不修改系统 FairPlay 状态")
    let hostBuild = report.host?.buildVersion.map { " (\($0))" } ?? ""
    field("主机", "\(envJSON.osVersion)\(hostBuild) · \(arch) · \(env.isRoot ? "root" : "普通用户 \(env.invokingUserName)")")
    field("数据目录", env.home.path)
    field("内核", envJSON.coreVersion)

    if let host = report.host {
        let support = host.enrollmentSupport
        let build = support?.build ?? host.buildVersion ?? "unknown"
        let recovery = support?.recovery ?? false
        let verified = support?.endToEndDecryption ?? false
        let statusText: String
        if verified {
            statusText = Term.green("可恢复 · 已完成端到端验证（构建 \(build)）")
        } else if recovery {
            statusText = Term.yellow("候选可恢复 · 构建 \(build) 尚未端到端验证")
            + Term.dim("（\(support?.status ?? "portable-validation-required")）")
        } else {
            statusText = Term.red("当前 fairplayd 构建未映射（\(build)）")
        }
        field("FairPlay", statusText)
        let stateOK = (host.stateAccessible ?? false) && (host.stateFiles ?? 0) > 0
        if stateOK {
            field("入册状态", Term.green("可读取 SC Info（\(host.stateFiles ?? 0) 个文件）"))
        } else {
            field("入册状态", Term.yellow("不可读取（普通用户常见；导出请用 sudo，或尚未入册）"))
        }
        if host.hardwareIomacPresent == true {
            field("硬件身份", Term.green("内置网卡 IOMACAddress 可读取"))
        } else {
            field("硬件身份", Term.yellow("未读取到（通常需要管理员权限与内置网卡 en0）"))
        }
    } else {
        field("FairPlay", Term.yellow("! 未取得主机 FairPlay 诊断"))
    }

    if let models = report.models, !models.isEmpty {
        field("模型", Term.green("\(models.count) 个"))
        for model in models {
            let name = URL(fileURLWithPath: model.path).lastPathComponent
            writeStdout("       · \(model.selectorID ?? "generic") · v\(model.version) · \(shortHash(model.sha256)) · \(name)\n")
        }
    } else {
        field("模型", Term.yellow("未找到已恢复模型"))
    }

    if let snapshot = snapshotStatus {
        if snapshot.valid, let info = snapshot.info {
            field("快照", Term.green("有效") + " · build \(info.buildVersion) · SDB \(info.sdbBytes) 字节 · \(URL(fileURLWithPath: snapshot.path).lastPathComponent)")
        } else {
            field("快照", Term.yellow("无法使用：\(snapshot.error ?? "未知错误")"))
        }
    } else {
        field("快照", Term.yellow("尚未导出（sudo vfp export）"))
    }

    if let ipatool {
        let versionText = ipatool.version.map { " · \($0)" } ?? ""
        field("ipatool", ipatool.path + versionText)
    } else {
        field("ipatool", Term.yellow("未找到（安装或设置 VFP_IPATOOL）"))
    }

    if ipaPath != nil {
        let count = report.sinf?.count ?? 0
        let selectors = Array(Set((report.sinf ?? []).compactMap(\.selectorID))).sorted()
        field("IPA SINF", "\(count) 个" + (selectors.isEmpty ? "" : " · selector " + selectors.joined(separator: ", ")))
        if let current = report.checks["current_sinf_layout"] {
            field("SINF 布局", current ? Term.green("current layout") : Term.yellow("非当前布局或未通过检查"))
        }
        if let mp = report.compatibleModel {
            field("匹配模型", mp)
        }
    }

    if let errors = report.errors, !errors.isEmpty {
        writeStdout("\n" + Term.red("错误") + "\n")
        for error in errors {
            writeStdout("  " + Term.red("✗") + " " + error + "\n")
        }
    }
    if let warnings = report.warnings, !warnings.isEmpty {
        writeStdout("\n" + Term.yellow("提醒") + "\n")
        for warning in warnings {
            writeStdout("  " + Term.yellow("•") + " " + warning + "\n")
        }
    }

    writeStdout("\n")
    if report.decryptReady {
        writeStdout(Term.bold("结论：") + Term.green("可以离线解密") + "\n")
    } else if report.ready {
        writeStdout(Term.bold("结论：") + Term.yellow("恢复链可用，但当前没有可匹配的 IPA") + "\n")
    } else {
        writeStdout(Term.bold("结论：") + Term.yellow("尚未就绪") + "\n")
    }

    if !nextSteps.isEmpty {
        writeStdout("\n" + Term.bold("下一步") + "\n")
        for (index, step) in nextSteps.enumerated() {
            writeStdout("  \(index + 1). \(step)\n")
        }
    }
    writeStdout("\n")
    return 0
}

// MARK: - models

func runModels(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--model-dir", ["-m"], takesValue: true),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 0)
    let jsonMode = parsed.has("--json")
    let directory = setupModelDirectory(env, parsed)
    let exists = FileManager.default.fileExists(atPath: directory.path)

    var models: [ModelInfo] = []
    var errors: [String] = []
    if exists {
        (models, errors) = try engine.models(modelPath: directory.path)
    }

    if jsonMode {
        try emitJSON(
            ModelsOutput(
                ok: true,
                modelDirectory: directory.path,
                exists: exists,
                models: models,
                errors: errors
            )
        )
        return 0
    }

    printHeader("已恢复模型")
    field("模型目录", directory.path)
    if !exists {
        writeStdout("\n" + Term.yellow("尚无模型目录。先运行：vfp unlock --ipa <加密IPA> 或 sudo vfp setup --app <App.app>") + "\n\n")
        return 0
    }
    if models.isEmpty {
        writeStdout("\n" + Term.yellow("目录中没有可用的 .bin 模型。") + "\n\n")
    } else {
        field("模型数量", "\(models.count)")
        writeStdout("\n")
        for (index, model) in models.enumerated() {
            let name = URL(fileURLWithPath: model.path).lastPathComponent
            writeStdout("  " + Term.cyan("#\(index + 1)") + " " + Term.bold(name) + "\n")
            writeStdout("       selector   \(model.selectorID ?? "generic")\n")
            writeStdout("       version    v\(model.version)\n")
            writeStdout("       bytes      \(model.bytes)\n")
            writeStdout("       sha256     \(model.sha256)\n")
            writeStdout("       路径       \(model.path)\n\n")
        }
    }
    if !errors.isEmpty {
        writeStdout(Term.yellow("无效模型文件") + "\n")
        for error in errors {
            writeStdout("  " + Term.yellow("•") + " " + error + "\n")
        }
        writeStdout("\n")
    }
    return 0
}

// MARK: - inspect

func printIPAReport(_ report: IPAReport) {
    writeStdout("\n" + Term.bold(Term.cyan(report.fileName)) + "  " + Term.dim("(\(byteCount(report.sizeBytes)))") + "\n")
    writeStdout("  " + Term.dim(report.path) + "\n\n")
    field("应用", "\(report.bundleIdentifier ?? "未知 bundle id") · \(report.version ?? "?") (\(report.build ?? "?"))")
    field("最低系统", report.minimumOSVersion ?? "—")
    field("Mach-O", "\(report.machOImages) 个镜像 · 其中加密 \(report.encryptedImages) 个 / \(report.encryptedSlices) 个切片 / \(report.encryptedPages) 页")
    if report.sinfs.isEmpty {
        field("SINF", Term.yellow("未发现 SINF"))
    } else {
        let selectorText: String
        if report.selectors.isEmpty {
            selectorText = Term.yellow("未解析出 selector")
        } else if report.singleSelector {
            selectorText = Term.green(report.selectors.joined(separator: ", ")) + Term.green(" · 单 selector")
        } else {
            selectorText = Term.yellow(report.selectors.joined(separator: ", ")) + Term.yellow(" · 多 selector")
        }
        field("SINF", "\(report.sinfs.count) 个 · \(selectorText)")
    }

    let encryptedImages = report.images.filter(\.encrypted)
    if !encryptedImages.isEmpty {
        writeStdout("\n  " + Term.bold("加密镜像") + "\n")
        for image in encryptedImages {
            writeStdout("  " + Term.yellow("●") + " " + image.path + "\n")
            for slice in image.slices where slice.encrypted {
                let sizeHex = String(format: "0x%llx", slice.cryptSize)
                let offHex = String(format: "0x%llx", slice.cryptFileOffset)
                writeStdout(
                    "      " + Term.dim("├─") + " \(slice.architecture) · cryptid=\(slice.cryptID) · \(slice.cryptPages) 页 · size=\(sizeHex) · fileOff=\(offHex)\n"
                )
            }
        }
    }

    let badSINFs = report.sinfs.filter { $0.error != nil }
    if !badSINFs.isEmpty {
        writeStdout("\n  " + Term.yellow("SINF 警告") + "\n")
        for sinf in badSINFs {
            writeStdout("  " + Term.yellow("•") + " \(sinf.path): \(sinf.error ?? "解析失败")\n")
        }
    }
    if !report.warnings.isEmpty {
        writeStdout("\n  " + Term.yellow("提醒") + "\n")
        for warning in report.warnings {
            writeStdout("  " + Term.yellow("•") + " \(warning)\n")
        }
    }
    writeStdout("\n")
}

func runInspect(raw: [String], env: VFPEnvironment, engine _: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs)
    let jsonMode = parsed.has("--json")
    guard !parsed.positionals.isEmpty else {
        throw VFPError.usage("用法: vfp inspect APP.ipa [APP2.ipa ...] [--json]")
    }
    var reports: [IPAReport] = []
    for positional in parsed.positionals {
        let url = env.resolve(positional)
        do {
            reports.append(try IPAInspector.inspect(path: url.path))
        } catch {
            throw VFPError.message("检查 \(url.path) 失败: \((error as? LocalizedError)?.errorDescription ?? error.localizedDescription)")
        }
    }
    if jsonMode {
        try emitJSON(InspectOutput(ok: true, reports: reports))
        return 0
    }
    for report in reports {
        printIPAReport(report)
    }
    return 0
}

// MARK: - fetch

func sanitizedFileStem(_ raw: String) -> String {
    let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-"))
    let scalars = raw.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" }
    let value = String(scalars)
    return value.isEmpty ? "app" : value
}

func runFetch(raw: [String], env: VFPEnvironment, engine _: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--bundle-id", ["-b"], takesValue: true),
        OptionSpec("--app-id", ["-i"], takesValue: true),
        OptionSpec("--output", ["-o"], takesValue: true),
        OptionSpec("--purchase", takesValue: false),
        OptionSpec("--force", takesValue: false),
        OptionSpec("--ipatool", takesValue: true),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 0)
    let jsonMode = parsed.has("--json")
    let bundleID = parsed.value("--bundle-id")?.trimmingCharacters(in: .whitespacesAndNewlines)
    let appID = parsed.value("--app-id")?.trimmingCharacters(in: .whitespacesAndNewlines)
    if (bundleID?.isEmpty ?? true) == (appID?.isEmpty ?? true) {
        throw VFPError.usage("vfp fetch 需要且只能指定 --bundle-id 或 --app-id 之一")
    }

    let toolPath = try IPATool.require(explicit: parsed.value("--ipatool"))
    let outputURL: URL
    if let rawOutput = parsed.value("--output") {
        outputURL = env.resolve(rawOutput)
        try env.ensureParentDirectory(for: outputURL)
    } else {
        try env.ensurePrivateDirectory(env.downloadsDir)
        let stem = sanitizedFileStem(bundleID ?? "app-\(appID ?? "unknown")")
        outputURL = env.downloadsDir.appendingPathComponent("\(stem)_\(timestampString()).ipa")
    }
    let purchase = parsed.has("--purchase")
    let force = parsed.has("--force")

    let result = try IPATool.download(
        bundleID: bundleID,
        appID: appID,
        output: outputURL,
        purchase: purchase,
        force: force,
        toolPath: toolPath,
        sendToolOutputToStderr: jsonMode,
        log: logProgress
    )

    if jsonMode {
        try emitJSON(
            FetchOutput(
                ok: true,
                path: result.path,
                bytes: result.bytes,
                bundleID: result.bundleID,
                appID: result.appID
            )
        )
        return 0
    }
    writeStdout("\n" + Term.green("✓ 下载完成") + "\n\n")
    field("加密 IPA", result.path)
    field("大小", byteCount(result.bytes))
    field("目标", bundleID ?? "App Store ID \(appID ?? "?")")
    writeStdout("\n" + Term.dim("下一步：vfp unlock --ipa \"\(result.path)\"（若尚无快照，先 sudo vfp export）") + "\n\n")
    return 0
}

// MARK: - export

func runExport(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--output", ["-o"], takesValue: true),
        OptionSpec("--system-state", takesValue: true),
        OptionSpec("--shared-state", takesValue: true),
        OptionSpec("--iomac", takesValue: true),
        OptionSpec("--interface", takesValue: true),
        OptionSpec("--product-version", takesValue: true),
        OptionSpec("--build-version", takesValue: true),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 0)
    let jsonMode = parsed.has("--json")

    let outputURL: URL
    if let rawOutput = parsed.value("--output") {
        outputURL = env.resolve(rawOutput)
        try env.ensureParentDirectory(for: outputURL)
    } else {
        try env.ensurePrivateDirectory(env.snapshotsDir)
        outputURL = env.snapshotsDir.appendingPathComponent("enrollment-\(timestampString()).snapshot")
    }
    if FileManager.default.fileExists(atPath: outputURL.path) {
        throw vfpError("快照输出已存在（不会覆盖）：\(outputURL.path)。换一个 -o 路径或先手动移走旧文件。")
    }

    let summary: ExportSummary
    do {
        summary = try engine.exportEnrollment(
            output: outputURL.path,
            systemState: parsed.value("--system-state").map { env.resolve($0).path },
            sharedState: parsed.value("--shared-state").map { env.resolve($0).path },
            iomac: parsed.value("--iomac").map { env.resolve($0).path },
            interfaceName: parsed.value("--interface") ?? "en0",
            productVersion: parsed.value("--product-version"),
            buildVersion: parsed.value("--build-version")
        )
    } catch {
        var hint: String?
        if geteuid() != 0 {
            hint = "导出 enrollment 需要读取 /private/var/db/fpsd，通常要管理员权限：sudo vfp export"
        } else if let recoveryHint = recoveryHint(for: error) {
            hint = recoveryHint
        }
        throw addHint(to: error, hint: hint)
    }

    guard FileManager.default.fileExists(atPath: outputURL.path) else {
        throw vfpError("内核报告导出成功，但未找到快照文件: \(outputURL.path)")
    }
    try env.setPrivateFilePermissions(outputURL)

    if jsonMode {
        try emitJSON(ExportOutput(ok: true, export: summary))
        return 0
    }

    printHeader("导出本机 Store Enrollment 快照")
    writeStdout(Term.bold(Term.green("快照已导出 · SIDB 容器已认证")) + "\n\n")
    field("快照文件", outputURL.path)
    field("macOS Build", summary.build ?? "—")
    field("SIDB 容器", summary.containerAuthenticated == true ? Term.green("认证通过") : Term.yellow("未确认"))
    field("模型验证", Term.yellow("尚未（快照未绑定账号/App；需要匹配 IPA 执行 vfp unlock）"))
    field("文件权限", "0600（私密）")
    writeStdout("\n" + Term.bold("下一步") + "\n")
    writeStdout("  1. 用同一 Apple ID 下载加密 IPA：vfp fetch -b <bundle-id> --purchase -o App.ipa\n")
    writeStdout("  2. 恢复并验证模型：vfp unlock --ipa App.ipa\n")
    writeStdout("\n" + Term.yellow("注意：快照含本机硬件身份与 SIDB 状态，请不要上传、分享或提交到版本库。") + "\n\n")
    return 0
}
