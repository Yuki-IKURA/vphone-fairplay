import Foundation
import VFPKit

// MARK: - Decryption helpers

private func verifyInputIPA(_ url: URL) throws {
    var isDirectory: ObjCBool = false
    guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), !isDirectory.boolValue else {
        throw vfpError("输入 IPA 不存在或不是文件: \(url.path)")
    }
    guard url.pathExtension.lowercased() == "ipa" else {
        throw vfpError("输入文件必须是 .ipa: \(url.path)")
    }
}

private func ensureDirectory(_ env: VFPEnvironment, _ url: URL) throws {
    let fm = FileManager.default
    var isDirectory: ObjCBool = false
    if fm.fileExists(atPath: url.path, isDirectory: &isDirectory) {
        guard isDirectory.boolValue else {
            throw vfpError("路径存在但不是目录: \(url.path)")
        }
        guard !env.isSymlink(url) else {
            throw vfpError("拒绝使用符号链接目录: \(url.path)")
        }
    } else {
        try env.ensurePrivateDirectory(url)
    }
}

private func resolveOutputDirectory(_ env: VFPEnvironment, explicit: URL?) throws -> URL {
    if let explicit {
        try ensureDirectory(env, explicit)
        return explicit
    }
    try env.ensurePrivateDirectory(env.outputsDir)
    return env.outputsDir
}

private func chooseInput(_ parsed: ParsedArguments, env: VFPEnvironment) throws -> URL {
    let positional = parsed.positionals.first
    let flag = parsed.value("--input")
    if positional != nil, flag != nil {
        throw VFPError.usage("输入 IPA 只能通过位置参数或 --input 给出一次")
    }
    guard let raw = positional ?? flag else {
        throw VFPError.usage("缺少输入 IPA（位置参数或 --input）")
    }
    return env.resolve(raw)
}

private func performDecrypt(
    env: VFPEnvironment,
    engine: VFPEngine,
    input: URL,
    outputOverride: URL?,
    outDir: URL?,
    reportOverride: URL?,
    model: URL,
    force: Bool,
    strip: Bool
) throws -> DecryptSummary {
    try verifyInputIPA(input)
    let fm = FileManager.default
    let stem = input.deletingPathExtension().lastPathComponent

    let output: URL
    let defaultReport: URL
    if let outputOverride {
        output = outputOverride.standardizedFileURL
        try env.ensureParentDirectory(for: output)
        defaultReport = output.deletingPathExtension().appendingPathExtension("json")
    } else {
        let directory = try resolveOutputDirectory(env, explicit: outDir)
        output = directory.appendingPathComponent("\(stem).decrypted.ipa")
        defaultReport = directory.appendingPathComponent("\(stem).decrypted.json")
    }
    let report = reportOverride?.standardizedFileURL ?? defaultReport
    try env.ensureParentDirectory(for: report)

    guard output != input, report != input, output != report else {
        throw vfpError("输入、输出、报告的路径必须互不相同")
    }
    if !force {
        if fm.fileExists(atPath: output.path) {
            throw vfpError("输出文件已存在: \(output.path)。换路径，或加 --force 覆盖。")
        }
        if fm.fileExists(atPath: report.path) {
            throw vfpError("报告文件已存在: \(report.path)。换路径，或加 --force 覆盖。")
        }
    }

    let summary: DecryptSummary
    do {
        summary = try engine.decrypt(
            input: input.path,
            output: output.path,
            report: report.path,
            model: model.path,
            force: force,
            stripAccountData: strip
        )
    } catch {
        throw failureWithHint(error, hint: decryptHint(for: error))
    }
    try? env.setPrivateFilePermissions(output)
    try? env.setPrivateFilePermissions(report)
    return summary
}

// MARK: - decrypt

func runDecrypt(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--input", ["-i"], takesValue: true),
        OptionSpec("--output", ["-o"], takesValue: true),
        OptionSpec("--out-dir", takesValue: true),
        OptionSpec("--report", takesValue: true),
        OptionSpec("--model", ["-m"], takesValue: true),
        OptionSpec("--force", takesValue: false),
        OptionSpec("--strip-account-data", takesValue: false),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 1)
    let jsonMode = parsed.has("--json")
    let input = try chooseInput(parsed, env: env)
    let model = try resolveModelArgument(env, parsed)
    let outDir = parsed.value("--out-dir").map { env.resolve($0) }
    let outputOverride = parsed.value("--output").map { env.resolve($0) }
    let reportOverride = parsed.value("--report").map { env.resolve($0) }
    let force = parsed.has("--force")
    let strip = parsed.has("--strip-account-data")

    let summary = try performDecrypt(
        env: env,
        engine: engine,
        input: input,
        outputOverride: outputOverride,
        outDir: outDir,
        reportOverride: reportOverride,
        model: model,
        force: force,
        strip: strip
    )

    if jsonMode {
        try emitJSON(DecryptOutput(ok: true, input: input.path, model: model.path, decrypt: summary))
        return 0
    }
    printHeader("离线解密 · FairPlay 本地模型")
    printDecryptSummary(summary, input: input.path, model: model.path)
    writeStdout("\n")
    return 0
}

// MARK: - verify

func runVerify(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--input", ["-i"], takesValue: true),
        OptionSpec("--model", ["-m"], takesValue: true),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 1)
    let jsonMode = parsed.has("--json")
    let input = try chooseInput(parsed, env: env)
    try verifyInputIPA(input)
    let model = try resolveModelArgument(env, parsed)

    let summary: DecryptSummary
    do {
        summary = try engine.verify(input: input.path, model: model.path)
    } catch {
        throw failureWithHint(error, hint: decryptHint(for: error))
    }

    if jsonMode {
        try emitJSON(
            VerifyOutput(
                ok: true,
                input: input.path,
                model: model.path,
                verify: VerifySummary(
                    encryptedImages: summary.encryptedImages,
                    decryptedPages: summary.decryptedPages,
                    plaintextVerified: summary.plaintextVerified,
                    logicalKeySHA256: summary.logicalKeySHA256
                )
            )
        )
        return 0
    }

    printHeader("临时解密校验", subtitle: "完整解密到临时目录验证模型匹配；退出时删除明文")
    field("输入 IPA", input.path)
    field("使用模型", model.path)
    field("加密镜像 / 页", "\(summary.encryptedImages) 个镜像 · \(summary.decryptedPages) 页")
    let verification = summary.plaintextVerified
        ? Term.green("通过（预加密哈希全部匹配）")
        : Term.yellow("未提供全量页哈希（plaintext_verified=false）")
    field("明文校验", verification)
    if let keyHash = summary.logicalKeySHA256 {
        field("逻辑密钥 SHA-256", keyHash)
    }
    field("明文产物", Term.green("已清理，不保留解密 IPA"))
    writeStdout("\n" + Term.green("✓ 模型与 IPA 匹配") + "\n\n")
    return 0
}

// MARK: - batch

func runBatch(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--out-dir", takesValue: true),
        OptionSpec("--model", ["-m"], takesValue: true),
        OptionSpec("--strip-account-data", takesValue: false),
        OptionSpec("--force", takesValue: false),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 1)
    let jsonMode = parsed.has("--json")
    let inputDir = env.resolve(parsed.positionals.first ?? FileManager.default.currentDirectoryPath)
    var isDirectory: ObjCBool = false
    guard FileManager.default.fileExists(atPath: inputDir.path, isDirectory: &isDirectory), isDirectory.boolValue else {
        throw vfpError("批量输入不是目录: \(inputDir.path)")
    }
    let outDir = parsed.value("--out-dir").map { env.resolve($0) }
    let outputDir = try resolveOutputDirectory(env, explicit: outDir)
    let model = try resolveModelArgument(env, parsed)
    let force = parsed.has("--force")
    let strip = parsed.has("--strip-account-data")

    let names = (try FileManager.default.contentsOfDirectory(atPath: inputDir.path))
        .filter { name in
            let lower = name.lowercased()
            return lower.hasSuffix(".ipa") && !lower.hasSuffix(".decrypted.ipa") && !lower.hasSuffix(".macos.ipa")
        }
        .sorted()
    guard !names.isEmpty else {
        throw vfpError("目录中没有待处理的 .ipa 文件: \(inputDir.path)")
    }

    if !jsonMode {
        printHeader("批量离线解密", subtitle: "\(names.count) 个 IPA → \(outputDir.path)")
    }

    var results: [BatchItemOutput] = []
    var succeeded = 0
    var failed = 0
    for name in names {
        let input = inputDir.appendingPathComponent(name)
        do {
            let summary = try performDecrypt(
                env: env,
                engine: engine,
                input: input,
                outputOverride: nil,
                outDir: outputDir,
                reportOverride: nil,
                model: model,
                force: force,
                strip: strip
            )
            succeeded += 1
            results.append(BatchItemOutput(input: input.path, ok: true, output: summary.outputPath, error: nil, decrypt: summary))
            if !jsonMode {
                writeStdout(Term.green("  ✓") + " \(name) → \(summary.outputPath)  \(Term.dim("(\(summary.encryptedImages) 镜像 / \(summary.decryptedPages) 页)"))\n")
            }
        } catch {
            failed += 1
            let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
            results.append(BatchItemOutput(input: input.path, ok: false, output: nil, error: message, decrypt: nil))
            if !jsonMode {
                writeStdout(Term.red("  ✗") + " \(name): \(message)\n")
            }
        }
    }

    let allOK = failed == 0
    if jsonMode {
        try emitJSON(
            BatchOutput(
                ok: allOK,
                inputDirectory: inputDir.path,
                outputDirectory: outputDir.path,
                succeeded: succeeded,
                failed: failed,
                results: results
            )
        )
    } else {
        writeStdout("\n" + Term.bold("批量结果：") + "\(succeeded) 成功，\(failed) 失败\n\n")
    }
    return allOK ? 0 : 1
}

// MARK: - run

func runPipeline(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--bundle-id", ["-b"], takesValue: true),
        OptionSpec("--app-id", ["-i"], takesValue: true),
        OptionSpec("--ipa", takesValue: true),
        OptionSpec("--snapshot", takesValue: true),
        OptionSpec("--app", takesValue: true),
        OptionSpec("--purchase", takesValue: false),
        OptionSpec("--out-dir", takesValue: true),
        OptionSpec("--model-dir", ["-m"], takesValue: true),
        OptionSpec("--strip-account-data", takesValue: false),
        OptionSpec("--force", takesValue: false),
        OptionSpec("--ipatool", takesValue: true),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 0)
    let jsonMode = parsed.has("--json")
    let force = parsed.has("--force")
    let strip = parsed.has("--strip-account-data")

    let rawApp = parsed.value("--app")
    let rawSnapshot = parsed.value("--snapshot")
    if rawApp != nil, rawSnapshot != nil {
        throw VFPError.usage("--app 与 --snapshot 只能二选一")
    }
    let appURL: URL?
    if let rawApp {
        let url = env.resolve(rawApp)
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue else {
            throw vfpError("App 不存在或不是 .app 目录: \(url.path)")
        }
        appURL = url
    } else {
        appURL = nil
    }

    let snapshotURL: URL?
    if appURL == nil {
        if let rawSnapshot {
            let url = env.resolve(rawSnapshot)
            guard FileManager.default.fileExists(atPath: url.path) else {
                throw vfpError("enrollment 快照不存在: \(url.path)")
            }
            snapshotURL = url
        } else if let latest = env.latestSnapshot() {
            snapshotURL = latest
        } else {
            throw vfpError("没有找到 enrollment 快照。请先 sudo vfp export，或加 --snapshot PATH / --app /Applications/App.app。")
        }
    } else {
        snapshotURL = nil
    }
    let modelMode = appURL == nil ? "snapshot" : "installed-app"

    var ipaURL: URL
    var fetchedOutput: FetchOutput?
    if let rawIPA = parsed.value("--ipa") {
        ipaURL = env.resolve(rawIPA)
        try verifyInputIPA(ipaURL)
    } else {
        let bundle = parsed.value("--bundle-id")?.trimmingCharacters(in: .whitespacesAndNewlines)
        let appID = parsed.value("--app-id")?.trimmingCharacters(in: .whitespacesAndNewlines)
        if (bundle?.isEmpty ?? true) == (appID?.isEmpty ?? true) {
            throw VFPError.usage("vfp run 需要 --ipa，或 --bundle-id / --app-id 之一用于下载")
        }
        let toolPath = try IPATool.require(explicit: parsed.value("--ipatool"))
        try env.ensurePrivateDirectory(env.downloadsDir)
        let stem = sanitizedFileStem(bundle ?? "app-\(appID ?? "unknown")")
        let downloadURL = env.downloadsDir.appendingPathComponent("\(stem)_\(timestampString()).ipa")
        let fetch = try IPATool.download(
            bundleID: bundle,
            appID: appID,
            output: downloadURL,
            purchase: parsed.has("--purchase"),
            force: false,
            toolPath: toolPath,
            sendToolOutputToStderr: true,
            log: logProgress
        )
        ipaURL = URL(fileURLWithPath: fetch.path)
        fetchedOutput = FetchOutput(ok: true, path: fetch.path, bytes: fetch.bytes, bundleID: fetch.bundleID, appID: fetch.appID)
    }

    let modelDir = setupModelDirectory(env, parsed)
    let outDir = try resolveOutputDirectory(env, explicit: parsed.value("--out-dir").map { env.resolve($0) })
    let stem = ipaURL.deletingPathExtension().lastPathComponent
    let output = outDir.appendingPathComponent("\(stem).decrypted.ipa")
    let report = outDir.appendingPathComponent("\(stem).decrypted.json")
    if !force, FileManager.default.fileExists(atPath: output.path) {
        throw vfpError("输出文件已存在: \(output.path)。换 --out-dir，或加 --force。")
    }

    if !jsonMode {
        printHeader("一键离线解密", subtitle: "下载（可选）→ 恢复模型 → 离线解密")
        field("恢复来源", appURL?.path ?? snapshotURL?.path ?? "—")
        field("加密 IPA", ipaURL.path)
        field("输出目录", outDir.path)
        field("模型目录", modelDir.path)
        writeStdout("\n")
    }

    let setupSummary: SetupSummary
    do {
        if let appURL {
            setupSummary = try engine.setup(
                app: appURL.path,
                ipa: ipaURL.path,
                modelDirectory: modelDir.path,
                interfaceName: "en0",
                keepWork: false,
                progress: logProgress
            )
        } else {
            setupSummary = try engine.setup(
                snapshot: snapshotURL?.path,
                ipa: ipaURL.path,
                modelDirectory: modelDir.path,
                keepWork: false,
                progress: logProgress
            )
        }
    } catch {
        var wrapped = printSetupErrorHints(error, snapshotPath: snapshotURL?.path)
        if appURL != nil, geteuid() != 0 {
            wrapped = addHint(
                to: wrapped,
                hint: "从已安装 App 恢复通常需要管理员权限。可先以普通用户下载/指定 IPA，再执行 sudo vfp setup --app \"\(appURL?.path ?? "")\" --ipa <IPA>；或改用 export + unlock 快照路线。"
            )
        }
        throw wrapped
    }

    let decrypted = try performDecrypt(
        env: env,
        engine: engine,
        input: ipaURL,
        outputOverride: output,
        outDir: outDir,
        reportOverride: report,
        model: modelDir,
        force: force,
        strip: strip
    )

    let decryptOutput = DecryptOutput(ok: true, input: ipaURL.path, model: modelDir.path, decrypt: decrypted)
    if jsonMode {
        try emitJSON(
            RunOutput(
                ok: true,
                ipa: ipaURL.path,
                modelMode: modelMode,
                fetched: fetchedOutput,
                setup: setupSummary,
                decrypt: decryptOutput
            )
        )
        return 0
    }

    if let fetchedOutput {
        writeStdout("\n" + Term.green("✓ 已下载加密 IPA") + "  \(fetchedOutput.path)  \(Term.dim("(\(byteCount(fetchedOutput.bytes)))"))\n")
    }
    printSetupSummary(setupSummary, mode: modelMode)
    printDecryptSummary(decrypted, input: ipaURL.path, model: modelDir.path)
    writeStdout("\n")
    return 0
}

// MARK: - convert-macos / prepare-macos

func runConvertMacOS(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--input", ["-i"], takesValue: true),
        OptionSpec("--output", ["-o"], takesValue: true),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 1)
    let jsonMode = parsed.has("--json")
    let input = try chooseInput(parsed, env: env)
    try verifyInputIPA(input)

    let output: URL
    if let rawOutput = parsed.value("--output") {
        output = env.resolve(rawOutput)
        try env.ensureParentDirectory(for: output)
    } else {
        try env.ensurePrivateDirectory(env.outputsDir)
        output = env.outputsDir.appendingPathComponent("\(input.deletingPathExtension().lastPathComponent).macos.app")
    }
    guard output.pathExtension.lowercased() == "app" else {
        throw vfpError("输出必须是 .app 目录: \(output.path)")
    }
    guard !FileManager.default.fileExists(atPath: output.path) else {
        throw vfpError("输出目录已存在（不会覆盖）: \(output.path)。换一个路径。")
    }

    let summary: ConvertSummary
    do {
        summary = try engine.convertDecryptedToMacApp(input: input.path, output: output.path)
    } catch {
        throw vfpError("转换失败: \((error as? LocalizedError)?.errorDescription ?? error.localizedDescription)")
    }

    if jsonMode {
        try emitJSON(ConvertOutput(ok: true, convert: summary))
        return 0
    }
    printHeader("已解密 IPA → 本机签名 .app", subtitle: "仅做 Catalyst 兼容转换；不保证 App 可运行")
    field("输入 IPA", input.path)
    field("输出 App", summary.outputPath)
    field("转换镜像", "\(summary.convertedImages) 个")
    field("签名验证", summary.signatureVerified ? Term.green("通过") : Term.yellow("未通过"))
    field("运行验证", summary.runtimeVerified ? Term.green("通过") : Term.yellow("未验证（未启动 App；兼容性需自行测试）"))
    writeStdout("\n")
    return 0
}

func runPrepareMacOS(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--input", ["-i"], takesValue: true),
        OptionSpec("--output", ["-o"], takesValue: true),
        OptionSpec("--model", ["-m"], takesValue: true),
        OptionSpec("--credential", takesValue: true),
        OptionSpec("--force", takesValue: false),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 1)
    let jsonMode = parsed.has("--json")
    let input = try chooseInput(parsed, env: env)
    try verifyInputIPA(input)

    var model: URL?
    var credential: URL?
    if let rawCredential = parsed.value("--credential") {
        if parsed.value("--model") != nil {
            throw VFPError.usage("--model 与 --credential 只能二选一")
        }
        let url = env.resolve(rawCredential)
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw vfpError("凭据文件不存在: \(url.path)")
        }
        credential = url
    } else {
        model = try resolveModelArgument(env, parsed)
    }

    let output: URL
    if let rawOutput = parsed.value("--output") {
        output = env.resolve(rawOutput)
        try env.ensureParentDirectory(for: output)
    } else {
        try env.ensurePrivateDirectory(env.outputsDir)
        output = env.outputsDir.appendingPathComponent("\(input.deletingPathExtension().lastPathComponent).macos.ipa")
    }
    guard output.pathExtension.lowercased() == "ipa" else {
        throw vfpError("输出必须是 .ipa: \(output.path)")
    }
    let force = parsed.has("--force")
    if !force, FileManager.default.fileExists(atPath: output.path) {
        throw vfpError("输出文件已存在: \(output.path)。加 --force 覆盖，或换路径。")
    }

    let summary: PrepareSummary
    do {
        summary = try engine.prepareMacOS(
            input: input.path,
            output: output.path,
            model: model?.path,
            credential: credential?.path,
            force: force
        )
    } catch {
        throw vfpError("SINF 准备失败: \((error as? LocalizedError)?.errorDescription ?? error.localizedDescription)")
    }

    if jsonMode {
        try emitJSON(PrepareOutput(ok: true, prepare: summary))
        return 0
    }
    printHeader("加密 IPA → macOS FairPlay SINF 布局（实验）", subtitle: "Mach-O 保持加密；不修改/重签 App 代码")
    field("输入 IPA", input.path)
    field("输出 IPA", summary.outputPath)
    field("重写 SINF 记录", "\(summary.records?.count ?? 0) 条")
    field("Mach-O 被修改", summary.machOModified == true ? Term.red("是（异常）") : Term.green("否（保持原样）"))
    if let inputSHA = summary.inputSHA256 {
        field("输入 SHA-256", inputSHA)
    }
    if let outputSHA = summary.outputSHA256 {
        field("输出 SHA-256", outputSHA)
    }
    writeStdout("\n" + Term.yellow("提醒：产物仍是加密 IPA，需要 macOS 侧 fairplayd 接受该 SINF 才可能运行；vfp 不保证兼容性。") + "\n\n")
    return 0
}
