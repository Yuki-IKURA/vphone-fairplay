import Foundation
import VFPKit

private func ensureIPAFile(_ url: URL, label: String = "IPA") throws {
    var isDirectory: ObjCBool = false
    guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), !isDirectory.boolValue else {
        throw vfpError("\(label) 不存在或不是文件: \(url.path)")
    }
    guard url.pathExtension.lowercased() == "ipa" else {
        throw vfpError("\(label) 必须是 .ipa 文件: \(url.path)")
    }
}

func runUnlock(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--snapshot", takesValue: true),
        OptionSpec("--ipa", takesValue: true),
        OptionSpec("--model-dir", ["-m"], takesValue: true),
        OptionSpec("--keep-work", takesValue: false),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 0)
    let jsonMode = parsed.has("--json")
    guard let rawIPA = parsed.value("--ipa") else {
        throw VFPError.usage("vfp unlock 需要 --ipa APP.ipa。先运行 sudo vfp export 与 vfp fetch -b <bundle-id> --purchase。")
    }
    let ipaURL = env.resolve(rawIPA)
    try ensureIPAFile(ipaURL)

    let snapshotURL: URL
    if let rawSnapshot = parsed.value("--snapshot") {
        snapshotURL = env.resolve(rawSnapshot)
        guard FileManager.default.fileExists(atPath: snapshotURL.path) else {
            throw vfpError("enrollment 快照不存在: \(snapshotURL.path)")
        }
    } else if let latest = env.latestSnapshot() {
        snapshotURL = latest
    } else {
        throw vfpError("没有找到 enrollment 快照。请先执行 sudo vfp export，或用 --snapshot 指定已有快照。")
    }

    let modelDir = setupModelDirectory(env, parsed)
    let keepWork = parsed.has("--keep-work")

    if !jsonMode {
        printHeader("恢复 FairPlay 模型 · 快照 + 加密 IPA", subtitle: "完整解密验证通过后才会保存模型")
        field("快照", snapshotURL.path)
        field("加密 IPA", ipaURL.path)
        field("模型目录", modelDir.path)
        writeStdout("\n" + Term.dim("开始恢复；首次恢复可能需要数十秒到数分钟，进度写到 stderr。") + "\n\n")
    }

    let summary: SetupSummary
    do {
        summary = try engine.setup(
            snapshot: snapshotURL.path,
            ipa: ipaURL.path,
            modelDirectory: modelDir.path,
            keepWork: keepWork,
            progress: logProgress
        )
    } catch {
        throw printSetupErrorHints(error, snapshotPath: snapshotURL.path)
    }

    if jsonMode {
        try emitJSON(SetupOutput(ok: true, mode: "snapshot", summary: summary))
        return 0
    }
    printSetupSummary(summary, mode: "snapshot")
    if let modelPath = summary.model {
        writeStdout("\n" + Term.bold("下一步") + "\n")
        writeStdout("  解密同一入册的其他 IPA：vfp decrypt <AnotherApp.ipa>\n")
        writeStdout("  查看模型：vfp models\n")
        let _ = modelPath
    }
    writeStdout("\n")
    return 0
}

func runSetup(raw: [String], env: VFPEnvironment, engine: VFPEngine) throws -> Int32 {
    let specs: [OptionSpec] = [
        OptionSpec("--app", takesValue: true),
        OptionSpec("--ipa", takesValue: true),
        OptionSpec("--model-dir", ["-m"], takesValue: true),
        OptionSpec("--interface", takesValue: true),
        OptionSpec("--keep-work", takesValue: false),
        OptionSpec("--json", takesValue: false),
    ]
    let parsed = try parseArguments(raw, specs: specs, maxPositionals: 0)
    let jsonMode = parsed.has("--json")
    guard let rawApp = parsed.value("--app") else {
        throw VFPError.usage("vfp setup 需要 --app /Applications/App.app。若使用快照 + IPA，请用 vfp unlock。")
    }
    let appURL = env.resolve(rawApp)
    var isDirectory: ObjCBool = false
    guard FileManager.default.fileExists(atPath: appURL.path, isDirectory: &isDirectory), isDirectory.boolValue else {
        throw vfpError("App 不存在或不是 .app 目录: \(appURL.path)")
    }
    var ipaURL: URL?
    if let rawIPA = parsed.value("--ipa") {
        let url = env.resolve(rawIPA)
        try ensureIPAFile(url)
        ipaURL = url
    }
    let modelDir = setupModelDirectory(env, parsed)
    let keepWork = parsed.has("--keep-work")
    let interfaceName = parsed.value("--interface") ?? "en0"

    if !jsonMode {
        printHeader("恢复 FairPlay 模型 · 本机已安装 App", subtitle: "从已安装 bundle 与 native SC Info 恢复；不需要启动 App")
        field("已安装 App", appURL.path)
        if let ipaURL {
            field("验证 IPA", ipaURL.path)
        } else {
            field("验证来源", "安装 bundle 重建的验证归档")
        }
        field("模型目录", modelDir.path)
        writeStdout("\n" + Term.dim("若提示无法读取 /private/var/db/fpsd，请用 sudo 重跑这一步。") + "\n\n")
    }

    let summary: SetupSummary
    do {
        summary = try engine.setup(
            app: appURL.path,
            ipa: ipaURL?.path,
            modelDirectory: modelDir.path,
            interfaceName: interfaceName,
            keepWork: keepWork,
            progress: logProgress
        )
    } catch {
        var error: Error = error
        if let hint = recoveryHint(for: error) {
            error = addHint(to: error, hint: hint)
        }
        if geteuid() != 0 {
            error = addHint(to: error, hint: "从已安装 App 读取 native enrollment 通常需要管理员权限：sudo vfp setup --app \"\(appURL.path)\"")
        }
        throw error
    }

    if jsonMode {
        try emitJSON(SetupOutput(ok: true, mode: "installed-app", summary: summary))
        return 0
    }
    printSetupSummary(summary, mode: "installed-app")
    writeStdout("\n" + Term.bold("下一步") + "\n")
    writeStdout("  下载其他加密 IPA：vfp fetch -b <bundle-id> --purchase\n")
    writeStdout("  离线解密：vfp decrypt <App.ipa>\n\n")
    return 0
}
