import AppKit
import Foundation
import SwiftUI
import VFPKit

struct BannerMessage: Identifiable, Equatable {
    enum Kind {
        case success
        case error
        case info
    }

    let id = UUID()
    let kind: Kind
    let title: String
    let detail: String?
}

struct DownloadedIPA: Identifiable, Hashable {
    let url: URL
    let bytes: Int64
    let modified: Date

    var id: String { url.path }
}

@MainActor
final class AppModel: ObservableObject {
    @Published var env: VFPEnvironment
    @Published var ipatool: IPAToolLocation?
    @Published var ipatoolAccount: IPAToolAccount?
    @Published var doctorReport: DoctorReport?
    @Published var doctorError: String?
    @Published var snapshotStatus: SnapshotStatusJSON?
    @Published var latestSnapshotURL: URL?
    @Published var models: [ModelInfo] = []
    @Published var recentDownloads: [DownloadedIPA] = []
    @Published var selectedSnapshot: URL?
    @Published var selectedIPA: URL?
    @Published var searchQuery = ""
    @Published var bundleIDInput = ""
    @Published var searchResults: [IPAToolSearchResult] = []
    @Published var isSearching = false
    @Published var searchMessage: String?
    @Published var autoDecryptAfterDownload = true
    @Published var stripAccountData = false
    @Published var overwriteExisting = false
    @Published var isBusy = false
    @Published var isRefreshing = false
    @Published var busyTitle = ""
    @Published var progressMessage = ""
    @Published var progressLines: [String] = []
    @Published var banner: BannerMessage?
    @Published var lastOutput: URL?
    @Published var lastReport: URL?
    @Published var lastDecrypt: DecryptSummary?
    @Published var lastSetup: SetupSummary?

    init() {
        env = VFPEnvironment.detect()
        refresh()
    }

    var activeSnapshotURL: URL? {
        selectedSnapshot ?? latestSnapshotURL
    }

    var readyToDecrypt: Bool {
        !models.isEmpty && doctorError == nil
    }

    var statusTitle: String {
        if isBusy { return "运行中" }
        if readyToDecrypt { return "模型就绪" }
        if let snapshotStatus, !snapshotStatus.valid { return "快照不可用" }
        if activeSnapshotURL != nil { return "待下载 / 恢复" }
        return "待导出入册快照"
    }

    var statusColor: Color {
        if isBusy { return .cyan }
        if readyToDecrypt { return .green }
        if let snapshotStatus, !snapshotStatus.valid { return .vfpCoral }
        if activeSnapshotURL != nil { return .orange }
        return .orange
    }

    func refresh() {
        guard !isRefreshing else { return }
        isRefreshing = true
        Task { await refreshNow() }
    }

    func refreshNow() async {
        defer { isRefreshing = false }
        let freshEnv = VFPEnvironment.detect()
        let bundledIPATool = Bundle.main.url(forResource: "ipatool", withExtension: nil)
            .flatMap { IPATool.locate(explicit: $0.path) }
        let freshIPATool = bundledIPATool ?? IPATool.locate()
        let latest = freshEnv.latestSnapshot()
        let snapshotURL = selectedSnapshot ?? latest
        let modelDir = freshEnv.modelsDir
        let hasModels = freshEnv.hasModels()
        let engine = VFPEngine()

        var accountInfo: IPAToolAccount?
        if let freshIPATool {
            accountInfo = try? await runOffMain { try IPATool.accountInfo(toolPath: freshIPATool.path) }
        }

        var snapshotResult: SnapshotStatusJSON?
        if let snapshotURL {
            do {
                let info = try await runOffMain { try engine.snapshotInfo(path: snapshotURL.path) }
                snapshotResult = SnapshotStatusJSON(path: snapshotURL.path, valid: true, info: info, error: nil)
            } catch {
                snapshotResult = SnapshotStatusJSON(
                    path: snapshotURL.path,
                    valid: false,
                    info: nil,
                    error: Self.describe(error)
                )
            }
        }

        var modelList: [ModelInfo] = []
        if hasModels {
            do {
                modelList = try await runOffMain { try engine.models(modelPath: modelDir.path).models }
            } catch {
                // Keep the doctor error surface; models list stays empty.
            }
        }
        let downloads = Self.scanDownloads(in: freshEnv.downloadsDir)

        var report: DoctorReport?
        var reportError: String?
        do {
            report = try await runOffMain { try engine.doctor(ipa: nil, model: hasModels ? modelDir.path : nil) }
        } catch {
            reportError = Self.describe(error)
        }

        env = freshEnv
        ipatool = freshIPATool
        ipatoolAccount = accountInfo
        latestSnapshotURL = latest
        snapshotStatus = snapshotResult
        models = modelList
        recentDownloads = downloads
        doctorReport = report
        doctorError = reportError
    }

    private func runOffMain<T>(_ work: @escaping () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated, operation: work).value
    }

    private nonisolated static func scanDownloads(in directory: URL) -> [DownloadedIPA] {
        let fm = FileManager.default
        guard let urls = try? fm.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.fileSizeKey, .contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }
        return urls
            .filter { $0.pathExtension.lowercased() == "ipa" && !$0.hasDirectoryPath }
            .compactMap { url -> DownloadedIPA? in
                guard let values = try? url.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey]) else {
                    return nil
                }
                return DownloadedIPA(
                    url: url,
                    bytes: Int64(values.fileSize ?? 0),
                    modified: values.contentModificationDate ?? .distantPast
                )
            }
            .sorted { $0.modified > $1.modified }
    }

    nonisolated static func describe(_ error: Error) -> String {
        (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
    }

    nonisolated static func describeWithHint(_ error: Error) -> String {
        let message = describe(error)
        let lower = message.lowercased()
        var hints: [String] = []
        if lower.contains("permission") || lower.contains("operation not permitted") || lower.contains("unsafe permissions") {
            hints.append("快照/状态权限不足或过宽：快照应为 0600，读取本机 enrollment 通常需要 sudo。")
        }
        if lower.contains("selector") || lower.contains("record") || lower.contains("no matching") || lower.contains("sinf") && lower.contains("missing") {
            hints.append("请确认 Mac App Store 与 ipatool 登录同一 Apple ID，且该账号获取过这个 App；重新 export 后再 unlock。")
        }
        if lower.contains("already exists") || lower.contains("已存在") {
            hints.append("可勾选“覆盖已有输出”，或清理 outputs 目录中的旧产物。")
        }
        if lower.contains("model") && (lower.contains("match") || lower.contains("none") || lower.contains("no model")) {
            hints.append("模型须与 IPA 的 Store Enrollment 匹配；先恢复模型，再解密同一入册下的 IPA。")
        }
        if lower.contains("storefront") || lower.contains("country code") {
            hints.append("Apple storefront 接口偶发失败，工具已自动重试；若仍失败，请稍后再点一次下载。")
        }
        return hints.isEmpty ? message : message + "\n" + hints.joined(separator: "\n")
    }

    func setIPA(_ url: URL) {
        guard url.pathExtension.lowercased() == "ipa" else {
            banner = BannerMessage(kind: .error, title: "请选择 .ipa 文件", detail: "当前文件：\(url.lastPathComponent)")
            return
        }
        selectedIPA = url.standardizedFileURL
        banner = nil
    }

    func setSnapshot(_ url: URL) {
        selectedSnapshot = url.standardizedFileURL
        banner = nil
        refresh()
    }

    func fail(_ message: String) {
        banner = BannerMessage(kind: .error, title: "操作失败", detail: message)
    }

    private func appendProgress(_ line: String) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        progressMessage = trimmed
        progressLines.append(trimmed)
        if progressLines.count > 400 {
            progressLines.removeFirst(progressLines.count - 400)
        }
    }

    private func resetRun(title: String) {
        isBusy = true
        busyTitle = title
        banner = nil
        progressLines = []
        progressMessage = "准备中…"
        lastOutput = nil
        lastReport = nil
        lastDecrypt = nil
        lastSetup = nil
    }

    // MARK: - Export enrollment (administrator)

    func exportEnrollment() {
        guard !isBusy else { return }
        resetRun(title: "导出 Store Enrollment（需要管理员授权）")
        progressMessage = "等待系统管理员授权…"

        let env = self.env
        Task {
            do {
                let exportedURL = try await runOffMain { try Self.runAdminExport(env: env) }
                selectedSnapshot = exportedURL
                banner = BannerMessage(
                    kind: .success,
                    title: "Enrollment 快照已导出",
                    detail: exportedURL.path
                )
                progressMessage = "快照已导出"
                isBusy = false
                await refreshNow()
            } catch {
                let message = Self.describeWithHint(error)
                banner = BannerMessage(kind: .error, title: "导出失败", detail: message)
                progressMessage = "导出失败"
                isBusy = false
            }
        }
    }

    private nonisolated static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private nonisolated static func runAdminExport(env: VFPEnvironment) throws -> URL {
        let fm = FileManager.default
        try env.ensurePrivateDirectory(env.snapshotsDir)

        var name = "enrollment-\(timestampString()).snapshot"
        var output = env.snapshotsDir.appendingPathComponent(name)
        if fm.fileExists(atPath: output.path) {
            name = "enrollment-\(timestampString())-\(UUID().uuidString.prefix(6)).snapshot"
            output = env.snapshotsDir.appendingPathComponent(name)
        }

        guard let cli = Bundle.main.url(forResource: "vfp", withExtension: nil),
              fm.isExecutableFile(atPath: cli.path) else {
            throw vfpError("App 包内缺少 vfp 辅助程序。请用 make app 重新打包 VPhoneFP.app。")
        }

        let command = [
            "SUDO_USER=\(shellQuote(env.invokingUserName))",
            "SUDO_UID=\(env.invokingUID)",
            "SUDO_GID=\(env.invokingGID)",
            "VFP_HOME=\(shellQuote(env.home.path))",
            shellQuote(cli.path),
            "export --output \(shellQuote(output.path)) --json >/dev/null",
            "&& /usr/sbin/chown \(env.invokingUID):\(env.invokingGID) \(shellQuote(output.path))",
        ].joined(separator: " ")

        let script = """
        on run argv
            do shell script (item 1 of argv) with administrator privileges
        end run
        """
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script, command]
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        do {
            try process.run()
        } catch {
            throw vfpError("无法启动管理员授权对话框: \(error.localizedDescription)")
        }
        process.waitUntilExit()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        let errText = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard process.terminationStatus == 0 else {
            let detail = errText.isEmpty ? "退出码 \(process.terminationStatus)" : errText
            throw vfpError("管理员导出失败：\(detail)")
        }
        guard fm.fileExists(atPath: output.path) else {
            throw vfpError("导出命令结束，但未找到快照文件：\(output.path)")
        }
        try? env.setPrivateFilePermissions(output)
        return output
    }

    // MARK: - Unlock + decrypt

    func unlockAndDecrypt() {
        guard !isBusy else { return }
        guard let ipa = selectedIPA else {
            banner = BannerMessage(kind: .error, title: "还没有选择 IPA", detail: "先拖入或选择一个带 SINF 的加密 .ipa。")
            return
        }
        guard let snapshot = activeSnapshotURL else {
            banner = BannerMessage(
                kind: .error,
                title: "还没有 Enrollment 快照",
                detail: "点击“导出本机 Enrollment…”或“选择快照…”。"
            )
            return
        }

        resetRun(title: "恢复模型并离线解密")
        let env = self.env
        let modelDir = env.modelsDir
        let strip = stripAccountData
        let overwrite = overwriteExisting
        let engine = VFPEngine()

        Task {
            do {
                let prepared = try await runOffMain { [weak self] in
                    try env.ensurePrivateDirectory(env.outputsDir)
                    let stem = ipa.deletingPathExtension().lastPathComponent
                    let output = env.outputsDir.appendingPathComponent("\(stem).decrypted.ipa")
                    let report = env.outputsDir.appendingPathComponent("\(stem).decrypted.json")
                    if !overwrite, FileManager.default.fileExists(atPath: output.path) {
                        throw vfpError("输出文件已存在：\(output.path)。勾选“覆盖已有输出”或先清理旧文件。")
                    }
                    let progress: ProgressHandler = { line in
                        Task { @MainActor [weak self] in self?.appendProgress(line) }
                    }
                    let setupSummary = try engine.setup(
                        snapshot: snapshot.path,
                        ipa: ipa.path,
                        modelDirectory: modelDir.path,
                        progress: progress
                    )
                    let decryptSummary = try engine.decrypt(
                        input: ipa.path,
                        output: output.path,
                        report: report.path,
                        model: modelDir.path,
                        force: overwrite,
                        stripAccountData: strip
                    )
                    try? env.setPrivateFilePermissions(output)
                    try? env.setPrivateFilePermissions(report)
                    return (setupSummary, decryptSummary, output, report)
                }

                lastSetup = prepared.0
                lastDecrypt = prepared.1
                lastOutput = prepared.2
                lastReport = prepared.3
                progressMessage = "完成"
                banner = BannerMessage(
                    kind: .success,
                    title: "离线解密完成",
                    detail: "\(prepared.1.encryptedImages) 个镜像 · \(prepared.1.decryptedPages) 页 · 输出 \(prepared.2.lastPathComponent)"
                )
                isBusy = false
                await refreshNow()
            } catch {
                let message = Self.describeWithHint(error)
                banner = BannerMessage(kind: .error, title: "恢复/解密失败", detail: message)
                progressMessage = "失败"
                isBusy = false
            }
        }
    }

    func decryptOnly() {
        guard !isBusy else { return }
        guard let ipa = selectedIPA else {
            banner = BannerMessage(kind: .error, title: "还没有选择 IPA", detail: "先拖入或选择一个加密 .ipa。")
            return
        }
        guard env.hasModels() else {
            banner = BannerMessage(kind: .error, title: "还没有可用模型", detail: "先执行“恢复模型并解密”完成一次 unlock。")
            return
        }

        resetRun(title: "用已有模型离线解密")
        let env = self.env
        let modelDir = env.modelsDir
        let strip = stripAccountData
        let overwrite = overwriteExisting
        let engine = VFPEngine()

        Task {
            do {
                let prepared = try await runOffMain {
                    try env.ensurePrivateDirectory(env.outputsDir)
                    let stem = ipa.deletingPathExtension().lastPathComponent
                    let output = env.outputsDir.appendingPathComponent("\(stem).decrypted.ipa")
                    let report = env.outputsDir.appendingPathComponent("\(stem).decrypted.json")
                    if !overwrite, FileManager.default.fileExists(atPath: output.path) {
                        throw vfpError("输出文件已存在：\(output.path)。勾选“覆盖已有输出”或先清理旧文件。")
                    }
                    let summary = try engine.decrypt(
                        input: ipa.path,
                        output: output.path,
                        report: report.path,
                        model: modelDir.path,
                        force: overwrite,
                        stripAccountData: strip
                    )
                    try? env.setPrivateFilePermissions(output)
                    try? env.setPrivateFilePermissions(report)
                    return (summary, output, report)
                }
                lastDecrypt = prepared.0
                lastOutput = prepared.1
                lastReport = prepared.2
                progressMessage = "完成"
                banner = BannerMessage(
                    kind: .success,
                    title: "离线解密完成",
                    detail: "\(prepared.0.encryptedImages) 个镜像 · \(prepared.0.decryptedPages) 页 · 输出 \(prepared.1.lastPathComponent)"
                )
                isBusy = false
                await refreshNow()
            } catch {
                let message = Self.describeWithHint(error)
                banner = BannerMessage(kind: .error, title: "解密失败", detail: message)
                progressMessage = "失败"
                isBusy = false
            }
        }
    }

    // MARK: - ipatool search / in-app download

    func searchApps() {
        guard !isSearching else { return }
        let term = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else {
            searchMessage = "请输入 App 名称，例如 微信 或 CoatingApp"
            searchResults = []
            return
        }
        guard let tool = ipatool else {
            searchMessage = "未找到 ipatool，请先安装 majd/ipatool 或 ipatool-rs。"
            searchResults = []
            return
        }
        isSearching = true
        searchMessage = "正在搜索 App Store…"
        searchResults = []
        Task {
            do {
                let results = try await runOffMain {
                    try IPATool.search(term: term, limit: 8, platform: "iphone", toolPath: tool.path)
                }
                searchResults = results
                if results.isEmpty {
                    searchMessage = "没有找到结果。可以换个关键词，或直接把 Bundle ID 粘贴到下方下载。"
                } else {
                    searchMessage = nil
                }
            } catch {
                searchResults = []
                searchMessage = Self.describeWithHint(error)
            }
            isSearching = false
        }
    }

    func downloadByBundleID() {
        let bundle = bundleIDInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !bundle.isEmpty else {
            banner = BannerMessage(
                kind: .error,
                title: "请输入 Bundle ID",
                detail: "例如 com.example.coatingapp。也可以在 ipatoolUI 里搜索后复制 Bundle ID。"
            )
            return
        }
        guard bundle.contains("."), !bundle.contains(where: { $0.isWhitespace }) else {
            banner = BannerMessage(
                kind: .error,
                title: "Bundle ID 格式看起来不对",
                detail: "正确格式类似 com.example.app；搜索名称请用上面的搜索框。"
            )
            return
        }
        downloadApp(bundleID: bundle, displayName: nil)
    }

    func downloadApp(_ app: IPAToolSearchResult) {
        downloadApp(bundleID: app.bundleID, displayName: app.name)
    }

    private func downloadApp(bundleID: String, displayName: String?) {
        guard !isBusy else { return }
        guard let tool = ipatool else {
            banner = BannerMessage(kind: .error, title: "未找到 ipatool", detail: "请安装 ipatool 或在环境变量 VFP_IPATOOL 中指定路径。")
            return
        }
        guard ipatoolAccount != nil else {
            banner = BannerMessage(
                kind: .error,
                title: "ipatool 尚未登录",
                detail: "请先用 ipatoolUI 登录，或在终端执行一次 ipatool auth login，然后回来点“刷新”。"
            )
            return
        }

        let label = displayName?.isEmpty == false ? displayName! : bundleID
        resetRun(title: "下载 \(label)（ipatool）")
        progressMessage = "正在通过 ipatool 获取许可证并下载加密 IPA…"

        let env = self.env
        let autoDecrypt = autoDecryptAfterDownload
        Task {
            do {
                let result = try await runOffMain { [weak self] in
                    try env.ensurePrivateDirectory(env.downloadsDir)
                    let stem = Self.sanitizedFileStem(bundleID)
                    let output = env.downloadsDir.appendingPathComponent("\(stem)_\(timestampString()).ipa")
                    let log: (String) -> Void = { line in
                        Task { @MainActor [weak self] in self?.appendProgress(line) }
                    }
                    return try IPATool.downloadCaptured(
                        bundleID: bundleID,
                        output: output,
                        purchase: true,
                        force: false,
                        toolPath: tool.path,
                        retries: 2,
                        log: log
                    )
                }

                let downloadedURL = URL(fileURLWithPath: result.path)
                selectedIPA = downloadedURL
                progressMessage = "下载完成 · \(ByteCountFormatter.string(fromByteCount: Int64(clamping: result.bytes), countStyle: .file))"
                isBusy = false
                await refreshNow()
                if autoDecrypt, env.hasModels() {
                    decryptOnly()
                } else {
                    banner = BannerMessage(
                        kind: .success,
                        title: "加密 IPA 下载完成",
                        detail: env.hasModels()
                            ? "已选中 IPA。点击“仅解密（已有模型）”即可解密。"
                            : "已选中 IPA。当前还没有模型，请点击“恢复模型并解密”。"
                    )
                }
            } catch {
                let message = Self.describeWithHint(error)
                banner = BannerMessage(kind: .error, title: "下载失败", detail: message)
                progressMessage = "下载失败"
                isBusy = false
            }
        }
    }

    private nonisolated static func sanitizedFileStem(_ raw: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-"))
        let scalars = raw.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" }
        let value = String(scalars)
        return value.isEmpty ? "app" : value
    }

    // MARK: - Finder / clipboard helpers

    func revealOutput() {
        guard let lastOutput else { return }
        NSWorkspace.shared.activateFileViewerSelecting([lastOutput])
    }

    func openReport() {
        guard let lastReport else { return }
        NSWorkspace.shared.open(lastReport)
    }

    func copyOutputPath() {
        guard let lastOutput else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lastOutput.path, forType: .string)
        banner = BannerMessage(kind: .info, title: "已复制输出路径", detail: lastOutput.path)
    }
}
