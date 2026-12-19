import Darwin
import Foundation

public struct FetchResult: Codable, Sendable {
    public let path: String
    public let bytes: UInt64
    public let bundleID: String?
    public let appID: String?
}

public struct IPAToolLocation: Sendable {
    public let path: String
    public let version: String?
}

public struct IPAToolAccount: Sendable, Equatable {
    public let email: String
    public let name: String?
}

public struct IPAToolSearchResult: Codable, Sendable, Hashable, Identifiable {
    public let appStoreID: Int64?
    public let bundleID: String
    public let name: String
    public let version: String?
    public let price: Double?

    public var id: String { bundleID }

    enum CodingKeys: String, CodingKey {
        case appStoreID = "id"
        case bundleID
        case name
        case version
        case price
    }
}

public enum IPATool {
    private struct CapturedProcess {
        let exitCode: Int32
        let reason: Process.TerminationReason
        let stdout: String
        let stderr: String
        let timedOut: Bool
    }

    private struct SearchEnvelope: Decodable {
        let apps: [IPAToolSearchResult]?
        let error: String?
        let success: Bool?
    }

    private struct AccountEnvelope: Decodable {
        let email: String?
        let name: String?
        let error: String?
        let success: Bool?
    }

    private struct ErrorEnvelope: Decodable {
        let error: String?
    }

    /// Locate ipatool (majd/ipatool or ipatool-rs) without running it.
    public static func find(
        explicit: String? = nil,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String? {
        let fm = FileManager.default
        func executable(_ raw: String) -> String? {
            let expanded: String
            if raw == "~" || raw.hasPrefix("~/") {
                expanded = (raw as NSString).expandingTildeInPath
            } else {
                expanded = raw
            }
            let path = URL(fileURLWithPath: expanded).standardizedFileURL.path
            return fm.isExecutableFile(atPath: path) ? path : nil
        }

        if let explicit, !explicit.isEmpty {
            return executable(explicit)
        }
        if let configured = environment["VFP_IPATOOL"], !configured.isEmpty {
            return executable(configured)
        }
        // Prefer a bundled or side-by-side patched ipatool next to the current
        // executable before falling back to PATH. This keeps the app's
        // in-app search/download independent of an older Homebrew ipatool.
        if let executableURL = Bundle.main.executableURL?.resolvingSymlinksInPath() {
            let sibling = executableURL.deletingLastPathComponent().appendingPathComponent("ipatool").path
            if fm.isExecutableFile(atPath: sibling) {
                return sibling
            }
        }
        let searchPaths = (environment["PATH"] ?? "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
            .split(separator: ":")
            .map(String.init)
        let directories = searchPaths + ["/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"]
        var seen = Set<String>()
        for directory in directories where seen.insert(directory).inserted {
            for name in ["ipatool", "ipatool-rs"] {
                let candidate = URL(fileURLWithPath: directory).appendingPathComponent(name).path
                if fm.isExecutableFile(atPath: candidate) {
                    return candidate
                }
            }
        }
        return nil
    }

    public static func require(explicit: String? = nil) throws -> String {
        if let explicit, !explicit.isEmpty, let found = find(explicit: explicit) {
            return found
        }
        if let explicit, !explicit.isEmpty {
            throw vfpError("指定的 ipatool 不存在或不可执行: \(explicit)")
        }
        guard let found = find() else {
            throw vfpError("未找到 ipatool。请安装 majd/ipatool 或 ipatool-rs，或设置 VFP_IPATOOL=/path/to/ipatool。")
        }
        return found
    }

    public static func locate(explicit: String? = nil) -> IPAToolLocation? {
        guard let path = find(explicit: explicit) else { return nil }
        return IPAToolLocation(path: path, version: version(at: path))
    }

    public static func version(at path: String) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = ["--version"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        process.standardInput = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            return nil
        }
        let deadline = Date().addingTimeInterval(3)
        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.02)
        }
        if process.isRunning {
            process.terminate()
            Thread.sleep(forTimeInterval: 0.05)
            if process.isRunning {
                kill(process.processIdentifier, SIGKILL)
            }
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        let output = String(data: data, encoding: .utf8)?
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .first { !$0.isEmpty }
        return output
    }

    public static func download(
        bundleID: String?,
        appID: String?,
        output: URL,
        purchase: Bool,
        force: Bool,
        toolPath: String,
        sendToolOutputToStderr: Bool,
        log: @escaping (String) -> Void
    ) throws -> FetchResult {
        let bundle = bundleID?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let numericID = appID?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !bundle.isEmpty || !numericID.isEmpty else {
            throw VFPError.usage("需要 --bundle-id 或 --app-id")
        }
        if !bundle.isEmpty, bundle.contains(where: { $0.isWhitespace }) {
            throw VFPError.usage("bundle id 不能包含空白字符")
        }
        if !numericID.isEmpty, !numericID.allSatisfy(\.isNumber) {
            throw VFPError.usage("--app-id 必须是数字 App Store ID")
        }

        let fm = FileManager.default
        let standardized = output.standardizedFileURL
        if fm.fileExists(atPath: standardized.path) {
            if force {
                try? fm.removeItem(at: standardized)
            } else {
                throw vfpError("输出文件已存在: \(standardized.path)。换一个路径或加 --force。")
            }
        }
        try fm.createDirectory(
            at: standardized.deletingLastPathComponent(),
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: standardized.deletingLastPathComponent().path)

        var arguments = ["download"]
        if !bundle.isEmpty {
            arguments += ["-b", bundle]
        } else {
            arguments += ["-i", numericID]
        }
        arguments += ["-o", standardized.path]
        if purchase {
            arguments.append("--purchase")
        }
        log("调用 ipatool: \(toolPath) \(arguments.joined(separator: " "))")

        let process = Process()
        process.executableURL = URL(fileURLWithPath: toolPath)
        process.arguments = arguments
        process.standardInput = FileHandle.standardInput
        if sendToolOutputToStderr {
            process.standardOutput = FileHandle.standardError
        } else {
            process.standardOutput = FileHandle.standardOutput
        }
        process.standardError = FileHandle.standardError
        do {
            try process.run()
        } catch {
            throw vfpError("无法启动 ipatool: \(error.localizedDescription)")
        }
        process.waitUntilExit()
        guard process.terminationReason == .exit, process.terminationStatus == 0 else {
            let code = process.terminationStatus
            throw vfpError(
                "ipatool 下载失败（退出码 \(code)）。若提示未授权或许可证缺失，请确认 ipatool 已登录同一 Apple ID，并尝试加 --purchase；免费应用也需先获取许可证。"
            )
        }
        guard fm.fileExists(atPath: standardized.path) else {
            throw vfpError("ipatool 返回成功，但没有生成文件: \(standardized.path)")
        }
        let attrs = try fm.attributesOfItem(atPath: standardized.path)
        let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard size > 0 else {
            throw vfpError("下载的 IPA 为空: \(standardized.path)")
        }
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: standardized.path)
        return FetchResult(
            path: standardized.path,
            bytes: size,
            bundleID: bundle.isEmpty ? nil : bundle,
            appID: numericID.isEmpty ? nil : numericID
        )
    }

    // MARK: - Captured helpers for the SwiftUI app

    private static func runCaptured(
        executable: String,
        arguments: [String],
        timeout: TimeInterval
    ) throws -> CapturedProcess {
        let fm = FileManager.default
        let directory = fm.temporaryDirectory.appendingPathComponent("vfp-ipatool-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: directory) }
        let outURL = directory.appendingPathComponent("stdout.txt")
        let errURL = directory.appendingPathComponent("stderr.txt")
        guard fm.createFile(atPath: outURL.path, contents: nil, attributes: [.posixPermissions: 0o600]),
              fm.createFile(atPath: errURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw vfpError("无法创建 ipatool 输出临时文件")
        }
        let outHandle = try FileHandle(forWritingTo: outURL)
        let errHandle = try FileHandle(forWritingTo: errURL)

        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = outHandle
        process.standardError = errHandle
        do {
            try process.run()
        } catch {
            try? outHandle.close()
            try? errHandle.close()
            throw vfpError("无法启动 ipatool: \(error.localizedDescription)")
        }

        let deadline = Date().addingTimeInterval(timeout)
        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        var timedOut = false
        if process.isRunning {
            timedOut = true
            process.terminate()
            let terminateDeadline = Date().addingTimeInterval(1)
            while process.isRunning && Date() < terminateDeadline {
                Thread.sleep(forTimeInterval: 0.02)
            }
            if process.isRunning {
                kill(process.processIdentifier, SIGKILL)
            }
        }
        process.waitUntilExit()
        try? outHandle.close()
        try? errHandle.close()
        let stdout = String(data: (try? Data(contentsOf: outURL)) ?? Data(), encoding: .utf8) ?? ""
        let stderr = String(data: (try? Data(contentsOf: errURL)) ?? Data(), encoding: .utf8) ?? ""
        return CapturedProcess(
            exitCode: process.terminationStatus,
            reason: process.terminationReason,
            stdout: stdout,
            stderr: stderr,
            timedOut: timedOut
        )
    }

    private static func decodeJSON<T: Decodable>(_ type: T.Type, from text: String) -> T? {
        let decoder = JSONDecoder()
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if let data = trimmed.data(using: .utf8), let value = try? decoder.decode(type, from: data) {
            return value
        }
        for line in trimmed.split(whereSeparator: \.isNewline).reversed() {
            let candidate = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard candidate.hasPrefix("{"), let data = candidate.data(using: .utf8) else { continue }
            if let value = try? decoder.decode(type, from: data) {
                return value
            }
        }
        return nil
    }

    private static func redact(_ text: String) -> String {
        var value = text.replacingOccurrences(of: "\u{001B}", with: "")
        value = value.replacingOccurrences(
            of: #"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"#,
            with: "<email>",
            options: .regularExpression
        )
        return value.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func errorMessage(from captured: CapturedProcess) -> String {
        let combined = captured.stdout + "\n" + captured.stderr
        var messages: [String] = []
        for line in combined.split(whereSeparator: \.isNewline) {
            if let envelope = decodeJSON(ErrorEnvelope.self, from: String(line)),
               let error = envelope.error, !error.isEmpty {
                messages.append(error)
            }
        }
        if let last = messages.last {
            return redact(last)
        }
        let lines = redact(combined).split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return lines.last.map { String($0.prefix(500)) } ?? "退出码 \(captured.exitCode)"
    }

    private static func isTransient(_ message: String) -> Bool {
        let lower = message.lowercased()
        return lower.contains("available storefronts")
            || lower.contains("country code is invalid")
            || lower.contains("context deadline exceeded")
            || lower.contains("client.timeout")
            || lower.contains("timed out")
            || lower.contains("request failed")
    }

    /// Search the App Store with the logged-in ipatool account. Transient
    /// Apple storefront failures are retried automatically.
    public static func search(
        term: String,
        limit: Int = 8,
        platform: String = "iphone",
        toolPath: String,
        retries: Int = 2
    ) throws -> [IPAToolSearchResult] {
        let query = term.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else {
            throw VFPError.usage("请输入要搜索的 App 名称")
        }
        let arguments = ["search", query, "--platform", platform, "-l", String(max(1, limit)), "--format", "json"]
        var lastError = "搜索失败"
        for attempt in 0...max(0, retries) {
            let captured = try runCaptured(executable: toolPath, arguments: arguments, timeout: 45)
            if !captured.timedOut, captured.exitCode == 0, captured.reason == .exit {
                if let envelope = decodeJSON(SearchEnvelope.self, from: captured.stdout) {
                    if envelope.success == false {
                        let message = redact(envelope.error ?? "ipatool 搜索失败")
                        if isTransient(message), attempt < retries {
                            lastError = message
                            logRetrySearch(attempt: attempt, retries: retries)
                            Thread.sleep(forTimeInterval: 1.8)
                            continue
                        }
                        throw vfpError(message)
                    }
                    return envelope.apps ?? []
                }
            }
            lastError = captured.timedOut ? "ipatool 搜索超时" : errorMessage(from: captured)
            if isTransient(lastError), attempt < retries {
                logRetrySearch(attempt: attempt, retries: retries)
                Thread.sleep(forTimeInterval: 1.8)
                continue
            }
            break
        }
        throw vfpError("ipatool 搜索失败：\(lastError)")
    }

    private static func logRetrySearch(attempt: Int, retries: Int) {
        _ = attempt
        _ = retries
    }

    public static func accountInfo(toolPath: String) throws -> IPAToolAccount {
        let captured = try runCaptured(
            executable: toolPath,
            arguments: ["auth", "info", "--format", "json"],
            timeout: 30
        )
        guard !captured.timedOut, captured.exitCode == 0, captured.reason == .exit,
              let envelope = decodeJSON(AccountEnvelope.self, from: captured.stdout),
              envelope.success != false,
              let email = envelope.email, !email.isEmpty else {
            throw vfpError("ipatool 尚未登录：\(errorMessage(from: captured))")
        }
        return IPAToolAccount(email: email, name: envelope.name)
    }

    /// Non-interactive download for GUI use. Output is captured so transient
    /// storefront failures can be retried and reported cleanly.
    public static func downloadCaptured(
        bundleID: String?,
        appID: String? = nil,
        output: URL,
        purchase: Bool = true,
        force: Bool = false,
        toolPath: String,
        retries: Int = 2,
        log: (String) -> Void = { _ in }
    ) throws -> FetchResult {
        let bundle = bundleID?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let numericID = appID?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !bundle.isEmpty || !numericID.isEmpty else {
            throw VFPError.usage("需要 Bundle ID 或 App Store 数字 ID")
        }
        if !bundle.isEmpty, bundle.contains(where: { $0.isWhitespace }) {
            throw VFPError.usage("Bundle ID 不能包含空白字符")
        }
        if !numericID.isEmpty, !numericID.allSatisfy(\.isNumber) {
            throw VFPError.usage("App Store ID 必须是数字")
        }

        let fm = FileManager.default
        let standardized = output.standardizedFileURL
        if fm.fileExists(atPath: standardized.path) {
            if force {
                try? fm.removeItem(at: standardized)
            } else {
                throw vfpError("输出文件已存在: \(standardized.path)")
            }
        }
        try fm.createDirectory(
            at: standardized.deletingLastPathComponent(),
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: standardized.deletingLastPathComponent().path)

        var arguments = ["download"]
        if !bundle.isEmpty {
            arguments += ["-b", bundle]
        } else {
            arguments += ["-i", numericID]
        }
        arguments += ["-o", standardized.path, "--format", "json"]
        if purchase {
            arguments.append("--purchase")
        }
        let toolName = bundle.isEmpty ? "App Store ID \(numericID)" : bundle
        log("开始下载 \(toolName)…")

        var lastError = "下载失败"
        for attempt in 0...max(0, retries) {
            if attempt > 0, fm.fileExists(atPath: standardized.path) {
                try? fm.removeItem(at: standardized)
            }
            let captured = try runCaptured(executable: toolPath, arguments: arguments, timeout: 900)
            let succeeded = !captured.timedOut && captured.reason == .exit && captured.exitCode == 0
            if succeeded, fm.fileExists(atPath: standardized.path) {
                let attrs = try fm.attributesOfItem(atPath: standardized.path)
                let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
                if size > 0 {
                    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: standardized.path)
                    log("下载完成（\(size) 字节）")
                    return FetchResult(
                        path: standardized.path,
                        bytes: size,
                        bundleID: bundle.isEmpty ? nil : bundle,
                        appID: numericID.isEmpty ? nil : numericID
                    )
                }
            }
            lastError = captured.timedOut ? "ipatool 下载超时（超过 900 秒）" : errorMessage(from: captured)
            if isTransient(lastError), attempt < retries {
                log("Apple storefront 接口偶发失败，2 秒后重试（\(attempt + 1)/\(retries)）…")
                Thread.sleep(forTimeInterval: 2.0)
                continue
            }
            break
        }

        let lower = lastError.lowercased()
        var hint = ""
        if isTransient(lastError) {
            hint = "\nApple storefront 接口偶发失败，请稍后再点一次“下载”。"
        } else if lower.contains("license") || lower.contains("purchase") {
            hint = "\n请确认该 Apple ID 拥有此 App；下载已自动请求获取许可证。"
        } else if lower.contains("password token") || lower.contains("auth") || lower.contains("account") || lower.contains("keyring") {
            hint = "\nipatool 登录可能已过期或未登录，请先重新执行 ipatool auth login。"
        }
        throw vfpError("ipatool 下载失败：\(lastError)\(hint)")
    }
}
