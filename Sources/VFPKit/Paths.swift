import Darwin
import Foundation

public struct PasswdEntry: Sendable {
    public let uid: uid_t
    public let gid: gid_t
    public let home: String
    public let name: String
}

public func passwdEntry(for name: String) -> PasswdEntry? {
    guard let found = name.withCString({ getpwnam($0) }) else { return nil }
    let entry = found.pointee
    guard let dir = entry.pw_dir, let userName = entry.pw_name else { return nil }
    return PasswdEntry(
        uid: entry.pw_uid,
        gid: entry.pw_gid,
        home: String(cString: dir),
        name: String(cString: userName)
    )
}

public func currentPasswdEntry() -> PasswdEntry? {
    guard let found = getpwuid(getuid()) else { return nil }
    let entry = found.pointee
    guard let dir = entry.pw_dir, let userName = entry.pw_name else { return nil }
    return PasswdEntry(
        uid: entry.pw_uid,
        gid: entry.pw_gid,
        home: String(cString: dir),
        name: String(cString: userName)
    )
}

public func expandPath(_ raw: String, home: URL) -> URL {
    if raw == "~" {
        return home.standardizedFileURL
    }
    if raw.hasPrefix("~/") {
        return home.appendingPathComponent(String(raw.dropFirst(2))).standardizedFileURL
    }
    return URL(fileURLWithPath: raw).standardizedFileURL
}

public func timestampString(date: Date = Date()) -> String {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone.current
    formatter.dateFormat = "yyyyMMdd-HHmmss"
    return formatter.string(from: date)
}

public struct VFPEnvironment: Sendable {
    public let home: URL
    public let loginHome: URL
    public let isRoot: Bool
    public let invokingUID: uid_t
    public let invokingGID: gid_t
    public let invokingUserName: String
    public let sudoUser: String?
    public let currentUserName: String

    public static func detect(
        processEnvironment: [String: String] = ProcessInfo.processInfo.environment,
        effectiveUID: uid_t = geteuid(),
        realUID: uid_t = getuid(),
        realGID: gid_t = getgid()
    ) -> VFPEnvironment {
        let isRoot = effectiveUID == 0
        let sudoEnv = processEnvironment["SUDO_USER"].flatMap { $0.isEmpty || $0 == "root" ? nil : $0 }
        let fallbackName = processEnvironment["USER"].flatMap { $0.isEmpty ? nil : $0 } ?? NSUserName()
        let invoker = (isRoot ? sudoEnv.flatMap(passwdEntry(for:)) : nil)
            ?? currentPasswdEntry()
            ?? PasswdEntry(uid: realUID, gid: realGID, home: NSHomeDirectory(), name: fallbackName.isEmpty ? "user" : fallbackName)

        let invokingUID = isRoot && sudoEnv != nil ? invoker.uid : realUID
        let invokingGID = isRoot && sudoEnv != nil ? invoker.gid : realGID
        let baseHome = URL(fileURLWithPath: invoker.home, isDirectory: true)

        let home: URL
        if let override = processEnvironment["VFP_HOME"], !override.isEmpty {
            home = expandPath(override, home: baseHome)
        } else {
            home = baseHome.appendingPathComponent("Library/Application Support/vfp", isDirectory: true)
        }

        return VFPEnvironment(
            home: home,
            loginHome: baseHome,
            isRoot: isRoot,
            invokingUID: invokingUID,
            invokingGID: invokingGID,
            invokingUserName: invoker.name,
            sudoUser: sudoEnv,
            currentUserName: NSUserName()
        )
    }

    public var modelsDir: URL { home.appendingPathComponent("models", isDirectory: true) }
    public var snapshotsDir: URL { home.appendingPathComponent("snapshots", isDirectory: true) }
    public var downloadsDir: URL { home.appendingPathComponent("downloads", isDirectory: true) }
    public var outputsDir: URL { home.appendingPathComponent("outputs", isDirectory: true) }

    /// Resolve a user-supplied path. Tilde is expanded against the real login
    /// home (not root's home when running through sudo).
    public func resolve(_ raw: String) -> URL {
        if raw == "~" || raw.hasPrefix("~/") {
            return expandPath(raw, home: loginHome)
        }
        return URL(fileURLWithPath: raw).standardizedFileURL
    }

    public func latestSnapshot() -> URL? {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: snapshotsDir.path) else { return nil }
        var candidates: [(URL, Date)] = []
        for name in names where name.lowercased().hasSuffix(".snapshot") {
            let url = snapshotsDir.appendingPathComponent(name)
            guard !isSymlink(url), let attrs = try? fm.attributesOfItem(atPath: url.path) else { continue }
            guard (attrs[.type] as? FileAttributeType) == .typeRegular else { continue }
            let date = (attrs[.modificationDate] as? Date) ?? .distantPast
            candidates.append((url, date))
        }
        return candidates.sorted { $0.1 > $1.1 }.first?.0
    }

    public func modelFiles() -> [URL] {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: modelsDir.path) else { return [] }
        return names
            .filter { $0.lowercased().hasSuffix(".bin") }
            .sorted()
            .map { modelsDir.appendingPathComponent($0) }
            .filter { !isSymlink($0) }
    }

    public func hasModels() -> Bool {
        !modelFiles().isEmpty
    }

    public func isSymlink(_ url: URL) -> Bool {
        var st = stat()
        guard lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }

    /// Create a directory with mode 0700 and, when invoked through sudo, give
    /// newly created directories back to the invoking user.
    @discardableResult
    public func ensurePrivateDirectory(_ url: URL) throws -> URL {
        let fm = FileManager.default
        let target = url.standardizedFileURL
        var created: [URL] = []
        var cursor = target
        while !fm.fileExists(atPath: cursor.path) {
            created.append(cursor)
            let parent = cursor.deletingLastPathComponent()
            if parent.path == cursor.path { break }
            cursor = parent
        }
        if fm.fileExists(atPath: target.path) {
            if isSymlink(target) {
                throw vfpError("拒绝使用符号链接目录: \(target.path)")
            }
            var isDirectory: ObjCBool = false
            guard fm.fileExists(atPath: target.path, isDirectory: &isDirectory), isDirectory.boolValue else {
                throw vfpError("路径存在但不是目录: \(target.path)")
            }
        } else {
            try fm.createDirectory(at: target, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        let ownershipTargets = created.isEmpty ? [target] : Array(created.reversed())
        for directory in ownershipTargets {
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
            try chownToInvokerIfNeeded(directory)
        }
        return target
    }

    public func chownToInvokerIfNeeded(_ url: URL) throws {
        guard isRoot, sudoUser != nil, invokingUID != 0 else { return }
        if chown(url.path, invokingUID, invokingGID) != 0 {
            throw vfpError("无法恢复目录属主 \(url.path): \(String(cString: strerror(errno)))")
        }
    }

    public func setPrivateFilePermissions(_ url: URL) throws {
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        try chownToInvokerIfNeeded(url)
    }

    /// Ensure the parent directory of a destination exists without changing
    /// the permissions of a directory the user explicitly chose.
    public func ensureParentDirectory(for file: URL) throws {
        let fm = FileManager.default
        let parent = file.standardizedFileURL.deletingLastPathComponent()
        var isDirectory: ObjCBool = false
        if fm.fileExists(atPath: parent.path, isDirectory: &isDirectory) {
            guard isDirectory.boolValue else {
                throw vfpError("目标的父路径存在但不是目录: \(parent.path)")
            }
            return
        }
        try ensurePrivateDirectory(parent)
    }

    public func fileExists(_ url: URL) -> Bool {
        FileManager.default.fileExists(atPath: url.path)
    }
}
