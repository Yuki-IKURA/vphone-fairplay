import CryptoKit
import Foundation

public struct IPASliceInfo: Codable, Sendable, Hashable {
    public let architecture: String
    public let cpuType: UInt32
    public let cpuSubtype: UInt32
    public let encrypted: Bool
    public let cryptID: UInt32
    public let cryptOffset: UInt64
    public let cryptFileOffset: UInt64
    public let cryptSize: UInt64
    public let cryptPages: Int
    public let sliceOffset: UInt64
    public let sliceSize: UInt64
}

public struct IPAImageInfo: Codable, Sendable, Hashable {
    public let path: String
    public let slices: [IPASliceInfo]
    public let encrypted: Bool
    public let encryptedPages: Int
}

public struct IPASINFInfo: Codable, Sendable, Hashable {
    public let path: String
    public let sha256: String
    public let bytes: Int
    public let selectorID: String?
    public let privateBytes: Int?
    public let rightsBytes: Int?
    public let atoms: [String]
    public let legacyMarkers: Bool
    public let error: String?
}

public struct IPAReport: Codable, Sendable {
    public let path: String
    public let fileName: String
    public let sizeBytes: UInt64
    public let bundleIdentifier: String?
    public let version: String?
    public let build: String?
    public let minimumOSVersion: String?
    public let mainExecutable: String?
    public let machOImages: Int
    public let encryptedImages: Int
    public let encryptedSlices: Int
    public let encryptedPages: Int
    public let selectors: [String]
    public let singleSelector: Bool
    public let sinfs: [IPASINFInfo]
    public let images: [IPAImageInfo]
    public let warnings: [String]
}

public enum IPAInspectError: Error, LocalizedError {
    case invalid(String)
    case notFound(String)
    case unsupported(String)

    public var errorDescription: String? {
        switch self {
        case .invalid(let text), .notFound(let text), .unsupported(let text):
            return text
        }
    }
}

public enum IPAInspector {
    public static func inspect(path: String) throws -> IPAReport {
        let url = URL(fileURLWithPath: path).standardizedFileURL
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw IPAInspectError.notFound("IPA 不存在: \(url.path)")
        }
        guard url.pathExtension.lowercased() == "ipa" else {
            throw IPAInspectError.invalid("输入文件不是 .ipa: \(url.path)")
        }
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        let archive = try ZipArchive(url: url)
        var warnings: [String] = []

        // Top-level Info.plist: Payload/<Name>.app/Info.plist
        let infoEntries = archive.entries.filter { entry in
            guard !entry.isDirectory else { return false }
            let parts = entry.path.split(separator: "/").map(String.init)
            return parts.count == 3 && parts[0] == "Payload" && parts[1].hasSuffix(".app") && parts[2] == "Info.plist"
        }
        var bundleIdentifier: String?
        var version: String?
        var build: String?
        var minimumOS: String?
        var appDirectory: String?
        var executableName: String?

        if let infoEntry = infoEntries.sorted(by: { $0.path < $1.path }).first {
            let parts = infoEntry.path.split(separator: "/").map(String.init)
            appDirectory = "Payload/\(parts[1])"
            do {
                let infoData = try archive.read(infoEntry)
                let plist = try PropertyListSerialization.propertyList(from: infoData, options: [], format: nil)
                if let dictionary = plist as? [String: Any] {
                    bundleIdentifier = dictionary["CFBundleIdentifier"] as? String
                    version = dictionary["CFBundleShortVersionString"] as? String
                    build = dictionary["CFBundleVersion"] as? String
                    minimumOS = dictionary["MinimumOSVersion"] as? String
                    executableName = dictionary["CFBundleExecutable"] as? String
                } else {
                    warnings.append("Info.plist 不是字典结构")
                }
            } catch {
                warnings.append("无法读取 Info.plist: \(error.localizedDescription)")
            }
        } else {
            warnings.append("未找到顶层 Payload/*.app/Info.plist")
        }

        var mainExecutable: String?
        if let appDirectory, let executableName, !executableName.isEmpty {
            mainExecutable = "\(appDirectory)/\(executableName)"
        }

        // SINF licenses
        var sinfInfos: [IPASINFInfo] = []
        let sinfEntries = archive.entries.filter { entry in
            guard !entry.isDirectory else { return false }
            let lower = entry.path.lowercased()
            let hasSCInfo = lower.hasPrefix("sc_info/") || lower.contains("/sc_info/")
            return hasSCInfo && lower.hasSuffix(".sinf")
        }
        for entry in sinfEntries {
            do {
                let data = try archive.read(entry)
                sinfInfos.append(parseSINF(path: entry.path, data: data))
            } catch {
                let digest = sha256Hex(Data())
                sinfInfos.append(
                    IPASINFInfo(
                        path: entry.path,
                        sha256: digest,
                        bytes: 0,
                        selectorID: nil,
                        privateBytes: nil,
                        rightsBytes: nil,
                        atoms: [],
                        legacyMarkers: false,
                        error: "无法读取 SINF: \(error.localizedDescription)"
                    )
                )
            }
        }

        // Mach-O executables and frameworks
        var images: [IPAImageInfo] = []
        var machOImages = 0
        var encryptedImages = 0
        var encryptedSlices = 0
        var encryptedPages = 0
        for entry in archive.entries where isMachOCandidate(entry.path, mainExecutable: mainExecutable) {
            let data: Data
            do {
                data = try archive.read(entry)
            } catch {
                warnings.append("\(entry.path): 无法解压，跳过 (\(error.localizedDescription))")
                continue
            }
            do {
                guard let slices = try MachOParser.parse(data: data) else {
                    continue
                }
                machOImages += 1
                let imageEncryptedSlices = slices.filter(\.encrypted)
                let imagePages = imageEncryptedSlices.reduce(0) { $0 + $1.cryptPages }
                let encrypted = !imageEncryptedSlices.isEmpty
                if encrypted {
                    encryptedImages += 1
                    encryptedSlices += imageEncryptedSlices.count
                    encryptedPages += imagePages
                }
                images.append(IPAImageInfo(path: entry.path, slices: slices, encrypted: encrypted, encryptedPages: imagePages))
            } catch {
                warnings.append("\(entry.path): Mach-O 解析失败 (\(error.localizedDescription))")
            }
        }
        images.sort { $0.path < $1.path }
        sinfInfos.sort { $0.path < $1.path }

        var selectors: [String] = []
        for info in sinfInfos {
            guard let selector = info.selectorID, !selectors.contains(selector) else { continue }
            selectors.append(selector)
        }
        selectors.sort()
        let singleSelector = selectors.count <= 1

        if encryptedImages == 0 {
            warnings.append("未发现仍处于加密状态的 Mach-O 镜像；IPA 可能已解密或没有可执行文件")
        }
        if selectors.isEmpty {
            warnings.append("未发现可解析的 SINF 选择器")
        }
        if selectors.count > 1 {
            warnings.append("IPA 包含多个 SINF 选择器；快照恢复路径要求所有加密镜像共享一个选择器")
        }

        return IPAReport(
            path: url.path,
            fileName: url.lastPathComponent,
            sizeBytes: size,
            bundleIdentifier: bundleIdentifier,
            version: version,
            build: build,
            minimumOSVersion: minimumOS,
            mainExecutable: mainExecutable,
            machOImages: machOImages,
            encryptedImages: encryptedImages,
            encryptedSlices: encryptedSlices,
            encryptedPages: encryptedPages,
            selectors: selectors,
            singleSelector: singleSelector,
            sinfs: sinfInfos,
            images: images,
            warnings: warnings
        )
    }

    private static func isMachOCandidate(_ path: String, mainExecutable: String?) -> Bool {
        if path == mainExecutable { return true }
        guard path.hasPrefix("Payload/") else { return false }
        let parts = path.split(separator: "/").map(String.init)
        guard parts.count >= 3, let last = parts.last, !last.isEmpty else { return false }
        let parent = parts[parts.count - 2]
        if last.hasSuffix(".dylib") || last.hasSuffix(".so") {
            return true
        }
        if parent.hasSuffix(".framework") {
            return !last.contains(".")
        }
        if parent.hasSuffix(".app") || parent.hasSuffix(".appex") || parent.hasSuffix(".bundle") {
            return !last.contains(".")
        }
        // Versioned framework directories (Foo.framework/Versions/A/Foo).
        if parts.contains(where: { $0.hasSuffix(".framework") }), !last.contains(".") {
            return true
        }
        return false
    }

    private static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - SINF metadata

    private struct Atom {
        let type: String
        let start: Int
        let end: Int
    }

    private static func parseSINF(path: String, data: Data) -> IPASINFInfo {
        let digest = sha256Hex(data)
        let bytes = [UInt8](data)
        do {
            let roots = try atoms(bytes, 0, bytes.count)
            guard roots.count == 1, roots[0].type == "sinf", roots[0].start == 8, roots[0].end == bytes.count else {
                throw IPAInspectError.invalid("SINF 必须包含一个完整的 sinf 根 atom")
            }
            let children = try atoms(bytes, roots[0].start, roots[0].end)
            guard let schi = uniqueAtom(children, type: "schi") else {
                throw IPAInspectError.invalid("SINF 缺少唯一的 schi atom")
            }
            let fields = try atoms(bytes, schi.start, schi.end)
            guard let user = uniqueAtom(fields, type: "user"), let key = uniqueAtom(fields, type: "key ") else {
                throw IPAInspectError.invalid("SINF 缺少唯一的 user/key atom")
            }
            guard user.end - user.start == 4, key.end - key.start == 4 else {
                throw IPAInspectError.invalid("SINF user/key atom 长度无效")
            }
            let userValue = readU32BE(bytes, user.start)
            let keyValue = readU32BE(bytes, key.start)
            let selector = String(format: "%08x:%08x", userValue, keyValue)
            let privateAtom = fields.first { $0.type == "priv" }
            let rightsAtom = fields.first { $0.type == "righ" }
            let legacy = fields.contains { $0.type == "crdt" || $0.type == "asdt" }
            return IPASINFInfo(
                path: path,
                sha256: digest,
                bytes: bytes.count,
                selectorID: selector,
                privateBytes: privateAtom.map { $0.end - $0.start },
                rightsBytes: rightsAtom.map { $0.end - $0.start },
                atoms: fields.map(\.type),
                legacyMarkers: legacy,
                error: nil
            )
        } catch {
            return IPASINFInfo(
                path: path,
                sha256: digest,
                bytes: bytes.count,
                selectorID: nil,
                privateBytes: nil,
                rightsBytes: nil,
                atoms: [],
                legacyMarkers: false,
                error: error.localizedDescription
            )
        }
    }

    private static func uniqueAtom(_ fields: [Atom], type: String) -> Atom? {
        let matches = fields.filter { $0.type == type }
        return matches.count == 1 ? matches[0] : nil
    }

    private static func atoms(_ bytes: [UInt8], _ start: Int, _ end: Int) throws -> [Atom] {
        var result: [Atom] = []
        var cursor = start
        while cursor < end {
            guard end - cursor >= 8 else {
                throw IPAInspectError.invalid("SINF atom 头被截断")
            }
            let size = Int(readU32BE(bytes, cursor))
            guard size >= 8, size <= end - cursor else {
                throw IPAInspectError.invalid("SINF atom 长度无效")
            }
            let type = String(bytes: bytes[(cursor + 4)..<(cursor + 8)], encoding: .isoLatin1) ?? "????"
            result.append(Atom(type: type, start: cursor + 8, end: cursor + size))
            cursor += size
        }
        return result
    }

    private static func readU32BE(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24) | (UInt32(bytes[offset + 1]) << 16) |
            (UInt32(bytes[offset + 2]) << 8) | UInt32(bytes[offset + 3])
    }
}

// MARK: - Mach-O parsing

public enum MachOParser {
    /// Returns nil when `data` does not start with a Mach-O magic.
    /// Throws for a recognized but malformed or unsupported Mach-O image.
    public static func parse(data: Data) throws -> [IPASliceInfo]? {
        guard data.count >= 4 else { return nil }
        let reader = ByteReader(data: data)
        let magicLE = try reader.u32le(0)
        let magicBE = try reader.u32be(0)

        if magicLE == 0xfeed_face || magicLE == 0xfeed_facf {
            let slice = try parseThin(data: data, base: 0, size: data.count, sliceOffset: 0)
            return [slice]
        }
        if magicBE == 0xcafe_babe || magicBE == 0xcafe_babf {
            let is64 = magicBE == 0xcafe_babf
            let count = Int(try reader.u32be(4))
            guard count > 0, count <= 128 else {
                throw IPAInspectError.invalid("FAT Mach-O 架构数量无效: \(count)")
            }
            let entrySize = is64 ? 32 : 20
            let tableEnd = 8 + count * entrySize
            guard tableEnd <= data.count else {
                throw IPAInspectError.invalid("FAT Mach-O 架构表被截断")
            }
            var slices: [IPASliceInfo] = []
            var ranges: [(UInt64, UInt64)] = []
            for index in 0..<count {
                let offset = 8 + index * entrySize
                let sliceOffset: UInt64
                let sliceSize: UInt64
                if is64 {
                    sliceOffset = try reader.u64be(offset + 8)
                    sliceSize = try reader.u64be(offset + 16)
                } else {
                    sliceOffset = UInt64(try reader.u32be(offset + 8))
                    sliceSize = UInt64(try reader.u32be(offset + 12))
                }
                guard sliceSize >= 28, sliceOffset <= UInt64(data.count), sliceSize <= UInt64(data.count) - sliceOffset else {
                    throw IPAInspectError.invalid("FAT Mach-O 切片越界")
                }
                let sliceEnd = sliceOffset + sliceSize
                for previous in ranges {
                    let previousEnd = previous.0 + previous.1
                    if sliceOffset < previousEnd && previous.0 < sliceEnd {
                        throw IPAInspectError.invalid("FAT Mach-O 切片范围重叠")
                    }
                }
                ranges.append((sliceOffset, sliceSize))
                do {
                    let slice = try parseThin(
                        data: data,
                        base: Int(sliceOffset),
                        size: Int(sliceSize),
                        sliceOffset: sliceOffset
                    )
                    slices.append(slice)
                } catch {
                    throw IPAInspectError.invalid("FAT 切片 #\(index + 1) 解析失败: \(error.localizedDescription)")
                }
            }
            return slices
        }
        if [UInt32(0xcefa_edfe), 0xcffa_edfe].contains(magicLE) || [UInt32(0xbeba_feca), 0xbfba_feca].contains(magicBE) {
            throw IPAInspectError.unsupported("不支持大端或 CIGAM Mach-O")
        }
        return nil
    }

    private static func parseThin(data: Data, base: Int, size: Int, sliceOffset: UInt64) throws -> IPASliceInfo {
        guard size >= 28, base >= 0, base <= data.count, size <= data.count - base else {
            throw IPAInspectError.invalid("Mach-O 切片头被截断")
        }
        let reader = ByteReader(data: data)
        let magic = try reader.u32le(base)
        let headerSize: Int
        switch magic {
        case 0xfeed_face:
            headerSize = 28
        case 0xfeed_facf:
            headerSize = 32
        default:
            throw IPAInspectError.invalid("切片不是小端 Mach-O")
        }
        guard size >= headerSize else {
            throw IPAInspectError.invalid("Mach-O 头被截断")
        }
        let cpuType = try reader.u32le(base + 4)
        let cpuSubtype = try reader.u32le(base + 8)
        let commandCount = Int(try reader.u32le(base + 16))
        let commandBytes = Int(try reader.u32le(base + 20))
        guard commandCount >= 0, commandBytes >= 0, commandCount <= commandBytes / 8 else {
            throw IPAInspectError.invalid("Mach-O 加载命令数量无效")
        }
        let commandsStart = base + headerSize
        let commandsEnd = commandsStart + commandBytes
        guard commandsEnd >= commandsStart, commandsEnd <= base + size, commandsEnd <= data.count else {
            throw IPAInspectError.invalid("Mach-O 加载命令超出切片范围")
        }
        var cursor = commandsStart
        var cryptOffset: UInt64 = 0
        var cryptSize: UInt64 = 0
        var cryptID: UInt32 = 0
        var sawEncryptionCommand = false
        for _ in 0..<commandCount {
            guard cursor + 8 <= commandsEnd else {
                throw IPAInspectError.invalid("Mach-O 加载命令头被截断")
            }
            let command = try reader.u32le(cursor)
            let commandSize = Int(try reader.u32le(cursor + 4))
            guard commandSize >= 8, commandSize <= commandsEnd - cursor else {
                throw IPAInspectError.invalid("Mach-O 加载命令长度无效")
            }
            if command == 0x21 || command == 0x2c {
                let minimum = command == 0x2c ? 24 : 20
                guard commandSize >= minimum else {
                    throw IPAInspectError.invalid("Mach-O 加密信息命令被截断")
                }
                let candidateOffset = UInt64(try reader.u32le(cursor + 8))
                let candidateSize = UInt64(try reader.u32le(cursor + 12))
                let candidateID = try reader.u32le(cursor + 16)
                if !sawEncryptionCommand || candidateID != 0 {
                    cryptOffset = candidateOffset
                    cryptSize = candidateSize
                    cryptID = candidateID
                    sawEncryptionCommand = true
                }
            }
            cursor += commandSize
        }
        guard cursor == commandsEnd else {
            throw IPAInspectError.invalid("Mach-O 加载命令没有填满声明范围")
        }
        let encrypted = cryptID != 0 && cryptSize > 0
        if encrypted {
            guard cryptOffset <= UInt64(size), cryptSize <= UInt64(size) - cryptOffset else {
                throw IPAInspectError.invalid("Mach-O 加密范围超出切片")
            }
        }
        let pages = encrypted ? Int((cryptSize + 4095) / 4096) : 0
        return IPASliceInfo(
            architecture: architecture(cpuType: cpuType, cpuSubtype: cpuSubtype),
            cpuType: cpuType,
            cpuSubtype: cpuSubtype,
            encrypted: encrypted,
            cryptID: cryptID,
            cryptOffset: cryptOffset,
            cryptFileOffset: sliceOffset + cryptOffset,
            cryptSize: cryptSize,
            cryptPages: pages,
            sliceOffset: sliceOffset,
            sliceSize: UInt64(size)
        )
    }

    private static func architecture(cpuType: UInt32, cpuSubtype: UInt32) -> String {
        switch cpuType {
        case 0x0100_000c:
            return (cpuSubtype & 0xff) == 2 ? "arm64e" : "arm64"
        case 0x0200_000c:
            return "arm64_32"
        case 0x0000_000c:
            switch cpuSubtype & 0xff {
            case 6: return "armv6"
            case 9: return "armv7"
            case 10: return "armv7f"
            case 11: return "armv7s"
            case 12: return "armv7k"
            case 13: return "armv8"
            default: return "arm"
            }
        default:
            return String(format: "cpu-0x%x", cpuType)
        }
    }
}
