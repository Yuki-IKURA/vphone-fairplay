import Foundation
import zlib

public struct ZipEntry: Sendable, Hashable {
    public let path: String
    public let method: UInt16
    public let flags: UInt16
    public let crc32: UInt32
    public let compressedSize: UInt64
    public let uncompressedSize: UInt64
    public let localHeaderOffset: UInt64

    public var isDirectory: Bool { path.hasSuffix("/") }
    public var isEncryptedContainerEntry: Bool { flags & 0x0001 != 0 }
}

public enum ZipArchiveError: Error, LocalizedError {
    case invalid(String)
    case unsupported(String)
    case corrupt(String)

    public var errorDescription: String? {
        switch self {
        case .invalid(let message), .unsupported(let message), .corrupt(let message):
            return message
        }
    }
}

/// Small read-only ZIP reader for IPA inspection. It handles stored and raw
/// DEFLATE members, ZIP64 central-directory records, and CRC verification.
public final class ZipArchive {
    public let entries: [ZipEntry]
    private let data: Data
    private let entriesByPath: [String: Int]

    private static let eocdSignature: UInt32 = 0x0605_4b50
    private static let zip64LocatorSignature: UInt32 = 0x0706_4b50
    private static let zip64EOCDSignature: UInt32 = 0x0606_4b50
    private static let centralSignature: UInt32 = 0x0201_4b50
    private static let localSignature: UInt32 = 0x0403_4b50

    public init(url: URL) throws {
        let mapped: Data
        do {
            mapped = try Data(contentsOf: url, options: [.mappedIfSafe])
        } catch {
            throw ZipArchiveError.invalid("无法读取 IPA: \(error.localizedDescription)")
        }
        self.data = mapped
        if mapped.count < 22 {
            throw ZipArchiveError.invalid("不是有效的 ZIP/IPA：文件过短")
        }
        let records = try Self.readDirectory(mapped)
        self.entries = records.sorted { $0.path < $1.path }
        var index: [String: Int] = [:]
        for (offset, entry) in entries.enumerated() {
            if index[entry.path] == nil {
                index[entry.path] = offset
            }
        }
        self.entriesByPath = index
    }

    public func entry(path: String) -> ZipEntry? {
        guard let index = entriesByPath[path] else { return nil }
        return entries[index]
    }

    public func read(path: String) throws -> Data {
        guard let entry = entry(path: path) else {
            throw ZipArchiveError.invalid("IPA 中不存在成员: \(path)")
        }
        return try read(entry)
    }

    public func read(_ entry: ZipEntry) throws -> Data {
        guard !entry.isDirectory else { return Data() }
        guard !entry.isEncryptedContainerEntry else {
            throw ZipArchiveError.unsupported("不支持加密的 ZIP 容器成员: \(entry.path)")
        }
        guard entry.localHeaderOffset <= UInt64(data.count - 30) else {
            throw ZipArchiveError.corrupt("本地文件头越界: \(entry.path)")
        }
        let local = Int(entry.localHeaderOffset)
        guard try u32le(local) == Self.localSignature else {
            throw ZipArchiveError.corrupt("本地文件头签名错误: \(entry.path)")
        }
        let nameLength = Int(try u16le(local + 26))
        let extraLength = Int(try u16le(local + 28))
        let start = local + 30 + nameLength + extraLength
        guard entry.compressedSize <= UInt64(UInt32.max), entry.uncompressedSize <= UInt64(UInt32.max) else {
            throw ZipArchiveError.unsupported("成员超过 4 GiB，检查器不支持: \(entry.path)")
        }
        let compressed = Int(entry.compressedSize)
        let uncompressed = Int(entry.uncompressedSize)
        guard start >= 0, compressed >= 0, start <= data.count, compressed <= data.count - start else {
            throw ZipArchiveError.corrupt("压缩数据越界: \(entry.path)")
        }

        let output: Data
        switch entry.method {
        case 0:
            guard compressed == uncompressed else {
                throw ZipArchiveError.corrupt("STORED 成员长度不一致: \(entry.path)")
            }
            output = data.subdata(in: start..<(start + compressed))
        case 8:
            output = try inflateRaw(start: start, compressedSize: compressed, uncompressedSize: uncompressed, path: entry.path)
        default:
            throw ZipArchiveError.unsupported("不支持的 ZIP 压缩方法 \(entry.method): \(entry.path)")
        }
        guard output.count == uncompressed else {
            throw ZipArchiveError.corrupt("解压长度不符: \(entry.path)")
        }
        let checksum = Self.crc32Of(output)
        guard checksum == entry.crc32 else {
            throw ZipArchiveError.corrupt("CRC32 校验失败: \(entry.path)")
        }
        return output
    }

    private func inflateRaw(start: Int, compressedSize: Int, uncompressedSize: Int, path: String) throws -> Data {
        if uncompressedSize == 0 {
            return Data()
        }
        var output = Data(count: uncompressedSize)
        var stream = z_stream()
        let initStatus = inflateInit2_(&stream, -MAX_WBITS, zlibVersion(), Int32(MemoryLayout<z_stream>.size))
        guard initStatus == Z_OK else {
            throw ZipArchiveError.corrupt("无法初始化解压器 (\(initStatus)): \(path)")
        }
        defer { inflateEnd(&stream) }

        let status: Int32 = try data.withUnsafeBytes { rawInput in
            try output.withUnsafeMutableBytes { rawOutput in
                guard let inputBase = rawInput.baseAddress, let outputBase = rawOutput.baseAddress else {
                    throw ZipArchiveError.corrupt("输入或输出缓冲区为空: \(path)")
                }
                stream.next_in = UnsafeMutablePointer<Bytef>(mutating: inputBase.advanced(by: start).assumingMemoryBound(to: Bytef.self))
                stream.avail_in = uInt(compressedSize)
                stream.next_out = outputBase.assumingMemoryBound(to: Bytef.self)
                stream.avail_out = uInt(uncompressedSize)
                return inflate(&stream, Z_FINISH)
            }
        }
        guard status == Z_STREAM_END,
              UInt64(stream.total_out) == UInt64(uncompressedSize),
              UInt64(stream.total_in) == UInt64(compressedSize) else {
            throw ZipArchiveError.corrupt("DEFLATE 数据无效 (\(status)): \(path)")
        }
        return output
    }

    private static func crc32Of(_ data: Data) -> UInt32 {
        guard !data.isEmpty else { return 0 }
        return data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: Bytef.self) else { return 0 }
            var checksum = uLong(0)
            let chunkSize = 1 << 30
            var offset = 0
            while offset < data.count {
                let count = min(chunkSize, data.count - offset)
                checksum = zlib.crc32(uLong(checksum), base.advanced(by: offset), uInt(count))
                offset += count
            }
            return UInt32(truncatingIfNeeded: checksum)
        }
    }

    // MARK: - Central directory parsing

    private static func readDirectory(_ data: Data) throws -> [ZipEntry] {
        let count = data.count
        let reader = ByteReader(data: data)
        let searchLimit = min(count, 65_557)
        var eocdOffset: Int?
        if searchLimit >= 22 {
            var cursor = count - 22
            let lowerBound = count - searchLimit
            while cursor >= lowerBound {
                if try reader.u32le(cursor) == eocdSignature {
                    let commentLength = Int(try reader.u16le(cursor + 20))
                    if cursor + 22 + commentLength <= count {
                        eocdOffset = cursor
                        break
                    }
                }
                cursor -= 1
            }
        }
        guard let eocd = eocdOffset else {
            throw ZipArchiveError.invalid("不是有效的 ZIP/IPA：找不到中央目录结尾")
        }

        let diskNumber = try reader.u16le(eocd + 4)
        let directoryDisk = try reader.u16le(eocd + 6)
        var totalEntries = UInt64(try reader.u16le(eocd + 10))
        var directorySize = UInt64(try reader.u32le(eocd + 12))
        var directoryOffset = UInt64(try reader.u32le(eocd + 16))
        let needsZip64 = diskNumber == 0xffff || directoryDisk == 0xffff || totalEntries == 0xffff ||
            directorySize == 0xffff_ffff || directoryOffset == 0xffff_ffff

        if needsZip64 {
            guard eocd >= 20, try reader.u32le(eocd - 20) == zip64LocatorSignature else {
                throw ZipArchiveError.corrupt("ZIP64 定位记录缺失")
            }
            let zip64Offset = try reader.u64le(eocd - 12)
            guard zip64Offset <= UInt64(Int.max), try reader.u32le(Int(zip64Offset)) == zip64EOCDSignature else {
                throw ZipArchiveError.corrupt("ZIP64 目录头无效")
            }
            let base = Int(zip64Offset)
            totalEntries = try reader.u64le(base + 32)
            directorySize = try reader.u64le(base + 40)
            directoryOffset = try reader.u64le(base + 48)
        }

        guard totalEntries <= 2_000_000 else {
            throw ZipArchiveError.invalid("ZIP 成员数量异常: \(totalEntries)")
        }
        guard directoryOffset <= UInt64(Int.max), directorySize <= UInt64(Int.max) else {
            throw ZipArchiveError.corrupt("ZIP 中央目录越界")
        }
        let cdStart = Int(directoryOffset)
        let cdSize = Int(directorySize)
        guard cdStart >= 0, cdStart <= count, cdSize <= count - cdStart else {
            throw ZipArchiveError.corrupt("ZIP 中央目录范围无效")
        }
        let cdEnd = cdStart + cdSize
        var cursor = cdStart
        var entries: [ZipEntry] = []
        entries.reserveCapacity(Int(totalEntries))

        for _ in 0..<Int(totalEntries) {
            guard cursor + 46 <= cdEnd else {
                throw ZipArchiveError.corrupt("ZIP 中央目录条目被截断")
            }
            guard try reader.u32le(cursor) == centralSignature else {
                throw ZipArchiveError.corrupt("ZIP 中央目录签名错误")
            }
            let flags = try reader.u16le(cursor + 8)
            let method = try reader.u16le(cursor + 10)
            let crc = try reader.u32le(cursor + 16)
            var compressed = UInt64(try reader.u32le(cursor + 20))
            var uncompressed = UInt64(try reader.u32le(cursor + 24))
            let nameLength = Int(try reader.u16le(cursor + 28))
            let extraLength = Int(try reader.u16le(cursor + 30))
            let commentLength = Int(try reader.u16le(cursor + 32))
            var localOffset = UInt64(try reader.u32le(cursor + 42))
            let nameStart = cursor + 46
            let extraStart = nameStart + nameLength
            let commentStart = extraStart + extraLength
            let next = commentStart + commentLength
            guard next <= cdEnd, nameStart + nameLength <= count else {
                throw ZipArchiveError.corrupt("ZIP 成员名称或扩展字段越界")
            }
            let nameData = data.subdata(in: nameStart..<(nameStart + nameLength))
            let name: String
            if flags & 0x0800 != 0 {
                name = String(decoding: nameData, as: UTF8.self)
            } else {
                name = String(data: nameData, encoding: .isoLatin1) ?? String(decoding: nameData, as: UTF8.self)
            }

            if uncompressed == 0xffff_ffff || compressed == 0xffff_ffff || localOffset == 0xffff_ffff {
                var p = extraStart
                let extraEnd = extraStart + extraLength
                var foundZip64 = false
                while p + 4 <= extraEnd {
                    let headerID = try reader.u16le(p)
                    let dataSize = Int(try reader.u16le(p + 2))
                    p += 4
                    guard p + dataSize <= extraEnd else { break }
                    if headerID == 0x0001 {
                        foundZip64 = true
                        var q = p
                        let limit = p + dataSize
                        if uncompressed == 0xffff_ffff, q + 8 <= limit {
                            uncompressed = try reader.u64le(q)
                            q += 8
                        }
                        if compressed == 0xffff_ffff, q + 8 <= limit {
                            compressed = try reader.u64le(q)
                            q += 8
                        }
                        if localOffset == 0xffff_ffff, q + 8 <= limit {
                            localOffset = try reader.u64le(q)
                            q += 8
                        }
                        break
                    }
                    p += dataSize
                }
                guard foundZip64 else {
                    throw ZipArchiveError.corrupt("ZIP64 成员缺少扩展大小字段: \(name)")
                }
            }

            entries.append(
                ZipEntry(
                    path: name,
                    method: method,
                    flags: flags,
                    crc32: crc,
                    compressedSize: compressed,
                    uncompressedSize: uncompressed,
                    localHeaderOffset: localOffset
                )
            )
            cursor = next
        }
        return entries
    }

    private func u16le(_ offset: Int) throws -> UInt16 {
        try bounds(offset, 2)
        return data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: UInt16.self) }.littleEndian
    }

    private func u32le(_ offset: Int) throws -> UInt32 {
        try bounds(offset, 4)
        return data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: UInt32.self) }.littleEndian
    }

    private func bounds(_ offset: Int, _ length: Int) throws {
        guard offset >= 0, length >= 0, offset <= data.count, length <= data.count - offset else {
            throw ZipArchiveError.corrupt("ZIP 读取越界")
        }
    }
}

struct ByteReader {
    let data: Data

    func u16le(_ offset: Int) throws -> UInt16 {
        try bounds(offset, 2)
        return data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: UInt16.self) }.littleEndian
    }

    func u32le(_ offset: Int) throws -> UInt32 {
        try bounds(offset, 4)
        return data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: UInt32.self) }.littleEndian
    }

    func u32be(_ offset: Int) throws -> UInt32 {
        try bounds(offset, 4)
        return data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: UInt32.self) }.bigEndian
    }

    func u64le(_ offset: Int) throws -> UInt64 {
        try bounds(offset, 8)
        return data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: UInt64.self) }.littleEndian
    }

    func u64be(_ offset: Int) throws -> UInt64 {
        try bounds(offset, 8)
        return data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: UInt64.self) }.bigEndian
    }

    func bounds(_ offset: Int, _ length: Int) throws {
        guard offset >= 0, length >= 0, offset <= data.count, length <= data.count - offset else {
            throw ZipArchiveError.corrupt("二进制读取越界")
        }
    }
}
