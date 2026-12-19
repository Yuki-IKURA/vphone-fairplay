import Foundation
import XCTest
@testable import VFPKit

final class InspectionTests: XCTestCase {
    private var fixturesDir: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("fixtures", isDirectory: true)
    }

    func testSingleSelectorFixture() throws {
        let report = try IPAInspector.inspect(path: fixturesDir.appendingPathComponent("Synthetic.ipa").path)
        XCTAssertEqual(report.bundleIdentifier, "com.example.vfp.demo")
        XCTAssertEqual(report.version, "1.2.3")
        XCTAssertEqual(report.build, "42")
        XCTAssertEqual(report.minimumOSVersion, "15.0")
        XCTAssertEqual(report.mainExecutable, "Payload/Demo.app/Demo")
        XCTAssertEqual(report.machOImages, 2)
        XCTAssertEqual(report.encryptedImages, 1)
        XCTAssertEqual(report.encryptedSlices, 2)
        XCTAssertEqual(report.encryptedPages, 6)
        XCTAssertEqual(report.selectors, ["12345678:00000002"])
        XCTAssertTrue(report.singleSelector)
        XCTAssertEqual(report.sinfs.count, 2)
        XCTAssertTrue(report.sinfs.allSatisfy { $0.error == nil && $0.selectorID == "12345678:00000002" })

        let demo = try XCTUnwrap(report.images.first { $0.path == "Payload/Demo.app/Demo" })
        XCTAssertTrue(demo.encrypted)
        XCTAssertEqual(demo.slices.map(\.architecture), ["arm64", "arm64e"])
        XCTAssertEqual(demo.slices.map(\.cryptPages), [2, 4])
        XCTAssertEqual(demo.slices.map(\.sliceOffset), [0x1000, 0x4000])
        XCTAssertEqual(demo.slices.map(\.cryptFileOffset), [0x2000, 0x5000])

        let kit = try XCTUnwrap(report.images.first { $0.path.hasSuffix("Kit.framework/Kit") })
        XCTAssertFalse(kit.encrypted)
        XCTAssertEqual(kit.slices.count, 1)
        XCTAssertEqual(kit.slices[0].cryptPages, 0)
    }

    func testMultiSelectorFixture() throws {
        let report = try IPAInspector.inspect(path: fixturesDir.appendingPathComponent("SyntheticMultiSelector.ipa").path)
        XCTAssertEqual(report.encryptedImages, 2)
        XCTAssertEqual(report.encryptedSlices, 3)
        XCTAssertEqual(report.encryptedPages, 8)
        XCTAssertEqual(report.selectors, ["12345678:00000002", "12345678:00000003"])
        XCTAssertFalse(report.singleSelector)
        XCTAssertTrue(report.warnings.contains { $0.contains("多个 SINF 选择器") })
    }

    func testZipRawDeflateRead() throws {
        let archive = try ZipArchive(url: fixturesDir.appendingPathComponent("Synthetic.ipa"))
        let info = try archive.read(path: "Payload/Demo.app/Info.plist")
        let text = try XCTUnwrap(String(data: info, encoding: .utf8))
        XCTAssertTrue(text.hasPrefix("<?xml"))
        XCTAssertTrue(text.contains("com.example.vfp.demo"))

        let sinf = try archive.read(path: "Payload/Demo.app/SC_Info/Demo.sinf")
        XCTAssertGreaterThan(sinf.count, 360)
        let info2 = try archive.read(path: "Payload/Demo.app/Frameworks/Kit.framework/Info.plist")
        XCTAssertTrue(String(data: info2, encoding: .utf8)?.contains("com.example.vfp.kit") == true)
    }

    func testMachOParserRejectsTruncatedRecognizedMagic() {
        var data = Data()
        data.append(contentsOf: [0xcf, 0xfa, 0xed, 0xfe])
        data.append(contentsOf: [UInt8](repeating: 0, count: 12))
        XCTAssertThrowsError(try MachOParser.parse(data: data))
        XCTAssertNil(try? MachOParser.parse(data: Data("not a mach-o".utf8)))
    }

    func testPathHelpersAndEnvironment() {
        let loginHome = URL(fileURLWithPath: "/Users/example", isDirectory: true)
        XCTAssertEqual(expandPath("~/Library/foo", home: loginHome).path, "/Users/example/Library/foo")
        XCTAssertEqual(expandPath("/tmp/vfp", home: loginHome).path, "/tmp/vfp")

        let env = VFPEnvironment.detect(
            processEnvironment: ["VFP_HOME": "/tmp/vfp-test-home"],
            effectiveUID: 501,
            realUID: 501,
            realGID: 20
        )
        XCTAssertFalse(env.isRoot)
        XCTAssertEqual(env.home.path, "/tmp/vfp-test-home")
        XCTAssertEqual(env.modelsDir.path, "/tmp/vfp-test-home/models")
        XCTAssertEqual(env.snapshotsDir.path, "/tmp/vfp-test-home/snapshots")
        XCTAssertFalse(env.isSymlink(URL(fileURLWithPath: "/private/tmp")))
        XCTAssertEqual(timestampString().count, 15)
    }

    func testIPAToolExplicitMissingIsRejected() {
        XCTAssertNil(IPATool.find(explicit: "/definitely/not/ipatool"))
        XCTAssertThrowsError(try IPATool.require(explicit: "/definitely/not/ipatool"))
    }

    func testProgressCallbackBridge() {
        let engine = VFPEngine()
        var lines: [String] = []
        engine.probeProgressCallback { lines.append($0) }
        XCTAssertEqual(lines, ["progress-probe-ok"])
        XCTAssertFalse(engine.coreVersion.isEmpty)
    }
}
