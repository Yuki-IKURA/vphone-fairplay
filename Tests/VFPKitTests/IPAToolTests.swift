import Foundation
import XCTest
@testable import VFPKit

final class IPAToolTests: XCTestCase {
    private func makeTempDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("vfp-ipatool-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    private func writeScript(_ body: String, in directory: URL, name: String = "fake-ipatool") throws -> String {
        let url = directory.appendingPathComponent(name)
        try body.write(to: url, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
        return url.path
    }

    func testSearchParsesJSONAndRetriesStorefrontFailure() throws {
        let dir = try makeTempDirectory()
        let counter = dir.appendingPathComponent("count").path
        let script = try writeScript(
            """
            #!/bin/sh
            dir="$(cd "$(dirname "$0")" && pwd)"
            if [ ! -f "\(counter)" ]; then
              : > "\(counter)"
              printf '%s\\n' '{"level":"error","error":"country code is invalid: available storefronts request failed","success":false}'
              exit 1
            fi
            printf '%s\\n' '{"level":"info","count":2,"apps":[{"id":42,"bundleID":"com.example.alpha","name":"Alpha","version":"1.0","price":0},{"id":43,"bundleID":"com.example.beta","name":"Beta","version":"2.1","price":6.99}],"success":true}'
            """,
            in: dir
        )

        let results = try IPATool.search(term: "demo", limit: 5, toolPath: script, retries: 1)
        XCTAssertEqual(results.map(\.bundleID), ["com.example.alpha", "com.example.beta"])
        XCTAssertEqual(results[0].name, "Alpha")
        XCTAssertEqual(results[0].version, "1.0")
        XCTAssertEqual(results[1].price, 6.99)
        XCTAssertEqual(results[1].id, "com.example.beta")
        XCTAssertEqual(results[0].appStoreID, 42)
    }

    func testAccountInfoParsesLoggedInAccount() throws {
        let dir = try makeTempDirectory()
        let script = try writeScript(
            """
            #!/bin/sh
            printf '%s\\n' '{"level":"info","email":"tester@example.com","name":"Test User","success":true}'
            """,
            in: dir
        )
        let account = try IPATool.accountInfo(toolPath: script)
        XCTAssertEqual(account.email, "tester@example.com")
        XCTAssertEqual(account.name, "Test User")
    }

    func testDownloadCapturedRetriesTransientFailureAndSetsPrivatePermissions() throws {
        let dir = try makeTempDirectory()
        let counter = dir.appendingPathComponent("download-count").path
        let script = try writeScript(
            """
            #!/bin/sh
            dir="$(cd "$(dirname "$0")" && pwd)"
            out=""
            prev=""
            for arg in "$@"; do
              if [ "$prev" = "-o" ]; then out="$arg"; fi
              prev="$arg"
            done
            if [ ! -f "\(counter)" ]; then
              : > "\(counter)"
              printf '%s\\n' '{"level":"error","error":"failed to resolve the country code: available storefronts request failed","success":false}'
              exit 1
            fi
            printf 'fake encrypted ipa' > "$out"
            printf '%s\\n' '{"level":"info","output":"ok","purchased":true,"success":true}'
            """,
            in: dir
        )
        let output = dir.appendingPathComponent("Demo.ipa")
        var logs: [String] = []
        let result = try IPATool.downloadCaptured(
            bundleID: "com.example.alpha",
            output: output,
            purchase: true,
            toolPath: script,
            retries: 1,
            log: { logs.append($0) }
        )
        XCTAssertEqual(result.path, output.path)
        XCTAssertEqual(result.bytes, 18)
        XCTAssertEqual(try String(contentsOf: output, encoding: .utf8), "fake encrypted ipa")
        let attrs = try FileManager.default.attributesOfItem(atPath: output.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        XCTAssertTrue(logs.contains { $0.contains("重试") })
    }
}
