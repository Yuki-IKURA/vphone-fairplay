// swift-tools-version: 5.9
import Foundation
import PackageDescription

let packageRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path

let package = Package(
    name: "VPhoneFairPlay",
    defaultLocalization: "zh-Hans",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(name: "VFPKit", targets: ["VFPKit"]),
        .executable(name: "vfp", targets: ["vfp"]),
        .executable(name: "VPhoneFP", targets: ["VPhoneFP"]),
    ],
    targets: [
        .target(
            name: "CUnfairPlay",
            path: "Sources/CUnfairPlay",
            publicHeadersPath: "include",
            linkerSettings: [
                .unsafeFlags(["-L\(packageRoot)/Vendor", "-lunfairplay", "-lresolv"]),
            ]
        ),
        .target(
            name: "VFPKit",
            dependencies: ["CUnfairPlay"],
            path: "Sources/VFPKit",
            linkerSettings: [
                .linkedLibrary("z"),
            ]
        ),
        .executableTarget(
            name: "vfp",
            dependencies: ["VFPKit"],
            path: "Sources/vfp"
        ),
        .executableTarget(
            name: "VPhoneFP",
            dependencies: ["VFPKit"],
            path: "Sources/VPhoneFP"
        ),
        .testTarget(
            name: "VFPKitTests",
            dependencies: ["VFPKit"],
            path: "Tests/VFPKitTests"
        ),
    ]
)
