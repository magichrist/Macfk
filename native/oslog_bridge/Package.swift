// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "OSLogBridge",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "OSLogBridge", targets: ["OSLogBridge"]),
    ],
    dependencies: [],
    targets: [
        .target(name: "OSLogBridge", dependencies: []),
        .testTarget(name: "OSLogBridgeTests", dependencies: ["OSLogBridge"]),
    ]
)
