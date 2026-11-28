// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "EndpointSecurityCollector",
    platforms: [.macOS(.v14)],
    products: [
        .library(
            name: "EndpointSecurityCollector",
            targets: ["EndpointSecurityCollector"]),
    ],
    dependencies: [],
    targets: [
        // C bridge: audit_token -> pid via libbsm (linked below).
        .target(name: "CMacsocBridge", path: "Sources/CMacsocBridge"),
        .target(
            name: "EndpointSecurityCollector",
            dependencies: ["CMacsocBridge"],
            linkerSettings: [
                .linkedLibrary("EndpointSecurity"),
                .linkedLibrary("bsm"),
            ]),
        .testTarget(
            name: "EndpointSecurityCollectorTests",
            dependencies: ["EndpointSecurityCollector"]),
        // Benchmark measuring buffer throughput and bounded memory under burst.
        .executableTarget(
            name: "BufferBench",
            dependencies: ["EndpointSecurityCollector"],
            path: "Sources/BufferBench"),
    ]
)
