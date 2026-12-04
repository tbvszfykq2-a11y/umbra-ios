// swift-tools-version:6.0
import PackageDescription

// UmbraCore is the platform-independent half of Umbra: models, the crypto
// record layer, the leak-check engine and the design tokens.
//
// On Apple platforms it links the real CryptoKit. On Linux (used for the
// test harness in this repo) it links a local `CryptoKit` target that
// implements the same surface with RFC 8439 / FIPS 180-4 primitives, so the
// exact same source files compile and run in both places.
//
// The shim must only exist on Linux: a target named CryptoKit also on Apple
// platforms would shadow the SDK module and silently ship the software
// implementation on device.

#if os(Linux)
let cryptoTargets: [Target] = [
    .target(
        name: "CryptoKit",
        path: "Sources/CryptoKitShim",
        swiftSettings: [.define("UMBRA_SHIM_CRYPTOKIT")]
    )
]
let cryptoDependencies: [Target.Dependency] = ["CryptoKit"]
#else
let cryptoTargets: [Target] = []
let cryptoDependencies: [Target.Dependency] = []
#endif

let package = Package(
    name: "UmbraCore",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "UmbraCore", targets: ["UmbraCore"])
    ],
    targets: cryptoTargets + [
        .target(
            name: "UmbraCore",
            dependencies: cryptoDependencies,
            path: "Sources/UmbraCore"
        ),
        .testTarget(
            name: "UmbraCoreTests",
            dependencies: ["UmbraCore"],
            path: "Tests/UmbraCoreTests"
        )
    ]
)
