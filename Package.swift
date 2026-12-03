// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SharedOIDC",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "SharedOIDC", targets: ["SharedOIDC"])],
    targets: [
        .target(name: "SharedOIDC"),
        .testTarget(name: "SharedOIDCTests", dependencies: ["SharedOIDC"])
    ]
)
