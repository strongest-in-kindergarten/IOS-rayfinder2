// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "RayFinderCore",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "RayCore", targets: ["RayCore"])],
    targets: [
        .target(name: "RayCore"),
        .testTarget(name: "RayCoreTests", dependencies: ["RayCore"], resources: [.copy("Fixtures")])
    ]
)
