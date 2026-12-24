// swift-tools-version:5.9
// Synthetic manifest so the iOS source fixture is detectable when its folder
// is uploaded on its own. The fixture is static analysis practice only.
import PackageDescription

let package = Package(
    name: "HelioScanSourceDemo",
    platforms: [.iOS(.v13)],
    targets: [
        .executableTarget(name: "HelioScanSourceDemo")
    ]
)
