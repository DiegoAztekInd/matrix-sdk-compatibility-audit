// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "MatrixSDKLinkProbe",
  platforms: [.iOS(.v16)],
  products: [.library(name: "MatrixSDKLinkProbe", targets: ["MatrixSDKLinkProbe"])],
  dependencies: [
    .package(
      url: "https://github.com/element-hq/matrix-rust-components-swift",
      revision: "178508a6f05dba697b008500b82788c464104955"
    )
  ],
  targets: [
    .target(
      name: "MatrixSDKLinkProbe",
      dependencies: [.product(name: "MatrixRustSDK", package: "matrix-rust-components-swift")]
    ),
    .testTarget(name: "MatrixSDKLinkProbeTests", dependencies: ["MatrixSDKLinkProbe"])
  ]
)
