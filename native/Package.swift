// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "RatTrap",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(name: "RatTrapCore", targets: ["RatTrapCore"]),
        .executable(name: "RatTrapHelper", targets: ["RatTrapHelper"]),
        .executable(name: "RatTrapApproval", targets: ["RatTrapApproval"]),
        .executable(name: "RatTrapSecurityTests", targets: ["RatTrapSecurityTests"])
    ],
    targets: [
        .target(name: "RatTrapCore", path: "Sources/RatTrapCore"),
        .executableTarget(
            name: "RatTrapHelper",
            dependencies: ["RatTrapCore"],
            path: "Sources/RatTrapHelper"
        ),
        .executableTarget(
            name: "RatTrapApproval",
            dependencies: ["RatTrapCore"],
            path: "Sources/RatTrapApproval"
        ),
        .executableTarget(
            name: "RatTrapSecurityTests",
            dependencies: ["RatTrapCore"],
            path: "Tests/RatTrapCoreTests"
        )
    ]
)
