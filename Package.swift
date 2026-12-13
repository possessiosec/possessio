// swift-tools-version: 6.0
// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Possessio: DPoP (RFC 9449) e mTLS com tokens vinculados ao certificado (RFC 8705)
// SDK de cliente em Apache 2.0 (swift/LICENSE, LICENSES/Apache-2.0.txt e NOTICE; o servidor é AGPL-3.0, veja LICENSING.md). "Possessio" é marca da Under Protection Consultoria em Informática LTDA.
// para apps Apple. O pacote fica na raiz para ser consumido por URL de git;
// o código-fonte mora em swift/.
import PackageDescription

let package = Package(
    name: "Possessio",
    platforms: [.iOS(.v16), .macOS(.v13), .tvOS(.v16), .watchOS(.v9), .visionOS(.v1)],
    products: [
        .library(name: "Possessio", targets: ["Possessio"]),
        .library(name: "PossessioPasskey", targets: ["PossessioPasskey"]),
        // Núcleo da ponte para React Native e Flutter (spec/bindings.md).
        .library(name: "PossessioBridge", targets: ["PossessioBridge"]),
    ],
    targets: [
        .target(
            name: "Possessio",
            path: "swift/Sources/Possessio",
            swiftSettings: [
                .enableUpcomingFeature("ExistentialAny"),
                .enableUpcomingFeature("InternalImportsByDefault"),
            ]
        ),
        .target(
            name: "PossessioPasskey",
            dependencies: ["Possessio"],
            path: "swift/Sources/PossessioPasskey",
            swiftSettings: [
                .enableUpcomingFeature("ExistentialAny"),
                .enableUpcomingFeature("InternalImportsByDefault"),
            ]
        ),
        .target(
            name: "PossessioBridge",
            dependencies: ["Possessio"],
            path: "swift/Sources/PossessioBridge",
            swiftSettings: [
                .enableUpcomingFeature("ExistentialAny"),
                .enableUpcomingFeature("InternalImportsByDefault"),
            ]
        ),
        .testTarget(
            name: "PossessioBridgeTests",
            dependencies: ["PossessioBridge", "Possessio"],
            path: "swift/Tests/PossessioBridgeTests"
        ),
        .testTarget(
            name: "PossessioPasskeyTests",
            dependencies: ["PossessioPasskey", "Possessio"],
            path: "swift/Tests/PossessioPasskeyTests"
        ),
        .testTarget(
            name: "PossessioTests",
            dependencies: ["Possessio"],
            path: "swift/Tests/PossessioTests"
        ),
    ],
    swiftLanguageModes: [.v6]
)
