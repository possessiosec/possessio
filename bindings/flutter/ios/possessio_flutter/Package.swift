// swift-tools-version: 6.0
// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Plugin iOS do possessio_flutter (Flutter, Swift Package Manager). Depende do pacote Swift da raiz
// do repositório (Possessio + PossessioBridge). O nome não pode ser "possessio": o módulo do plugin e o
// módulo Possessio colidiriam num disco sem distinção de maiúsculas (ciclo de módulos no Xcode). Num app, o Flutter copia o plugin para
// build/ios/SourcePackages e o caminho relativo deixa de existir: defina POSSESSIO_SWIFT_PACKAGE_URL
// (URL git; file:// do clone serve) e, se quiser, POSSESSIO_SWIFT_PACKAGE_BRANCH, como no React Native.
import Foundation
import PackageDescription

let env = ProcessInfo.processInfo.environment
let possessio: (dependency: Package.Dependency, identity: String) = env["POSSESSIO_SWIFT_PACKAGE_URL"].map { url in
    let name = URL(string: url)?.deletingPathExtension().lastPathComponent.lowercased() ?? "possessio"
    return (.package(url: url, branch: env["POSSESSIO_SWIFT_PACKAGE_BRANCH"] ?? "main"), name)
} ?? (.package(name: "Possessio", path: "../../../.."), "Possessio")

let package = Package(
    name: "possessio_flutter",
    platforms: [.iOS("16.0")],
    products: [.library(name: "possessio-flutter", targets: ["possessio_flutter"])],
    dependencies: [possessio.dependency],
    targets: [
        .target(
            name: "possessio_flutter",
            dependencies: [.product(name: "PossessioBridge", package: possessio.identity)]
        ),
    ]
)
