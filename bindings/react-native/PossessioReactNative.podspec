# Copyright 2026 Under Protection
# SPDX-License-Identifier: Apache-2.0
# O núcleo Swift (Possessio + PossessioBridge) vem do pacote Swift deste repositório por Swift Package
# Manager (spm_dependency, React Native 0.75+). Defina POSSESSIO_SWIFT_PACKAGE_URL com a URL git do
# pacote; para desenvolvimento local, uma URL file:// do clone serve.
require "json"
package = JSON.parse(File.read(File.join(__dir__, "package.json")))

Pod::Spec.new do |s|
  s.name         = "PossessioReactNative"
  s.version      = package["version"]
  s.summary      = package["description"]
  s.license      = package["license"]
  s.authors      = "Under Protection"
  s.homepage     = "https://example.com/possessio"
  s.platforms    = { :ios => "16.0" }
  s.source       = { :path => "." }
  s.swift_version = "6.0"
  s.source_files = "ios/**/*.{swift,m}"
  s.frameworks   = "DeviceCheck", "AuthenticationServices", "Security", "CryptoKit"

  url = ENV["POSSESSIO_SWIFT_PACKAGE_URL"] or raise "Defina POSSESSIO_SWIFT_PACKAGE_URL (URL git do pacote Swift da Possessio)"
  spm_dependency(s, url: url, requirement: { kind: "branch", branch: ENV["POSSESSIO_SWIFT_PACKAGE_BRANCH"] || "main" }, products: ["PossessioBridge"])

  install_modules_dependencies(s)
end
