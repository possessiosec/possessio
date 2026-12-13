// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing
@testable import Possessio

@Suite("ciclo de vida")
struct LifecycleTests {
    @Test func reinstallGuardRunsOncePerInstall() throws {
        let suite = "possessio.tests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        var runs = 0
        #expect(ReinstallGuard.runOnFirstLaunch(defaults: defaults, marker: "installed") { runs += 1 })
        #expect(!ReinstallGuard.runOnFirstLaunch(defaults: defaults, marker: "installed") { runs += 1 })
        #expect(runs == 1)
    }

    @Test func failedCleanupIsRetriedOnNextLaunch() throws {
        struct Boom: Error {}
        let suite = "possessio.tests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        #expect(throws: Boom.self) { try ReinstallGuard.runOnFirstLaunch(defaults: defaults, marker: "m") { throw Boom() } }
        #expect(ReinstallGuard.runOnFirstLaunch(defaults: defaults, marker: "m") {})
    }

    @Test func xfccHexHashConvertsToX5t() throws {
        let c = Vectors.shared.certificate
        #expect(try CertificateThumbprint.x5tS256(sha256Hex: c.sha256Hex) == c.x5tS256)
        #expect(throws: PossessioError.self) { try CertificateThumbprint.x5tS256(sha256Hex: "abc") }
    }

    @Test func mutableIdentityProviderStartsEmpty() {
        #expect(MutableIdentityProvider().currentIdentity() == nil)
    }
}
