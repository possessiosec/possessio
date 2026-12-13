// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Testing
@testable import Possessio

@Suite("CSR PKCS#10 para a matrícula do mTLS")
struct CSRTests {
    let priv = P256.Signing.PrivateKey()

    private func csr(commonName: String? = nil) throws -> Data {
        try CertificateSigningRequest.make(publicKey: priv.publicKey, commonName: commonName) { tbs in
            try priv.signature(for: tbs).derRepresentation
        }
    }

    @Test func structureIsCertificationRequestWithECDSASHA256() throws {
        let der = try csr()
        #expect(der.first == 0x30)
        // OIDs presentes: id-ecPublicKey, prime256v1, ecdsa-with-SHA256
        #expect(der.range(of: Data([0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])) != nil)
        #expect(der.range(of: Data([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])) != nil)
        #expect(der.range(of: Data([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])) != nil)
        // A chave pública aparece inteira (04 || X || Y)
        #expect(der.range(of: priv.publicKey.x963Representation) != nil)
    }

    @Test func signatureCoversCertificationRequestInfo() throws {
        let der = try csr()
        let (info, signature) = try CertificateSigningRequest.split(der)
        let sig = try P256.Signing.ECDSASignature(derRepresentation: signature)
        #expect(priv.publicKey.isValidSignature(sig, for: info))
    }

    #if os(macOS)
    @Test(arguments: [nil, "possessio-device"] as [String?])
    func openSSLAcceptsTheCSR(commonName: String?) throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/openssl") || FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/openssl") else { return }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("req.der")
        try csr(commonName: commonName).write(to: file)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        p.arguments = ["openssl", "req", "-inform", "DER", "-in", file.path, "-verify", "-noout"]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        #expect(p.terminationStatus == 0)
    }
    #endif
}
