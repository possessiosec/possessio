// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Módulo nativo do React Native no iOS: só converte tipos e chama o PossessioBridge.
// A chave e o proof ficam no Swift (BK-B1). Funciona na nova arquitetura pela camada de interop.
import Foundation
import PossessioBridge
import React

@objc(Possessio)
public final class PossessioModule: NSObject {
    /// Configure em `application(_:didFinishLaunchingWithOptions:)`, antes de o JS rodar:
    /// `PossessioModule.configure(try PossessioBridge(configuration: ...))`. As origens ficam aqui (BK-B3).
    nonisolated(unsafe) private static var bridge: PossessioBridge?

    public static func configure(_ bridge: PossessioBridge) { Self.bridge = bridge }
    @objc static func requiresMainQueueSetup() -> Bool { false }

    @objc(startSession:reject:)
    func startSession(_ resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        run(resolve, reject) { BridgeMessages.session(try await $0.startSession()) }
    }

    @objc(endSession:reject:)
    func endSession(_ resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        run(resolve, reject) { await $0.endSession(); return NSNull() }
    }

    @objc(session:reject:)
    func session(_ resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        run(resolve, reject) { b in
            guard let s = try b.session() else { return NSNull() }
            return BridgeMessages.session(s)
        }
    }

    @objc(fetch:resolve:reject:)
    func fetch(_ request: NSDictionary, resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        let m = UncheckedBox(request as? [String: Any] ?? [:])
        run(resolve, reject) { BridgeMessages.response(try await $0.fetch(try BridgeMessages.request(m.value))) }
    }

    @objc(createMtlsKey:challenge:resolve:reject:)
    func createMtlsKey(_ generation: String, challenge: String?, resolve: @escaping RCTPromiseResolveBlock,
                       reject: @escaping RCTPromiseRejectBlock) {
        // No iOS a chave do Secure Enclave não tem atestação própria; use `attest` depois (BK-B8).
        run(resolve, reject) { BridgeMessages.mtlsKey(try $0.createMtlsKey(generation: generation)) }
    }

    @objc(installCertificate:chain:resolve:reject:)
    func installCertificate(_ generation: String, chain: NSArray, resolve: @escaping RCTPromiseResolveBlock,
                            reject: @escaping RCTPromiseRejectBlock) {
        let list = chain as? [String] ?? []
        run(resolve, reject) { b in
            let r = try b.installCertificate(generation: generation, chain: try BridgeMessages.chain(list))
            return BridgeMessages.certificate(x5tS256: r.x5tS256, notAfter: r.notAfter)
        }
    }

    @objc(deleteMtls:resolve:reject:)
    func deleteMtls(_ generation: String, resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        run(resolve, reject) { $0.deleteMtls(generation: generation); return NSNull() }
    }

    @objc(attest:resolve:reject:)
    func attest(_ challenge: String, resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        run(resolve, reject) { BridgeMessages.attestation(try await $0.attest(challenge: challenge)) }
    }

    @objc(passkeyRegister:resolve:reject:)
    func passkeyRegister(_ options: String, resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        run(resolve, reject) { try await $0.passkeyRegister(optionsJSON: options) }
    }

    @objc(passkeyAuthenticate:resolve:reject:)
    func passkeyAuthenticate(_ options: String, resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        run(resolve, reject) { try await $0.passkeyAuthenticate(optionsJSON: options) }
    }

    @objc(resetConnections:reject:)
    func resetConnections(_ resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        run(resolve, reject) { $0.resetConnections(); return NSNull() }
    }

    private func run(_ resolve: @escaping RCTPromiseResolveBlock, _ reject: @escaping RCTPromiseRejectBlock,
                     _ op: @escaping @Sendable (PossessioBridge) async throws -> Any) {
        guard let bridge = Self.bridge else {
            reject("notConfigured", "notConfigured", nil)
            return
        }
        let resolve = UncheckedBox(resolve), reject = UncheckedBox(reject)
        Task {
            do {
                let value = try await op(bridge)
                resolve.value(value)
            } catch {
                let (code, host) = BridgeMessages.error(error)
                // Só código e host chegam ao JS; nunca a mensagem de origem (BK-B10).
                reject.value(code, code, NSError(domain: "Possessio", code: 0, userInfo: host.map { ["host": $0] } ?? [:]))
            }
        }
    }
}

private struct UncheckedBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}
