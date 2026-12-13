// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Plugin do Flutter no iOS: só converte tipos e chama o PossessioBridge. A chave e o proof ficam
// no Swift (BK-B1).
@preconcurrency import Flutter
import Foundation
import PossessioBridge

public final class PossessioPlugin: NSObject, FlutterPlugin {
    /// Configure no `AppDelegate`, antes do Dart chamar: `PossessioPlugin.configure(PossessioBridge(...))`.
    /// As origens ficam aqui (BK-B3).
    nonisolated(unsafe) private static var bridge: PossessioBridge?

    public static func configure(_ bridge: PossessioBridge) { Self.bridge = bridge }

    public static func register(with registrar: any FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(name: "dev.possessio/bridge", binaryMessenger: registrar.messenger())
        registrar.addMethodCallDelegate(PossessioPlugin(), channel: channel)
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let b = Self.bridge else { result(FlutterError(code: "notConfigured", message: "notConfigured", details: nil)); return }
        let args = call.arguments as? [String: Any] ?? [:]
        let method = call.method
        let reply = Reply(result)
        Task {
            do {
                let value: Any?
                switch method {
                case "startSession": value = BridgeMessages.session(try await b.startSession())
                case "endSession": await b.endSession(); value = nil
                case "session": value = try b.session().map(BridgeMessages.session)
                case "fetch": value = BridgeMessages.response(try await b.fetch(try BridgeMessages.request(args)))
                case "createMtlsKey":
                    // No iOS a chave do Secure Enclave não tem atestação própria; use `attest` depois (BK-B8).
                    value = BridgeMessages.mtlsKey(try b.createMtlsKey(generation: try Self.string(args, "generation")))
                case "installCertificate":
                    let r = try b.installCertificate(generation: try Self.string(args, "generation"), chain: try BridgeMessages.chain(args["chain"]))
                    value = BridgeMessages.certificate(x5tS256: r.x5tS256, notAfter: r.notAfter)
                case "deleteMtls": b.deleteMtls(generation: try Self.string(args, "generation")); value = nil
                case "attest": value = BridgeMessages.attestation(try await b.attest(challenge: try Self.string(args, "challenge")))
                case "passkeyRegister": value = try await b.passkeyRegister(optionsJSON: try Self.string(args, "optionsJson"))
                case "passkeyAuthenticate": value = try await b.passkeyAuthenticate(optionsJSON: try Self.string(args, "optionsJson"))
                case "resetConnections": b.resetConnections(); value = nil
                default: await reply.send(FlutterMethodNotImplemented); return
                }
                await reply.send(value)
            } catch {
                // Só código e host chegam ao Dart; nunca a mensagem de origem (BK-B10).
                let (code, host) = BridgeMessages.error(error)
                await reply.send(FlutterError(code: code, message: code, details: host.map { ["host": $0] }))
            }
        }
    }

    private static func string(_ args: [String: Any], _ key: String) throws -> String {
        guard let s = args[key] as? String else { throw BridgeError.unsupported }
        return s
    }
}

private struct Reply: @unchecked Sendable {
    let result: FlutterResult
    init(_ result: @escaping FlutterResult) { self.result = result }
    @MainActor func send(_ value: Any?) { result(value) }
}
