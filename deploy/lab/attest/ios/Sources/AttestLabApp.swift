// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// App do laboratório de atestação: gera uma chave P-256, calcula o clientDataHash do Possessio para o desafio
// recebido no ambiente (POSSESSIO_CHALLENGE) e pede a atestação pelo mesmo caminho do SDK
// (PossessioBridge.AppAttestAttestor). Grava o resultado em Documents/attest.json, de onde o Mac o copia.
import CryptoKit
import Foundation
import PossessioBridge
import SwiftUI
import UIKit

func b64u(_ d: Data) -> String {
    d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

@MainActor func deviceFacts() -> [String: Any] {
    ["bundleId": Bundle.main.bundleIdentifier ?? "",
     "system": UIDevice.current.systemName + " " + UIDevice.current.systemVersion,
     "model": UIDevice.current.model]
}

func runAttestation() async -> [String: Any] {
    var out = await deviceFacts()
    guard let challenge = ProcessInfo.processInfo.environment["POSSESSIO_CHALLENGE"], !challenge.isEmpty else {
        out["error"] = "sem POSSESSIO_CHALLENGE no ambiente"
        return out
    }
    let key = P256.Signing.PrivateKey()
    let raw = key.publicKey.rawRepresentation
    let x = b64u(raw.prefix(32)), y = b64u(raw.suffix(32))
    let jkt = b64u(Data(SHA256.hash(data: Data("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(x)\",\"y\":\"\(y)\"}".utf8))))
    let hash = Data(SHA256.hash(data: Data("possessio-attest-v1.\(challenge).\(jkt).-".utf8)))
    out["challenge"] = challenge
    out["jkt"] = jkt
    out["jwk"] = ["kty": "EC", "crv": "P-256", "x": x, "y": y]
    do {
        let r = try await AppAttestAttestor().attest(clientDataHash: hash)
        out["format"] = r.format
        out["keyId"] = r.keyId ?? ""
        out["object"] = r.evidence.first?.base64EncodedString() ?? ""
    } catch {
        out["error"] = "atestação indisponível: \(error)"
    }
    return out
}

@main
struct AttestLabApp: App {
    @State private var status = "pedindo a atestação…"
    var body: some Scene {
        WindowGroup {
            Text(status).padding().task {
                let out = await runAttestation()
                let url = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
                    .appendingPathComponent("attest.json")
                let data = (try? JSONSerialization.data(withJSONObject: out, options: [.sortedKeys])) ?? Data()
                try? data.write(to: url)
                status = (out["error"] as? String) ?? "atestação gravada (\((out["object"] as? String)?.count ?? 0) caracteres)"
            }
        }
    }
}
