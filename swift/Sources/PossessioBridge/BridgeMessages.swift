// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Mensagens da ponte (BK-B13): dicionários que o React Native (NSDictionary) e o Flutter
// (StandardMethodCodec) entregam, convertidos para os tipos do núcleo e de volta.
public import Foundation

public enum BridgeMessages {
    public static func request(_ m: [String: Any]) throws -> BridgeRequest {
        guard let url = m["url"] as? String else { throw BridgeError.invalidUrl }
        let headers = (m["headers"] as? [[Any]] ?? []).compactMap { pair -> BridgeHeader? in
            guard pair.count == 2, let n = pair[0] as? String, let v = pair[1] as? String else { return nil }
            return BridgeHeader(n.lowercased(), v)
        }
        var body: Data?
        if let b = m["bodyBase64"] as? String {
            guard let d = Data(base64Encoded: b) else { throw BridgeError.unsupported }
            body = d
        }
        return BridgeRequest(method: (m["method"] as? String ?? "GET").uppercased(), url: url, headers: headers,
                             body: body, accessToken: m["accessToken"] as? String)
    }

    public static func response(_ r: BridgeResponse) -> [String: Any] {
        var out: [String: Any] = ["status": r.status, "headers": r.headers.map { [$0.name, $0.value] }]
        out["bodyBase64"] = r.body.isEmpty ? NSNull() : r.body.base64EncodedString()
        return out
    }

    public static func session(_ s: BridgeSession) -> [String: Any] { ["jkt": s.jkt, "protection": s.protection] }

    public static func mtlsKey(_ k: BridgeMtlsKey) -> [String: Any] {
        ["csrBase64": k.csr.base64EncodedString(), "spkiS256": k.spkiS256, "protection": k.protection, "attestationChain": [String]()]
    }

    public static func certificate(x5tS256: String, notAfter: Date) -> [String: Any] {
        ["x5tS256": x5tS256, "notAfter": Int(notAfter.timeIntervalSince1970)]
    }

    public static func attestation(_ a: BridgeAttestation) -> [String: Any] {
        ["format": a.format, "evidence": a.evidence.map { $0.base64EncodedString() }, "keyId": a.keyId as Any? ?? NSNull(),
         "clientDataHash": a.clientDataHash]
    }

    public static func chain(_ list: Any?) throws -> [Data] {
        guard let l = list as? [String] else { throw BridgeError.unsupported }
        return try l.map { guard let d = Data(base64Encoded: $0) else { throw BridgeError.unsupported }; return d }
    }

    /// Código e host de qualquer erro, sem mensagem de origem (que poderia ter dados).
    public static func error(_ e: any Error) -> (code: String, host: String?) {
        if let b = e as? BridgeError { return (b.code, b.host) }
        return ("unsupported", nil)
    }
}
