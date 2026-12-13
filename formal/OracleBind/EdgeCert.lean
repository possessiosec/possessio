-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle client-cert`: `Suite.EdgeCert.acceptVerified` sobre `spec/contract/client-cert-observations.json`
(`go/server/formal_model_test.go`). O primeiro certificado é a folha; o resultado do `x509.Verify` vai na âncora
(o último da cadeia apresentada). Devolve também o motivo da recusa (`refusal`), na ordem do código. -/
namespace OracleBind.EdgeCert
open Suite.EdgeCert

def alg (s : String) : Alg :=
  match s with
  | "p256" => .ecdsaP256 | "p384" => .ecdsaP384 | "ed25519" => .ed25519
  | _ => if s.startsWith "rsa:" then .rsa ((s.drop 4).toNat?.getD 0) else .other

def sig : String → SigAlg
  | "ecdsaSha256" => .ecdsaSha256 | "ecdsaSha384" => .ecdsaSha384 | "rsaSha256" => .rsaSha256
  | "rsaSha384" => .rsaSha384 | "rsaPssSha256" => .rsaPssSha256 | "sha1" => .sha1 | "md5" => .md5 | _ => .other

def reasonName : CertReason → String
  | .malformed => "cert.MALFORMED" | .tooLarge => "cert.TOO_LARGE" | .chainTooLarge => "cert.CHAIN_TOO_LARGE"
  | .chainTooDeep => "cert.CHAIN_TOO_DEEP" | .algorithm => "cert.ALGORITHM"
  | .unknownCritical => "cert.UNKNOWN_CRITICAL_EXTENSION" | .tooManyExtensions => "cert.TOO_MANY_EXTENSIONS"
  | .tooManySans => "cert.TOO_MANY_SANS" | .untrusted => "cert.UNTRUSTED"

def cert (c : Json) (anchor verified : Bool) : Except String Cert := do
  pure { derLen := ← nat c "der", sans := ← nat c "sans", extensions := ← nat c "extensions",
         alg := alg (← str c "alg"), sigAlg := sig (← str c "sig"), unknownCritical := ← bool c "unknownCritical",
         issuedByDeviceCA := anchor && verified }

def run (id : String) (o : Json) : Except String Json := do
  let l ← o.getObjVal? "limits"
  let L : Limits := { maxCertDer := ← nat l "maxCertDer", maxChainDer := ← nat l "maxChainDer",
                      maxDepth := ← nat l "maxDepth", maxSans := ← nat l "maxSans", maxExtensions := ← nat l "maxExtensions" }
  let cs ← o.getObjValAs? (Array Json) "certs"
  let verified ← bool o "verified"
  let n := cs.size
  let certs ← (cs.toList.zipIdx).mapM fun (c, i) => cert c (i + 1 == n) verified
  match certs with
  | [] => throw "sem folha"
  | leaf :: inters =>
    let d ← int o "verifiedDepth"
    let ok := acceptVerified L ⟨leaf, inters⟩ d.toNat
    let r := ((refusal L ⟨leaf, inters⟩ d.toNat).map reasonName).getD ""
    pure (out id (if ok then "accept" else "refuse") r)

end OracleBind.EdgeCert
