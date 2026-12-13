-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import Lean.Data.Json
open Lean PossessioFormal

/-! Confere o modelo formal contra os vetores compartilhados (spec/vectors/vectors.json),
os mesmos usados pelos testes Swift, Kotlin, do servidor e da integração JVM. -/

def b64 (s : String) : Except String (List Nat) :=
  match decode s.toList with
  | some bs => .ok bs
  | none => .error s!"base64url inválido: {s}"

def field (j : Json) (k : String) : Except String String := j.getObjValAs? String k

def checkDer (j : Json) : Except String Unit := do
  let label ← field j "label"
  let der ← b64 (← field j "der")
  let raw ← b64 (← field j "raw")
  unless derToRaw der = some raw do throw s!"derToRaw falhou em {label}"
  unless rawToDer (raw.take 32) (raw.drop 32) = der do throw s!"rawToDer falhou em {label}"
  unless String.ofList (encode raw) = (← field j "raw") do throw s!"base64url não fez ida e volta em {label}"

def checkJwk (j : Json) : Except String Unit := do
  let key ← field j "key"
  let jwk ← j.getObjVal? "jwk"
  for c in ["x", "y"] do
    let v ← field jwk c
    let bytes ← b64 v
    unless bytes.length = 32 do throw s!"{key}.{c} sem 32 bytes"
    unless String.ofList (encode bytes) = v do throw s!"{key}.{c}: base64url não fez ida e volta"

def run (path : String) : IO UInt32 := do
  let text ← IO.FS.readFile path
  let checks : Except String Nat := do
    let root ← Json.parse text
    let ders ← root.getObjValAs? (Array Json) "der"
    let tps ← root.getObjValAs? (Array Json) "thumbprints"
    for d in ders do checkDer d
    for t in tps do checkJwk t
    pure (ders.size + tps.size)
  match checks with
  | .ok n => IO.println s!"ok: {n} vetores conferem com o modelo formal"; pure 0
  | .error e => IO.eprintln s!"falha: {e}"; pure 1

def main (args : List String) : IO UInt32 :=
  run (args.headD "../spec/vectors/vectors.json")
