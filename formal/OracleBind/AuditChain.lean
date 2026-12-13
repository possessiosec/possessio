-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle audit-chain`: `Suite.AuditChain.verify` sobre `spec/contract/audit-chain-observations.json`
(`go/audit/formal_model_test.go`). Cada linha chega com o prev escrito no corpo, o corpo, o hash e `H(prev, corpo)`
calculado pelo código; `H` do modelo é essa tabela. Linha que não se separa em corpo e hash tem prev `!`, que não
é hash nem gênese. Devolve o número da primeira linha quebrada (o menor prefixo que não confere), ou 0. -/
namespace OracleBind.AuditChain
open Suite.AuditChain

def run (id : String) (o : Json) : Except String Json := do
  let g ← str o "genesis"
  let raw ← o.getObjValAs? (Array Json) "lines"
  let mut ls : List (Suite.AuditChain.Line String String) := []
  let mut tbl : List ((String × String) × String) := []
  for l in raw do
    let ok ← bool l "ok"
    let p0 ← str l "prev"
    let h0 ← str l "hash"
    let p := if ok then p0 else "!"
    let b ← str l "body"
    ls := ls ++ [⟨p, b, if ok then h0 else "!"⟩]
    tbl := tbl ++ [((p, b), ← str l "h")]
  let H : String → String → String := fun p b => ((tbl.find? (·.1 == (p, b))).map (·.2)).getD "?"
  let bad := (List.range ls.length).find? (fun k => !verify H g (ls.take (k + 1)))
  pure (out id (toString ((bad.map (· + 1)).getD 0)) "")

end OracleBind.AuditChain
