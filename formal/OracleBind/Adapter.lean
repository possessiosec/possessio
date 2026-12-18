-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle adapter`: `Suite.AdapterCode.adapterCode` sobre `spec/contract/adapter-observations.json`
(`go/adapter/core/formal_model_test.go`). O gate da observação é uma função constante (respondeu isto, ou não
respondeu). Devolve a decisão (`repassa:tipo:status:modo`, `-` sem modo) e, como conjuntos, os nomes que foram ao
gate e a remoção para o backend. -/
namespace OracleBind.Adapter
open Suite.Adapter Suite.AdapterCode

def setStr (l : List String) : String :=
  ",".intercalate ((l.eraseDups).mergeSort (fun a b => decide (a ≤ b)))

def run (id : String) (o : Json) : Except String Json := do
  let g ← o.getObjVal? "gate"
  let out' : GateOut ← if ← bool g "available" then
      pure (.decision { forward := ← bool g "forward", kind := ← str g "kind", status := ← nat g "status",
                        mode := ← str g "mode", set := [], remove := ← strs g "remove" })
    else pure .unavailable
  let hs ← strs o "headers"
  let e ← bool o "edge"
  let cd ← bool o "certDeclared"
  let dx ← strs o "declared"
  let act ← strs o "active"
  let r : Suite.Adapter.Request := { headers := hs, edge := e, certDeclared := cd }
  let pass ← strs o "pass"
  let fp ← str o "fp"
  let fixed ← strs o "fixed"
  let ch ← str o "certHeader"
  let v := adapterCode pass fp fixed ch act dx (fun _ => out') r
  let mode := v.mode.getD "-"
  pure (out id s!"{v.forward}:{v.kind}:{v.status}:{mode}"
    (setStr (toGate pass fp fixed ch act dx r) ++ "|" ++ setStr v.upstreamRemove))

end OracleBind.Adapter
