-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle guard`: `Suite.Guard.allowed` sobre `spec/contract/guard-observations.json`
(`go/guard/formal_model_test.go`). Cada linha é um pedido só (`Req := Unit`): o contrato, a leitura do corpo e o
acerto de cada patch chegam já respondidos. -/
namespace OracleBind.Guard
open Suite.Guard

def mode : String → GMode | "off" => .off | "monitor" => .monitor | _ => .enforce

def patch (p : Json) : Except String (Patch Unit) := do
  let h ← bool p "hits"
  pure { mode := mode (← str p "mode"), retired := ← bool p "retired", applies := ← bool p "applies",
         readsBody := ← bool p "readsBody", hits := fun _ => h }

def run (id : String) (o : Json) : Except String Json := do
  let ps ← (← o.getObjValAs? (Array Json) "patches").toList.mapM patch
  let c ← bool o "contractOk"
  let b ← bool o "bodyOk"
  let ok := allowed (mode (← str o "appMode")) (mode (← str o "routeMode")) (fun _ => c) (fun _ => b) ps ()
  pure (out id (if ok then "allow" else "deny") "")

end OracleBind.Guard
