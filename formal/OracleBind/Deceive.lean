-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle deceive`: refaz cada sequência de `spec/contract/deceive-observations.json`
(`go/deceive/formal_model_test.go`) com `divert` de `Suite/Deceive.lean` e devolve a ação de cada passo e as
sessões presas depois dele, no formato do teste Go (`chave:fim` em ordem de chave, `-` sem nenhuma). -/
namespace OracleBind.Deceive
open Suite.Deceive

def mode : String → DMode | "off" => .off | "monitor" => .monitor | _ => .enforce

def actionStr : Action → String | .normal => "normal" | .divert => "divert" | .fastRefuse => "fast_refuse"

def stickyStr (s : Sticky) : String :=
  match s.mergeSort (fun a b => a.1 ≤ b.1) with
  | [] => "-"
  | l => ";".intercalate (l.map fun (k, u) => s!"{k}:{u}")

def run (id : String) (o : Json) : Except String Json := do
  let m ← nat o "maxSession"
  let steps ← o.getObjValAs? (Array Json) "steps"
  let mut s : Sticky := []
  let mut acts : Array String := #[]
  let mut states : Array String := #[]
  for st in steps do
    let i : Input := { mode := mode (← str st "mode"), key := ← nat st "key", excepted := ← bool st "excepted",
                       room := ← bool st "room", highConfidence := ← bool st "highConfidence", now := ← nat st "now" }
    let (a, s') := divert m s i
    s := s'
    acts := acts.push (actionStr a)
    states := states.push (stickyStr s)
  pure (out id (",".intercalate acts.toList) (" ".intercalate states.toList))

end OracleBind.Deceive
