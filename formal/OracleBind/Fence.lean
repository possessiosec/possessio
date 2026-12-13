-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle fence`: refaz cada sequência de `spec/contract/fence-observations.json`
(`go/sensor/internal/fence/formal_model_test.go`) com `handle`, `tick`, `start ∘ reboot` e `clear` de
`Suite/Fence.lean`, e devolve o resultado de cada passo e o estado depois dele, no formato do teste Go
(`última sequência:regra:confirmada:anterior:falhas`). O host da política é 0; o do comando, 0 ou 1. -/
namespace OracleBind.Fence
open Suite.Fence

def action : String → Action
  | "apply" => .apply | "confirm" => .confirm | "remove" => .remove | _ => .simulate

def command (c : Json) : Except String Suite.Fence.Command := do
  pure {
    id := ← nat c "id", seq := ← nat c "seq", host := if (← bool c "otherHost") then 1 else 0
    issuedAt := ← nat c "issuedAt", expiresAt := ← nat c "expiresAt", action := action (← str c "action")
    rule := ← nat c "rule", inScope := ← bool c "inScope", planHash := ← nat c "planHash"
    acceptUnseenGate := ← bool c "acceptUnseenGate", sigOk := ← bool c "sigOk", signers := ← nat c "signers" }

def stateStr (s : State) : String :=
  let a := match s.active with
    | some a => s!"{a.rule}:{a.confirmed}:" ++ (match a.previous with | some p => toString p | none => "-")
    | none => "-:-:-"
  s!"{s.lastSeq}:{a}:{s.fails}"

def run (id : String) (o : Json) : Except String Json := do
  let pol : Policy := { host := 0, requiredApply := ← nat o "requiredApply", confirmWindow := ← nat o "confirmWindow" }
  let steps ← o.getObjValAs? (Array Json) "steps"
  let mut s : State := { lastSeq := 0, seen := [], sims := [], active := none, fails := 0 }
  let mut results : Array String := #[]
  let mut states : Array String := #[]
  for st in steps do
    let now ← nat st "now"
    let rok ← bool st "restoreOk"
    match ← str st "op" with
    | "cmd" =>
      let c ← command (← st.getObjVal? "cmd")
      let (s', r) := handle pol s c now (← bool st "installOk") (← bool st "allowedSeen") (← nat st "planHash") rok
      s := s'
      results := results.push (match r with | .ok => "ok" | .refused => "refused")
    | "tick" => s := tick s now (← bool st "healthy") rok; results := results.push "-"
    | "start" => s := start (reboot s) rok; results := results.push "-"
    | "clear" => s := clear s; results := results.push "-"
    | k => throw s!"passo desconhecido: {k}"
    states := states.push (stateStr s)
  pure (out id (",".intercalate results.toList) (" ".intercalate states.toList))

end OracleBind.Fence
