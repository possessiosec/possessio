-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle app-session`: refaz cada sequência de `spec/contract/app-session-observations.json`
(`go/gate/appsession_model_test.go`) com `decide` de `Suite/AppSession.lean` e devolve o resultado de cada passo e o
dono e o prazo das quatro sessões depois dele. -/
namespace OracleBind.AppSession
open Suite.AppSession

def outcomeStr : Outcome → String
  | .pass => "pass" | .refusedBefore => "refusedBefore" | .outsideCookie => "outsideCookie" | .ambiguous => "ambiguous"
  | .unavailable => "unavailable" | .proofRequired => "proofRequired" | .otherSubject => "otherSubject"

def stateStr (s : Owners) : String :=
  ";".intercalate ([0, 1, 2, 3].map fun k => match s k with | some (o, u) => s!"{o}:{u}" | none => "-")

def run (id : String) (o : Json) : Except String Json := do
  let ttl ← nat o "ttl"
  let steps ← o.getObjValAs? (Array Json) "steps"
  let mut s : Owners := fun _ => none
  let mut acts : Array String := #[]
  let mut states : Array String := #[]
  for st in steps do
    let keys ← st.getObjValAs? (Array Nat) "keys"
    let proven ← match st.getObjVal? "proven" with
      | .ok v => do pure (some (← v.getNat?))
      | .error _ => pure none
    let i : Input := { forward := ← bool st "forward", inTarget := ← bool st "inTarget", ambiguous := ← bool st "ambiguous",
                       keys := keys.toList, proven := proven, storeUp := ← bool st "storeUp", now := ← nat st "now" }
    let (a, s') := decide ttl s i
    s := s'
    acts := acts.push (outcomeStr a)
    states := states.push (stateStr s)
  pure (out id (",".intercalate acts.toList) (" ".intercalate states.toList))

end OracleBind.AppSession
