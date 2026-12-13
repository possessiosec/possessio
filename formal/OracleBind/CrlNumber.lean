-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle crl-number`: refaz cada sequência de `spec/contract/crl-number-observations.json`
(`go/pki/formal_model_test.go`) com `next`, `accepts` e `publish` de `Suite/CrlNumber.lean`. Publicar sem número é
publicar `next`; reiniciar o processo não muda o contador (ele está no arquivo). Devolve o resultado de cada passo
e o último número das duas intermediárias depois dele. -/
namespace OracleBind.CrlNumber
open Suite.CrlNumber

def run (id : String) (o : Json) : Except String Json := do
  let steps ← o.getObjValAs? (Array Json) "steps"
  let mut s : Store := fun _ => 0
  let mut res : Array String := #[]
  let mut states : Array String := #[]
  for st in steps do
    let aki ← nat st "aki"
    let n ← nat st "n"
    match ← str st "op" with
    | "next" => res := res.push (toString (next s aki))
    | "publish" => let v := next s aki; s := publish s aki v; res := res.push (toString v)
    | "publishNumber" | "accept" =>
      res := res.push (if accepts s aki n then "ok" else "refused"); s := publish s aki n
    | "restart" => res := res.push "-"
    | k => throw s!"passo desconhecido: {k}"
    states := states.push s!"{s 0}:{s 1}"
  pure (out id (",".intercalate res.toList) (" ".intercalate states.toList))

end OracleBind.CrlNumber
