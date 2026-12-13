-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import Lean.Data.Json
open Lean

/-!
Leitura comum das observações dos módulos (`spec/contract/*-observations.json`, gravadas por
`go/internal/formalobs`): cada linha tem `id`, `obs` (o que as peças disseram) e `code` (o que o código decidiu).
O oráculo devolve `{id, kind, reason}` do modelo e `formal/check.ts` compara com `code`.
-/
namespace OracleBind

def bool (o : Json) (k : String) (d : Bool := false) : Except String Bool :=
  match o.getObjVal? k with
  | .ok v => v.getBool?
  | .error _ => pure d

def str (o : Json) (k : String) (d : String := "") : Except String String :=
  match o.getObjVal? k with
  | .ok v => v.getStr?
  | .error _ => pure d

def nat (o : Json) (k : String) (d : Nat := 0) : Except String Nat :=
  match o.getObjVal? k with
  | .ok v => v.getNat?
  | .error _ => pure d

def int (o : Json) (k : String) (d : Int := 0) : Except String Int :=
  match o.getObjVal? k with
  | .ok v => v.getInt?
  | .error _ => pure d

def strs (o : Json) (k : String) : Except String (List String) :=
  match o.getObjVal? k with
  | .ok v => do let a ← v.getArr?; (a.toList.mapM (·.getStr?))
  | .error _ => pure []

def out (id kind reason : String) (extra : List (String × Json) := []) : Json :=
  Json.mkObj (([("id", Json.str id), ("kind", Json.str kind), ("reason", Json.str reason)] : List (String × Json)) ++ extra)

/-- Roda `f` sobre `(id, obs)` de cada linha. -/
def each (cases : Array Json) (f : String → Json → Except String Json) : Except String (Array Json) :=
  cases.mapM fun c => do
    let id ← c.getObjValAs? String "id"
    let o ← c.getObjVal? "obs"
    f id o

end OracleBind
