-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle require-order`: `Suite.RequireOrder.stronger` sobre `spec/contract/require-order-observations.json`
(`go/cpsync/require_order_model_test.go`): os 49 pares de `require`, o novo e o antigo. -/
namespace OracleBind.RequireOrder
open Suite.RequireOrder

def req : String → Except String Req
  | "dbsc-or-dpop" => pure .dbscOrDpop
  | "dpop" => pure .dpop
  | "dbsc" => pure .dbsc
  | "dpop+device" => pure .dpopDevice
  | "dpop+device+mtls" => pure .dpopDeviceMtls
  | "mtls" => pure .mtls
  | "dpop-or-mtls" => pure .dpopOrMtls
  | k => throw s!"require desconhecido: {k}"

def run (id : String) (o : Json) : Except String Json := do
  let n ← req (← str o "new")
  let old ← req (← str o "old")
  pure (out id (if stronger n old then "at-least-as-strong" else "needs-second-signature") "")

end OracleBind.RequireOrder
