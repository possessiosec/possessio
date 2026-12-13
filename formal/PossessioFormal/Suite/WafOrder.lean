-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal.Suite.Deceive
/-!
# Ordem da cadeia de borda: deceive antes do WAF, WAF antes do gate (S-0021, S-0027, BK-V18, BK-WAF18)

A cadeia do Envoy, como em `deploy/waf` e `go/waf/envoy_test.go`:

1. a **consulta de desvio** (`Diversion.Active` em `go/deceive`) só responde se a sessão já tem desvio em vigor;
   com desvio, o pedido vai para a rota da zona de engano, que desliga o WAF (`ext_proc`) e o `ext_authz`
   principal; ela falha **aberta para a cadeia normal** (`failure_mode_allow: true` só nesse filtro);
2. o `possessio-waf` (Coraza) só pode recusar: passa ou bloqueia, nunca permite nem desvia;
3. o gate decide: permite (backend real), recusa ou desvia (zona). Só o gate começa um desvio.

O cabeçalho interno de desvio é `internal_only_headers`: o que o cliente manda é removido antes de qualquer
filtro, então ele não entra no modelo como entrada (o teorema `client_header_ignored` fala disso).
-/
namespace PossessioFormal.Suite.WafOrder

open PossessioFormal.Suite.Deceive (held Sticky)

/-- Para onde o pedido vai. -/
inductive Dest where
  | backend | zone | refused
  deriving DecidableEq, Repr

inductive Waf where
  | pass | block
  deriving DecidableEq, Repr

inductive GateOut where
  | allow | deny | divert
  deriving DecidableEq, Repr

/-- Uma passagem pela borda. `lookupUp` diz se a consulta de desvio respondeu; `active`, o que ela respondeu
(sessão presa e dentro do prazo). `waf` e `gate` são os vereditos que cada filtro daria a este pedido. -/
structure Hop where
  lookupUp : Bool
  active : Bool
  waf : Waf
  gate : GateOut

/-- A cadeia normal: WAF e depois gate. -/
def normal (w : Waf) (g : GateOut) : Dest :=
  match w with
  | .block => .refused
  | .pass => match g with
    | .allow => .backend
    | .deny => .refused
    | .divert => .zone

def route (h : Hop) : Dest :=
  if h.lookupUp && h.active then .zone else normal h.waf h.gate

/-- O gate começou um desvio nesta passagem (o estado de sessões presas só muda por aqui). -/
def startsDiversion (h : Hop) : Bool :=
  !(h.lookupUp && h.active) && h.waf == .pass && h.gate == .divert

/-- Com o cabeçalho que o cliente mandou: removido antes de qualquer filtro, não muda nada. -/
def routeWithClientHeader (_clientHeader : Bool) (h : Hop) : Dest := route h

/-- BK-V18, BK-V15: sessão já desviada, com a consulta no ar, vai para a zona e nunca ao backend real. -/
theorem diverted_goes_to_zone (h : Hop) (hu : h.lookupUp = true) (ha : h.active = true) : route h = .zone := by
  simp [route, hu, ha]

theorem diverted_never_backend (h : Hop) (hu : h.lookupUp = true) (ha : h.active = true) : route h ≠ .backend := by
  rw [diverted_goes_to_zone h hu ha]; decide

/-- A ponte com o modelo do deceive: a consulta responde "ativo" para uma sessão presa e dentro do prazo. -/
theorem held_session_never_backend (s : Sticky) (k now : Nat) (h : Hop) (hu : h.lookupUp = true)
    (ha : h.active = decide (held s k now)) (hh : held s k now) : route h ≠ .backend := by
  apply diverted_never_backend h hu; simp [ha, hh]

/-- Um pedido que o gate marca como engano (desvio) nunca chega ao backend real, com ou sem WAF. -/
theorem gate_divert_never_backend (h : Hop) (hg : h.gate = .divert) : route h ≠ .backend := by
  unfold route normal; cases h.waf <;> simp [hg] <;> split <;> simp

/-- Só chega ao backend o que o gate permitiu e o WAF deixou passar, sem desvio em vigor. -/
theorem backend_requires_gate_allow (h : Hop) (hb : route h = .backend) :
    h.gate = .allow ∧ h.waf = .pass ∧ ¬(h.lookupUp = true ∧ h.active = true) := by
  unfold route at hb
  by_cases hd : h.lookupUp = true ∧ h.active = true
  · simp [hd.1, hd.2] at hb
  · have : (h.lookupUp && h.active) = false := by
      cases hl : h.lookupUp <;> cases hx : h.active <;> simp_all
    rw [this] at hb
    unfold normal at hb
    cases hw : h.waf <;> cases hg : h.gate <;> simp_all

/-- O WAF não altera a decisão do gate: com o WAF deixando passar, o destino é o que o gate decidiu; com o
WAF bloqueando, é recusa. Nunca permite o que o gate recusou nem desvia o que o gate não desviou. -/
theorem waf_pass_is_gate_decision (g : GateOut) :
    (normal .pass g = .backend ↔ g = .allow) ∧ (normal .pass g = .zone ↔ g = .divert) := by
  cases g <;> simp [normal]

theorem waf_only_restricts (w : Waf) (g : GateOut) : normal w g = .backend → normal .pass g = .backend := by
  cases w <;> simp [normal]

theorem waf_never_diverts (g : GateOut) (hg : g ≠ .divert) (w : Waf) : normal w g ≠ .zone := by
  cases w <;> cases g <;> simp_all [normal]

/-- S-0027: um pedido que o WAF bloqueia nunca começa um desvio sozinho. -/
theorem waf_block_never_starts_diversion (h : Hop) (hw : h.waf = .block) : startsDiversion h = false := by
  simp [startsDiversion, hw]

/-- Consulta fora do ar (falha aberta): vale a cadeia normal, então nada chega ao backend que a cadeia normal
não deixaria passar. -/
theorem lookup_down_is_normal_chain (h : Hop) (hu : h.lookupUp = false) : route h = normal h.waf h.gate := by
  simp [route, hu]

/-- O cabeçalho interno de desvio mandado pelo cliente não muda o destino. -/
theorem client_header_ignored (h : Hop) (c c' : Bool) : routeWithClientHeader c h = routeWithClientHeader c' h := rfl

end PossessioFormal.Suite.WafOrder
