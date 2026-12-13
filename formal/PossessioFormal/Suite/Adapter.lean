-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Adaptadores de gateway: traduzem e nunca decidem (S-0001, S-0023, BK-E3x, BK-X13, BK-E11)

Segue `go/adapter/core`: `Translate` monta o pedido do gate a partir do que o gateway viu, descartando todo
cabeçalho de identidade (`possessio-*`, `x-possessio-*` e os de `gate.IdentityHeaders`) e o XFCC (ou o
cabeçalho de certificado da borda) quando o chamador não é borda ou o gateway declarou o certificado à parte;
`Apply` copia a decisão do gate para o veredito; sem resposta do gate (erro, gate ausente, pânico), o único
veredito que o adaptador escreve é a recusa 503 **sem modo**.

Os nomes de cabeçalho entram já em minúsculas (o `Translate` baixa a caixa antes de comparar).
-/
namespace PossessioFormal.Suite.Adapter

/-- O que o gate devolveu: uma decisão, ou nada (erro de transporte, gate ausente, pânico). -/
structure Decision where
  forward : Bool
  kind : String
  status : Nat
  mode : String
  set : List String
  remove : List String

inductive GateOut where
  | decision (d : Decision)
  | unavailable
  deriving Inhabited

structure Verdict where
  forward : Bool
  kind : String
  status : Nat
  mode : Option String
  upstreamRemove : List String

/-- A parte do veredito que é decisão: repassar ou não, tipo, status e modo. -/
def Verdict.decision (v : Verdict) : Bool × String × Nat × Option String := (v.forward, v.kind, v.status, v.mode)

structure Request where
  headers : List String
  edge : Bool
  certDeclared : Bool

/-- Nomes fixos de identidade (`gate.IdentityHeaders`) e os prefixos reservados. -/
def identity (fixed : List String) (h : String) : Bool :=
  fixed.contains h || "possessio-".isPrefixOf h || "x-possessio-".isPrefixOf h

def isCert (certHeader h : String) : Bool := h == "x-forwarded-client-cert" || h == certHeader

def keepCert (r : Request) : Bool := r.edge && !r.certDeclared

/-- Os cabeçalhos que vão ao gate. -/
def translate (fixed : List String) (certHeader : String) (r : Request) : List String :=
  r.headers.filter fun h => !identity fixed h && (!isCert certHeader h || keepCert r)

/-- Os que saem na remoção para o backend: todo nome de identidade, mais o XFCC descartado. -/
def stripped (fixed : List String) (certHeader : String) (r : Request) : List String :=
  fixed ++ r.headers.filter fun h => identity fixed h || (isCert certHeader h && !keepCert r)

def unavailable (str : List String) : Verdict := ⟨false, "deny", 503, none, str⟩

def apply (o : GateOut) (str : List String) : Verdict :=
  match o with
  | .decision d => ⟨d.forward, d.kind, d.status, some d.mode, str ++ d.remove⟩
  | .unavailable => unavailable str

/-- O adaptador inteiro: traduz, pergunta ao gate, aplica. -/
def adapter (fixed : List String) (certHeader : String) (gate : List String → GateOut) (r : Request) : Verdict :=
  apply (gate (translate fixed certHeader r)) (stripped fixed certHeader r)

variable (fixed : List String) (ch : String)

/-- **Traduz e nunca decide.** A decisão do veredito (repassar, tipo, status, modo) é função só da saída do
gate: dois pedidos quaisquer, com gates quaisquer, para os quais o gate respondeu o mesmo, dão a mesma decisão. -/
theorem decision_is_function_of_gate_output (g g' : List String → GateOut) (r r' : Request)
    (h : g (translate fixed ch r) = g' (translate fixed ch r')) :
    (adapter fixed ch g r).decision = (adapter fixed ch g' r').decision := by
  unfold adapter
  rw [h]
  cases g' (translate fixed ch r') <;> rfl

/-- Existe uma função da saída do gate para a decisão (e ela não olha o pedido). -/
theorem decision_factors_through_gate (g : List String → GateOut) (r : Request) :
    (adapter fixed ch g r).decision = (apply (g (translate fixed ch r)) []).decision := by
  unfold adapter; cases g (translate fixed ch r) <;> rfl

/-- O adaptador só repassa o que o gate mandou repassar. -/
theorem forward_only_if_gate_forwarded (g : List String → GateOut) (r : Request)
    (h : (adapter fixed ch g r).forward = true) :
    ∃ d, g (translate fixed ch r) = .decision d ∧ d.forward = true := by
  unfold adapter apply at h
  cases hg : g (translate fixed ch r) with
  | decision d => rw [hg] at h; exact ⟨d, rfl, h⟩
  | unavailable => rw [hg] at h; simp [unavailable] at h

/-- Falha fechada: sem resposta do gate, recusa 503 e nenhum modo inventado. -/
theorem gate_unavailable_fails_closed (g : List String → GateOut) (r : Request)
    (h : g (translate fixed ch r) = .unavailable) :
    (adapter fixed ch g r).forward = false ∧ (adapter fixed ch g r).status = 503 ∧ (adapter fixed ch g r).mode = none := by
  simp [adapter, h, apply, unavailable]

/-- O status e o modo do veredito, quando o gate respondeu, são os do gate. -/
theorem status_and_mode_are_the_gates (g : List String → GateOut) (r : Request) (d : Decision)
    (h : g (translate fixed ch r) = .decision d) :
    (adapter fixed ch g r).status = d.status ∧ (adapter fixed ch g r).mode = some d.mode := by
  simp [adapter, h, apply]

/-- BK-X13: nenhum cabeçalho de identidade do cliente chega ao gate. -/
theorem identity_never_reaches_gate (r : Request) (h : String) (hm : h ∈ translate fixed ch r) :
    identity fixed h = false := by
  simp [translate, List.mem_filter] at hm
  cases hi : identity fixed h <;> simp_all

/-- BK-E11: XFCC (ou o cabeçalho de certificado da borda) só chega ao gate vindo de um chamador de borda e
quando o gateway não declarou o certificado à parte. -/
theorem cert_header_only_from_edge (r : Request) (h : String) (hm : h ∈ translate fixed ch r)
    (hc : isCert ch h = true) : r.edge = true ∧ r.certDeclared = false := by
  simp [translate, List.mem_filter] at hm
  have := hm.2.2
  simp [hc, keepCert] at this
  exact this

/-- Todo cabeçalho de identidade que o cliente mandou sai na remoção para o backend, em qualquer veredito. -/
theorem identity_stripped_before_backend (g : List String → GateOut) (r : Request) (h : String)
    (hm : h ∈ r.headers) (hi : identity fixed h = true) : h ∈ (adapter fixed ch g r).upstreamRemove := by
  have hs : h ∈ stripped fixed ch r := by
    simp [stripped, List.mem_filter, hm, hi]
  unfold adapter apply
  cases g (translate fixed ch r) with
  | decision d => exact List.mem_append_left _ hs
  | unavailable => exact hs

end PossessioFormal.Suite.Adapter
