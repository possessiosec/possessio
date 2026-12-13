-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal.Suite.Adapter
/-!
# Adaptador como o código está: cabeçalhos de passagem, fingerprint TLS e certificado declarado (S-0023, BK-X13, BK-E11)

`Adapter.lean` continua sendo o modelo de referência, com os seus teoremas sem mudança. Este arquivo descreve, ao
lado dele, o que `go/adapter/core` faz a mais, e é o modelo que a ligação com o código confere
(`OracleBind/Adapter.lean`):

- os cabeçalhos do desafio anti-robô e de sinal de risco (`challenge.Headers`, `challenge.SignalHeaders`, aqui
  `pass`) têm prefixo reservado, mas vão ao gate de propósito; o gate os consome e os remove antes do backend
  (BK-CH10, BK-RS10);
- o fingerprint TLS (`fp`) só vale escrito pela borda;
- da borda com o certificado declarado à parte, o adaptador monta um XFCC e o manda ao gate;
- quando a borda não traz o certificado no cabeçalho, os nomes de certificado saem na remoção para o backend
  mesmo que o cliente não os tenha mandado.

`translateCode_nil` liga os dois: sem cabeçalhos de passagem e sem fingerprint vindo de quem não é borda, o que o
cliente manda ao gate é o mesmo nos dois modelos.
-/
namespace PossessioFormal.Suite.AdapterCode
open PossessioFormal.Suite.Adapter

/-- Reservado e descartado pelo adaptador: identidade, menos os cabeçalhos de passagem. -/
def reserved (pass fixed : List String) (h : String) : Bool := identity fixed h && !pass.contains h

def xfcc : String := "x-forwarded-client-cert"

/-- Os nomes de certificado que saem na remoção quando a borda não traz o certificado no cabeçalho. -/
def certNames (certHeader : String) : List String := xfcc :: (if certHeader = "" then [] else [certHeader])

variable (pass : List String) (fp : String) (fixed : List String) (ch : String)

/-- Os cabeçalhos do cliente que vão ao gate. -/
def translateCode (r : Request) : List String :=
  r.headers.filter fun h => !reserved pass fixed h && (!isCert ch h || keepCert r) && (h != fp || r.edge)

/-- O que vai ao gate: os do cliente e, da borda com o certificado declarado à parte (`declared`: ele tem hash ou
PEM), o XFCC que o adaptador monta. -/
def toGate (declared : Bool) (r : Request) : List String :=
  translateCode pass fp fixed ch r ++ (if r.edge && r.certDeclared && declared then [xfcc] else [])

/-- Os que saem na remoção para o backend. -/
def strippedCode (r : Request) : List String :=
  fixed ++ r.headers.filter (fun h => reserved pass fixed h || (isCert ch h && !keepCert r) || (h == fp && !r.edge))
    ++ (if keepCert r then [] else certNames ch)

/-- O adaptador do código: traduz, pergunta ao gate, aplica (o mesmo `apply` do modelo de referência). -/
def adapterCode (declared : Bool) (gate : List String → GateOut) (r : Request) : Verdict :=
  apply (gate (toGate pass fp fixed ch declared r)) (strippedCode pass fp fixed ch r)

theorem reserved_nil (h : String) : reserved [] fixed h = identity fixed h := by simp [reserved]

/-- **Ligação com o modelo de referência.** Sem cabeçalhos de passagem e sem fingerprint vindo de quem não é
borda, os cabeçalhos do cliente que vão ao gate são os mesmos de `translate`. -/
theorem translateCode_nil (r : Request) (hfp : r.edge = true ∨ fp ∉ r.headers) :
    translateCode [] fp fixed ch r = translate fixed ch r := by
  unfold translateCode translate
  apply List.filter_congr
  intro h hm
  rcases hfp with he | hn
  · simp [reserved_nil, he]
  · have : h ≠ fp := fun e => hn (e ▸ hm)
    simp [reserved_nil, this]

/-- A decisão do veredito é função só da saída do gate, como no modelo de referência. -/
theorem decision_is_function_of_gate_output (d d' : Bool) (g g' : List String → GateOut) (r r' : Request)
    (h : g (toGate pass fp fixed ch d r) = g' (toGate pass fp fixed ch d' r')) :
    (adapterCode pass fp fixed ch d g r).decision = (adapterCode pass fp fixed ch d' g' r').decision := by
  unfold adapterCode
  rw [h]
  cases g' (toGate pass fp fixed ch d' r') <;> rfl

/-- Falha fechada: sem resposta do gate, recusa 503 e nenhum modo inventado. -/
theorem gate_unavailable_fails_closed (d : Bool) (g : List String → GateOut) (r : Request)
    (h : g (toGate pass fp fixed ch d r) = .unavailable) :
    (adapterCode pass fp fixed ch d g r).forward = false ∧ (adapterCode pass fp fixed ch d g r).status = 503 ∧
      (adapterCode pass fp fixed ch d g r).mode = none := by
  simp [adapterCode, h, apply, unavailable]

/-- BK-X13: o que chega ao gate vindo do cliente não é identidade, salvo os cabeçalhos de passagem. -/
theorem identity_reaches_gate_only_if_pass (r : Request) (h : String) (hm : h ∈ translateCode pass fp fixed ch r) :
    identity fixed h = false ∨ h ∈ pass := by
  simp [translateCode, List.mem_filter, reserved] at hm
  cases hi : identity fixed h <;> simp_all

/-- BK-E11, no que vai ao gate: certificado só de um chamador de borda; com o certificado declarado à parte, o
único é o XFCC que o próprio adaptador montou. -/
theorem cert_to_gate_only_from_edge (d : Bool) (r : Request) (h : String) (hm : h ∈ toGate pass fp fixed ch d r)
    (hc : isCert ch h = true) : r.edge = true ∧ (r.certDeclared = false ∨ h = xfcc) := by
  unfold toGate at hm
  rcases List.mem_append.mp hm with hm | hm
  · simp [translateCode, List.mem_filter] at hm
    have := hm.2.1
    simp [hc, keepCert] at this
    exact ⟨this.2.1, Or.inl this.2.2⟩
  · split at hm
    · rename_i hx; simp at hm hx; exact ⟨hx.1.1, Or.inr hm⟩
    · simp at hm

/-- O fingerprint TLS só chega ao gate escrito pela borda. -/
theorem fingerprint_only_from_edge (d : Bool) (r : Request) (hfx : fp ≠ xfcc) (hm : fp ∈ toGate pass fp fixed ch d r) :
    r.edge = true := by
  unfold toGate at hm
  rcases List.mem_append.mp hm with hm | hm
  · simp [translateCode, List.mem_filter] at hm
    cases he : r.edge <;> simp_all
  · split at hm
    · simp at hm; exact absurd hm hfx
    · simp at hm

/-- Quando a borda não traz o certificado no cabeçalho, o XFCC sai na remoção para o backend em qualquer
veredito, mesmo que o cliente não o tenha mandado. -/
theorem xfcc_stripped_unless_kept (d : Bool) (g : List String → GateOut) (r : Request) (hk : keepCert r = false) :
    xfcc ∈ (adapterCode pass fp fixed ch d g r).upstreamRemove := by
  have hs : xfcc ∈ strippedCode pass fp fixed ch r := by
    simp [strippedCode, hk, certNames]
  unfold adapterCode apply
  cases g (toGate pass fp fixed ch d r) with
  | decision e => exact List.mem_append_left _ hs
  | unavailable => exact hs

/-- Todo cabeçalho de identidade que o cliente mandou, fora os de passagem para o gate, sai na remoção para o
backend, em qualquer veredito. -/
theorem identity_stripped_before_backend (d : Bool) (g : List String → GateOut) (r : Request) (h : String)
    (hm : h ∈ r.headers) (hi : identity fixed h = true) (hp : h ∉ pass) :
    h ∈ (adapterCode pass fp fixed ch d g r).upstreamRemove := by
  have hs : h ∈ strippedCode pass fp fixed ch r := by
    simp [strippedCode, List.mem_filter, hm, hi, reserved, hp]
  unfold adapterCode apply
  cases g (toGate pass fp fixed ch d r) with
  | decision e => exact List.mem_append_left _ hs
  | unavailable => exact hs

end PossessioFormal.Suite.AdapterCode
