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
- da borda com o certificado declarado à parte, o adaptador o escreve na forma da fonte configurada (`declared`:
  Client-Cert da RFC 9440 por padrão, XFCC ou o cabeçalho próprio por opção, S-0062) e o manda ao gate;
- quando a borda não traz o certificado no cabeçalho, os nomes de certificado de todas as fontes saem na remoção
  para o backend mesmo que o cliente não os tenha mandado.

`translateCode_nil` liga os dois: sem cabeçalhos de passagem e sem fingerprint vindo de quem não é borda, o que o
cliente manda ao gate é o mesmo nos dois modelos.
-/
namespace PossessioFormal.Suite.AdapterCode
open PossessioFormal.Suite.Adapter

/-- Reservado e descartado pelo adaptador: identidade, menos os cabeçalhos de passagem. -/
def reserved (pass fixed : List String) (h : String) : Bool := identity fixed h && !pass.contains h

/-- Os nomes de certificado que saem na remoção quando a borda não traz o certificado no cabeçalho. -/
def certNames (certHeader : String) : List String := certFamily ++ (if certHeader = "" then [] else [certHeader])

variable (pass : List String) (fp : String) (fixed : List String) (ch : String) (act : List String)

/-- Os cabeçalhos do cliente que vão ao gate. -/
def translateCode (r : Request) : List String :=
  r.headers.filter fun h => !reserved pass fixed h && (!isCert ch h || certKept act r h) && (h != fp || r.edge)

/-- O que vai ao gate: os do cliente e, da borda com o certificado declarado à parte, os nomes que o adaptador
escreveu (`declared`, vazio quando a fonte não carrega o que o gateway declarou). -/
def toGate (declared : List String) (r : Request) : List String :=
  translateCode pass fp fixed ch act r ++ (if r.edge && r.certDeclared then declared else [])

/-- Os que saem na remoção para o backend. -/
def strippedCode (r : Request) : List String :=
  fixed ++ r.headers.filter (fun h => reserved pass fixed h || (isCert ch h && !certKept act r h) || (h == fp && !r.edge))
    ++ (if keepCert r then [] else certNames ch)

/-- O adaptador do código: traduz, pergunta ao gate, aplica (o mesmo `apply` do modelo de referência). -/
def adapterCode (declared : List String) (gate : List String → GateOut) (r : Request) : Verdict :=
  apply (gate (toGate pass fp fixed ch act declared r)) (strippedCode pass fp fixed ch act r)

theorem reserved_nil (h : String) : reserved [] fixed h = identity fixed h := by simp [reserved]

/-- **Ligação com o modelo de referência.** Sem cabeçalhos de passagem e sem fingerprint vindo de quem não é
borda, os cabeçalhos do cliente que vão ao gate são os mesmos de `translate`. -/
theorem translateCode_nil (r : Request) (hfp : r.edge = true ∨ fp ∉ r.headers) :
    translateCode [] fp fixed ch act r = translate fixed ch act r := by
  unfold translateCode translate
  apply List.filter_congr
  intro h hm
  rcases hfp with he | hn
  · simp [reserved_nil, he]
  · have : h ≠ fp := fun e => hn (e ▸ hm)
    simp [reserved_nil, this]

/-- A decisão do veredito é função só da saída do gate, como no modelo de referência. -/
theorem decision_is_function_of_gate_output (d d' : List String) (g g' : List String → GateOut) (r r' : Request)
    (h : g (toGate pass fp fixed ch act d r) = g' (toGate pass fp fixed ch act d' r')) :
    (adapterCode pass fp fixed ch act d g r).decision = (adapterCode pass fp fixed ch act d' g' r').decision := by
  unfold adapterCode
  rw [h]
  cases g' (toGate pass fp fixed ch act d' r') <;> rfl

/-- Falha fechada: sem resposta do gate, recusa 503 e nenhum modo inventado. -/
theorem gate_unavailable_fails_closed (d : List String) (g : List String → GateOut) (r : Request)
    (h : g (toGate pass fp fixed ch act d r) = .unavailable) :
    (adapterCode pass fp fixed ch act d g r).forward = false ∧ (adapterCode pass fp fixed ch act d g r).status = 503 ∧
      (adapterCode pass fp fixed ch act d g r).mode = none := by
  simp [adapterCode, h, apply, unavailable]

/-- BK-X13: o que chega ao gate vindo do cliente não é identidade, salvo os cabeçalhos de passagem. -/
theorem identity_reaches_gate_only_if_pass (r : Request) (h : String) (hm : h ∈ translateCode pass fp fixed ch act r) :
    identity fixed h = false ∨ h ∈ pass := by
  simp [translateCode, List.mem_filter, reserved] at hm
  cases hi : identity fixed h <;> simp_all

/-- BK-E11, BK-OS03, no que vai ao gate: certificado só de um chamador de borda; sem certificado declarado, só da
fonte configurada; com ele, só o que o próprio adaptador escreveu. -/
theorem cert_to_gate_only_from_edge (d : List String) (r : Request) (h : String) (hm : h ∈ toGate pass fp fixed ch act d r)
    (hc : isCert ch h = true) : r.edge = true ∧ ((r.certDeclared = false ∧ h ∈ act) ∨ h ∈ d) := by
  unfold toGate at hm
  rcases List.mem_append.mp hm with hm | hm
  · simp only [translateCode, List.mem_filter] at hm
    have hp := hm.2
    simp [hc, certKept, keepCert] at hp
    exact ⟨hp.1.2.1.1, Or.inl ⟨hp.1.2.1.2, hp.1.2.2⟩⟩
  · split at hm
    · rename_i hx; simp at hx; exact ⟨hx.1, Or.inr hm⟩
    · simp at hm

/-- O fingerprint TLS só chega ao gate escrito pela borda. -/
theorem fingerprint_only_from_edge (d : List String) (r : Request) (hfx : fp ∉ d) (hm : fp ∈ toGate pass fp fixed ch act d r) :
    r.edge = true := by
  unfold toGate at hm
  rcases List.mem_append.mp hm with hm | hm
  · simp [translateCode, List.mem_filter] at hm
    cases he : r.edge <;> simp_all
  · split at hm
    · exact absurd hm hfx
    · simp at hm

/-- Quando a borda não traz o certificado no cabeçalho, os nomes de certificado de todas as fontes (Client-Cert,
Client-Cert-Chain, XFCC) saem na remoção para o backend em qualquer veredito, mesmo que o cliente não os tenha
mandado. -/
theorem cert_family_stripped_unless_kept (d : List String) (g : List String → GateOut) (r : Request) (h : String)
    (hf : h ∈ certFamily) (hk : keepCert r = false) :
    h ∈ (adapterCode pass fp fixed ch act d g r).upstreamRemove := by
  have hs : h ∈ strippedCode pass fp fixed ch act r := by
    simp [strippedCode, hk, certNames, hf]
  unfold adapterCode apply
  cases g (toGate pass fp fixed ch act d r) with
  | decision e => exact List.mem_append_left _ hs
  | unavailable => exact hs

/-- Todo cabeçalho de identidade que o cliente mandou, fora os de passagem para o gate, sai na remoção para o
backend, em qualquer veredito. -/
theorem identity_stripped_before_backend (d : List String) (g : List String → GateOut) (r : Request) (h : String)
    (hm : h ∈ r.headers) (hi : identity fixed h = true) (hp : h ∉ pass) :
    h ∈ (adapterCode pass fp fixed ch act d g r).upstreamRemove := by
  have hs : h ∈ strippedCode pass fp fixed ch act r := by
    simp [strippedCode, List.mem_filter, hm, hi, reserved, hp]
  unfold adapterCode apply
  cases g (toGate pass fp fixed ch act d r) with
  | decision e => exact List.mem_append_left _ hs
  | unavailable => exact hs


/-! ## Os enunciados de antes da S-0062

Como em `Adapter.lean`: cada teorema de antes, com o mesmo nome e o mesmo enunciado, provado a partir do novo, na
fonte equivalente à de antes (`Adapter.Legacy.oldAct`) e com o certificado declarado de antes, que era só o XFCC
(`decl`). -/
namespace Legacy

def xfcc : String := "x-forwarded-client-cert"

/-- O certificado declarado de antes: o XFCC montado pelo adaptador, ou nada. -/
def decl (declared : Bool) : List String := if declared then [xfcc] else []

theorem decl_sub (declared : Bool) (h : String) (hm : h ∈ decl declared) : h = xfcc := by
  cases declared <;> simp_all [decl]

def translate (fixed : List String) (certHeader : String) (r : Request) : List String :=
  PossessioFormal.Suite.Adapter.Legacy.translate fixed certHeader r

def translateCode (pass : List String) (fp : String) (fixed : List String) (ch : String) (r : Request) : List String :=
  PossessioFormal.Suite.AdapterCode.translateCode pass fp fixed ch (PossessioFormal.Suite.Adapter.Legacy.oldAct ch) r

def toGate (pass : List String) (fp : String) (fixed : List String) (ch : String) (declared : Bool) (r : Request) :
    List String :=
  PossessioFormal.Suite.AdapterCode.toGate pass fp fixed ch (PossessioFormal.Suite.Adapter.Legacy.oldAct ch) (decl declared) r

def adapterCode (pass : List String) (fp : String) (fixed : List String) (ch : String) (declared : Bool)
    (gate : List String → GateOut) (r : Request) : Verdict :=
  PossessioFormal.Suite.AdapterCode.adapterCode pass fp fixed ch (PossessioFormal.Suite.Adapter.Legacy.oldAct ch) (decl declared) gate r

theorem translateCode_nil (r : Request) (hfp : r.edge = true ∨ fp ∉ r.headers) :
    translateCode [] fp fixed ch r = translate fixed ch r :=
  PossessioFormal.Suite.AdapterCode.translateCode_nil (fp := fp) (fixed := fixed) (ch := ch) (act := PossessioFormal.Suite.Adapter.Legacy.oldAct ch) r hfp

theorem decision_is_function_of_gate_output (d d' : Bool) (g g' : List String → GateOut) (r r' : Request)
    (h : g (toGate pass fp fixed ch d r) = g' (toGate pass fp fixed ch d' r')) :
    (adapterCode pass fp fixed ch d g r).decision = (adapterCode pass fp fixed ch d' g' r').decision :=
  PossessioFormal.Suite.AdapterCode.decision_is_function_of_gate_output (pass := pass) (fp := fp) (fixed := fixed) (ch := ch)
    (act := PossessioFormal.Suite.Adapter.Legacy.oldAct ch) (decl d) (decl d') g g' r r' h

theorem gate_unavailable_fails_closed (d : Bool) (g : List String → GateOut) (r : Request)
    (h : g (toGate pass fp fixed ch d r) = .unavailable) :
    (adapterCode pass fp fixed ch d g r).forward = false ∧ (adapterCode pass fp fixed ch d g r).status = 503 ∧
      (adapterCode pass fp fixed ch d g r).mode = none :=
  PossessioFormal.Suite.AdapterCode.gate_unavailable_fails_closed (pass := pass) (fp := fp) (fixed := fixed) (ch := ch)
    (act := PossessioFormal.Suite.Adapter.Legacy.oldAct ch) (decl d) g r h

theorem identity_reaches_gate_only_if_pass (r : Request) (h : String) (hm : h ∈ translateCode pass fp fixed ch r) :
    identity fixed h = false ∨ h ∈ pass :=
  PossessioFormal.Suite.AdapterCode.identity_reaches_gate_only_if_pass (pass := pass) (fp := fp) (fixed := fixed) (ch := ch)
    (act := PossessioFormal.Suite.Adapter.Legacy.oldAct ch) r h hm

theorem cert_to_gate_only_from_edge (d : Bool) (r : Request) (h : String) (hm : h ∈ toGate pass fp fixed ch d r)
    (hc : isCert ch h = true) : r.edge = true ∧ (r.certDeclared = false ∨ h = xfcc) :=
  let k := PossessioFormal.Suite.AdapterCode.cert_to_gate_only_from_edge (pass := pass) (fp := fp) (fixed := fixed) (ch := ch)
    (act := PossessioFormal.Suite.Adapter.Legacy.oldAct ch) (decl d) r h hm hc
  ⟨k.1, k.2.elim (fun a => Or.inl a.1) (fun hd => Or.inr (decl_sub d h hd))⟩

theorem fingerprint_only_from_edge (d : Bool) (r : Request) (hfx : fp ≠ xfcc) (hm : fp ∈ toGate pass fp fixed ch d r) :
    r.edge = true :=
  PossessioFormal.Suite.AdapterCode.fingerprint_only_from_edge (pass := pass) (fp := fp) (fixed := fixed) (ch := ch)
    (act := PossessioFormal.Suite.Adapter.Legacy.oldAct ch) (decl d) r (fun hd => hfx (decl_sub d fp hd)) hm

theorem xfcc_stripped_unless_kept (d : Bool) (g : List String → GateOut) (r : Request) (hk : keepCert r = false) :
    xfcc ∈ (adapterCode pass fp fixed ch d g r).upstreamRemove :=
  PossessioFormal.Suite.AdapterCode.cert_family_stripped_unless_kept (pass := pass) (fp := fp) (fixed := fixed) (ch := ch)
    (act := PossessioFormal.Suite.Adapter.Legacy.oldAct ch) (decl d) g r xfcc (by simp [xfcc, certFamily]) hk

theorem identity_stripped_before_backend (d : Bool) (g : List String → GateOut) (r : Request) (h : String)
    (hm : h ∈ r.headers) (hi : identity fixed h = true) (hp : h ∉ pass) :
    h ∈ (adapterCode pass fp fixed ch d g r).upstreamRemove :=
  PossessioFormal.Suite.AdapterCode.identity_stripped_before_backend (pass := pass) (fp := fp) (fixed := fixed) (ch := ch)
    (act := PossessioFormal.Suite.Adapter.Legacy.oldAct ch) (decl d) g r h hm hi hp

end Legacy

end PossessioFormal.Suite.AdapterCode
