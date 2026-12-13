-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Criptografia híbrida pós-quântica (S-0057, BK-PQ01..PQ06, ST-730..ST-738)

Três regras de `go/internal/pqc`, modeladas sem a matemática das primitivas (cada metade da assinatura e cada
grupo de TLS é só "vale" ou "não vale"):

* assinatura composta (RFC 10073): vale só se a metade ML-DSA **e** a metade Ed25519 valem; quem quebra uma
  só das duas não forja (BK-PQ02);
* o algoritmo é o do tipo da chave, nunca o que o artefato declara (BK-PQ03), e a catraca: depois do primeiro
  checkpoint composto válido, ou com `RequireHybrid`, nenhuma assinatura clássica passa (BK-PQ04);
* TLS estrito entre componentes: o handshake só termina com grupo híbrido (BK-PQ01, BK-PQ04).
-/
namespace PossessioFormal.Suite.PqHybrid

/-- Tipo da chave de verificação: Ed25519 legada ou composta. -/
inductive KeyKind | classic | hybrid
  deriving DecidableEq

/-- Uma assinatura como o verificador a vê: quais metades conferem com a chave. -/
structure Sig where
  edOk : Bool   -- a metade Ed25519 (ou a assinatura inteira, se clássica) confere
  mlOk : Bool   -- a metade ML-DSA confere (falso se a assinatura não tem essa metade)

/-- Verificação presa à chave: o tipo da chave escolhe a regra. -/
def verify : KeyKind → Sig → Bool
  | .classic, s => s.edOk
  | .hybrid,  s => s.edOk && s.mlOk

/-- Com chave composta, só vale se as duas metades valem. -/
theorem hybrid_needs_both (s : Sig) : verify .hybrid s = true ↔ s.edOk = true ∧ s.mlOk = true := by
  simp [verify]

/-- Quem quebrou o Ed25519 (forja a metade clássica) mas não o ML-DSA não passa numa chave composta. -/
theorem ed_break_alone_fails (s : Sig) (h : s.mlOk = false) : verify .hybrid s = false := by
  simp [verify, h]

/-- E quem quebrou o ML-DSA mas não o Ed25519 também não passa. -/
theorem ml_break_alone_fails (s : Sig) (h : s.edOk = false) : verify .hybrid s = false := by
  simp [verify, h]

/-- Estado da catraca de um fluxo (trilha, cadeia de checkpoints). -/
structure Ratchet where
  requireHybrid : Bool
  seen : Bool

def Ratchet.allow (r : Ratchet) : KeyKind → Bool
  | .hybrid  => true
  | .classic => !(r.requireHybrid || r.seen)

/-- Um passo: só confere se a catraca permite; se conferiu com chave composta, a catraca anda. -/
def step (r : Ratchet) (k : KeyKind) (s : Sig) : Bool × Ratchet :=
  if r.allow k && verify k s then
    (true, { r with seen := r.seen || decide (k = .hybrid) })
  else (false, r)

/-- A catraca só anda para a frente: `seen` nunca volta a falso. -/
theorem step_monotone (r : Ratchet) (k : KeyKind) (s : Sig) : r.seen = true → (step r k s).2.seen = true := by
  intro h; unfold step; split <;> simp [h]

/-- Depois de um composto aceito, qualquer clássico é recusado, mesmo com assinatura Ed25519 perfeita. -/
theorem no_classical_after_hybrid (r : Ratchet) (s t : Sig) (h : (step r .hybrid s).1 = true) :
    (step (step r .hybrid s).2 .classic t).1 = false := by
  unfold step at *
  by_cases hv : verify .hybrid s = true
  · simp [Ratchet.allow, hv]
  · simp [Ratchet.allow, hv] at h

/-- Com `requireHybrid`, nenhum clássico passa em nenhum ponto. -/
theorem require_hybrid_refuses_classical (r : Ratchet) (h : r.requireHybrid = true) (t : Sig) :
    (step r .classic t).1 = false := by
  simp [step, Ratchet.allow, h]

/-- Em qualquer sequência de checkpoints, a catraca nunca volta. -/
theorem run_monotone (xs : List (KeyKind × Sig)) : ∀ r : Ratchet, r.seen = true →
    (xs.foldl (fun st x => (step st x.1 x.2).2) r).seen = true := by
  induction xs with
  | nil => intro r h; simpa using h
  | cons x xs ih => intro r h; exact ih _ (step_monotone r x.1 x.2 h)

/-- Grupos de troca de chaves do TLS que o modelo distingue. -/
inductive Group | x25519mlkem768 | secp256r1mlkem768 | secp384r1mlkem1024 | x25519 | p256 | p384 | none
  deriving DecidableEq

def hybrid : Group → Bool
  | .x25519mlkem768 | .secp256r1mlkem768 | .secp384r1mlkem1024 => true
  | _ => false

/-- A conferência estrita depois do handshake (`VerifyConnection` de `pqc.Strict`). -/
def strictAccepts (g : Group) : Bool := hybrid g

/-- Nenhum grupo clássico passa na conferência estrita, qualquer que seja a configuração que o negociou. -/
theorem strict_refuses_classical (g : Group) (h : hybrid g = false) : strictAccepts g = false := by
  simpa [strictAccepts] using h

/-- Todo grupo aceito pela conferência estrita é híbrido. -/
theorem strict_only_hybrid (g : Group) (h : strictAccepts g = true) : hybrid g = true := by
  simpa [strictAccepts] using h

end PossessioFormal.Suite.PqHybrid
