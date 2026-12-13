-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# EdgeCert: aceitação do certificado do cliente no gate (BK-EX10..EX19) e patch virtual do WAF (BK-EX50..EX59)

Dois modelos pequenos do endurecimento da borda.

**Certificado do cliente.** A decisão segue o código em duas fases: `preParse` só olha tamanhos (cada DER e a
soma da cadeia) e roda antes de qualquer parse; `accept` exige a pré-checagem e depois profundidade, número de
SANs e de extensões, algoritmo de chave, algoritmo de assinatura, nenhuma extensão crítica desconhecida e a
âncora emitida pela CA de aparelhos. Não existe pool do sistema no modelo: sem a CA de aparelhos, nada passa.
`issuedByDeviceCA` é o resultado de `x509.Verify` contra o pool da CA de aparelhos e entra como axioma; o
parser x509 não é modelado.

**Patch virtual do WAF.** A decisão base do WAF é um predicado de bloqueio; cada pacote de patch é assinado,
tem número de série, emissão e vencimento (no máximo 14 dias), modo `monitor` ou `enforce` e regras que só
podem ter ação `deny` (o formato recusa `allow`, `pass`, `ctl` e `SecRuleRemove*`). Um pacote só soma motivos
de bloqueio, então nenhum patch libera o que a base bloqueia. O Coraza não é modelado: `base` e `hits` são
entradas.
-/
namespace PossessioFormal.Suite.EdgeCert

/-! ## Certificado do cliente (BK-EX10..EX19) -/

structure Limits where
  maxCertDer : Nat
  maxChainDer : Nat
  maxDepth : Nat
  maxSans : Nat
  maxExtensions : Nat

/-- `L' ≤ L` campo a campo: `L'` é igual ou mais apertado que `L`. -/
def Limits.le (L' L : Limits) : Prop :=
  L'.maxCertDer ≤ L.maxCertDer ∧ L'.maxChainDer ≤ L.maxChainDer ∧ L'.maxDepth ≤ L.maxDepth ∧
  L'.maxSans ≤ L.maxSans ∧ L'.maxExtensions ≤ L.maxExtensions

inductive Alg where
  | ecdsaP256 | ecdsaP384 | ed25519 | rsa (bits : Nat) | other
  deriving DecidableEq, Repr

inductive SigAlg where
  | ecdsaSha256 | ecdsaSha384 | rsaSha256 | rsaSha384 | rsaPssSha256 | sha1 | md5 | other
  deriving DecidableEq, Repr

/-- Certificado abstrato: só o que a política olha. -/
structure Cert where
  derLen : Nat
  sans : Nat
  extensions : Nat
  alg : Alg
  sigAlg : SigAlg
  unknownCritical : Bool
  /-- `x509.Verify` contra o pool da CA de aparelhos (axioma do modelo) -/
  issuedByDeviceCA : Bool

/-- Folha e intermediárias, da folha para cima; a raiz não entra. -/
structure Chain where
  leaf : Cert
  inters : List Cert

def Chain.certs (ch : Chain) : List Cert := ch.leaf :: ch.inters

def Chain.chainDer (ch : Chain) : Nat := (ch.certs.map (·.derLen)).sum

/-- Número de certificados abaixo da raiz. -/
def Chain.depth (ch : Chain) : Nat := ch.certs.length

/-- O certificado mais alto da cadeia, o que precisa ter sido emitido pela CA de aparelhos. -/
def Chain.anchor (ch : Chain) : Cert := ch.inters.getLast?.getD ch.leaf

/-- Folha: só ECDSA P-256 ou P-384. -/
def leafAlgOk : Alg → Bool
  | .ecdsaP256 | .ecdsaP384 => true
  | _ => false

/-- CA na cadeia: ECDSA P-256/P-384 ou RSA de 2048 a 4096 bits (`keyAllowed` em `go/server/clientcert.go`).
`ed25519` é recusado. -/
def caAlgOk : Alg → Bool
  | .ecdsaP256 | .ecdsaP384 => true
  | .rsa b => decide (2048 ≤ b) && decide (b ≤ 4096)
  | _ => false

/-- Assinatura nunca SHA-1, MD5 nem desconhecida. -/
def sigAlgOk : SigAlg → Bool
  | .sha1 | .md5 | .other => false
  | _ => true

def certOk (L : Limits) (algOk : Alg → Bool) (c : Cert) : Bool :=
  decide (c.sans ≤ L.maxSans) && decide (c.extensions ≤ L.maxExtensions) && algOk c.alg && sigAlgOk c.sigAlg &&
    !c.unknownCritical

/-- Fase 1, antes do parse: só tamanhos. -/
def preParse (L : Limits) (ch : Chain) : Bool :=
  ch.certs.all (fun c => decide (c.derLen ≤ L.maxCertDer)) && decide (ch.chainDer ≤ L.maxChainDer)

/-- Fase 2: a pré-checagem e o resto da política. -/
def accept (L : Limits) (ch : Chain) : Bool :=
  preParse L ch && decide (ch.depth ≤ L.maxDepth) && certOk L leafAlgOk ch.leaf && ch.inters.all (certOk L caAlgOk) &&
    ch.anchor.issuedByDeviceCA

theorem leafAlgOk_caAlgOk {a : Alg} (h : leafAlgOk a = true) : caAlgOk a = true := by
  cases a <;> simp_all [leafAlgOk, caAlgOk]

/-- Aceitação implica pré-checagem: a recusa por tamanho vem antes de parsear (BK-EX11). -/
theorem accept_implies_preParse {L : Limits} {ch : Chain} (h : accept L ch = true) : preParse L ch = true := by
  simp only [accept, Bool.and_eq_true] at h
  exact h.1.1.1.1

theorem preParse_false_rejects {L : Limits} {ch : Chain} (h : preParse L ch = false) : accept L ch = false := by
  simp [accept, h]

/-- Todo certificado de uma cadeia aceita cumpre a política de CA (a da folha é mais estrita). -/
theorem accept_every_cert_ok {L : Limits} {ch : Chain} (h : accept L ch = true) :
    ∀ c ∈ ch.certs, certOk L caAlgOk c = true := by
  simp only [accept, Bool.and_eq_true, List.all_eq_true] at h
  obtain ⟨⟨⟨⟨_, _⟩, hleaf⟩, hint⟩, _⟩ := h
  intro c hc
  simp only [Chain.certs, List.mem_cons] at hc
  rcases hc with rfl | hc
  · simp only [certOk, Bool.and_eq_true] at hleaf ⊢
    exact ⟨⟨⟨⟨hleaf.1.1.1.1, hleaf.1.1.1.2⟩, leafAlgOk_caAlgOk hleaf.1.1.2⟩, hleaf.1.2⟩, hleaf.2⟩
  · exact hint c hc

theorem cert_der_too_large_rejected {L : Limits} {ch : Chain} {c : Cert} (hc : c ∈ ch.certs)
    (hl : L.maxCertDer < c.derLen) : accept L ch = false := by
  apply preParse_false_rejects
  simp only [preParse, Bool.and_eq_false_iff, List.all_eq_false]
  left
  exact ⟨c, hc, by simp; omega⟩

theorem chain_der_too_large_rejected {L : Limits} {ch : Chain} (hl : L.maxChainDer < ch.chainDer) :
    accept L ch = false := by
  apply preParse_false_rejects
  have : decide (ch.chainDer ≤ L.maxChainDer) = false := by simp; omega
  simp [preParse, this]

theorem chain_too_deep_rejected {L : Limits} {ch : Chain} (hl : L.maxDepth < ch.depth) : accept L ch = false := by
  cases h : accept L ch
  · rfl
  · simp only [accept, Bool.and_eq_true, decide_eq_true_eq] at h
    omega

theorem too_many_sans_rejected {L : Limits} {ch : Chain} {c : Cert} (hc : c ∈ ch.certs) (hl : L.maxSans < c.sans) :
    accept L ch = false := by
  cases h : accept L ch
  · rfl
  · have := accept_every_cert_ok h c hc
    simp only [certOk, Bool.and_eq_true, decide_eq_true_eq] at this
    omega

theorem too_many_extensions_rejected {L : Limits} {ch : Chain} {c : Cert} (hc : c ∈ ch.certs)
    (hl : L.maxExtensions < c.extensions) : accept L ch = false := by
  cases h : accept L ch
  · rfl
  · have := accept_every_cert_ok h c hc
    simp only [certOk, Bool.and_eq_true, decide_eq_true_eq] at this
    omega

theorem unknown_critical_rejected {L : Limits} {ch : Chain} {c : Cert} (hc : c ∈ ch.certs)
    (hu : c.unknownCritical = true) : accept L ch = false := by
  cases h : accept L ch
  · rfl
  · have := accept_every_cert_ok h c hc
    simp [certOk, hu] at this

/-- Sem a âncora na CA de aparelhos nunca aceita: não há pool do sistema (BK-EX12). -/
theorem no_device_ca_anchor_rejected {L : Limits} {ch : Chain} (h : ch.anchor.issuedByDeviceCA = false) :
    accept L ch = false := by
  simp [accept, h]

/-- Assinatura SHA-1, MD5 ou desconhecida em qualquer posição da cadeia recusa. -/
theorem weak_signature_rejected {L : Limits} {ch : Chain} {c : Cert} (hc : c ∈ ch.certs)
    (hw : c.sigAlg = .sha1 ∨ c.sigAlg = .md5 ∨ c.sigAlg = .other) : accept L ch = false := by
  cases h : accept L ch
  · rfl
  · have := accept_every_cert_ok h c hc
    rcases hw with hw | hw | hw <;> simp [certOk, sigAlgOk, hw] at this

/-- RSA com menos de 2048 bits em qualquer posição da cadeia recusa. -/
theorem weak_rsa_rejected {L : Limits} {ch : Chain} {c : Cert} {b : Nat} (hc : c ∈ ch.certs) (ha : c.alg = .rsa b)
    (hb : b < 2048) : accept L ch = false := by
  cases h : accept L ch
  · rfl
  · have := accept_every_cert_ok h c hc
    simp only [certOk, Bool.and_eq_true, ha, caAlgOk, decide_eq_true_eq] at this
    omega

/-- RSA acima de 4096 bits também recusa: o custo de verificar fica limitado (`keyAllowed`). -/
theorem huge_rsa_rejected {L : Limits} {ch : Chain} {c : Cert} {b : Nat} (hc : c ∈ ch.certs) (ha : c.alg = .rsa b)
    (hb : 4096 < b) : accept L ch = false := by
  cases h : accept L ch
  · rfl
  · have := accept_every_cert_ok h c hc
    simp only [certOk, Bool.and_eq_true, ha, caAlgOk, decide_eq_true_eq] at this
    omega

/-- `ed25519` é recusado em qualquer posição: a spec de aparelhos não usa. -/
theorem ed25519_rejected {L : Limits} {ch : Chain} {c : Cert} (hc : c ∈ ch.certs) (ha : c.alg = .ed25519) :
    accept L ch = false := by
  cases h : accept L ch
  · rfl
  · have := accept_every_cert_ok h c hc
    simp [certOk, ha, caAlgOk] at this

/-- A folha aceita é ECDSA P-256 ou P-384 (RSA na folha é recusado mesmo com 4096 bits). -/
theorem accepted_leaf_is_ecdsa {L : Limits} {ch : Chain} (h : accept L ch = true) :
    ch.leaf.alg = .ecdsaP256 ∨ ch.leaf.alg = .ecdsaP384 := by
  simp only [accept, certOk, Bool.and_eq_true] at h
  have hl := h.1.1.2.1.1.2
  cases ha : ch.leaf.alg <;> simp_all [leafAlgOk]

theorem certOk_mono {L' L : Limits} (hle : L'.le L) {f : Alg → Bool} {c : Cert} (h : certOk L' f c = true) :
    certOk L f c = true := by
  obtain ⟨_, _, _, hs, he⟩ := hle
  simp only [certOk, Bool.and_eq_true, decide_eq_true_eq] at h ⊢
  exact ⟨⟨⟨⟨by omega, by omega⟩, h.1.1.2⟩, h.1.2⟩, h.2⟩

/-- Apertar limites nunca aceita mais: o que passa com `L'` passa com qualquer `L` mais folgado. -/
theorem tighter_limits_accept_less {L' L : Limits} (hle : L'.le L) {ch : Chain} (h : accept L' ch = true) :
    accept L ch = true := by
  have hle' := hle
  obtain ⟨hc, hd, hp, _, _⟩ := hle'
  simp only [accept, preParse, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at h ⊢
  obtain ⟨⟨⟨⟨⟨hall, hsum⟩, hdep⟩, hleaf⟩, hint⟩, ha⟩ := h
  exact ⟨⟨⟨⟨⟨fun c hm => by have := hall c hm; omega, by omega⟩, by omega⟩, certOk_mono hle hleaf⟩,
    fun c hm => certOk_mono hle (hint c hm)⟩, ha⟩

/-- A decisão do gate depois do `x509.Verify`: a cadeia que ele construiu até a âncora (`verifiedDepth`, a mais
curta, sem contar a raiz autoassinada) também tem de caber em `maxDepth`. A cadeia apresentada pode ser curta e a
construída, longa: uma intermediária que a CA de aparelhos emitiu por baixo de outra. -/
def acceptVerified (L : Limits) (ch : Chain) (verifiedDepth : Nat) : Bool :=
  accept L ch && decide (verifiedDepth ≤ L.maxDepth)

/-- Tudo o que vale para `accept` vale para a decisão depois do `x509.Verify`. -/
theorem acceptVerified_accept {L : Limits} {ch : Chain} {d : Nat} (h : acceptVerified L ch d = true) :
    accept L ch = true := by
  simp only [acceptVerified, Bool.and_eq_true] at h
  exact h.1

theorem verified_too_deep_rejected {L : Limits} {ch : Chain} {d : Nat} (hd : L.maxDepth < d) :
    acceptVerified L ch d = false := by
  have : decide (d ≤ L.maxDepth) = false := by simp; omega
  simp [acceptVerified, this]

/-! ### Motivo da recusa

O motivo que `ClientCertPolicy.Check` devolve, na ordem do código: tamanhos antes do parse (folha vazia, um
certificado grande demais, a soma passando do limite ao somar as intermediárias, profundidade apresentada), forma
da folha e de cada intermediária (algoritmo da chave ou da assinatura, extensão crítica desconhecida, extensões,
SANs), `x509.Verify` e a profundidade da cadeia verificada. A decisão continua sendo `acceptVerified`: o motivo só
diz qual regra recusou. -/

inductive CertReason where
  | malformed | tooLarge | chainTooLarge | chainTooDeep | algorithm | unknownCritical | tooManyExtensions
  | tooManySans | untrusted
  deriving DecidableEq, Repr

def shapeReason (L : Limits) (algOk : Alg → Bool) (c : Cert) : Option CertReason :=
  if !(algOk c.alg && sigAlgOk c.sigAlg) then some .algorithm
  else if c.unknownCritical then some .unknownCritical
  else if L.maxExtensions < c.extensions then some .tooManyExtensions
  else if L.maxSans < c.sans then some .tooManySans
  else none

/-- Os tamanhos das intermediárias, somando a partir de `total` (a folha). -/
def sizeReason (L : Limits) : Nat → List Cert → Option CertReason
  | _, [] => none
  | total, c :: cs =>
    if L.maxCertDer < c.derLen then some .tooLarge
    else if L.maxChainDer < total + c.derLen then some .chainTooLarge
    else sizeReason L (total + c.derLen) cs

def firstReason (L : Limits) (ch : Chain) (d : Nat) : CertReason :=
  if ch.leaf.derLen = 0 then .malformed
  else if L.maxCertDer < ch.leaf.derLen then .tooLarge
  else match sizeReason L ch.leaf.derLen ch.inters with
  | some r => r
  | none =>
    if L.maxDepth < ch.depth then .chainTooDeep
    else match (shapeReason L leafAlgOk ch.leaf).orElse (fun _ => (ch.inters.map (shapeReason L caAlgOk)).reduceOption.head?) with
    | some r => r
    | none =>
      if !ch.anchor.issuedByDeviceCA then .untrusted
      else if L.maxDepth < d then .chainTooDeep
      else .chainTooLarge

/-- O motivo da recusa; `none` quando a cadeia é aceita. -/
def refusal (L : Limits) (ch : Chain) (d : Nat) : Option CertReason :=
  if acceptVerified L ch d then none else some (firstReason L ch d)

/-- O motivo não muda a decisão: não há motivo exatamente quando `acceptVerified` aceita. -/
theorem refusal_none_iff (L : Limits) (ch : Chain) (d : Nat) : refusal L ch d = none ↔ acceptVerified L ch d = true := by
  unfold refusal; split <;> simp_all

/-! ## Patch virtual do WAF (BK-EX50..EX59) -/

namespace Waf

/-- Ações que o formato conhece; só `deny` é admitida. `ruleRemove` = `SecRuleRemove*`. -/
inductive Action where
  | deny | allow | pass | ctl | ruleRemove
  deriving DecidableEq, Repr

structure Rule (Req : Type) where
  action : Action
  hits : Req → Bool

def admissible {Req : Type} (r : Rule Req) : Bool := r.action == .deny

inductive WMode where
  | monitor | enforce
  deriving DecidableEq, Repr

structure Pkg (Req : Type) where
  serial : Nat
  issuedAt : Nat
  expiresAt : Nat
  rules : List (Rule Req)
  mode : WMode
  sigOk : Bool
  /-- O conteúdo assinado (o digest do payload em `vpatch.Verify`); só a releitura olha para ele. -/
  digest : Nat := 0

def maxValidity : Nat := 14 * 86_400

/-- Folga de relógio para `issuedAt` no futuro (`vpatch.ClockSkew`, 5 minutos). -/
def clockSkew : Nat := 300

/-- Admissão na carga: assinatura, série estritamente maior, ainda no prazo, prazo de até 14 dias, só `deny`; e,
como em `vpatch.Verify`, prazo positivo e emissão não mais que `clockSkew` no futuro. -/
def admit {Req : Type} (lastSerial now : Nat) (p : Pkg Req) : Bool :=
  p.sigOk && decide (lastSerial < p.serial) && decide (now < p.expiresAt) &&
    decide (p.expiresAt ≤ p.issuedAt + maxValidity) && p.rules.all admissible &&
    decide (p.issuedAt < p.expiresAt) && decide (p.issuedAt ≤ now + clockSkew)

/-- A parte da admissão que não depende da série nem do relógio; é o que vale para um pacote já carregado. -/
def Pkg.valid {Req : Type} (p : Pkg Req) : Bool :=
  p.sigOk && decide (p.expiresAt ≤ p.issuedAt + maxValidity) && p.rules.all admissible

/-- O pacote acrescenta um bloqueio: válido, em `enforce`, no prazo e com uma regra que casa. -/
def Pkg.enforces {Req : Type} (now : Nat) (req : Req) (p : Pkg Req) : Bool :=
  p.valid && p.mode == .enforce && decide (now < p.expiresAt) && p.rules.any (·.hits req)

/-- `true` = bloqueia. -/
def blocks {Req : Type} (base : Req → Bool) (pkgs : List (Pkg Req)) (now : Nat) (req : Req) : Bool :=
  base req || pkgs.any (·.enforces now req)

section
variable {Req : Type} {base : Req → Bool} {pkgs ps : List (Pkg Req)} {now last : Nat} {req : Req}

theorem admit_valid {p : Pkg Req} (h : admit last now p = true) : p.valid = true := by
  simp only [admit, Pkg.valid, Bool.and_eq_true] at h ⊢
  exact ⟨⟨h.1.1.1.1.1.1, h.1.1.1.2⟩, h.1.1.2⟩

/-- Só aperta: nenhum pacote libera o que a base bloqueia (BK-EX51). -/
theorem base_block_kept (pkgs : List (Pkg Req)) (h : base req = true) : blocks base pkgs now req = true := by
  simp [blocks, h]

/-- Acrescentar um pacote nunca desfaz um bloqueio. -/
theorem adding_package_never_unblocks (p : Pkg Req) (h : blocks base ps now req = true) :
    blocks base (p :: ps) now req = true := by
  simp only [blocks, Bool.or_eq_true, List.any_cons] at h ⊢
  rcases h with h | h
  · exact Or.inl h
  · exact Or.inr (by simp [h])

/-- Pacote em `monitor` não tem efeito na decisão. -/
theorem monitor_package_inert (p : Pkg Req) (hm : p.mode = .monitor) :
    blocks base (p :: ps) now req = blocks base ps now req := by
  have : (p.mode == .enforce) = false := by rw [hm]; rfl
  simp [blocks, Pkg.enforces, this]

/-- Só `monitor`: a decisão é a da base, nada além (BK-EX53). -/
theorem monitor_never_blocks_beyond_base (hm : ∀ p ∈ pkgs, p.mode = .monitor) :
    blocks base pkgs now req = base req := by
  induction pkgs with
  | nil => simp [blocks]
  | cons p ps ih =>
    rw [monitor_package_inert p (hm p (by simp))]
    exact ih (fun q hq => hm q (by simp [hq]))

/-- Pacote vencido não tem efeito (BK-EX54). -/
theorem expired_package_inert (p : Pkg Req) (he : p.expiresAt ≤ now) :
    blocks base (p :: ps) now req = blocks base ps now req := by
  have : decide (now < p.expiresAt) = false := by simp; omega
  simp [blocks, Pkg.enforces, this]

/-- Pacote que não seria admitido (assinatura, prazo ou regra) não tem efeito, mesmo se estiver na lista. -/
theorem invalid_package_inert (p : Pkg Req) (hv : p.valid = false) :
    blocks base (p :: ps) now req = blocks base ps now req := by
  simp [blocks, Pkg.enforces, hv]

/-- Todo bloqueio vem da base ou de uma regra `deny` de um pacote válido, em `enforce` e no prazo. -/
theorem block_has_reason (h : blocks base pkgs now req = true) :
    base req = true ∨ ∃ p ∈ pkgs, p.valid = true ∧ p.mode = .enforce ∧ now < p.expiresAt ∧
      ∃ r ∈ p.rules, r.action = .deny ∧ r.hits req = true := by
  simp only [blocks, Bool.or_eq_true, List.any_eq_true] at h
  rcases h with h | ⟨p, hp, he⟩
  · exact Or.inl h
  · right
    simp only [Pkg.enforces, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, List.any_eq_true] at he
    obtain ⟨⟨⟨hv, hm⟩, ht⟩, r, hr, hh⟩ := he
    have hva := hv
    simp only [Pkg.valid, Bool.and_eq_true, List.all_eq_true] at hva
    have hd := hva.2 r hr
    simp only [admissible, beq_iff_eq] at hd
    exact ⟨p, hp, hv, hm, ht, r, hr, hd, hh⟩

/-- O carregador relê a cada ciclo o pacote que já aceitou: série igual à última passa se o conteúdo é o mesmo
(`lastDigest`, o digest do último aceito) e todo o resto passa (BK-EX58, "equal is a re-read"). Série igual com
outro conteúdo é `vpatch.SERIAL_CONFLICT`. `admit` é a primeira admissão; `loadable` é o que `PatchLoader.Load`
aceita. -/
def loadable {Req : Type} (last lastDigest now : Nat) (p : Pkg Req) : Bool :=
  admit last now p || (decide (p.serial = last) && decide (p.digest = lastDigest) && admit (last - 1) now p)

/-- O carregador nunca aceita série menor que a última: a releitura é da mesma série. -/
theorem loadable_never_lower {p : Pkg Req} (h : loadable last d now p = true) : last ≤ p.serial := by
  simp only [loadable, admit, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
  omega

/-- O que o carregador aceita é válido (assinatura, prazo de até 14 dias, só `deny`). -/
theorem loadable_valid {p : Pkg Req} (h : loadable last d now p = true) : p.valid = true := by
  simp only [loadable, Bool.or_eq_true, Bool.and_eq_true] at h
  rcases h with h | ⟨_, h⟩ <;> exact admit_valid h

/-- A mesma série com outro conteúdo é recusada: a série não troca as regras em vigor sem subir. -/
theorem same_serial_other_content_refused {p : Pkg Req} (hs : p.serial = last) (hd : p.digest ≠ d) :
    loadable last d now p = false := by
  have h1 : decide (last < p.serial) = false := by simp; omega
  simp [loadable, admit, h1, hd]

/-- Na releitura, o pacote aceito é o mesmo conteúdo do último aceito, ou uma série nova. -/
theorem loadable_same_or_newer {p : Pkg Req} (h : loadable last d now p = true) :
    last < p.serial ∨ (p.serial = last ∧ p.digest = d) := by
  simp only [loadable, admit, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with h | ⟨⟨h1, h2⟩, _⟩
  · exact Or.inl h.1.1.1.1.1.2
  · exact Or.inr ⟨h1, h2⟩

/-- Rollback recusado: série igual ou menor que a última aceita (BK-EX55). -/
theorem rollback_refused {p : Pkg Req} (hs : p.serial ≤ last) : admit last now p = false := by
  have : decide (last < p.serial) = false := by simp; omega
  simp [admit, this]

/-- Uma regra que não é `deny` recusa o pacote inteiro (BK-EX52). -/
theorem non_deny_rule_rejects_package {p : Pkg Req} {r : Rule Req} (hr : r ∈ p.rules) (ha : r.action ≠ .deny) :
    admit last now p = false := by
  have : p.rules.all admissible = false := by
    simp only [List.all_eq_false]
    exact ⟨r, hr, by simp [admissible, ha]⟩
  simp [admit, this]

/-- Assinatura inválida recusa (BK-EX50). -/
theorem bad_signature_refused {p : Pkg Req} (hs : p.sigOk = false) : admit last now p = false := by
  simp [admit, hs]

/-- Pacote já vencido na carga é recusado. -/
theorem expired_at_load_refused {p : Pkg Req} (he : p.expiresAt ≤ now) : admit last now p = false := by
  have : decide (now < p.expiresAt) = false := by simp; omega
  simp [admit, this]

/-- Pacote admitido vale no máximo 14 dias depois da emissão. -/
theorem admitted_validity_at_most_14_days {p : Pkg Req} (h : admit last now p = true) :
    p.expiresAt ≤ p.issuedAt + maxValidity := by
  simp only [admit, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.1.1.1.2

/-- Pacote com emissão mais de 5 minutos no futuro é recusado. -/
theorem issued_in_future_refused {p : Pkg Req} (hf : now + clockSkew < p.issuedAt) : admit last now p = false := by
  have : decide (p.issuedAt ≤ now + clockSkew) = false := by simp; omega
  simp [admit, this]

end

end Waf

end PossessioFormal.Suite.EdgeCert
