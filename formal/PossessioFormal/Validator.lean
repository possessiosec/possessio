-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Validador DPoP (spec §6) e regra anti-downgrade (BK-S1)

Modelo da decisão do validador DPoP (`go/server/dpop.go`, e o mesmo validador na integração JVM) e de
`TokenBinding.check`. Os casos de `spec/contract/validator-order-cases.json` ligam este modelo às duas
implementações. Sem verificador de nonce configurado, as implementações ignoram o claim `nonce`; o modelo
descreve o validador com o verificador configurado ou com o nonce não exigido.
O que é criptografia entra como oráculo: `sigOk` (assinatura ES256 conferida com o
`jwk` do header) e `jkt` (thumbprint desse `jwk`). As provas valem para qualquer
oráculo; a segurança da assinatura em si é hipótese (ver formal/README.md).
-/
namespace PossessioFormal

inductive Reason where
  | missing | multiple | malformed | typ | alg | jwk | signature
  | htm | htu | iat | nonce | jti | ath | jktMismatch
  deriving DecidableEq, Repr

/-- Proof já decodificado (JSON estrito); `none` no cabeçalho = JWT malformado. -/
structure Proof where
  typ : String
  alg : String
  jwkOk : Bool
  jkt : String
  sigOk : Bool
  htm : String
  htu : String
  iat : Int
  nonce : Option String
  jti : String
  ath : Option String

structure Request where
  headers : List (Option Proof)
  method : String
  htu : String
  accessToken : Option String
  expectedJkt : Option String

structure Config where
  now : Int
  maxAge : Int
  skew : Int
  requireNonce : Bool
  nonceOk : String → Bool
  hash : String → String
  norm : String → String
  jtiOk : String → Bool

/-- Pares (jkt, jti) já aceitos dentro da janela. -/
abbrev Seen := List (String × String)

def nonceAccepted (c : Config) : Option String → Bool
  | none => !c.requireNonce
  | some n => c.nonceOk n

def athAccepted (c : Config) (p : Proof) : Option String → Bool
  | none => true
  | some t => p.ath == some (c.hash t)

def jktAccepted (p : Proof) : Option String → Bool
  | none => true
  | some e => p.jkt == e

/-- Mesma ordem do código: o par (jkt, jti) só é gravado depois de todas as outras checagens. -/
def validate (c : Config) (seen : Seen) (r : Request) : Except Reason (String × Seen) :=
  match r.headers with
  | [] => .error .missing
  | [none] => .error .malformed
  | [some p] =>
    if p.typ ≠ "dpop+jwt" then .error .typ
    else if p.alg ≠ "ES256" then .error .alg
    else if !p.jwkOk then .error .jwk
    else if !p.sigOk then .error .signature
    else if p.htm ≠ r.method then .error .htm
    else if c.norm p.htu ≠ c.norm r.htu then .error .htu
    else if p.iat < c.now - c.maxAge ∨ p.iat > c.now + c.skew then .error .iat
    else if !nonceAccepted c p.nonce then .error .nonce
    else if !c.jtiOk p.jti then .error .malformed
    else if !athAccepted c p r.accessToken then .error .ath
    else if !jktAccepted p r.expectedJkt then .error .jktMismatch
    else if (p.jkt, p.jti) ∈ seen then .error .jti
    else .ok (p.jkt, (p.jkt, p.jti) :: seen)
  | _ :: _ :: _ => .error .multiple

theorem nonceAccepted_spec {c : Config} {n : Option String} (h : nonceAccepted c n = true) :
    c.requireNonce = true → ∃ m, n = some m ∧ c.nonceOk m = true := by
  intro hr; cases n with
  | none => simp [nonceAccepted, hr] at h
  | some m => exact ⟨m, rfl, h⟩

theorem athAccepted_spec {c : Config} {p : Proof} {a : Option String} (h : athAccepted c p a = true) :
    ∀ t, a = some t → p.ath = some (c.hash t) := by
  intro t ht; subst ht; simpa [athAccepted] using h

theorem jktAccepted_spec {p : Proof} {e : Option String} (h : jktAccepted p e = true) :
    ∀ x, e = some x → p.jkt = x := by
  intro x hx; subst hx; simpa [jktAccepted] using h

/-- Aceito ⇒ todas as condições da spec valem, e o estado novo só acrescenta o par do proof. -/
theorem validate_sound {c : Config} {seen seen' : Seen} {r : Request} {k : String}
    (h : validate c seen r = .ok (k, seen')) :
    ∃ p, r.headers = [some p] ∧ p.typ = "dpop+jwt" ∧ p.alg = "ES256" ∧ p.jwkOk = true ∧
      p.sigOk = true ∧ p.htm = r.method ∧ c.norm p.htu = c.norm r.htu ∧
      c.now - c.maxAge ≤ p.iat ∧ p.iat ≤ c.now + c.skew ∧
      (c.requireNonce = true → ∃ n, p.nonce = some n ∧ c.nonceOk n = true) ∧
      (∀ t, r.accessToken = some t → p.ath = some (c.hash t)) ∧
      (∀ e, r.expectedJkt = some e → p.jkt = e) ∧
      (p.jkt, p.jti) ∉ seen ∧ seen' = (p.jkt, p.jti) :: seen ∧ k = p.jkt := by
  unfold validate at h
  split at h
  · cases h
  · cases h
  · rename_i p hh
    by_cases h1 : p.typ ≠ "dpop+jwt"
    · rw [ite_eq_left h1] at h; cases h
    rw [ite_eq_right h1] at h
    by_cases h2 : p.alg ≠ "ES256"
    · rw [ite_eq_left h2] at h; cases h
    rw [ite_eq_right h2] at h
    by_cases h3 : !p.jwkOk
    · rw [ite_eq_left h3] at h; cases h
    rw [ite_eq_right h3] at h
    by_cases h4 : !p.sigOk
    · rw [ite_eq_left h4] at h; cases h
    rw [ite_eq_right h4] at h
    by_cases h5 : p.htm ≠ r.method
    · rw [ite_eq_left h5] at h; cases h
    rw [ite_eq_right h5] at h
    by_cases h6 : c.norm p.htu ≠ c.norm r.htu
    · rw [ite_eq_left h6] at h; cases h
    rw [ite_eq_right h6] at h
    by_cases h7 : p.iat < c.now - c.maxAge ∨ p.iat > c.now + c.skew
    · rw [ite_eq_left h7] at h; cases h
    rw [ite_eq_right h7] at h
    by_cases h8 : !nonceAccepted c p.nonce
    · rw [ite_eq_left h8] at h; cases h
    rw [ite_eq_right h8] at h
    by_cases h9 : !c.jtiOk p.jti
    · rw [ite_eq_left h9] at h; cases h
    rw [ite_eq_right h9] at h
    by_cases h10 : !athAccepted c p r.accessToken
    · rw [ite_eq_left h10] at h; cases h
    rw [ite_eq_right h10] at h
    by_cases h11 : !jktAccepted p r.expectedJkt
    · rw [ite_eq_left h11] at h; cases h
    rw [ite_eq_right h11] at h
    by_cases h12 : (p.jkt, p.jti) ∈ seen
    · rw [ite_eq_left h12] at h; cases h
    rw [ite_eq_right h12] at h
    cases h
    simp only [Bool.not_eq_true', Bool.not_eq_false] at *
    refine ⟨p, hh, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, nonceAccepted_spec (by simpa using h8), athAccepted_spec (by simpa using h10), jktAccepted_spec (by simpa using h11), h12, rfl, rfl⟩
    all_goals (first | omega | simp_all)
  · cases h

/-- Replay: depois de aceito, nenhum proof com o mesmo (jkt, jti) passa, com qualquer configuração. -/
theorem no_replay {c c' : Config} {seen seen' : Seen} {r r' : Request} {k : String} {p p' : Proof}
    (h : validate c seen r = .ok (k, seen')) (hp : r.headers = [some p])
    (hp' : r'.headers = [some p']) (hk : p'.jkt = p.jkt) (hj : p'.jti = p.jti) :
    ∀ x, validate c' seen' r' ≠ .ok x := by
  intro ⟨k2, s2⟩ h2
  obtain ⟨q, hq, -, -, -, -, -, -, -, -, -, -, -, -, hs, -⟩ := validate_sound h
  obtain ⟨q', hq', -, -, -, -, -, -, -, -, -, -, -, hnot, -, -⟩ := validate_sound h2
  rw [hp] at hq; rw [hp'] at hq'
  simp at hq hq'
  subst hq hq'
  apply hnot
  rw [hs, hk, hj]
  simp

/-- Quem não tem a chave (assinatura inválida) nunca chega a nonce, jti nem ao cache. -/
theorem bad_signature_rejected_early {c : Config} {seen : Seen} {r : Request} {p : Proof}
    (hp : r.headers = [some p]) (hs : p.sigOk = false) :
    ∃ e, validate c seen r = .error e ∧ e ∈ [Reason.typ, .alg, .jwk, .signature] := by
  unfold validate
  rw [hp]
  simp only
  by_cases h1 : p.typ ≠ "dpop+jwt"
  · exact ⟨_, by rw [ite_eq_left h1], by simp⟩
  rw [ite_eq_right h1]
  by_cases h2 : p.alg ≠ "ES256"
  · exact ⟨_, by rw [ite_eq_left h2], by simp⟩
  rw [ite_eq_right h2]
  by_cases h3 : (!p.jwkOk) = true
  · exact ⟨_, by rw [ite_eq_left h3], by simp⟩
  rw [ite_eq_right h3]
  have h4 : (!p.sigOk) = true := by simp [hs]
  exact ⟨_, by rw [ite_eq_left h4], by simp⟩

/-! ## Vínculo do token (BK-S1) -/

structure Cnf where
  jkt : Option String
  x5t : Option String

inductive Binding where
  | bearer | dpop | mtls | both
  deriving DecidableEq, Repr

inductive BindError where
  | downgrade | missingProof | jktMismatch | missingCertificate | certificateMismatch
  deriving DecidableEq, Repr

def checkBinding (cnf : Cnf) (schemeIsDPoP : Bool) (proofJkt presented : Option String) :
    Except BindError Binding :=
  let jktPart : Except BindError Unit :=
    match cnf.jkt with
    | none => .ok ()
    | some k =>
      if !schemeIsDPoP then .error .downgrade
      else match proofJkt with
        | none => .error .missingProof
        | some pk => if pk = k then .ok () else .error .jktMismatch
  let x5tPart : Except BindError Unit :=
    match cnf.x5t with
    | none => .ok ()
    | some x => match presented with
      | none => .error .missingCertificate
      | some px => if px = x then .ok () else .error .certificateMismatch
  match jktPart, x5tPart with
  | .error e, _ => .error e
  | .ok _, .error e => .error e
  | .ok _, .ok _ =>
    .ok (match cnf.jkt, cnf.x5t with
      | some _, some _ => .both
      | some _, none => .dpop
      | none, some _ => .mtls
      | none, none => .bearer)

/-- Token com cnf.jkt só passa com esquema DPoP e proof da mesma chave. -/
theorem jkt_bound_requires_dpop {cnf : Cnf} {s : Bool} {pj px : Option String} {k : String} {b : Binding}
    (hk : cnf.jkt = some k) (h : checkBinding cnf s pj px = .ok b) : s = true ∧ pj = some k := by
  unfold checkBinding at h
  rw [hk] at h
  cases s <;> cases pj <;> simp at h
  rename_i pk
  by_cases e : pk = k
  · exact ⟨rfl, by rw [e]⟩
  · simp [e] at h

/-- Token com cnf.x5t#S256 só passa com o mesmo certificado. -/
theorem x5t_bound_requires_certificate {cnf : Cnf} {s : Bool} {pj px : Option String} {x : String} {b : Binding}
    (hx : cnf.x5t = some x) (h : checkBinding cnf s pj px = .ok b) : px = some x := by
  unfold checkBinding at h
  rw [hx] at h
  cases px with
  | none => cases cnf.jkt <;> simp at h <;> (split at h <;> simp_all)
  | some y =>
    by_cases e : y = x
    · rw [e]
    · cases cnf.jkt <;> simp [e] at h <;> (split at h <;> simp_all)

/-- Só sai "bearer" quando o token não tem vínculo nenhum. -/
theorem bearer_only_when_unbound {cnf : Cnf} {s : Bool} {pj px : Option String}
    (h : checkBinding cnf s pj px = .ok .bearer) : cnf.jkt = none ∧ cnf.x5t = none := by
  unfold checkBinding at h
  cases hj : cnf.jkt <;> cases hx : cnf.x5t <;> simp [hj, hx] at h <;> (repeat' split at h) <;> simp_all

/--
Ponta a ponta: requisição aceita pelo validador e pelo vínculo, com token `cnf.jkt = k`,
carrega um proof com assinatura válida pela chave de thumbprint `k`, amarrado ao token (`ath`).
-/
theorem accepted_request_proves_possession {c : Config} {seen seen' : Seen} {r : Request}
    {cnf : Cnf} {k jk : String} {px : Option String} {b : Binding} {t : String}
    (hv : validate c seen r = .ok (jk, seen')) (hb : checkBinding cnf true (some jk) px = .ok b)
    (hk : cnf.jkt = some k) (ht : r.accessToken = some t) :
    ∃ p, r.headers = [some p] ∧ p.sigOk = true ∧ p.jkt = k ∧ p.ath = some (c.hash t) := by
  obtain ⟨p, hp, -, -, -, hsig, -, -, -, -, -, hath, -, -, -, hk'⟩ := validate_sound hv
  obtain ⟨-, hpj⟩ := jkt_bound_requires_dpop hk hb
  simp only [Option.some.injEq] at hpj
  exact ⟨p, hp, hsig, by rw [← hk', hpj], hath t ht⟩

end PossessioFormal
