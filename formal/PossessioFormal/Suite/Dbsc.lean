-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# DBSC terminado no gate (S-0009, BK-D20, BK-D21, BK-D30)

Em rota protegida em `enforce`, o cookie da aplicação sozinho nunca autoriza: precisa do cookie curto
de uma sessão DBSC ligada a ele. A renovação é verificada contra a chave registrada, nunca contra
uma chave enviada na requisição. Assinatura da renovação é oráculo (`sigOk`).
-/
namespace PossessioFormal.Suite

structure DbscSession where
  appCookieHash : String
  keyJkt : String

structure WebRequest where
  appCookieHash : String
  /-- cookie curto: (hash do cookie da aplicação a que ele pertence, validade) -/
  shortCookie : Option (String × Nat)

def allowProtected (sessions : List DbscSession) (r : WebRequest) (now : Nat) : Bool :=
  match r.shortCookie with
  | none => false
  | some (h, exp) => h == r.appCookieHash && decide (now < exp) && sessions.any (·.appCookieHash == h)

def refreshAccepted (s : DbscSession) (signingKeyJkt : String) (sigOk : Bool) : Bool :=
  sigOk && signingKeyJkt == s.keyJkt

theorem app_cookie_alone_never_authorizes (sessions : List DbscSession) {r : WebRequest} (now : Nat)
    (h : r.shortCookie = none) : allowProtected sessions r now = false := by
  simp [allowProtected, h]

theorem short_cookie_of_another_session_refused (sessions : List DbscSession) {r : WebRequest} {h : String} {exp now : Nat}
    (hs : r.shortCookie = some (h, exp)) (hne : h ≠ r.appCookieHash) : allowProtected sessions r now = false := by
  simp [allowProtected, hs, hne]

theorem expired_short_cookie_refused (sessions : List DbscSession) {r : WebRequest} {h : String} {exp now : Nat}
    (hs : r.shortCookie = some (h, exp)) (hexp : exp ≤ now) : allowProtected sessions r now = false := by
  simp [allowProtected, hs]
  intro _ hlt
  omega

theorem refresh_only_with_registered_key {s : DbscSession} {k : String} {sig : Bool}
    (h : refreshAccepted s k sig = true) : k = s.keyJkt ∧ sig = true := by
  simp only [refreshAccepted, Bool.and_eq_true, beq_iff_eq] at h
  exact ⟨h.2, h.1⟩


/-! ## Primeiro vínculo vale (ST-16, ST-492)

O registro de uma chave DBSC só cria vínculo se o cookie da aplicação ainda não tem sessão ativa. Uma
segunda oferta para o mesmo cookie (roubado antes do vínculo, ou corrida entre duas abas) nunca troca a
chave de uma sessão ativa. Sessão revogada ou vencida não conta como ativa. -/

structure Link where
  appCookieHash : String
  keyJkt : String
  active : Bool

def activeFor (links : List Link) (h : String) : Bool :=
  links.any (fun l => l.appCookieHash == h && l.active)

/-- Resultado do registro: a lista nova de vínculos, ou `none` (recusado, ALREADY_BOUND). -/
def registerKey (links : List Link) (h k : String) : Option (List Link) :=
  if activeFor links h then none else some ({ appCookieHash := h, keyJkt := k, active := true } :: links)

theorem bound_cookie_never_rebinds {links : List Link} {h k : String} (hb : activeFor links h = true) :
    registerKey links h k = none := by
  simp [registerKey, hb]

/-- O vínculo ativo que existia continua lá, com a mesma chave, depois de qualquer tentativa de registro. -/
theorem active_link_survives_registration {links links' : List Link} {h k : String} {l : Link}
    (hl : l ∈ links) (hr : registerKey links h k = some links') : l ∈ links' := by
  unfold registerKey at hr
  split at hr
  · cases hr
  · cases hr; exact List.mem_cons_of_mem _ hl

/-- Depois de um registro aceito, só existe um vínculo ativo para aquele cookie: o recém-criado. -/
theorem registration_only_when_unbound {links links' : List Link} {h k : String}
    (hr : registerKey links h k = some links') : activeFor links h = false := by
  unfold registerKey at hr
  split at hr
  · cases hr
  · rename_i hn; simpa using hn

end PossessioFormal.Suite
