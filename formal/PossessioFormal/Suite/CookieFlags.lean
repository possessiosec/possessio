-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Cookies do legado endurecidos na borda (S-0065, BK-CK02..CK08, ST-920..ST-922)

Modelo de `go/cookieflags.Apply` sobre um `Set-Cookie`: só os atributos, sem nome nem valor (que o pacote nunca toca).
-/
namespace PossessioFormal.Suite.CookieFlags

inductive SameSite | lax | strict | none
  deriving DecidableEq

structure Cookie where
  secure : Bool
  httpOnly : Bool
  sameSite : Option SameSite
  deriving DecidableEq

inductive Mode | off | observe | enforce
  deriving DecidableEq

structure Exempt where
  secure : Bool
  httpOnly : Bool
  sameSite : Bool

structure Policy where
  mode : Mode
  secure : Bool
  httpOnly : Bool
  sameSite : Option SameSite   -- none = keep; nunca `some .none`
  covered : Bool               -- o caminho está na lista

/-- O cookie como `enforce` o deixaria. -/
def harden (p : Policy) (e : Exempt) (c : Cookie) : Cookie :=
  let ss := match c.sameSite with
    | some v => some v
    | none => if e.sameSite then none else p.sameSite
  let noneInsecure := c.sameSite = some .none && !c.secure
  { secure := c.secure || (p.secure && !e.secure) || noneInsecure
    httpOnly := c.httpOnly || (p.httpOnly && !e.httpOnly)
    sameSite := ss }

def apply (p : Policy) (e : Exempt) (c : Cookie) : Cookie :=
  if p.mode = .enforce && p.covered then harden p e c else c

/-- `observe` e `off` nunca mudam a resposta (ST-920). -/
theorem observe_identity (p : Policy) (e : Exempt) (c : Cookie) (h : p.mode ≠ .enforce) : apply p e c = c := by
  simp [apply, h]

/-- Fora dos caminhos nada muda (BK-CK06). -/
theorem uncovered_identity (p : Policy) (e : Exempt) (c : Cookie) (h : p.covered = false) : apply p e c = c := by
  simp [apply, h]

/-- O `SameSite` que a aplicação escolheu nunca muda (BK-CK08). -/
theorem explicit_samesite_kept (p : Policy) (e : Exempt) (c : Cookie) (v : SameSite) (h : c.sameSite = some v) :
    (apply p e c).sameSite = some v := by
  unfold apply harden; split <;> simp [h]

/-- Nada que o legado pôs é retirado: Secure e HttpOnly só entram (ST-922). -/
theorem never_removes (p : Policy) (e : Exempt) (c : Cookie) :
    (c.secure → (apply p e c).secure) ∧ (c.httpOnly → (apply p e c).httpOnly) := by
  unfold apply harden; split <;> simp_all

/-- SameSite=None sem Secure ganha Secure mesmo com exceção de Secure (BK-CK03). -/
theorem none_gets_secure (p : Policy) (e : Exempt) (c : Cookie) (hm : p.mode = .enforce) (hc : p.covered = true)
    (h : c.sameSite = some .none) : (apply p e c).secure = true := by
  cases hs : c.secure <;> simp [apply, harden, hm, hc, h, hs]

/-- A exceção de HttpOnly é respeitada: cookie que o JavaScript lê continua legível (BK-CK05, ST-920). -/
theorem exempt_httponly (p : Policy) (e : Exempt) (c : Cookie) (he : e.httpOnly = true) (hc : c.httpOnly = false) :
    (apply p e c).httpOnly = false := by
  unfold apply harden; split <;> simp [he, hc]

/-- Aplicar duas vezes é o mesmo que uma: a borda repetida não empilha atributo. Vale porque a política nunca
acrescenta `SameSite=None` (o `Parse` recusa `none`, BK-CK01); com ela, a segunda passada ainda poria `Secure`. -/
theorem idempotent (p : Policy) (e : Exempt) (c : Cookie) (hp : p.sameSite ≠ some .none) :
    apply p e (apply p e c) = apply p e c := by
  obtain ⟨m, ps, ph, pss, cov⟩ := p
  obtain ⟨es, eh, ess⟩ := e
  obtain ⟨s, h, ss⟩ := c
  unfold apply harden
  split
  · cases ss with
    | none =>
      cases ess <;> cases pss with
      | none => cases s <;> cases ps <;> cases es <;> simp_all
      | some v => cases v <;> cases s <;> cases ps <;> cases es <;> simp_all
    | some v => cases v <;> cases s <;> cases ps <;> cases es <;> simp_all
  · rfl

end PossessioFormal.Suite.CookieFlags
