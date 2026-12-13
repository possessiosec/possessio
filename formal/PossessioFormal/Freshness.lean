-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Frescor: janela de iat, TTL do cache de replay e nonce sem estado

`InMemoryReplayCache` guarda cada par por `maxAge + skew`. O teorema `ttl_suffices`
mostra que apagar a entrada depois disso não abre janela de replay: o mesmo proof já
seria recusado pelo `iat`. `StatelessNonceService` aceita a janela atual e a anterior.
-/
namespace PossessioFormal

def iatOk (now maxAge skew iat : Int) : Prop := now - maxAge ≤ iat ∧ iat ≤ now + skew

/-- Um proof aceito em `t` é recusado pelo `iat` em qualquer `t₂ > t + maxAge + skew`. -/
theorem ttl_suffices {t t₂ maxAge skew iat : Int}
    (hacc : iatOk t maxAge skew iat) (hlate : t₂ > t + maxAge + skew) : ¬ iatOk t₂ maxAge skew iat := by
  unfold iatOk at *
  omega

/-- Nonce da janela `t / w`. `mac` é o HMAC com o segredo do servidor. -/
def issueNonce (mac : Nat → String) (w t : Nat) : String := mac (t / w)

def nonceValid (mac : Nat → String) (w t : Nat) (n : String) : Prop :=
  n = mac (t / w) ∨ (t / w ≥ 1 ∧ n = mac (t / w - 1))

/-- O nonce emitido em `t` vale até o fim da janela seguinte (vida útil entre w e 2w). -/
theorem nonce_valid_until_next_window {mac : Nat → String} {w t t' : Nat} (hw : 0 < w)
    (h1 : t ≤ t') (h2 : t' < (t / w + 2) * w) : nonceValid mac w t' (issueNonce mac w t) := by
  unfold nonceValid issueNonce
  have hle : t / w ≤ t' / w := Nat.div_le_div_right h1
  have hlt : t' / w < t / w + 2 := (Nat.div_lt_iff_lt_mul hw).2 h2
  generalize t / w = a at *
  generalize t' / w = b at *
  by_cases he : b = a
  · left; rw [he]
  · right; refine ⟨by omega, ?_⟩
    have : b - 1 = a := by omega
    rw [this]

/-- Com HMAC injetivo nas janelas, o nonce expira a partir da segunda janela depois da emissão. -/
theorem nonce_expires {mac : Nat → String} {w t t' : Nat} (hinj : ∀ a b, mac a = mac b → a = b)
    (hlate : t' / w ≥ t / w + 2) : ¬ nonceValid mac w t' (issueNonce mac w t) := by
  unfold nonceValid issueNonce
  generalize t / w = a at *
  generalize t' / w = b at *
  rintro (h | ⟨_, h⟩)
  · have := hinj _ _ h; omega
  · have := hinj _ _ h; omega

end PossessioFormal
