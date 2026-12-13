-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Cadeia de hash do log de decisão e da trilha de auditoria (BK-X31, S-0019, BK-T40..T44)

Como `audit.VerifyChain` em `go/audit` (que `gate.VerifyChain` usa): cada linha tem corpo, `prev` e `hash`; a
primeira tem `prev` = gênese, cada `prev` é o `hash` da linha anterior e `hash = H(prev, corpo)`, com
`H(prev, corpo) = base64url(SHA-256(prev ‖ LF ‖ corpo))`. Os eventos do sync (`gate.Event`) entram na mesma
cadeia que as decisões, então valem para eles os mesmos teoremas.

A segurança do SHA-256 entra como **hipótese** dos teoremas, nunca como axioma: `H` sem colisão
(`Injective2`) e a gênese fora da imagem de `H` (a gênese é uma string fixa, não um hash). Com elas, uma trilha
que confere e termina no `hash` do último checkpoint assinado (Ed25519, BK-T41) tem exatamente os corpos
originais, na ordem: alterar, apagar, inserir, reordenar ou truncar qualquer registro é detectado.
-/
namespace PossessioFormal.Suite.AuditChain

variable {D B : Type}

/-- Uma linha: `prev`, corpo e `hash`. -/
structure Line (D B : Type) where
  prev : D
  body : B
  hash : D

/-- O verificador: confere `prev` e `hash` linha a linha a partir da gênese. -/
def verify [DecidableEq D] (H : D → B → D) (g : D) : List (Line D B) → Bool
  | [] => true
  | l :: ls => l.prev == g && l.hash == H l.prev l.body && verify H l.hash ls

/-- O `hash` da última linha (a gênese se a trilha está vazia): o que o checkpoint assina. -/
def tipOf (g : D) : List (Line D B) → D
  | [] => g
  | l :: ls => tipOf l.hash ls

/-- O escritor: encadeia os corpos a partir da gênese, como `JSONDecisionLog` e `audit.Trail`. -/
def chain (H : D → B → D) (g : D) : List B → List (Line D B)
  | [] => []
  | b :: bs => ⟨g, b, H g b⟩ :: chain H (H g b) bs

def bodies (ls : List (Line D B)) : List B := ls.map (·.body)

/-- `H` sem colisão. -/
def Injective2 (H : D → B → D) : Prop := ∀ p b p' b', H p b = H p' b' → p = p' ∧ b = b'

/-- O tip de uma lista de corpos, mais nova primeiro (para a indução). -/
def tipR (H : D → B → D) (g : D) : List B → D
  | [] => g
  | b :: bs => H (tipR H g bs) b

theorem tipR_append_single (H : D → B → D) (g : D) (x : B) (l : List B) :
    tipR H g (l ++ [x]) = tipR H (H g x) l := by
  induction l with
  | nil => rfl
  | cons y l ih => simp [tipR, ih]

theorem foldl_eq_tipR (H : D → B → D) (xs : List B) : ∀ g, xs.foldl H g = tipR H g xs.reverse := by
  induction xs with
  | nil => intro g; rfl
  | cons x xs ih => intro g; simp [List.foldl, ih, tipR_append_single]

/-- O escritor produz uma trilha que confere. -/
theorem chain_verifies [DecidableEq D] (H : D → B → D) (bs : List B) : ∀ g, verify H g (chain H g bs) = true := by
  induction bs with
  | nil => intro g; rfl
  | cons b bs ih => intro g; simp [chain, verify, ih]

theorem chain_bodies (H : D → B → D) (bs : List B) : ∀ g, bodies (chain H g bs) = bs := by
  induction bs with
  | nil => intro g; rfl
  | cons b bs ih => intro g; simp [chain, bodies] at *; exact ih _

theorem chain_tip (H : D → B → D) (bs : List B) : ∀ g, tipOf g (chain H g bs) = bs.foldl H g := by
  induction bs with
  | nil => intro g; rfl
  | cons b bs ih => intro g; simp [chain, tipOf, List.foldl, ih]

/-- Uma trilha que confere termina no tip dos seus corpos: não dá para chegar ao mesmo tip com corpos
diferentes sem achar colisão (teorema seguinte). -/
theorem verified_tip [DecidableEq D] (H : D → B → D) (ls : List (Line D B)) : ∀ g, verify H g ls = true →
    tipOf g ls = (bodies ls).foldl H g := by
  induction ls with
  | nil => intro g _; rfl
  | cons l ls ih =>
    intro g hv
    simp [verify] at hv
    obtain ⟨⟨hp, hh⟩, hr⟩ := hv
    simp [tipOf, bodies]
    rw [ih l.hash hr, hh, hp]; rfl

theorem tipR_injective (H : D → B → D) (g : D) (hi : Injective2 H) (hg : ∀ p b, H p b ≠ g) :
    ∀ xs ys : List B, tipR H g xs = tipR H g ys → xs = ys := by
  intro xs
  induction xs with
  | nil => intro ys h; cases ys with
    | nil => rfl
    | cons y ys => exact absurd h.symm (hg _ _)
  | cons x xs ih => intro ys h; cases ys with
    | nil => exact absurd h (hg _ _)
    | cons y ys =>
      obtain ⟨h1, h2⟩ := hi _ _ _ _ h
      rw [ih ys h1, h2]

theorem foldl_injective (H : D → B → D) (g : D) (hi : Injective2 H) (hg : ∀ p b, H p b ≠ g)
    (xs ys : List B) (h : xs.foldl H g = ys.foldl H g) : xs = ys := by
  rw [foldl_eq_tipR, foldl_eq_tipR] at h
  exact List.reverse_inj.mp (tipR_injective H g hi hg _ _ h)

/-- **Teorema principal.** Uma trilha que confere a partir da gênese e termina no tip assinado de `bs` tem
exatamente os corpos `bs`, na ordem. -/
theorem anchored_trail_is_original [DecidableEq D] (H : D → B → D) (g : D) (hi : Injective2 H) (hg : ∀ p b, H p b ≠ g)
    (bs : List B) (ls : List (Line D B)) (hv : verify H g ls = true)
    (ht : tipOf g ls = tipOf g (chain H g bs)) : bodies ls = bs := by
  rw [verified_tip H ls g hv, chain_tip] at ht
  exact foldl_injective H g hi hg _ _ ht

/-- Detecção: qualquer trilha com corpos diferentes dos originais (um registro alterado, apagado, inserido,
truncado ou fora de ordem) ou não confere, ou não termina no tip assinado. -/
theorem tamper_detected [DecidableEq D] (H : D → B → D) (g : D) (hi : Injective2 H) (hg : ∀ p b, H p b ≠ g)
    (bs : List B) (ls : List (Line D B)) (hd : bodies ls ≠ bs) :
    verify H g ls = false ∨ tipOf g ls ≠ tipOf g (chain H g bs) := by
  by_cases hv : verify H g ls = true
  · exact Or.inr (fun ht => hd (anchored_trail_is_original H g hi hg bs ls hv ht))
  · exact Or.inl (by simpa using hv)

/-- Reordenar dois registros diferentes é detectado. -/
theorem swap_detected [DecidableEq D] (H : D → B → D) (g : D) (hi : Injective2 H) (hg : ∀ p b, H p b ≠ g)
    (pre post : List B) (a b : B) (hab : a ≠ b) (ls : List (Line D B))
    (hl : bodies ls = pre ++ b :: a :: post) :
    verify H g ls = false ∨ tipOf g ls ≠ tipOf g (chain H g (pre ++ a :: b :: post)) := by
  apply tamper_detected H g hi hg
  rw [hl]; intro h
  have := List.append_cancel_left h
  simp at this; exact hab this.1.symm

/-- Apagar um registro é detectado. -/
theorem removal_detected [DecidableEq D] (H : D → B → D) (g : D) (hi : Injective2 H) (hg : ∀ p b, H p b ≠ g)
    (pre post : List B) (x : B) (ls : List (Line D B)) (hl : bodies ls = pre ++ post) :
    verify H g ls = false ∨ tipOf g ls ≠ tipOf g (chain H g (pre ++ x :: post)) := by
  apply tamper_detected H g hi hg
  rw [hl]; intro h
  have := congrArg List.length h
  simp at this

/-- Trocar o corpo de uma linha sem recalcular o `hash` (o ataque mais simples ao arquivo) quebra a própria
linha, mesmo sem checkpoint. -/
theorem edit_without_rehash_detected [DecidableEq D] (H : D → B → D) (hi : Injective2 H) (g : D) (b b' : B) (hb : b ≠ b')
    (rest : List (Line D B)) :
    verify H g (⟨g, b', H g b⟩ :: rest) = false := by
  simp only [verify]
  have : (H g b == H g b') = false := by
    rw [beq_eq_false_iff_ne]; intro h; exact hb (hi _ _ _ _ h).2
  simp [this]

end PossessioFormal.Suite.AuditChain
