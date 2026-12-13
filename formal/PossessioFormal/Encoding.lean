-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Codificações (BK-J2, BK-J3, BK-P3)

* base64url sem padding: decodificar o que foi codificado devolve os mesmos bytes.
* JSON canônico do thumbprint: determina (x, y) de forma única; com SHA-256 idealizado
  como injetivo (resistência a colisão é hipótese), jkt diferente ⇔ chave diferente.
* ECDSA DER ↔ R ‖ S: a conversão usada no Android e no `SecKey` é inversa da codificação
  e sempre produz 64 bytes.
-/
namespace PossessioFormal

/-! ## base64url -/

/-- 3 bytes → 4 sextetos; sobras de 1 ou 2 bytes viram 2 ou 3 sextetos (sem padding). -/
def enc3 : List Nat → List Nat
  | a :: b :: c :: rest =>
    let n := a * 65536 + b * 256 + c
    n / 262144 :: (n / 4096) % 64 :: (n / 64) % 64 :: n % 64 :: enc3 rest
  | [a, b] => let n := a * 256 + b; [n / 1024, (n / 16) % 64, (n % 16) * 4]
  | [a] => [a / 4, (a % 4) * 16]
  | [] => []

def dec4 : List Nat → Option (List Nat)
  | w :: x :: y :: z :: rest =>
    let n := w * 262144 + x * 4096 + y * 64 + z
    (fun t => n / 65536 :: (n / 256) % 256 :: n % 256 :: t) <$> dec4 rest
  | [w, x, y] => let n := w * 4096 + x * 64 + y; some [n / 1024, (n / 4) % 256]
  | [w, x] => some [(w * 64 + x) / 16]
  | [_] => none
  | [] => some []

def alphabet : List Char :=
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toList

def toChar (i : Nat) : Char := alphabet.getD i 'A'
def ofChar (c : Char) : Option Nat := alphabet.idxOf? c

def encode (bs : List Nat) : List Char := (enc3 bs).map toChar
def decode (cs : List Char) : Option (List Nat) := cs.mapM ofChar >>= dec4

theorem enc3_sextets {bs : List Nat} (h : ∀ b ∈ bs, b < 256) : ∀ s ∈ enc3 bs, s < 64 := by
  fun_induction enc3 bs with
  | case1 a b c rest n ih =>
    have hn : n = a * 65536 + b * 256 + c := rfl
    simp only [List.mem_cons] at h
    intro s hs
    simp only [List.mem_cons] at hs
    rcases hs with rfl | rfl | rfl | rfl | hs
    · have := h a (by simp); have := h b (by simp); have := h c (by simp); omega
    · omega
    · omega
    · omega
    · exact ih (fun x hx => h x (by simp [hx])) s hs
  | case2 a b n =>
    have hn : n = a * 256 + b := rfl
    intro s hs
    have := h a (by simp); have := h b (by simp)
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hs
    rcases hs with rfl | rfl | rfl <;> omega
  | case3 a =>
    intro s hs
    have := h a (by simp)
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hs
    rcases hs with rfl | rfl <;> omega
  | case4 => simp

theorem dec4_enc3 {bs : List Nat} (h : ∀ b ∈ bs, b < 256) : dec4 (enc3 bs) = some bs := by
  fun_induction enc3 bs with
  | case1 a b c rest n ih =>
    have hn : n = a * 65536 + b * 256 + c := rfl
    have ha := h a (by simp); have hb := h b (by simp); have hc := h c (by simp)
    simp only [dec4, ih (fun x hx => h x (by simp [hx])), Functor.map]
    simp only [Option.map, Option.some.injEq, List.cons.injEq]
    refine ⟨?_, ?_, ?_, trivial⟩ <;> omega
  | case2 a b n =>
    have hn : n = a * 256 + b := rfl
    have ha := h a (by simp); have hb := h b (by simp)
    simp only [dec4, Option.some.injEq, List.cons.injEq, and_true]
    omega
  | case3 a =>
    have ha := h a (by simp)
    simp only [dec4, Option.some.injEq, List.cons.injEq, and_true]
    omega
  | case4 => rfl

/-- Verificado por avaliação nos 64 símbolos. -/
theorem ofChar_toChar : ∀ i, i < 64 → ofChar (toChar i) = some i := by
  decide

theorem mapM_ofChar_toChar : ∀ s : List Nat, (∀ x ∈ s, x < 64) → (s.map toChar).mapM ofChar = some s
  | [], _ => rfl
  | x :: s, h => by
    have hx := ofChar_toChar x (h x (by simp))
    have ih := mapM_ofChar_toChar s (fun y hy => h y (by simp [hy]))
    simp [List.mapM_cons, hx, ih]

/-- Roundtrip completo sobre caracteres. -/
theorem decode_encode {bs : List Nat} (h : ∀ b ∈ bs, b < 256) : decode (encode bs) = some bs := by
  unfold decode encode
  rw [mapM_ofChar_toChar _ (enc3_sextets h)]
  simpa using dec4_enc3 h

/-- O alfabeto não tem aspas, barra invertida nem ponto: valores base64url entram em JSON
sem escape e não se confundem com os separadores do JWT. -/
theorem alphabet_safe : '"' ∉ alphabet ∧ '\\' ∉ alphabet ∧ '.' ∉ alphabet := by
  decide

/-! ## JSON canônico do thumbprint (RFC 7638) -/

def canonical (x y : List Char) : List Char :=
  "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"".toList ++ x ++ "\",\"y\":\"".toList ++ y ++ "\"}".toList

theorem sep_quote : ∀ {a b t t' : List Char}, '"' ∉ a → '"' ∉ b → a ++ '"' :: t = b ++ '"' :: t' → a = b ∧ t = t'
  | [], [], _, _, _, _, h => by simpa using h
  | [], d :: b, _, _, _, hb, h => by
    simp only [List.nil_append, List.cons_append, List.cons.injEq] at h
    exact absurd (h.1 ▸ List.mem_cons_self) hb
  | c :: a, [], _, _, ha, _, h => by
    simp only [List.nil_append, List.cons_append, List.cons.injEq] at h
    exact absurd (h.1 ▸ List.mem_cons_self) ha
  | c :: a, d :: b, _, _, ha, hb, h => by
    simp only [List.cons_append, List.cons.injEq] at h
    obtain ⟨rfl, h⟩ := h
    have := sep_quote (fun m => ha (List.mem_cons_of_mem _ m)) (fun m => hb (List.mem_cons_of_mem _ m)) h
    exact ⟨by rw [this.1], this.2⟩

theorem no_quote {x : List Char} (hx : ∀ c ∈ x, c ∈ alphabet) : '"' ∉ x :=
  fun m => alphabet_safe.1 (hx _ m)

/-- O JSON canônico determina (x, y). Basta que x seja base64url; y é recuperado pelo sufixo fixo. -/
theorem canonical_injective {x y x' y' : List Char}
    (hx : ∀ c ∈ x, c ∈ alphabet) (hx' : ∀ c ∈ x', c ∈ alphabet)
    (h : canonical x y = canonical x' y') : x = x' ∧ y = y' := by
  unfold canonical at h
  simp only [List.append_assoc, List.append_cancel_left_eq] at h
  have h2 : x ++ '"' :: ("\",\"y\":\"".toList.tail ++ (y ++ "\"}".toList)) =
            x' ++ '"' :: ("\",\"y\":\"".toList.tail ++ (y' ++ "\"}".toList)) := by
    simpa using h
  obtain ⟨hxx, ht⟩ := sep_quote (no_quote hx) (no_quote hx') h2
  simp only [List.append_cancel_left_eq] at ht
  exact ⟨hxx, List.append_cancel_right ht⟩

/-- Com o hash idealizado como injetivo, o jkt identifica a chave pública. -/
theorem jkt_identifies_key {H : List Char → List Nat} (hH : ∀ a b, H a = H b → a = b)
    {x y x' y' : List Char} (hx : ∀ c ∈ x, c ∈ alphabet) (hx' : ∀ c ∈ x', c ∈ alphabet)
    (h : H (canonical x y) = H (canonical x' y')) : x = x' ∧ y = y' :=
  canonical_injective hx hx' (hH _ _ h)

/-! ## ECDSA: DER ↔ R ‖ S -/

def stripZeros : List Nat → List Nat
  | 0 :: t => stripZeros t
  | l => l

/-- INTEGER DER mínimo de um inteiro sem sinal (big-endian). -/
def minimal (v : List Nat) : List Nat :=
  match stripZeros v with
  | [] => [0]
  | h :: t => if 128 ≤ h then 0 :: h :: t else h :: t

def encInt (v : List Nat) : List Nat := 2 :: (minimal v).length :: minimal v

def rawToDer (r s : List Nat) : List Nat :=
  let body := encInt r ++ encInt s
  0x30 :: body.length :: body

def pad32 (v : List Nat) : List Nat := List.replicate (32 - v.length) 0 ++ v

/-- Recusa INTEGER vazio, negativo ou maior que 32 bytes; completa com zeros à esquerda. -/
def fixed32 : List Nat → Option (List Nat)
  | [] => none
  | v@(h :: _) => if 128 ≤ h then none else
      if (stripZeros v).length ≤ 32 then some (pad32 (stripZeros v)) else none

def parseInt : List Nat → Option (List Nat × List Nat)
  | 2 :: n :: rest => if n ≤ rest.length then some (rest.take n, rest.drop n) else none
  | _ => none

def derToRaw : List Nat → Option (List Nat)
  | 0x30 :: n :: body =>
    if body.length = n ∧ n < 128 then
      match parseInt body with
      | some (r, rest) =>
        match parseInt rest with
        | some (s, []) =>
          match fixed32 r, fixed32 s with
          | some r', some s' => some (r' ++ s')
          | _, _ => none
        | _ => none
      | none => none
    else none
  | _ => none

theorem stripZeros_spec : ∀ v : List Nat,
    v = List.replicate (v.length - (stripZeros v).length) 0 ++ stripZeros v ∧ (stripZeros v).length ≤ v.length
  | [] => by simp [stripZeros]
  | 0 :: t => by
    obtain ⟨h1, h2⟩ := stripZeros_spec t
    simp only [stripZeros, List.length_cons]
    refine ⟨?_, by omega⟩
    have : t.length + 1 - (stripZeros t).length = (t.length - (stripZeros t).length) + 1 := by omega
    rw [this, List.replicate_succ, List.cons_append, ← h1]
  | (n + 1) :: t => by simp [stripZeros]

theorem stripZeros_cons_ne {h : Nat} {t : List Nat} (hh : h ≠ 0) : stripZeros (h :: t) = h :: t := by
  cases h with
  | zero => exact absurd rfl hh
  | succ n => simp [stripZeros]

theorem stripZeros_head : ∀ {v h t}, stripZeros v = h :: t → h ≠ 0
  | [], _, _, e => by simp [stripZeros] at e
  | 0 :: v, _, _, e => by simp only [stripZeros] at e; exact stripZeros_head e
  | (n + 1) :: v, _, _, e => by simp [stripZeros] at e; omega

theorem pad32_strip {v : List Nat} (hv : v.length = 32) : pad32 (stripZeros v) = v := by
  obtain ⟨h1, _⟩ := stripZeros_spec v
  unfold pad32; rw [hv] at h1; exact h1.symm

theorem strip_minimal (v : List Nat) : stripZeros (minimal v) = stripZeros v := by
  unfold minimal
  split
  · rename_i he; rw [he]; rfl
  · rename_i h t he
    have hne := stripZeros_head he
    split
    · simp only [stripZeros]; rw [stripZeros_cons_ne hne, he]
    · rw [stripZeros_cons_ne hne, he]

theorem minimal_head (v : List Nat) : ∃ m t, minimal v = m :: t ∧ m < 128 := by
  unfold minimal
  split
  · exact ⟨0, [], rfl, by decide⟩
  · rename_i h t _
    split
    · exact ⟨0, h :: t, rfl, by decide⟩
    · exact ⟨h, t, rfl, by omega⟩

theorem minimal_length {v : List Nat} (hv : v.length = 32) : (minimal v).length ≤ 33 := by
  have := (stripZeros_spec v).2
  unfold minimal
  split
  · simp
  · rename_i h t he
    rw [he] at this
    split <;> simp_all <;> omega

theorem fixed32_minimal {v : List Nat} (hv : v.length = 32) : fixed32 (minimal v) = some v := by
  obtain ⟨m, t, hm, hlt⟩ := minimal_head v
  have hs := strip_minimal v
  have hl := (stripZeros_spec v).2
  rw [hm] at hs ⊢
  simp only [fixed32]
  rw [ite_eq_right (by omega), hs, ite_eq_left (by omega), pad32_strip hv]

theorem parseInt_encInt (v rest : List Nat) : parseInt (encInt v ++ rest) = some (minimal v, rest) := by
  simp [encInt, parseInt]

/-- A conversão é inversa da codificação para quaisquer R e S de 32 bytes. -/
theorem derToRaw_rawToDer {r s : List Nat} (hr : r.length = 32) (hs : s.length = 32) :
    derToRaw (rawToDer r s) = some (r ++ s) := by
  have lr := minimal_length hr
  have ls := minimal_length hs
  have hb : (encInt r ++ encInt s).length < 128 := by
    unfold encInt; simp only [List.length_append, List.length_cons]; omega
  have e2 : parseInt (encInt s) = some (minimal s, []) := by simpa using parseInt_encInt s []
  simp only [rawToDer, derToRaw, parseInt_encInt, e2, fixed32_minimal hr, fixed32_minimal hs]
  simp only [List.length_append] at hb
  simp [hb]

theorem fixed32_length {v out : List Nat} (h : fixed32 v = some out) : out.length = 32 := by
  unfold fixed32 at h
  split at h
  · cases h
  · split at h
    · cases h
    · split at h
      · rename_i hle; simp only [Option.some.injEq] at h; subst h; simp [pad32]; omega
      · cases h

/-- Toda assinatura DER aceita vira exatamente 64 bytes (o erro clássico do Android não passa). -/
theorem derToRaw_length {b out : List Nat} (h : derToRaw b = some out) : out.length = 64 := by
  unfold derToRaw at h
  split at h
  · split at h
    · split at h
      · split at h
        · split at h
          · rename_i r' s' e1 e2; simp only [Option.some.injEq] at h; subst h
            simp [fixed32_length e1, fixed32_length e2]
          · cases h
        · cases h
      · cases h
    · cases h
  · cases h

/-! ## base64url canônico (achado do Reversa)

Uma mesma chave não pode ter duas grafias aceitas: se tivesse, o jkt (hash do texto) mudaria.
`decodeCanonical` só aceita a grafia que `encode` produz. -/

def decodeCanonical (cs : List Char) : Option (List Nat) :=
  match decode cs with
  | some bs => if encode bs = cs then some bs else none
  | none => none

theorem decodeCanonical_encode {bs : List Nat} (h : ∀ b ∈ bs, b < 256) : decodeCanonical (encode bs) = some bs := by
  simp [decodeCanonical, decode_encode h]

/-- Grafia única: dois textos aceitos para os mesmos bytes são o mesmo texto. -/
theorem canonical_spelling_unique {cs cs' : List Char} {bs : List Nat}
    (h : decodeCanonical cs = some bs) (h' : decodeCanonical cs' = some bs) : cs = cs' := by
  have key : ∀ {x : List Char}, decodeCanonical x = some bs → encode bs = x := by
    intro x hx
    unfold decodeCanonical at hx
    split at hx
    · split at hx
      · rename_i b _ he
        simp only [Option.some.injEq] at hx
        subst hx
        exact he
      · cases hx
    · cases hx
  rw [← key h, ← key h']

/-- "AB" decodifica para o mesmo byte que "AA", com bits finais diferentes de zero: recusado. -/
theorem noncanonical_trailing_bits_rejected : decodeCanonical "AB".toList = none := by
  decide

end PossessioFormal
