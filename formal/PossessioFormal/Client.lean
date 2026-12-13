-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Cliente: repetição única e proof novo a cada envio (BK-C1, BK-C3, BK-C4, BK-C6)

Modelo de `PossessioClient.data` (Swift) e do par de interceptors OkHttp. O transporte
devolve respostas já classificadas; `gen i` é o `jti` do i-ésimo proof montado.
-/
namespace PossessioFormal

inductive Challenge where
  | useNonce | invalidProof | invalidToken | none
  deriving DecidableEq, Repr

structure Response where
  challenge : Challenge
  clockMoved : Nat
  nonce : Option String

structure Sent where
  jti : String
  nonce : Option String
  deriving DecidableEq, Repr

def shouldRetry (threshold : Nat) (r : Response) : Bool :=
  match r.challenge with
  | .useNonce => true
  | .invalidProof => decide (threshold ≤ r.clockMoved)
  | _ => false

/-- Devolve os proofs enviados, em ordem, e a resposta entregue ao app. -/
def call (gen : Nat → String) (threshold : Nat) (replayable : Bool) (n0 : Option String)
    (r1 r2 : Response) : List Sent × Response :=
  let first : Sent := ⟨gen 0, n0⟩
  let n1 := r1.nonce <|> n0
  if replayable && shouldRetry threshold r1 then ([first, ⟨gen 1, n1⟩], r2) else ([first], r1)

theorem at_most_two_sends (gen : Nat → String) (th : Nat) (rp : Bool) (n0 : Option String) (r1 r2 : Response) :
    (call gen th rp n0 r1 r2).1.length ≤ 2 := by
  unfold call; split <;> simp

/-- Com gerador injetivo (UUID v4 na prática), nenhum jti se repete dentro da chamada. -/
theorem jtis_distinct {gen : Nat → String} (hinj : ∀ a b, gen a = gen b → a = b)
    (th : Nat) (rp : Bool) (n0 : Option String) (r1 r2 : Response) :
    ((call gen th rp n0 r1 r2).1.map Sent.jti).Nodup := by
  unfold call
  split
  · have h01 : gen 0 ≠ gen 1 := fun e => absurd (hinj 0 1 e) (by decide)
    simp [h01]
  · simp

theorem invalid_token_not_retried (gen : Nat → String) (th : Nat) (rp : Bool) (n0 : Option String)
    {r1 : Response} (r2 : Response) (h : r1.challenge = .invalidToken) :
    (call gen th rp n0 r1 r2).1.length = 1 := by
  simp [call, shouldRetry, h]

theorem non_replayable_body_not_retried (gen : Nat → String) (th : Nat) (n0 : Option String) (r1 r2 : Response) :
    (call gen th false n0 r1 r2).1.length = 1 := by
  simp [call]

/-- No desafio use_dpop_nonce, o segundo proof leva o nonce que o servidor acabou de mandar. -/
theorem retry_uses_fresh_nonce (gen : Nat → String) (th : Nat) (n0 : Option String) {r1 : Response}
    (r2 : Response) {n : String} (hc : r1.challenge = .useNonce) (hn : r1.nonce = some n) :
    (call gen th true n0 r1 r2).1 = [⟨gen 0, n0⟩, ⟨gen 1, some n⟩] := by
  simp [call, shouldRetry, hc, hn]

end PossessioFormal
