-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal.Suite.GateFull

/-!
Propriedades da decisão completa do gate (`Suite.Full.decide`). Valem para toda combinação de respostas das
peças do gate, não só para os pedidos gravados em `spec/contract/gate-full-observations.json`.
-/

namespace PossessioFormal.Suite.Full

/-- O pedido só segue para o backend quando a regra do modo diz `allow`. -/
theorem finish_forwards_only_on_allow (o : Obs) (s : St) (h : (finish o s).forwards = true) :
    verdictOf o s = .allow := by
  unfold finish at h
  cases hv : verdictOf o s <;> cases hc : s.challenge <;> simp_all [Outcome.forwards]

/-- "Não sei se há vínculo" nunca segue, em modo nenhum. -/
theorem bound_unknown_never_forwards (o : Obs) (s : St) (h : s.boundUnknown = true) :
    (finish o s).forwards = false := by
  cases hf : (finish o s).forwards with
  | false => rfl
  | true =>
    have hv := finish_forwards_only_on_allow o s hf
    simp only [verdictOf, Suite.verdict, h] at hv
    split at hv <;> simp_all

/-- Anti-downgrade: com vínculo sabido e uma checagem recusada, o pedido não segue em modo nenhum. -/
theorem bound_failure_never_forwards (o : Obs) (s : St) (hb : s.bound = true) (hf : (s.failure == "") = false) :
    (finish o s).forwards = false := by
  cases hfw : (finish o s).forwards with
  | false => rfl
  | true =>
    have hv := finish_forwards_only_on_allow o s hfw
    simp [verdictOf, Suite.verdict, Suite.decide, hb, hf] at hv

/-- Em `enforce`, só segue o pedido sem falha e sem dependência fora do ar. -/
theorem enforce_forwards_clean (o : Obs) (s : St) (hm : o.mode = .enforce) (h : (finish o s).forwards = true) :
    s.clean = true := by
  have hv := finish_forwards_only_on_allow o s h
  simp only [verdictOf, Suite.verdict, Suite.decide, hm] at hv
  cases hf : (s.failure == "") <;> cases hu : (s.unavailable == "") <;> cases hb : s.bound <;>
    simp_all [St.clean]

/-- A regra do corpo: se o gate não viu um corpo que pode levar token, só segue o pedido que cumpriu tudo. -/
theorem body_not_inspected_forwards_clean (o : Obs) (s : St) (hb : bodyBlock o = true)
    (h : (finish o s).forwards = true) : s.clean = true := by
  cases hc : s.clean with
  | true => rfl
  | false =>
    unfold finish at h
    cases hv : verdictOf o s <;> cases hch : s.challenge <;> cases hr : (o.require == Require.reonboard) <;>
      simp_all [Outcome.forwards]

/-- A rota do navegador legado nunca devolve "siga" pelo gate: a decisão é do fluxo do navegador. -/
theorem reonboard_never_forwards_directly (o : Obs) (s : St) (hr : o.require = .reonboard) :
    (finish o s).forwards = false := by
  cases hq : (o.require == Require.reonboard) with
  | false => rw [hr] at hq; exact absurd hq (by decide)
  | true =>
    clear hr
    unfold finish
    cases hv : verdictOf o s with
    | deny => cases s.challenge <;> rfl
    | unavailable => rfl
    | allow => simp only [hq, ↓reduceIte]; rfl

/-- Um elo da cadeia de recusas: se a recusa deste elo não segue e nenhuma das seguintes segue, a cadeia não segue. -/
theorem refusal_chain_link {c : Prop} [Decidable c] {a : Outcome} {rest : Option Outcome} {out : Outcome}
    (ha : a.forwards = false) (hr : rest = some out → out.forwards = false) :
    (if c then some a else rest) = some out → out.forwards = false := by
  intro h
  by_cases hc : c
  · simp only [hc, ↓reduceIte] at h
    cases h
    exact ha
  · simp only [hc, ↓reduceIte] at h
    exact hr h

/-- As recusas de forma não seguem. -/
theorem pre_never_forwards (o : Obs) (out : Outcome) (h : pre o = some out) : out.forwards = false := by
  revert h
  unfold pre
  iterate 12 (refine refusal_chain_link rfl ?_)
  intro h
  cases h

/-- Caminho ambíguo é recusado antes de tudo, em qualquer modo e com qualquer credencial. -/
theorem ambiguous_path_denied (o : Obs) (h : o.pathOk = false) : decide o = ⟨.deny, "route.PATH_AMBIGUOUS"⟩ := by
  unfold decide pre
  simp [h]

/-- Um pedido que segue passou por todas as recusas de forma e pelo teto de usuários. -/
theorem decide_forwards_passed_pre (o : Obs) (h : (decide o).forwards = true) :
    pre o = none ∧ foreignSubject o = false ∧
      ∃ s, step5 o (afterBinding o) = some s ∧ decide o = finish o (step7 o (step6 o s)) := by
  unfold decide at h ⊢
  cases hp : pre o with
  | some out => rw [hp] at h; simp [pre_never_forwards o out hp] at h
  | none =>
    rw [hp] at h
    cases hf : foreignSubject o with
    | true => simp [hf, Outcome.forwards] at h
    | false =>
      simp only [hf] at h
      cases h5 : step5 o (afterBinding o) with
      | none => rw [h5] at h; simp [Outcome.forwards] at h
      | some s => exact ⟨rfl, rfl, s, rfl, by simp⟩

/-- Token de outro usuário fora do `Authorization`, junto do token do pedido: não segue em modo nenhum, com
qualquer resposta das outras peças (prova válida, aparelho conferido, dependências no ar ou fora). -/
theorem foreign_subject_never_forwards (o : Obs) (h : foreignSubject o = true) : (decide o).forwards = false := by
  cases hf : (decide o).forwards with
  | false => rfl
  | true => have := (decide_forwards_passed_pre o hf).2.1; simp [h] at this

/-- O pedido que segue com token só traz, fora do `Authorization`, tokens do próprio usuário do pedido. -/
theorem forwarded_stray_tokens_are_own (o : Obs) (h : (decide o).forwards = true) (ht : hasToken o = true)
    (x : String) (hx : x ∈ o.straySubs) : x = ownSubject o := by
  have hf := (decide_forwards_passed_pre o h).2.1
  simp only [foreignSubject, ht, Bool.true_and] at hf
  have := List.any_eq_false.mp hf x hx
  simpa using this

/-- Em `enforce` o gate só deixa seguir o pedido cujo estado final é limpo: nenhuma checagem recusou e nenhuma
dependência consultada ficou sem responder. -/
theorem decide_enforce_forwards_clean (o : Obs) (hm : o.mode = .enforce) (h : (decide o).forwards = true) :
    ∃ s, step5 o (afterBinding o) = some s ∧ (step7 o (step6 o s)).clean = true := by
  obtain ⟨_, _, s, h5, hd⟩ := decide_forwards_passed_pre o h
  exact ⟨s, h5, enforce_forwards_clean o _ hm (hd ▸ h)⟩

/-- O `jti` só vai ao cache de replay quando a prova conferiu. -/
theorem replay_asked_needs_proof (o : Obs) (h : replayAsked o = true) : proofOk o = true := by
  unfold replayAsked at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · split at h
      · simp at h
      · simp [asksReplay] at h; exact h.1.2

/-- `jti` repetido em `enforce` não segue. -/
theorem replayed_jti_enforce_never_forwards (o : Obs) (s : St) (hm : o.mode = .enforce)
    (ha : asksReplay o s = true) (hr : o.replay = "seen") : (finish o (step7 o s)).forwards = false := by
  cases hf : (finish o (step7 o s)).forwards with
  | false => rfl
  | true =>
    have hc := enforce_forwards_clean o _ hm hf
    have h0 : (s.failure == "") = true := by simp [asksReplay] at ha; simpa using ha.2
    simp [step7, ha, hr, St.fail, h0, St.clean] at hc

/-- O usuário que só vem de token recusado pela assinatura não vai ao cadastro: a consulta dele não muda o estado,
tenha ele aparelho ou não, com o cadastro no ar ou fora. -/
theorem forged_subject_not_consulted (o : Obs) (device proofDev : Bool) (s : St) (x : String)
    (h : asked o x = false) : subjectStep o device proofDev s x = s := by
  simp [subjectStep, h]

/-- Por isso a resposta não depende de esse usuário ter aparelho: trocar a lista de quem tem aparelho por uma que
difere só nele não muda a consulta dele. -/
theorem forged_subject_device_irrelevant (o : Obs) (device proofDev : Bool) (s : St) (x : String) (w : List String)
    (h : asked o x = false) :
    subjectStep { o with withDevice := w } device proofDev s x = subjectStep o device proofDev s x := by
  have h' : asked { o with withDevice := w } x = false := by simpa [asked, verifiedSubject, claims, hasToken, sub] using h
  rw [forged_subject_not_consulted _ _ _ _ _ h', forged_subject_not_consulted _ _ _ _ _ h]

end PossessioFormal.Suite.Full
