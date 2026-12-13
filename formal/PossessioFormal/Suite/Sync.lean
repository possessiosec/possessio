-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Sync do plano de controle: duas partes para afrouxar e versão aplicada monotônica (S-0024, BK-R10..R18)

Segue a ordem de `verify` em `go/cpsync/verify.go`, com cada etapa que não decide nada além de "passa ou recusa"
resumida num booleano: envelope, payload canônico, esquema, organização e tempo viram `wellFormed`; a
assinatura de controle (raiz fixada ou delegação válida) vira `controlOk`; a segunda assinatura local, `localOk`.
Depois vêm a versão (recusa mais velha, mesma versão com outro conteúdo; mesma versão e mesmo digest não
reaplica), o piso anti-downgrade e a regra de que **afrouxar exige a segunda assinatura** (BK-R14).

**Postura (BK-R18, BK-O11, BK-O11a).** O estado aplicado e o bundle carregam a postura (`paranoia` ou normal).
Sair de `paranoia` conta como afrouxamento. Afrouxar, ou mudar o que não se prova que aperta (`indeterminate`),
pede a segunda assinatura **em qualquer postura**: em `paranoia` o administrador sozinho aperta tudo, mas não
afrouxa (decisão do mantenedor de 2026-12-07, que revogou a exceção de 2026-11-30 em que uma assinatura afrouxava
com o estado e o bundle em `paranoia`, ST-382). O piso local deixou de ter escolha sobre isso: `underAttackLoosening`
só aceita `two`, e o modelo não tem mais piso. A regra revogada fica em `oldDecide`, e
`old_single_signer_two_bundles_loosen` guarda o que ela custava.

O executor (`runner.go`) aplica só `apply` e guarda versão, digest e postura; qualquer outro veredito deixa o estado.
-/
namespace PossessioFormal.Suite.Sync

structure State where
  version : Nat
  digest : Nat
  paranoia : Bool
  deriving DecidableEq, Repr

structure Bundle where
  version : Nat
  digest : Nat
  wellFormed : Bool
  controlOk : Bool
  localOk : Bool
  antiDowngrade : Bool
  /-- Postura que o bundle declara. -/
  paranoia : Bool
  /-- `Loosenings(st, b)` não vazio fora a postura: rota mais fraca, chave nova de IdP ou CA de aparelho (ST-171)... -/
  loosensPolicy : Bool
  /-- `classifyPolicyChange` não comprova que a mudança aperta: conta como afrouxamento para a assinatura. -/
  indeterminate : Bool

inductive Kind where
  | apply | unchanged | refuse
  deriving DecidableEq, Repr

/-- `Loosenings(st, b)` não vazio: a política afrouxa ou o bundle sai de `paranoia`. -/
def loosens (st : State) (b : Bundle) : Bool := b.loosensPolicy || (st.paranoia && !b.paranoia)

/-- `requiresLocalApproval` em `go/cpsync/verify.go`: afrouxa ou não se prova que aperta. A postura não entra. -/
def needsSecond (st : State) (b : Bundle) : Bool := loosens st b || b.indeterminate

def decide (st : State) (b : Bundle) : Kind :=
  if !b.wellFormed then .refuse
  else if !b.controlOk then .refuse
  else if b.version < st.version then .refuse
  else if b.version = st.version then (if b.digest = st.digest then .unchanged else .refuse)
  else if !b.antiDowngrade then .refuse
  else if needsSecond st b && !b.localOk then .refuse
  else .apply

def step (st : State) (b : Bundle) : State :=
  match decide st b with
  | .apply => ⟨b.version, b.digest, b.paranoia⟩
  | _ => st

def run (st : State) (bs : List Bundle) : State := bs.foldl step st

/-- Nada se aplica sem a assinatura de controle válida e sem passar por envelope, esquema, organização e tempo. -/
theorem apply_requires_control (st : State) (b : Bundle) (h : decide st b = .apply) :
    b.wellFormed = true ∧ b.controlOk = true := by
  unfold decide at h
  cases hw : b.wellFormed <;> cases hc : b.controlOk <;> simp_all

/-- BK-R14, BK-O11a: um bundle aplicado que afrouxa, ou cuja mudança não se prova que aperta, teve a assinatura de
controle e a segunda assinatura local, em qualquer postura do estado e do bundle. -/
theorem second_signature_required (st : State) (b : Bundle) (h : decide st b = .apply)
    (hn : needsSecond st b = true) : b.controlOk = true ∧ b.localOk = true := by
  refine ⟨(apply_requires_control st b h).2, ?_⟩
  unfold decide at h
  repeat' split at h
  all_goals simp_all

/-- BK-R14: afrouxar exige as duas partes, com o estado e o bundle em `paranoia` ou não. -/
theorem loosening_requires_both (st : State) (b : Bundle) (h : decide st b = .apply)
    (hl : loosens st b = true) : b.controlOk = true ∧ b.localOk = true :=
  second_signature_required st b h (by simp [needsSecond, hl])

/-- Mudança que não se prova que aperta exige as duas partes, em qualquer postura. -/
theorem indeterminate_requires_both (st : State) (b : Bundle) (h : decide st b = .apply)
    (hi : b.indeterminate = true) : b.controlOk = true ∧ b.localOk = true :=
  second_signature_required st b h (by simp [needsSecond, hi])

/-- Sair de `paranoia` exige sempre as duas partes (BK-O11). -/
theorem leaving_paranoia_requires_both (st : State) (b : Bundle) (h : decide st b = .apply)
    (hs : st.paranoia = true) (hb : b.paranoia = false) :
    b.controlOk = true ∧ b.localOk = true :=
  loosening_requires_both st b h (by simp [loosens, hs, hb])

/-- **Sem a segunda assinatura, nada que afrouxe se aplica (BK-O11a).** Afrouxar, ou mudar o que não se prova que
aperta, sem a assinatura local é sempre recusado ou deixa o estado, com o estado e o bundle em `paranoia` ou não. -/
theorem one_signature_cannot_loosen (st : State) (b : Bundle) (hn : needsSecond st b = true)
    (hlo : b.localOk = false) : decide st b ≠ .apply := by
  intro h
  have := (second_signature_required st b h hn).2
  simp [hlo] at this

/-- O caso que a exceção revogada deixava passar: estado e bundle em `paranoia`, a política afrouxa, sem a
assinatura local. Agora é recusado. -/
theorem under_attack_one_signature_refused (st : State) (b : Bundle)
    (hw : b.wellFormed = true) (hc : b.controlOk = true) (hv : st.version < b.version)
    (ha : b.antiDowngrade = true) (_hs : st.paranoia = true) (_hb : b.paranoia = true)
    (hl : b.loosensPolicy = true) (hlo : b.localOk = false) :
    decide st b = .refuse := by
  have h1 : ¬ b.version < st.version := by omega
  have h2 : b.version ≠ st.version := by omega
  simp [decide, hw, hc, h1, h2, ha, needsSecond, loosens, hl, hlo]

/-- **Dois bundles só com a chave de controle não afrouxam.** Entrar em `paranoia` é aperto e passa com uma
assinatura; o bundle seguinte, que afrouxa a política sem a assinatura local, é recusado e o estado fica o do
primeiro, seja qual for o primeiro. Fecha o caminho que ST-382 registrava. -/
theorem single_signer_cannot_loosen_in_two_bundles (st : State) (enter loosen : Bundle)
    (h2l : loosen.loosensPolicy = true) (h2n : loosen.localOk = false) :
    run st [enter, loosen] = run st [enter] := by
  have e2 : ∀ st' : State, step st' loosen = st' := by
    intro st'
    have hx : decide st' loosen ≠ .apply :=
      one_signature_cannot_loosen st' loosen (by simp [needsSecond, loosens, h2l]) h2n
    unfold step
    split
    · rename_i hd; exact absurd hd hx
    · rfl
  simp [run, e2]

/-! ### A regra revogada (2026-11-30 a 2026-12-07)

Com o piso padrão (`underAttackLoosening: one`), estado e bundle em `paranoia` dispensavam a assinatura local
para afrouxar a política; mudanças indeterminadas e a saída de `paranoia` continuavam pedindo as duas. -/

/-- A decisão como era antes de 2026-12-07; `underAttackTwo` é o piso local da época. -/
def oldDecide (underAttackTwo : Bool) (st : State) (b : Bundle) : Kind :=
  if !b.wellFormed then .refuse
  else if !b.controlOk then .refuse
  else if b.version < st.version then .refuse
  else if b.version = st.version then (if b.digest = st.digest then .unchanged else .refuse)
  else if !b.antiDowngrade then .refuse
  else if !b.localOk && (b.indeterminate || (loosens st b && !(st.paranoia && b.paranoia && !underAttackTwo)))
    then .refuse
  else .apply

def oldStep (underAttackTwo : Bool) (st : State) (b : Bundle) : State :=
  match oldDecide underAttackTwo st b with
  | .apply => ⟨b.version, b.digest, b.paranoia⟩
  | _ => st

/-- **O que a exceção custava, guardado como contraexemplo.** Com a regra revogada e o piso padrão, quem tinha só a
chave de controle entrava em `paranoia` com um bundle e afrouxava a política com o seguinte, a partir de um estado
normal. Com a regra atual, os mesmos dois bundles param no primeiro. -/
theorem old_single_signer_two_bundles_loosen :
    ∃ (st : State) (enter loosen : Bundle), st.paranoia = false ∧
      enter.localOk = false ∧ loosen.localOk = false ∧ loosen.loosensPolicy = true ∧
      [enter, loosen].foldl (oldStep false) st = ⟨loosen.version, loosen.digest, true⟩ ∧
      run st [enter, loosen] = ⟨enter.version, enter.digest, true⟩ := by
  refine ⟨⟨1, 0, false⟩, ⟨2, 2, true, true, false, true, true, false, false⟩,
    ⟨3, 3, true, true, false, true, true, true, false⟩, rfl, rfl, rfl, rfl, ?_, ?_⟩ <;>
    simp [oldStep, oldDecide, run, step, decide, needsSecond, loosens]

/-- O piso anti-downgrade nunca sai por bundle. -/
theorem apply_requires_anti_downgrade (st : State) (b : Bundle) (h : decide st b = .apply) :
    b.antiDowngrade = true := by
  unfold decide at h
  repeat' split at h
  all_goals simp_all

/-- BK-R12: só se aplica versão estritamente maior que a aplicada. -/
theorem apply_increases_version (st : State) (b : Bundle) (h : decide st b = .apply) :
    st.version < b.version := by
  unfold decide at h
  repeat' split at h
  all_goals (first | omega | simp_all)

/-- Versão mais velha que a aplicada é recusada (rollback). -/
theorem rollback_refused (st : State) (b : Bundle) (h : b.version < st.version) :
    decide st b ≠ .apply := by
  intro ha; have := apply_increases_version st b ha; omega

/-- Mesma versão com outro conteúdo é recusada; com o mesmo conteúdo, não reaplica. -/
theorem same_version_never_applies (st : State) (b : Bundle) (h : b.version = st.version) :
    decide st b ≠ .apply := by
  intro ha; have := apply_increases_version st b ha; omega

/-- Um passo nunca baixa a versão aplicada. -/
theorem step_monotone (st : State) (b : Bundle) : st.version ≤ (step st b).version := by
  unfold step
  cases hd : decide st b with
  | apply => have := apply_increases_version st b hd; simp; omega
  | unchanged => simp
  | refuse => simp

/-- **Anti-rollback.** Ao longo de qualquer sequência de bundles (inclusive repetidos, velhos ou forjados), a
versão aplicada é monotônica. -/
theorem run_monotone (bs : List Bundle) : ∀ st, st.version ≤ (run st bs).version := by
  induction bs with
  | nil => intro st; simp [run]
  | cons b bs ih =>
    intro st
    have h1 := step_monotone st b
    have h2 := ih (step st b)
    simp only [run, List.foldl] at *
    omega

theorem run_append (st : State) (bs cs : List Bundle) :
    run st (bs ++ cs) = run (run st bs) cs := by
  simp [run, List.foldl_append]

/-- Cada prefixo aplicado tem versão menor ou igual à do prefixo mais longo. -/
theorem prefix_monotone (st : State) (bs cs : List Bundle) :
    (run st bs).version ≤ (run st (bs ++ cs)).version := by
  rw [run_append]; exact run_monotone cs _

/-- Replay: depois de aplicar um bundle, o mesmo bundle de novo não reaplica nada. -/
theorem replay_is_noop (st : State) (b : Bundle) (h : decide st b = .apply) :
    step (step st b) b = step st b := by
  have hs : step st b = ⟨b.version, b.digest, b.paranoia⟩ := by simp [step, h]
  rw [hs]
  have : decide ⟨b.version, b.digest, b.paranoia⟩ b = .unchanged := by
    have hw := (apply_requires_control st b h)
    simp [decide, hw.1, hw.2]
  simp [step, this]

/-- Todo bundle que mudou o estado aplicado passou pela assinatura de controle e, se afrouxou ou mudou o que não se
prova que aperta, pela local, em qualquer postura. -/
theorem changed_state_was_authorized (st : State) (b : Bundle) (h : step st b ≠ st) :
    b.controlOk = true ∧ (needsSecond st b = true → b.localOk = true) := by
  cases hd : decide st b with
  | apply =>
    exact ⟨(apply_requires_control st b hd).2, fun hl => (second_signature_required st b hd hl).2⟩
  | unchanged => simp [step, hd] at h
  | refuse => simp [step, hd] at h

/-! ### O motivo da recusa, para a ligação com o código

`decideReason` é `decide` com o motivo que `go/cpsync/verify.go` dá em cada ramo das etapas 7 e 8; as etapas 1 a 6
ficam resumidas em `wellFormed` e `controlOk`, e o motivo delas vem da observação (`spec/contract/
control-plane-sync-observations.json`). `decideReason_kind` prova que o tipo é sempre o de `decide`: o oráculo
confere o motivo sem que exista uma segunda regra. -/

def decideReason (st : State) (b : Bundle) : Kind × String :=
  if !b.wellFormed then (.refuse, "pre")
  else if !b.controlOk then (.refuse, "pre")
  else if b.version < st.version then (.refuse, "bundle.ROLLBACK")
  else if b.version = st.version then
    (if b.digest = st.digest then (.unchanged, "") else (.refuse, "bundle.VERSION_CONFLICT"))
  else if !b.antiDowngrade then (.refuse, "floor.ANTI_DOWNGRADE")
  else if needsSecond st b && !b.localOk then (.refuse, "floor.SECOND_SIGNATURE")
  else (.apply, "")

theorem decideReason_kind (st : State) (b : Bundle) : (decideReason st b).1 = decide st b := by
  unfold decideReason decide
  repeat' split
  all_goals simp_all

end PossessioFormal.Suite.Sync
