-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Sensor de host: modo B (análise no host) com queda registrada para o modo A (BK-N54..N58)

O sensor começa em B, a não ser que a camada seja legada ou que a configuração peça A. Durante a
execução ele só cai de B para A, nunca volta sozinho, e toda queda vira um registro com motivo. Depois
de reiniciar, continua em A enquanto o binário e a configuração forem os mesmos da queda. Em A nenhum
indicador roda no host. O que sai do host (upload de código) não depende do modo. O orçamento por ciclo
limita quantos arquivos e quantos bytes são avaliados.
-/
namespace PossessioFormal.Suite.Sensor

inductive AMode where
  | host       -- B
  | collector  -- A
  deriving DecidableEq, Repr

inductive Reason where
  | legacyTier | analyzerError | timeBudget | memoryBudget | hostLoad | configured
  deriving DecidableEq, Repr

structure SState where
  mode : AMode
  reason : Option Reason
  version : Nat
  config : Nat
  deriving DecidableEq, Repr

structure Params where
  version : Nat
  config : Nat
  legacy : Bool
  configuredA : Bool

/-- Um registro `analysis_mode_change` (BK-N57). -/
structure Change where
  reason : Reason
  deriving DecidableEq, Repr

/-- Início, igual a `analysis.New`. -/
def start (prev : SState) (p : Params) : SState :=
  if p.configuredA then ⟨.collector, some .configured, p.version, p.config⟩
  else if p.legacy then ⟨.collector, some .legacyTier, p.version, p.config⟩
  else if prev.mode = .collector ∧ prev.version = p.version ∧ prev.config = p.config then
    ⟨.collector, prev.reason, p.version, p.config⟩
  else ⟨.host, none, p.version, p.config⟩

/-- O que a medição de um arquivo ou de um ciclo mostrou. -/
inductive Obs where
  | ok
  | panic
  | slow
  | heap
  | load
  deriving DecidableEq, Repr

def obsReason : Obs → Option Reason
  | .ok => none
  | .panic => some .analyzerError
  | .slow => some .timeBudget
  | .heap => some .memoryBudget
  | .load => some .hostLoad

/-- Uma observação: em B, qualquer sinal ruim cai para A e registra; em A nada muda. -/
def step (s : SState) (o : Obs) : SState × List Change :=
  if s.mode = .host then
    match obsReason o with
    | some r => ({ s with mode := .collector, reason := some r }, [⟨r⟩])
    | none => (s, [])
  else (s, [])

def run (s : SState) : List Obs → SState × List Change
  | [] => (s, [])
  | o :: os =>
    let (s', c) := step s o
    let (s'', cs) := run s' os
    (s'', c ++ cs)

/-- Resultado da avaliação de um arquivo no host. -/
inductive Eval where
  | indicators (names : List String)
  | notEvaluatedModeA
  deriving DecidableEq, Repr

def evaluate (s : SState) (rules : List String → List String) (content : List String) : Eval :=
  match s.mode with
  | .host => .indicators (rules content)
  | .collector => .notEvaluatedModeA

/-- BK-N52: o upload depende só da configuração da raiz e do tipo do arquivo. -/
def uploads (uploadEnabled executable changed : Bool) (_ : SState) : Bool :=
  uploadEnabled && executable && changed

theorem configured_collector_starts_in_a (prev : SState) {p : Params} (h : p.configuredA = true) :
    (start prev p).mode = .collector := by
  simp [start, h]

theorem legacy_tier_starts_in_a (prev : SState) {p : Params} (h : p.legacy = true) :
    (start prev p).mode = .collector := by
  unfold start; split <;> simp_all

theorem restart_same_binary_and_config_stays_in_a {prev : SState} {p : Params}
    (hm : prev.mode = .collector) (hv : prev.version = p.version) (hc : prev.config = p.config) :
    (start prev p).mode = .collector := by
  unfold start
  split
  · rfl
  · split
    · rfl
    · simp [hm, hv, hc]

/-- BK-N58: com binário ou configuração novos, e sem outro motivo, tenta B de novo. -/
theorem new_binary_or_config_tries_b {prev : SState} {p : Params} (ha : p.configuredA = false)
    (hl : p.legacy = false) (hd : prev.version ≠ p.version ∨ prev.config ≠ p.config) :
    (start prev p).mode = .host := by
  unfold start
  simp only [ha, hl, Bool.false_eq_true, ite_false]
  split
  · rename_i h; rcases hd with hd | hd <;> exact absurd (by simp_all) hd
  · rfl

theorem step_of_collector {s : SState} (h : s.mode = .collector) (o : Obs) : step s o = (s, []) := by
  simp [step, h]

theorem step_never_returns_to_b {s : SState} (h : s.mode = .collector) (o : Obs) : (step s o).1.mode = .collector := by
  rw [step_of_collector h]; exact h

/-- BK-N58: depois da queda, nenhuma sequência de observações devolve o sensor ao modo B. -/
theorem no_automatic_return_to_b {s : SState} (h : s.mode = .collector) (os : List Obs) :
    (run s os).1.mode = .collector := by
  induction os generalizing s with
  | nil => exact h
  | cons o os ih => exact ih (step_never_returns_to_b h o)

/-- BK-N57: toda queda de B para A vem com exatamente um registro, com o motivo da observação. -/
theorem every_fallback_recorded {s : SState} {o : Obs} (hb : s.mode = .host) (ha : (step s o).1.mode = .collector) :
    ∃ r, obsReason o = some r ∧ (step s o).2 = [⟨r⟩] ∧ (step s o).1.reason = some r := by
  cases hr : obsReason o with
  | none => simp [step, hb, hr] at ha
  | some r => exact ⟨r, rfl, by simp [step, hb, hr], by simp [step, hb, hr]⟩

/-- Sem sinal ruim o modo não muda e nada é registrado. -/
theorem ok_changes_nothing (s : SState) : step s .ok = (s, []) := by
  unfold step; split <;> rfl

/-- Numa execução, o número de registros é no máximo um: a queda acontece uma vez. -/
theorem run_of_collector {s : SState} (h : s.mode = .collector) (os : List Obs) : run s os = (s, []) := by
  induction os with
  | nil => rfl
  | cons o os ih => simp only [run, step_of_collector h, ih, List.nil_append]

/-- Numa execução, o número de registros é no máximo um: a queda acontece uma vez. -/
theorem at_most_one_change_per_run (s : SState) (os : List Obs) : (run s os).2.length ≤ 1 := by
  induction os generalizing s with
  | nil => simp [run]
  | cons o os ih =>
    simp only [run]
    by_cases hm : s.mode = .host
    · cases hr : obsReason o with
      | none =>
        have hs : step s o = (s, []) := by simp [step, hm, hr]
        rw [hs]; simpa using ih s
      | some r =>
        have hs : step s o = ({ s with mode := .collector, reason := some r }, [⟨r⟩]) := by simp [step, hm, hr]
        rw [hs, run_of_collector (by rfl)]
        simp
    · have hs : step s o = (s, []) := by simp [step, hm]
      rw [hs]; simpa using ih s

theorem mode_a_never_runs_indicators {s : SState} (h : s.mode = .collector) (rules : List String → List String)
    (content : List String) : evaluate s rules content = .notEvaluatedModeA := by
  simp [evaluate, h]

/-- BK-N58: uma queda nunca muda o que é enviado. -/
theorem fallback_does_not_change_uploads (u e c : Bool) (s s' : SState) : uploads u e c s = uploads u e c s' := rfl

/-! ## Orçamento por ciclo (BK-N55) -/

structure Budget where
  maxFiles : Nat
  maxBytes : Nat
  maxFile : Nat

/-- Avalia arquivos em ordem; o que não cabe espera o próximo ciclo; acima de `maxFile`, `too_large`. -/
def cycle (b : Budget) : Nat → Nat → List Nat → List Nat
  | _, _, [] => []
  | files, bytes, sz :: rest =>
    if sz ≤ b.maxFile ∧ files < b.maxFiles ∧ bytes + sz ≤ b.maxBytes then sz :: cycle b (files + 1) (bytes + sz) rest
    else cycle b files bytes rest

theorem cycle_bounds (b : Budget) (sizes : List Nat) :
    ∀ files bytes, files ≤ b.maxFiles → bytes ≤ b.maxBytes →
      files + (cycle b files bytes sizes).length ≤ b.maxFiles ∧ bytes + (cycle b files bytes sizes).sum ≤ b.maxBytes := by
  induction sizes with
  | nil => intro f y hf hy; simpa [cycle] using And.intro hf hy
  | cons sz rest ih =>
    intro f y hf hy
    unfold cycle
    split
    · rename_i h
      obtain ⟨_, h2, h3⟩ := h
      have := ih (f + 1) (y + sz) (by omega) h3
      simp only [List.length_cons, List.sum_cons]
      omega
    · exact ih f y hf hy

/-- Num ciclo, no máximo `maxFiles` arquivos e `maxBytes` bytes são avaliados, cada um com até `maxFile`. -/
theorem cycle_within_budget (b : Budget) (sizes : List Nat) :
    (cycle b 0 0 sizes).length ≤ b.maxFiles ∧ (cycle b 0 0 sizes).sum ≤ b.maxBytes := by
  have := cycle_bounds b sizes 0 0 (Nat.zero_le _) (Nat.zero_le _)
  omega

theorem cycle_each_file_bounded (b : Budget) (sizes : List Nat) :
    ∀ files bytes, ∀ x ∈ cycle b files bytes sizes, x ≤ b.maxFile := by
  induction sizes with
  | nil => intro _ _ x hx; simp [cycle] at hx
  | cons sz rest ih =>
    intro f y x hx
    unfold cycle at hx
    split at hx
    · rename_i h
      rcases List.mem_cons.mp hx with e | e
      · exact e ▸ h.1
      · exact ih _ _ x e
    · exact ih f y x hx

end PossessioFormal.Suite.Sensor
