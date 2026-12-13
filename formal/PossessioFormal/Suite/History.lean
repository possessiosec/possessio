-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# História do aparelho (S-0043, BK-DH01..DH15, BK-EV04, BK-EV09)

Modelos de `go/history` e `go/history/vault` (spec/suite/device-history.md):

* **Cadeia do sujeito** (BK-DH07, BK-DH14, ST-403, ST-404): cada linha tem `prev`, corpo e `hash = H(prev, corpo)`; o corpo leva o
  `sprev` (o hash da linha anterior do mesmo sujeito) e o `seq`. O verificador do pacote confere o hash de cada linha,
  a ordem estrita dos `seq` e que o `sprev` de cada linha é o hash da anterior. Com `H` sem colisão (hipótese, nunca
  axioma, como em `AuditChain`), alterar, apagar ou reordenar uma linha do meio é detectado.
* **Expurgo** (BK-DH08, BK-DH15): a memória guarda só entradas com menos de `R`; os segmentos fechados que ficam no
  disco não têm linha com `R` ou mais; o expurgo de 24 horas nunca remove um pacote congelado, e o expurgo dos pacotes
  só remove o que já venceu.
* **Sem corpo** (BK-DH01, BK-DH02): uma entrada aceita pelo validador só tem campos da lista fechada, e nenhum campo de
  corpo, cabeçalho, token ou identificador cru está nela.
* **Máscara do cofre** (BK-EV09, BK-EV10, ST-418): valor de cabeçalho de credencial nunca fica, os nomes ficam, tráfego
  limpo não muda e mascarar de novo não muda nada.
* **Concessão do cofre** (BK-EV04): uma leitura aceita tem leitor nomeado, concessão de outra pessoa, dentro do prazo,
  de no máximo 8 horas, cobrindo a sessão.

Tempos em segundos inteiros (`Int`), como os relógios do Go truncados.
-/
namespace PossessioFormal.Suite.History

/-! ## Cadeia do sujeito -/

variable {D B : Type}

/-- Uma linha do pacote: `prev` global, corpo e `hash`. -/
structure Line (D B : Type) where
  prev : D
  body : B
  hash : D

/-- `H` sem colisão (a segurança do SHA-256 como hipótese). -/
def Injective2 (H : D → B → D) : Prop := ∀ p b p' b', H p b = H p' b' → p = p' ∧ b = b'

/-- O verificador da cadeia do sujeito: hash de cada linha, `seq` estritamente crescente e `sprev` = hash anterior. -/
def chainOK [DecidableEq D] (H : D → B → D) (sp : B → D) (sq : B → Nat) : List (Line D B) → Bool
  | [] => true
  | [l] => l.hash == H l.prev l.body
  | l :: m :: ls => l.hash == H l.prev l.body && decide (sq l.body < sq m.body) && sp m.body == l.hash &&
      chainOK H sp sq (m :: ls)

theorem chainOK_cons [DecidableEq D] (H : D → B → D) (sp : B → D) (sq : B → Nat) (l m : Line D B) (ls : List (Line D B))
    (h : chainOK H sp sq (l :: m :: ls) = true) :
    l.hash = H l.prev l.body ∧ sq l.body < sq m.body ∧ sp m.body = l.hash ∧ chainOK H sp sq (m :: ls) = true := by
  simp [chainOK] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2, h.2⟩

/-- Linha alterada sem recalcular o hash: o hash da própria linha deixa de conferir. -/
theorem edit_without_rehash_detected (H : D → B → D) (hi : Injective2 H) (l : Line D B) (b' : B)
    (hl : l.hash = H l.prev l.body) (hb : b' ≠ l.body) : l.hash ≠ H l.prev b' := by
  intro h
  exact hb (hi _ _ _ _ (hl.symm.trans h)).2.symm

/-- Linha alterada com o hash recalculado: o `sprev` da linha seguinte do sujeito aponta para o hash antigo e a
cadeia quebra. -/
theorem rehash_breaks_next [DecidableEq D] (H : D → B → D) (sp : B → D) (sq : B → Nat) (hi : Injective2 H)
    (l m : Line D B) (ls : List (Line D B)) (b' : B) (hb : b' ≠ l.body)
    (hok : chainOK H sp sq (l :: m :: ls) = true) :
    chainOK H sp sq (⟨l.prev, b', H l.prev b'⟩ :: m :: ls) = false := by
  have ⟨h1, _, h3, _⟩ := chainOK_cons H sp sq l m ls hok
  have hne : H l.prev b' ≠ l.hash := by
    intro h
    exact hb (hi _ _ _ _ (h.trans h1)).2
  cases hc : chainOK H sp sq (⟨l.prev, b', H l.prev b'⟩ :: m :: ls) with
  | false => rfl
  | true =>
    have ⟨_, _, h3', _⟩ := chainOK_cons H sp sq _ m ls hc
    exact absurd (h3'.symm.trans h3) hne

/-- Linha do meio apagada: a linha seguinte aponta (`sprev`) para a apagada; para conferir, a apagada teria o mesmo
hash da anterior, e então o mesmo corpo, o que o `seq` estritamente crescente impede. -/
theorem removal_detected [DecidableEq D] (H : D → B → D) (sp : B → D) (sq : B → Nat) (hi : Injective2 H)
    (a m b : Line D B) (ls : List (Line D B)) (hok : chainOK H sp sq (a :: m :: b :: ls) = true) :
    chainOK H sp sq (a :: b :: ls) = false := by
  have ⟨ha, hlt, _, hrest⟩ := chainOK_cons H sp sq a m (b :: ls) hok
  have ⟨hm, _, hspb, _⟩ := chainOK_cons H sp sq m b ls hrest
  cases hc : chainOK H sp sq (a :: b :: ls) with
  | false => rfl
  | true =>
    have ⟨_, _, hspb', _⟩ := chainOK_cons H sp sq a b ls hc
    have heq : H m.prev m.body = H a.prev a.body := by rw [← hm, ← ha, ← hspb, hspb']
    have hbody := (hi _ _ _ _ heq).2
    rw [hbody] at hlt
    exact absurd hlt (Nat.lt_irrefl _)

/-- Duas linhas trocadas de lugar: o `seq` deixa de crescer. -/
theorem swap_detected [DecidableEq D] (H : D → B → D) (sp : B → D) (sq : B → Nat)
    (a b : Line D B) (ls : List (Line D B)) (hok : chainOK H sp sq (a :: b :: ls) = true) :
    chainOK H sp sq (b :: a :: ls) = false := by
  have ⟨_, hlt, _, _⟩ := chainOK_cons H sp sq a b ls hok
  cases hc : chainOK H sp sq (b :: a :: ls) with
  | false => rfl
  | true =>
    have ⟨_, hlt', _, _⟩ := chainOK_cons H sp sq b a ls hc
    exact absurd (Nat.lt_trans hlt hlt') (Nat.lt_irrefl _)

/-! ## Expurgo e retenção -/

/-- Entrada na memória: hora em segundos. -/
structure Entry where
  at_ : Int

/-- Expurgo da memória: fica só o que tem menos de `R` (BK-DH08). -/
def purgeMemory (R now : Int) (es : List Entry) : List Entry := es.filter (fun e => decide (now - e.at_ < R))

theorem purgeMemory_bound (R now : Int) (es : List Entry) : ∀ e ∈ purgeMemory R now es, now - e.at_ < R := by
  intro e he
  simp [purgeMemory] at he
  exact he.2

/-- Nada que ainda é novo sai da memória. -/
theorem purgeMemory_keeps_recent (R now : Int) (es : List Entry) (e : Entry) (he : e ∈ es) (hr : now - e.at_ < R) :
    e ∈ purgeMemory R now es := by
  simp [purgeMemory]
  exact ⟨he, hr⟩

/-- Um segmento fechado: hora da primeira e da última linha. -/
structure Segment where
  first : Int
  last : Int

/-- O disco remove o segmento fechado cuja última linha é mais velha que `R - (A + P)`, com `A` a idade máxima do
segmento e `P` o intervalo do expurgo (`SegmentExpired`). -/
def keptOnDisk (R A P now : Int) (s : Segment) : Bool := decide (¬ s.last < now - (R - (A + P)))

/-- Nenhuma linha de um segmento que fica no disco chega a `R` (BK-DH08, ST-402): com segmentos de no máximo `A` e
o expurgo rodando a cada `P > 0`, a linha mais velha que fica tem menos de `R`. -/
theorem disk_line_younger_than_retention (R A P now t : Int) (s : Segment) (hP : 0 < P)
    (hseg : s.last - s.first ≤ A) (ht : s.first ≤ t ∧ t ≤ s.last) (hk : keptOnDisk R A P now s = true) :
    now - t < R := by
  simp [keptOnDisk] at hk
  have hp : 0 < P := hP
  omega

/-- Até o próximo expurgo (no máximo `P` depois), a linha ainda tem menos de `R`. -/
theorem disk_line_younger_until_next_purge (R A P now t d : Int) (s : Segment) (hd : 0 ≤ d ∧ d < P)
    (hseg : s.last - s.first ≤ A) (ht : s.first ≤ t ∧ t ≤ s.last) (hk : keptOnDisk R A P now s = true) :
    now + d - t < R := by
  simp [keptOnDisk] at hk
  omega

/-- Um pacote congelado: válido até `until`. -/
structure Hold where
  id : Nat
  until_ : Int

/-- O estado: entradas de 24 horas e pacotes congelados. -/
structure Store where
  entries : List Entry
  holds : List Hold

/-- O expurgo de 24 horas mexe só nas entradas. -/
def rollingPurge (R now : Int) (s : Store) : Store := { s with entries := purgeMemory R now s.entries }

/-- O expurgo de 24 horas nunca remove um pacote congelado (BK-DH15). -/
theorem rolling_purge_never_removes_hold (R now : Int) (s : Store) : (rollingPurge R now s).holds = s.holds := rfl

/-- O expurgo dos pacotes remove só o que já venceu (`HoldExpired`: `now ≥ until`). -/
def holdPurge (now : Int) (hs : List Hold) : List Hold := hs.filter (fun h => decide (now < h.until_))

theorem hold_purge_keeps_unexpired (now : Int) (hs : List Hold) (h : Hold) (hh : h ∈ hs) (hu : now < h.until_) :
    h ∈ holdPurge now hs := by
  simp [holdPurge]
  exact ⟨hh, hu⟩

theorem hold_purge_removes_only_expired (now : Int) (hs : List Hold) (h : Hold) (hh : h ∈ hs) (hgone : h ∉ holdPurge now hs) :
    h.until_ ≤ now := by
  simp [holdPurge] at hgone
  have := hgone hh
  omega

/-! ## Sem corpo -/

/-- A lista fechada de campos de uma entrada (§1). -/
def allowed : List String :=
  ["at", "method", "route", "path", "status", "decision", "reason", "mode", "flow_level", "flow_reason", "waf_rules",
   "waf_mode", "waf_block", "divert", "latency_ms", "req_size", "resp_size", "dev", "cert", "dkey", "acct", "ip", "ses",
   "dl_seq", "dl_hash", "sprev"]

/-- Primeira parte de `ValidateFields`: todo campo está na lista fechada. -/
def fieldsOK {V : Type} (fs : List (String × V)) : Bool := fs.all (fun f => allowed.contains f.1)

/-- Campos que nunca podem existir numa entrada: corpo, cabeçalhos, tokens e identificadores crus. -/
def forbidden : List String :=
  ["body", "req_body", "resp_body", "headers", "authorization", "cookie", "dpop", "token", "query", "raw_path",
   "device_id", "jkt", "x5t#S256", "sub", "sub_hash", "client_ip", "source", "rid"]

theorem forbidden_not_allowed : ∀ k ∈ forbidden, k ∉ allowed := by decide

/-- Uma entrada aceita pelo validador não tem corpo, cabeçalho, token nem identificador cru (BK-DH01, BK-DH02,
ST-400). -/
theorem validated_entry_has_no_forbidden_field {V : Type} (fs : List (String × V)) (h : fieldsOK fs = true) :
    ∀ f ∈ fs, f.1 ∉ forbidden := by
  intro f hf hforb
  simp [fieldsOK, List.all_eq_true] at h
  exact forbidden_not_allowed f.1 hforb (by simpa using h f.1 f.2 hf)

/-! ## Concessão do cofre (BK-EV04) -/

/-- Uma concessão: quem recebe, quem concede, a sessão (`none` = todas), início e fim. -/
structure Grant where
  to : String
  by_ : String
  session : Option String
  from_ : Int
  until_ : Int

/-- Oito horas em segundos. -/
def maxGrant : Int := 8 * 3600

/-- `Grant.Check` do Go: devolve `true` só quando todas as condições valem. -/
def check (g : Grant) (reader session : String) (now : Int) : Bool :=
  decide (g.by_ ≠ g.to) && decide (g.from_ < g.until_) && decide (g.until_ - g.from_ ≤ maxGrant) && decide (reader = g.to) &&
  (match g.session with | none => true | some s => decide (s = session)) && decide (g.from_ ≤ now) && decide (now < g.until_)

/-- Uma leitura aceita: leitor nomeado, concessão de outra pessoa, de no máximo 8 horas, dentro do prazo e cobrindo a
sessão (ST-411). -/
theorem granted_read_is_bounded (g : Grant) (reader session : String) (now : Int) (h : check g reader session now = true) :
    reader = g.to ∧ g.by_ ≠ reader ∧ g.until_ - g.from_ ≤ maxGrant ∧ g.from_ ≤ now ∧ now < g.until_ ∧
      (g.session = none ∨ g.session = some session) := by
  cases hs : g.session with
  | none =>
    simp [check, hs] at h
    obtain ⟨⟨⟨⟨⟨h1, _⟩, h3⟩, h4⟩, h5⟩, h6⟩ := h
    exact ⟨h4, h4 ▸ h1, h3, h5, h6, Or.inl rfl⟩
  | some s =>
    simp [check, hs] at h
    obtain ⟨⟨⟨⟨⟨⟨h1, _⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩ := h
    exact ⟨h4, h4 ▸ h1, h3, h6, h7, Or.inr (by rw [h5])⟩

/-- Ninguém lê com uma concessão que deu a si mesmo. -/
theorem no_self_grant (g : Grant) (session : String) (now : Int) (h : g.by_ = g.to) : check g g.to session now = false := by
  simp [check, h]

/-! ## Máscara de cabeçalhos do cofre (BK-EV09) -/

/-- O valor que fica no lugar de uma credencial (`vault.Redacted`). -/
def redacted : String := "[redacted]"

/-- `redactHeaders` do Go: nome na lista fechada de credenciais (`cred`, sobre o nome em minúsculas) ou valor que a
heurística de segredo acusa (`secret`, BK-T21) vira `redacted`; o nome fica. As duas funções ficam abstratas: o
teorema vale para qualquer lista e qualquer heurística. -/
def redactHeaders (cred : String → Bool) (secret : String → String → Bool) (hs : List (String × String)) :
    List (String × String) :=
  hs.map fun h => if cred h.1 || secret h.1 h.2 then (h.1, redacted) else h

/-- Valor de cabeçalho de credencial nunca fica: todo cabeçalho de credencial na saída tem `redacted` (ST-418). -/
theorem credential_value_never_kept (cred : String → Bool) (secret : String → String → Bool) (hs : List (String × String)) :
    ∀ h ∈ redactHeaders cred secret hs, cred h.1 = true → h.2 = redacted := by
  intro h hh hc
  simp only [redactHeaders, List.mem_map] at hh
  obtain ⟨x, _, rfl⟩ := hh
  by_cases hx : (cred x.1 || secret x.1 x.2) = true
  · simp [hx]
  · simp only [Bool.or_eq_true, not_or] at hx
    simp_all

/-- Os nomes e a ordem dos cabeçalhos ficam: só valores mudam. -/
theorem redact_keeps_names (cred : String → Bool) (secret : String → String → Bool) (hs : List (String × String)) :
    (redactHeaders cred secret hs).map Prod.fst = hs.map Prod.fst := by
  induction hs with
  | nil => rfl
  | cons x xs ih =>
    simp only [redactHeaders, List.map_cons, List.map_map] at ih ⊢
    by_cases hx : (cred x.1 || secret x.1 x.2) = true <;> simp_all

/-- Tráfego sem credencial nem segredo é gravado sem mudança. -/
theorem redact_clean_unchanged (cred : String → Bool) (secret : String → String → Bool) (hs : List (String × String))
    (h : ∀ x ∈ hs, cred x.1 = false ∧ secret x.1 x.2 = false) : redactHeaders cred secret hs = hs := by
  have hid : ∀ x ∈ hs, (fun h => if (cred h.1 || secret h.1 h.2) = true then (h.1, redacted) else h) x = id x := by
    intro x hx
    have := h x hx
    simp [this]
  unfold redactHeaders
  rw [List.map_congr_left hid, List.map_id]

/-- Mascarar de novo não muda nada (a exportação passa o registro outra vez pela máscara, BK-EV10). -/
theorem redact_idempotent (cred : String → Bool) (secret : String → String → Bool) (hs : List (String × String)) :
    redactHeaders cred secret (redactHeaders cred secret hs) = redactHeaders cred secret hs := by
  unfold redactHeaders
  rw [List.map_map]
  apply List.map_congr_left
  intro x _
  by_cases hx : cred x.1 = true ∨ secret x.1 x.2 = true <;> simp [hx]

end PossessioFormal.Suite.History
