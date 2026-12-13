-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Gate: decisor único, modos por rota e anti-downgrade (S-0001, S-0003, BK-X1..X6, BK-X21)

A decisão sai só do gate; o adaptador aplica o veredito como veio. O modo é configuração do
servidor, `enforce` por padrão; `monitor` e `off` têm dono e prazo de no máximo 30 dias e viram
`enforce` quando vencem. Em qualquer modo, o que está vinculado é recusado sem a prova.
-/
namespace PossessioFormal.Suite

inductive Mode where
  | off | monitor | enforce
  deriving DecidableEq, Repr

/-- Configuração de uma rota. `mode = none` = rota sem configuração. Tempos em segundos. -/
structure RouteConfig where
  mode : Option Mode
  setAt : Nat
  expiresAt : Nat
  owner : Option String

def maxRelaxSeconds : Nat := 30 * 86_400

/-- BK-X4: `monitor`/`off` precisam de dono e de prazo de até 30 dias. -/
def configValid (c : RouteConfig) : Bool :=
  match c.mode with
  | none | some .enforce => true
  | some _ => c.owner.isSome && decide (c.expiresAt ≤ c.setAt + maxRelaxSeconds)

def effectiveMode (c : RouteConfig) (now : Nat) : Mode :=
  match c.mode with
  | none | some .enforce => .enforce
  | some m => if now < c.expiresAt then m else .enforce

/-- O que o gate sabe da requisição depois das checagens. -/
structure Request where
  /-- token com cnf, aparelho registrado ou sessão DBSC já vinculada -/
  bound : Bool
  /-- todas as provas exigidas conferem -/
  proofOk : Bool
  /-- cache, cadastro, JWKS e relógio disponíveis -/
  depsUp : Bool
  /-- qualquer coisa que o cliente diga sobre o modo (cabeçalho, cookie, claim) -/
  clientModeHint : Option Mode

inductive Verdict where
  | allow | deny | unavailable
  deriving DecidableEq, Repr

def decide (m : Mode) (r : Request) : Verdict :=
  if r.bound && !r.proofOk then .deny
  else match m with
    | .enforce => if !r.depsUp then .unavailable else if r.proofOk then .allow else .deny
    | .monitor => if !r.depsUp && r.bound then .unavailable else .allow
    | .off => .allow

/-- O gate usa o modo efetivo da configuração do servidor. -/
def gate (c : RouteConfig) (now : Nat) (r : Request) : Verdict := decide (effectiveMode c now) r

/-- Adaptador fino (BK-X21): repassa ao backend só quando o veredito é `allow`. -/
def thinAdapterForwards (v : Verdict) : Bool := v == .allow

theorem default_is_enforce {c : RouteConfig} (h : c.mode = none) (now : Nat) : effectiveMode c now = .enforce := by
  simp [effectiveMode, h]

theorem relaxed_mode_expires {c : RouteConfig} {now : Nat} (h : c.expiresAt ≤ now) : effectiveMode c now = .enforce := by
  unfold effectiveMode
  split <;> simp_all

theorem relaxed_mode_lasts_at_most_30_days {c : RouteConfig} {m : Mode} (hv : configValid c = true)
    (hm : c.mode = some m) (hr : m ≠ .enforce) {now : Nat} (hlate : c.setAt + maxRelaxSeconds ≤ now) :
    effectiveMode c now = .enforce := by
  apply relaxed_mode_expires
  unfold configValid at hv
  rw [hm] at hv
  cases m <;> simp_all <;> omega

theorem anti_downgrade_every_mode (m : Mode) {r : Request} (hb : r.bound = true) (hp : r.proofOk = false) :
    decide m r = .deny := by
  cases m <;> simp [decide, hb, hp]

theorem enforce_allows_only_proven {r : Request} (h : decide .enforce r = .allow) : r.proofOk = true ∧ r.depsUp = true := by
  unfold decide at h
  cases hb : r.bound <;> cases hp : r.proofOk <;> cases hd : r.depsUp <;> simp_all

theorem fail_closed_enforce {r : Request} (h : r.depsUp = false) : decide .enforce r ≠ .allow := by
  unfold decide
  cases hb : r.bound <;> cases hp : r.proofOk <;> simp_all

theorem fail_closed_monitor_when_bound {r : Request} (hd : r.depsUp = false) (hb : r.bound = true) :
    decide .monitor r ≠ .allow := by
  unfold decide
  cases hp : r.proofOk <;> simp_all

theorem client_cannot_choose_mode (m : Mode) (r : Request) (hint : Option Mode) :
    decide m { r with clientModeHint := hint } = decide m r := by
  rfl

theorem gate_after_expiry_is_enforce {c : RouteConfig} {now : Nat} (h : c.expiresAt ≤ now) (r : Request) :
    gate c now r = decide .enforce r := by
  simp [gate, relaxed_mode_expires h]

theorem adapter_forwards_only_allow (v : Verdict) : thinAdapterForwards v = true ↔ v = .allow := by
  cases v <;> simp [thinAdapterForwards]

/-! ## MODE_SET_AT: o teto de 30 dias conta do relógio da carga (BK-X4) -/

/-- Folga de relógio aceita para `setAt` à frente da carga (`MaxSetAtSkew`). -/
def maxSetAtSkew : Nat := 300

/-- Validade na carga: além de dono e prazo, `setAt` não pode estar no futuro do relógio do gate. -/
def configValidAt (c : RouteConfig) (load : Nat) : Bool :=
  configValid c && (match c.mode with
    | none | some .enforce => true
    | some _ => Decidable.decide (c.setAt ≤ load + maxSetAtSkew))

/-- Sem a checagem de `setAt`, um arquivo válido mantém a rota relaxada por quanto tempo quiser. -/
theorem configValid_alone_unbounded (horizon : Nat) :
    ∃ c : RouteConfig, configValid c = true ∧ effectiveMode c horizon = .monitor := by
  refine ⟨{ mode := some .monitor, setAt := horizon, expiresAt := horizon + 1, owner := some "o" }, ?_, ?_⟩
  · simp only [configValid, Option.isSome_some, Bool.true_and, decide_eq_true_eq]; unfold maxRelaxSeconds; omega
  · simp [effectiveMode]

/-- Com a checagem, o modo relaxado acaba no máximo 30 dias (mais a folga) depois da carga. -/
theorem relaxed_mode_bounded_from_load {c : RouteConfig} {load now : Nat} (hv : configValidAt c load = true)
    (hlate : load + maxSetAtSkew + maxRelaxSeconds ≤ now) : effectiveMode c now = .enforce := by
  unfold configValidAt configValid at hv
  unfold effectiveMode
  cases hm : c.mode with
  | none => rfl
  | some m =>
    cases m with
    | enforce => rfl
    | off | monitor =>
      simp only [hm, Bool.and_eq_true, decide_eq_true_eq] at hv
      have : ¬ now < c.expiresAt := by omega
      simp [this]

/-! ## device.NO_SUBJECT (BK-S5, ST-116) -/

/-- Etapa de vínculo ao aparelho: `none` = passa, `some motivo` = recusa. Token verificado sem `sub`
    recusa; sem token verificado a etapa não tem usuário a conferir e o token ausente já recusou antes. -/
def deviceStep (tokenVerified : Bool) (sub : Option String) (boundTo : String → Bool) : Option String :=
  if tokenVerified then
    match sub with
    | none => some "device.NO_SUBJECT"
    | some s => if boundTo s then none else some "device.NOT_BOUND"
  else none

theorem verified_token_without_sub_denied (b : String → Bool) : deviceStep true none b = some "device.NO_SUBJECT" := rfl

/-- Passar pela etapa com token verificado exige um `sub` vinculado ao aparelho. -/
theorem device_pass_needs_bound_subject {sub : Option String} {b : String → Bool}
    (h : deviceStep true sub b = none) : ∃ s, sub = some s ∧ b s = true := by
  unfold deviceStep at h
  cases sub with
  | none => simp at h
  | some s => exact ⟨s, rfl, by simpa using h⟩

/-! ## Caminho: recusar, nunca reescrever (ST-115)

Bytes do caminho. O gate só aceita o caminho que proxy e backend leem igual; o modelo cobre o escape de
caractere não reservado (RFC 3986 §6.2.2.2), que o backend decodifica e o proxy não. As demais recusas
(`%2f`, `..`, `;`, `//` etc.) são conferidas pelos casos de contrato. -/

def hexVal (c : Nat) : Option Nat :=
  if 48 ≤ c ∧ c ≤ 57 then some (c - 48)
  else if 65 ≤ c ∧ c ≤ 70 then some (c - 55)
  else if 97 ≤ c ∧ c ≤ 102 then some (c - 87)
  else none

def unreservedByte (b : Nat) : Bool :=
  (65 ≤ b && b ≤ 90) || (97 ≤ b && b ≤ 122) || (48 ≤ b && b ≤ 57) || b == 45 || b == 46 || b == 95 || b == 126

/-- Valor do escape `%hl`, se os dois dígitos são hexadecimais. -/
def escByte (h l : Nat) : Option Nat :=
  match hexVal h, hexVal l with
  | some a, some b => some (a * 16 + b)
  | _, _ => none

/-- Há escape inválido, truncado ou de caractere não reservado. -/
def badEscape : List Nat → Bool
  | [] => false
  | c :: rest =>
    if c = 37 then
      match rest with
      | h :: l :: r => (match escByte h l with | some v => unreservedByte v | none => true) || badEscape r
      | _ => true
    else badEscape rest

/-- O que o backend faz (normalização de §6.2.2.2): decodifica escapes de não reservados. -/
def decodeUnreserved : List Nat → List Nat
  | [] => []
  | c :: rest =>
    if c = 37 then
      match rest with
      | h :: l :: r =>
        match escByte h l with
        | some v => if unreservedByte v then v :: decodeUnreserved r else 37 :: h :: l :: decodeUnreserved r
        | none => 37 :: h :: l :: decodeUnreserved r
      | _ => c :: rest
    else c :: decodeUnreserved rest

def normalizePath (p : List Nat) : Option (List Nat) :=
  if p.head? = some 47 ∧ p.all (fun c => 0x21 ≤ c && c ≤ 0x7e) = true ∧ badEscape p = false then some p else none

theorem normalize_never_rewrites {p q : List Nat} (h : normalizePath p = some q) : q = p := by
  unfold normalizePath at h
  split at h <;> simp_all

theorem no_bad_escape_backend_reads_same : ∀ p : List Nat, badEscape p = false → decodeUnreserved p = p
  | [] => fun _ => rfl
  | c :: rest => fun h => by
    by_cases hc : c = 37
    · subst hc
      match rest, h with
      | [], h => simp [badEscape] at h
      | [_], h => simp [badEscape] at h
      | h1 :: l :: r, h =>
        simp only [badEscape, ↓reduceIte, Bool.or_eq_false_iff] at h
        have ih := no_bad_escape_backend_reads_same r h.2
        simp only [decodeUnreserved, ↓reduceIte]
        cases he : escByte h1 l with
        | none => simp [he] at h
        | some v =>
          have hv : unreservedByte v = false := by simpa [he] using h.1
          simp [hv, ih]
    · unfold badEscape at h; simp only [hc, ↓reduceIte] at h
      unfold decodeUnreserved; simp only [hc, ↓reduceIte, no_bad_escape_backend_reads_same rest h]

/-- ST-115: caminho aceito é lido igual pelo proxy e pelo backend. -/
theorem accepted_path_same_for_backend {p q : List Nat} (h : normalizePath p = some q) : decodeUnreserved q = q := by
  have hq := normalize_never_rewrites h
  subst hq
  unfold normalizePath at h
  split at h
  · rename_i hc; exact no_bad_escape_backend_reads_same _ hc.2.2
  · simp at h

/-! ## De onde vem `bound` (BK-X3, BK-S5): cadastro de aparelhos e sessão DBSC

Até aqui `bound` era uma entrada. Esta seção calcula `bound` como o gate faz nas etapas 4 a 6 de
`go/gate/gate.go`, a partir do que o token, o cadastro e o módulo DBSC dizem, e prova
o anti-downgrade sobre esses fatos. O proof entra já verificado contra a própria chave (`Validator.lean`);
o cadastro e o módulo são oráculos.

A versão anterior do código só perguntava ao cadastro se o usuário tinha aparelho quando o pedido vinha **sem**
proof, e só consultava a sessão DBSC na rota mista quando o pedido vinha **sem** cabeçalho `DPoP`. A revisão
independente de 2026-11-30 mostrou que isso abria o anti-downgrade em `monitor` e `off`; os dois teoremas
`old_*` guardam o contraexemplo. -/

/-- O que o cadastro responde sobre a chave do proof (`FindByJKT` seguido de `CheckDevice`). -/
inductive KeyDevice where
  /-- nenhum aparelho com essa chave -/
  | unknown
  /-- aparelho existe e está revogado ou suspenso -/
  | inactive
  /-- aparelho ativo de outro usuário -/
  | activeOther
  /-- aparelho ativo deste usuário (e, se a rota pede, com o mesmo certificado) -/
  | activeSame
  deriving DecidableEq, Repr

/-- Fatos de um pedido numa rota que exige aparelho, depois das etapas 1 a 3. -/
structure DeviceFacts where
  /-- o token verificado tem `cnf` -/
  tokenCnf : Bool
  /-- veio um proof DPoP que confere com a própria chave -/
  hasProof : Bool
  /-- resposta do cadastro para a chave do proof; só vale com `hasProof` -/
  key : KeyDevice
  /-- o token verificado tem `sub` -/
  subjectKnown : Bool
  /-- `HasBoundDevice(sub)`: o usuário tem ou já teve aparelho vinculado (ativo, suspenso ou revogado) -/
  subjectHasDevice : Bool
  /-- o cadastro respondeu -/
  registryUp : Bool

/-- O aparelho do pedido foi conferido para este usuário (`e.device != nil`). -/
def deviceVerified (f : DeviceFacts) : Bool :=
  f.registryUp && f.hasProof && f.subjectKnown && f.key == .activeSame

/-- A chave do proof é de um aparelho ativo (`dev != nil && dev.Active`). -/
def boundByKey (f : DeviceFacts) : Bool :=
  f.registryUp && f.hasProof && (f.key == .activeSame || f.key == .activeOther)

/-- `e.bound` na rota com aparelho, como o gate calcula hoje: o cadastro é consultado com ou sem proof. -/
def deviceBound (f : DeviceFacts) : Bool :=
  f.tokenCnf || boundByKey f || (f.registryUp && f.subjectKnown && !deviceVerified f && f.subjectHasDevice)

/-- `e.boundUnknown`: o token não traz `cnf`, havia o que perguntar ao cadastro (um usuário a conferir ou a chave
de um proof) e o cadastro não respondeu. Cadastro fora do ar falha fechado: uma chave de proof que não deu para
consultar é "não sei", e "não sei" nunca vale como "não vinculado". -/
def deviceBoundUnknown (f : DeviceFacts) : Bool :=
  !f.registryUp && !f.tokenCnf && (f.subjectKnown || f.hasProof)

/-- O cálculo anterior à correção: sem proof, pergunta ao cadastro; com proof, só olha a chave do proof. -/
def oldDeviceBound (f : DeviceFacts) : Bool :=
  f.tokenCnf || boundByKey f || (f.registryUp && !f.hasProof && f.subjectKnown && f.subjectHasDevice)

/-- `Gate.verdict`: a regra do modo, mais "sem saber se há vínculo, não passa". Em `off`, pedido vinculado com uma
dependência fora do ar (cadastro, JWKS ou cache de replay) fica indisponível, também o token com `cnf` e a própria
prova: sem o cadastro a revogação do aparelho não é conferida, e sem o cache a prova pode ser repetida (decisão do
mantenedor em 2026-12-09, que tirou a exceção do `cnf`; a regra anterior é `oldVerdict`). O último argumento, se o
token traz `cnf`, ficou só para a regra anterior e para quem chama com os mesmos fatos. -/
def verdict (m : Mode) (r : Request) (boundUnknown _tokenCnf : Bool) : Verdict :=
  match decide m r with
  | .allow =>
    if boundUnknown then .unavailable
    else if m == .off && r.bound && !r.depsUp then .unavailable
    else .allow
  | v => v

/-- A regra de `verdict` antes de 2026-12-09: em `off` com dependência fora do ar, o token com `cnf` e a própria prova
seguia. Fica só para o contraexemplo `old_off_rule_let_cnf_token_through`. -/
def oldVerdict (m : Mode) (r : Request) (boundUnknown tokenCnf : Bool) : Verdict :=
  match decide m r with
  | .allow =>
    if boundUnknown then .unavailable
    else if m == .off && r.bound && !r.depsUp && !tokenCnf then .unavailable
    else .allow
  | v => v

/-- O gate só consulta o cadastro quando há o que perguntar: a chave de um proof, ou um usuário cujo token
não tem `cnf`. Sem consulta, o cadastro fora do ar não entra na decisão. -/
def registryConsulted (f : DeviceFacts) : Bool := f.hasProof || (f.subjectKnown && !f.tokenCnf)

/-- A etapa do aparelho recusa: token verificado sem `sub` (ST-116), ou o cadastro respondeu e o aparelho do
pedido não é o do usuário. Com o cadastro fora do ar a etapa não recusa: a falta de resposta entra em `depsUp`. -/
def deviceFailure (f : DeviceFacts) : Bool := !f.subjectKnown || (f.registryUp && !deviceVerified f)

/-- O pedido que a regra do modo recebe. `proofOk` é "nenhuma checagem recusou": há proof, as demais checagens
passaram (`otherChecksOk`: assinatura, vínculo do token) e a etapa do aparelho não recusou. `depsUp` é falso
quando o cadastro foi consultado e não respondeu. -/
def deviceRequest (f : DeviceFacts) (otherChecksOk : Bool) : Request :=
  { bound := deviceBound f, proofOk := otherChecksOk && f.hasProof && !deviceFailure f,
    depsUp := f.registryUp || !registryConsulted f, clientModeHint := none }

/-- **Anti-downgrade pelo cadastro (BK-X3).** Usuário que tem ou já teve aparelho, cadastro no ar: sem o aparelho dele
conferido, o pedido é recusado em qualquer modo, venha ou não com proof de outra chave. -/
theorem registered_subject_needs_own_device (m : Mode) (f : DeviceFacts) (other : Bool)
    (hu : f.registryUp = true) (hs : f.subjectKnown = true) (hd : f.subjectHasDevice = true)
    (hv : deviceVerified f = false) :
    verdict m (deviceRequest f other) (deviceBoundUnknown f) f.tokenCnf = .deny := by
  have hb : deviceBound f = true := by simp [deviceBound, hu, hs, hd, hv]
  cases m <;> simp [verdict, decide, deviceRequest, deviceFailure, hb, hv, hu]

/-- Caso particular que a versão anterior deixava passar: proof de uma chave que o cadastro não conhece. -/
theorem foreign_key_proof_denied (m : Mode) (f : DeviceFacts) (other : Bool)
    (hu : f.registryUp = true) (hs : f.subjectKnown = true) (hd : f.subjectHasDevice = true)
    (_hp : f.hasProof = true) (hk : f.key = .unknown) :
    verdict m (deviceRequest f other) (deviceBoundUnknown f) f.tokenCnf = .deny := by
  apply registered_subject_needs_own_device m f other hu hs hd
  simp [deviceVerified, hk]

/-- Cadastro fora do ar, usuário a conferir e token sem `cnf`: sem saber se ele tem aparelho, o pedido não
passa em modo nenhum. -/
theorem registry_down_unbound_token_never_allows (m : Mode) (f : DeviceFacts) (other : Bool)
    (hu : f.registryUp = false) (hs : f.subjectKnown = true) (hc : f.tokenCnf = false) :
    verdict m (deviceRequest f other) (deviceBoundUnknown f) f.tokenCnf ≠ .allow := by
  cases m <;> cases hp : f.hasProof <;>
    simp [verdict, decide, deviceRequest, deviceBound, deviceBoundUnknown, deviceVerified, deviceFailure, boundByKey,
      registryConsulted, hu, hs, hc, hp]

/-- `verdict` com vínculo desconhecido nunca é `allow`, qualquer que seja o modo e o pedido. -/
theorem verdict_bound_unknown_never_allows (m : Mode) (r : Request) (tc : Bool) : verdict m r true tc ≠ .allow := by
  unfold verdict
  split <;> simp_all

/-- **Modo `off` com dependência fora do ar (regra de 2026-12-09).** Pedido vinculado (token com `cnf`, aparelho do
usuário ou chave cadastrada) e alguma dependência fora do ar (cadastro, JWKS ou cache de replay): não passa em `off`,
traga o token `cnf` ou não; com todas as provas que deu para conferir, fica indisponível. -/
theorem off_deps_down_bound_unavailable (r : Request) (bu tc : Bool)
    (hb : r.bound = true) (hd : r.depsUp = false) :
    verdict .off r bu tc ≠ .allow ∧ (r.proofOk = true → verdict .off r bu tc = .unavailable) := by
  constructor
  · cases hp : r.proofOk <;> cases bu <;> simp [verdict, decide, hb, hd, hp]
  · intro hp
    cases bu <;> simp [verdict, decide, hb, hd, hp]

/-- **Cadastro fora do ar falha fechado (chave do proof).** Com o cadastro fora do ar, um proof presente e um token
sem `cnf`, não dá para saber se a chave do proof é de um aparelho: o pedido não passa em modo nenhum, tenha o
token `sub` ou não. -/
theorem registry_down_proof_without_cnf_never_allows (m : Mode) (f : DeviceFacts) (other : Bool)
    (hu : f.registryUp = false) (hp : f.hasProof = true) (hc : f.tokenCnf = false) :
    verdict m (deviceRequest f other) (deviceBoundUnknown f) f.tokenCnf ≠ .allow := by
  have hbu : deviceBoundUnknown f = true := by simp [deviceBoundUnknown, hu, hp, hc]
  rw [hbu]
  exact verdict_bound_unknown_never_allows m _ _

/-- Cadastro fora do ar e usuário a conferir: em `monitor` e `enforce` o pedido nunca passa, tenha o token
`cnf` ou não. -/
theorem registry_down_never_allows_when_protecting (m : Mode) (f : DeviceFacts) (other : Bool) (hm : m ≠ .off)
    (hu : f.registryUp = false) (hs : f.subjectKnown = true) :
    verdict m (deviceRequest f other) (deviceBoundUnknown f) f.tokenCnf ≠ .allow := by
  cases m <;> cases hc : f.tokenCnf <;> cases hp : f.hasProof <;> cases ho : other <;>
    simp_all [verdict, decide, deviceRequest, deviceBound, deviceBoundUnknown, deviceVerified, deviceFailure, boundByKey,
      registryConsulted]

/-- **Contraexemplo guardado: a exceção do `off` até 2026-12-09.** Com o cadastro fora do ar, a regra anterior deixava
passar em `off` o token com `cnf` e o proof da chave dele, de um usuário que tem aparelho, sem o aparelho conferido
(a revogação não era vista). A regra atual deixa o mesmo pedido indisponível. -/
theorem old_off_rule_let_cnf_token_through :
    ∃ f : DeviceFacts, f.registryUp = false ∧ f.subjectKnown = true ∧ f.subjectHasDevice = true ∧ f.tokenCnf = true ∧
      f.hasProof = true ∧
      oldVerdict .off (deviceRequest f true) (deviceBoundUnknown f) f.tokenCnf = .allow ∧
      verdict .off (deviceRequest f true) (deviceBoundUnknown f) f.tokenCnf = .unavailable := by
  refine ⟨⟨true, true, .unknown, true, true, false⟩, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩ <;>
    simp [oldVerdict, verdict, decide, deviceRequest, deviceBound, deviceBoundUnknown, deviceFailure, deviceVerified,
      registryConsulted]

/-- Passar em `enforce` numa rota com aparelho exige o aparelho do próprio usuário conferido. -/
theorem enforce_device_route_needs_verified_device (f : DeviceFacts) (other : Bool)
    (h : verdict .enforce (deviceRequest f other) (deviceBoundUnknown f) f.tokenCnf = .allow) :
    deviceVerified f = true ∧ other = true := by
  cases hv : deviceVerified f <;> cases ho : other <;> cases hu : f.registryUp <;> cases hb : deviceBound f <;>
    cases hbu : deviceBoundUnknown f <;> cases hp : f.hasProof <;> cases hsk : f.subjectKnown <;>
    cases hc : f.tokenCnf <;> simp_all [verdict, decide, deviceRequest, deviceFailure, registryConsulted]

/-- **O furo, guardado como teorema.** Com o cálculo anterior, existia um pedido de um usuário com aparelho
ativo, sem o aparelho conferido, que passava em `monitor`: bastava um proof de chave desconhecida. -/
theorem old_rule_let_foreign_key_through :
    ∃ f : DeviceFacts, f.registryUp = true ∧ f.subjectKnown = true ∧ f.subjectHasDevice = true ∧
      deviceVerified f = false ∧
      decide .monitor { bound := oldDeviceBound f, proofOk := false, depsUp := true, clientModeHint := none } = .allow := by
  refine ⟨⟨false, true, .unknown, true, true, true⟩, rfl, rfl, rfl, ?_, ?_⟩ <;>
    simp [deviceVerified, oldDeviceBound, boundByKey, decide]

/-- O pedido como a versão anterior o montava: igual a `deviceRequest`, trocando só o cálculo do vínculo. -/
def oldDeviceRequest (f : DeviceFacts) (otherChecksOk : Bool) : Request :=
  { deviceRequest f otherChecksOk with bound := oldDeviceBound f }

/-- **O mesmo furo, pelo pedido inteiro.** Os mesmos fatos (usuário com aparelho ativo, cadastro no ar, proof de
chave desconhecida) passam em `monitor` com o cálculo anterior e são recusados com o atual. O contraexemplo e o
teorema da correção diferem numa definição só. -/
theorem old_request_allowed_new_request_denied :
    ∃ f : DeviceFacts, f.registryUp = true ∧ f.subjectKnown = true ∧ f.subjectHasDevice = true ∧
      deviceVerified f = false ∧
      verdict .monitor (oldDeviceRequest f true) false f.tokenCnf = .allow ∧
      verdict .monitor (deviceRequest f true) (deviceBoundUnknown f) f.tokenCnf = .deny := by
  refine ⟨⟨false, true, .unknown, true, true, true⟩, rfl, rfl, rfl, ?_, ?_, ?_⟩ <;>
    simp [deviceVerified, oldDeviceRequest, deviceRequest, oldDeviceBound, deviceBound, boundByKey, deviceFailure,
      registryConsulted, verdict, decide]

/-- O cálculo novo só acrescenta vínculo ao anterior: o que era vinculado continua vinculado. -/
theorem new_bound_extends_old (f : DeviceFacts) (h : oldDeviceBound f = true) : deviceBound f = true := by
  cases ht : f.tokenCnf <;> cases hk : boundByKey f <;> cases hu : f.registryUp <;> cases hp : f.hasProof <;>
    cases hs : f.subjectKnown <;> cases hd : f.subjectHasDevice <;>
    simp_all [oldDeviceBound, deviceBound, deviceVerified]

/-! ### Rota que não exige aparelho, em modo relaxado

A regra do usuário cadastrado valia só nas rotas que exigem aparelho. Numa rota `dpop` em `monitor` ou `off`, o
token ao portador de quem já cadastrou aparelho passava: o relaxamento da rota devolvia o usuário ao caminho em
que o token sozinho basta. A regra atual consulta o cadastro nessas rotas em modo relaxado. Em `enforce` a
exigência da própria rota decide e o cadastro não entra. -/

/-- Fatos de um pedido numa rota que não exige aparelho. `subjectKnown`: o token verificado tem `sub`. -/
structure TokenRouteFacts where
  tokenCnf : Bool
  subjectKnown : Bool
  subjectHasDevice : Bool
  registryUp : Bool

/-- A rota só consulta o cadastro em modo relaxado, e só por um usuário cujo token não traz `cnf`. -/
def tokenRouteConsults (m : Mode) (f : TokenRouteFacts) : Bool := m != .enforce && f.subjectKnown && !f.tokenCnf

def tokenRouteBound (m : Mode) (f : TokenRouteFacts) : Bool :=
  f.tokenCnf || (tokenRouteConsults m f && f.registryUp && f.subjectHasDevice)

def tokenRouteBoundUnknown (m : Mode) (f : TokenRouteFacts) : Bool := tokenRouteConsults m f && !f.registryUp

/-- O pedido que a regra do modo recebe. `checksOk`: a exigência da rota foi cumprida (token vinculado e a prova dele). -/
def tokenRouteRequest (m : Mode) (f : TokenRouteFacts) (checksOk : Bool) : Request :=
  { bound := tokenRouteBound m f, proofOk := checksOk, depsUp := f.registryUp || !tokenRouteConsults m f,
    clientModeHint := none }

/-- **Quem já cadastrou aparelho não é relaxado em rota nenhuma.** Usuário com aparelho no cadastro, token sem `cnf`,
exigência da rota não cumprida: recusado em todo modo. -/
theorem enrolled_subject_not_relaxed_on_token_route (m : Mode) (f : TokenRouteFacts)
    (hu : f.registryUp = true) (hs : f.subjectKnown = true) (hd : f.subjectHasDevice = true)
    (hc : f.tokenCnf = false) :
    verdict m (tokenRouteRequest m f false) (tokenRouteBoundUnknown m f) f.tokenCnf = .deny := by
  cases m <;>
    simp [verdict, decide, tokenRouteRequest, tokenRouteBound, tokenRouteConsults, hu, hs, hd, hc]

/-- A mudança não transforma `monitor` em `enforce`: quem nunca cadastrou aparelho continua relaxado. -/
theorem unenrolled_subject_still_relaxed_on_token_route (f : TokenRouteFacts)
    (hu : f.registryUp = true) (hd : f.subjectHasDevice = false) (hc : f.tokenCnf = false) :
    verdict .monitor (tokenRouteRequest .monitor f false) (tokenRouteBoundUnknown .monitor f) f.tokenCnf = .allow := by
  cases hs : f.subjectKnown <;>
    simp [verdict, decide, tokenRouteRequest, tokenRouteBound, tokenRouteBoundUnknown, tokenRouteConsults, hu, hd, hc, hs]

/-- Sem resposta do cadastro não dá para saber se o usuário tem aparelho: em modo relaxado o pedido não passa. -/
theorem token_route_registry_down_never_allows_relaxed (m : Mode) (f : TokenRouteFacts) (ok : Bool)
    (hm : m ≠ .enforce) (hu : f.registryUp = false) (hs : f.subjectKnown = true) (hc : f.tokenCnf = false) :
    verdict m (tokenRouteRequest m f ok) (tokenRouteBoundUnknown m f) f.tokenCnf ≠ .allow := by
  have hb : tokenRouteBoundUnknown m f = true := by
    cases m <;> simp_all [tokenRouteBoundUnknown, tokenRouteConsults]
  rw [hb]
  exact verdict_bound_unknown_never_allows m _ _

/-- Em `enforce` o cadastro não é consultado: fora do ar ou não, a decisão é a da exigência da rota. -/
theorem token_route_enforce_ignores_registry (f : TokenRouteFacts) (ok : Bool) :
    verdict .enforce (tokenRouteRequest .enforce f ok) (tokenRouteBoundUnknown .enforce f) f.tokenCnf =
      decide .enforce { bound := f.tokenCnf, proofOk := ok, depsUp := true, clientModeHint := none } := by
  cases hc : f.tokenCnf <;> cases ok <;>
    simp [verdict, decide, tokenRouteRequest, tokenRouteBound, tokenRouteBoundUnknown, tokenRouteConsults, hc]

/-- **O furo, guardado como teorema.** Com a regra anterior o vínculo da rota era só o `cnf` do token: o token ao
portador de um usuário com aparelho passava em `monitor`. -/
theorem old_token_route_let_enrolled_bearer_through :
    ∃ f : TokenRouteFacts, f.registryUp = true ∧ f.subjectKnown = true ∧ f.subjectHasDevice = true ∧
      decide .monitor { bound := f.tokenCnf, proofOk := false, depsUp := true, clientModeHint := none } = .allow ∧
      verdict .monitor (tokenRouteRequest .monitor f false) (tokenRouteBoundUnknown .monitor f) f.tokenCnf = .deny := by
  refine ⟨⟨false, true, true, true⟩, rfl, rfl, rfl, ?_, ?_⟩
  · simp [decide]
  · simp [verdict, decide, tokenRouteRequest, tokenRouteBound, tokenRouteConsults]

/-- **O pedido conforme não depende do cadastro.** Token com `cnf` e a exigência da rota cumprida: passa
em todo modo, com o cadastro no ar ou fora. O modelo já dizia isso (com `cnf` a rota não consulta); o código da
rodada S1 consultava o cadastro por todo pedido em modo relaxado, e a queda dele derrubava em `monitor` o pedido
que passava em `enforce`. O teorema guarda a propriedade que o código passou a cumprir. -/
theorem conforming_request_ignores_registry_on_token_route (m : Mode) (f : TokenRouteFacts) (hc : f.tokenCnf = true) :
    verdict m (tokenRouteRequest m f true) (tokenRouteBoundUnknown m f) f.tokenCnf = .allow := by
  cases m <;> cases hu : f.registryUp <;>
    simp [verdict, decide, tokenRouteRequest, tokenRouteBound, tokenRouteBoundUnknown, tokenRouteConsults, hc]

/-! ### Rotas de sessão e a chave da prova, em modo relaxado

A regra do usuário cadastrado não depende da exigência da rota: vale igual na rota de sessão (`dbsc`, e
`dbsc-or-dpop` sem o cabeçalho `DPoP`), onde a exigência cumprida é a sessão do navegador. A correção da rodada S2
no código pulava a consulta ao cadastro nessas rotas e deixava passar o token ao portador de quem tem aparelho; o
modelo acima já dizia que não passa, mas nada o ligava a essas rotas. Os teoremas abaixo dizem isso com os fatos da
rota de sessão, e a matriz gerada (`spec/contract/gate-token-route-matrix-cases.json`) confere o gate contra eles. -/

/-- Fatos de um pedido numa rota de sessão. `sessionOk`: o módulo de sessão aceitou a sessão do pedido. O token,
se houver, é ao portador (uma rota de sessão não pede `cnf`). -/
structure SessionRouteFacts where
  sessionOk : Bool
  subjectKnown : Bool
  subjectHasDevice : Bool
  registryUp : Bool

/-- A rota de sessão vista como rota sem aparelho: token sem `cnf`. -/
def SessionRouteFacts.toToken (f : SessionRouteFacts) : TokenRouteFacts :=
  { tokenCnf := false, subjectKnown := f.subjectKnown, subjectHasDevice := f.subjectHasDevice, registryUp := f.registryUp }

def sessionRouteVerdict (m : Mode) (f : SessionRouteFacts) : Verdict :=
  verdict m (tokenRouteRequest m f.toToken f.sessionOk) (tokenRouteBoundUnknown m f.toToken) false

/-- **Rota de sessão, usuário com aparelho, sem sessão aceita: recusado em modo relaxado.** -/
theorem enrolled_subject_without_session_denied_on_session_route (m : Mode) (f : SessionRouteFacts)
    (hm : m ≠ .enforce) (hu : f.registryUp = true) (hs : f.subjectKnown = true) (hd : f.subjectHasDevice = true)
    (hk : f.sessionOk = false) :
    sessionRouteVerdict m f = .deny := by
  cases m <;>
    simp_all [sessionRouteVerdict, SessionRouteFacts.toToken, verdict, decide, tokenRouteRequest, tokenRouteBound,
      tokenRouteConsults]

/-- **O mesmo com o cadastro fora do ar: nunca `allow`.** Sem resposta do cadastro não dá para saber se o usuário
tem aparelho, com ou sem sessão aceita. -/
theorem session_route_registry_down_never_allows_relaxed (m : Mode) (f : SessionRouteFacts)
    (hm : m ≠ .enforce) (hu : f.registryUp = false) (hs : f.subjectKnown = true) :
    sessionRouteVerdict m f ≠ .allow := by
  have hb : tokenRouteBoundUnknown m f.toToken = true := by
    cases m <;> simp_all [tokenRouteBoundUnknown, tokenRouteConsults, SessionRouteFacts.toToken]
  unfold sessionRouteVerdict
  rw [hb]
  exact verdict_bound_unknown_never_allows m _ _

/-- A rota sem aparelho com o fato a mais que o gate usa: o pedido traz uma prova. Quando a exigência da rota não
foi cumprida, o gate pergunta ao cadastro de quem é a chave da prova (uma chave de aparelho só pode elevar a
proteção); sem resposta, não dá para saber. -/
structure TokenRouteProofFacts extends TokenRouteFacts where
  hasProof : Bool

def tokenRouteKeyConsults (m : Mode) (f : TokenRouteProofFacts) (checksOk : Bool) : Bool :=
  m != .enforce && f.hasProof && !checksOk

def tokenRouteBoundUnknownWithProof (m : Mode) (f : TokenRouteProofFacts) (checksOk : Bool) : Bool :=
  tokenRouteBoundUnknown m f.toTokenRouteFacts || (tokenRouteKeyConsults m f checksOk && !f.registryUp)

/-- O veredito que a matriz gerada confere contra o gate. A chave da prova, quando o cadastro responde, é de
ninguém: a matriz não cadastra a chave usada na prova. -/
def tokenRouteVerdict (m : Mode) (f : TokenRouteProofFacts) (checksOk : Bool) : Verdict :=
  verdict m (tokenRouteRequest m f.toTokenRouteFacts checksOk) (tokenRouteBoundUnknownWithProof m f checksOk) f.tokenCnf

/-- Sem prova no pedido, é o veredito da seção anterior. -/
theorem tokenRouteVerdict_without_proof (m : Mode) (f : TokenRouteProofFacts) (ok : Bool) (hp : f.hasProof = false) :
    tokenRouteVerdict m f ok =
      verdict m (tokenRouteRequest m f.toTokenRouteFacts ok) (tokenRouteBoundUnknown m f.toTokenRouteFacts) f.tokenCnf := by
  simp [tokenRouteVerdict, tokenRouteBoundUnknownWithProof, tokenRouteKeyConsults, hp]

/-- Prova que não cumpriu a exigência, cadastro fora do ar, modo relaxado: nunca `allow`, tenha o token `sub` ou não. -/
theorem failed_proof_registry_down_never_allows_relaxed (m : Mode) (f : TokenRouteProofFacts)
    (hm : m ≠ .enforce) (hu : f.registryUp = false) (hp : f.hasProof = true) :
    tokenRouteVerdict m f false ≠ .allow := by
  have hb : tokenRouteBoundUnknownWithProof m f false = true := by
    cases m <;> simp_all [tokenRouteBoundUnknownWithProof, tokenRouteKeyConsults]
  unfold tokenRouteVerdict
  rw [hb]
  exact verdict_bound_unknown_never_allows m _ _

/-- O pedido conforme continua sem depender do cadastro, com a prova contada. -/
theorem conforming_request_ignores_registry_with_proof (m : Mode) (f : TokenRouteProofFacts) (hc : f.tokenCnf = true) :
    tokenRouteVerdict m f true = .allow := by
  cases m <;> cases hu : f.registryUp <;> cases hp : f.hasProof <;>
    simp [tokenRouteVerdict, tokenRouteBoundUnknownWithProof, tokenRouteKeyConsults, verdict, decide, tokenRouteRequest,
      tokenRouteBound, tokenRouteBoundUnknown, tokenRouteConsults, hc, hu, hp]

/-! ### Rota mista `dbsc-or-dpop`

A rota aceita uma sessão DBSC vinculada ou um token DPoP. O cabeçalho `DPoP` escolhe o caminho do token, mas
o pedido pode trazer, junto, o cookie de uma sessão vinculada. Duas versões anteriores erravam aqui, e os
contraexemplos ficam guardados: a primeira nem perguntava pela sessão no caminho do token; a segunda (a
correção de 2026-11-30 de manhã) contava a sessão como vínculo mas não exigia a prova dela, de modo que uma
credencial DPoP válida de qualquer conta levava junto o cookie de sessão de outra pessoa. -/

/-- Fatos de um pedido na rota mista. -/
structure MixedFacts where
  /-- o pedido traz cabeçalho `DPoP` (escolhe o caminho do token) -/
  dpopHeader : Bool
  /-- `Bound()` do módulo DBSC: o pedido pertence a uma sessão já vinculada -/
  sessionBound : Bool
  /-- `Evaluate()` do módulo DBSC passou: a prova da sessão (cookie curto) confere -/
  sessionProofOk : Bool
  /-- vínculo pelo caminho do token (`cnf`, aparelho) -/
  tokenBound : Bool
  /-- as checagens do caminho do token passaram (proof, token, vínculo) -/
  tokenChecksOk : Bool

/-- O pedido que a regra do modo recebe hoje. No caminho do token, a sessão vinculada que vem junto também
tem de trazer a prova dela; sem cabeçalho `DPoP`, vale só a sessão. -/
def mixedRequest (f : MixedFacts) (deps : Bool) : Request :=
  if f.dpopHeader then
    { bound := f.tokenBound || f.sessionBound,
      proofOk := f.tokenChecksOk && (!f.sessionBound || f.sessionProofOk), depsUp := deps, clientModeHint := none }
  else
    { bound := f.sessionBound, proofOk := f.sessionProofOk, depsUp := deps, clientModeHint := none }

/-- Primeira versão: no caminho do token a sessão nem era consultada. -/
def firstMixedRequest (f : MixedFacts) (deps : Bool) : Request :=
  if f.dpopHeader then
    { bound := f.tokenBound, proofOk := f.tokenChecksOk, depsUp := deps, clientModeHint := none }
  else
    { bound := f.sessionBound, proofOk := f.sessionProofOk, depsUp := deps, clientModeHint := none }

/-- Segunda versão: a sessão contava como vínculo, mas a prova dela não era exigida no caminho do token. -/
def secondMixedRequest (f : MixedFacts) (deps : Bool) : Request :=
  if f.dpopHeader then
    { bound := f.tokenBound || f.sessionBound, proofOk := f.tokenChecksOk, depsUp := deps, clientModeHint := none }
  else
    { bound := f.sessionBound, proofOk := f.sessionProofOk, depsUp := deps, clientModeHint := none }

/-- **Anti-downgrade na rota mista (BK-X3).** Sessão DBSC vinculada sem a prova dela: recusado em qualquer modo,
com ou sem cabeçalho `DPoP`, passe ou não o caminho do token. -/
theorem bound_session_denied_on_either_path (m : Mode) (f : MixedFacts) (deps : Bool)
    (hs : f.sessionBound = true) (hp : f.sessionProofOk = false) :
    decide m (mixedRequest f deps) = .deny := by
  cases hd : f.dpopHeader <;> cases m <;> simp [decide, mixedRequest, hd, hs, hp]

/-- Passar em `enforce` na rota mista com uma sessão vinculada exige a prova da sessão. -/
theorem mixed_enforce_allow_needs_session_proof (f : MixedFacts) (deps : Bool) (hs : f.sessionBound = true)
    (h : decide .enforce (mixedRequest f deps) = .allow) : f.sessionProofOk = true := by
  cases hp : f.sessionProofOk
  · have := bound_session_denied_on_either_path .enforce f deps hs hp
    rw [this] at h; cases h
  · rfl

/-- Contraexemplo da primeira versão: em `monitor`, um cabeçalho `DPoP` tirava a sessão vinculada da conta. -/
theorem old_mixed_rule_let_header_through :
    ∃ f : MixedFacts, f.sessionBound = true ∧ f.sessionProofOk = false ∧
      decide .monitor (firstMixedRequest f true) = .allow := by
  refine ⟨⟨true, true, false, false, false⟩, rfl, rfl, ?_⟩
  simp [firstMixedRequest, decide]

/-- Contraexemplo da segunda versão: em `enforce`, uma credencial DPoP válida levava junto uma sessão
vinculada sem a prova. A regra do modo recebia "vinculado e com prova", e a prova era a do token. -/
theorem old_mixed_rule_let_valid_dpop_carry_session :
    ∃ f : MixedFacts, f.sessionBound = true ∧ f.sessionProofOk = false ∧
      decide .enforce (secondMixedRequest f true) = .allow := by
  refine ⟨⟨true, true, false, true, true⟩, rfl, rfl, ?_⟩
  simp [secondMixedRequest, decide]

end PossessioFormal.Suite
