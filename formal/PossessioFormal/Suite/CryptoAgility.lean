-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# P-384 e agilidade criptográfica (S-0064, BK-CA01..CA08, ST-900..ST-909)

As regras de escolha do algoritmo em `go/server/dpop.go` e `go/cpsync/algs.go`, modeladas sem a matemática das
curvas (a assinatura é só "confere" ou "não confere" com a chave):

* o tipo da chave fixa o algoritmo: P-256 só ES256, P-384 só ES384, ML-DSA-65 só ML-DSA-65, composta só a
  composta; um `alg` declarado diferente é recusado antes de qualquer conta (BK-CA02, BK-CA08);
* a lista do operador decide o que entra: algoritmo fora da lista é recusado mesmo com assinatura perfeita, e
  tirar um algoritmo da lista o fecha (BK-CA03, BK-CA05, BK-CA08);
* o token preso ao `jkt` de uma chave P-384 não aceita prova de uma chave P-256 (BK-CA02, ST-902).
-/
namespace PossessioFormal.Suite.CryptoAgility

/-- Tipo da chave pública como o verificador a lê do JWK. -/
inductive Key | p256 | p384 | mldsa65 | composite
  deriving DecidableEq

/-- Algoritmos que podem aparecer num cabeçalho. -/
inductive Alg | es256 | es384 | mldsa65 | composite
  deriving DecidableEq

/-- O algoritmo que o tipo da chave fixa. -/
def algOf : Key → Alg
  | .p256 => .es256
  | .p384 => .es384
  | .mldsa65 => .mldsa65
  | .composite => .composite

/-- Lista padrão do gate, dos servidores e do piso: ES384 e ES256, nada pós-quântico sem configuração. -/
def defaultAlgs : List Alg := [.es384, .es256]

/-- Uma prova ou assinatura como o verificador a vê. -/
structure Proof where
  alg : Alg      -- o que o cabeçalho declara
  key : Key      -- o tipo da chave do JWK
  sigOk : Bool   -- a assinatura confere com a chave, no hash e no tamanho do algoritmo da chave

/-- Verificação: o algoritmo está na lista, é o que a chave fixa, e a assinatura confere. -/
def accept (algs : List Alg) (p : Proof) : Bool :=
  decide (p.alg ∈ algs) && decide (p.alg = algOf p.key) && p.sigOk

/-- Aceitar implica que o algoritmo declarado é o da chave (sem confusão de algoritmo, ST-901, ST-908). -/
theorem accept_alg_is_key_alg (algs : List Alg) (p : Proof) (h : accept algs p = true) : p.alg = algOf p.key := by
  simp [accept] at h
  exact h.1.2

/-- ES256 declarado com chave P-384 nunca passa, qualquer que seja a lista. -/
theorem es256_with_p384_refused (algs : List Alg) (ok : Bool) : accept algs ⟨.es256, .p384, ok⟩ = false := by
  simp [accept, algOf]

/-- ES384 declarado com chave P-256 nunca passa. -/
theorem es384_with_p256_refused (algs : List Alg) (ok : Bool) : accept algs ⟨.es384, .p256, ok⟩ = false := by
  simp [accept, algOf]

/-- Algoritmo fora da lista é recusado mesmo com assinatura perfeita (BK-CA03). -/
theorem outside_list_refused (algs : List Alg) (p : Proof) (h : p.alg ∉ algs) : accept algs p = false := by
  simp [accept, h]

/-- Na lista padrão, ML-DSA-65 e a composta não passam: só entram por configuração (BK-CA05, BK-CA08). -/
theorem default_refuses_pq (ok : Bool) :
    accept defaultAlgs ⟨.mldsa65, .mldsa65, ok⟩ = false ∧ accept defaultAlgs ⟨.composite, .composite, ok⟩ = false := by
  simp [accept, defaultAlgs]

/-- Na lista padrão, ES384 e ES256 bem formados passam (nada foi afrouxado nem fechado, BK-CA01). -/
theorem default_accepts_both :
    accept defaultAlgs ⟨.es384, .p384, true⟩ = true ∧ accept defaultAlgs ⟨.es256, .p256, true⟩ = true := by
  decide

/-- Piso só com a composta: toda assinatura clássica é recusada, por melhor que seja (BK-CA08, ST-909). -/
theorem composite_only_refuses_classical (k : Key) (a : Alg) (ok : Bool) (h : a ≠ .composite) :
    accept [.composite] ⟨a, k, ok⟩ = false := by
  simp [accept, h]

/-- Tirar um algoritmo da lista o fecha: depois de tirar ES256, nenhuma prova ES256 passa (agilidade). -/
theorem removing_closes (algs : List Alg) (k : Key) (ok : Bool) :
    accept (algs.filter (· ≠ .es256)) ⟨.es256, k, ok⟩ = false := by
  simp [accept]

/-- Thumbprint modelado como injetivo no tipo e no material da chave (SHA-256 sobre o JWK canônico, que inclui
`crv`). Uma chave é o tipo mais um identificador do material. -/
structure Jwk where
  key : Key
  material : Nat
  deriving DecidableEq

/-- O token preso ao `jkt` só aceita prova cuja chave é a mesma. -/
def bound (tokenJwk proofJwk : Jwk) : Bool := decide (tokenJwk = proofJwk)

/-- Token preso a chave P-384 não aceita prova de chave P-256, com qualquer material (ST-902). -/
theorem no_downgrade_across_curves (m n : Nat) : bound ⟨.p384, m⟩ ⟨.p256, n⟩ = false := by
  simp [bound]

end PossessioFormal.Suite.CryptoAgility
