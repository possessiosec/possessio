# Criptografia híbrida pós-quântica

[English](post-quantum.md) · **Português (Brasil)**

> Decisão [S-0057](adr/S-0057-hybrid-post-quantum.pt-BR.md) (proposta). Regras `BK-PQ01` a `BK-PQ08`, ameaças ST-730 a ST-739. Código: `go/internal/pqc`.

## 1. Por quê, e por que híbrido

Duas pressões se encontram aqui. O tráfego gravado hoje pode ser decifrado quando existir um computador quântico capaz ("colhe agora, decifra depois"), o que pesa para tudo que continua sensível por anos: a história do aparelho, os pacotes de evidência, a trilha de auditoria. E continuam circulando afirmações públicas de que modelos de IA de fronteira quebraram RSA ou curvas elípticas. Até esta decisão nenhuma delas foi verificada nem revisada por pares; os resultados publicados com ajuda de IA são recordes com métodos já conhecidos ou ataques a candidatos que ninguém usa em produção, e as agências nacionais respondem aos rumores pedindo migração pós-quântica mais rápida, não declarando uma quebra.

Por isso a suíte usa construções **híbridas** em todo lugar onde controla as duas pontas: um algoritmo clássico e um pós-quântico juntos, de modo que o resultado continua seguro enquanto **qualquer um** dos dois estiver de pé. Quebrar só as curvas elípticas, ou achar um defeito só nos esquemas pós-quânticos, que ainda são novos, não basta. Só entram construções padronizadas:

| O quê | Construção | Padrão |
|---|---|---|
| Troca de chaves do TLS | `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768` | RFC 10024 (ML-KEM, FIPS 203) |
| Assinatura dos artefatos da suíte | composta `id-MLDSA65-Ed25519-SHA512` (OID 1.3.6.1.5.5.7.6.48) | RFC 10073 (ML-DSA, FIPS 204) |

## 2. Regras

| Regra | Texto |
|---|---|
| BK-PQ01 | Conexão TLS em que as duas pontas são componentes da suíte negocia só grupo híbrido e TLS 1.3 (`pqc.Strict`). |
| BK-PQ02 | Assinatura feita por componente da suíte sobre artefato da suíte é a composta da RFC 10073: `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`, ML-DSA-65 sobre `M'` com contexto `Label`, Ed25519 sobre `M'`, as duas têm de valer. Cada tipo de artefato tem o seu `ctx` (separação de domínio). Chave nova é sempre composta. |
| BK-PQ03 | O algoritmo é o do tipo da chave configurada, nunca o que o artefato declara. Chave composta não tem caminho que aceite assinatura só Ed25519; chave de tamanho errado é recusada. |
| BK-PQ04 | Anti-rebaixamento, falhando fechado. TLS: o grupo negociado é conferido de novo depois do handshake (`VerifyConnection`), então `GODEBUG=tlsmlkem=0` ou uma lista mal configurada fecham a conexão em vez de cair para o clássico. Assinaturas: catraca por fluxo; depois do primeiro checkpoint composto válido, ou com `require-hybrid`, checkpoint só Ed25519 quebra a trilha. A catraca só anda para a frente. |
| BK-PQ05 | Conexão com terceiro que a suíte não controla (SIEM, cofre de segredos, Redis, relay de e-mail, upstream do cliente, gateway comercial chamando o gate) oferece os grupos híbridos primeiro e mantém os clássicos para o outro lado continuar conectando (`pqc.Prefer`). O gate só aceita chamador clássico com `POSSESSIO_GATE_TLS_PQ=prefer`, registrado na partida. |
| BK-PQ06 | Onde um padrão externo ainda não tem opção pós-quântica (seção 4), a suíte mantém o algoritmo clássico, documenta o limite aqui e não inventa extensão privada que o outro lado não consegue conferir. |
| BK-PQ07 | Transição: chave Ed25519 existente continua conferindo o que já assinou; componentes que criam a própria chave (console) passam à composta na primeira partida; chaves do operador (telemetria, história) são trocadas com o gerador de cada comando, que agora só grava chave composta. |
| BK-PQ08 | Sensores da camada de servidores antigos (toolchains sem ML-KEM) só falam TLS clássico com o coletor se o operador os listar explicitamente; a exceção aparece na console e na telemetria. Envelopes, comandos e atualizações deles continuam com assinatura composta. (Em aberto; ver S-0057.) |

## 3. Inventário

Situação: **híbrido** (feito nesta mudança), **prefere** (híbrido oferecido, clássico aceito, BK-PQ05), **pendente** (planejado, fora desta mudança), **limite** (padrão externo, BK-PQ06).

| Uso | Onde | Antes | Agora |
|---|---|---|---|
| TLS de administração e API da telemetria e da história (mTLS) | `cmd/possessio-telemetry`, `cmd/possessio-history` | TLS 1.2+, grupos padrão | híbrido, estrito |
| Console → telemetria | `cmd/possessio-console` | TLS 1.2+ | híbrido, estrito |
| Cliente do sync do plano de controle | `go/cpsync` | TLS 1.2+ | híbrido, estrito |
| `ext_authz` e listener de decisão do gate, egress, WAF | `go/gate/transport.go` | TLS 1.2+ | híbrido, estrito (gate: `prefer` só por configuração) |
| Proxy de referência → gate e WAF (`ext_authz`, `ext_proc`), e as bordas geradas | `deploy/envoy`, `deploy/hardening/mtls`, `deploy/hardening/spire`, bordas geradas pela CLI | padrão do upstream do Envoy: TLS 1.2 no máximo | híbrido, estrito: `tls_params` com TLS 1.3 como mínimo e máximo e `X25519MLKEM768` em todo cluster para o gate ou o WAF (o Envoy limita o TLS do upstream a 1.2 se nada disser, e o gate estrito recusa); o nginx usa `proxy_ssl_protocols TLSv1.3` e o grupo híbrido; o Kong oferece o grupo híbrido primeiro. Conferido com o Envoy fixado contra um gate estrito (`X25519MLKEM768` negociado) |
| Redis, syslog do SIEM, Vault, relay SMTP | `go/gate`, `go/telemetry/syslog`, `go/keys`, `go/reonboard` | TLS 1.2+ | prefere |
| Checkpoints da trilha de auditoria | `go/audit`, `possessio-telemetry` | Ed25519 | híbrido, catraca |
| História do aparelho: trilha, pacotes de evidência, trilha de acesso do cofre | `go/history`, `possessio-history` | Ed25519 | híbrido |
| Trilha própria da console | `go/console` | Ed25519 | híbrido, migração automática da chave, catraca na tela |
| TLS da borda (aparelhos → proxy de referência) | `deploy/envoy`, `deploy/hardening/mtls` | `X25519`, `P-256` | pendente: pôr `X25519MLKEM768` primeiro quando a versão fixada do proxy for validada com ele; manter os clássicos para celulares antigos (BK-PQ05) |
| TLS sensor ↔ coletor e assinaturas do sensor (envelopes, comandos de cerca e cura, canal de atualização) | `go/sensor` | Ed25519, TLS 1.2+ | pendente: o módulo do sensor compila com toolchains antigas (S-0015 §4) sem ML-DSA nem ML-KEM; precisa de ML-DSA embutido e da BK-PQ08 |
| Pacotes e delegações do plano de controle (JWS ES256) | `go/cpsync` | ECDSA P-256 | verificador pronto: o piso aceita a composta por `signatureAlgs` (S-0064, BK-CA08); pendente: quem assina em `java/cli` |
| Pacotes de política do guard, tokens de licença, asserção `possessio-context`, patches virtuais | `go/guard`, `go/license`, `go/server`, `go/waf/vpatch` | ECDSA / Ed25519 | pendente, mesmo padrão (chave composta, `ctx` próprio, catraca) |
| PKI das chaves dos aparelhos, step-ca, CRL | `go/pki`, `deploy` | ECDSA | limite: o certificado do aparelho tem de ser aceito pelo celular e pela borda; certificado ML-DSA ainda não é aceito pelas pilhas TLS móveis. Rever com os certificados da RFC 10073. |
| Chaves em KMS/HSM (`go/keys`) | AWS KMS, Vault, KMS em software | ECDSA / HMAC | limite/pendente: assinatura composta precisa de ML-DSA no KMS; HMAC-SHA-256 já resiste a quântico com chave de 256 bits |
| HMAC, SHA-256, AES-256-GCM, HKDF | cookies, pseudônimos, canários, cofre | simétrico | sem mudança: Grover só corta o expoente pela metade; chaves e hashes de 256 bits continuam adequados |

## 4. Limites dos padrões externos (BK-PQ06)

| Padrão | Por que fica clássico | O que a suíte faz |
|---|---|---|
| Provas DPoP do app (RFC 9449, JOSE) | Os algoritmos JOSE registrados que o hardware seguro dos celulares usa são ES256 e parentes; Secure Enclave e Android Keystore não assinam com ML-DSA. | DPoP continua ES256 com a chave no hardware (ES384 aceito e ML-DSA-65 atrás de configuração desde a S-0064, ver [crypto-agility.pt-BR.md](crypto-agility.pt-BR.md)); o canal por baixo é TLS híbrido onde o celular suporta. Rever quando houver algoritmos JOSE ML-DSA e suporte no hardware. |
| WebAuthn / passkeys | Autenticadores assinam com COSE ES256, EdDSA ou RS256; nenhum algoritmo COSE pós-quântico está em autenticadores. | Sem mudança. A sessão e a auditoria do próprio gate em volta da cerimônia são híbridas. |
| App Attest, Key Attestation | Apple e Google assinam as cadeias de atestação com chaves clássicas. | Sem mudança; conferidas como antes. |
| DBSC | O navegador gera a chave da sessão (ES256 / RS256). | Sem mudança. |
| Gateways de API comerciais chamando o gate | A pilha TLS deles pode não oferecer grupo híbrido. | `POSSESSIO_GATE_TLS_PQ=prefer` só para esse chamador, registrado (BK-PQ05). |
| IdP chamando o listener interno do gate (JWKS, ligação do aparelho) | A imagem fixada do Keycloak ainda não oferece grupo híbrido. | `POSSESSIO_GATE_INTERNAL_TLS_PQ=prefer` afrouxa só esse listener; o `ext_authz` continua estrito. O componente opcional do Keycloak já define (BK-PQ05). |
| Celulares antigos na borda | Versões antigas de Android e iOS não oferecem `X25519MLKEM768`. | A borda oferece híbrido primeiro e mantém os clássicos; nunca recusa um celular antigo só por isso. |

## 5. Ameaças

| ID | TB | STRIDE | Ameaça | Mitigação | Regras | P×I | Risco |
|---|---|---|---|---|---|---|---|
| ST-730 | TB3, TB8, TB11 | I | Tráfego entre componentes da suíte é gravado hoje e decifrado depois com computador quântico | Só troca de chaves híbrida entre componentes; só TLS 1.3 | BK-PQ01 | 3×4 | High |
| ST-731 | TB3, TB8 | T, I | Atacante no caminho ou configuração errada (`GODEBUG=tlsmlkem=0`, lista de grupos editada) rebaixa uma conexão entre componentes para grupo clássico | Conferência do grupo negociado depois do handshake, falhando fechado | BK-PQ04 | 2×4 | Medium |
| ST-732 | TB8, TB10 | S, T | Quem consegue quebrar Ed25519 (computador quântico ou ataque novo) forja checkpoints da auditoria ou pacotes de evidência | Assinatura composta: o ML-DSA-65 também tem de valer | BK-PQ02 | 2×5 | High |
| ST-733 | TB8 | S, T | Aparece um defeito no ML-DSA, esquema com pouca história de uso | Assinatura composta: o Ed25519 também tem de valer; a suíte não depende de um esquema só | BK-PQ02 | 2×5 | High |
| ST-734 | TB8 | T | Quem tem ou quebrou a chave Ed25519 antiga acrescenta checkpoints clássicos depois da migração, ou apresenta assinatura com rótulo de algoritmo forjado | Algoritmo preso ao tipo da chave; catraca recusa clássico depois do primeiro composto; `require-hybrid` para leitura estrita | BK-PQ03, BK-PQ04 | 3×4 | High |
| ST-735 | TB1 | I | Tráfego dos aparelhos até a borda é gravado e decifrado depois | Híbrido oferecido primeiro na borda quando o proxy for validado; celulares antigos ficam no clássico (residual) | BK-PQ05 | 3×3 | Medium |
| ST-736 | TB9 | S | DPoP, WebAuthn, App Attest e DBSC continuam clássicos; um atacante quântico futuro forja uma prova com a chave pública de um aparelho | Fora do controle da suíte (BK-PQ06); chaves de vida curta ou presas ao hardware; canal por baixo híbrido | BK-PQ06 | 1×5 | Medium |
| ST-737 | TB10 | I, S | Sensores da camada de servidores antigos continuam em TLS clássico com o coletor | Exceção explícita por sensor, visível; assinatura composta nos envelopes (pendente) | BK-PQ08 | 2×3 | Medium |
| ST-738 | TB3, TB11 | D | Assinaturas (3373 bytes) e chaves maiores estouram algum limite no caminho: corte de exibição, limite de linha do SIEM, limite de cabeçalho | Assinatura conferida a partir do campo inteiro; linhas da trilha bem abaixo dos tetos de 64 KiB e 256 KiB; syslog sobre TLS | BK-PQ02 | 2×2 | Low |
| ST-739 | TB3 | D | Gateway comercial sem TLS híbrido deixa de alcançar o gate depois da atualização | `POSSESSIO_GATE_TLS_PQ=prefer`, registrado na partida; nota de atualização | BK-PQ05 | 3×2 | Medium |

## 6. Operação

- Chaves novas: `possessio-telemetry gen-audit-key -out ARQ` e `possessio-history signkey -out ARQ` gravam chave composta (`MLDSA65-ED25519 PRIVATE KEY`, bytes brutos da RFC 10073 §4; a pública em `MLDSA65-ED25519 PUBLIC KEY`). Chaves Ed25519 já configuradas continuam funcionando até a troca.
- Conferir uma trilha de forma estrita: `possessio-telemetry verify-audit ... -require-hybrid`.
- Gate atrás de gateway comercial sem TLS híbrido: `POSSESSIO_GATE_TLS_PQ=prefer`.
- IdP sem TLS híbrido só no listener interno: `POSSESSIO_GATE_INTERNAL_TLS_PQ=prefer` (o padrão é o valor de `POSSESSIO_GATE_TLS_PQ`).
- Todo cluster do Envoy para o gate ou o WAF precisa de `tls_params` com TLS 1.3 como mínimo e máximo e `ecdh_curves: [X25519MLKEM768]`: o Envoy limita o TLS do upstream a 1.2 por padrão, e o gate estrito recusa.
