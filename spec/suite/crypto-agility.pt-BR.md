# P-384 e agilidade criptográfica

[English](crypto-agility.md) · **Português (Brasil)**

> Decisão [S-0064](adr/S-0064-p384-crypto-agility.pt-BR.md) (proposta). Regras `BK-CA01` a `BK-CA08`, ameaças ST-900 a ST-911 (ST-912 a ST-919 livres). Parte de [post-quantum.pt-BR.md](post-quantum.pt-BR.md) (S-0057).

## 1. Por quê

A NSA recomendou aos sistemas de segurança nacional a passagem para criptografia pós-quântica ([comunicado](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)), e uma declaração conjunta de ONCD, NSA e CISA disse que avanços criptográficos recentes não são ameaça imediata e ampla ([declaração](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)). Nenhum dos dois aponta quebra de P-256, e não havia quebra pública, CVE nem exploit contra P-256 quando a S-0064 foi decidida. O que é fixo: o Chrome pretende deixar de confiar em chaves de CA ECDSA P-256 a partir de uma data marcada (Chrome Security Team, ["Keeping HTTPS Connections Safe in Chrome"](https://blog.google/security/keeping-https-connections-safe-in-chrome/)); a suíte guarda essa data como dado em `deploy/hardening/check-cert-curves.sh` (`cutoff`). Sites cujo certificado encadeia numa CA dessas são afetados; a chave folha do site não entra.

A suíte responde às duas coisas sem apostar no rumor:

- **P-384 onde a escolha é nossa:** provas DPoP, chaves de CA e de servidor da implantação, CSR da matrícula e bundles do plano de controle podem usar P-384 (ES384, SHA-384).
- **Nada afrouxado:** ES256 continua aceito, porque Secure Enclave e StrongBox só fazem P-256, e uma chave P-256 em hardware protege mais que uma P-384 em software.
- **Agilidade:** o gate e a verificação do bundle tiram a lista de algoritmos da configuração. ML-DSA-65 (DPoP, atrás de configuração) ou a composta ML-DSA-65 + Ed25519 da RFC 10073 (bundles) entram sem código novo, e a lista pode tirar um algoritmo quebrado.

Só bibliotecas abertas e auditadas: a biblioteca padrão do Go (`crypto/ecdsa`, `crypto/mldsa`), `go/internal/pqc` (S-0057, só biblioteca padrão), o JDK, CryptoKit, Android Keystore e WebCrypto.

## 2. Regras

| Regra | Texto |
|---|---|
| BK-CA01 | O DPoP aceita ES384 (P-384, SHA-384, assinatura de 96 bytes) ao lado de ES256. A lista padrão do gate e dos servidores é `ES384 ES256`, anunciada em `WWW-Authenticate: DPoP algs="ES384 ES256"`. |
| BK-CA02 | O `alg` fixa a curva: ES256 só com JWK P-256 e SHA-256, ES384 só com JWK P-384 e SHA-384. Mistura é `JWK`; tamanho ou hash errado é `SIGNATURE`. Coordenadas canônicas (32 ou 48 bytes). Token preso a uma chave P-384 não é usado com prova P-256 (`JKT_MISMATCH`). |
| BK-CA03 | O operador define a lista em `dpop.algs` (gate) ou no builder do validador (servidores). Lista vazia, nome repetido ou desconhecido recusa a partida (`DPOP_ALGS`). Tirar ES256 é passo do operador quando a telemetria permitir. |
| BK-CA04 | Cada decisão do gate grava `dpop_alg`, para o operador ver quantos aparelhos ainda assinam ES256 antes de fechá-lo. |
| BK-CA05 | ML-DSA-65 (`kty: AKP`, `alg: ML-DSA-65`, chave pública de 1952 bytes) só é aceito quando está em `dpop.algs`; só então o limite da prova sobe para 12 KiB. Fora da lista padrão: nenhum hardware de celular do inventário abaixo assina com ele. |
| BK-CA06 | As cadeias TLS da implantação (instalador, `POSSESSIO_TLS=files`) passam por `deploy/hardening/check-cert-curves.sh`: certificado de CA com chave P-256 avisa; com `--borda-publica`, que o instalador passa para o certificado que os navegadores veem, é recusado a partir do corte do Chrome (`cutoff` no script). CA privada ou interna (mTLS do app, laboratório) só avisa, porque a regra do Chrome é sobre CAs em que o navegador confia. Folha P-256 avisa; CA RSA abaixo de 3072 bits avisa. CAs novas, certificados de servidor, a CA e os SVIDs do SPIRE e a PKI de laboratório são P-384 com SHA-384. |
| BK-CA07 | A matrícula aceita CSR P-384 assinado com ecdsa-with-SHA384 ao lado de P-256 com ecdsa-with-SHA256 (BK-M4). O hash segue a curva; a mistura é `BAD_CSR`. Os SDKs montam os dois. |
| BK-CA08 | Os bundles do plano de controle tiram os algoritmos aceitos do `signatureAlgs` do piso (padrão `ES384 ES256`). O tipo da chave fixa o algoritmo: P-256 só ES256, P-384 só ES384, chave AKP composta só `MLDSA65-Ed25519-SHA512` (contexto `possessio-cp+jws`). A composta só entra pela lista; lista só com a composta recusa toda assinatura clássica, inclusive de chave delegada. |

## 3. Inventário

| Uso | Onde | Antes da S-0064 | Com a S-0064 |
|---|---|---|---|
| Validação da prova DPoP | `go/server`, `go/gate`, `go/enroll/httpapi`, `java/server` | ES256 | ES384 e ES256 por padrão, lista por configuração, ML-DSA-65 por configuração (Go) |
| DPoP dos SDKs | `web`, `kotlin`, `swift` | ES256 | web: P-384 por padrão, P-256 por escolha com aviso no console; Android: P-384 no TEE por padrão, P-256 (StrongBox) por escolha com aviso no log; iOS: Secure Enclave P-256 segue padrão (mais forte que P-384 em software), `SoftwareP384SigningKey` por escolha com aviso documentado. Chaves do mTLS seguem P-256 por padrão |
| CSR da matrícula | `go/enroll`, SDKs | P-256 + SHA-256 | também P-384 + SHA-384 |
| CA de laboratório e do instalador, certificados de servidor | `java/cli` `LabPki`, `deploy/hardening/mtls/lab-ca.sh`, `deploy/container/wizard.sh`, `vault-local.sh`, `tools/edge/validate.sh` | P-256 | P-384 com SHA-384; o aparelho de exemplo e a chave de asserção seguem P-256 |
| CA do SPIRE e SVIDs | `deploy/hardening/spire` | `ec-p256` | `ec-p384` |
| Arquivos TLS do operador | `wizard.sh` com `POSSESSIO_TLS=files` | sem checagem | `check-cert-curves.sh` (BK-CA06) |
| Bundles e delegações do plano de controle | `go/cpsync` | ES256 | ES384, ES256, composta por configuração |
| Asserção Possessio-Context e chaves no KMS | `go/server/assertion.go`, `go/keys`, `java/context` | ES256 | pendente: depende da mudança do resolvedor de JWKS em `feat/fapi2-conformidade`; vem depois desse merge |
| Grupos TLS da borda | `deploy/envoy` | `X25519`, `P-256` | pendente com a S-0057 (grupo híbrido primeiro) |
| Assinador e verificador Java do bundle | `java/cli` `sync` | ES256 | pendente: ES384 e a composta precisam do ML-DSA do JDK |

## 4. Plano de transição

1. **Com a S-0064:** gates e servidores aceitam ES384 e ES256 e anunciam os dois. A telemetria grava `dpop_alg`. CAs e certificados de servidor novos são P-384. Como o produto não está em produção, não há gate antigo a manter: os SDKs web e Android começam em P-384, e escolher P-256 gera aviso (registrada na S-0064).
2. **iOS:** a chave no Secure Enclave (P-256) segue padrão até o hardware da Apple assinar com P-384 ou ML-DSA; aí o padrão do iOS acompanha.
3. **Antes do corte do Chrome** (`cutoff` em `check-cert-curves.sh`): toda CA das cadeias TLS servidas a navegadores é P-384 ou RSA ≥ 3072. `check-cert-curves.sh --borda-publica` recusa CA P-256 a partir dessa data.
4. **Fechar ES256** (só se uma quebra de P-256 for confirmada, ou quando `dpop_alg` não mostrar mais ES256): tirar ES256 de `dpop.algs` e de `signatureAlgs`. Aparelhos cujo hardware só faz P-256 passariam a precisar de chave em software, então este passo é decisão do operador com os números na mão, nunca automático.

## 5. Limites fora da suíte

| O quê | Quem controla | Algoritmos | O que a suíte faz |
|---|---|---|---|
| Secure Enclave (iOS) | Apple | só P-256 | chaves DPoP e mTLS seguem P-256 em hardware |
| StrongBox (Android) | Google, fabricantes | só P-256 | P-384 vai para o TEE; StrongBox segue P-256 |
| Passkeys / WebAuthn | Autenticadores | COSE ES256, EdDSA, RS256 | sem mudança; documentado |
| App Attest | Apple | chave e cadeia de atestação P-256 | sem mudança; verificado como antes |
| Key Attestation do Android | Google | raiz RSA e raiz EC P-384 | as duas raízes fixadas em `go/attest`; sem mudança |
| DBSC | Navegador | ES256 ou RS256 | sem mudança |

## 6. Ameaças

| ID | TB | STRIDE | Ameaça | Mitigação | Regras | P×I | Risco |
|---|---|---|---|---|---|---|---|
| ST-900 | TB9 | S | Uma quebra de P-256 deixa o atacante forjar provas DPoP para a chave pública de um aparelho | ES384 aceito; a lista do operador pode tirar ES256; chaves P-256 em hardware e de vida curta | BK-CA01, BK-CA03 | 1×5 | Médio |
| ST-901 | TB9 | S, T | Confusão de algoritmo: prova diz ES256 com chave P-384, ou ES384 com chave P-256, para cair numa checagem mais fraca | Curva fixada pelo `alg`, tamanhos exatos, hash pela curva | BK-CA02 | 2×4 | Médio |
| ST-902 | TB9 | S | Rebaixamento entre curvas: token preso a chave P-384 apresentado com prova P-256 | O `jkt` recusa (`JKT_MISMATCH`) | BK-CA02 | 2×4 | Médio |
| ST-903 | TB3 | T | `dpop.algs` mal configurado (vazio, erro de digitação, nome desconhecido) aceita nada ou algo inesperado em silêncio | Partida recusada com lista inválida | BK-CA03 | 2×3 | Baixo |
| ST-904 | TB3 | D | Tirar ES256 cedo demais tranca aparelhos cujo hardware só faz P-256 (todo iPhone com chave no Secure Enclave) | Telemetria `dpop_alg`; tirar é passo manual do operador | BK-CA03, BK-CA04 | 3×3 | Médio |
| ST-905 | TB9 | D | Provas ML-DSA grandes esgotam memória ou limite de cabeçalho | Só atrás de configuração; limite de 12 KiB só então | BK-CA05 | 2×3 | Baixo |
| ST-906 | TB1 | D | O Chrome deixa de confiar numa CA P-256 da cadeia a partir do corte e o canal do navegador quebra | CAs novas P-384; a checagem da cadeia da borda pública avisa antes do corte e recusa a partir dele | BK-CA06 | 4×4 | Crítico |
| ST-907 | TB4 | S | CSR mistura curva e hash para passar por verificação mais fraca | Hash segue a curva; mistura recusada | BK-CA07 | 2×4 | Médio |
| ST-908 | TB4 | S, T | Cabeçalho do bundle declara outro algoritmo que o do tipo da chave | Algoritmo fixado pelo tipo da chave; tamanho pelo algoritmo | BK-CA08 | 2×5 | Alto |
| ST-909 | TB4 | S | Assinatura clássica aceita depois de o piso passar à composta | Lista só com a composta recusa chave clássica, delegada inclusive | BK-CA08 | 2×5 | Alto |
| ST-910 | TB4 | S | Assinatura composta feita para outro artefato reaproveitada num bundle | Contexto próprio `possessio-cp+jws` | BK-CA08 | 1×4 | Baixo |
| ST-911 | TB8 | S | A asserção de contexto e as chaves do KMS seguem ES256 até a continuação | Mudança pendente depois de `feat/fapi2-conformidade`; chaves rotacionadas e de vida curta | — | 1×4 | Baixo |
