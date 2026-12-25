# Serviço de matrícula (`possessio-enroll`)

[English](enroll.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-28 · implementado em `go/enroll`. Complementa [pki.pt-BR.md §2 e §3](pki.pt-BR.md), com BK-A10..A15 e BK-A30..A33. As regras abaixo fecham lacunas achadas ao implementá-las. O BK-A16 (formato do `device_id`) e o BK-A17 (conferência de perfil de todo certificado emitido) estão no pki.md e valem aqui pelo `possessio-pki`. O inglês prevalece.

## 1. Regras novas

| ID | Regra |
|---|---|
| BK-A18 | O CSR continua no formato BK-M4 (sem atributos, subject vazio ou só CN). O desafio chega ao CSR pela atestação: no iOS, o `clientDataHash` do App Attest é `SHA-256(desafio ‖ CSR DER)`; no Android, o `attestationChallenge` da Key Attestation da chave mTLS é o desafio e a chave atestada precisa ser a do CSR, e o `requestHash` do Play Integrity, quando usado, é `SHA-256(desafio ‖ CSR DER)`. O serviço consome o desafio na primeira tentativa, com sucesso ou não. |
| BK-A19 | Um login novo num aparelho matriculado cria uma chave DPoP nova. O app a vincula com uma chamada `rebind` que apresenta o certificado atual no mTLS e um proof DPoP da chave nova para o mesmo `sub`; o `jkt` novo vira o atual e o antigo vira o anterior. Observações do gate ou do IdP (BK-I22) são registradas, nunca vinculam chave, e uma observação que contradiz o cadastro é auditada como recusada. |
| BK-A34 | Uma chave de hardware por aparelho, para sempre: CSR com chave já usada por qualquer aparelho (inclusive o mesmo, numa renovação anterior) é recusado, e `jkt` já vinculado a outro aparelho é recusado. O subject do CSR é vazio na primeira matrícula (o aparelho ainda não tem `device_id`) e vazio ou `CN=<device_id>` na renovação; qualquer outro é recusado, e a CA monta o certificado pelo perfil, nunca pelo subject, atributos ou pedidos de extensão do CSR. |
| BK-A35 | A resposta traz `renewAfter` = `notBefore` + ⅔ da validade efetiva (dia 20 de 30), que alimenta o BK-M5. Se a intermediária emissora deixa menos que uma validade mínima (padrão 1 dia), a matrícula é recusada em vez de emitir um certificado que morre logo. |

## 2. Operações

A camada HTTP valida o access token e o proof DPoP com o `possessio-server` e entrega ao serviço um chamador verificado (`sub`, `jkt`, se houve passo a mais, id da requisição). O certificado do handshake chega ao serviço só como `x5t#S256` de fonte confiável (XFCC saneado ou asserção assinada da borda, BK-E11).

| Operação | Exige | Efeito | Regras |
|---|---|---|---|
| `challenge` | token (escopo `enroll` ou completo) + DPoP | desafio de uso único ligado ao `jkt`, ≤ 5 min | BK-A11 |
| `enroll` | DPoP, desafio, CSR, atestação (opcional só com o nível reduzido permitido); passo a mais quando o usuário já teve aparelho, inclusive revogado, e também na primeira matrícula quando `firstDeviceStepUp` está ligado (o binário `possessio-enroll` liga por padrão) | `device_id` opaco novo, certificado, registro, auditoria, aviso aos outros aparelhos | BK-A10..A13, A15, A16, A18, A19 |
| `renew` | certificado atual no mTLS + DPoP de um `jkt` do aparelho, CSR com chave nova | certificado novo para o mesmo `device_id`; série antiga revogada depois da carência | BK-A14, A18, A19 |
| `rebind` | certificado atual no mTLS + DPoP da chave nova, mesmo `sub` | `jkt` novo atual, o antigo anterior | BK-A19 |
| `suspend`, `resume` | operador | `active` ↔ `suspended`; o gate recusa aparelho suspenso; pedir o estado que o aparelho já tem não muda nada nem anexa linha à auditoria | BK-A31, BK-CD82 |
| `revoke` | usuário ou operador | `revoked` (definitivo), a CA revoga a série atual e as pendentes, IdP avisado | BK-A30, S5 |
| `sweep` | periódica | revoga as séries cuja carência acabou; tenta de novo o que a CA recusou | BK-A14 |

## 3. Interfaces com os outros módulos

| Interface | Implementada por | Contrato |
|---|---|---|
| `CertificateIssuer` | `PkiCertificateIssuer` sobre o `possessio-pki`: `CheckedIssuer` em volta do `StepCaIssuer` (provisioner JWK só deste serviço) | `issue(CSR, device_id, notBefore, notAfter, nível)`, `revoke(serial, motivo)` (substituído ou aparelho revogado → `CRLReason` 4 ou 5), `issuingCaNotAfter()`; certificado fora do perfil é revogado pela PKI e a matrícula falha com `ISSUANCE_FAILED` (BK-A17) |
| `AttestationVerifier` | uma por formato de plataforma | confere a atestação contra o desafio e o CSR como manda o BK-A18, devolve o nível |
| `RegistryReader` | este módulo, entregue ao gate e às extensões do IdP | `findByJkt`, `findByDeviceId`, `findByX5t`, `hasBoundDevice`, `observe`; leituras lançam exceção com o cadastro fora; nomes iguais aos da SPI `DeviceRegistry` do gate |
| `DeviceRegistry` | PostgreSQL (planejado), em memória | lado de escrita, só com este serviço; `replace` otimista |
| `ChallengeStore` | Redis com set-if-absent (planejado), em memória | `take` atômico |
| `DeviceNotifier` | a implantação | aparelho novo para os outros aparelhos do usuário (BK-A15); revogação para o IdP (BK-I41) |

## 4. Motivos de recusa

`CHALLENGE_UNKNOWN`, `CHALLENGE_EXPIRED`, `CHALLENGE_KEY_MISMATCH`, `BAD_CSR`, `ATTESTATION_REQUIRED`, `ATTESTATION_INVALID`, `STEP_UP_REQUIRED`, `KEY_REUSED`, `JKT_ALREADY_BOUND`, `CERTIFICATE_REQUIRED`, `DEVICE_UNKNOWN`, `DEVICE_NOT_ACTIVE`, `USER_MISMATCH`, `KEY_NOT_REGISTERED`, `CA_EXPIRES_TOO_SOON`, `ISSUANCE_FAILED`. Atestação inválida é recusada mesmo com o nível reduzido permitido: só a ausência pode cair no reduzido.

## 5. O serviço

`go/cmd/possessio-enroll` roda a biblioteca atrás de `go/enroll/httpapi`: um listener público em TLS (certificado do aparelho opcional no handshake, verificado contra a CA de aparelhos) e um listener do operador em loopback. Cadastro e auditoria ficam no PostgreSQL; a CA de aparelhos é o step-ca atrás do `pki.CheckedIssuer`; App Attest e Key Attestation vêm de `go/attest` com as raízes dos fabricantes fixadas. Endpoints e variáveis de ambiente estão em `go/enroll/README.md`.

Um token ao portador roubado, sozinho, não matricula: toda chamada precisa da prova DPoP, quem já teve aparelho precisa do passo a mais e, com `firstDeviceStepUp`, o primeiro aparelho também. Sem `firstDeviceStepUp` a primeira matrícula é confiança no primeiro uso: quem tem um token válido de um usuário sem aparelho consegue cadastrar um.

## 6. Ainda não feito

- Os desafios e o cache de repetição das provas DPoP ficam na memória do processo, então o serviço roda como uma instância só. Desafios em Redis estão pendentes.
- A atestação enviada junto com a matrícula não tem verificador de plataforma; a atestação de plataforma acontece sobre a chave instalada (`/v1/enroll/attestation`). Play Integrity não está implementado.
- Os verificadores de plataforma são testados com evidência gravada e sintética. Evidência de aparelhos físicos é o critério de saída do M2 e ainda não foi coletada.
- O listener do operador não tem autenticação própria e só escuta em loopback.
- O passo a mais é uma claim do access token (`acr` por padrão) com idade limitada (`auth_time`, cinco minutos por padrão). Ele não é ligado ao desafio da matrícula nem à chave que está sendo cadastrada: um token roubado de uma sessão que fez segundo fator dentro desse prazo ainda conta. Ligar o passo a mais à matrícula depende de o provedor de identidade assinar o desafio e está pendente.
- Um aparelho pendente que nunca é atestado é revogado pela varredura, e aparelho revogado conta como "já teve aparelho" para o gate e para a regra do passo a mais. Com o passo a mais do primeiro aparelho desligado, um token roubado consegue, portanto, colocar um usuário na classe dos cadastrados (recusado em modo relaxado até cadastrar com o passo a mais). O binário do serviço liga o passo a mais do primeiro aparelho por padrão e só adia a atestação em formato que ele consegue conferir; um estado próprio para "nunca chegou a ficar ativo" está pendente.
- No laboratório, a mesma audiência e o mesmo escopo servem ao gate e ao serviço de matrícula. Uma implantação deve emitir tokens de matrícula com audiência própria.
