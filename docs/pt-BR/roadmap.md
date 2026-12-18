# Estado e roadmap

[English](../roadmap.md) · **Português (Brasil)** · [Español](../es/roadmap.md) · [简体中文](../zh-Hans/roadmap.md)

Esta página separa o que o Possessio **entrega hoje** do que está **só especificado**. Se um componente não está em "Implementado", ele ainda não existe como código, diga o que disser outra página.

> Revisado em 2026-11-28 (depois do merge das branches da suíte). As fontes normativas são [`spec/README.pt-BR.md`](../../spec/README.pt-BR.md) para as bibliotecas, [`spec/suite/`](../../spec/suite/README.pt-BR.md) para a suíte de adoção e [`spec/bindings.pt-BR.md`](../../spec/bindings.pt-BR.md) para as camadas dos SDKs.

## Implementado (0.1.0, pré-lançamento)

### Bibliotecas

| Área | O que existe | Onde |
|---|---|---|
| Cliente Apple | Chaves no Secure Enclave, provas DPoP, tratamento de nonce e relógio, identidade mTLS no Keychain, CSR, cliente `URLSession`, pinning SPKI, classificação explícita da data do certificado, política de renovação, `ReinstallGuard` | `swift/` |
| Cliente JVM e Android | Núcleo Kotlin, integração com OkHttp (interceptors DPoP, `KeyManager` mTLS, pinning, `DateAwareTrustManager`), chaves no Android Keystore (StrongBox, depois TEE), política de renovação | `kotlin/` |
| Servidor | Validador de prova DPoP, anti-downgrade (`TokenBinding`), vínculo ao aparelho no servidor (`DeviceBinding`), verificação do token de acesso contra JWKS com várias chaves, nonce sem estado com `kid`, parser de XFCC, `x5t#S256`, modos de rota e assinador da asserção de contexto | `go/server/` (integração JVM: `java/server/`) |
| Suíte de contrato | Casos neutros de linguagem: validador (62, mais 118 da ordem das checagens), gate (131), deception (155), ponte nativa (15) e sync do plano de controle (81), re-onboarding (33) e patches virtuais (84), com runners | [`spec/contract/`](../../spec/contract/README.pt-BR.md) |
| Vetores compartilhados | Gerados por uma implementação independente (WebCrypto + OpenSSL) e usados por todas as linguagens | [`spec/vectors/`](../../spec/vectors/vectors.json) |
| Verificação formal | Modelos em Lean 4 da biblioteca (43 teoremas) e da suíte (228): modos, asserção de contexto, cadastro, política assinada, atualização, passkey, DBSC, sensor de host, fence, guard e deception; 269 teoremas, nenhum `sorry` | [`formal/`](../../formal/README.pt-BR.md) |

### Suíte de adoção

| Componente | O que existe | Onde | Ainda não |
|---|---|---|---|
| `possessio-gate` | Serviço de decisão na frente de API ou aplicação web legada: ordem BK-E21, modos por rota com dono e validade, anti-downgrade, falha fechada, `ext_authz` do Envoy por gRPC, API HTTP de checagem, cache de replay no Redis, leitura do PostgreSQL, Envoy de referência e laboratório perfil A; anti-downgrade pelo cadastro e pela sessão DBSC, listeners de `ext_authz` e de checagem HTTP sobre mTLS no perfil de produção, Redis e PostgreSQL sobre mTLS, log de decisão encadeado por hash, módulos de prova e extensões de decisão; passa o contrato do gate e a matriz de vínculo ao aparelho decidida pelo modelo formal | `go/gate/`, `go/cmd/possessio-gate/`, [`deploy/`](../../deploy/) | Recarga da configuração em execução, nonce sem estado, módulo step-up, `/v1/device-binding` para o Keycloak, SNTP, perfil D |
| `possessio-context` | Verificador da asserção `Possessio-Context` no backend | `go/pcontext/`, `java/context/` (integração JVM) | — |
| `possessio-pki` | CRL sem IDP assinada pela intermediária, checagem de CRL, perfil do aparelho, duas intermediárias em sobreposição, inventário com alarmes de vencimento, cliente step-ca; testado contra um step-ca real | `go/pki/` | EJBCA |
| `possessio-enroll` | Único escritor do cadastro de aparelhos: desafio ligado ao `jkt`, CSR, atestação plugável, renovação, suspensão, revogação, auditoria só de acréscimo | `go/enroll/`, `go/cmd/possessio-enroll/` | Desafios em Redis (o serviço roda como uma instância só), Play Integrity, evidência de atestação de aparelhos físicos |
| `possessio-keycloak` | Certificado só por asserção assinada da borda, política de vínculo ao aparelho no `/token`, escopo `enroll` para chave desconhecida, webhook de revogação assinado | `java/keycloak/` | Autenticador de passkey |
| CLI `possessio` | `init --profile lab`, checagens passivas do `doctor` | `java/cli/` | Descoberta, adaptadores nginx e Kong, canal assinado, `upgrade`, espelho offline |
| `possessio-updater` | Núcleo de decisão da atualização contínua: admissão do candidato, canário com portões de métrica, observação, rollback para N, N-1 ou N-2 | `java/updater/` | Executores reais (atrás de portas) |
| `possessio-passkey` | Regras do cliente (Swift, Kotlin) e do servidor (gate e integração JVM): PKCE, `dpop_jkt`, resgate do código, hash da operação, desafios de uso único, quarentena | `swift/`, `kotlin/passkey/`, `java/passkey/`, `go/passkey/` | A verificação WebAuthn fica com o IdP; step-up do gate |
| `possessio-dbsc` | DBSC terminado no servidor: desafio de registro de uso único, renovação só com a chave registrada, cookie curto `__Host-` | `go/dbsc/` | Parte do gate (BK-D10..D42); versão do draft ainda não fixada |
| `possessio-guard` | Contratos positivos, recusa de ambiguidade com os bytes originais repassados, patches virtuais que só restringem, vínculo com a release, aprendizado como proposta com promoção automática de aperto | `go/guard/`, `java/guard/` | CEL, multipart, YAML, fluxos e orçamentos |
| `possessio-deceive` | Desvio no gate por sinal de alta confiança, modos pela prontidão, zona isolada com dados sintéticos com semente, canários, estágios e disjuntor de custo; desligado por padrão. Sessões desviadas viram achados para a fábrica de patches do guard (só formas repetidas, sem credenciais) | `go/deceive/` | Manifestos de isolamento de rede |
| `possessio-sensor` | Sensor só leitura para servidores legados: FIM, leitura de logs com redação, mapa arquivo → rota, indicadores no host com queda registrada, envelopes assinados e encadeados, atualização assinada, detecção de bypass; três camadas de build até CentOS 6 | `go/sensor/` | Windows e `nft` em host real |
| `possessio-fence` | Componente opcional e privilegiado: comandos assinados, simulação antes do apply, recusa de trancar o gate, janela de confirmação, rollback por saúde, desvio reaplicado, `clear` local; testado em `iptables` 1.4.7 real | `go/sensor/cmd/possessio-fence/` | `netsh` e `nft` em hosts reais |
| Sync do plano de controle | O gate puxa um bundle assinado por mTLS (organização tirada do certificado), verifica contra uma raiz fixada e um piso local (regra de duas partes para afrouxar, anti-downgrade fixo), aplica a política sem reiniciar, guarda o último válido em disco e falha fechado nas rotas `enforce` depois do `nextUpdate`, com alarme; `possessio sync sign`, `verify` e checagens do `doctor`; bundle pelo canário do updater | `go/cpsync/`, `java/cli/`, `java/updater/` | Aplicar o delta do cadastro, CRL e CA de aparelho no Envoy (SDS), o servidor do control plane |
| Adaptadores de gateway | Um núcleo de tradução que nunca decide; Envoy `ext_authz` (gRPC e HTTP), `/v1/check` para callouts, `/v1/auth-request` para nginx, plugin do Kong e callout HTTP; configuração da borda gerada por `possessio edge render` | `go/adapter/`, `deploy/adapters/`, `java/cli/` | Outros gateways comerciais |
| Chaves da asserção | Chave de assinatura da asserção atrás de uma interface: arquivo (só laboratório), AWS KMS, Vault Transit; segredos em arquivo montado | `go/keys/` | PKCS#11 (exige cgo, recusado) |
| `possessio-waf` | Coraza com o OWASP Core Rule Set como servidor `ext_proc` do Envoy antes do gate; avaliador de prontidão de `monitor` para `enforce` | `go/waf/`, `go/cmd/possessio-waf/`, `deploy/waf/` | — |
| Telemetria e auditoria | Um evento versionado, lista de permitidos e pseudônimos, barramento que não bloqueia, exportação por syslog (JSON, CEF, LEEF, OCSF), ingestores, trilha encadeada por hash com checkpoints assinados | `go/telemetry/`, `go/audit/`, `go/cmd/possessio-telemetry/` | — |
| Desafio e pontuação de risco | Desafio nativo de prova de trabalho ligado à chave DPoP ou ao endereço do par, passe curto, postura pela configuração ou pela camada de runtime; pontuação de risco a partir de sinais da borda | `go/challenge/` | as decisões (S-0032, S-0033) ainda estão registradas como propostas |
| `possessio-egress` | Guarda de saída por conta como servidor `ext_proc` depois do gate: canários e campos de dono em respostas cobertas | `go/egress/`, `go/cmd/possessio-egress/` | Decisão S-0038 ainda registrada como proposta |
| Sinal de caminho aprendido | Aprende os predecessores de cada ação no tráfego permitido; o gate o roda só em `monitor` | `go/flow/`, `go/cmd/possessio-flow/` | Uso numa decisão |
| Limites de DoS na camada 7 | Perfis `normal` e `paranoia` renderizados na configuração do Envoy, conferência de deriva, camada de runtime da postura, laboratório de carga | `go/l7/`, `go/cmd/possessio-l7/` | Teto compartilhado da rota cara; as medições são só de laboratório |
| Re-onboarding com passkey | Postura, endpoints de onboarding e de passkey, vínculo de sessão, correlação, verificador WebAuthn próprio; ligado ao gate | `go/reonboard/` | Decisão S-0018 ainda registrada como proposta |
| Console | Console de gerenciamento como processo separado que lê o log do coletor: login por passkey, sensores, comandos do fence, auditoria, operadores, destinos de SIEM, postura, mapa, matrícula de agentes | `go/console/`, `go/cmd/possessio-console/` | Telas de gate, WAF, proteções e parâmetros; decisão S-0041 ainda registrada como proposta |
| Entrega em contêiner e hardening | Imagens da suíte, instalador que prepara e endurece o host, perfis seccomp e AppArmor, imagens assinadas por digest, perfil de produção em Compose sem Keycloak por padrão | `deploy/container/`, `deploy/hardening/` | Podman e SELinux em host real, amd64 em hardware real |
| Conformidade | Catálogo de requisitos de normas ligado a testes | `go/conformance/` | Decisão S-0039 ainda registrada como proposta |

### Camadas dos SDKs

| Plataforma | O que existe | Onde |
|---|---|---|
| React Native | Pacote JS sobre a ponte nativa; a chave e a prova nunca chegam ao JavaScript | `bindings/react-native/`, `kotlin/bridge/`, `kotlin/android-bridge/`, `swift/Sources/PossessioBridge/` |
| Flutter | Pacote Dart sobre a mesma ponte | `bindings/flutter/` |
| Web | DPoP no navegador com chave WebCrypto não extraível; sem dependências de runtime | `web/` |

Toda linha acima tem testes que rodam com `swift test`, `./gradlew test`, `go test ./...` (em `go/`, `go/sensor` e `go/passkey`), `bun test`, `flutter test` ou `bun formal/check.ts`.

## Especificado, não implementado

| Item | Spec |
|---|---|
| Outros adaptadores de gateways comerciais (M7) | [edge.md](../../spec/suite/edge.pt-BR.md), [adapters.md](../../spec/suite/adapters.pt-BR.md) |
| Custo de ataque, tetos de saída, inserção de página, contenção de host (S-0034 a S-0037) | [attack-cost.md](../../spec/suite/attack-cost.pt-BR.md), [output-ceilings.md](../../spec/suite/output-ceilings.pt-BR.md), [page-insertion.md](../../spec/suite/page-insertion.pt-BR.md), [host-containment.md](../../spec/suite/host-containment.pt-BR.md) |
| Fluxos e orçamentos do guard (M11) | [guard.md](../../spec/suite/guard.pt-BR.md) |
| Autenticador de passkey do Keycloak e step-up do gate (BK-I30..I33, BK-W12) | [idp.md](../../spec/suite/idp.pt-BR.md), [passkey-and-dbsc.md](../../spec/passkey-and-dbsc.pt-BR.md) |

## Planejado, ainda sem especificação

Estes itens dependem de peças que ainda não existem. Cada um ganha spec, ameaças e testes antes de qualquer código, como todo o resto.

| Item | Depende de |
|---|---|
| Inventário de componentes (SBOM) da aplicação protegida, ou seja, do backend e do app do próprio cliente, em CycloneDX ou SPDX, cruzado com vulnerabilidades conhecidas para o guard propor patches virtuais nas rotas afetadas | Servidor central do plano de controle e console gerenciada, que fazem parte do serviço comercial ([S-0008](../../spec/suite/adr/S-0008-open-core-boundary.pt-BR.md)). Todo patch que sair dali continua sendo uma proposta do guard no código aberto, com as mesmas regras de assinatura humana |

## Marcos

Tabela completa com IDs de requisito e critérios: [spec/suite/roadmap.md](../../spec/suite/roadmap.pt-BR.md).

| # | Escopo | Estado |
|---|---|---|
| M0 | Contrato estendido a modos, anti-downgrade, asserção de contexto, remoção de cabeçalhos e timeouts; assinador da asserção; verificador de contexto | Implementado |
| M1 | `possessio-gate` com Envoy como proxy de referência; Redis e PostgreSQL; `init --profile lab`; `doctor` passivo; imagens endurecidas | Gate implementado, passando o contrato do gate; assinatura por KMS implementada; recarga da configuração, SNTP e perfil D pendentes |
| M2 | `possessio-enroll`, cadastro e auditoria; `possessio-pki` com step-ca | Implementado, com o serviço HTTP, o cadastro em PostgreSQL e os verificadores de App Attest e Key Attestation; falta evidência de aparelhos físicos |
| M3 | Extensões `possessio-keycloak` | Implementado; autenticador de passkey especificado |
| M4 | Wizard e descoberta; nginx e Kong; mais layouts; `doctor --probe`; canal assinado, lock, `upgrade`, espelho | Núcleo do CLI implementado; o resto especificado |
| M5 | `possessio-passkey` | Regras do módulo implementadas (Swift, Kotlin, gate e integração JVM) |
| M6 | `possessio-dbsc` na frente de aplicações web legadas | Módulo do servidor implementado; parte do gate especificada |
| M7 | Adaptadores de gateways comerciais; sync aberto do plano de controle | Sync do plano de controle implementado (gate, CLI e updater); adaptadores para Envoy, nginx, Kong e callout HTTP implementados; outros adaptadores comerciais especificados |
| M8 | `possessio-updater` | Núcleo de decisão implementado |
| M9 | `possessio-deceive` (opcional) | Implementado em Go, desligado por padrão |
| M10 | Contratos e patches virtuais do `possessio-guard` (opcional) | Implementado; CEL, multipart e YAML pendentes |
| M11 | Fluxos e orçamentos do guard | Especificado |
| M12 | `possessio-sensor` (opcional) | Implementado |
| M13 | `possessio-fence` (opcional) | Implementado |
| M15 | Telemetria, trilha de auditoria e exportação para o SIEM por syslog (S-0019 proposto) | Implementado na `feat/telemetry`, sem merge |

```mermaid
flowchart LR
    M0 --> M1
    M1 --> M2
    M1 --> M3
    M2 --> M4
    M3 --> M4
    M3 --> M5
    M4 --> M6
    M5 --> M6
    M4 --> M7
    M4 --> M8
    M4 --> M9
    M7 --> M10
    M10 --> M11
    M10 --> M12
    M12 --> M13
    M6 --> R["Suíte 1.0"]
    M7 --> R
    M8 --> R
```

Tamanhos e datas no roadmap da suíte são estimativas relativas, não compromissos.

## Princípios que valem para tudo o que está planejado

- **Uma implementação só.** Toda decisão de segurança é tomada por código do `possessio-server` que passa no contrato aberto. Adaptadores traduzem, nunca decidem.
- **Recusar por padrão.** `enforce` é o padrão; `monitor` é explícito, por rota, e vence.
- **Anti-downgrade em todo lugar.** Um token ou sessão vinculado nunca é aceito sem a sua prova, em nenhum modo ou fase.
- **O backend não muda.** Ele recebe a mesma requisição e mais uma asserção de contexto verificável.
- **Empacotar, não reinventar.** Envoy, nginx, Kong, Keycloak, step-ca e EJBCA, sem criptografia nova.
- **Segurança nunca fica atrás de pagamento.** Todo o código é aberto (AGPL-3.0 no servidor, Apache-2.0 nos SDKs de cliente); o que se paga é o serviço, e licença vencida ou ausente nunca enfraquece a proteção (ADR [S-0049](../../spec/suite/adr/S-0049-agpl-and-activation.pt-BR.md)).

## Como um item especificado vira implementado

1. Primeiro os casos de contrato e os vetores, depois testes que falham, depois o código (veja [Como contribuir](../../CONTRIBUTING.pt-BR.md)).
2. As ameaças que ele cobre (`ST-nn` no [modelo de ameaças da suíte](../../spec/suite/threat-model.pt-BR.md)) ganham um teste cada.
3. Se a regra está no modelo formal, o modelo e as provas são atualizados.
4. Esta página move o item para "Implementado", nos quatro idiomas.
