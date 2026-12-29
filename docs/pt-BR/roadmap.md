# Estado e roadmap

[English](../roadmap.md) · **Português (Brasil)** · [Español](../es/roadmap.md) · [简体中文](../zh-Hans/roadmap.md)

Esta página separa o que o Possessio **entrega** do que está **só especificado**. Se um componente não está em "Implementado", ele ainda não existe como código, diga o que disser outra página.

> Conferido linha por linha contra o código da `main`. As fontes normativas são [`spec/README.pt-BR.md`](../../spec/README.pt-BR.md) para as bibliotecas, [`spec/suite/`](../../spec/suite/README.pt-BR.md) para a suíte de adoção e [`spec/bindings.pt-BR.md`](../../spec/bindings.pt-BR.md) para as camadas dos SDKs.

## Implementado (0.1.0, pré-lançamento)

### Bibliotecas

| Área | O que existe | Onde |
|---|---|---|
| Cliente Apple | Chaves no Secure Enclave, provas DPoP, tratamento de nonce e relógio, identidade mTLS no Keychain, CSR, cliente `URLSession`, pinning SPKI, classificação explícita da data do certificado, política de renovação, `ReinstallGuard` | `swift/` |
| Cliente JVM e Android | Núcleo Kotlin, integração com OkHttp (interceptors DPoP, `KeyManager` mTLS, pinning, `DateAwareTrustManager`), chaves no Android Keystore (StrongBox, depois TEE), política de renovação | `kotlin/` |
| Servidor | Validador de prova DPoP, anti-downgrade (`TokenBinding`), vínculo ao aparelho no servidor (`DeviceBinding`), verificação do token de acesso contra JWKS com várias chaves, nonce sem estado com `kid` (JVM), parser de XFCC, `x5t#S256`, modos de rota e assinador da asserção de contexto | `go/server/` (integração JVM: `java/server/`) |
| Suíte de contrato | Casos neutros de linguagem: validador (72, mais 118 da ordem das conferências), gate (188, mais 522 gerados das matrizes de aparelho e token), engano (155), sincronização do plano de controle (91), correções virtuais (87), re-onboarding (45), história do aparelho e ponte nativa (15), com executores | [`spec/contract/`](../../spec/contract/README.pt-BR.md) |
| Vetores compartilhados | Gerados por uma implementação independente (WebCrypto + OpenSSL) e usados por todas as linguagens | [`spec/vectors/`](../../spec/vectors/vectors.json) |
| Verificação formal | Modelos em Lean 4 da biblioteca e da suíte: modos, a decisão completa do gate, asserção de contexto, cadastro, política assinada, atualização, passkey, DBSC, sensor de host, fence, guard e deception; 474 teoremas, nenhum `sorry`, comparados com pedidos gravados do código Go | [`formal/`](../../formal/README.pt-BR.md) |

### Suíte de adoção

"Instalação padrão" é o que o instalador deixa rodando: **Ligado** não pede nada, *opcional* tem comando ou tela que liga, *não carregado* é código testado que os serviços instalados ainda não usam. As decisões ainda abertas estão no [índice de decisões](../../spec/suite/adr/README.pt-BR.md).

| Componente | O que existe | Instalação padrão | Onde | Ainda não |
|---|---|---|---|---|
| `possessio-gate` | Serviço de decisão na frente de uma API ou aplicação web legada: modos por rota com dono e validade, anti-downgrade, falha fechada, `ext_authz` e verificação HTTP em mTLS, cache de repetição em Redis, leitura do cadastro em PostgreSQL, registro de decisões encadeado por hash, recarga da política em execução, `/v1/device-binding` para o IdP, FAPI 2.0 e rotas presas ao certificado | **Ligado**, em observação | `go/gate/`, `go/cmd/possessio-gate/` | Nonce sem estado (a biblioteca JVM tem), módulo de step-up, conferência do relógio por SNTP, perfil D |
| `possessio-waf` | Coraza com o OWASP Core Rule Set antes do gate; passa a bloquear sozinho quando cumpre os critérios, ou na hora com `waf-promote.sh now`; correções virtuais assinadas; regras aprendidas por rota | **Ligado**, em observação | `go/waf/`, `deploy/waf/` | — |
| Limites de tráfego (camada 7) | Baldes por endereço, certificado, classe de rota e aparelho, e disjuntores do backend; perfis `normal` e `paranoia`; recusam em todo modo, e a console mostra o que foi recusado | **Ligado**, sempre recusa | `go/l7/` | Teto compartilhado da rota cara, limites somados entre bordas; medições só de laboratório |
| Telemetria e SIEM | Um evento versionado, lista de campos permitidos e pseudônimos, saída por syslog em JSON, CEF, LEEF e OCSF, trilha encadeada com pontos de controle assinados; os destinos são criados na console | **Ligado**; nada sai até haver destino | `go/telemetry/`, `go/audit/` | — |
| História do aparelho | O que cada aparelho fez, sob pseudônimo, em trilha assinada, com pacotes de evidência e congelamento | **Ligado** | `go/history/` | — |
| Política do navegador (CSP) | Aprende o que cada página carrega, relata e depois barra por rota, após uma janela limpa ou na hora sob ataque; integridade de script | **Ligado**, em observação | `go/csp/` | — |
| Operação | `possessio-ops`: saúde, latência, cotas de disco, alarmes por e-mail, canário e volta por saúde; atualização assinada buscada e trocada pelo `update.sh` | **Ligado**; a atualização automática é opcional | `go/ops/`, `deploy/container/update.sh` | Segunda máquina para o canário: numa máquina só, a pilha inteira é trocada |
| Certificados internos | Os certificados entre os serviços se renovam sozinhos com a mesma chave; a CA interna é trocada por comando | **Ligado** | `deploy/container/certs.sh` | — |
| Backup da configuração | Cópias cifradas de hora em hora quando algo mudou, com chave de recuperação guardada fora do servidor | **Ligado** | `go/backup/`, `deploy/container/backup.sh` | — |
| Bloqueio de atacantes | fail2ban no SSH e nas recusas da borda; bloqueio na Cloudflare opcional | **Ligado** localmente | `go/ban/`, `deploy/container/ban.sh` | — |
| Segundo salto (`possessio-relay`) | Fica na frente da aplicação e só repassa pedido marcado pelo gate | **Ligado**, em observação | `go/relay/` | — |
| Desafio e nota de risco | Desafio nativo de prova de trabalho preso à chave DPoP ou ao endereço, passe curto; nota de risco por sinais da borda; Turnstile e reCAPTCHA como substitutos | **Ligado**, só sob ataque | `go/challenge/` | — |
| Console | Processo separado com entrada por passkey; prepara mudanças que um administrador aplica no servidor. A tela sem dados diz o que falta | **Ligado** | `go/console/` | — |
| Pacote de suporte e suporte remoto | Pacote de logs sem segredos; suporte remoto por uma ponte de saída com sessões gravadas | Pacote **ligado**; a ponte, só depois de um administrador instalar | `go/console/support/`, `go/rsupport/` | — |
| Instalador e blindagem | Imagens assinadas por digest, blindagem do host, seccomp e AppArmor, base Tetragon, instalador para as principais distribuições Linux; manifestos de Kubernetes | **Ligado** | `deploy/container/`, `deploy/hardening/` | Instalação sem internet; perfis seccomp da borda no Podman; algumas distribuições testadas só com hosts simulados ([situação](../../deploy/container/README.pt-BR.md)) |
| Engano com arquivos falsos (`possessio-trap`) | Serviço isolado que recebe o nome isca e a busca por `.env`, `.git`, backups e dumps, e responde devagar com arquivos falsos e um labirinto sem fim | Opcional: definir um nome isca | `go/deceive/zone/`, `compose.trap.yaml` | — |
| Desvio no gate e iscas na página | Desvio da sessão marcada para a zona, modos por prontidão, canários; iscas escondidas em páginas HTML | Não carregado | `go/deceive/`, `go/decoy/` | Ligação ao gate e à borda instalados |
| Matrícula de aparelhos (`possessio-enroll`) | Único escritor do cadastro de aparelhos: desafio preso à chave, CSR, App Attest e Android Key Attestation, renovação, suspensão, revogação | Opcional: `devices.sh setup` | `go/enroll/`, `deploy/container/devices.sh` | Mais de uma instância (desafios em memória), Play Integrity, evidência de atestação em aparelhos físicos |
| `possessio-pki` | CRL sem IDP, perfil de aparelho, duas intermediárias em sobreposição, inventário de vencimentos, cliente do step-ca testado com um step-ca real | Só a CA de aparelhos, com a matrícula | `go/pki/` | step-ca com CRL no instalador, EJBCA |
| Re-onboarding com passkey e DBSC | Postura, endereços de cadastro e passkey com verificador WebAuthn próprio, política de aparelho por conta; registro e renovação do DBSC terminados no gate, com os nomes do rascunho W3C fixados | Opcional | `go/reonboard/`, `go/dbsc/` | DBSC como exigência de rota sem o re-onboarding |
| Assinatura do navegador | Assina os pedidos de aplicações web legadas com chave que a página não lê (service worker, RFC 9421) e prende o cookie de sessão ao navegador | Opcional | `go/bsig/` | — |
| Agentes assinados e sinais compartilhados | Reconhece agentes de IA que assinam pedidos (RFC 9421); envia e recebe OpenID Shared Signals | Opcional | `go/botauth/`, `go/ssf/`, `go/ssfrecv/` | — |
| Sinal do caminho aprendido | Aprende os passos que antecedem cada ação no tráfego permitido | Opcional, só observa | `go/flow/` | Uso numa decisão |
| Conselheira de IA | Propõe ajustes mais rígidos a partir dos registros, dentro de um orçamento, para uma pessoa aprovar | Opcional: `advisor.sh` | `go/advisor/` | — |
| Chaves de assinatura | Chave da asserção atrás de uma interface: arquivo, KMS virtual com aceite de risco registrado, Vault Transit, AWS KMS | **Ligado**, escolhido no assistente | `go/keys/` | PKCS#11 (exige cgo, recusado) |
| Sincronização do plano de controle | O gate busca um pacote assinado em mTLS, confere contra uma raiz fixada e um piso local, aplica a política sem reiniciar e recusa certificado revogado nele | Opcional | `go/cpsync/`, `java/cli/` | Delta do cadastro, CA de aparelhos para o Envoy (SDS), o servidor do plano de controle |
| Guard (`possessio-guard`) | Contratos positivos, recusa de ambiguidade, correções virtuais que só restringem, aprendizado como proposta | **Ligado**, sem contrato; cada um começa em observação | `go/guard/`, `deploy/container/guard.sh`, `java/guard/` | Patches virtuais no gate instalado; CEL, multipart, YAML, fluxos e orçamentos |
| Guarda de saída (`possessio-egress`) | Conferência por conta das respostas cobertas, depois do gate: canários e campos de dono | **Opcional**, desligada por padrão; cada aplicação começa em observação | `go/egress/`, `deploy/container/egress.sh` | Bytes por resposta; quarentena compartilhada |
| Sensor de servidor legado | Agente só de leitura: integridade de arquivos, logs sem segredos, mapa de rotas, indicadores do host, envelopes e atualização assinados; perfil AppArmor aprendido (`possessio-tracer`); três níveis de build até o CentOS 6 | Coletor **ligado**; os agentes são matriculados pela console | `go/sensor/` | Windows e kernels antigos em hosts reais; perfil SELinux |
| Cerca, trava de saída e restauração da raiz web | Privilegiados e separados do sensor: comandos de firewall assinados com simulação, janela de confirmação e volta; trava de saída (`fence`); restauração e quarentena de arquivos web (`possessio-heal`) | Opcional, no servidor legado | `go/sensor/cmd/possessio-fence/`, `go/sensor/cmd/possessio-heal/` | `netsh` e `nft` em hosts reais; tela da console para a trava e a restauração |
| Adaptadores de gateway | Um núcleo de tradução que nunca decide: Envoy, nginx (`/v1/auth-request`), plugin do Kong, chamada HTTP; configuração da borda gerada por `possessio edge render` | Envoy | `go/adapter/`, `deploy/adapters/` | Outros gateways comerciais |
| `possessio-context` | Verificador, no backend, da asserção `Possessio-Context` | Biblioteca | `go/pcontext/`, `java/context/` | — |
| `possessio-keycloak` | Certificado só de asserção assinada da borda, política de vínculo ao aparelho no `/token`, escopo `enroll` para chave desconhecida, aviso de revogação assinado | Opcional | `java/keycloak/` | Autenticador de passkey |
| CLI `possessio` e `possessio-updater` | `init --profile lab`, `doctor` passivo, `sync`, `edge render`; núcleo Java de decisão da atualização contínua (a máquina instalada usa o `possessio-ops`) | Ferramenta | `java/cli/`, `java/updater/` | Descoberta, `doctor --probe`, `upgrade`, espelho offline; executores do atualizador Java |
| `possessio-passkey` | Regras de cliente e servidor: PKCE, `dpop_jkt`, troca do código, hash da operação, desafios de uso único, quarentena | Biblioteca | `swift/`, `kotlin/passkey/`, `java/passkey/`, `go/passkey/` | Step-up no gate |
| Conformidade e vigia de avisos | Catálogo de exigências das normas ligado a testes; vigia dos avisos de segurança dos componentes fixados | Desenvolvimento | `go/conformance/`, `go/advisory/` | — |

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
| Tetos de saída adaptativos (S-0034) | [output-ceilings.md](../../spec/suite/output-ceilings.pt-BR.md) |
| Tíquetes e recibos de formulário na página (S-0035; as iscas existem) | [page-insertion.md](../../spec/suite/page-insertion.pt-BR.md) |
| Resposta graduada ao sinal do caminho, desafio crescente e atacante residente (S-0036; o labirinto e a conta de custo existem) | [attack-cost.md §10](../../spec/suite/attack-cost.pt-BR.md) |
| Fluxos e orçamentos do guard (M11) | [guard.md](../../spec/suite/guard.pt-BR.md) |
| Autenticador de passkey do Keycloak e step-up do gate (BK-I30..I33, BK-W12) | [idp.md](../../spec/suite/idp.pt-BR.md), [passkey-and-dbsc.md](../../spec/passkey-and-dbsc.pt-BR.md) |

## Planejado, ainda sem especificação

Estes itens dependem de peças que ainda não existem. Cada um ganha spec, ameaças e testes antes de qualquer código, como todo o resto.

| Item | Depende de |
|---|---|
| Inventário de componentes (SBOM) da aplicação protegida, ou seja, do backend e do app do próprio cliente, em CycloneDX ou SPDX, cruzado com vulnerabilidades conhecidas para o guard propor patches virtuais nas rotas afetadas | Servidor central do plano de controle e console gerenciada, que fazem parte do serviço comercial ([S-0008](../../spec/suite/adr/S-0008-open-core-boundary.pt-BR.md)). Todo patch que sair dali continua sendo uma proposta do guard no código aberto, com as mesmas regras de assinatura humana |
| Contrainteligência do engano: a zona mantém um mundo coerente para cada atacante, guarda o que ele altera dentro dela, responde no formato e no idioma aprendidos da aplicação e avisa a equipe e o SIEM quando alguém testa se ela é uma imitação. Um detector independente mede de fora se dá para distinguir a imitação ([diagrama](visual-tour.md#contrainteligência-do-engano)) | O desvio no gate carregado pela instalação. Os limites da zona continuam: sem contra-ataque, sem conteúdo que faça o agente do atacante executar algo e sem dado real |

## Marcos

Tabela completa com IDs de requisito e critérios: [spec/suite/roadmap.md](../../spec/suite/roadmap.pt-BR.md).

| # | Escopo | Estado |
|---|---|---|
| M0 | Contrato estendido a modos, anti-downgrade, asserção de contexto, remoção de cabeçalhos e timeouts; assinador da asserção; verificador de contexto | Implementado |
| M1 | `possessio-gate` com Envoy como proxy de referência; Redis e PostgreSQL; `init --profile lab`; `doctor` passivo; imagens endurecidas | Implementado, com assinatura por KMS e recarga da política; SNTP e perfil D pendentes |
| M2 | `possessio-enroll`, cadastro e auditoria; `possessio-pki` com step-ca | Implementado, com o serviço HTTP, o cadastro em PostgreSQL e os verificadores de App Attest e Key Attestation; falta evidência de aparelhos físicos |
| M3 | Extensões `possessio-keycloak` | Implementado; autenticador de passkey especificado |
| M4 | Wizard e descoberta; nginx e Kong; mais layouts; `doctor --probe`; canal assinado, lock, `upgrade`, espelho | Wizard, adaptadores de nginx e Kong e canal assinado (`update.sh`) implementados; descoberta, `doctor --probe`, `upgrade` e espelho offline especificados |
| M5 | `possessio-passkey` | Regras do módulo implementadas (Swift, Kotlin, gate e integração JVM) |
| M6 | `possessio-dbsc` na frente de aplicações web legadas | Implementado como parte do re-onboarding; como exigência própria de uma rota, pendente |
| M7 | Adaptadores de gateways comerciais; sync aberto do plano de controle | Sync do plano de controle implementado (gate, CLI e updater); adaptadores para Envoy, nginx, Kong e callout HTTP implementados; outros adaptadores comerciais especificados |
| M8 | Atualização contínua | Implementada para uma máquina pelo `possessio-ops` e pelo `update.sh`; o `possessio-updater` em Java é só o núcleo de decisão |
| M9 | `possessio-deceive` (opcional) | Serviço isolado com arquivos falsos instalado a pedido; o desvio no gate é código que o gate instalado não carrega |
| M10 | Contratos e patches virtuais do `possessio-guard` (opcional) | Contratos carregados pelo gate instalado de um arquivo assinado; patches nele, CEL, multipart e YAML pendentes |
| M11 | Fluxos e orçamentos do guard | Especificado |
| M12 | `possessio-sensor` (opcional) | Implementado |
| M13 | `possessio-fence` (opcional) | Implementado |
| M14 | Re-onboarding com passkey e postura `paranoia` (opcional) | Implementado e ligado ao gate |
| M15 | Telemetria, trilha de auditoria e exportação para o SIEM por syslog | Implementado, ligado por padrão |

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
